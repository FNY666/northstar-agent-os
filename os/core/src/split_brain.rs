//! Task 31: split-brain control plane (OFFLINE MODEL, builds on `external_witness`).
//!
//! Status: `MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED`. Two controllers run in one
//! process, and the "cross-process lock" is the witness's CAS head record. There are
//! no real processes, sockets or clocks: time is a logical tick that the test harness
//! advances. This module is not wired into the RCP authority path.
//!
//! Protocol:
//! - Authority is the witness head `(owner, generation)`. A controller holds it only if
//!   its receipt equals the current head (checked against the witness every time).
//! - Takeover is a CAS claim by another controller. It is allowed by policy only after
//!   the current owner's lease has lapsed. Safety does not depend on this policy: the
//!   CAS alone keeps two owners of one generation from both winning. The `forced`
//!   path bypasses the lease policy to model clock skew.
//! - Heartbeats renew a lease only for the current head owner and receipt. They never
//!   change the head, so an old controller's heartbeat cannot revive authority.
//! - A controller's local lease (`valid_until`) is set from the same tick as the
//!   witness's recorded heartbeat, so under exact ticks an old controller stops
//!   starting or sending effects before a takeover can be policy-approved.
//! - An effect runs as `begin` (witness verify, intent in ledger), `send` (external
//!   effect, local lease only), `finish` (end-of-execution fence check against the
//!   witness, then commit). A failed `finish` leaves the effect UNKNOWN in flight, and
//!   it is never re-sent automatically.

use std::collections::{BTreeMap, BTreeSet};

use crate::external_witness::{Authorized, Instance, MemStore, Refusal, SimWitness};

pub const MODEL_STATUS: &str = "MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED";
pub const DOMAIN: u64 = 1;
pub const CONTROLLER_A: u64 = 1;
pub const CONTROLLER_B: u64 = 2;
const KEY: [u8; 32] = [0x31; 32];

/// Errors from the cluster model. Every error means the step had no effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbError {
    /// The controller cannot reach the witness (partition).
    Unreachable,
    /// The local lease has lapsed, so the controller must not act.
    LocalLeaseExpired,
    /// A takeover was attempted while the current owner's lease is still live.
    LeaseLive,
    /// The effect has not been begun by this controller.
    NotInFlight,
    /// The effect has not been sent, so it cannot be finished.
    NotSent,
    /// The effect id was already sent. An automatic re-send is refused.
    AlreadySent,
    /// A refusal from the witness/instance layer.
    Refused(Refusal),
}

impl From<Refusal> for SbError {
    fn from(r: Refusal) -> Self {
        SbError::Refused(r)
    }
}

/// Counters the enumeration gates read. Each one is a count of violations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Gates {
    /// Steps after which more than one controller held valid authority.
    pub dual_valid: u32,
    /// Effects committed by a controller whose token was no longer the head.
    pub old_commit_after_takeover: u32,
    /// Successful sends of an effect id that had already been sent.
    pub resend_accepted: u32,
    /// Sends by a controller after the witness head moved past its token.
    /// Policy mode must keep this at zero. Forced mode may raise it, and that is reported.
    pub send_after_takeover: u32,
    /// Effects committed in total (informational).
    pub commits: u32,
}

struct Ctl {
    inst: Instance<MemStore>,
    link: bool,
    valid_until: u64,
    token: Option<Authorized>,
    inflight: BTreeSet<u64>,
}

pub struct Cluster {
    pub w: SimWitness,
    now: u64,
    lease: u64,
    beats: BTreeMap<u64, u64>,
    ctls: [Ctl; 2],
    sent: BTreeSet<u64>,
    pub gates: Gates,
}

fn slot(c: u64) -> usize {
    match c {
        CONTROLLER_A => 0,
        CONTROLLER_B => 1,
        _ => panic!("unknown controller {c}"),
    }
}

impl Cluster {
    /// Two controllers, both starting unbound. `lease` is in logical ticks and must be >= 1.
    pub fn new(lease: u64) -> Self {
        assert!(lease >= 1, "lease must be at least one tick");
        let w = SimWitness::new(KEY);
        let v = w.verifier();
        let open = |id| Ctl {
            inst: Instance::open(id, DOMAIN, v, MemStore::default(), &w).expect("open"),
            link: true,
            valid_until: 0,
            token: None,
            inflight: BTreeSet::new(),
        };
        let ctls = [open(CONTROLLER_A), open(CONTROLLER_B)];
        Self {
            w,
            now: 0,
            lease,
            beats: BTreeMap::new(),
            ctls,
            sent: BTreeSet::new(),
            gates: Gates::default(),
        }
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    pub fn head_owner(&self) -> Option<u64> {
        self.w.head(DOMAIN).ok().flatten().map(|h| h.record.owner)
    }

    pub fn head_generation(&self) -> u64 {
        self.w
            .head(DOMAIN)
            .ok()
            .flatten()
            .map_or(0, |h| h.record.generation)
    }

    pub fn local_lease_live(&self, c: u64) -> bool {
        self.now < self.ctls[slot(c)].valid_until
    }

    pub fn is_partitioned(&self, c: u64) -> bool {
        !self.ctls[slot(c)].link
    }

    /// Advance the logical clock by one tick.
    pub fn tick(&mut self) {
        self.now += 1;
    }

    pub fn partition(&mut self, c: u64) {
        self.ctls[slot(c)].link = false;
    }

    pub fn heal(&mut self, c: u64) {
        self.ctls[slot(c)].link = true;
    }

    fn reachable(&self, c: u64) -> Result<(), SbError> {
        if self.ctls[slot(c)].link {
            Ok(())
        } else {
            Err(SbError::Unreachable)
        }
    }

    fn lease_live_for_owner(&self, owner: u64) -> bool {
        let beat = self.beats.get(&owner).copied().unwrap_or(0);
        self.now < beat + self.lease
    }

    fn refresh(&mut self, c: u64) {
        self.beats.insert(c, self.now);
        self.ctls[slot(c)].valid_until = self.now + self.lease;
    }

    /// Claim the next generation. Policy mode refuses while the current owner's lease
    /// is live. Forced mode skips that policy, so only the witness CAS guards it.
    pub fn claim(&mut self, c: u64, forced: bool) -> Result<(), SbError> {
        self.reachable(c)?;
        if !forced {
            if let Some(owner) = self.head_owner() {
                if owner != c && self.lease_live_for_owner(owner) {
                    return Err(SbError::LeaseLive);
                }
            }
        }
        self.ctls[slot(c)].inst.claim(&mut self.w)?;
        self.refresh(c);
        Ok(())
    }

    pub fn confirm(&mut self, c: u64) -> Result<(), SbError> {
        self.reachable(c)?;
        self.ctls[slot(c)].inst.confirm(&self.w)?;
        self.refresh(c);
        Ok(())
    }

    /// Heartbeat. It renews the lease only for the current head owner with a current
    /// receipt, and it never changes the head.
    pub fn beat(&mut self, c: u64) -> Result<(), SbError> {
        self.reachable(c)?;
        self.ctls[slot(c)].inst.authorize(&self.w)?;
        self.refresh(c);
        Ok(())
    }

    pub fn reconcile(&mut self, c: u64) -> Result<(), SbError> {
        self.reachable(c)?;
        self.ctls[slot(c)].inst.reconcile(&self.w)?;
        Ok(())
    }

    /// Start an effect: check the authority at the witness, then record the intent.
    pub fn begin(&mut self, c: u64, id: u64) -> Result<(), SbError> {
        self.reachable(c)?;
        let i = slot(c);
        if !self.local_lease_live(c) {
            return Err(SbError::LocalLeaseExpired);
        }
        let token = self.ctls[i].inst.authorize(&self.w)?;
        self.ctls[i].inst.begin_effect(&token, &self.w, id)?;
        if self.sent.contains(&id) {
            self.gates.resend_accepted += 1;
        }
        self.ctls[i].token = Some(token);
        self.ctls[i].inflight.insert(id);
        Ok(())
    }

    /// The external effect. It is gated on the local lease only, so it needs no witness
    /// call. That is what makes the lease bound the send window.
    pub fn send(&mut self, c: u64, id: u64) -> Result<(), SbError> {
        let i = slot(c);
        if !self.local_lease_live(c) {
            return Err(SbError::LocalLeaseExpired);
        }
        if !self.ctls[i].inflight.contains(&id) {
            return Err(SbError::NotInFlight);
        }
        if self.sent.contains(&id) {
            return Err(SbError::AlreadySent);
        }
        let token = self.ctls[i].token.ok_or(SbError::NotInFlight)?;
        self.sent.insert(id);
        if token.generation() < self.head_generation() {
            self.gates.send_after_takeover += 1;
        }
        Ok(())
    }

    /// The end-of-execution fence check. The effect commits only if the token still equals
    /// the witness head. A failed finish leaves the effect in flight (UNKNOWN), never re-sent.
    pub fn finish(&mut self, c: u64, id: u64) -> Result<(), SbError> {
        self.reachable(c)?;
        let i = slot(c);
        if !self.ctls[i].inflight.contains(&id) {
            return Err(SbError::NotInFlight);
        }
        if !self.sent.contains(&id) {
            return Err(SbError::NotSent);
        }
        let token = self.ctls[i].token.ok_or(SbError::NotInFlight)?;
        self.ctls[i].inst.verify_token(&token, &self.w)?;
        self.ctls[i].inst.complete_effect(id)?;
        self.ctls[i].inflight.remove(&id);
        self.gates.commits += 1;
        if token.generation() < self.head_generation() {
            self.gates.old_commit_after_takeover += 1;
        }
        Ok(())
    }

    /// Ground truth: how many controllers hold valid authority right now, ignoring
    /// partitions. A controller counts only if its receipt equals the head and its local
    /// lease is live. Used by the dual-authority gate.
    pub fn valid_authorities(&self) -> u32 {
        let mut n = 0;
        for c in [CONTROLLER_A, CONTROLLER_B] {
            if self.local_lease_live(c) && self.ctls[slot(c)].inst.authorize(&self.w).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Check the dual-authority gate after a step.
    pub fn check_dual(&mut self) {
        if self.valid_authorities() > 1 {
            self.gates.dual_valid += 1;
        }
    }

    /// Current authorize result for one controller (ignores partitions; for assertions).
    pub fn authorize_ground_truth(&self, c: u64) -> Result<(), Refusal> {
        self.ctls[slot(c)].inst.authorize(&self.w).map(|_| ())
    }
}
