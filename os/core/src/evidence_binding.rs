//! Task 32: evidence anti-replay (OFFLINE MODEL).
//!
//! Status: `MODEL_PASS`. Keys are derived from one model master, and each principal is
//! handed only its own key. There is no real signing service, no network and no clock.
//! This module is not wired into the RCP path.
//!
//! Invariants enforced here:
//! - Evidence and acceptance MACs cover the whole binding: `task_id`, `attempt`,
//!   `generation`, `baseline`, `policy`, `verifier_id`, `challenge`. Changing any field
//!   without the key fails the MAC.
//! - A producer signs with its own key only. Acceptance is signed with the verifier's key,
//!   so a producer cannot self-sign final acceptance.
//! - A challenge is issued once per verifier, and consumed once. Evidence is accepted only
//!   for an issued, unconsumed challenge whose binding equals the verifier's current context.
//! - Restoring authority from an acceptance requires the acceptance's generation to be
//!   current, and it is allowed once per generation.
//! - An effect runs at most once per challenge.

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MODEL_STATUS: &str = "MODEL_PASS";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Producer,
    Verifier,
}

/// The state an evidence item is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context {
    pub task_id: u64,
    pub attempt: u64,
    pub generation: u64,
    pub baseline: [u8; 32],
    pub policy: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub context: Context,
    pub verifier_id: u64,
    pub challenge: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    pub binding: Binding,
    pub producer: u64,
    pub payload: [u8; 32],
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acceptance {
    pub binding: Binding,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    UnknownSigner,
    Tampered,
    CrossVerifier,
    StaleGeneration,
    StaleContext,
    NotIssued,
    Replay,
    ChallengeReused,
    RollbackRefused,
    NotConsumed,
    Forged,
    AlreadyRestored,
}

fn encode(b: &Binding) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 5 + 32 + 8);
    out.extend_from_slice(&b.context.task_id.to_be_bytes());
    out.extend_from_slice(&b.context.attempt.to_be_bytes());
    out.extend_from_slice(&b.context.generation.to_be_bytes());
    out.extend_from_slice(&b.context.baseline);
    out.extend_from_slice(&b.context.policy.to_be_bytes());
    out.extend_from_slice(&b.verifier_id.to_be_bytes());
    out.extend_from_slice(&b.challenge.to_be_bytes());
    out
}

/// Derive a principal's key from the model master. A producer is given only `key_for(id, Producer)`.
pub fn key_for(master: &[u8; 32], id: u64, role: Role) -> [u8; 32] {
    let tag: &[u8] = match role {
        Role::Producer => b"P",
        Role::Verifier => b"V",
    };
    let mut m = HmacSha256::new_from_slice(master).expect("any key length");
    m.update(b"NSKEY1\0");
    m.update(tag);
    m.update(&id.to_be_bytes());
    m.finalize().into_bytes().into()
}

fn evidence_mac(key: &[u8; 32], binding: &Binding, producer: u64, payload: &[u8; 32]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("any key length");
    m.update(b"NSEV1\0");
    m.update(&encode(binding));
    m.update(&producer.to_be_bytes());
    m.update(payload);
    m.finalize().into_bytes().into()
}

fn acceptance_mac(key: &[u8; 32], binding: &Binding) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("any key length");
    m.update(b"NSAC1\0");
    m.update(&encode(binding));
    m.update(&[1u8]);
    m.finalize().into_bytes().into()
}

/// Producer side: sign evidence with the producer's own key.
pub fn sign_evidence(
    key: &[u8; 32],
    producer: u64,
    binding: Binding,
    payload: [u8; 32],
) -> Evidence {
    Evidence {
        binding,
        producer,
        payload,
        mac: evidence_mac(key, &binding, producer, &payload),
    }
}

/// Sign an acceptance with a given key. Only the verifier holds the verifier key in a real
/// deployment. A test can pass any key to model a forgery attempt.
pub fn sign_acceptance(key: &[u8; 32], binding: Binding) -> Acceptance {
    Acceptance {
        binding,
        mac: acceptance_mac(key, &binding),
    }
}

/// The verifier. It holds the master (the model's stand-in for its own key material), the
/// set of known producers, and its current context.
pub struct Verifier {
    id: u64,
    master: [u8; 32],
    producers: BTreeSet<u64>,
    ctx: Context,
    issued: BTreeMap<u64, Binding>,
    ever_issued: BTreeSet<u64>,
    consumed: BTreeSet<u64>,
    effect_runs: BTreeMap<u64, u32>,
    restored_generations: BTreeSet<u64>,
}

impl Verifier {
    pub fn new(id: u64, master: [u8; 32], producers: &[u64], ctx: Context) -> Self {
        Self {
            id,
            master,
            producers: producers.iter().copied().collect(),
            ctx,
            issued: BTreeMap::new(),
            ever_issued: BTreeSet::new(),
            consumed: BTreeSet::new(),
            effect_runs: BTreeMap::new(),
            restored_generations: BTreeSet::new(),
        }
    }

    pub fn context(&self) -> Context {
        self.ctx
    }

    /// Advance to a strictly newer context. Outstanding challenges are dropped.
    pub fn rotate(&mut self, next: Context) -> Result<(), Refusal> {
        if next.generation <= self.ctx.generation {
            return Err(Refusal::RollbackRefused);
        }
        self.ctx = next;
        self.issued.clear();
        Ok(())
    }

    /// Issue a fresh challenge bound to the current context. A challenge is never reused.
    pub fn issue(&mut self, challenge: u64) -> Result<Binding, Refusal> {
        if !self.ever_issued.insert(challenge) {
            return Err(Refusal::ChallengeReused);
        }
        let binding = Binding {
            context: self.ctx,
            verifier_id: self.id,
            challenge,
        };
        self.issued.insert(challenge, binding);
        Ok(binding)
    }

    /// Accept one piece of evidence. Returns the challenge it consumed. The effect runs
    /// here, once, and only on success.
    pub fn deliver(&mut self, ev: &Evidence) -> Result<u64, Refusal> {
        if !self.producers.contains(&ev.producer) {
            return Err(Refusal::UnknownSigner);
        }
        let key = key_for(&self.master, ev.producer, Role::Producer);
        if evidence_mac(&key, &ev.binding, ev.producer, &ev.payload) != ev.mac {
            return Err(Refusal::Tampered);
        }
        let b = ev.binding;
        if b.verifier_id != self.id {
            return Err(Refusal::CrossVerifier);
        }
        if b.context.generation != self.ctx.generation {
            return Err(Refusal::StaleGeneration);
        }
        if b.context != self.ctx {
            return Err(Refusal::StaleContext);
        }
        match self.issued.get(&b.challenge) {
            Some(issued) if *issued == b => {}
            _ => return Err(Refusal::NotIssued),
        }
        if self.consumed.contains(&b.challenge) {
            return Err(Refusal::Replay);
        }
        self.consumed.insert(b.challenge);
        *self.effect_runs.entry(b.challenge).or_insert(0) += 1;
        Ok(b.challenge)
    }

    /// Issue the verifier's acceptance for a consumed challenge.
    pub fn accept(&mut self, challenge: u64) -> Result<Acceptance, Refusal> {
        if !self.consumed.contains(&challenge) {
            return Err(Refusal::NotConsumed);
        }
        let binding = *self.issued.get(&challenge).ok_or(Refusal::NotIssued)?;
        let key = key_for(&self.master, self.id, Role::Verifier);
        Ok(sign_acceptance(&key, binding))
    }

    /// Check an acceptance against the current context and the verifier key.
    fn check_acceptance(&self, acc: &Acceptance) -> Result<(), Refusal> {
        let key = key_for(&self.master, self.id, Role::Verifier);
        if acceptance_mac(&key, &acc.binding) != acc.mac {
            return Err(Refusal::Forged);
        }
        if acc.binding.verifier_id != self.id {
            return Err(Refusal::CrossVerifier);
        }
        if acc.binding.context.generation != self.ctx.generation {
            return Err(Refusal::StaleGeneration);
        }
        if acc.binding.context != self.ctx {
            return Err(Refusal::StaleContext);
        }
        Ok(())
    }

    /// Restore authority from an acceptance. Allowed once per generation.
    pub fn restore(&mut self, acc: &Acceptance) -> Result<u64, Refusal> {
        self.check_acceptance(acc)?;
        let gen = acc.binding.context.generation;
        if !self.restored_generations.insert(gen) {
            return Err(Refusal::AlreadyRestored);
        }
        Ok(gen)
    }

    pub fn effect_runs(&self, challenge: u64) -> u32 {
        self.effect_runs.get(&challenge).copied().unwrap_or(0)
    }

    /// Largest effect count over all challenges. Must stay <= 1.
    pub fn max_effect_runs(&self) -> u32 {
        self.effect_runs.values().copied().max().unwrap_or(0)
    }
}
