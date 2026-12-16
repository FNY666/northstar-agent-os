//! Task 31: split-brain control plane (OFFLINE MODEL, `MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED`).
//!
//! Two controllers (A = 1, B = 2) share one witness head. Time is a logical tick. Partitions
//! are per-controller. Nothing here is a real process, socket or clock.

use northstar_os_core::external_witness::Refusal;
use northstar_os_core::split_brain::{Cluster, SbError, CONTROLLER_A, CONTROLLER_B, MODEL_STATUS};

const A: u64 = CONTROLLER_A;
const B: u64 = CONTROLLER_B;

/// A elected and confirmed at tick 0 with the given lease.
fn elected_a(lease: u64) -> Cluster {
    let mut c = Cluster::new(lease);
    c.claim(A, false).expect("A claims an empty domain");
    c.confirm(A).expect("A confirms");
    c
}

/// Advance until the lease of the current owner has lapsed.
fn advance_past_lease(c: &mut Cluster, lease: u64) {
    for _ in 0..lease {
        c.tick();
    }
}

#[test]
fn model_status_is_labelled_honestly() {
    assert_eq!(MODEL_STATUS, "MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED");
}

#[test]
fn lock_model_one_owner_while_the_lease_is_live() {
    let mut c = elected_a(2);
    assert_eq!(c.head_owner(), Some(A));
    // B cannot take over while A's lease is live (policy).
    assert_eq!(c.claim(B, false), Err(SbError::LeaseLive));
    assert_eq!(c.head_owner(), Some(A), "a refused claim moved the head");
    assert_eq!(c.head_generation(), 1);
    assert_eq!(c.valid_authorities(), 1);
}

#[test]
fn takeover_after_lease_expiry_bumps_generation_and_fences_the_old_owner() {
    let lease = 2;
    let mut c = elected_a(lease);
    advance_past_lease(&mut c, lease);
    c.claim(B, false).expect("B takes over after expiry");
    c.confirm(B).expect("B confirms");
    assert_eq!(c.head_owner(), Some(B));
    assert_eq!(c.head_generation(), 2, "takeover must bump the generation");
    assert_eq!(
        c.authorize_ground_truth(A),
        Err(Refusal::Superseded {
            witness_generation: 2,
            held_generation: 1
        })
    );
    assert_eq!(c.valid_authorities(), 1);
    assert_eq!(c.gates.dual_valid, 0);
}

#[test]
fn old_controller_heartbeat_does_not_revive_authority() {
    let lease = 1;
    let mut c = elected_a(lease);
    advance_past_lease(&mut c, lease);
    c.claim(B, false).unwrap();
    c.confirm(B).unwrap();
    let head_before = c.w.head(northstar_os_core::split_brain::DOMAIN).unwrap();

    // A keeps beating. The witness must refuse, and the head must not change.
    for _ in 0..3 {
        c.tick();
        assert!(c.beat(A).is_err(), "old owner heartbeat accepted");
        assert!(c.begin(A, 9).is_err(), "old owner began an effect");
        assert!(
            c.authorize_ground_truth(A).is_err(),
            "heartbeat revived authority"
        );
    }
    assert_eq!(
        c.w.head(northstar_os_core::split_brain::DOMAIN).unwrap(),
        head_before,
        "heartbeat changed the head"
    );
    assert_eq!(c.head_owner(), Some(B));
    assert!(
        c.beat(B).is_ok(),
        "the legitimate owner's heartbeat must still work"
    );
    assert_eq!(c.gates.dual_valid, 0);
}

#[test]
fn execution_end_fence_rejects_a_cached_old_authority_and_leaves_the_effect_unknown() {
    // Lease 1 gives an unlocked window only where the clock is skewed. Use forced takeover
    // to model it. The end-of-execution check still refuses the commit.
    let mut c = elected_a(1);
    c.begin(A, 1)
        .expect("A begins effect 1 under live authority");
    c.send(A, 1).expect("A sends effect 1 under its live lease");

    // Clock skew: B takes over while A's lease is still locally live.
    c.claim(B, true)
        .expect("forced takeover models a skewed clock");
    c.confirm(B).unwrap();
    assert!(
        c.local_lease_live(A),
        "scenario needs A to still believe it is live"
    );

    // A's end-of-execution check refuses the commit.
    assert!(matches!(
        c.finish(A, 1),
        Err(SbError::Refused(Refusal::Superseded { .. }))
    ));
    assert_eq!(c.gates.old_commit_after_takeover, 0);
    assert_eq!(c.gates.commits, 0);

    // The effect is UNKNOWN: sent, not committed. It is never re-sent automatically.
    assert_eq!(c.send(A, 1), Err(SbError::AlreadySent));
    assert!(matches!(
        c.begin(A, 1),
        Err(SbError::Refused(Refusal::Superseded { .. }))
    ));
    assert_eq!(c.gates.resend_accepted, 0);
}

#[test]
fn partition_minority_fails_closed_then_heal_reconciles_without_dual_authority() {
    let lease = 2;
    let mut c = elected_a(lease);
    c.begin(A, 1).unwrap();
    c.send(A, 1).unwrap(); // sent while A's lease is still live

    // A is cut off from the witness (the minority side). It must fail closed.
    c.partition(A);
    assert_eq!(c.beat(A), Err(SbError::Unreachable));
    assert_eq!(c.begin(A, 2), Err(SbError::Unreachable));
    assert_eq!(
        c.finish(A, 1),
        Err(SbError::Unreachable),
        "end check needs the witness"
    );
    assert!(
        c.authorize_ground_truth(A).is_ok(),
        "A's receipt is still the head"
    );

    // B is on the witness side. It cannot take over until A's lease lapses.
    assert_eq!(c.claim(B, false), Err(SbError::LeaseLive));
    advance_past_lease(&mut c, lease);
    // Past the lease, A stops starting or sending effects on its own.
    assert_eq!(c.begin(A, 2), Err(SbError::Unreachable));
    c.claim(B, false)
        .expect("B takes over after A's lease lapses");
    c.confirm(B).unwrap();

    // Heal. A reconciles against the witness and finds it is no longer owner.
    c.heal(A);
    assert_eq!(c.reconcile(A), Err(SbError::Refused(Refusal::NoAuthority)));
    assert_eq!(
        c.authorize_ground_truth(A),
        Err(Refusal::Superseded {
            witness_generation: 2,
            held_generation: 1
        })
    );
    // The in-flight effect stays UNKNOWN. A cannot finish it, and cannot re-send it.
    assert!(c.finish(A, 1).is_err());
    // The re-send is refused by the local lease, which lapsed while partitioned.
    assert_eq!(c.send(A, 1), Err(SbError::LocalLeaseExpired));
    assert_eq!(c.gates.old_commit_after_takeover, 0);
    assert_eq!(c.gates.resend_accepted, 0);
    assert_eq!(c.valid_authorities(), 1);
    assert_eq!(c.gates.dual_valid, 0);
}

#[test]
fn both_sides_partitioned_nobody_acts_and_heal_restores_a_single_owner() {
    let lease = 1;
    let mut c = elected_a(lease);
    c.partition(A);
    c.partition(B);
    assert_eq!(c.beat(A), Err(SbError::Unreachable));
    assert_eq!(c.claim(B, false), Err(SbError::Unreachable));
    advance_past_lease(&mut c, lease);
    // Nobody can see the witness, so nobody can take over. Local leases lapse.
    assert_eq!(c.claim(B, false), Err(SbError::Unreachable));
    assert_eq!(
        c.valid_authorities(),
        0,
        "a partitioned side must not authorize"
    );
    c.heal(B);
    assert_eq!(
        c.claim(B, false),
        Ok(()),
        "B can take over once healed and expired"
    );
    c.confirm(B).unwrap();
    c.heal(A);
    // A's local lease lapsed while partitioned, so it refuses before even asking the witness.
    assert_eq!(c.begin(A, 1), Err(SbError::LocalLeaseExpired));
    assert_eq!(c.valid_authorities(), 1);
    assert_eq!(c.gates.dual_valid, 0);
}

#[test]
fn forced_takeover_under_clock_skew_is_observable_as_a_residual_send() {
    // The honest limit: if A's local clock runs slow, A can still send after B's takeover.
    // The end-of-execution check still refuses the commit, so nothing is committed or
    // re-sent. The residual send is counted and reported, not hidden.
    let mut c = elected_a(1);
    c.begin(A, 1).unwrap();
    c.claim(B, true).unwrap();
    c.confirm(B).unwrap();
    // A is still locally live, so it can send with a stale token.
    c.send(A, 1).expect("the send window exists under skew");
    assert_eq!(c.gates.send_after_takeover, 1);
    assert!(c.finish(A, 1).is_err());
    assert_eq!(c.gates.old_commit_after_takeover, 0);
}

// ---------------------------------------------------------------------------
// Exhaustive interleavings. Every sequence is checked after every step.

#[derive(Clone, Copy, Debug)]
enum Op {
    Tick,
    Claim(u64, bool),
    Confirm(u64),
    Beat(u64),
    Partition(u64),
    Heal(u64),
    Begin(u64),
    Send(u64),
    Finish(u64),
    Reconcile(u64),
}

const FULL: [Op; 19] = [
    Op::Tick,
    Op::Claim(A, false),
    Op::Claim(B, false),
    Op::Confirm(A),
    Op::Confirm(B),
    Op::Beat(A),
    Op::Beat(B),
    Op::Partition(A),
    Op::Partition(B),
    Op::Heal(A),
    Op::Heal(B),
    Op::Begin(A),
    Op::Begin(B),
    Op::Send(A),
    Op::Send(B),
    Op::Finish(A),
    Op::Finish(B),
    Op::Reconcile(A),
    Op::Reconcile(B),
];

fn apply(c: &mut Cluster, op: Op) {
    // Effect id is fixed at 1 so that a retry or a second send hits the duplicate guards.
    match op {
        Op::Tick => c.tick(),
        Op::Claim(x, f) => drop(c.claim(x, f)),
        Op::Confirm(x) => drop(c.confirm(x)),
        Op::Beat(x) => drop(c.beat(x)),
        Op::Partition(x) => c.partition(x),
        Op::Heal(x) => c.heal(x),
        Op::Begin(x) => drop(c.begin(x, 1)),
        Op::Send(x) => drop(c.send(x, 1)),
        Op::Finish(x) => drop(c.finish(x, 1)),
        Op::Reconcile(x) => drop(c.reconcile(x)),
    }
    c.check_dual();
}

/// Run every sequence of length `len` over `alphabet`. Returns (sequences, gates summed).
fn enumerate(
    alphabet: &[Op],
    len: u32,
    lease: u64,
) -> (u64, northstar_os_core::split_brain::Gates) {
    let total = (alphabet.len() as u64).pow(len);
    let mut sum = northstar_os_core::split_brain::Gates::default();
    for code in 0..total {
        let mut c = Cluster::new(lease);
        // Both controllers start from one elected authority: A claims and confirms first.
        c.claim(A, false).unwrap();
        c.confirm(A).unwrap();
        let mut n = code;
        for _ in 0..len {
            apply(&mut c, alphabet[(n % alphabet.len() as u64) as usize]);
            n /= alphabet.len() as u64;
        }
        let g = c.gates;
        sum.dual_valid += g.dual_valid;
        sum.old_commit_after_takeover += g.old_commit_after_takeover;
        sum.resend_accepted += g.resend_accepted;
        sum.send_after_takeover += g.send_after_takeover;
        sum.commits += g.commits;
    }
    (total, sum)
}

#[test]
fn exhaustive_policy_mode_all_four_gates_hold_for_lease_one() {
    let (seqs, g) = enumerate(&FULL, 4, 1);
    assert_eq!(seqs, 19u64.pow(4));
    assert_eq!(g.dual_valid, 0, "dual valid authority");
    assert_eq!(
        g.old_commit_after_takeover, 0,
        "old controller commit after takeover"
    );
    assert_eq!(g.resend_accepted, 0, "auto-resend");
    assert_eq!(
        g.send_after_takeover, 0,
        "send after takeover under policy with exact ticks"
    );
    assert!(g.commits > 0, "enumeration never committed an effect");
}

#[test]
fn exhaustive_policy_mode_all_four_gates_hold_for_lease_two_longer_sequences() {
    // A smaller alphabet with more steps, so that lease expiry and takeover both occur often.
    let alphabet = [
        Op::Tick,
        Op::Claim(B, false),
        Op::Beat(A),
        Op::Partition(A),
        Op::Heal(A),
        Op::Begin(A),
        Op::Send(A),
        Op::Finish(A),
        Op::Finish(B),
        Op::Begin(B),
    ];
    let (seqs, g) = enumerate(&alphabet, 5, 2);
    assert_eq!(seqs, 10u64.pow(5));
    assert_eq!(g.dual_valid, 0, "dual valid authority");
    assert_eq!(
        g.old_commit_after_takeover, 0,
        "old controller commit after takeover"
    );
    assert_eq!(g.resend_accepted, 0, "auto-resend");
    assert_eq!(
        g.send_after_takeover, 0,
        "send after takeover under policy with exact ticks"
    );
    assert!(g.commits > 0);
}

#[test]
fn exhaustive_forced_mode_keeps_dual_authority_and_commits_at_zero() {
    // Forced takeovers model clock skew. Safety must still come from the CAS plus the
    // end-of-execution check. Residual sends after takeover are allowed here and reported.
    let alphabet = [
        Op::Tick,
        Op::Claim(B, true),
        Op::Begin(A),
        Op::Send(A),
        Op::Finish(A),
        Op::Finish(B),
        Op::Begin(B),
        Op::Send(B),
    ];
    let (seqs, g) = enumerate(&alphabet, 5, 1);
    assert_eq!(seqs, 8u64.pow(5));
    assert_eq!(g.dual_valid, 0, "dual valid authority under skew");
    assert_eq!(
        g.old_commit_after_takeover, 0,
        "old controller commit under skew"
    );
    assert_eq!(g.resend_accepted, 0, "auto-resend under skew");
    // Residual is reported, not asserted to be zero: this is the documented limit.
    eprintln!(
        "forced-mode residual send_after_takeover = {}",
        g.send_after_takeover
    );
}
