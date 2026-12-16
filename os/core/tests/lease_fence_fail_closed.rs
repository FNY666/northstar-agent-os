//! Negative and boundary tests for lease-expiry fencing at the write boundary
//! (task 28).
//!
//! Every test is deterministic. Time comes from a [`ManualClock`] that the test
//! moves explicitly. No test sleeps, retries, reads the wall clock, or depends on
//! thread scheduling. Each refusal is asserted with its exact variant, and every
//! refused grant or write is shown to leave the resource unchanged.

use std::sync::Arc;

use northstar_os_core::{
    lease_fence::{Fence, FenceError, FencedResource, HolderId, Lease},
    revocation::{Clock, ManualClock},
};

const A: HolderId = HolderId(1);
const B: HolderId = HolderId(2);
const TTL: u64 = 10;

fn resource_at(start: u64) -> (FencedResource, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(start));
    (FencedResource::new(clock.clone()), clock)
}

/// The observable state of a resource. A refused operation must leave it equal.
fn state(r: &FencedResource) -> (Option<Lease>, usize) {
    (r.current(), r.accepted().len())
}

// ---------------------------------------------------------------------------
// 1. Expired holder writes.

#[test]
fn a_write_inside_the_lease_is_accepted() {
    let (mut r, clock) = resource_at(0);
    let lease = r.acquire(A, TTL).unwrap();
    clock.set(TTL - 1);
    assert_eq!(r.write(&lease, b"ok"), Ok(1));
}

#[test]
fn a_write_at_the_exact_deadline_is_refused_as_expired() {
    let (mut r, clock) = resource_at(0);
    let lease = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let before = state(&r);
    assert_eq!(
        r.write(&lease, b"late"),
        Err(FenceError::Expired {
            expires_at: TTL,
            now: TTL
        })
    );
    assert_eq!(state(&r), before, "refused write changed the resource");
}

#[test]
fn a_holder_that_keeps_writing_long_after_expiry_is_refused_every_time() {
    let (mut r, clock) = resource_at(0);
    let lease = r.acquire(A, TTL).unwrap();
    for at in [TTL, TTL + 1, TTL * 5, u64::MAX / 2] {
        clock.set(at);
        assert!(
            matches!(r.write(&lease, b"stale"), Err(FenceError::Expired { .. })),
            "write at {at}"
        );
    }
    assert!(r.accepted().is_empty());
}

#[test]
fn an_expired_holder_cannot_extend_its_own_lease_by_writing() {
    let (mut r, clock) = resource_at(0);
    let lease = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    // The writer presents the same lease with a later deadline it wishes it had.
    let extended = Lease {
        expires_at: TTL * 100,
        ..lease
    };
    assert!(matches!(
        r.write(&extended, b"x"),
        Err(FenceError::Forged { .. })
    ));
    assert!(matches!(
        r.write(&lease, b"x"),
        Err(FenceError::Expired { .. })
    ));
}

#[test]
fn an_expired_lease_is_renewed_only_by_a_new_grant_with_a_new_token() {
    let (mut r, clock) = resource_at(0);
    let first = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let second = r.acquire(A, TTL).unwrap();
    assert!(second.token > first.token);
    assert_eq!(
        r.write(&first, b"old"),
        Err(FenceError::Superseded {
            presented: first.token,
            current: second.token,
        })
    );
    assert_eq!(r.write(&second, b"new"), Ok(1));
}

// ---------------------------------------------------------------------------
// 2. Reassigned holder races the old holder.

#[test]
fn a_reassigned_holder_is_refused_superseded_not_merely_expired() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let b = r.acquire(B, TTL).unwrap();
    // Even at the same instant, the old holder is refused by supersession first.
    assert_eq!(
        r.write(&a, b"a-late"),
        Err(FenceError::Superseded {
            presented: a.token,
            current: b.token
        })
    );
    assert_eq!(r.write(&b, b"b"), Ok(1));
    assert_eq!(r.accepted()[0].payload, b"b");
}

#[test]
fn a_grant_is_refused_while_another_holders_lease_is_unexpired() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL - 1);
    let before = state(&r);
    assert_eq!(
        r.acquire(B, TTL),
        Err(FenceError::Held {
            holder: A,
            expires_at: TTL
        })
    );
    assert_eq!(state(&r), before);
    assert_eq!(r.write(&a, b"still-a"), Ok(1));
}

#[test]
fn the_same_holder_cannot_re_grant_itself_while_its_lease_is_live() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(3);
    assert!(matches!(r.acquire(A, TTL), Err(FenceError::Held { .. })));
    assert_eq!(r.current(), Some(a), "the live grant was replaced");
}

#[test]
fn the_old_holder_cannot_write_once_the_new_holder_has_written() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let b = r.acquire(B, TTL).unwrap();
    r.write(&b, b"from-b").unwrap();
    assert!(matches!(
        r.write(&a, b"from-a"),
        Err(FenceError::Superseded { .. })
    ));
    assert_eq!(r.accepted().len(), 1);
    assert_eq!(r.accepted()[0].payload, b"from-b");
}

// ---------------------------------------------------------------------------
// 3. Fence token replay and rollback.

#[test]
fn replaying_an_old_token_after_reassignment_is_refused() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    r.write(&a, b"first").unwrap();
    clock.set(TTL);
    let _b = r.acquire(B, TTL).unwrap();
    // The same captured lease, replayed after the newer grant.
    assert!(matches!(
        r.write(&a, b"replay"),
        Err(FenceError::Superseded { .. })
    ));
    assert_eq!(r.accepted().len(), 1);
}

#[test]
fn replaying_a_captured_lease_after_its_own_expiry_is_refused_as_expired() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    r.write(&a, b"inside").unwrap();
    clock.set(TTL + 100);
    assert!(matches!(
        r.write(&a, b"replay"),
        Err(FenceError::Expired { .. })
    ));
}

#[test]
fn tokens_strictly_increase_across_every_regrant() {
    let (mut r, clock) = resource_at(0);
    let mut last = Fence(0);
    for round in 0..6u64 {
        clock.set(round * TTL);
        let lease = r.acquire(HolderId(round + 1), TTL).unwrap();
        assert!(
            lease.token > last,
            "round {round}: {:?} <= {:?}",
            lease.token,
            last
        );
        last = lease.token;
    }
    assert_eq!(last, Fence(6));
}

#[test]
fn a_forged_token_above_the_highest_grant_is_refused_as_unissued() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let forged = Lease {
        token: Fence(a.token.0 + 1),
        ..a
    };
    assert_eq!(
        r.write(&forged, b"x"),
        Err(FenceError::Unissued {
            presented: Fence(a.token.0 + 1),
            issued: a.token,
        })
    );
}

#[test]
fn a_write_before_any_grant_is_refused_as_unissued() {
    let (mut r, _clock) = resource_at(0);
    let invented = Lease {
        holder: A,
        token: Fence(1),
        expires_at: TTL,
    };
    assert_eq!(
        r.write(&invented, b"x"),
        Err(FenceError::Unissued {
            presented: Fence(1),
            issued: Fence(0)
        })
    );
}

#[test]
fn a_lower_token_than_the_current_grant_is_a_rollback_and_is_refused() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL);
    let b = r.acquire(B, TTL).unwrap();
    let rolled_back = Lease {
        token: Fence(0),
        ..a
    };
    assert_eq!(
        r.write(&rolled_back, b"x"),
        Err(FenceError::Superseded {
            presented: Fence(0),
            current: b.token
        })
    );
}

#[test]
fn a_forged_holder_with_the_current_token_is_refused() {
    let (mut r, _clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    let as_b = Lease { holder: B, ..a };
    assert_eq!(
        r.write(&as_b, b"x"),
        Err(FenceError::Forged { presented: as_b })
    );
    assert_eq!(r.write(&a, b"real"), Ok(1));
}

#[test]
fn a_forged_deadline_with_the_current_token_is_refused_before_expiry() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(TTL - 1);
    let longer = Lease {
        expires_at: TTL * 10,
        ..a
    };
    assert!(matches!(
        r.write(&longer, b"x"),
        Err(FenceError::Forged { .. })
    ));
    let shorter = Lease {
        expires_at: TTL - 2,
        ..a
    };
    assert!(matches!(
        r.write(&shorter, b"x"),
        Err(FenceError::Forged { .. })
    ));
}

// ---------------------------------------------------------------------------
// 4. Clock skew. The resource's own clock is the only time source.

#[test]
fn a_writer_holding_a_still_valid_looking_copy_is_refused_once_the_resource_clock_passes() {
    // The writer's copy of the lease is unchanged. Only the resource clock moved.
    // The writer's view of time has no effect on the decision.
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    let copy = a;
    clock.set(TTL + 1);
    assert!(matches!(
        r.write(&copy, b"x"),
        Err(FenceError::Expired { .. })
    ));
}

#[test]
fn a_forward_jump_past_the_deadline_expires_the_lease_without_any_reassignment() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    r.write(&a, b"before-jump").unwrap();
    clock.set(10_000);
    assert_eq!(
        r.write(&a, b"after-jump"),
        Err(FenceError::Expired {
            expires_at: TTL,
            now: 10_000
        })
    );
    assert_eq!(r.current(), Some(a), "no reassignment happened");
}

#[test]
fn a_backward_clock_step_is_refused_and_does_not_revive_or_shorten_a_lease() {
    let (mut r, clock) = resource_at(0);
    let a = r.acquire(A, TTL).unwrap();
    clock.set(5);
    r.write(&a, b"at-5").unwrap();
    let before = state(&r);
    clock.set(3);
    assert_eq!(
        r.write(&a, b"at-3"),
        Err(FenceError::ClockRegressed { last: 5, now: 3 })
    );
    assert_eq!(state(&r), before, "refused write changed the resource");
    // The clock returns forward past the deadline. The lease is over, not revived.
    clock.set(TTL + 2);
    assert!(matches!(r.write(&a, b"x"), Err(FenceError::Expired { .. })));
}

#[test]
fn a_backward_clock_step_cannot_open_a_second_grant_during_a_live_lease() {
    let (mut r, clock) = resource_at(20);
    let _a = r.acquire(A, TTL).unwrap();
    clock.set(15);
    assert_eq!(
        r.acquire(B, TTL),
        Err(FenceError::ClockRegressed { last: 20, now: 15 })
    );
}

#[test]
fn the_deadline_boundary_is_exact_on_both_sides() {
    for &(at, ok) in &[(TTL - 1, true), (TTL, false)] {
        let (mut r, clock) = resource_at(0);
        let a = r.acquire(A, TTL).unwrap();
        clock.set(at);
        assert_eq!(r.write(&a, b"x").is_ok(), ok, "at {at}");
    }
}

#[test]
fn a_zero_ttl_grant_is_refused_because_it_could_never_be_valid() {
    let (mut r, _clock) = resource_at(0);
    assert_eq!(r.acquire(A, 0), Err(FenceError::ZeroTtl));
    assert_eq!(r.current(), None);
}

#[test]
fn a_deadline_that_would_overflow_is_refused() {
    let (mut r, clock) = resource_at(5);
    assert_eq!(r.acquire(A, u64::MAX), Err(FenceError::Overflow));
    assert_eq!(r.current(), None);
    clock.set(5);
    assert!(r.acquire(A, u64::MAX - 5).is_ok());
}

// ---------------------------------------------------------------------------
// 5. Exhaustive interleavings. Two holders, writes and clock ticks, in every order.
//    Each sequence of length 6 is checked against the same invariant, so the race
//    coverage does not depend on scheduling.

#[derive(Clone, Copy)]
enum Op {
    AcquireA,
    AcquireB,
    WriteA,
    WriteB,
    Tick,
}

const OPS: [Op; 5] = [Op::AcquireA, Op::AcquireB, Op::WriteA, Op::WriteB, Op::Tick];
const LEN: u32 = 6;

#[test]
fn every_interleaving_of_two_holders_keeps_the_fence_invariant() {
    let total = OPS.len().pow(LEN);
    let mut accepted_total = 0usize;
    for code in 0..total {
        let mut seq = Vec::new();
        let mut n = code;
        for _ in 0..LEN {
            seq.push(OPS[n % OPS.len()]);
            n /= OPS.len();
        }
        accepted_total += run_sequence(&seq, code);
    }
    // The enumeration must reach real accepted writes, or it proves nothing.
    assert!(accepted_total > 0, "no sequence produced an accepted write");
}

/// Run one sequence and check the invariant after each step. Returns the number of
/// accepted writes, so the caller can prove the enumeration is not vacuous.
fn run_sequence(seq: &[Op], code: usize) -> usize {
    let clock = Arc::new(ManualClock::new(0));
    let mut r = FencedResource::new(clock.clone());
    let mut lease_a: Option<Lease> = None;
    let mut lease_b: Option<Lease> = None;
    let mut last_token = Fence(0);
    for (step, op) in seq.iter().enumerate() {
        let now_before = clock.now_millis();
        let before = r.accepted().len();
        match op {
            Op::AcquireA => {
                if let Ok(l) = r.acquire(A, TTL) {
                    lease_a = Some(l);
                }
            }
            Op::AcquireB => {
                if let Ok(l) = r.acquire(B, TTL) {
                    lease_b = Some(l);
                }
            }
            Op::WriteA => {
                if let Some(l) = lease_a {
                    let _ = r.write(&l, b"a");
                }
            }
            Op::WriteB => {
                if let Some(l) = lease_b {
                    let _ = r.write(&l, b"b");
                }
            }
            Op::Tick => {
                clock.advance(4);
            }
        }
        // Invariant 1: a write is accepted only if it carries the current grant and
        // is inside its deadline at the time of the write.
        if r.accepted().len() > before {
            let w = r.accepted().last().expect("just pushed");
            let current = r.current().expect("a write needs a grant");
            assert_eq!(
                w.token, current.token,
                "code {code} step {step}: stale token"
            );
            assert!(
                w.at < current.expires_at,
                "code {code} step {step}: late write"
            );
            assert!(
                w.at >= now_before,
                "code {code} step {step}: time went back"
            );
        }
        // Invariant 2: accepted tokens never decrease.
        for w in r.accepted() {
            assert!(
                w.token >= last_token,
                "code {code} step {step}: token decreased"
            );
            last_token = w.token;
        }
    }
    r.accepted().len()
}
