//! Fault-injection tests of the PreToolUse hook gate (task 24).
//!
//! Every fault case asserts the exact [`BlockReason`] and counts tool executions:
//! on BLOCK the tool must run zero times. The hook is a closure the test controls,
//! so each fault is injected on purpose. The timeout case uses a hook that never
//! answers, so its result does not depend on timing. The clock is a `ManualClock`
//! that the test moves by hand.

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};

use northstar_os_core::{
    hook_gate::{
        decode, guard, BlockReason, Decision, Evidence, EvidenceKind, HookGate, MalformedKind,
        Request, Verdict, VerdictDecision,
    },
    revocation::{Clock, ManualClock},
};

const SEED: [u8; 32] = [5; 32];
const MAX_AGE: u64 = 1_000;
const START: u64 = 10_000;
/// Long enough that a prompt hook never times out, even on a loaded machine. The
/// liveness bound is the only use of wall time, and no test depends on its value.
const TIMEOUT: Duration = Duration::from_secs(10);
const SHORT: Duration = Duration::from_millis(100);

/// Offsets into a canonical verdict: magic 6, digest 32, nonce 16, request_at 8,
/// verdict_at 8, decision 1, code 1, count 1, then 33 bytes per evidence entry.
const DECISION_AT: usize = 70;
const CODE_AT: usize = 71;
const COUNT_AT: usize = 72;
const FIRST_KIND_AT: usize = 73;

fn evidence() -> Evidence {
    Evidence::new()
        .with(EvidenceKind::Policy, [1; 32])
        .with(EvidenceKind::Scope, [2; 32])
        .with(EvidenceKind::Budget, [3; 32])
}

fn setup(timeout: Duration) -> (HookGate, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(START));
    let gate = HookGate::new(SEED, clock.clone(), MAX_AGE, timeout);
    (gate, clock)
}

/// A hook that answers with a complete, fresh ALLOW for the request it receives.
fn allow(clock: &Arc<ManualClock>) -> impl FnOnce(Request) -> Vec<u8> + Send + 'static {
    let c = clock.clone();
    move |r| Verdict::allow_for(&r, c.now_millis()).encode()
}

/// The bytes of a valid ALLOW for `request` at `now`, to be mutated by a test.
fn valid_for(request: &Request, now: u64) -> Vec<u8> {
    Verdict::allow_for(request, now).encode()
}

fn gated_allow(gate: &mut HookGate, clock: &Arc<ManualClock>) -> Decision {
    gate.check("shell", b"ls", &evidence(), allow(clock))
}

// ---------------------------------------------------------------------------
// The one ALLOW path: complete evidence and a matching, fresh verdict.
// ---------------------------------------------------------------------------

#[test]
fn complete_evidence_and_a_matching_fresh_verdict_allows_and_runs_the_tool() {
    let (mut gate, clock) = setup(TIMEOUT);
    let runs = AtomicUsize::new(0);
    let out = guard(
        &mut gate,
        "shell",
        b"ls",
        &evidence(),
        allow(&clock),
        |grant| {
            runs.fetch_add(1, Ordering::SeqCst);
            grant.tool().to_owned()
        },
    );
    assert_eq!(out, Ok("shell".to_owned()));
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[test]
fn each_request_gets_its_own_nonce_and_the_grant_names_its_tool() {
    let (mut gate, clock) = setup(TIMEOUT);
    let first = match gated_allow(&mut gate, &clock) {
        Decision::Allow(a) => a,
        other => panic!("expected ALLOW, got {other:?}"),
    };
    let second = match gate.check("fetch", b"x", &evidence(), allow(&clock)) {
        Decision::Allow(a) => a,
        other => panic!("expected ALLOW, got {other:?}"),
    };
    assert_eq!(first.tool(), "shell");
    assert_eq!(second.tool(), "fetch");
    assert_ne!(first.nonce(), second.nonce());
    assert_ne!(first.request_digest(), second.request_digest());
    assert_eq!(gate.consumed_count(), 2);
}

// ---------------------------------------------------------------------------
// Hook crash and timeout.
// ---------------------------------------------------------------------------

#[test]
fn a_panicking_hook_blocks_as_hook_panicked_and_the_tool_does_not_run() {
    let (mut gate, _clock) = setup(TIMEOUT);
    let runs = AtomicUsize::new(0);
    let out = guard(
        &mut gate,
        "shell",
        b"rm",
        &evidence(),
        |_| panic!("hook crashed"),
        |_| runs.fetch_add(1, Ordering::SeqCst),
    );
    assert_eq!(out, Err(BlockReason::HookPanicked));
    assert_eq!(runs.load(Ordering::SeqCst), 0);
}

#[test]
fn a_panic_does_not_poison_the_gate_and_the_next_fresh_request_is_allowed() {
    let (mut gate, clock) = setup(TIMEOUT);
    let _ = gate.check("shell", b"rm", &evidence(), |_| panic!("boom"));
    assert!(gated_allow(&mut gate, &clock).is_allow());
}

#[test]
fn a_hook_that_never_answers_times_out_and_blocks() {
    let (mut gate, _clock) = setup(SHORT);
    // The hook waits on a channel that is never fed. `keep` stays alive until the end
    // of the test, so the hook thread is blocked for the whole check, not disconnected.
    let (keep, wait) = mpsc::channel::<()>();
    let decision = gate.check("shell", b"hang", &evidence(), move |_| {
        let _ = wait.recv();
        Vec::new()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::HookTimedOut)
    ));
    drop(keep);
}

#[test]
fn a_hook_thread_that_cannot_be_started_blocks_and_the_hook_never_runs() {
    // An absurd stack size makes the OS refuse the thread. The hook must not run, and
    // the refusal must be a BLOCK, not an ALLOW.
    let (gate, clock) = setup(TIMEOUT);
    let mut gate = gate.with_thread_stack(usize::MAX / 2);
    let ran = Arc::new(AtomicUsize::new(0));
    let r2 = ran.clone();
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        r2.fetch_add(1, Ordering::SeqCst);
        Verdict::allow_for(&r, c.now_millis()).encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::HookUnavailable)
    ));
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the hook never ran");
}

// ---------------------------------------------------------------------------
// Empty, truncated and malformed verdicts.
// ---------------------------------------------------------------------------

#[test]
fn an_empty_verdict_blocks_as_empty() {
    let (mut gate, _clock) = setup(TIMEOUT);
    let decision = gate.check("shell", b"x", &evidence(), |_| Vec::new());
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::EmptyVerdict)
    ));
}

#[test]
fn every_truncation_of_a_valid_allow_is_refused_and_none_is_an_allow() {
    let (mut gate, clock) = setup(TIMEOUT);
    let full_len = valid_for(&fake_request(), START).len();
    assert_eq!(full_len, 172);
    for keep in 0..full_len {
        let c = clock.clone();
        let decision = gate.check("shell", b"ls", &evidence(), move |r| {
            valid_for(&r, c.now_millis())[..keep].to_vec()
        });
        let expected = if keep == 0 {
            BlockReason::EmptyVerdict
        } else {
            BlockReason::Malformed(MalformedKind::Truncated)
        };
        assert!(
            matches!(decision, Decision::Block(reason) if reason == expected),
            "prefix of {keep} bytes: {decision:?}"
        );
    }
}

/// A request used only to size a verdict. Its fields are never checked.
fn fake_request() -> Request {
    let ev = evidence();
    Request {
        tool: "shell".into(),
        args: b"ls".to_vec(),
        evidence: ev,
        nonce: [0; 16],
        issued_at: START,
        digest: [0; 32],
    }
}

#[test]
fn garbage_output_is_bad_magic() {
    let (mut gate, _clock) = setup(TIMEOUT);
    let decision = gate.check("shell", b"x", &evidence(), |_| {
        b"ALLOW: yes, go ahead, I promise".to_vec()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::Malformed(MalformedKind::BadMagic))
    ));
}

/// Check one mutation of a valid ALLOW. The mutated bytes must be refused with `kind`.
fn mutated_allow_is_malformed(
    mutate: impl FnOnce(&mut Vec<u8>) + Send + 'static,
    kind: MalformedKind,
) {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut bytes = valid_for(&r, c.now_millis());
        mutate(&mut bytes);
        bytes
    });
    assert!(
        matches!(decision, Decision::Block(BlockReason::Malformed(k)) if k == kind),
        "expected {kind:?}, got {decision:?}"
    );
}

#[test]
fn an_unknown_decision_byte_is_bad_decision() {
    mutated_allow_is_malformed(|b| b[DECISION_AT] = 9, MalformedKind::BadDecision);
}

#[test]
fn a_block_code_on_an_allow_is_refused() {
    mutated_allow_is_malformed(|b| b[CODE_AT] = 5, MalformedKind::BlockCodeOnAllow);
}

#[test]
fn trailing_bytes_after_a_valid_verdict_are_refused() {
    mutated_allow_is_malformed(|b| b.push(0), MalformedKind::TrailingBytes);
}

#[test]
fn a_count_above_the_number_of_evidence_kinds_is_refused() {
    mutated_allow_is_malformed(|b| b[COUNT_AT] = 4, MalformedKind::TooManyEvidence);
}

#[test]
fn an_unknown_evidence_kind_is_refused() {
    mutated_allow_is_malformed(|b| b[FIRST_KIND_AT] = 9, MalformedKind::UnknownEvidenceKind);
}

#[test]
fn a_duplicated_evidence_kind_is_refused() {
    // The second entry is re-labelled Policy, so Policy appears twice.
    mutated_allow_is_malformed(
        |b| b[FIRST_KIND_AT + 33] = 1,
        MalformedKind::DuplicateEvidence,
    );
}

#[test]
fn decode_accepts_exactly_the_canonical_shape() {
    let v = Verdict::allow_for(&fake_request(), START);
    let bytes = v.encode();
    assert_eq!(decode(&bytes), Ok(v));
    assert_eq!(
        decode(&bytes[..bytes.len() - 1]),
        Err(MalformedKind::Truncated)
    );
    let block = Verdict {
        decision: VerdictDecision::Block { code: 7 },
        evidence: Vec::new(),
        ..Verdict::allow_for(&fake_request(), START)
    };
    assert_eq!(
        decode(&block.encode()).map(|v| v.decision),
        Ok(VerdictDecision::Block { code: 7 })
    );
}

// ---------------------------------------------------------------------------
// Binding: the verdict must name this request, its nonce and its timestamps.
// ---------------------------------------------------------------------------

#[test]
fn a_verdict_for_a_different_request_digest_is_a_binding_mismatch() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut v = Verdict::allow_for(&r, c.now_millis());
        v.request_digest = [0xee; 32];
        v.encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::BindingMismatch)
    ));
}

#[test]
fn a_verdict_with_a_nonce_this_gate_never_issued_is_a_binding_mismatch() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut v = Verdict::allow_for(&r, c.now_millis());
        v.nonce = [0x42; 16];
        v.encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::BindingMismatch)
    ));
}

#[test]
fn a_verdict_echoing_the_wrong_request_time_is_a_binding_mismatch() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut v = Verdict::allow_for(&r, c.now_millis());
        v.request_at = r.issued_at + 5;
        v.encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::BindingMismatch)
    ));
}

#[test]
fn a_verdict_replayed_from_an_earlier_request_is_replayed() {
    let (mut gate, clock) = setup(TIMEOUT);
    let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
    let s = stored.clone();
    let c = clock.clone();
    let first = gate.check("shell", b"ls", &evidence(), move |r| {
        let bytes = Verdict::allow_for(&r, c.now_millis()).encode();
        *s.lock().unwrap() = bytes.clone();
        bytes
    });
    assert!(first.is_allow());

    // A new request. The hook returns the old, valid ALLOW.
    let replay = stored.lock().unwrap().clone();
    let runs = AtomicUsize::new(0);
    let out = guard(
        &mut gate,
        "shell",
        b"rm -rf /",
        &evidence(),
        move |_| replay,
        |_| runs.fetch_add(1, Ordering::SeqCst),
    );
    assert_eq!(out, Err(BlockReason::Replayed));
    assert_eq!(runs.load(Ordering::SeqCst), 0);
}

#[test]
fn a_block_consumes_its_nonce_so_its_verdict_cannot_be_replayed_later() {
    let (mut gate, clock) = setup(TIMEOUT);
    let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
    let s = stored.clone();
    let c = clock.clone();
    let first = gate.check("shell", b"x", &evidence(), move |r| {
        let bytes = Verdict {
            decision: VerdictDecision::Block { code: 3 },
            evidence: Vec::new(),
            ..Verdict::allow_for(&r, c.now_millis())
        }
        .encode();
        *s.lock().unwrap() = bytes.clone();
        bytes
    });
    assert!(matches!(
        first,
        Decision::Block(BlockReason::HookBlocked { code: 3 })
    ));
    let replay = stored.lock().unwrap().clone();
    let second = gate.check("shell", b"x", &evidence(), move |_| replay);
    assert!(matches!(second, Decision::Block(BlockReason::Replayed)));
}

// ---------------------------------------------------------------------------
// Freshness: stale verdicts, future verdicts, and the exact boundary.
// ---------------------------------------------------------------------------

#[test]
fn a_verdict_that_outlives_the_freshness_window_is_stale() {
    // The hook takes longer than the window, then answers with the request's own
    // issue time. By the time the gate judges it, the verdict is MAX_AGE + 1 old.
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        c.advance(MAX_AGE + 1);
        Verdict {
            verdict_at: r.issued_at,
            ..Verdict::allow_for(&r, c.now_millis())
        }
        .encode()
    });
    assert!(matches!(decision, Decision::Block(BlockReason::Stale)));
}

#[test]
fn a_verdict_exactly_at_the_freshness_limit_is_still_fresh() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        c.advance(MAX_AGE);
        Verdict {
            verdict_at: r.issued_at,
            ..Verdict::allow_for(&r, c.now_millis())
        }
        .encode()
    });
    assert!(decision.is_allow());
}

#[test]
fn a_verdict_older_than_its_own_request_is_stale() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        Verdict {
            verdict_at: r.issued_at - 1,
            ..Verdict::allow_for(&r, c.now_millis())
        }
        .encode()
    });
    assert!(matches!(decision, Decision::Block(BlockReason::Stale)));
}

#[test]
fn a_verdict_claiming_a_time_after_now_is_clock_skew() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        Verdict {
            verdict_at: c.now_millis() + 1,
            ..Verdict::allow_for(&r, c.now_millis())
        }
        .encode()
    });
    assert!(matches!(decision, Decision::Block(BlockReason::ClockSkew)));
}

#[test]
fn a_stale_verdict_replayed_with_a_fresh_request_is_still_refused() {
    // The hook keeps its old bytes. Even after the clock moves on, they are both
    // replayed (the nonce is consumed) and stale.
    let (mut gate, clock) = setup(TIMEOUT);
    let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
    let s = stored.clone();
    let c = clock.clone();
    assert!(gate
        .check("shell", b"ls", &evidence(), move |r| {
            let bytes = Verdict::allow_for(&r, c.now_millis()).encode();
            *s.lock().unwrap() = bytes.clone();
            bytes
        })
        .is_allow());
    clock.advance(MAX_AGE + 1);
    let old = stored.lock().unwrap().clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |_| old);
    assert!(matches!(decision, Decision::Block(BlockReason::Replayed)));
}

// ---------------------------------------------------------------------------
// Evidence: completeness on both sides, and the digests must match.
// ---------------------------------------------------------------------------

#[test]
fn partial_evidence_on_the_trusted_side_blocks_before_the_hook_runs() {
    let (mut gate, clock) = setup(TIMEOUT);
    let partial = Evidence::new()
        .with(EvidenceKind::Policy, [1; 32])
        .with(EvidenceKind::Scope, [2; 32]);
    let hook_runs = Arc::new(AtomicUsize::new(0));
    let h = hook_runs.clone();
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &partial, move |r| {
        h.fetch_add(1, Ordering::SeqCst);
        Verdict::allow_for(&r, c.now_millis()).encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::IncompleteEvidence)
    ));
    assert_eq!(hook_runs.load(Ordering::SeqCst), 0, "the hook must not run");
    assert_eq!(gate.consumed_count(), 0, "no request was issued");
}

#[test]
fn an_allow_that_carries_partial_evidence_is_refused() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut v = Verdict::allow_for(&r, c.now_millis());
        v.evidence.retain(|(k, _)| *k != EvidenceKind::Budget);
        v.encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::IncompleteVerdictEvidence)
    ));
}

#[test]
fn an_allow_with_a_wrong_evidence_digest_is_an_evidence_mismatch() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    let decision = gate.check("shell", b"ls", &evidence(), move |r| {
        let mut v = Verdict::allow_for(&r, c.now_millis());
        for (kind, digest) in v.evidence.iter_mut() {
            if *kind == EvidenceKind::Budget {
                *digest = [9; 32];
            }
        }
        v.encode()
    });
    assert!(matches!(
        decision,
        Decision::Block(BlockReason::EvidenceMismatch)
    ));
}

// ---------------------------------------------------------------------------
// The hook's own BLOCK, and the guarantee that no block runs the tool.
// ---------------------------------------------------------------------------

#[test]
fn a_hook_block_verdict_blocks_with_its_code_and_the_tool_does_not_run() {
    let (mut gate, clock) = setup(TIMEOUT);
    let runs = AtomicUsize::new(0);
    let c = clock.clone();
    let out = guard(
        &mut gate,
        "shell",
        b"rm",
        &evidence(),
        move |r| {
            Verdict {
                decision: VerdictDecision::Block { code: 7 },
                evidence: Vec::new(),
                ..Verdict::allow_for(&r, c.now_millis())
            }
            .encode()
        },
        |_| runs.fetch_add(1, Ordering::SeqCst),
    );
    assert_eq!(out, Err(BlockReason::HookBlocked { code: 7 }));
    assert_eq!(runs.load(Ordering::SeqCst), 0);
}

#[test]
fn every_failure_mode_blocks_and_none_runs_the_tool() {
    let (mut gate, clock) = setup(TIMEOUT);
    let c = clock.clone();
    type Hook = Box<dyn FnOnce(Request) -> Vec<u8> + Send>;
    let cases: Vec<(&str, BlockReason, Hook)> = vec![
        ("empty", BlockReason::EmptyVerdict, Box::new(|_| Vec::new())),
        (
            "garbage",
            // Two bytes: shorter than the magic, so the reader runs out first.
            BlockReason::Malformed(MalformedKind::Truncated),
            Box::new(|_| b"\x00\xff".to_vec()),
        ),
        ("wrong digest", BlockReason::BindingMismatch, {
            let c = c.clone();
            Box::new(move |r| {
                let mut v = Verdict::allow_for(&r, c.now_millis());
                v.request_digest = [1; 32];
                v.encode()
            })
        }),
        (
            "panic",
            BlockReason::HookPanicked,
            Box::new(|_| panic!("crash")),
        ),
    ];
    let runs = AtomicUsize::new(0);
    for (name, expected, hook) in cases {
        let out = guard(&mut gate, "shell", b"x", &evidence(), hook, |_| {
            runs.fetch_add(1, Ordering::SeqCst)
        });
        assert_eq!(out, Err(expected), "case {name}");
    }
    assert_eq!(runs.load(Ordering::SeqCst), 0, "no tool ran");
}

#[test]
fn the_gate_recovers_after_a_block_and_allows_a_fresh_request() {
    let (mut gate, clock) = setup(TIMEOUT);
    assert!(matches!(
        gate.check("shell", b"x", &evidence(), |_| Vec::new()),
        Decision::Block(BlockReason::EmptyVerdict)
    ));
    assert!(gated_allow(&mut gate, &clock).is_allow());
    assert_eq!(gate.consumed_count(), 2);
}

#[test]
fn two_gates_with_the_same_seed_issue_the_same_first_nonce() {
    let (mut a, clock_a) = setup(TIMEOUT);
    let (mut b, clock_b) = setup(TIMEOUT);
    let na = match gated_allow(&mut a, &clock_a) {
        Decision::Allow(g) => *g.nonce(),
        other => panic!("{other:?}"),
    };
    let nb = match gated_allow(&mut b, &clock_b) {
        Decision::Allow(g) => *g.nonce(),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        na, nb,
        "deterministic: the nonce depends only on the seed and counter"
    );
}
