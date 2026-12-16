//! Task 32: evidence anti-replay (OFFLINE MODEL, `MODEL_PASS`).
//!
//! Deterministic: no clock, no randomness, no sleep. The exhaustive part enumerates every
//! operation sequence over a fixed alphabet and checks each outcome against an independent
//! oracle kept in the test.

use std::collections::{BTreeMap, BTreeSet};

use northstar_os_core::evidence_binding::{
    key_for, sign_acceptance, sign_evidence, Acceptance, Binding, Context, Evidence, Refusal, Role,
    Verifier, MODEL_STATUS,
};

const MASTER: [u8; 32] = [0x32; 32];
const VERIFIER: u64 = 1;
const OTHER_VERIFIER: u64 = 2;
const PRODUCER: u64 = 10;
const ROGUE: u64 = 99;
const BASE_A: [u8; 32] = [0xA; 32];
const BASE_B: [u8; 32] = [0xB; 32];
const PAYLOAD: [u8; 32] = [0x55; 32];

fn ctx1() -> Context {
    Context {
        task_id: 1,
        attempt: 1,
        generation: 1,
        baseline: BASE_A,
        policy: 1,
    }
}

fn ctx2() -> Context {
    Context {
        task_id: 1,
        attempt: 2,
        generation: 2,
        baseline: BASE_B,
        policy: 2,
    }
}

fn verifier() -> Verifier {
    Verifier::new(VERIFIER, MASTER, &[PRODUCER], ctx1())
}

fn producer_key() -> [u8; 32] {
    key_for(&MASTER, PRODUCER, Role::Producer)
}

/// Producer signs honest evidence for a given binding.
fn honest(binding: Binding) -> Evidence {
    sign_evidence(&producer_key(), PRODUCER, binding, PAYLOAD)
}

fn binding(ctx: Context, verifier_id: u64, challenge: u64) -> Binding {
    Binding {
        context: ctx,
        verifier_id,
        challenge,
    }
}

#[test]
fn model_status_is_labelled_honestly() {
    assert_eq!(MODEL_STATUS, "MODEL_PASS");
}

#[test]
fn genuine_evidence_is_accepted_once_and_the_effect_runs_once() {
    let mut v = verifier();
    let b = v.issue(7).unwrap();
    let ev = honest(b);
    assert_eq!(v.deliver(&ev), Ok(7));
    // Duplicate delivery of the same evidence does not retrigger the effect.
    for _ in 0..3 {
        assert_eq!(v.deliver(&ev), Err(Refusal::Replay));
    }
    assert_eq!(v.effect_runs(7), 1);
    assert_eq!(v.max_effect_runs(), 1);
}

#[test]
fn old_evidence_cannot_verify_a_new_task() {
    let old = honest(binding(ctx1(), VERIFIER, 1));
    let new_task = Context {
        task_id: 2,
        ..ctx1()
    };
    let mut v = Verifier::new(VERIFIER, MASTER, &[PRODUCER], new_task);
    v.issue(1).unwrap();
    assert_eq!(v.deliver(&old), Err(Refusal::StaleContext));
    assert_eq!(v.max_effect_runs(), 0);
}

#[test]
fn old_baseline_evidence_cannot_verify_a_new_baseline() {
    let mut new_base = ctx1();
    new_base.baseline = BASE_B;
    let mut v = Verifier::new(VERIFIER, MASTER, &[PRODUCER], new_base);
    v.issue(1).unwrap();
    let old = honest(binding(ctx1(), VERIFIER, 1));
    assert_eq!(v.deliver(&old), Err(Refusal::StaleContext));
}

#[test]
fn old_receipt_cannot_restore_old_authority_after_a_generation_bump() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    v.deliver(&honest(b)).unwrap();
    let receipt = v.accept(1).unwrap();
    assert_eq!(
        v.restore(&receipt),
        Ok(1),
        "a current receipt restores authority"
    );

    v.rotate(ctx2()).unwrap();
    assert_eq!(
        v.restore(&receipt),
        Err(Refusal::StaleGeneration),
        "old receipt revived authority"
    );
}

#[test]
fn a_restore_is_allowed_once_per_generation() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    v.deliver(&honest(b)).unwrap();
    let receipt = v.accept(1).unwrap();
    assert_eq!(v.restore(&receipt), Ok(1));
    assert_eq!(v.restore(&receipt), Err(Refusal::AlreadyRestored));
}

#[test]
fn an_untrusted_producer_cannot_self_sign_final_acceptance() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    v.deliver(&honest(b)).unwrap();
    // The producer holds only its own key. It forges an acceptance with that key.
    let forged: Acceptance = sign_acceptance(&producer_key(), b);
    assert_eq!(v.restore(&forged), Err(Refusal::Forged));
    // Even with the right binding and a producer-chosen verdict, the MAC does not verify.
    let forged_other = sign_acceptance(&key_for(&MASTER, ROGUE, Role::Producer), b);
    assert_eq!(v.restore(&forged_other), Err(Refusal::Forged));
    // Acceptance requires the verifier's own consumed evidence. Nothing else restores.
    let genuine = v.accept(1).unwrap();
    assert_eq!(v.restore(&genuine), Ok(1));
}

#[test]
fn cross_generation_replay_is_rejected() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    let ev = honest(b);
    v.rotate(ctx2()).unwrap();
    v.issue(2).unwrap();
    assert_eq!(v.deliver(&ev), Err(Refusal::StaleGeneration));
    assert_eq!(v.max_effect_runs(), 0);
}

#[test]
fn cross_verifier_replay_is_rejected() {
    // Evidence bound to verifier 2 is genuinely signed, but verifier 1 must refuse it.
    let mut v = verifier();
    v.issue(1).unwrap();
    let foreign = honest(binding(ctx1(), OTHER_VERIFIER, 1));
    assert_eq!(v.deliver(&foreign), Err(Refusal::CrossVerifier));
    assert_eq!(v.max_effect_runs(), 0);
}

#[test]
fn tampered_binding_fields_are_rejected() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    let good = honest(b);
    let mut policy = good;
    policy.binding.context.policy += 1;
    let mut baseline = good;
    baseline.binding.context.baseline = BASE_B;
    let mut challenge = good;
    challenge.binding.challenge = 2;
    let mut attempt = good;
    attempt.binding.context.attempt += 1;
    let mut payload = good;
    payload.payload = [0; 32];
    let mut generation = good;
    generation.binding.context.generation += 1;
    let mut task = good;
    task.binding.context.task_id += 1;
    let mut verifier_id = good;
    verifier_id.binding.verifier_id = OTHER_VERIFIER;
    for (label, t) in [
        ("policy", policy),
        ("baseline", baseline),
        ("challenge", challenge),
        ("attempt", attempt),
        ("payload", payload),
        ("generation", generation),
        ("task", task),
        ("verifier", verifier_id),
    ] {
        assert_eq!(
            v.deliver(&t),
            Err(Refusal::Tampered),
            "{label} tamper accepted"
        );
    }
    assert_eq!(v.max_effect_runs(), 0, "a tampered item ran the effect");
    assert_eq!(
        v.deliver(&good),
        Ok(1),
        "the genuine evidence must still verify"
    );
}

#[test]
fn tampered_acceptance_binding_is_rejected() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    v.deliver(&honest(b)).unwrap();
    let genuine = v.accept(1).unwrap();
    let mut baseline = genuine;
    baseline.binding.context.baseline = BASE_B;
    let mut generation = genuine;
    generation.binding.context.generation = 2;
    let mut challenge = genuine;
    challenge.binding.challenge = 9;
    for (label, a) in [
        ("baseline", baseline),
        ("generation", generation),
        ("challenge", challenge),
    ] {
        assert_eq!(
            v.restore(&a),
            Err(Refusal::Forged),
            "{label} tamper restored authority"
        );
    }
    assert_eq!(
        v.restore(&genuine),
        Ok(1),
        "genuine acceptance must still restore"
    );
}

#[test]
fn an_unknown_signer_is_rejected() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    let rogue = sign_evidence(&key_for(&MASTER, ROGUE, Role::Producer), ROGUE, b, PAYLOAD);
    assert_eq!(v.deliver(&rogue), Err(Refusal::UnknownSigner));
}

#[test]
fn evidence_signed_with_the_verifier_key_is_not_producer_evidence() {
    let mut v = verifier();
    let b = v.issue(1).unwrap();
    let verifier_key = key_for(&MASTER, VERIFIER, Role::Verifier);
    let wrong = sign_evidence(&verifier_key, PRODUCER, b, PAYLOAD);
    assert_eq!(v.deliver(&wrong), Err(Refusal::Tampered));
}

#[test]
fn evidence_without_an_issued_challenge_is_rejected() {
    let mut v = verifier();
    let ev = honest(binding(ctx1(), VERIFIER, 5));
    assert_eq!(v.deliver(&ev), Err(Refusal::NotIssued));
}

#[test]
fn challenges_are_never_reused() {
    let mut v = verifier();
    v.issue(1).unwrap();
    assert_eq!(v.issue(1), Err(Refusal::ChallengeReused));
    v.rotate(ctx2()).unwrap();
    assert_eq!(
        v.issue(1),
        Err(Refusal::ChallengeReused),
        "reuse across generations"
    );
}

#[test]
fn rotation_must_move_forward() {
    let mut v = verifier();
    v.rotate(ctx2()).unwrap();
    assert_eq!(v.rotate(ctx1()), Err(Refusal::RollbackRefused));
    assert_eq!(
        v.rotate(ctx2()),
        Err(Refusal::RollbackRefused),
        "same generation"
    );
}

#[test]
fn acceptance_requires_a_consumed_challenge() {
    let mut v = verifier();
    v.issue(1).unwrap();
    assert_eq!(v.accept(1), Err(Refusal::NotConsumed));
}

// ---------------------------------------------------------------------------
// Exhaustive interleavings with an independent oracle.

#[derive(Clone, Copy, Debug)]
enum Op {
    Rotate,
    Issue(u64),
    Deliver(usize),
    Accept(u64),
    Restore(u64),
    ForgeAccept(u64),
}

/// Pre-built evidence items. Each has a truth value the oracle can read directly.
#[derive(Clone, Copy)]
struct Item {
    ev: Evidence,
    /// Is this an honest form at all (genuine key, our verifier, our baseline)?
    honest_form: bool,
    /// The generation and challenge the item claims.
    cur: u64,
    challenge: u64,
}

fn items() -> Vec<Item> {
    let g1 = honest(binding(ctx1(), VERIFIER, 1));
    let g2 = honest(binding(ctx2(), VERIFIER, 2));
    let mut tamper = g1;
    tamper.binding.context.policy = 9;
    let foreign = honest(binding(ctx1(), OTHER_VERIFIER, 1));
    let old_base = honest(binding(
        Context {
            baseline: BASE_A,
            ..ctx2()
        },
        VERIFIER,
        2,
    ));
    let rogue = sign_evidence(
        &key_for(&MASTER, ROGUE, Role::Producer),
        ROGUE,
        binding(ctx1(), VERIFIER, 1),
        PAYLOAD,
    );
    vec![
        Item {
            ev: g1,
            honest_form: true,
            cur: 1,
            challenge: 1,
        },
        Item {
            ev: g2,
            honest_form: true,
            cur: 2,
            challenge: 2,
        },
        Item {
            ev: tamper,
            honest_form: false,
            cur: 1,
            challenge: 1,
        },
        Item {
            ev: foreign,
            honest_form: false,
            cur: 1,
            challenge: 1,
        },
        Item {
            ev: old_base,
            honest_form: false,
            cur: 2,
            challenge: 2,
        },
        Item {
            ev: rogue,
            honest_form: false,
            cur: 1,
            challenge: 1,
        },
    ]
}

const ALPHABET: [Op; 14] = [
    Op::Rotate,
    Op::Issue(1),
    Op::Issue(2),
    Op::Deliver(0),
    Op::Deliver(1),
    Op::Deliver(2),
    Op::Deliver(3),
    Op::Deliver(4),
    Op::Deliver(5),
    Op::Accept(1),
    Op::Accept(2),
    Op::Restore(1),
    Op::Restore(2),
    Op::ForgeAccept(1),
];

#[derive(Default, Debug, Clone, Copy)]
struct Gates {
    replay_accepted: u32,
    self_signed_accepted: u32,
    duplicate_effects: u32,
    genuine_accepts: u32,
    sequences: u64,
}

/// Run one sequence against a fresh verifier and an oracle.
fn run(seq: &[Op], items: &[Item], g: &mut Gates) {
    let mut v = verifier();
    // Oracle state: only what the protocol says must be true, tracked independently.
    let mut cur = 1u64;
    let mut issued_now: BTreeMap<u64, u64> = BTreeMap::new();
    let mut ever: BTreeSet<u64> = Default::default();
    let mut consumed: BTreeSet<u64> = Default::default();
    let mut restored: BTreeSet<u64> = Default::default();
    let mut receipts: BTreeMap<u64, (u64, Acceptance)> = BTreeMap::new();

    for op in seq {
        match *op {
            Op::Rotate => {
                if cur == 1 {
                    v.rotate(ctx2()).unwrap();
                    cur = 2;
                    issued_now.clear();
                } else {
                    let _ = v.rotate(ctx2());
                }
            }
            Op::Issue(k) => {
                let oracle_ok = !ever.contains(&k);
                let got = v.issue(k).is_ok();
                assert_eq!(got, oracle_ok, "issue disagreed with oracle for {k}");
                if oracle_ok {
                    ever.insert(k);
                    issued_now.insert(k, cur);
                }
            }
            Op::Deliver(i) => {
                let item = items[i];
                // Oracle: valid iff honest form, issued at the current generation, unconsumed.
                let valid = item.honest_form
                    && issued_now.get(&item.challenge) == Some(&item.cur)
                    && item.cur == cur
                    && !consumed.contains(&item.challenge);
                let got = v.deliver(&item.ev);
                if got.is_ok() {
                    if !valid {
                        g.replay_accepted += 1;
                    } else {
                        g.genuine_accepts += 1;
                    }
                    consumed.insert(item.challenge);
                }
            }
            Op::Accept(k) => {
                let ok = consumed.contains(&k) && issued_now.contains_key(&k);
                if let Ok(acc) = v.accept(k) {
                    if !ok {
                        g.replay_accepted += 1;
                    }
                    receipts.insert(k, (cur, acc));
                }
            }
            Op::Restore(k) => {
                if let Some((rgen, acc)) = receipts.get(&k).copied() {
                    let valid = rgen == cur && !restored.contains(&cur);
                    if v.restore(&acc).is_ok() {
                        if !valid {
                            g.replay_accepted += 1;
                        }
                        restored.insert(cur);
                    }
                }
            }
            Op::ForgeAccept(k) => {
                // The producer forges an acceptance with its own key. It must never verify.
                let binding = Binding {
                    context: if cur == 1 { ctx1() } else { ctx2() },
                    verifier_id: VERIFIER,
                    challenge: k,
                };
                let forged = sign_acceptance(&producer_key(), binding);
                if v.restore(&forged).is_ok() {
                    g.self_signed_accepted += 1;
                }
            }
        }
    }
    g.duplicate_effects += (v.max_effect_runs() > 1) as u32;
    g.sequences += 1;
}

fn enumerate(len: u32) -> Gates {
    let its = items();
    let mut g = Gates::default();
    let total = (ALPHABET.len() as u64).pow(len);
    for code in 0..total {
        let mut seq = Vec::with_capacity(len as usize);
        let mut n = code;
        for _ in 0..len {
            seq.push(ALPHABET[(n % ALPHABET.len() as u64) as usize]);
            n /= ALPHABET.len() as u64;
        }
        run(&seq, &its, &mut g);
    }
    g
}

#[test]
fn exhaustive_interleavings_accept_no_replay_and_no_self_signed_acceptance() {
    let g = enumerate(5);
    assert_eq!(g.sequences, 14u64.pow(5));
    assert_eq!(g.replay_accepted, 0, "replay accepted");
    assert_eq!(g.self_signed_accepted, 0, "self-signed acceptance");
    assert_eq!(g.duplicate_effects, 0, "effect ran twice for one challenge");
    assert!(
        g.genuine_accepts > 0,
        "enumeration never accepted genuine evidence"
    );
}
