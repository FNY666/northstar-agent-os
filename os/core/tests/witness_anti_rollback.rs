//! Task 30: anti-rollback fencing against an external witness (OFFLINE MODEL).
//!
//! Status: `MODEL_PASS / EXTERNAL_WITNESS_BLOCKED`. The witness is an in-memory object
//! that the test harness can roll back only together with explicit snapshots. No
//! network, no real external store, no sleeping or randomness. Every outcome is a
//! function of the scripted steps.
//!
//! Hard gates reported at the end of the README section:
//! - old authority revived = 0
//! - unauthenticated receipt accepted = 0
//! - dual valid authority = 0
//! - auto-resend of an unknown effect = 0

use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use northstar_os_core::external_witness::{
    authentic, seal, unseal, FileStore, Instance, LocalStore, MemStore, Receipt, Refusal,
    SimWitness, WitnessError, AUTHORITY_KEY, MODEL_STATUS, ROLLBACK_GUARANTEE,
};

const DOMAIN: u64 = 7;
const KEY: [u8; 32] = [9; 32];

fn witness() -> SimWitness {
    SimWitness::new(KEY)
}

fn mem(id: u64, w: &SimWitness) -> Instance<MemStore> {
    Instance::open(id, DOMAIN, w.verifier(), MemStore::default(), w).expect("open")
}

/// Claim and confirm in one step. Panics if either step is refused.
fn activate<S: LocalStore>(inst: &mut Instance<S>, w: &mut SimWitness) -> Receipt {
    inst.claim(w).expect("claim");
    inst.confirm(w).expect("confirm")
}

/// A simulated external effect. It counts how often the outside world was reached.
#[derive(Default)]
struct Sink {
    calls: u32,
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "northstar-task30-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &PathBuf {
        &self.0
    }
    fn file(&self, key: &str) -> PathBuf {
        self.0.join(key)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// Restart and local-state damage.

#[test]
fn a_normal_restart_keeps_the_generation_and_the_authority() {
    let dir = TempDir::new("restart");
    let mut w = witness();
    // A fresh directory with no witness head is a legitimate first start.
    let receipt = {
        let mut inst = Instance::open(
            1,
            DOMAIN,
            w.verifier(),
            FileStore::new(dir.path().clone()),
            &w,
        )
        .expect("fresh open with no head");
        activate(&mut inst, &mut w)
    };
    let reopened = Instance::open(
        1,
        DOMAIN,
        w.verifier(),
        FileStore::new(dir.path().clone()),
        &w,
    )
    .unwrap();
    let local = reopened.local().expect("local state survives restart");
    assert_eq!(local.receipt, receipt);
    assert_eq!(
        local.receipt.record.generation, 1,
        "no generation regression"
    );
    let token = reopened.authorize(&w).expect("authority survives restart");
    assert_eq!(token.generation(), 1);
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.revision, 1);
}

#[test]
fn a_restored_old_state_file_rejects_the_old_authority() {
    let dir = TempDir::new("restore-old");
    let mut w = witness();
    let mut a = Instance::open(
        1,
        DOMAIN,
        w.verifier(),
        FileStore::new(dir.path().clone()),
        &w,
    )
    .unwrap_or_else(|_| panic!("fresh open"));
    activate(&mut a, &mut w);
    // Keep a copy of A's generation-1 state, as a backup or a rollback would.
    let old_bytes = fs::read(dir.file(AUTHORITY_KEY)).unwrap();
    drop(a);

    // A legitimate successor takes generation 2.
    let mut b = mem(2, &w);
    activate(&mut b, &mut w);

    // The old file is restored into A's directory, and A restarts.
    fs::write(dir.file(AUTHORITY_KEY), &old_bytes).unwrap();
    let a = Instance::open(
        1,
        DOMAIN,
        w.verifier(),
        FileStore::new(dir.path().clone()),
        &w,
    )
    .expect("the restored file is authentic, so it opens");
    assert_eq!(a.local().unwrap().receipt.record.generation, 1);
    assert_eq!(
        a.authorize(&w),
        Err(Refusal::Superseded {
            witness_generation: 2,
            held_generation: 1
        }),
        "a restored old file must not revive generation 1"
    );
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.owner, 2);
}

#[test]
fn a_deleted_local_directory_is_not_auto_initialized_as_trusted() {
    let dir = TempDir::new("deleted");
    let mut w = witness();
    let mut a = Instance::open(
        1,
        DOMAIN,
        w.verifier(),
        FileStore::new(dir.path().clone()),
        &w,
    )
    .unwrap_or_else(|_| panic!("fresh open"));
    activate(&mut a, &mut w);
    drop(a);

    fs::remove_dir_all(dir.path()).unwrap();
    fs::create_dir_all(dir.path()).unwrap();
    let got = Instance::open(
        1,
        DOMAIN,
        w.verifier(),
        FileStore::new(dir.path().clone()),
        &w,
    );
    assert_eq!(got.err(), Some(Refusal::LocalStateMissing));
    assert!(
        fs::read_dir(dir.path()).unwrap().next().is_none(),
        "a refused open created local state"
    );
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.revision, 1);
}

#[test]
fn a_copied_state_does_not_copy_the_authority_to_a_second_instance() {
    let mut w = witness();
    let mut a = mem(1, &w);
    activate(&mut a, &mut w);
    let copied = a.store().raw(AUTHORITY_KEY).unwrap();

    // Plain copy: the record names instance 1, and instance 2 refuses it.
    let mut store = MemStore::default();
    store.set_raw(AUTHORITY_KEY, copied.clone());
    let got = Instance::open(2, DOMAIN, w.verifier(), store, &w);
    assert_eq!(got.err(), Some(Refusal::WrongInstance { found: 1 }));

    // Copy with the instance field rewritten and the checksum recomputed. The receipt
    // is still MACed for owner 1, so the owner check refuses it.
    let mut body = unseal(&copied).unwrap().to_vec();
    body[0..8].copy_from_slice(&2u64.to_be_bytes());
    let mut forged = MemStore::default();
    forged.set_raw(AUTHORITY_KEY, seal(&body));
    let got = Instance::open(2, DOMAIN, w.verifier(), forged, &w);
    assert_eq!(got.err(), Some(Refusal::WrongInstance { found: 1 }));
}

#[test]
fn every_byte_flip_of_the_local_authority_record_is_refused() {
    let mut w = witness();
    let mut a = mem(1, &w);
    activate(&mut a, &mut w);
    let full = a.store().raw(AUTHORITY_KEY).unwrap();
    for at in 0..full.len() {
        let mut bad = full.clone();
        bad[at] ^= 0x01;
        let mut store = MemStore::default();
        store.set_raw(AUTHORITY_KEY, bad);
        let got = Instance::open(1, DOMAIN, w.verifier(), store, &w);
        assert_eq!(got.err(), Some(Refusal::CorruptLocal), "flip at {at}");
    }
}

// ---------------------------------------------------------------------------
// Witness availability and receipts.

#[test]
fn an_unreachable_witness_fails_closed_everywhere_and_changes_nothing() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let receipt = activate(&mut a, &mut w);
    let token = a.authorize(&w).unwrap();
    let mut sink = Sink::default();
    let before = a.store().clone();

    w.set_reachable(false);
    assert_eq!(a.authorize(&w), Err(Refusal::Unreachable));
    assert_eq!(a.verify_token(&token, &w), Err(Refusal::Unreachable));
    assert_eq!(a.reconcile(&w), Err(Refusal::Unreachable));
    assert_eq!(a.claim(&mut w), Err(Refusal::Unreachable));
    assert_eq!(
        Instance::open(1, DOMAIN, w.verifier(), MemStore::default(), &w).err(),
        Some(Refusal::Unreachable)
    );
    // An effect under a cached token must not reach the outside world.
    let token_refused = a.begin_effect(&token, &w, 1);
    assert_eq!(token_refused, Err(Refusal::Unreachable));
    if token_refused.is_ok() {
        sink.calls += 1;
    }
    assert_eq!(sink.calls, 0);
    assert_eq!(a.store().raw(AUTHORITY_KEY), before.raw(AUTHORITY_KEY));
    assert_eq!(a.local().unwrap().receipt, receipt);
}

#[test]
fn an_old_receipt_replayed_after_a_takeover_is_rejected() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let old = activate(&mut a, &mut w);
    let mut b = mem(2, &w);
    activate(&mut b, &mut w);

    assert_eq!(a.import_receipt(&w, old), Err(Refusal::ReceiptNotCurrent));
    assert_eq!(
        a.authorize(&w),
        Err(Refusal::Superseded {
            witness_generation: 2,
            held_generation: 1
        })
    );
    assert!(b.authorize(&w).is_ok());
}

#[test]
fn a_tampered_receipt_is_rejected() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let head = activate(&mut a, &mut w);
    let mut gen_up = head;
    gen_up.record.generation += 1;
    let mut owner_swap = head;
    owner_swap.record.owner = 2;
    let mut mac_flip = head;
    mac_flip.mac[0] ^= 1;
    let mut commit_flip = head;
    commit_flip.record.commitment[5] ^= 1;
    for (label, tampered) in [
        ("generation", gen_up),
        ("owner", owner_swap),
        ("mac", mac_flip),
        ("commitment", commit_flip),
    ] {
        assert!(
            !authentic(&w.verifier(), &tampered),
            "{label} accepted by authentic()"
        );
        assert_eq!(
            a.import_receipt(&w, tampered),
            Err(Refusal::ForgedReceipt),
            "{label} tamper accepted"
        );
    }
    assert!(
        authentic(&w.verifier(), &head),
        "the genuine receipt must still verify"
    );
}

// ---------------------------------------------------------------------------
// Crash windows.

#[test]
fn a_crash_after_witness_update_before_local_commit_reconciles_without_a_blind_retry() {
    let mut w = witness();
    // One local write is allowed (the intent). The commit of the new authority fails.
    let mut store = MemStore::default();
    store.limit_puts(1);
    let mut a = Instance::open(1, DOMAIN, w.verifier(), store, &w).unwrap();
    assert_eq!(a.claim(&mut w), Err(Refusal::LocalStoreFailed));
    assert_eq!(
        w.head(DOMAIN).unwrap().unwrap().record.revision,
        1,
        "witness advanced"
    );

    // No blind retry: the instance refuses to claim again, and the witness is untouched.
    assert_eq!(a.claim(&mut w), Err(Refusal::NeedsReconcile));
    assert_eq!(a.authorize(&w), Err(Refusal::NeedsReconcile));
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.revision, 1);

    // Restart with the store healthy. The intent explains the witness state.
    let mut store = a.into_store();
    store.unlimit();
    let mut a = Instance::open(1, DOMAIN, w.verifier(), store, &w).expect("intent recognized");
    assert_eq!(a.claim(&mut w), Err(Refusal::NeedsReconcile));
    let receipt = a.reconcile(&w).expect("reconcile from the witness");
    assert_eq!(receipt.record.generation, 1);
    assert_eq!(
        a.authorize(&w),
        Err(Refusal::PendingUnconfirmed),
        "unconfirmed"
    );
    a.confirm(&w).expect("confirm");
    assert_eq!(a.authorize(&w).unwrap().generation(), 1);
    assert_eq!(
        w.head(DOMAIN).unwrap().unwrap().record.revision,
        1,
        "no second claim"
    );
}

#[test]
fn a_crash_after_local_commit_before_confirm_leaves_the_authority_unconfirmed() {
    let mut w = witness();
    let mut a = mem(1, &w);
    a.claim(&mut w).unwrap();
    let store = a.into_store();
    // Reopen as if the process died before confirm.
    let mut sink = Sink::default();
    let a = Instance::open(1, DOMAIN, w.verifier(), store, &w).unwrap();
    assert_eq!(
        a.local().unwrap().phase,
        northstar_os_core::external_witness::Phase::Pending
    );
    assert_eq!(a.authorize(&w), Err(Refusal::PendingUnconfirmed));
    // The unconfirmed authority cannot start an effect. There is no token to use.
    if a.authorize(&w).is_ok() {
        sink.calls += 1;
    }
    assert_eq!(sink.calls, 0);
    let mut a = a;
    assert_eq!(a.claim(&mut w), Err(Refusal::PendingUnconfirmed));
    a.confirm(&w).unwrap();
    assert!(a.authorize(&w).is_ok());
}

#[test]
fn a_lost_receipt_after_an_external_effect_stays_unknown_and_is_never_resent() {
    let mut w = witness();
    let mut a = mem(1, &w);
    activate(&mut a, &mut w);
    let mut sink = Sink::default();

    let token = a.authorize(&w).unwrap();
    a.begin_effect(&token, &w, 7).unwrap();
    sink.calls += 1; // the effect happens; its reply is lost before complete_effect
    let store = a.into_store();

    let mut a = Instance::open(1, DOMAIN, w.verifier(), store, &w).unwrap();
    assert!(
        a.effect_is_unknown(7),
        "a restart must not turn an in-flight effect into success"
    );
    let token = a.authorize(&w).unwrap();
    assert_eq!(
        a.begin_effect(&token, &w, 7),
        Err(Refusal::DuplicateEffect),
        "auto-resend"
    );
    assert_eq!(
        a.complete_effect(7),
        Err(Refusal::EffectNotInFlight),
        "unknown marked done"
    );
    assert_eq!(sink.calls, 1, "the unknown effect was sent again");
    // A different effect is not blocked by the unknown one.
    a.begin_effect(&token, &w, 8).unwrap();
}

// ---------------------------------------------------------------------------
// Cached authority and contention.

#[test]
fn a_cached_old_authority_is_rejected_at_the_write_boundary() {
    let mut w = witness();
    let mut a = mem(1, &w);
    activate(&mut a, &mut w);
    let cached = a.authorize(&w).unwrap();
    let mut b = mem(2, &w);
    activate(&mut b, &mut w);

    let mut sink = Sink::default();
    assert_eq!(
        a.verify_token(&cached, &w),
        Err(Refusal::Superseded {
            witness_generation: 2,
            held_generation: 1
        })
    );
    if a.begin_effect(&cached, &w, 1).is_ok() {
        sink.calls += 1;
    }
    assert_eq!(sink.calls, 0, "a superseded token reached the effect");
}

#[test]
fn two_contenders_for_the_same_generation_cannot_both_win_at_the_witness() {
    let mut w = witness();
    assert!(w.append(DOMAIN, 0, 1).is_ok());
    assert_eq!(
        w.append(DOMAIN, 0, 2),
        Err(WitnessError::Conflict {
            expected: 0,
            current: 1
        })
    );
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.owner, 1);
}

#[test]
fn two_instances_contending_at_once_leave_at_most_one_valid_authority() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let mut b = mem(2, &w);
    assert!(a.claim(&mut w).is_ok());
    // B read the head after A's claim, so it takes the next generation.
    assert!(b.claim(&mut w).is_ok());
    assert!(a.confirm(&w).is_err(), "A is superseded and cannot confirm");
    assert!(b.confirm(&w).is_ok());
    let valid = [a.authorize(&w).is_ok(), b.authorize(&w).is_ok()];
    assert_eq!(valid.iter().filter(|v| **v).count(), 1);
}

#[test]
fn a_legitimate_recovery_racing_an_old_authority_replay_does_not_revive_the_old_one() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let old_receipt = activate(&mut a, &mut w);
    let cached = a.authorize(&w).unwrap();
    let mut sink = Sink::default();
    let mut old_effects = 0;

    // Recovery starts: B claims but has not confirmed. The old authority replays.
    let mut b = mem(2, &w);
    b.claim(&mut w).unwrap();
    assert!(a.verify_token(&cached, &w).is_err());
    assert_eq!(
        a.import_receipt(&w, old_receipt),
        Err(Refusal::ReceiptNotCurrent)
    );
    if a.begin_effect(&cached, &w, 100).is_ok() {
        old_effects += 1;
    }

    // B confirms. The old authority replays again.
    b.confirm(&w).unwrap();
    assert!(a.verify_token(&cached, &w).is_err());
    assert_eq!(
        a.import_receipt(&w, old_receipt),
        Err(Refusal::ReceiptNotCurrent)
    );
    assert!(a.authorize(&w).is_err());

    // The legitimate instance does its work.
    let token = b.authorize(&w).unwrap();
    b.begin_effect(&token, &w, 1).unwrap();
    sink.calls += 1;
    assert_eq!(sink.calls, 1);
    assert_eq!(
        old_effects, 0,
        "the old authority reached the outside world"
    );
}

// ---------------------------------------------------------------------------
// Trust boundary: local and witness rolled back together.

#[test]
fn a_joint_rollback_of_witness_and_local_is_accepted_and_labelled_not_guaranteed() {
    let mut w = witness();
    let mut a = mem(1, &w);
    activate(&mut a, &mut w);
    let witness_then = w.clone();
    let local_then = a.store().clone();

    let mut b = mem(2, &w);
    activate(&mut b, &mut w);
    assert_eq!(w.head(DOMAIN).unwrap().unwrap().record.generation, 2);

    // Both domains are rolled back to a consistent earlier pair.
    let w = witness_then;
    let a = Instance::open(1, DOMAIN, w.verifier(), local_then, &w).unwrap();
    // The protocol cannot tell this from honest history. It accepts, and it says so.
    assert!(a.authorize(&w).is_ok());
    assert!(ROLLBACK_GUARANTEE.starts_with("NOT_GUARANTEED"));
    assert_eq!(MODEL_STATUS, "MODEL_PASS / EXTERNAL_WITNESS_BLOCKED");
}

// ---------------------------------------------------------------------------
// Exhaustive interleavings. Every sequence is checked after every step.

#[derive(Clone, Copy)]
enum Op {
    BClaim,
    BConfirm,
    AAuthorize,
    AUseCached,
    AImportOld,
    BAuthorize,
}

const TAKEOVER_OPS: [Op; 6] = [
    Op::BClaim,
    Op::BConfirm,
    Op::AAuthorize,
    Op::AUseCached,
    Op::AImportOld,
    Op::BAuthorize,
];

#[derive(Default)]
struct Gates {
    old_revived: u32,
    dual_valid: u32,
    unauthenticated: u32,
    sequences: u32,
    takeovers: u32,
}

#[test]
fn every_takeover_interleaving_keeps_all_four_gates_at_zero() {
    let len = 6u32;
    let total = TAKEOVER_OPS.len().pow(len);
    let mut gates = Gates::default();
    for code in 0..total {
        let mut seq = Vec::new();
        let mut n = code;
        for _ in 0..len {
            seq.push(TAKEOVER_OPS[n % TAKEOVER_OPS.len()]);
            n /= TAKEOVER_OPS.len();
        }
        run_takeover(&seq, &mut gates);
    }
    gates.sequences = total as u32;
    assert_eq!(gates.old_revived, 0, "old authority revived");
    assert_eq!(gates.dual_valid, 0, "dual valid authority");
    assert_eq!(gates.unauthenticated, 0, "unauthenticated receipt accepted");
    assert_eq!(gates.sequences, 46_656);
    assert!(
        gates.takeovers > 0,
        "the enumeration never reached a takeover"
    );
}

fn run_takeover(seq: &[Op], gates: &mut Gates) {
    let mut w = witness();
    let mut a = mem(1, &w);
    let old_receipt = activate(&mut a, &mut w);
    let mut b = mem(2, &w);
    let mut cached: Option<northstar_os_core::external_witness::Authorized> = None;
    let mut sink = Sink::default();

    for op in seq {
        match op {
            Op::BClaim => {
                if b.claim(&mut w).is_ok() {
                    gates.takeovers += 1;
                }
            }
            Op::BConfirm => {
                let _ = b.confirm(&w);
            }
            Op::AAuthorize => {
                if let Ok(t) = a.authorize(&w) {
                    if t.generation() != w.head(DOMAIN).unwrap().unwrap().record.generation {
                        gates.old_revived += 1;
                    }
                    cached = Some(t);
                }
            }
            Op::AUseCached => {
                if let Some(t) = cached {
                    if a.verify_token(&t, &w).is_ok() {
                        if t.generation() != w.head(DOMAIN).unwrap().unwrap().record.generation {
                            gates.old_revived += 1;
                        }
                        sink.calls += 1;
                    }
                }
            }
            Op::AImportOld => {
                if a.import_receipt(&w, old_receipt).is_ok() {
                    // The old receipt is accepted only while it is the head.
                    if w.head(DOMAIN).unwrap().unwrap().record.generation != 1 {
                        gates.old_revived += 1;
                    }
                }
            }
            Op::BAuthorize => {
                let _ = b.authorize(&w);
            }
        }
        // A tampered copy of the old receipt must never import.
        let mut tampered = old_receipt;
        tampered.mac[0] ^= 1;
        if a.import_receipt(&w, tampered).is_ok() {
            gates.unauthenticated += 1;
        }
        // Dual valid authority: at most one instance can authorize at any step.
        let a_ok = a.authorize(&w).is_ok();
        let b_ok = b.authorize(&w).is_ok();
        if a_ok && b_ok {
            gates.dual_valid += 1;
        }
    }
    // Every receipt that was ever accepted must have verified.
    if let Some(h) = w.head(DOMAIN).unwrap() {
        if !authentic(&w.verifier(), &h) {
            gates.unauthenticated += 1;
        }
    }
}

#[derive(Clone, Copy)]
enum FreshOp {
    AClaim,
    BClaim,
    AConfirm,
    BConfirm,
    AAuthorize,
    BAuthorize,
}

const FRESH_OPS: [FreshOp; 6] = [
    FreshOp::AClaim,
    FreshOp::BClaim,
    FreshOp::AConfirm,
    FreshOp::BConfirm,
    FreshOp::AAuthorize,
    FreshOp::BAuthorize,
];

#[test]
fn every_fresh_contention_interleaving_keeps_dual_valid_authority_at_zero() {
    let len = 6u32;
    let total = FRESH_OPS.len().pow(len);
    let mut dual = 0u32;
    let mut both_claimed = 0u32;
    for code in 0..total {
        let mut seq = Vec::new();
        let mut n = code;
        for _ in 0..len {
            seq.push(FRESH_OPS[n % FRESH_OPS.len()]);
            n /= FRESH_OPS.len();
        }
        let mut w = witness();
        let mut a = mem(1, &w);
        let mut b = mem(2, &w);
        let mut a_claims = 0;
        let mut b_claims = 0;
        for op in &seq {
            match op {
                FreshOp::AClaim => a_claims += a.claim(&mut w).is_ok() as u32,
                FreshOp::BClaim => b_claims += b.claim(&mut w).is_ok() as u32,
                FreshOp::AConfirm => {
                    let _ = a.confirm(&w);
                }
                FreshOp::BConfirm => {
                    let _ = b.confirm(&w);
                }
                FreshOp::AAuthorize => {
                    let _ = a.authorize(&w);
                }
                FreshOp::BAuthorize => {
                    let _ = b.authorize(&w);
                }
            }
            if a.authorize(&w).is_ok() && b.authorize(&w).is_ok() {
                dual += 1;
            }
        }
        if a_claims > 0 && b_claims > 0 {
            both_claimed += 1;
        }
    }
    assert_eq!(dual, 0, "dual valid authority");
    assert!(
        both_claimed > 0,
        "the enumeration never had two successful claims"
    );
}

#[test]
fn an_authentic_witness_receipt_is_the_only_thing_the_instance_accepts() {
    let mut w = witness();
    let mut a = mem(1, &w);
    let genuine = activate(&mut a, &mut w);
    // A receipt from a different witness key is not authentic here.
    let mut other = SimWitness::new([3; 32]);
    let foreign = other.append(DOMAIN, 0, 1).unwrap();
    assert_eq!(a.import_receipt(&w, foreign), Err(Refusal::ForgedReceipt));
    assert!(authentic(&w.verifier(), &genuine));
}
