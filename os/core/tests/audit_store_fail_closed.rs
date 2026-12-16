//! Negative and boundary tests for the audit anchor state and the log-to-checkpoint
//! relation (task 25).
//!
//! Every test is deterministic: keys, payloads and witnesses are constants, and
//! nothing reads a clock or randomness. Each refusal is asserted with its exact
//! variant. The one test that accepts a rolled-back pair is named after the limit it
//! documents, so the boundary of what is provable stays visible in the test list.

use northstar_os_core::audit_log::{
    genesis, record_hash, Anchor, AuditLog, Checkpoint, Hash, Head, LogError, LogId, Record,
};
use northstar_os_core::audit_store::{restore, snapshot, CorruptKind, Relation, StoreError};

const LOG: LogId = LogId([7; 32]);
const OTHER_LOG: LogId = LogId([9; 32]);
const KEY: [u8; 32] = [1; 32];
const OTHER_KEY: [u8; 32] = [2; 32];
/// Length of one encoded anchor state: magic (6) + log id (32) + length (8) + head
/// (32) + mac (32).
const STATE_LEN: usize = 110;

fn log_of(log_id: LogId, n: u64, tag: &str) -> AuditLog {
    let mut log = AuditLog::new(log_id);
    for i in 0..n {
        log.append(format!("event-{i}-{tag}").as_bytes()).unwrap();
    }
    log
}

fn log_n(n: u64) -> AuditLog {
    log_of(LOG, n, "a")
}

/// An anchor that has accepted the log at its current length.
fn anchor_at(log: &AuditLog) -> Anchor {
    let mut anchor = Anchor::new(log.log_id(), KEY);
    anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
    anchor
}

fn state_of(log: &AuditLog) -> Vec<u8> {
    snapshot(&anchor_at(log)).expect("an anchor with a checkpoint has a state")
}

/// Recompute the hash of `records[index]` and of every record after it, so the chain
/// is internally consistent again. This is what a careful attacker does.
fn rechain_from(records: &mut [Record], index: usize, new_payload: &[u8]) {
    records[index].payload = new_payload.to_vec();
    let mut prev = if index == 0 {
        genesis(&LOG)
    } else {
        records[index - 1].hash
    };
    for r in records.iter_mut().skip(index) {
        r.prev = prev;
        r.hash = record_hash(r.seq, &r.prev, &r.payload);
        prev = r.hash;
    }
}

// ---------------------------------------------------------------------------
// Truncation, growth, and the other relation cases.

#[test]
fn truncating_the_tail_below_the_checkpoint_is_detected() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    let truncated = &log.records()[..7];
    assert_eq!(
        anchor.relation(truncated),
        Ok(Relation::Truncated {
            anchored: 10,
            found: 7
        })
    );
    assert!(!anchor.relation(truncated).unwrap().accepted());
    assert_eq!(
        anchor.verify(truncated),
        Err(LogError::Rollback {
            anchored: 10,
            found: 7
        })
    );
}

#[test]
fn deleting_one_record_at_the_anchored_tail_is_detected() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    let short = &log.records()[..9];
    assert_eq!(
        anchor.relation(short),
        Ok(Relation::Truncated {
            anchored: 10,
            found: 9
        })
    );
}

#[test]
fn an_empty_log_against_a_non_empty_checkpoint_is_truncation_to_nothing() {
    let anchor = anchor_at(&log_n(4));
    assert_eq!(
        anchor.relation(&[]),
        Ok(Relation::Truncated {
            anchored: 4,
            found: 0
        })
    );
}

#[test]
fn extension_after_a_checkpoint_is_normal_growth_and_is_accepted() {
    let anchor = anchor_at(&log_n(5));
    let grown = log_n(9);
    assert_eq!(
        anchor.relation(grown.records()),
        Ok(Relation::Extends {
            anchored: 5,
            found: 9
        })
    );
    assert!(anchor.relation(grown.records()).unwrap().accepted());
    let head: Head = anchor.verify(grown.records()).unwrap();
    assert_eq!(head.length, 9);
    assert_eq!(head, grown.head());
}

#[test]
fn a_log_exactly_at_the_checkpoint_is_exact_and_accepted() {
    let log = log_n(6);
    let anchor = anchor_at(&log);
    assert_eq!(
        anchor.relation(log.records()),
        Ok(Relation::Exact { length: 6 })
    );
    assert!(anchor.relation(log.records()).unwrap().accepted());
}

#[test]
fn no_checkpoint_yet_is_its_own_relation_and_is_not_accepted() {
    let anchor = Anchor::new(LOG, KEY);
    let log = log_n(3);
    assert_eq!(anchor.relation(log.records()), Ok(Relation::NoCheckpoint));
    assert!(!Relation::NoCheckpoint.accepted());
    assert_eq!(
        anchor.verify(log.records()),
        Err(LogError::MissingCheckpoint)
    );
    assert_eq!(anchor.witness(), 0);
}

#[test]
fn a_rewritten_tail_inside_the_checkpoint_is_divergence() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    let mut records = log.records().to_vec();
    rechain_from(&mut records, 6, b"forged");
    assert_eq!(
        anchor.relation(&records),
        Ok(Relation::Diverged { length: 10 })
    );
    assert!(!Relation::Diverged { length: 10 }.accepted());
}

#[test]
fn truncate_then_extend_with_different_records_is_divergence_not_growth() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    // Keep 7 records, then append 6 different ones, so the log is longer than the
    // checkpoint. Only the head check at length 10 can tell it apart from growth.
    let mut rebuilt = AuditLog::new(LOG);
    for r in &log.records()[..7] {
        rebuilt.append(&r.payload).unwrap();
    }
    for i in 0..6 {
        rebuilt
            .append(format!("replacement-{i}").as_bytes())
            .unwrap();
    }
    assert_eq!(rebuilt.head().length, 13);
    assert_eq!(
        anchor.relation(rebuilt.records()),
        Ok(Relation::Diverged { length: 10 })
    );
}

#[test]
fn a_structurally_broken_log_is_an_error_not_a_relation() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    // Tamper with a payload and truncate. The chain error comes first and wins.
    let mut records = log.records()[..7].to_vec();
    records[2].payload = b"tampered".to_vec();
    assert_eq!(
        anchor.relation(&records),
        Err(LogError::RecordHashMismatch { seq: 2 })
    );
}

#[test]
fn the_relation_agrees_with_verify_for_every_prefix_and_extension() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    // Every length from empty to past the checkpoint. The records are the same
    // sequence, so the shorter logs are prefixes and the longer ones are extensions.
    for len in 0..=14u64 {
        let records = log_n(len);
        let relation = anchor.relation(records.records()).unwrap();
        let verdict = anchor.verify(records.records());
        assert_eq!(
            relation.accepted(),
            verdict.is_ok(),
            "length {len}: relation {relation:?} vs verify {verdict:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Stored state: encoding, corruption, and binding.

#[test]
fn an_anchor_without_a_checkpoint_stores_nothing() {
    assert_eq!(snapshot(&Anchor::new(LOG, KEY)), None);
}

#[test]
fn a_stored_state_has_the_fixed_layout() {
    assert_eq!(state_of(&log_n(3)).len(), STATE_LEN);
}

#[test]
fn a_restored_anchor_verifies_the_same_logs_as_the_original() {
    let log = log_n(8);
    let original = anchor_at(&log);
    let state = snapshot(&original).unwrap();
    let restored = restore(LOG, KEY, Some(&state), 0).unwrap();
    assert_eq!(restored.latest(), original.latest());
    assert_eq!(restored.witness(), 8);
    assert_eq!(
        restored.verify(log.records()),
        original.verify(log.records())
    );
    assert_eq!(
        restored.relation(log_n(12).records()),
        original.relation(log_n(12).records())
    );
}

#[test]
fn every_byte_flip_of_the_stored_state_is_refused_with_its_exact_reason() {
    let state = state_of(&log_n(6));
    for at in 0..STATE_LEN {
        for bit in [0x01u8, 0x80u8] {
            let mut bad = state.clone();
            bad[at] ^= bit;
            let got = restore(LOG, KEY, Some(&bad), 0);
            let want = if at < 6 {
                StoreError::Corrupt(CorruptKind::BadMagic)
            } else {
                StoreError::Log(LogError::CheckpointUnauthenticated)
            };
            assert_eq!(got.err(), Some(want), "flip {bit:#x} at byte {at}");
        }
    }
}

#[test]
fn every_truncation_of_the_stored_state_is_refused() {
    let state = state_of(&log_n(6));
    for len in 0..STATE_LEN {
        assert_eq!(
            restore(LOG, KEY, Some(&state[..len]), 0).err(),
            Some(StoreError::Corrupt(CorruptKind::Truncated)),
            "length {len}"
        );
    }
}

#[test]
fn trailing_bytes_on_the_stored_state_are_refused() {
    let mut state = state_of(&log_n(6));
    state.push(0);
    assert_eq!(
        restore(LOG, KEY, Some(&state), 0).err(),
        Some(StoreError::Corrupt(CorruptKind::TooLong))
    );
}

#[test]
fn a_state_authenticated_under_another_key_is_unauthenticated() {
    let log = log_n(6);
    let mut other = Anchor::new(LOG, OTHER_KEY);
    other
        .advance(log.checkpoint(&OTHER_KEY), log.records())
        .unwrap();
    let state = snapshot(&other).unwrap();
    assert_eq!(
        restore(LOG, KEY, Some(&state), 0).err(),
        Some(StoreError::Log(LogError::CheckpointUnauthenticated))
    );
}

#[test]
fn a_state_for_another_log_under_the_same_key_is_refused() {
    let other_log = log_of(OTHER_LOG, 6, "b");
    let mut other = Anchor::new(OTHER_LOG, KEY);
    other
        .advance(other_log.checkpoint(&KEY), other_log.records())
        .unwrap();
    let state = snapshot(&other).unwrap();
    assert_eq!(
        restore(LOG, KEY, Some(&state), 0).err(),
        Some(StoreError::Log(LogError::CheckpointForOtherLog))
    );
}

#[test]
fn a_deleted_state_with_a_witness_is_refused_and_is_not_a_fresh_log() {
    assert_eq!(
        restore(LOG, KEY, None, 10).err(),
        Some(StoreError::StateMissing { witness: 10 })
    );
}

#[test]
fn no_state_and_no_witness_is_a_fresh_log_that_still_fails_closed_on_verify() {
    let anchor = restore(LOG, KEY, None, 0).unwrap();
    assert_eq!(anchor.latest(), None);
    let log = log_n(4);
    assert_eq!(
        anchor.verify(log.records()),
        Err(LogError::MissingCheckpoint)
    );
}

// ---------------------------------------------------------------------------
// Rollback of the anchor state and the log together.

#[test]
fn a_state_behind_the_witness_is_refused() {
    let state = state_of(&log_n(5));
    assert_eq!(
        restore(LOG, KEY, Some(&state), 10).err(),
        Some(StoreError::BehindWitness {
            witness: 10,
            stored: 5
        })
    );
}

#[test]
fn a_state_exactly_at_the_witness_is_accepted() {
    let state = state_of(&log_n(10));
    let anchor = restore(LOG, KEY, Some(&state), 10).unwrap();
    assert_eq!(anchor.witness(), 10);
}

#[test]
fn a_rolled_back_anchor_and_log_pair_is_accepted_without_a_witness() {
    // The writer reached length 10 and anchored there. An attacker keeps an earlier
    // pair, the log of length 5 with its state of length 5. Both are authentic. A
    // verifier that restores only from that pair sees a valid history, and the full
    // log from the writer is then merely "growth" from its point of view.
    //
    // This is the documented limit. No check that uses only the log and the anchor
    // state can refute it. Section "Limits" in the README gives the reason.
    let current = log_n(10);
    let old_pair_log = log_n(5);
    let old_state = state_of(&old_pair_log);
    let verifier = restore(LOG, KEY, Some(&old_state), 0).unwrap();
    assert_eq!(
        verifier.relation(current.records()),
        Ok(Relation::Extends {
            anchored: 5,
            found: 10
        })
    );
    assert!(verifier.verify(current.records()).is_ok());
}

#[test]
fn the_same_rolled_back_pair_is_refused_once_the_witness_is_external() {
    let current = log_n(10);
    let old_state = state_of(&log_n(5));
    // The witness is the length the verifier recorded outside the writer's reach.
    let witness = anchor_at(&current).witness();
    assert_eq!(
        restore(LOG, KEY, Some(&old_state), witness).err(),
        Some(StoreError::BehindWitness {
            witness: 10,
            stored: 5
        })
    );
}

#[test]
fn a_restored_anchor_refuses_an_older_authentic_checkpoint() {
    let current = log_n(10);
    let state10 = state_of(&current);
    let mut anchor = restore(LOG, KEY, Some(&state10), 0).unwrap();
    let older = current_prefix_checkpoint(&current, 5);
    assert_eq!(
        anchor.advance(older, &current.records()[..5]),
        Err(LogError::StaleCheckpoint {
            latest: 10,
            presented: 5
        })
    );
    assert_eq!(anchor.witness(), 10);
}

/// A checkpoint of the first `n` records of `log`, authenticated under `KEY`. The
/// writer's own `checkpoint` only covers the whole log.
fn current_prefix_checkpoint(log: &AuditLog, n: u64) -> Checkpoint {
    let head: Hash = log.records()[n as usize - 1].hash;
    Checkpoint::issue(&KEY, LOG, n, head)
}

#[test]
fn a_restored_anchor_still_fails_closed_on_a_log_truncated_below_its_state() {
    let current = log_n(10);
    let state = state_of(&current);
    let anchor = restore(LOG, KEY, Some(&state), 0).unwrap();
    assert_eq!(
        anchor.verify(&current.records()[..6]),
        Err(LogError::Rollback {
            anchored: 10,
            found: 6
        })
    );
}
