//! Task 27: crash recovery of the audit anchor state (`audit_store`).
//!
//! A restart reads three durable inputs: the record list, the stored anchor state
//! bytes, and an external witness (the length the log is known to have reached).
//! These tests model the torn writes, tail truncation, rollbacks and corrupted
//! restarts that such a crash can leave behind, and assert that each one is refused
//! with its exact variant, and that no refused step changes the inputs.
//!
//! Every test is deterministic. Keys, payloads and witnesses are constants, and no
//! test reads a clock, randomness, or sleeps. The sweeps cover every cut length and
//! every byte of the state, so no offset is left to chance.
//!
//! The one case that is accepted, an older consistent triple with no external
//! witness, is named after the limit it documents. It is not claimed as detected.

use northstar_os_core::audit_log::{Anchor, AuditLog, LogError, LogId, Record};
use northstar_os_core::audit_store::{restore, snapshot, CorruptKind, Relation, StoreError};

const LOG: LogId = LogId([7; 32]);
const OTHER_LOG: LogId = LogId([9; 32]);
const KEY: [u8; 32] = [1; 32];
const OTHER_KEY: [u8; 32] = [2; 32];
/// Length of one encoded anchor state. Must match `audit_store`.
const STATE_LEN: usize = 110;
/// Length of the magic at the start of a state. Must match `audit_store`.
const MAGIC_LEN: usize = 6;

fn log_n(n: u64) -> AuditLog {
    let mut log = AuditLog::new(LOG);
    for i in 0..n {
        log.append(format!("event-{i}").as_bytes()).unwrap();
    }
    log
}

/// The anchor a running host holds after it has accepted `log` at its current length.
fn anchor_at(log: &AuditLog) -> Anchor {
    let mut anchor = Anchor::new(log.log_id(), KEY);
    anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
    anchor
}

/// The durable state the host writes after it accepts `log`.
fn state_at(log: &AuditLog) -> Vec<u8> {
    snapshot(&anchor_at(log)).expect("an anchor with a checkpoint has a state")
}

/// What a restart reads: the records the log writer left, the stored state bytes,
/// and the witness the host recorded. Restores the anchor and classifies the log.
fn restart(
    records: &[Record],
    stored: Option<&[u8]>,
    witness: u64,
) -> Result<Relation, StoreError> {
    let anchor = restore(LOG, KEY, stored, witness)?;
    anchor.relation(records).map_err(StoreError::Log)
}

// ---------------------------------------------------------------------------
// 1. Torn state writes: a partially written state must never restore.

#[test]
fn a_torn_state_write_at_every_length_is_refused_as_truncated() {
    let log = log_n(10);
    let full = state_at(&log);
    assert_eq!(full.len(), STATE_LEN);
    for cut in 0..STATE_LEN {
        let torn = &full[..cut];
        let got = restore(LOG, KEY, Some(torn), 10);
        assert!(
            matches!(got, Err(StoreError::Corrupt(CorruptKind::Truncated))),
            "cut at {cut}: {:?}",
            got.err()
        );
    }
}

#[test]
fn a_state_with_trailing_bytes_from_an_overlapping_write_is_refused() {
    let log = log_n(10);
    let full = state_at(&log);
    for extra in 1..=16 {
        let mut long = full.clone();
        long.extend(std::iter::repeat(0xab).take(extra));
        let got = restore(LOG, KEY, Some(&long), 10);
        assert!(
            matches!(got, Err(StoreError::Corrupt(CorruptKind::TooLong))),
            "{extra} trailing bytes: {:?}",
            got.err()
        );
    }
}

#[test]
fn a_torn_state_write_with_the_witness_recorded_is_refused_not_treated_as_fresh() {
    // The host had reached length 10 (witness recorded). The state file is empty
    // because the write was torn before any byte landed. This must not look like a
    // fresh log with no checkpoint.
    let log = log_n(10);
    let got = restart(log.records(), Some(&[]), 10);
    assert!(
        matches!(got, Err(StoreError::Corrupt(CorruptKind::Truncated))),
        "{:?}",
        got.err()
    );
}

#[test]
fn a_deleted_state_with_a_recorded_witness_is_refused_as_missing() {
    let log = log_n(10);
    let got = restart(log.records(), None, 10);
    assert_eq!(got.err(), Some(StoreError::StateMissing { witness: 10 }));
}

#[test]
fn a_fresh_log_with_no_state_and_no_witness_is_the_only_legitimate_no_checkpoint_case() {
    // The only restart that may run without a stored state: the log has never been
    // anchored. The relation is `NoCheckpoint`, which is not accepted.
    let log = log_n(3);
    let got = restart(log.records(), None, 0).unwrap();
    assert_eq!(got, Relation::NoCheckpoint);
    assert!(!got.accepted());
}

// ---------------------------------------------------------------------------
// 2. Tail truncation: a shorter log than the checkpoint is always detected.

#[test]
fn truncating_the_tail_to_every_shorter_length_is_detected_on_restart() {
    let log = log_n(10);
    let state = state_at(&log);
    for kept in 0..10usize {
        let got = restart(&log.records()[..kept], Some(&state), 10);
        assert_eq!(
            got,
            Ok(Relation::Truncated {
                anchored: 10,
                found: kept as u64
            }),
            "kept {kept} records"
        );
        assert!(!got.unwrap().accepted());
    }
}

#[test]
fn a_verify_gate_refuses_every_truncated_tail_and_leaves_the_records_intact() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    let records = log.records().to_vec();
    for kept in 0..10usize {
        let before = records.clone();
        let got = anchor.verify(&records[..kept]);
        assert_eq!(
            got,
            Err(LogError::Rollback {
                anchored: 10,
                found: kept as u64
            }),
            "kept {kept}"
        );
        assert_eq!(records, before, "verify changed the records");
    }
}

#[test]
fn a_checkpoint_newer_than_the_log_is_refused_and_the_anchor_is_unchanged() {
    // The host's checkpoint says 10 records, but the log on disk holds 7. Advancing
    // to that checkpoint must fail, and the anchor must keep its older state.
    let full = log_n(10);
    let short = &full.records()[..7];
    let mut anchor = anchor_at(&log_n(5));
    let before = snapshot(&anchor).unwrap();
    let newer = full.checkpoint(&KEY);
    assert!(anchor.advance(newer, short).is_err());
    assert_eq!(snapshot(&anchor).unwrap(), before, "failed advance mutated");
}

#[test]
fn a_log_longer_than_the_checkpoint_is_extension_and_is_accepted() {
    let state = state_at(&log_n(6));
    let grown = log_n(11);
    let got = restart(grown.records(), Some(&state), 6).unwrap();
    assert_eq!(
        got,
        Relation::Extends {
            anchored: 6,
            found: 11
        }
    );
    assert!(got.accepted());
}

// ---------------------------------------------------------------------------
// 3. Rollback: older consistent state against a newer witness is refused.

#[test]
fn an_older_state_against_the_recorded_witness_is_refused_as_behind() {
    for older_len in 1..10u64 {
        let old_state = state_at(&log_n(older_len));
        // The log itself was not rolled back (it holds 10). Only the state was.
        let got = restore(LOG, KEY, Some(&old_state), 10);
        assert_eq!(
            got.err(),
            Some(StoreError::BehindWitness {
                witness: 10,
                stored: older_len
            }),
            "older state of length {older_len}"
        );
    }
}

#[test]
fn rolling_back_the_log_and_the_state_together_is_refused_by_the_witness() {
    // A consistent older pair: the log is cut to 4 records and the state is the
    // length-4 state. Only the external witness, which says 10, distinguishes it.
    let older = log_n(4);
    let old_state = state_at(&older);
    let got = restart(older.records(), Some(&old_state), 10);
    assert_eq!(
        got.err(),
        Some(StoreError::BehindWitness {
            witness: 10,
            stored: 4
        })
    );
}

#[test]
fn a_consistent_older_pair_with_no_external_witness_is_accepted_documented_limit() {
    // The documented limit. Without a witness the host has nothing to compare
    // against. An older log plus its matching older state is a valid history, and it
    // is accepted. Detection needs a witness the writer cannot roll back.
    let older = log_n(4);
    let old_state = state_at(&older);
    let got = restart(older.records(), Some(&old_state), 0).unwrap();
    assert_eq!(
        got,
        Relation::Exact { length: 4 },
        "an older consistent pair verifies without a witness"
    );
}

#[test]
fn a_state_for_another_log_is_refused_even_at_a_matching_length() {
    let mut other = AuditLog::new(OTHER_LOG);
    for i in 0..10 {
        other.append(format!("event-{i}").as_bytes()).unwrap();
    }
    let foreign = snapshot(&anchor_at_other(&other)).unwrap();
    let got = restore(LOG, KEY, Some(&foreign), 10);
    assert_eq!(
        got.err(),
        Some(StoreError::Log(LogError::CheckpointForOtherLog))
    );
}

fn anchor_at_other(log: &AuditLog) -> Anchor {
    let mut anchor = Anchor::new(OTHER_LOG, KEY);
    anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
    anchor
}

#[test]
fn a_state_authenticated_under_another_key_is_refused_as_unauthenticated() {
    let log = log_n(10);
    let mut other = Anchor::new(LOG, OTHER_KEY);
    other
        .advance(log.checkpoint(&OTHER_KEY), log.records())
        .unwrap();
    let state = snapshot(&other).unwrap();
    let got = restore(LOG, KEY, Some(&state), 10);
    assert_eq!(
        got.err(),
        Some(StoreError::Log(LogError::CheckpointUnauthenticated))
    );
}

// ---------------------------------------------------------------------------
// 4. Tail rewrite: a re-chained tail with the same length is caught by the anchor.

#[test]
fn a_re_chained_tail_rewrite_is_refused_as_diverged() {
    let log = log_n(10);
    let anchor = anchor_at(&log);
    let mut records = log.records().to_vec();
    // Rewrite the record at index 8 and rebuild the hashes after it, so the chain is
    // internally consistent. The head at length 10 then differs from the anchored one.
    rechain_from(&mut records, 8, b"forged");
    assert_eq!(
        anchor.relation(&records),
        Ok(Relation::Diverged { length: 10 })
    );
    assert!(!anchor.relation(&records).unwrap().accepted());
}

/// Recompute the hashes from `index` onward so the chain is internally consistent.
/// This is the careful-attacker case: a rewrite that a chain check alone accepts.
fn rechain_from(records: &mut [Record], index: usize, payload: &[u8]) {
    use northstar_os_core::audit_log::{genesis, record_hash};
    records[index].payload = payload.to_vec();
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
// 5. Restart recovery: a corrupted state refuses every restart, and a healthy
//    restart cycle accepts appends and keeps the anchor in step.

#[test]
fn every_byte_flip_of_the_state_refuses_the_restart_and_no_anchor_is_built() {
    let log = log_n(10);
    let full = state_at(&log);
    for at in 0..STATE_LEN {
        let mut bad = full.clone();
        bad[at] ^= 0x01;
        let got = restore(LOG, KEY, Some(&bad), 10);
        if at < MAGIC_LEN {
            assert!(
                matches!(got, Err(StoreError::Corrupt(CorruptKind::BadMagic))),
                "flip at {at}: {:?}",
                got.err()
            );
        } else {
            // The MAC covers log id, length, head and itself.
            assert_eq!(
                got.err(),
                Some(StoreError::Log(LogError::CheckpointUnauthenticated)),
                "flip at {at}"
            );
        }
    }
}

#[test]
fn a_restart_over_a_corrupted_state_refuses_before_any_append_can_be_made() {
    // The restart path is restore, then verify, then append. With a corrupted state
    // `restore` fails, so there is no anchor to verify or append against.
    let log = log_n(10);
    let mut bad = state_at(&log);
    bad[60] ^= 0x40;
    assert!(restore(LOG, KEY, Some(&bad), 10).is_err());
}

#[test]
fn a_truncated_log_with_a_valid_state_is_refused_before_an_append() {
    // `AuditLog::open` accepts any valid chain, including a truncated one, so the
    // append gate is the anchor check, not the log open. Assert that the gate
    // refuses and that the records are not changed.
    let log = log_n(10);
    let state = state_at(&log);
    let truncated = log.records()[..6].to_vec();
    let anchor = restore(LOG, KEY, Some(&state), 10).unwrap();
    let before = truncated.clone();
    assert_eq!(
        anchor.verify(&truncated),
        Err(LogError::Rollback {
            anchored: 10,
            found: 6
        })
    );
    assert_eq!(truncated, before, "verify changed the records");
}

#[test]
fn a_healthy_restart_cycle_accepts_appends_and_keeps_the_witness_in_step() {
    let mut log = AuditLog::new(LOG);
    // Round 0 is a fresh log: no state and no witness. Each later round restarts
    // from the state and witness the previous round stored.
    let mut state: Option<Vec<u8>> = None;
    let mut witness = 0u64;
    for round in 0..4u64 {
        let mut anchor = restore(LOG, KEY, state.as_deref(), witness).unwrap();
        if round == 0 {
            assert_eq!(anchor.relation(log.records()), Ok(Relation::NoCheckpoint));
        } else {
            assert_eq!(
                anchor.relation(log.records()),
                Ok(Relation::Exact { length: round })
            );
        }
        // Rebuild the log from its records, as a restart does, then append.
        let mut reopened = AuditLog::open(LOG, log.records().to_vec()).unwrap();
        reopened
            .append(format!("round-{round}").as_bytes())
            .unwrap();
        log = reopened;
        anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
        state = snapshot(&anchor);
        witness = anchor.witness();
        assert_eq!(witness, round + 1);
    }
    let final_anchor = restore(LOG, KEY, state.as_deref(), witness).unwrap();
    assert_eq!(
        final_anchor.relation(log.records()),
        Ok(Relation::Exact { length: 4 })
    );
}
