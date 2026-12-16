//! The negative tests of the tamper-evident audit log (task 23).
//!
//! Every test is deterministic: keys and payloads are constants, and nothing reads
//! a clock or randomness. Each refusal is asserted with its exact `LogError`
//! variant, and each refused operation is shown to leave the log or the anchor as it
//! was.

use northstar_os_core::audit_log::{
    encode_fields, genesis, record_hash, verify_chain, Anchor, AuditLog, Checkpoint, Hash, Head,
    LogError, LogId, Record, MAX_PAYLOAD_BYTES,
};

const LOG: LogId = LogId([7; 32]);
const OTHER_LOG: LogId = LogId([9; 32]);
const KEY: [u8; 32] = [1; 32];
const OTHER_KEY: [u8; 32] = [2; 32];

/// A log of `n` records, payloads `event-<i>-<tag>`.
fn log_of(n: u64, tag: &str) -> AuditLog {
    let mut log = AuditLog::new(LOG);
    for i in 0..n {
        log.append(format!("event-{i}-{tag}").as_bytes()).unwrap();
    }
    log
}

fn anchor_at(log: &AuditLog) -> Anchor {
    let mut anchor = Anchor::new(LOG, KEY);
    anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
    anchor
}

/// Recompute the hash of `records[index]` and of every record after it, so the
/// chain is internally consistent again. This is what a careful attacker does.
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
// Baseline: the chain is canonical, binds every field, and is unambiguous.
// ---------------------------------------------------------------------------

#[test]
fn a_log_of_appended_records_verifies_and_reports_its_head() {
    let log = log_of(5, "ok");
    let head = verify_chain(&LOG, log.records()).unwrap();
    assert_eq!(head.length, 5);
    assert_eq!(head, log.head());
    assert_eq!(log.records()[0].seq, 0);
    assert_eq!(log.records()[4].seq, 4);
}

#[test]
fn an_empty_log_verifies_and_its_head_is_the_genesis_hash() {
    let log = AuditLog::new(LOG);
    assert_eq!(
        verify_chain(&LOG, &[]).unwrap(),
        Head {
            length: 0,
            head: genesis(&LOG)
        }
    );
    assert_eq!(log.head().head, genesis(&LOG));
}

#[test]
fn the_record_hash_binds_sequence_previous_hash_and_payload() {
    let prev = [3u8; 32];
    let base = record_hash(4, &prev, b"payload");
    assert_ne!(base, record_hash(5, &prev, b"payload"), "sequence");
    assert_ne!(
        base,
        record_hash(4, &[4u8; 32], b"payload"),
        "previous hash"
    );
    assert_ne!(base, record_hash(4, &prev, b"payloae"), "payload");
    assert_ne!(base, record_hash(4, &prev, b"payload\0"), "payload suffix");
}

#[test]
fn field_encoding_is_unambiguous_so_the_same_bytes_cannot_mean_two_records() {
    // Without length prefixes, ["ab", "c"] and ["a", "bc"] both give "abc".
    let a = encode_fields(&[b"ab", b"c"]);
    let b = encode_fields(&[b"a", b"bc"]);
    assert_ne!(a, b);
    assert_ne!(
        record_hash(0, &genesis(&LOG), &a),
        record_hash(0, &genesis(&LOG), &b)
    );
}

#[test]
fn checkpoints_track_the_log_and_later_records_extend_an_anchor() {
    let mut log = log_of(3, "a");
    let mut anchor = anchor_at(&log);
    for i in 0..2 {
        log.append(format!("later-{i}").as_bytes()).unwrap();
    }
    assert_eq!(anchor.verify(log.records()).unwrap(), log.head());
    anchor.advance(log.checkpoint(&KEY), log.records()).unwrap();
    assert_eq!(anchor.latest().unwrap().length, 5);
}

// ---------------------------------------------------------------------------
// Modification: tampering with a record in the middle of the chain.
// ---------------------------------------------------------------------------

#[test]
fn tampering_a_middle_payload_is_a_record_hash_mismatch() {
    let log = log_of(6, "m");
    let mut records = log.records().to_vec();
    records[2].payload = b"forged".to_vec();
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::RecordHashMismatch { seq: 2 })
    );
}

#[test]
fn tampering_a_middle_stored_hash_is_a_record_hash_mismatch() {
    let log = log_of(6, "h");
    let mut records = log.records().to_vec();
    records[2].hash = [0xff; 32];
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::RecordHashMismatch { seq: 2 })
    );
}

#[test]
fn tampering_a_middle_prev_link_is_a_chain_break() {
    let log = log_of(6, "p");
    let mut records = log.records().to_vec();
    records[3].prev = [0xee; 32];
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::ChainBroken { seq: 3 })
    );
}

#[test]
fn an_attacker_who_recomputes_one_hash_still_breaks_the_next_link() {
    let log = log_of(6, "r");
    let mut records = log.records().to_vec();
    records[2].payload = b"forged".to_vec();
    records[2].hash = record_hash(2, &records[2].prev, &records[2].payload);
    // Record 3 still points at the old hash of record 2.
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::ChainBroken { seq: 3 })
    );
}

#[test]
fn a_fully_rechained_rewrite_passes_the_chain_but_not_an_anchor() {
    // The limit of a chain alone: a rewrite that recomputes every hash after the
    // edit verifies. Only a checkpoint from before the edit exposes it.
    let log = log_of(6, "rw");
    let anchor = anchor_at(&log);
    let mut records = log.records().to_vec();
    rechain_from(&mut records, 2, b"forged");
    assert!(
        verify_chain(&LOG, &records).is_ok(),
        "the chain alone accepts it"
    );
    assert_eq!(
        anchor.verify(&records),
        Err(LogError::CheckpointMismatch { length: 6 })
    );
}

// ---------------------------------------------------------------------------
// Truncation: deleting the tail, with and without a checkpoint.
// ---------------------------------------------------------------------------

#[test]
fn deleting_the_tail_without_a_checkpoint_is_not_detected() {
    // The stated limit: an unanchored truncated prefix is a valid chain. It proves
    // only that the surviving records are consistent, not that nothing was removed.
    let log = log_of(6, "t");
    let prefix = &log.records()[..3];
    assert_eq!(
        verify_chain(&LOG, prefix),
        Ok(Head {
            length: 3,
            head: log.records()[2].hash
        })
    );
}

#[test]
fn deleting_the_tail_with_a_checkpoint_is_a_rollback() {
    let log = log_of(6, "rb");
    let anchor = anchor_at(&log);
    assert_eq!(
        anchor.verify(&log.records()[..3]),
        Err(LogError::Rollback {
            anchored: 6,
            found: 3
        })
    );
}

#[test]
fn deleting_one_record_at_the_anchored_tail_is_a_rollback() {
    let log = log_of(6, "one");
    let anchor = anchor_at(&log);
    assert_eq!(
        anchor.verify(&log.records()[..5]),
        Err(LogError::Rollback {
            anchored: 6,
            found: 5
        })
    );
}

#[test]
fn a_log_truncated_to_exactly_the_anchored_length_still_verifies() {
    // The anchor only has to cover what it covers. Records beyond it are free.
    let log = log_of(6, "ex");
    let anchor = anchor_at(&log);
    assert!(anchor.verify(log.records()).is_ok());
    let longer = {
        let mut l = log.clone();
        l.append(b"after").unwrap();
        l
    };
    assert_eq!(anchor.verify(longer.records()).unwrap().length, 7);
}

#[test]
fn a_rollback_cannot_be_repaired_by_appending_new_records() {
    // The attacker truncates to 3, then appends 4 new records. The chain is valid
    // and longer than 3, but at position 5 its hash is not the anchored one.
    let log = log_of(6, "fix");
    let anchor = anchor_at(&log);
    let mut forged = AuditLog::open(LOG, log.records()[..3].to_vec()).unwrap();
    for i in 0..4 {
        forged.append(format!("fake-{i}").as_bytes()).unwrap();
    }
    assert_eq!(
        anchor.verify(forged.records()),
        Err(LogError::CheckpointMismatch { length: 6 })
    );
}

// ---------------------------------------------------------------------------
// Reordering, deletion in the middle, replay and duplication.
// ---------------------------------------------------------------------------

#[test]
fn swapping_two_adjacent_records_is_a_sequence_gap() {
    let log = log_of(6, "swap");
    let mut records = log.records().to_vec();
    records.swap(2, 3);
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceGap {
            expected: 2,
            found: 3
        })
    );
}

#[test]
fn reversing_records_is_a_sequence_gap_at_the_first_out_of_order_record() {
    let log = log_of(4, "rev");
    let mut records = log.records().to_vec();
    records.reverse();
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceGap {
            expected: 0,
            found: 3
        })
    );
}

#[test]
fn deleting_a_middle_record_is_a_sequence_gap() {
    let log = log_of(6, "del");
    let mut records = log.records().to_vec();
    records.remove(2);
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceGap {
            expected: 2,
            found: 3
        })
    );
}

#[test]
fn duplicating_the_last_record_is_a_sequence_duplicate() {
    let log = log_of(4, "dup");
    let mut records = log.records().to_vec();
    records.push(records[3].clone());
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceDuplicate { seq: 3 })
    );
}

#[test]
fn replaying_an_earlier_record_at_the_tail_is_a_sequence_regression() {
    let log = log_of(4, "replay");
    let mut records = log.records().to_vec();
    records.push(records[0].clone());
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceRegression {
            expected: 4,
            found: 0
        })
    );
}

#[test]
fn replaying_the_whole_history_is_a_sequence_regression() {
    let log = log_of(3, "whole");
    let mut records = log.records().to_vec();
    records.extend_from_slice(log.records());
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::SequenceRegression {
            expected: 3,
            found: 0
        })
    );
}

// ---------------------------------------------------------------------------
// Forks: two histories from one point.
// ---------------------------------------------------------------------------

/// Two histories that share records 0..4 and diverge at record 4.
fn fork() -> (AuditLog, AuditLog) {
    let mut a = log_of(4, "shared");
    let mut b = AuditLog::open(LOG, a.records().to_vec()).unwrap();
    a.append(b"branch-a-0").unwrap();
    a.append(b"branch-a-1").unwrap();
    b.append(b"branch-b-0").unwrap();
    b.append(b"branch-b-1").unwrap();
    (a, b)
}

#[test]
fn forking_two_histories_from_one_point_both_verify_as_chains() {
    // The limit of a chain: each branch is internally consistent.
    let (a, b) = fork();
    assert!(verify_chain(&LOG, a.records()).is_ok());
    assert!(verify_chain(&LOG, b.records()).is_ok());
    assert_ne!(a.head(), b.head());
}

#[test]
fn a_checkpoint_before_the_fork_point_accepts_both_histories() {
    // The limit of a checkpoint: one that covers only the shared prefix cannot tell
    // the branches apart. Detecting such a fork needs a checkpoint after it.
    let (a, b) = fork();
    let anchor = anchor_at(&log_of(4, "shared"));
    assert!(anchor.verify(a.records()).is_ok());
    assert!(anchor.verify(b.records()).is_ok());
}

#[test]
fn a_checkpoint_after_the_fork_point_accepts_only_one_history() {
    let (a, b) = fork();
    let anchor = anchor_at(&a);
    assert!(anchor.verify(a.records()).is_ok());
    assert_eq!(
        anchor.verify(b.records()),
        Err(LogError::CheckpointMismatch { length: 6 })
    );
}

#[test]
fn a_second_history_cannot_be_anchored_at_the_same_length() {
    let (a, b) = fork();
    let mut anchor = anchor_at(&a);
    let before = anchor.latest().cloned();
    assert_eq!(
        anchor.advance(b.checkpoint(&KEY), b.records()),
        Err(LogError::ForkedCheckpoint { length: 6 })
    );
    assert_eq!(anchor.latest().cloned(), before, "the anchor did not move");
}

#[test]
fn a_fork_that_does_not_extend_the_anchored_history_is_refused() {
    // The anchor holds length 4. A branch that diverges before it, and is longer, is
    // not an extension of the anchored history.
    let a = log_of(4, "anch");
    let mut anchor = anchor_at(&a);
    let mut other = log_of(4, "elsewhere");
    for i in 0..3 {
        other.append(format!("more-{i}").as_bytes()).unwrap();
    }
    assert_eq!(
        anchor.advance(other.checkpoint(&KEY), other.records()),
        Err(LogError::ForkedCheckpoint { length: 4 })
    );
    assert_eq!(anchor.latest().unwrap().length, 4);
}

// ---------------------------------------------------------------------------
// Wrong genesis and previous hash.
// ---------------------------------------------------------------------------

#[test]
fn records_of_another_log_fail_at_the_genesis() {
    let log = log_of(3, "gen");
    assert_eq!(
        verify_chain(&OTHER_LOG, log.records()),
        Err(LogError::GenesisMismatch)
    );
}

#[test]
fn a_wrong_prev_on_the_first_record_is_a_genesis_mismatch() {
    let log = log_of(3, "first");
    let mut records = log.records().to_vec();
    records[0].prev = [0xab; 32];
    assert_eq!(verify_chain(&LOG, &records), Err(LogError::GenesisMismatch));
}

#[test]
fn a_record_appended_to_an_empty_log_must_chain_from_its_genesis() {
    let mut log = AuditLog::new(LOG);
    let forged = Record {
        seq: 0,
        prev: [0x55; 32],
        payload: b"x".to_vec(),
        hash: record_hash(0, &[0x55; 32], b"x"),
    };
    assert_eq!(log.append_record(forged), Err(LogError::GenesisMismatch));
    assert_eq!(log.head().length, 0);
}

// ---------------------------------------------------------------------------
// Sequence monotonicity on append (and on verification, above).
// ---------------------------------------------------------------------------

/// A correct record at `seq`, chained after `prev`, for `payload`.
fn record(seq: u64, prev: Hash, payload: &[u8]) -> Record {
    Record {
        seq,
        prev,
        payload: payload.to_vec(),
        hash: record_hash(seq, &prev, payload),
    }
}

#[test]
fn appending_a_record_with_a_gap_is_refused_and_the_log_is_unchanged() {
    let mut log = log_of(1, "gap");
    let before = log.head();
    let head = log.records()[0].hash;
    assert_eq!(
        log.append_record(record(2, head, b"skip")),
        Err(LogError::SequenceGap {
            expected: 1,
            found: 2
        })
    );
    assert_eq!(log.head(), before);
    assert_eq!(log.records().len(), 1);
}

#[test]
fn appending_a_duplicate_sequence_is_refused() {
    let mut log = log_of(2, "dupe");
    let before = log.head();
    let head = log.records()[1].hash;
    assert_eq!(
        log.append_record(record(1, head, b"again")),
        Err(LogError::SequenceDuplicate { seq: 1 })
    );
    assert_eq!(log.head(), before);
}

#[test]
fn appending_an_older_sequence_is_a_regression_and_is_refused() {
    let mut log = log_of(3, "reg");
    let before = log.head();
    let head = log.records()[2].hash;
    assert_eq!(
        log.append_record(record(0, head, b"old")),
        Err(LogError::SequenceRegression {
            expected: 3,
            found: 0
        })
    );
    assert_eq!(log.head(), before);
}

#[test]
fn appending_a_record_with_a_wrong_prev_is_refused_and_the_log_is_unchanged() {
    let mut log = log_of(2, "prev");
    let before = log.head();
    assert_eq!(
        log.append_record(record(2, [0x33; 32], b"orphan")),
        Err(LogError::ChainBroken { seq: 2 })
    );
    assert_eq!(log.head(), before);
}

#[test]
fn appending_a_record_with_a_wrong_hash_is_refused() {
    let mut log = log_of(2, "hash");
    let before = log.head();
    let head = log.records()[1].hash;
    let mut bad = record(2, head, b"ok");
    bad.hash = [0x77; 32];
    assert_eq!(
        log.append_record(bad),
        Err(LogError::RecordHashMismatch { seq: 2 })
    );
    assert_eq!(log.head(), before);
}

#[test]
fn a_correct_record_appended_through_append_record_extends_the_log() {
    let mut log = log_of(2, "ok-ext");
    let head = log.records()[1].hash;
    assert_eq!(log.append_record(record(2, head, b"next")), Ok(2));
    assert_eq!(log.head().length, 3);
    assert!(verify_chain(&LOG, log.records()).is_ok());
}

#[test]
fn opening_a_stored_log_with_a_gap_refuses_the_whole_log() {
    let log = log_of(4, "open");
    let mut records = log.records().to_vec();
    records.remove(1);
    assert_eq!(
        AuditLog::open(LOG, records).unwrap_err(),
        LogError::SequenceGap {
            expected: 1,
            found: 2
        }
    );
}

// ---------------------------------------------------------------------------
// Checkpoints: authentication, identity, staleness and mismatch.
// ---------------------------------------------------------------------------

#[test]
fn a_checkpoint_with_a_forged_mac_is_unauthenticated() {
    let log = log_of(4, "forge");
    let mut cp = log.checkpoint(&KEY);
    cp.mac[0] ^= 1;
    let mut anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.advance(cp.clone(), log.records()),
        Err(LogError::CheckpointUnauthenticated)
    );
    assert_eq!(
        anchor.verify_with(log.records(), &cp),
        Err(LogError::CheckpointUnauthenticated)
    );
    assert!(anchor.latest().is_none());
}

#[test]
fn a_checkpoint_issued_under_another_key_is_unauthenticated() {
    let log = log_of(4, "key");
    let mut anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.advance(log.checkpoint(&OTHER_KEY), log.records()),
        Err(LogError::CheckpointUnauthenticated)
    );
}

#[test]
fn a_checkpoint_for_another_log_is_refused_even_when_authenticated() {
    let log = log_of(4, "other");
    let cp = Checkpoint::issue(&KEY, OTHER_LOG, 4, log.head().head);
    let mut anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.advance(cp, log.records()),
        Err(LogError::CheckpointForOtherLog)
    );
}

#[test]
fn verifying_with_no_checkpoint_fails_closed() {
    let log = log_of(4, "none");
    let anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.verify(log.records()),
        Err(LogError::MissingCheckpoint)
    );
}

#[test]
fn an_authenticated_checkpoint_with_the_wrong_head_is_a_mismatch() {
    let log = log_of(4, "wrong");
    let cp = Checkpoint::issue(&KEY, LOG, 3, [0xde; 32]);
    let mut anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.advance(cp, log.records()),
        Err(LogError::CheckpointMismatch { length: 3 })
    );
    assert!(anchor.latest().is_none());
}

#[test]
fn a_checkpoint_longer_than_the_log_is_a_rollback() {
    let log = log_of(4, "long");
    let cp = Checkpoint::issue(&KEY, LOG, 9, [0xcd; 32]);
    let mut anchor = Anchor::new(LOG, KEY);
    assert_eq!(
        anchor.advance(cp, log.records()),
        Err(LogError::Rollback {
            anchored: 9,
            found: 4
        })
    );
}

#[test]
fn a_stale_checkpoint_is_refused_and_the_anchor_keeps_the_newer_one() {
    let log = log_of(6, "stale");
    let old = Checkpoint::issue(&KEY, LOG, 3, log.records()[2].hash);
    let mut anchor = anchor_at(&log);
    let latest = anchor.latest().cloned();
    assert_eq!(
        anchor.advance(old.clone(), log.records()),
        Err(LogError::StaleCheckpoint {
            latest: 6,
            presented: 3
        })
    );
    assert_eq!(anchor.latest().cloned(), latest);
    assert_eq!(
        anchor.verify_with(log.records(), &old),
        Err(LogError::StaleCheckpoint {
            latest: 6,
            presented: 3
        })
    );
}

#[test]
fn verifying_against_a_stale_checkpoint_after_a_rollback_is_refused() {
    // The attacker truncates to 3 and presents the old checkpoint of length 3. It
    // authenticates and matches, but the anchor already moved past it.
    let log = log_of(6, "roll");
    let anchor = anchor_at(&log);
    let old = Checkpoint::issue(&KEY, LOG, 3, log.records()[2].hash);
    assert_eq!(
        anchor.verify_with(&log.records()[..3], &old),
        Err(LogError::StaleCheckpoint {
            latest: 6,
            presented: 3
        })
    );
    assert_eq!(
        anchor.verify(&log.records()[..3]),
        Err(LogError::Rollback {
            anchored: 6,
            found: 3
        })
    );
}

#[test]
fn an_anchor_only_moves_forward_and_re_advancing_is_idempotent() {
    let log = log_of(4, "fwd");
    let mut anchor = anchor_at(&log);
    assert!(anchor.advance(log.checkpoint(&KEY), log.records()).is_ok());
    assert_eq!(anchor.latest().unwrap().length, 4);
}

#[test]
fn a_failed_advance_leaves_the_anchor_unchanged() {
    let log = log_of(6, "atomic");
    let mut anchor = anchor_at(&log);
    let before = anchor.latest().cloned();
    // Authenticated under the right key, but its head is wrong for these records.
    let bad = Checkpoint::issue(&KEY, LOG, 6, [0x99; 32]);
    assert_eq!(
        anchor.advance(bad, log.records()),
        Err(LogError::CheckpointMismatch { length: 6 })
    );
    assert_eq!(anchor.latest().cloned(), before);
}

#[test]
fn an_anchor_accepts_a_forward_checkpoint_only_when_the_records_extend_it() {
    let log = log_of(4, "chain-ext");
    let mut anchor = anchor_at(&log);
    let mut longer = log.clone();
    longer.append(b"x").unwrap();
    longer.append(b"y").unwrap();
    assert!(anchor
        .advance(longer.checkpoint(&KEY), longer.records())
        .is_ok());
    assert_eq!(anchor.latest().unwrap().length, 6);
}

// ---------------------------------------------------------------------------
// Limits on payloads and atomicity of appends.
// ---------------------------------------------------------------------------

#[test]
fn an_oversized_payload_is_refused_on_append_and_the_log_is_unchanged() {
    let mut log = log_of(1, "big");
    let before = log.head();
    let huge = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    assert_eq!(
        log.append(&huge),
        Err(LogError::PayloadTooLarge {
            len: MAX_PAYLOAD_BYTES + 1,
            max: MAX_PAYLOAD_BYTES
        })
    );
    assert_eq!(log.head(), before);
    assert_eq!(log.records().len(), 1);
}

#[test]
fn an_oversized_stored_payload_is_refused_on_verification() {
    let log = log_of(2, "stored");
    let mut records = log.records().to_vec();
    let huge = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    rechain_from(&mut records, 1, &huge);
    assert_eq!(
        verify_chain(&LOG, &records),
        Err(LogError::PayloadTooLarge {
            len: MAX_PAYLOAD_BYTES + 1,
            max: MAX_PAYLOAD_BYTES
        })
    );
}

#[test]
fn a_maximum_size_payload_is_accepted() {
    let mut log = AuditLog::new(LOG);
    assert_eq!(log.append(&vec![1u8; MAX_PAYLOAD_BYTES]), Ok(0));
    assert!(verify_chain(&LOG, log.records()).is_ok());
}
