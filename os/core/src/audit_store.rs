//! Durable anchor state and explicit log-versus-anchor relations (task 25).
//!
//! Task 23 kept the anchor in memory, so nothing about the newest accepted
//! checkpoint survived a restart. This module adds the missing pieces, without new
//! dependencies and without I/O:
//!
//! - A fixed-size encoding of the newest accepted checkpoint, which the caller
//!   stores outside the log. The encoding is authenticated by the checkpoint MAC,
//!   so a corrupted or forged copy is refused, never guessed at.
//! - [`restore`] rebuilds an anchor from that encoding. A missing state is allowed
//!   only when the caller's external witness says the log was never anchored. A
//!   state shorter than the witness is refused, which is how a rolled-back anchor
//!   is caught when the witness is kept somewhere the log writer cannot reach.
//! - [`Relation`] names the case a log falls into, against the newest checkpoint.
//!   The cases are: no checkpoint yet, exact match, normal growth, truncation (the
//!   log is shorter than the checkpoint), and divergence. Only two of them are
//!   accepted.
//!
//! The length of a checkpoint is the monotonic sequence the anchor enforces. A
//! checkpoint can never move the anchor backward, so the length does double duty as
//! the sequence number and needs no separate counter.
//!
//! What this module cannot do is listed in the README. Above all, a verifier that
//! restores an old anchor state together with an old log cannot tell that apart from
//! an honest history, unless it holds a witness that the writer has not touched.

use crate::audit_log::{head_at, walk, Anchor, Checkpoint, Hash, LogError, LogId, Record};

const STATE_MAGIC: &[u8; 6] = b"NSAS1\0";
const STATE_LEN: usize = STATE_MAGIC.len() + 32 + 8 + 32 + 32;

/// Why a stored anchor state cannot be read. Every variant is a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorruptKind {
    /// Shorter than one encoded checkpoint.
    Truncated,
    /// Longer than one encoded checkpoint. Trailing bytes are never ignored.
    TooLong,
    /// The magic does not identify an anchor state of this version.
    BadMagic,
}

/// Refusals from restoring an anchor. None of them yields a usable anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The stored bytes are not a well-formed anchor state.
    Corrupt(CorruptKind),
    /// The stored checkpoint failed authentication or belongs to another log.
    Log(LogError),
    /// No stored state, but the witness says this log was anchored. The state was
    /// deleted or never written.
    StateMissing { witness: u64 },
    /// The stored checkpoint is shorter than the witness. The anchor was rolled back.
    BehindWitness { witness: u64, stored: u64 },
}

/// The relation of a verified log to the newest checkpoint of an anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// The anchor holds no checkpoint. Nothing can be checked against it.
    NoCheckpoint,
    /// The log is exactly as long as the checkpoint, and its head matches.
    Exact { length: u64 },
    /// The log is longer than the checkpoint and the prefix matches. This is
    /// normal growth.
    Extends { anchored: u64, found: u64 },
    /// The log is shorter than the checkpoint. Truncation or rollback.
    Truncated { anchored: u64, found: u64 },
    /// The log is at least as long as the checkpoint, but the hash at the
    /// checkpoint length differs. A fork or a rewrite.
    Diverged { length: u64 },
}

impl Relation {
    /// Only `Exact` and `Extends` are accepted. Everything else must fail closed.
    pub fn accepted(&self) -> bool {
        matches!(self, Relation::Exact { .. } | Relation::Extends { .. })
    }
}

/// Encode the newest accepted checkpoint of an anchor as a fixed-size state. Returns
/// `None` when the anchor holds no checkpoint, so the caller stores nothing.
pub fn snapshot(anchor: &Anchor) -> Option<Vec<u8>> {
    let cp = anchor.latest()?;
    let mut out = Vec::with_capacity(STATE_LEN);
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&cp.log_id.0);
    out.extend_from_slice(&cp.length.to_be_bytes());
    out.extend_from_slice(&cp.head);
    out.extend_from_slice(&cp.mac);
    debug_assert_eq!(out.len(), STATE_LEN);
    Some(out)
}

fn decode(bytes: &[u8]) -> Result<Checkpoint, StoreError> {
    if bytes.len() < STATE_LEN {
        return Err(StoreError::Corrupt(CorruptKind::Truncated));
    }
    if bytes.len() > STATE_LEN {
        return Err(StoreError::Corrupt(CorruptKind::TooLong));
    }
    if &bytes[..STATE_MAGIC.len()] != STATE_MAGIC {
        return Err(StoreError::Corrupt(CorruptKind::BadMagic));
    }
    let mut at = STATE_MAGIC.len();
    let log_id = take_array::<32>(bytes, &mut at);
    let length = u64::from_be_bytes(take_array::<8>(bytes, &mut at));
    let head: Hash = take_array::<32>(bytes, &mut at);
    let mac = take_array::<32>(bytes, &mut at);
    debug_assert_eq!(at, STATE_LEN);
    Ok(Checkpoint {
        log_id: LogId(log_id),
        length,
        head,
        mac,
    })
}

fn take_array<const N: usize>(bytes: &[u8], at: &mut usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[*at..*at + N]);
    *at += N;
    out
}

/// Rebuild an anchor from its stored state.
///
/// - `stored` is `None` and `witness` is 0: a fresh log with no checkpoint yet.
/// - `stored` is `None` and `witness` is above 0: the state was deleted. Refused.
/// - `stored` is `Some`: the state must be well formed, authenticate under `key`,
///   belong to `log_id`, and be at least `witness` long.
///
/// `witness` is the length the log is known to have reached. It must come from
/// somewhere the log writer cannot modify, or it proves nothing.
pub fn restore(
    log_id: LogId,
    key: [u8; 32],
    stored: Option<&[u8]>,
    witness: u64,
) -> Result<Anchor, StoreError> {
    let Some(bytes) = stored else {
        if witness > 0 {
            return Err(StoreError::StateMissing { witness });
        }
        return Ok(Anchor::from_parts(log_id, key, None));
    };
    let cp = decode(bytes)?;
    cp.authenticate(&key).map_err(StoreError::Log)?;
    if cp.log_id != log_id {
        return Err(StoreError::Log(LogError::CheckpointForOtherLog));
    }
    if cp.length < witness {
        return Err(StoreError::BehindWitness {
            witness,
            stored: cp.length,
        });
    }
    Ok(Anchor::from_parts(log_id, key, Some(cp)))
}

impl Anchor {
    /// The length the external witness should record for this anchor. It is 0 when
    /// the anchor holds no checkpoint.
    pub fn witness(&self) -> u64 {
        self.latest().map_or(0, |cp| cp.length)
    }

    /// Classify the records against the newest checkpoint. A structurally invalid
    /// chain is an error. Any other case is a [`Relation`], and only
    /// [`Relation::accepted`] is safe to act on.
    pub fn relation(&self, records: &[Record]) -> Result<Relation, LogError> {
        let log_id = self.log_id_of();
        let hashes = walk(&log_id, records)?;
        let Some(latest) = self.latest() else {
            return Ok(Relation::NoCheckpoint);
        };
        let found = hashes.len() as u64;
        if found < latest.length {
            return Ok(Relation::Truncated {
                anchored: latest.length,
                found,
            });
        }
        if head_at(&log_id, &hashes, latest.length) != latest.head {
            return Ok(Relation::Diverged {
                length: latest.length,
            });
        }
        Ok(if found == latest.length {
            Relation::Exact { length: found }
        } else {
            Relation::Extends {
                anchored: latest.length,
                found,
            }
        })
    }
}
