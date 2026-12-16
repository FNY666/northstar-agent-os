//! Tamper-evident, append-only audit log with hash chaining and checkpoint anchors
//! (task 23).
//!
//! Offline and deterministic: no clock, no randomness, no floats, no I/O. Every
//! record binds its sequence number, the hash of its predecessor and its
//! length-prefixed payload into its own hash, under a domain-separated input. The
//! first record binds the log identifier through the genesis hash.
//!
//! A hash chain alone proves only that the records are internally consistent from
//! genesis onward. It cannot prove that the tail was not removed, nor that the
//! history was not rewritten from some point. Those claims need a checkpoint
//! (see [`Checkpoint`] and [`Anchor`]), which is authenticated with a key that the
//! log writer does not hold.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];
type Auth = Hmac<Sha256>;

const GENESIS_DOMAIN: &[u8] = b"Northstar audit genesis v1\0";
const RECORD_DOMAIN: &[u8] = b"Northstar audit record v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"Northstar audit checkpoint v1\0";

/// Largest payload a record may carry. Checked on append and on verification.
pub const MAX_PAYLOAD_BYTES: usize = 1 << 16;

/// Identifies one log. It is bound into the genesis hash, so a record from one log
/// cannot be chained into another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogId(pub [u8; 32]);

/// One stored record. The fields are public because the stored form is what a
/// verifier receives, and that form may have been modified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub seq: u64,
    pub prev: Hash,
    pub payload: Vec<u8>,
    pub hash: Hash,
}

/// The verified shape of a chain: how many records it has and the hash of the last
/// one (the genesis hash when it is empty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub length: u64,
    pub head: Hash,
}

/// A checkpoint covers the first `length` records. `length` is also the sequence
/// number the next record must carry, and `head` is the hash of record
/// `length - 1` (the genesis hash when `length` is 0). The MAC is computed by the
/// anchor holder. The log writer must not hold its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub log_id: LogId,
    pub length: u64,
    pub head: Hash,
    pub mac: [u8; 32],
}

/// Every refusal has its own variant, and none of them mutates state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// A record's sequence number is above the next expected one.
    SequenceGap {
        expected: u64,
        found: u64,
    },
    /// A record repeats the sequence number of the one just before it.
    SequenceDuplicate {
        seq: u64,
    },
    /// A record's sequence number is below the next expected one, but not the one
    /// just before it. This is a replay of older history or a reordering.
    SequenceRegression {
        expected: u64,
        found: u64,
    },
    /// The first record's `prev` is not the genesis hash of this log.
    GenesisMismatch,
    /// A record's `prev` is not the hash of the record before it.
    ChainBroken {
        seq: u64,
    },
    /// A record's stored hash does not match its contents.
    RecordHashMismatch {
        seq: u64,
    },
    PayloadTooLarge {
        len: usize,
        max: usize,
    },
    /// The checkpoint MAC does not verify under the anchor key.
    CheckpointUnauthenticated,
    /// The authenticated checkpoint belongs to another log.
    CheckpointForOtherLog,
    /// The log is shorter than the checkpoint says it must be. Truncation or rollback.
    Rollback {
        anchored: u64,
        found: u64,
    },
    /// The log is long enough, but its hash at the checkpoint length differs from
    /// the anchored head.
    CheckpointMismatch {
        length: u64,
    },
    /// The anchor holds no checkpoint, so nothing can be verified against it.
    MissingCheckpoint,
    /// The presented checkpoint is older than the one the anchor already holds.
    StaleCheckpoint {
        latest: u64,
        presented: u64,
    },
    /// The checkpoint or the log conflicts with the anchored history: a second
    /// history, or one that does not extend the anchored one.
    ForkedCheckpoint {
        length: u64,
    },
    /// The log already holds the maximum number of records.
    Full,
}

/// Canonical, unambiguous encoding of a record's fields: each field is written as
/// a big-endian u64 length followed by its bytes. The concatenation of fields
/// therefore determines the field boundaries.
pub fn encode_fields(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// The genesis hash of a log, which is the `prev` of its first record.
pub fn genesis(log_id: &LogId) -> Hash {
    let mut h = Sha256::new();
    h.update(GENESIS_DOMAIN);
    h.update(log_id.0);
    h.finalize().into()
}

/// The hash a record must carry. The input is fixed-width up to the payload length,
/// so no two distinct (seq, prev, payload) triples share an input.
pub fn record_hash(seq: u64, prev: &Hash, payload: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(RECORD_DOMAIN);
    h.update(seq.to_be_bytes());
    h.update(prev);
    h.update((payload.len() as u64).to_be_bytes());
    h.update(payload);
    h.finalize().into()
}

fn checkpoint_mac(key: &[u8; 32], log_id: &LogId, length: u64, head: &Hash) -> [u8; 32] {
    let mut mac = <Auth as Mac>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    mac.update(CHECKPOINT_DOMAIN);
    mac.update(&log_id.0);
    mac.update(&length.to_be_bytes());
    mac.update(head);
    mac.finalize().into_bytes().into()
}

impl Checkpoint {
    /// Issue a checkpoint. Only the anchor holder calls this, with its own key.
    pub fn issue(key: &[u8; 32], log_id: LogId, length: u64, head: Hash) -> Self {
        let mac = checkpoint_mac(key, &log_id, length, &head);
        Self {
            log_id,
            length,
            head,
            mac,
        }
    }

    pub(crate) fn authenticate(&self, key: &[u8; 32]) -> Result<(), LogError> {
        let mut mac = <Auth as Mac>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
        mac.update(CHECKPOINT_DOMAIN);
        mac.update(&self.log_id.0);
        mac.update(&self.length.to_be_bytes());
        mac.update(&self.head);
        mac.verify_slice(&self.mac)
            .map_err(|_| LogError::CheckpointUnauthenticated)
    }
}

/// Check one stored record against the position and hash it must have. Returns the
/// record's hash on success.
fn check_record(index: u64, prev_hash: &Hash, record: &Record) -> Result<Hash, LogError> {
    if record.seq != index {
        return Err(if record.seq > index {
            LogError::SequenceGap {
                expected: index,
                found: record.seq,
            }
        } else if index > 0 && record.seq == index - 1 {
            LogError::SequenceDuplicate { seq: record.seq }
        } else {
            LogError::SequenceRegression {
                expected: index,
                found: record.seq,
            }
        });
    }
    if record.prev != *prev_hash {
        return Err(if index == 0 {
            LogError::GenesisMismatch
        } else {
            LogError::ChainBroken { seq: record.seq }
        });
    }
    if record.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(LogError::PayloadTooLarge {
            len: record.payload.len(),
            max: MAX_PAYLOAD_BYTES,
        });
    }
    let hash = record_hash(record.seq, &record.prev, &record.payload);
    if hash != record.hash {
        return Err(LogError::RecordHashMismatch { seq: record.seq });
    }
    Ok(hash)
}

/// Walk a stored chain from genesis. Returns the hash of every record in order.
pub(crate) fn walk(log_id: &LogId, records: &[Record]) -> Result<Vec<Hash>, LogError> {
    let mut prev = genesis(log_id);
    let mut hashes = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let hash = check_record(index as u64, &prev, record)?;
        hashes.push(hash);
        prev = hash;
    }
    Ok(hashes)
}

/// The hash at a checkpoint length, given the hashes of a verified chain.
pub(crate) fn head_at(log_id: &LogId, hashes: &[Hash], length: u64) -> Hash {
    if length == 0 {
        genesis(log_id)
    } else {
        hashes[(length - 1) as usize]
    }
}

/// Compare a verified chain with a checkpoint. A shorter chain is a rollback, and
/// a hash mismatch at the checkpoint length is a fork or a rewrite.
fn check_against(log_id: &LogId, hashes: &[Hash], cp: &Checkpoint) -> Result<(), LogError> {
    let found = hashes.len() as u64;
    if found < cp.length {
        return Err(LogError::Rollback {
            anchored: cp.length,
            found,
        });
    }
    if head_at(log_id, hashes, cp.length) != cp.head {
        return Err(LogError::CheckpointMismatch { length: cp.length });
    }
    Ok(())
}

/// Verify a stored chain with no checkpoint. This proves only internal consistency.
/// A truncated prefix of a valid chain passes it. Use [`Anchor`] to detect that.
pub fn verify_chain(log_id: &LogId, records: &[Record]) -> Result<Head, LogError> {
    let hashes = walk(log_id, records)?;
    Ok(head_of(log_id, &hashes))
}

fn head_of(log_id: &LogId, hashes: &[Hash]) -> Head {
    Head {
        length: hashes.len() as u64,
        head: head_at(log_id, hashes, hashes.len() as u64),
    }
}

/// An append-only log held in memory. Every mutation is checked first and applied
/// last, so a refused operation leaves the log exactly as it was.
#[derive(Debug, Clone)]
pub struct AuditLog {
    log_id: LogId,
    records: Vec<Record>,
    head: Hash,
}

impl AuditLog {
    pub fn new(log_id: LogId) -> Self {
        Self {
            head: genesis(&log_id),
            log_id,
            records: Vec::new(),
        }
    }

    /// Open a stored log. Verification is complete before the log is returned, and
    /// any failure refuses the whole log.
    pub fn open(log_id: LogId, records: Vec<Record>) -> Result<Self, LogError> {
        let hashes = walk(&log_id, &records)?;
        let head = head_at(&log_id, &hashes, hashes.len() as u64);
        Ok(Self {
            log_id,
            records,
            head,
        })
    }

    /// Append a payload. Its sequence number is the current length.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, LogError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(LogError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_PAYLOAD_BYTES,
            });
        }
        let seq = self.records.len() as u64;
        if seq == u64::MAX {
            return Err(LogError::Full);
        }
        let prev = self.head;
        let hash = record_hash(seq, &prev, payload);
        self.records.push(Record {
            seq,
            prev,
            payload: payload.to_vec(),
            hash,
        });
        self.head = hash;
        Ok(seq)
    }

    /// Append an already-formed record, for example one read back from storage or
    /// received from a peer. It must carry exactly the next sequence number, the
    /// current head as `prev`, and a correct hash.
    pub fn append_record(&mut self, record: Record) -> Result<u64, LogError> {
        let index = self.records.len() as u64;
        if index == u64::MAX {
            return Err(LogError::Full);
        }
        let hash = check_record(index, &self.head, &record)?;
        let seq = record.seq;
        self.records.push(record);
        self.head = hash;
        Ok(seq)
    }

    pub fn log_id(&self) -> LogId {
        self.log_id
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn head(&self) -> Head {
        Head {
            length: self.records.len() as u64,
            head: self.head,
        }
    }

    /// Issue a checkpoint for the current state. The key holder should do this, not
    /// the log writer. It is provided here for the anchor side of the protocol.
    pub fn checkpoint(&self, key: &[u8; 32]) -> Checkpoint {
        Checkpoint::issue(key, self.log_id, self.records.len() as u64, self.head)
    }
}

/// The verifier-side anchor for one log. It holds the authentication key and the
/// newest checkpoint it has accepted. The log writer cannot change either.
#[derive(Clone)]
pub struct Anchor {
    log_id: LogId,
    key: [u8; 32],
    latest: Option<Checkpoint>,
}

impl Anchor {
    pub fn new(log_id: LogId, key: [u8; 32]) -> Self {
        Self {
            log_id,
            key,
            latest: None,
        }
    }

    pub fn latest(&self) -> Option<&Checkpoint> {
        self.latest.as_ref()
    }

    pub(crate) fn log_id_of(&self) -> LogId {
        self.log_id
    }

    /// Rebuild an anchor from a checkpoint that the caller has already
    /// authenticated. Only [`crate::audit_store`] uses this, and it authenticates
    /// first.
    pub(crate) fn from_parts(log_id: LogId, key: [u8; 32], latest: Option<Checkpoint>) -> Self {
        Self {
            log_id,
            key,
            latest,
        }
    }

    /// Accept a newer checkpoint, but only if the records prove it. The checkpoint
    /// must authenticate, belong to this log, and match the chain. It must not be
    /// older than the latest accepted checkpoint, and it must extend that
    /// checkpoint's history. On any refusal the anchor is unchanged.
    pub fn advance(&mut self, cp: Checkpoint, records: &[Record]) -> Result<(), LogError> {
        cp.authenticate(&self.key)?;
        if cp.log_id != self.log_id {
            return Err(LogError::CheckpointForOtherLog);
        }
        let hashes = walk(&self.log_id, records)?;
        check_against(&self.log_id, &hashes, &cp)?;
        if let Some(latest) = &self.latest {
            if cp.length < latest.length {
                return Err(LogError::StaleCheckpoint {
                    latest: latest.length,
                    presented: cp.length,
                });
            }
            if cp.length == latest.length && cp.head != latest.head {
                return Err(LogError::ForkedCheckpoint { length: cp.length });
            }
            if cp.length > latest.length
                && head_at(&self.log_id, &hashes, latest.length) != latest.head
            {
                return Err(LogError::ForkedCheckpoint {
                    length: latest.length,
                });
            }
        }
        self.latest = Some(cp);
        Ok(())
    }

    /// Verify a stored log against the newest accepted checkpoint. It fails closed
    /// when there is no checkpoint, when the log is shorter than the checkpoint, and
    /// when the hash at the checkpoint length differs.
    pub fn verify(&self, records: &[Record]) -> Result<Head, LogError> {
        let Some(latest) = self.latest.as_ref() else {
            return Err(LogError::MissingCheckpoint);
        };
        let hashes = walk(&self.log_id, records)?;
        check_against(&self.log_id, &hashes, latest)?;
        Ok(head_of(&self.log_id, &hashes))
    }

    /// Verify against a checkpoint that the caller presents. The checkpoint must
    /// authenticate and must not be older than the one the anchor holds. A
    /// presented checkpoint that is newer than the anchored one is not stored. Use
    /// [`Anchor::advance`] to store it.
    pub fn verify_with(&self, records: &[Record], cp: &Checkpoint) -> Result<Head, LogError> {
        cp.authenticate(&self.key)?;
        if cp.log_id != self.log_id {
            return Err(LogError::CheckpointForOtherLog);
        }
        if let Some(latest) = &self.latest {
            if cp.length < latest.length {
                return Err(LogError::StaleCheckpoint {
                    latest: latest.length,
                    presented: cp.length,
                });
            }
            if cp.length == latest.length && cp.head != latest.head {
                return Err(LogError::ForkedCheckpoint { length: cp.length });
            }
        }
        let hashes = walk(&self.log_id, records)?;
        check_against(&self.log_id, &hashes, cp)?;
        Ok(head_of(&self.log_id, &hashes))
    }
}
