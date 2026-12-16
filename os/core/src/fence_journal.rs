//! Durable fence state (task 29). Closes the restart gap left by task 28.
//!
//! A [`FencedResource`] keeps its fence in memory. This module stores the durable
//! part, [`FenceState`], as one fixed-size record in a directory:
//!
//! - every change is written to a temporary file, flushed with `fsync`, renamed over
//!   the state file, and the directory is flushed. Readers see either the old state or
//!   the new one, never a mix;
//! - a change is committed in memory only after its persist succeeds, so a token is
//!   handed out only after it is on disk. A crash after the persist but before the
//!   handout skips that token, which is safe. Handing out before persisting is not
//!   possible through this API;
//! - a failed persist poisons the resource, which then refuses every operation until
//!   it is reopened;
//! - opening never resets a state that exists. A state that is missing when the caller
//!   expects one is refused, and a state that is truncated, has a bad checksum, or
//!   violates the fence invariants is refused.
//!
//! Std only, no new dependencies. The record is protected by SHA-256 against damage,
//! not against an attacker who can rewrite the directory. See the README for limits.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use sha2::{Digest, Sha256};

use crate::{
    lease_fence::{Fence, FenceError, FenceJournal, FenceState, FencedResource, HolderId, Lease},
    revocation::Clock,
};

const MAGIC: &[u8; 6] = b"NSFT1\0";
const CHECKSUM_LEN: usize = 32;
/// magic (6) + issued (8) + last_at (8) + flag (1) + holder (8) + token (8) +
/// expires_at (8) + checksum (32).
pub const STATE_LEN: usize = 6 + 8 + 8 + 1 + 8 + 8 + 8 + CHECKSUM_LEN;
const BODY_LEN: usize = STATE_LEN - CHECKSUM_LEN;
const STATE_FILE: &str = "fence.state";
const TEMP_FILE: &str = "fence.state.tmp";

/// Why a stored state cannot be read. Every variant is a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptKind {
    /// Shorter than one encoded state.
    Truncated,
    /// Longer than one encoded state. Trailing bytes are never ignored.
    TooLong,
    /// The magic does not identify a fence state of this version.
    BadMagic,
    /// The checksum does not match the record. Damage or tampering.
    BadChecksum,
    /// A field that must be zero when no lease is held is not, or the lease flag
    /// has an unknown value.
    NonCanonical,
}

/// Whether the caller expects a state to exist. The caller knows this from its own
/// records. The fence cannot know it from the directory alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// No state yet is normal. If a state exists, it is loaded, never reset.
    Fresh,
    /// A state must exist. If it is missing, opening is refused.
    Existing,
}

/// Why a durable fence cannot be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    Io(io::ErrorKind),
    Corrupt(CorruptKind),
    /// `Expect::Existing` was given, but no state file exists.
    StateMissing,
    /// The state decodes, but it violates the fence invariants.
    Fence(FenceError),
}

impl From<io::Error> for OpenError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// The file journal. It owns one directory and persists each state with an atomic
/// replace.
#[derive(Debug)]
pub struct FileJournal {
    dir: PathBuf,
}

impl FileJournal {
    /// A journal over `dir`. The directory is created by [`open`], not here.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn persist_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        let temp = self.dir.join(TEMP_FILE);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::rename(&temp, self.dir.join(STATE_FILE))?;
        File::open(&self.dir)?.sync_all()
    }
}

impl FenceJournal for FileJournal {
    fn persist(&mut self, state: &FenceState) -> Result<(), FenceError> {
        self.persist_bytes(&encode(state))
            .map_err(|_| FenceError::Persist)
    }
}

/// Open the durable fence in `dir`, reading time from `clock`.
pub fn open(
    dir: &Path,
    clock: Arc<dyn Clock>,
    expect: Expect,
) -> Result<FencedResource, OpenError> {
    fs::create_dir_all(dir)?;
    let journal = FileJournal {
        dir: dir.to_path_buf(),
    };
    let path = dir.join(STATE_FILE);
    match fs::read(&path) {
        Ok(bytes) => {
            let state = decode(&bytes)?;
            FencedResource::restore(clock, state, Box::new(journal)).map_err(OpenError::Fence)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if expect == Expect::Existing {
                return Err(OpenError::StateMissing);
            }
            let state = FenceState {
                issued: 0,
                current: None,
                last_at: clock.now_millis(),
            };
            journal.persist_bytes(&encode(&state))?;
            FencedResource::restore(clock, state, Box::new(journal)).map_err(OpenError::Fence)
        }
        Err(error) => Err(error.into()),
    }
}

/// Encode a state as one fixed-size record with a trailing checksum.
pub fn encode(state: &FenceState) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATE_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&state.issued.to_be_bytes());
    out.extend_from_slice(&state.last_at.to_be_bytes());
    match state.current {
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 24]);
        }
        Some(lease) => {
            out.push(1);
            out.extend_from_slice(&lease.holder.0.to_be_bytes());
            out.extend_from_slice(&lease.token.0.to_be_bytes());
            out.extend_from_slice(&lease.expires_at.to_be_bytes());
        }
    }
    debug_assert_eq!(out.len(), BODY_LEN);
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    out
}

/// Decode and check one record. The checksum is verified before any field is read.
pub fn decode(bytes: &[u8]) -> Result<FenceState, OpenError> {
    if bytes.len() < STATE_LEN {
        return Err(OpenError::Corrupt(CorruptKind::Truncated));
    }
    if bytes.len() > STATE_LEN {
        return Err(OpenError::Corrupt(CorruptKind::TooLong));
    }
    if &bytes[..MAGIC.len()] != MAGIC {
        return Err(OpenError::Corrupt(CorruptKind::BadMagic));
    }
    let (body, sum) = bytes.split_at(BODY_LEN);
    if Sha256::digest(body).as_slice() != sum {
        return Err(OpenError::Corrupt(CorruptKind::BadChecksum));
    }
    let word = |at: usize| u64::from_be_bytes(body[at..at + 8].try_into().expect("8 bytes"));
    let issued = word(6);
    let last_at = word(14);
    let holder = word(23);
    let token = word(31);
    let expires_at = word(39);
    let current = match body[22] {
        0 => {
            if holder != 0 || token != 0 || expires_at != 0 {
                return Err(OpenError::Corrupt(CorruptKind::NonCanonical));
            }
            None
        }
        1 => Some(Lease {
            holder: HolderId(holder),
            token: Fence(token),
            expires_at,
        }),
        _ => return Err(OpenError::Corrupt(CorruptKind::NonCanonical)),
    };
    Ok(FenceState {
        issued,
        current,
        last_at,
    })
}
