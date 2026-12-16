//! Host-owned checkpoint, an authenticated external anchor and a separate,
//! replayable receipt log.
//!
//! The receipt journal is a hash chain, so it only proves that its own bytes
//! are internally consistent. It cannot prove that its tail was not removed:
//! a chain that was truncated before its last record still replays cleanly
//! from the seed, and a writer that can replace the anchor file can make a
//! truncated chain look complete. The chain is therefore anchored outside of
//! itself.
//!
//! * `HostAnchor` keeps a MAC-protected checkpoint (`head`) that binds the
//!   seed, the chain head, the entry count and the tip of the receipt log.
//!   The MAC key is provisioned by the supervising host and stays outside the
//!   reach of the log-storage principal, so a forged checkpoint is refused
//!   even when it exactly matches the head of a truncated chain.
//! * `receipts` is an append-only log of the anchor updates. Every receipt is
//!   MAC-protected and links to its predecessor, so records cannot be
//!   rewritten in place, reordered or dropped without detection. The anchor
//!   pins the receipt sequence and tip, so the receipt count cannot be rolled
//!   back either.
//!
//! Verification is fail-closed and every rejection has its own classification:
//! [`AuditError::AnchorUnauthenticated`], [`AuditError::ReceiptLogCorrupt`],
//! [`AuditError::ReceiptMismatch`], [`AuditError::AnchorMismatch`] and
//! [`AuditError::InvalidChain`] are never interchangeable.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];
type Auth = Hmac<Sha256>;

const DOMAIN: &[u8] = b"Northstar receipt log v1\0";
const ANCHOR_DOMAIN: &[u8] = b"Northstar external anchor v1\0";
const RECEIPT_DOMAIN: &[u8] = b"Northstar anchor receipt v1\0";
const RECEIPT_HASH_DOMAIN: &[u8] = b"Northstar anchor receipt hash v1\0";
const MAGIC: &[u8; 8] = b"NSOSANC1";
const RECEIPT_MAGIC: &[u8; 8] = b"NSOSRCPT";
/// The authenticated checkpoint: magic, seed, entry count, chain head,
/// receipt sequence, receipt tip and the MAC over everything before it.
const HEAD_LEN: usize = 152;
/// The append-only receipt record: magic, sequence, entry count, chain head,
/// previous receipt tip, the MAC over those fields and the receipt hash.
const RECEIPT_LEN: usize = 152;
/// The name of the append-only receipt log inside the anchor directory.
const RECEIPTS: &str = "receipts";
/// The name of the anchor authentication key inside the anchor directory.
const KEY: &str = "key";

pub(crate) fn random() -> io::Result<Hash> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The authentication key of the external anchor.
///
/// The key is a secret of the supervising host. The log-storage principal
/// never receives it, so it cannot manufacture a checkpoint that the host
/// would accept. The bytes are cleared when the key is dropped.
#[derive(Clone)]
pub struct AnchorKey([u8; 32]);

impl AnchorKey {
    /// Draw a fresh key from the operating system entropy source.
    pub fn generate() -> io::Result<Self> {
        Ok(Self(random()?))
    }
    /// Use a key that was provisioned out of band by the supervising host.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// The raw key bytes. The host keeps them; the log principal does not.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for AnchorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnchorKey(<redacted>)")
    }
}

impl Drop for AnchorKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

fn mac(key: &AnchorKey, domain: &[u8], data: &[u8]) -> Hash {
    let mut mac = Auth::new_from_slice(key.as_bytes()).expect("hmac accepts any key length");
    mac.update(domain);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time MAC verification. A forged checkpoint fails here and never
/// reaches the chain comparison.
fn verify_mac(key: &AnchorKey, domain: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = Auth::new_from_slice(key.as_bytes()).expect("hmac accepts any key length");
    mac.update(domain);
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditHead {
    pub entries: u64,
    pub hash: Hash,
}

/// The state an authenticated anchor binds: the chain seed, the chain head,
/// the entry count and the tip of the append-only receipt log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorState {
    pub seed: Hash,
    pub head: AuditHead,
    pub receipt_seq: u64,
    pub receipt_tip: Hash,
}

/// The verified tip of the append-only receipt log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptState {
    pub seq: u64,
    pub head: AuditHead,
    pub tip: Hash,
}

#[derive(Debug)]
pub enum AuditError {
    Io(io::Error),
    InvalidAnchor,
    InvalidChain,
    AnchorMismatch,
    /// The anchor checkpoint is not authentic: it was forged, tampered with,
    /// or produced under a different key.
    AnchorUnauthenticated,
    /// The anchor key on disk does not match the provisioned key.
    AnchorKeyMismatch,
    /// The append-only receipt log was rewritten in place, reordered,
    /// truncated inside a record, or replaced by another file.
    ReceiptLogCorrupt,
    /// The anchor and the receipt log disagree: the receipt sequence or tip
    /// was rolled back, or the anchor does not describe the receipt tip.
    ReceiptMismatch,
    SharedDirectory,
    Poisoned,
}

impl From<io::Error> for AuditError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Only the supervising host opens this capability. Store it in a directory
/// where the log-storage principal has no write/rename or lock-file access.
/// The stable lock inode must not be deleted or replaced by administrators.
///
/// The directory holds three host-owned artifacts:
///
/// * `head` - the authenticated checkpoint of the chain,
/// * `receipts` - the append-only log of the checkpoint updates,
/// * `key` - the authentication key, readable only by the host.
pub struct HostAnchor {
    directory: PathBuf,
    dir: File,
    lock: File,
    key: AnchorKey,
}

impl Drop for HostAnchor {
    fn drop(&mut self) {
        // Dereference the flock explicitly. A concurrently forked child can
        // transiently inherit the open description until close-on-exec runs.
        let _ = fs2::FileExt::unlock(&self.lock);
    }
}

impl HostAnchor {
    /// Open the anchor with the key that is stored in the anchor directory.
    pub fn lock(directory: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::lock_inner(directory.as_ref(), None)
    }

    /// Open the anchor with a key that was provisioned out of band.
    ///
    /// The key is the root of trust of the external anchor: an adversary
    /// that may write the anchor directory still cannot forge a checkpoint
    /// without it.
    pub fn lock_with_key(directory: impl AsRef<Path>, key: AnchorKey) -> Result<Self, AuditError> {
        Self::lock_inner(directory.as_ref(), Some(key))
    }

    fn lock_inner(directory: &Path, key: Option<AnchorKey>) -> Result<Self, AuditError> {
        let directory = directory.canonicalize()?;
        let dir = File::open(&directory)?;
        let metadata = dir.metadata()?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(AuditError::InvalidAnchor);
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(directory.join("lock"))?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        let key = match key {
            Some(key) => Self::install_key(&directory, key)?,
            None => Self::load_or_create_key(&directory)?,
        };
        Ok(Self {
            directory,
            dir,
            lock,
            key,
        })
    }

    fn key_path(directory: &Path) -> PathBuf {
        directory.join(KEY)
    }

    /// Read the key that is already provisioned in the anchor directory.
    fn load_or_create_key(directory: &Path) -> Result<AnchorKey, AuditError> {
        match Self::read_key(directory) {
            Ok(Some(key)) => Ok(key),
            Ok(None) => {
                let key = AnchorKey::generate()?;
                Self::write_key(directory, &key)?;
                Ok(key)
            }
            Err(error) => Err(error),
        }
    }

    /// Install an out-of-band key. A key that is already on disk must be the
    /// same key: the host never silently replaces it.
    fn install_key(directory: &Path, key: AnchorKey) -> Result<AnchorKey, AuditError> {
        match Self::read_key(directory)? {
            Some(stored) if stored.as_bytes() != key.as_bytes() => {
                Err(AuditError::AnchorKeyMismatch)
            }
            Some(stored) => Ok(stored),
            None => {
                Self::write_key(directory, &key)?;
                Ok(key)
            }
        }
    }

    fn read_key(directory: &Path) -> Result<Option<AnchorKey>, AuditError> {
        let path = Self::key_path(directory);
        let mut file = match open_host_file(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                // A symlink at the key path would let the adversary choose the
                // key of the anchor; it is refused instead of followed.
                return Err(AuditError::InvalidAnchor);
            }
            Err(error) => return Err(error.into()),
        };
        verify_host_path(&file, &path)?;
        let metadata = file.metadata()?;
        if metadata.len() != 32 {
            return Err(AuditError::InvalidAnchor);
        }
        let mut bytes = [0; 32];
        file.read_exact(&mut bytes)?;
        Ok(Some(AnchorKey(bytes)))
    }

    fn write_key(directory: &Path, key: &AnchorKey) -> Result<(), AuditError> {
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(Self::key_path(directory))?;
        out.write_all(key.as_bytes())?;
        out.sync_all()?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }

    /// Load the authenticated checkpoint. A checkpoint that does not
    /// authenticate under the host key is never compared with the chain.
    fn load(&self) -> Result<AnchorState, AuditError> {
        let path = self.directory.join("head");
        let mut file = match open_host_file(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(AuditError::InvalidAnchor)
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                // A symlink at the anchor path is refused, never followed.
                return Err(AuditError::InvalidAnchor);
            }
            Err(error) => return Err(error.into()),
        };
        verify_host_path(&file, &path)?;
        if file.metadata()?.len() != HEAD_LEN as u64 {
            return Err(AuditError::InvalidAnchor);
        }
        let mut data = [0; HEAD_LEN];
        file.read_exact(&mut data)?;
        if &data[..8] != MAGIC {
            return Err(AuditError::InvalidAnchor);
        }
        if !verify_mac(
            &self.key,
            ANCHOR_DOMAIN,
            &data[..HEAD_LEN - 32],
            &data[HEAD_LEN - 32..],
        ) {
            return Err(AuditError::AnchorUnauthenticated);
        }
        Ok(AnchorState {
            seed: data[8..40].try_into().expect("32 bytes"),
            head: AuditHead {
                entries: u64::from_be_bytes(data[40..48].try_into().expect("8 bytes")),
                hash: data[48..80].try_into().expect("32 bytes"),
            },
            receipt_seq: u64::from_be_bytes(data[80..88].try_into().expect("8 bytes")),
            receipt_tip: data[88..120].try_into().expect("32 bytes"),
        })
    }

    /// Publish the authenticated checkpoint. The update is atomic: a
    /// temporary file is filled, flushed and renamed over the old one.
    fn persist(&self, state: &AnchorState) -> Result<(), AuditError> {
        let mut data = [0; HEAD_LEN];
        data[..8].copy_from_slice(MAGIC);
        data[8..40].copy_from_slice(&state.seed);
        data[40..48].copy_from_slice(&state.head.entries.to_be_bytes());
        data[48..80].copy_from_slice(&state.head.hash);
        data[80..88].copy_from_slice(&state.receipt_seq.to_be_bytes());
        data[88..120].copy_from_slice(&state.receipt_tip);
        let tag = mac(&self.key, ANCHOR_DOMAIN, &data[..HEAD_LEN - 32]);
        data[HEAD_LEN - 32..].copy_from_slice(&tag);
        let next = self.directory.join("head.next");
        // Only this locked host can touch this directory. A previous crash may
        // have left an uncommitted temp file; it is never loaded as an anchor.
        match fs::remove_file(&next) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&next)?;
        out.write_all(&data)?;
        out.sync_all()?;
        fs::rename(next, self.directory.join("head"))?;
        self.dir.sync_all()?;
        Ok(())
    }

    fn receipts_path(&self) -> PathBuf {
        self.directory.join(RECEIPTS)
    }

    /// Append one receipt to the append-only receipt log.
    ///
    /// The record is written with a single append on a file that was opened
    /// with `O_APPEND`, so it can only ever be added at the end. The receipt
    /// links to its predecessor and is MAC-protected, so it cannot be
    /// rewritten in place, reordered or forged.
    fn append_receipt(
        &self,
        seq: u64,
        chain: &AuditHead,
        previous: &Hash,
    ) -> Result<Hash, AuditError> {
        let mut data = [0; RECEIPT_LEN];
        data[..8].copy_from_slice(RECEIPT_MAGIC);
        data[8..16].copy_from_slice(&seq.to_be_bytes());
        data[16..24].copy_from_slice(&chain.entries.to_be_bytes());
        data[24..56].copy_from_slice(&chain.hash);
        data[56..88].copy_from_slice(previous);
        let tag = mac(&self.key, RECEIPT_DOMAIN, &data[..88]);
        data[88..120].copy_from_slice(&tag);
        let tip = receipt_hash(&data[..88], &tag);
        data[120..152].copy_from_slice(&tip);
        let mut file = OpenOptions::new()
            .append(true)
            .read(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(self.receipts_path())?;
        // One append on an O_APPEND file: the record cannot be interleaved
        // with another writer and it cannot land in the middle of the log.
        file.write_all(&data)?;
        file.sync_all()?;
        Ok(tip)
    }

    /// Read and verify the whole append-only receipt log.
    ///
    /// Every record is checked for its magic, its sequence number, its link
    /// to the previous record and its MAC. A rewritten, reordered, dropped
    /// or replaced record fails here.
    fn receipts(&self) -> Result<ReceiptState, AuditError> {
        let path = self.receipts_path();
        let mut data = Vec::new();
        match File::open(&path) {
            Ok(mut file) => {
                verify_receipt_path(&file, &path)?;
                file.read_to_end(&mut data)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        if data.len() % RECEIPT_LEN != 0 {
            // A partially written record is a torn receipt: never accepted.
            return Err(AuditError::ReceiptLogCorrupt);
        }
        let mut previous = [0; 32];
        let mut state = ReceiptState {
            seq: 0,
            head: AuditHead {
                entries: 0,
                hash: [0; 32],
            },
            tip: [0; 32],
        };
        for record in data.chunks_exact(RECEIPT_LEN) {
            if &record[..8] != RECEIPT_MAGIC {
                return Err(AuditError::ReceiptLogCorrupt);
            }
            let seq = u64::from_be_bytes(record[8..16].try_into().expect("8 bytes"));
            if seq != state.seq + 1 {
                // The receipt count was rolled back or a record was dropped.
                return Err(AuditError::ReceiptLogCorrupt);
            }
            if record[56..88] != previous[..] {
                // The record was reordered or spliced into the log.
                return Err(AuditError::ReceiptLogCorrupt);
            }
            if !verify_mac(&self.key, RECEIPT_DOMAIN, &record[..88], &record[88..120]) {
                // The record was rewritten in place or forged.
                return Err(AuditError::ReceiptLogCorrupt);
            }
            let tip = receipt_hash(&record[..88], &record[88..120]);
            if tip != record[120..152] {
                return Err(AuditError::ReceiptLogCorrupt);
            }
            state = ReceiptState {
                seq,
                head: AuditHead {
                    entries: u64::from_be_bytes(record[16..24].try_into().expect("8 bytes")),
                    hash: record[24..56].try_into().expect("32 bytes"),
                },
                tip,
            };
            previous = tip;
        }
        Ok(state)
    }

    /// The anchor and the receipt log must describe the same checkpoint.
    fn log_path(&self, path: &Path) -> Result<PathBuf, AuditError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        // A journal writer with rename permission in the log directory must
        // not be able to move/replace the directory that holds the anchor.
        if self.directory.starts_with(&parent) || parent.starts_with(&self.directory) {
            return Err(AuditError::SharedDirectory);
        }
        let actual = fs::metadata(&parent)?;
        let anchor = self.dir.metadata()?;
        if (actual.dev(), actual.ino()) == (anchor.dev(), anchor.ino()) {
            return Err(AuditError::SharedDirectory);
        }
        Ok(parent.join(path.file_name().ok_or(AuditError::InvalidChain)?))
    }
}

fn receipt_hash(body: &[u8], tag: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(RECEIPT_HASH_DOMAIN);
    hash.update(body);
    hash.update(tag);
    hash.finalize().into()
}

/// The anchor and the receipt log must describe the same checkpoint.
///
/// A rolled back receipt sequence, a rolled back anchor or an anchor that
/// does not describe the receipt tip are all refused here.
fn check_binding(state: &AnchorState, receipts: &ReceiptState) -> Result<(), AuditError> {
    if state.receipt_seq != receipts.seq || state.receipt_tip != receipts.tip {
        return Err(AuditError::ReceiptMismatch);
    }
    if receipts.seq != 0 && receipts.head != state.head {
        return Err(AuditError::ReceiptMismatch);
    }
    Ok(())
}

fn record_hasher(seed: Hash, entries: u64, previous: Hash, length: [u8; 4]) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(seed);
    hash.update(entries.to_be_bytes());
    hash.update(previous);
    hash.update(length);
    hash
}

fn link(seed: Hash, prev: AuditHead, body: &[u8]) -> Result<AuditHead, AuditError> {
    let entries = prev
        .entries
        .checked_add(1)
        .ok_or(AuditError::InvalidChain)?;
    let len = u32::try_from(body.len()).map_err(|_| AuditError::InvalidChain)?;
    let mut hash = record_hasher(seed, entries, prev.hash, len.to_be_bytes());
    hash.update(body);
    Ok(AuditHead {
        entries,
        hash: hash.finalize().into(),
    })
}

/// Trusted host coordinator. The log backend receives bytes only: the separately
/// provisioned anchor, its update authority and the signing key are never log records.
pub struct ReceiptAudit {
    anchor: HostAnchor,
    log: File,
    log_path: PathBuf,
    state: AnchorState,
    poisoned: bool,
}

impl ReceiptAudit {
    /// Explicit initialization. Never use as recovery or reset a missing head.
    pub fn create(path: impl AsRef<Path>, anchor: HostAnchor) -> Result<Self, AuditError> {
        let log_path = anchor.log_path(path.as_ref())?;
        if anchor.directory.join("head").try_exists()? {
            return Err(AuditError::InvalidAnchor);
        }
        if anchor.receipts_path().try_exists()? {
            return Err(AuditError::InvalidAnchor);
        }
        let log = OpenOptions::new()
            .append(true)
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .create_new(true)
            .mode(0o600)
            .open(&log_path)?;
        let seed = random()?;
        let head = AuditHead {
            entries: 0,
            hash: seed,
        };
        log.sync_all()?;
        File::open(log_path.parent().expect("canonical parent"))?.sync_all()?;
        // The genesis checkpoint is the first receipt of the append-only log.
        let tip = anchor.append_receipt(1, &head, &[0; 32])?;
        let state = AnchorState {
            seed,
            head,
            receipt_seq: 1,
            receipt_tip: tip,
        };
        anchor.persist(&state)?;
        Ok(Self {
            anchor,
            log,
            log_path,
            state,
            poisoned: false,
        })
    }

    /// Load trusted checkpoint first, then replay every record from genesis.
    /// A complete prefix or extra suffix is not accepted as recovery.
    pub fn open(path: impl AsRef<Path>, anchor: HostAnchor) -> Result<Self, AuditError> {
        let state = anchor.load()?;
        let receipts = anchor.receipts()?;
        check_binding(&state, &receipts)?;
        let log_path = anchor.log_path(path.as_ref())?;
        let mut log = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&log_path)?;
        verify_path(&log, &log_path)?;
        replay(&mut log, state.seed, state.head, &mut |_| {})?;
        Ok(Self {
            anchor,
            log,
            log_path,
            state,
            poisoned: false,
        })
    }

    pub fn head(&self) -> AuditHead {
        self.state.head
    }

    /// The authenticated checkpoint the host currently holds.
    pub fn anchor_state(&self) -> AnchorState {
        self.state
    }

    /// The number of receipts in the append-only receipt log.
    pub fn receipt_seq(&self) -> u64 {
        self.state.receipt_seq
    }

    /// Append one record to the chain and publish a new checkpoint.
    ///
    /// The record is written to the journal, one receipt is appended to the
    /// append-only receipt log and the authenticated checkpoint is published
    /// afterwards. The order is fixed and every step is flushed.
    pub fn append_record(&mut self, body: &[u8]) -> Result<AuditHead, AuditError> {
        self.commit(&[body])
    }

    /// Verify the persisted anchor and all journal bytes without changing either.
    pub fn verify(&mut self) -> Result<AuditHead, AuditError> {
        self.verified_small_records(|_| {})?;
        Ok(self.state.head)
    }

    pub(crate) fn issue_pair(
        &mut self,
        exit: &[u8],
        effects: &[u8],
    ) -> Result<AuditHead, AuditError> {
        self.commit(&[exit, effects])
    }

    /// Commit new records to the chain and publish one new checkpoint.
    ///
    /// The write order is fixed:
    ///
    /// 1. verify the anchor, the receipt log and the journal,
    /// 2. append the records to the journal and flush them,
    /// 3. replay the journal and confirm the new chain head,
    /// 4. append one receipt to the append-only receipt log and flush it,
    /// 5. publish the authenticated checkpoint that names the new receipt.
    ///
    /// A crash before step 5 completes leaves the artifacts inconsistent and
    /// the next open fails closed; it never repairs the suffix silently.
    pub(crate) fn commit(&mut self, entries: &[&[u8]]) -> Result<AuditHead, AuditError> {
        self.verify()?;
        self.poisoned = true;
        #[cfg(test)]
        crate::crash_recovery::checkpoint(crate::crash_recovery::Point::BeforeAppend, None);
        let mut last = self.state.head;
        for entry in entries {
            last = Self::append(&mut self.log, self.state.seed, last, entry)?;
        }
        self.log.sync_all()?;
        verify_path(&self.log, &self.log_path)?;
        self.log.seek(SeekFrom::Start(0))?;
        replay(&mut self.log, self.state.seed, last, &mut |_| {})?;
        #[cfg(test)]
        crate::crash_recovery::checkpoint(crate::crash_recovery::Point::BeforeAnchor, None);
        let seq = self
            .state
            .receipt_seq
            .checked_add(1)
            .ok_or(AuditError::ReceiptMismatch)?;
        let tip = self
            .anchor
            .append_receipt(seq, &last, &self.state.receipt_tip)?;
        #[cfg(test)]
        crate::crash_recovery::checkpoint(crate::crash_recovery::Point::AfterReceipt, None);
        let state = AnchorState {
            seed: self.state.seed,
            head: last,
            receipt_seq: seq,
            receipt_tip: tip,
        };
        self.anchor.persist(&state)?;
        #[cfg(test)]
        crate::crash_recovery::checkpoint(crate::crash_recovery::Point::AfterAnchor, None);
        self.state = state;
        self.poisoned = false;
        Ok(last)
    }

    pub(crate) fn verified_small_records(
        &mut self,
        mut visit: impl FnMut(&[u8]),
    ) -> Result<(), AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        self.poisoned = true;
        let state = self.anchor.load()?;
        let receipts = self.anchor.receipts()?;
        check_binding(&state, &receipts)?;
        if state != self.state {
            // The anchor was replaced behind the back of this handle.
            return Err(AuditError::AnchorMismatch);
        }
        verify_path(&self.log, &self.log_path)?;
        self.log.seek(SeekFrom::Start(0))?;
        replay(&mut self.log, state.seed, state.head, &mut visit)?;
        self.poisoned = false;
        Ok(())
    }

    fn append(
        log: &mut File,
        seed: Hash,
        prev: AuditHead,
        body: &[u8],
    ) -> Result<AuditHead, AuditError> {
        let next = link(seed, prev, body)?;
        log.write_all(&(body.len() as u32).to_be_bytes())?;
        log.write_all(&prev.hash)?;
        // Test a real, persisted short frame after the first complete receipt.
        #[cfg(test)]
        if prev.entries == 1 {
            crate::crash_recovery::checkpoint(
                crate::crash_recovery::Point::PartialAppend,
                Some(log),
            );
        }
        log.write_all(body)?;
        log.write_all(&next.hash)?;
        Ok(next)
    }
}

fn verify_path(log: &File, path: &Path) -> Result<(), AuditError> {
    let file = log.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !file.is_file()
        || file.nlink() != 1
        || (file.dev(), file.ino()) != (current.dev(), current.ino())
    {
        return Err(AuditError::InvalidChain);
    }
    Ok(())
}

/// Open a host-owned artifact without ever following a symlink.
///
/// The anchor checkpoint and its key are the root of trust of the external
/// anchor. A symlink at one of those paths would let an adversary that can
/// write the anchor directory point the host at a file it controls, so the
/// link is refused instead of followed.
fn open_host_file(path: &Path) -> io::Result<File> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => Ok(file),
        // A symlink is reported as ELOOP and is never resolved.
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host artifact is a symlink and is not followed",
        )),
        Err(error) => Err(error),
    }
}

/// A host-owned artifact must be a plain file that is reached by exactly one
/// name. A substituted, hard linked or renamed artifact is refused.
fn verify_host_path(file: &File, path: &Path) -> Result<(), AuditError> {
    let metadata = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || (metadata.dev(), metadata.ino()) != (current.dev(), current.ino())
    {
        return Err(AuditError::InvalidAnchor);
    }
    Ok(())
}

/// The receipt log is host-owned: it is never readable by the log-storage
/// principal and it is never replaced by another file.
fn verify_receipt_path(file: &File, path: &Path) -> Result<(), AuditError> {
    let metadata = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || (metadata.dev(), metadata.ino()) != (current.dev(), current.ino())
    {
        return Err(AuditError::ReceiptLogCorrupt);
    }
    Ok(())
}

fn replay(
    log: &mut File,
    seed: Hash,
    expected: AuditHead,
    small: &mut impl FnMut(&[u8]),
) -> Result<AuditHead, AuditError> {
    let mut head = AuditHead {
        entries: 0,
        hash: seed,
    };
    let mut remaining = log.metadata()?.len();
    while remaining != 0 {
        if remaining < 68 {
            return Err(AuditError::InvalidChain);
        }
        let mut length = [0; 4];
        log.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length);
        if u64::from(length) > remaining - 68 {
            return Err(AuditError::InvalidChain);
        }
        let mut previous = [0; 32];
        log.read_exact(&mut previous)?;
        if previous != head.hash {
            return Err(AuditError::InvalidChain);
        }
        let entries = head
            .entries
            .checked_add(1)
            .ok_or(AuditError::InvalidChain)?;
        let mut hash = record_hasher(seed, entries, previous, length.to_be_bytes());
        // Bounded replay scratch space even for adversarial record lengths.
        let mut left = length as usize;
        let mut buffer = [0; 8192];
        while left != 0 {
            let n = left.min(buffer.len());
            log.read_exact(&mut buffer[..n])?;
            hash.update(&buffer[..n]);
            if length <= 256 {
                small(&buffer[..n]);
            }
            left -= n;
        }
        let mut stored = [0; 32];
        log.read_exact(&mut stored)?;
        let computed: Hash = hash.finalize().into();
        if stored != computed {
            return Err(AuditError::InvalidChain);
        }
        head = AuditHead {
            entries,
            hash: computed,
        };
        remaining -= 68 + u64::from(length);
    }
    if log.read(&mut [0])? != 0 || head != expected {
        return Err(AuditError::AnchorMismatch);
    }
    Ok(head)
}
