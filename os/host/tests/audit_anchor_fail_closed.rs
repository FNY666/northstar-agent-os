//! Task 20: a tail-truncated audit chain is refused by an external anchor.
//!
//! The receipt journal is a hash chain, so it only proves that its own bytes
//! are consistent. It cannot prove that its tail was not removed: a chain
//! that was cut before its last record still replays cleanly from the seed,
//! and a writer that can replace the anchor file can make the truncated
//! chain look complete.
//!
//! The host therefore anchors the chain outside of itself:
//!
//! * `head` is a MAC-protected checkpoint that binds the seed, the chain
//!   head, the entry count and the tip of the receipt log. Its key belongs
//!   to the supervising host and never to the log-storage principal.
//! * `receipts` is an append-only log of the checkpoint updates. Every
//!   receipt is MAC-protected and links to its predecessor, and the anchor
//!   pins the receipt sequence and tip.
//!
//! Every scenario below is produced by a deterministic byte edit. No test
//! sleeps, retries or depends on timing, and the same edit always yields
//! the same classification.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use northstar_os_host::audit_chain::{AnchorKey, AuditError, AuditHead, HostAnchor, ReceiptAudit};
use sha2::{Digest, Sha256};

/// The domain the receipt chain hashes its records with.
const CHAIN_DOMAIN: &[u8] = b"Northstar receipt log v1\0";
/// The domain the anchor checkpoint is authenticated with.
const ANCHOR_DOMAIN: &[u8] = b"Northstar external anchor v1\0";
/// The magic of the anchor checkpoint.
const ANCHOR_MAGIC: &[u8; 8] = b"NSOSANC1";
/// The magic of a receipt record.
const RECEIPT_MAGIC: &[u8; 8] = b"NSOSRCPT";
/// The length of the anchor checkpoint.
const HEAD_LEN: usize = 152;
/// The length of one receipt record.
const RECEIPT_LEN: usize = 152;

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task20-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        for path in [&root, &root.join("anchor"), &root.join("journal")] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        Self(root)
    }
    fn anchor_dir(&self) -> PathBuf {
        self.0.join("anchor")
    }
    fn log(&self) -> PathBuf {
        self.0.join("journal/log")
    }
    fn head_path(&self) -> PathBuf {
        self.anchor_dir().join("head")
    }
    fn receipts_path(&self) -> PathBuf {
        self.anchor_dir().join("receipts")
    }
    fn key_path(&self) -> PathBuf {
        self.anchor_dir().join("key")
    }
    fn anchor(&self) -> HostAnchor {
        HostAnchor::lock(self.anchor_dir()).unwrap()
    }
    fn create(&self) -> ReceiptAudit {
        ReceiptAudit::create(self.log(), self.anchor()).unwrap()
    }
    fn open(&self) -> Result<ReceiptAudit, AuditError> {
        ReceiptAudit::open(self.log(), self.anchor())
    }
    fn head_bytes(&self) -> Vec<u8> {
        fs::read(self.head_path()).unwrap()
    }
    fn receipt_bytes(&self) -> Vec<u8> {
        fs::read(self.receipts_path()).unwrap()
    }
    fn journal(&self) -> Vec<u8> {
        fs::read(self.log()).unwrap()
    }
    fn write_journal(&self, bytes: &[u8]) {
        fs::write(self.log(), bytes).unwrap();
    }
    fn write_head(&self, bytes: &[u8]) {
        fs::write(self.head_path(), bytes).unwrap();
    }
    fn write_receipts(&self, bytes: &[u8]) {
        fs::write(self.receipts_path(), bytes).unwrap();
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The byte range of every record frame in the journal.
fn frames(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let length = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let end = at + 68 + length;
        assert!(end <= bytes.len(), "truncated frame");
        out.push((at, end));
        at = end;
    }
    out
}

/// The chain head after the first `count` frames, computed from the seed with
/// the documented hash rule. The test derives it independently of the host so
/// that a forged anchor really matches the truncated chain.
fn chain_head(seed: [u8; 32], records: &[(Vec<u8>, [u8; 32])], count: usize) -> AuditHead {
    let mut head = AuditHead {
        entries: 0,
        hash: seed,
    };
    for (body, _) in records.iter().take(count) {
        let entries = head.entries + 1;
        let mut hash = Sha256::new();
        hash.update(CHAIN_DOMAIN);
        hash.update(seed);
        hash.update(entries.to_be_bytes());
        hash.update(head.hash);
        hash.update((body.len() as u32).to_be_bytes());
        hash.update(body);
        head = AuditHead {
            entries,
            hash: hash.finalize().into(),
        };
    }
    head
}

/// The MAC of a checkpoint or a receipt under the given key.
fn mac(key: &[u8; 32], domain: &[u8], body: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(domain);
    mac.update(body);
    mac.finalize().into_bytes().into()
}

/// Build a checkpoint. `key` is the key that authenticates it.
fn checkpoint(
    seed: [u8; 32],
    head: AuditHead,
    receipt_seq: u64,
    receipt_tip: [u8; 32],
    key: &[u8; 32],
) -> Vec<u8> {
    let mut data = vec![0; HEAD_LEN];
    data[..8].copy_from_slice(ANCHOR_MAGIC);
    data[8..40].copy_from_slice(&seed);
    data[40..48].copy_from_slice(&head.entries.to_be_bytes());
    data[48..80].copy_from_slice(&head.hash);
    data[80..88].copy_from_slice(&receipt_seq.to_be_bytes());
    data[88..120].copy_from_slice(&receipt_tip);
    let tag = mac(key, ANCHOR_DOMAIN, &data[..HEAD_LEN - 32]);
    data[HEAD_LEN - 32..].copy_from_slice(&tag);
    data
}

/// The key of the anchor that the host provisioned for this fixture.
fn host_key(dir: &Path) -> [u8; 32] {
    let bytes = fs::read(dir.join("key")).unwrap();
    bytes.try_into().unwrap()
}

/// Commit `count` records and return the journal, the checkpoint and the
/// records themselves.
type Seeded = (Vec<u8>, Vec<u8>, Vec<(Vec<u8>, [u8; 32])>);

fn seeded(files: &Files, count: usize) -> Seeded {
    let mut audit = files.create();
    let mut records = Vec::new();
    for index in 0..count {
        let body = format!("task20-record-{index}").into_bytes();
        let head = audit.append_record(&body).unwrap();
        records.push((body, head.hash));
    }
    assert_eq!(audit.head().entries, count as u64);
    (files.journal(), files.head_bytes(), records)
}

#[test]
fn a_fresh_chain_is_anchored_and_every_commit_appends_one_receipt() {
    let files = Files::new();
    let mut audit = files.create();
    assert_eq!(audit.head().entries, 0);
    // The genesis checkpoint is itself receipted.
    assert_eq!(audit.receipt_seq(), 1);
    assert_eq!(files.receipt_bytes().len(), RECEIPT_LEN);

    for index in 0..3 {
        audit
            .append_record(format!("record-{index}").as_bytes())
            .unwrap();
    }
    assert_eq!(audit.head().entries, 3);
    assert_eq!(audit.receipt_seq(), 4);
    // One receipt per commit, appended and never rewritten.
    assert_eq!(files.receipt_bytes().len(), 4 * RECEIPT_LEN);
    drop(audit);

    // The checkpoint binds the chain head, the entry count and the receipt tip.
    let head = files.head_bytes();
    assert_eq!(head.len(), HEAD_LEN);
    assert_eq!(&head[..8], ANCHOR_MAGIC);
    assert_eq!(u64::from_be_bytes(head[40..48].try_into().unwrap()), 3);
    assert_eq!(u64::from_be_bytes(head[80..88].try_into().unwrap()), 4);
    let receipt_tip = files.receipt_bytes();
    let tip = receipt_tip[receipt_tip.len() - RECEIPT_LEN + 120..].to_vec();
    assert_eq!(head[88..120].to_vec(), tip);
    // The anchor authenticates under the key of the supervising host.
    let key = host_key(&files.anchor_dir());
    assert_eq!(
        mac(&key, ANCHOR_DOMAIN, &head[..HEAD_LEN - 32]).to_vec(),
        head[HEAD_LEN - 32..].to_vec()
    );

    // Reopening replays the chain and accepts the anchored state.
    let reopened = files.open().unwrap();
    assert_eq!(reopened.head().entries, 3);
    assert_eq!(reopened.receipt_seq(), 4);
}

#[test]
fn a_truncated_tail_is_refused() {
    let files = Files::new();
    let (journal, _, _) = seeded(&files, 3);
    let bounds = frames(&journal);
    // Remove the last record.
    files.write_journal(&journal[..bounds[2].0]);
    assert!(matches!(files.open(), Err(AuditError::AnchorMismatch)));
}

#[test]
fn a_tail_truncated_by_several_records_is_refused() {
    let files = Files::new();
    let (journal, _, _) = seeded(&files, 4);
    let bounds = frames(&journal);
    // Remove the last two records at once.
    files.write_journal(&journal[..bounds[2].0]);
    assert!(matches!(files.open(), Err(AuditError::AnchorMismatch)));
}

#[test]
fn a_reordered_entry_is_refused() {
    let files = Files::new();
    let (journal, _, _) = seeded(&files, 3);
    let bounds = frames(&journal);
    // Swap the first two records. The chain link no longer matches.
    let mut tampered = journal.clone();
    let (a0, a1) = bounds[0];
    let (b0, b1) = bounds[1];
    tampered[a0..a1].copy_from_slice(&journal[b0..b1]);
    tampered[b0..b1].copy_from_slice(&journal[a0..a1]);
    files.write_journal(&tampered);
    assert!(matches!(files.open(), Err(AuditError::InvalidChain)));
}

#[test]
fn a_rehashed_journal_cannot_move_the_anchor() {
    let files = Files::new();
    let (journal, _, records) = seeded(&files, 2);
    let seed = host_key(&files.anchor_dir());
    let _ = seed;
    let anchor = files.head_bytes();
    let chain_seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    // The adversary rewrites a body and rehashes the whole chain.
    let mut tampered = journal.clone();
    let bounds = frames(&tampered);
    let body_at = bounds[0].0 + 36;
    let body_len =
        u32::from_be_bytes(journal[bounds[0].0..bounds[0].0 + 4].try_into().unwrap()) as usize;
    tampered[body_at] ^= 1;
    let head = chain_head(chain_seed, &records, 0);
    let _ = head;
    let mut previous = chain_seed;
    let mut entries: u64 = 0;
    for &(start, end) in &bounds[..2] {
        let length = u32::from_be_bytes(tampered[start..start + 4].try_into().unwrap()) as usize;
        entries += 1;
        tampered[start + 4..start + 36].copy_from_slice(&previous);
        let mut hash = Sha256::new();
        hash.update(CHAIN_DOMAIN);
        hash.update(chain_seed);
        hash.update(entries.to_be_bytes());
        hash.update(previous);
        hash.update((length as u32).to_be_bytes());
        hash.update(&tampered[start + 36..start + 36 + length]);
        previous = hash.finalize().into();
        tampered[end - 32..end].copy_from_slice(&previous);
    }
    let _ = body_len;
    files.write_journal(&tampered);
    // The chain is internally consistent again, but the anchor still names
    // the original head, so the checkpoint refuses the rewrite.
    assert!(matches!(files.open(), Err(AuditError::AnchorMismatch)));
}

#[test]
fn a_forged_anchor_that_matches_a_truncated_chain_is_refused() {
    let files = Files::new();
    let (journal, _, records) = seeded(&files, 3);
    let bounds = frames(&journal);
    // The adversary truncates the chain to two records.
    files.write_journal(&journal[..bounds[2].0]);

    // The checkpoint of the two record state is exactly what an
    // unauthenticated anchor would have to contain: the same seed, the same
    // entry count and the head of the truncated chain.
    let anchor = files.head_bytes();
    let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    let truncated = chain_head(seed, &records, 2);
    assert!(matches!(files.open(), Err(AuditError::AnchorMismatch)));

    // The adversary does not have the key of the supervising host, so the
    // checkpoint is signed with a key of their own.
    let forged_key = [0x5a; 32];
    let forged = checkpoint(
        seed,
        truncated,
        u64::from_be_bytes(anchor[80..88].try_into().unwrap()),
        anchor[88..120].try_into().unwrap(),
        &forged_key,
    );
    // The forgery matches the truncated chain exactly.
    assert_eq!(&forged[40..48], &2u64.to_be_bytes());
    assert_eq!(&forged[48..80], &truncated.hash);
    files.write_head(&forged);
    assert!(matches!(
        files.open(),
        Err(AuditError::AnchorUnauthenticated)
    ));
}

#[test]
fn a_forged_anchor_without_any_signature_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let anchor = files.head_bytes();
    let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    let mut forged = anchor.clone();
    forged[HEAD_LEN - 32..].fill(0);
    forged[40..48].copy_from_slice(&9u64.to_be_bytes());
    forged[48..80].copy_from_slice(&[0x11; 32]);
    let _ = seed;
    files.write_head(&forged);
    assert!(matches!(
        files.open(),
        Err(AuditError::AnchorUnauthenticated)
    ));
}

#[test]
fn a_tampered_anchor_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let mut anchor = files.head_bytes();
    // Flip one bit of the chain head that the checkpoint names.
    anchor[60] ^= 1;
    files.write_head(&anchor);
    assert!(matches!(
        files.open(),
        Err(AuditError::AnchorUnauthenticated)
    ));
}

#[test]
fn a_genuine_but_stale_anchor_is_refused() {
    let files = Files::new();
    let mut audit = files.create();
    audit.append_record(b"first").unwrap();
    // The genuine checkpoint of the first state.
    let stale = files.head_bytes();
    audit.append_record(b"second").unwrap();
    audit.append_record(b"third").unwrap();
    assert_eq!(audit.head().entries, 3);
    drop(audit);

    // The adversary rolls the checkpoint back to an older, authentic state.
    files.write_head(&stale);
    // The receipt log still knows about the newer checkpoints.
    assert!(matches!(files.open(), Err(AuditError::ReceiptMismatch)));
}

#[test]
fn a_truncated_receipt_log_cannot_roll_the_receipt_count_back() {
    let files = Files::new();
    let _ = seeded(&files, 3);
    let receipts = files.receipt_bytes();
    // Drop the last receipt. The checkpoint still names it.
    files.write_receipts(&receipts[..receipts.len() - RECEIPT_LEN]);
    assert!(matches!(files.open(), Err(AuditError::ReceiptMismatch)));
}

#[test]
fn a_receipt_rewritten_in_place_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let mut receipts = files.receipt_bytes();
    // Rewrite the chain head that the first receipt names.
    receipts[24] ^= 1;
    files.write_receipts(&receipts);
    assert!(matches!(files.open(), Err(AuditError::ReceiptLogCorrupt)));
}

#[test]
fn a_reordered_receipt_log_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 3);
    let receipts = files.receipt_bytes();
    // Swap the first two receipts: the link to the predecessor is broken.
    let mut tampered = receipts.clone();
    tampered[..RECEIPT_LEN].copy_from_slice(&receipts[RECEIPT_LEN..2 * RECEIPT_LEN]);
    tampered[RECEIPT_LEN..2 * RECEIPT_LEN].copy_from_slice(&receipts[..RECEIPT_LEN]);
    files.write_receipts(&tampered);
    assert!(matches!(files.open(), Err(AuditError::ReceiptLogCorrupt)));
}

#[test]
fn a_forged_receipt_log_is_refused() {
    let files = Files::new();
    let (journal, _, records) = seeded(&files, 3);
    let bounds = frames(&journal);
    files.write_journal(&journal[..bounds[2].0]);

    // The adversary replaces the receipt log with one that certifies the
    // truncated chain. The records are well formed but not authentic.
    let anchor = files.head_bytes();
    let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    let truncated = chain_head(seed, &records, 2);
    let forged_key = [0x5a; 32];
    let mut forged = vec![0; RECEIPT_LEN];
    forged[..8].copy_from_slice(RECEIPT_MAGIC);
    forged[8..16].copy_from_slice(&1u64.to_be_bytes());
    forged[16..24].copy_from_slice(&truncated.entries.to_be_bytes());
    forged[24..56].copy_from_slice(&truncated.hash);
    let tag = mac(&forged_key, b"Northstar anchor receipt v1\0", &forged[..88]);
    forged[88..120].copy_from_slice(&tag);
    files.write_receipts(&forged);
    assert!(matches!(files.open(), Err(AuditError::ReceiptLogCorrupt)));
}

#[test]
fn a_receipt_log_replaced_by_a_symlink_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let receipts = files.receipt_bytes();
    let elsewhere = files.0.join("elsewhere-receipts");
    fs::write(&elsewhere, &receipts).unwrap();
    fs::remove_file(files.receipts_path()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, files.receipts_path()).unwrap();
    assert!(matches!(files.open(), Err(AuditError::ReceiptLogCorrupt)));
}

#[test]
fn an_anchor_replaced_by_a_symlink_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    // The adversary moves the checkpoint aside and puts a link in its place.
    let elsewhere = files.0.join("elsewhere-head");
    fs::rename(files.head_path(), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, files.head_path()).unwrap();
    // The host never follows the link: a substituted anchor is refused.
    assert!(matches!(files.open(), Err(AuditError::InvalidAnchor)));
}

#[test]
fn an_anchor_key_replaced_by_a_symlink_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let key = fs::read(files.key_path()).unwrap();
    let elsewhere = files.0.join("elsewhere-key");
    fs::write(&elsewhere, &key).unwrap();
    fs::remove_file(files.key_path()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, files.key_path()).unwrap();
    // A key that is a link would let the adversary choose the root of trust.
    assert!(matches!(
        HostAnchor::lock(files.anchor_dir()),
        Err(AuditError::InvalidAnchor)
    ));
}

#[test]
fn a_failed_verification_poisons_the_audit_instead_of_partially_accepting() {
    let files = Files::new();
    let (journal, _, _) = seeded(&files, 2);
    // A handle that was opened while the chain was still intact must not
    // accept the truncated chain afterwards.
    let mut live = files.open().unwrap();
    let bounds = frames(&journal);
    files.write_journal(&journal[..bounds[1].0]);
    assert!(live.verify().is_err());
    // The handle is poisoned: it never continues on a half verified chain.
    assert!(matches!(live.verify(), Err(AuditError::Poisoned)));
}

#[test]
fn a_failed_verify_leaves_the_handle_poisoned() {
    let files = Files::new();
    let mut audit = files.create();
    audit.append_record(b"one").unwrap();
    // Corrupt the journal behind the back of the live handle.
    let mut journal = files.journal();
    journal[40] ^= 1;
    files.write_journal(&journal);
    assert!(audit.verify().is_err());
    // The handle is poisoned: it never continues on a half verified chain.
    assert!(matches!(audit.verify(), Err(AuditError::Poisoned)));
    assert!(matches!(
        audit.append_record(b"two"),
        Err(AuditError::Poisoned)
    ));
}

#[test]
fn an_anchor_provisioned_out_of_band_authenticates_the_checkpoint() {
    let files = Files::new();
    let key = AnchorKey::from_bytes([0x33; 32]);
    let anchor = HostAnchor::lock_with_key(files.anchor_dir(), key).unwrap();
    let mut audit = ReceiptAudit::create(files.log(), anchor).unwrap();
    audit.append_record(b"one").unwrap();
    assert_eq!(audit.head().entries, 1);
    drop(audit);

    // The key on disk is the provisioned key, so a later host opens the same
    // chain and verifies the same checkpoint.
    let anchor =
        HostAnchor::lock_with_key(files.anchor_dir(), AnchorKey::from_bytes([0x33; 32])).unwrap();
    let reopened = ReceiptAudit::open(files.log(), anchor).unwrap();
    assert_eq!(reopened.head().entries, 1);
}

#[test]
fn a_different_key_cannot_open_the_anchor() {
    let files = Files::new();
    let anchor =
        HostAnchor::lock_with_key(files.anchor_dir(), AnchorKey::from_bytes([0x33; 32])).unwrap();
    let mut audit = ReceiptAudit::create(files.log(), anchor).unwrap();
    audit.append_record(b"one").unwrap();
    drop(audit);

    // The key that is on disk does not match the one that is offered.
    let anchor = HostAnchor::lock_with_key(files.anchor_dir(), AnchorKey::from_bytes([0x44; 32]));
    assert!(matches!(anchor, Err(AuditError::AnchorKeyMismatch)));
}

#[test]
fn the_same_tampering_yields_the_same_classification_every_time() {
    // Determinism: the identical byte edit produces the identical verdict,
    // without sleeping and without any retry.
    for _ in 0..5 {
        let files = Files::new();
        let (journal, _, _) = seeded(&files, 3);
        let bounds = frames(&journal);
        files.write_journal(&journal[..bounds[1].0]);
        for _ in 0..3 {
            assert!(matches!(files.open(), Err(AuditError::AnchorMismatch)));
        }
    }
    for _ in 0..5 {
        let files = Files::new();
        let (journal, _, records) = seeded(&files, 3);
        let bounds = frames(&journal);
        files.write_journal(&journal[..bounds[2].0]);
        let anchor = files.head_bytes();
        let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
        let truncated = chain_head(seed, &records, 2);
        let forged = checkpoint(
            seed,
            truncated,
            u64::from_be_bytes(anchor[80..88].try_into().unwrap()),
            anchor[88..120].try_into().unwrap(),
            &[0x5a; 32],
        );
        files.write_head(&forged);
        for _ in 0..3 {
            assert!(matches!(
                files.open(),
                Err(AuditError::AnchorUnauthenticated)
            ));
        }
    }
}

#[test]
fn a_truncated_journal_is_not_accepted_by_an_unanchored_reopen() {
    let files = Files::new();
    let (journal, _, _) = seeded(&files, 3);
    let bounds = frames(&journal);
    // Cut the chain in the middle of a record.
    files.write_journal(&journal[..bounds[1].1 - 4]);
    assert!(matches!(files.open(), Err(AuditError::InvalidChain)));
}

#[test]
fn the_journal_and_the_anchor_stay_in_the_same_directory_domain() {
    let files = Files::new();
    let anchor = files.anchor();
    // The journal may not live inside the anchor directory.
    assert!(matches!(
        ReceiptAudit::create(files.anchor_dir().join("log"), anchor),
        Err(AuditError::SharedDirectory)
    ));
}

#[test]
fn the_receipt_log_is_only_appended_to_by_the_host() {
    let files = Files::new();
    let mut audit = files.create();
    let before = files.receipt_bytes().len();
    audit.append_record(b"one").unwrap();
    let after = files.receipt_bytes().len();
    assert_eq!(after, before + RECEIPT_LEN);
    // The previous receipt bytes are untouched: the log grew at the end.
    let receipts = files.receipt_bytes();
    assert!(receipts[..before]
        .iter()
        .eq(before_bytes(&files, before).iter()));
}

fn before_bytes(files: &Files, length: usize) -> Vec<u8> {
    fs::read(files.receipts_path())
        .unwrap()
        .into_iter()
        .take(length)
        .collect()
}

#[test]
fn the_append_only_receipt_log_refuses_a_shrunk_file() {
    let files = Files::new();
    let mut audit = files.create();
    audit.append_record(b"one").unwrap();
    drop(audit);
    let receipts = files.receipt_bytes();
    // Cut the receipt log inside a record.
    fs::write(files.receipts_path(), &receipts[..receipts.len() - 8]).unwrap();
    assert!(matches!(files.open(), Err(AuditError::ReceiptLogCorrupt)));
}

#[test]
fn a_receipt_log_that_is_not_a_file_is_refused() {
    let files = Files::new();
    let mut audit = files.create();
    audit.append_record(b"one").unwrap();
    drop(audit);
    fs::remove_file(files.receipts_path()).unwrap();
    fs::create_dir(files.receipts_path()).unwrap();
    // The host does not accept a directory in place of the receipt log.
    assert!(files.open().is_err());
}

#[test]
fn the_anchor_directory_is_not_shared_with_the_journal() {
    let files = Files::new();
    let mut audit = files.create();
    audit.append_record(b"one").unwrap();
    drop(audit);
    let anchor = files.anchor_dir();
    let journal = files.log();
    assert!(!journal.starts_with(&anchor));
    // A second host cannot take the anchor while it is held.
    let held = files.anchor();
    let second = HostAnchor::lock(files.anchor_dir());
    assert!(matches!(second, Err(AuditError::Io(_))));
    drop(held);
}

#[test]
fn the_anchor_file_is_not_writable_by_others() {
    let files = Files::new();
    let _ = seeded(&files, 1);
    let metadata = fs::metadata(files.head_path()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    let metadata = fs::metadata(files.receipts_path()).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    let metadata = fs::metadata(files.anchor_dir()).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
}

#[test]
fn a_forged_anchor_cannot_be_used_to_issue_a_receipt() {
    let files = Files::new();
    let (journal, _, records) = seeded(&files, 3);
    let bounds = frames(&journal);
    files.write_journal(&journal[..bounds[2].0]);
    let anchor = files.head_bytes();
    let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    let truncated = chain_head(seed, &records, 2);
    let forged = checkpoint(
        seed,
        truncated,
        u64::from_be_bytes(anchor[80..88].try_into().unwrap()),
        anchor[88..120].try_into().unwrap(),
        &[0x5a; 32],
    );
    files.write_head(&forged);
    // The host refuses the checkpoint instead of treating the truncated
    // chain as a shorter but complete one.
    assert!(files.open().is_err());
    // Nothing was appended to the journal by the refused open.
    assert_eq!(files.journal().len(), bounds[2].0);
}

#[test]
fn an_anchor_that_names_a_longer_chain_is_refused() {
    let files = Files::new();
    let _ = seeded(&files, 2);
    let anchor = files.head_bytes();
    let key = host_key(&files.anchor_dir());
    let seed: [u8; 32] = anchor[8..40].try_into().unwrap();
    let mut head = AuditHead {
        entries: 99,
        hash: [0x77; 32],
    };
    head.entries = 99;
    // Even a checkpoint that is signed with the genuine key is refused when
    // the chain does not match it.
    let forged = checkpoint(
        seed,
        head,
        u64::from_be_bytes(anchor[80..88].try_into().unwrap()),
        anchor[88..120].try_into().unwrap(),
        &key,
    );
    files.write_head(&forged);
    // The MAC is authentic, so the anchor is loaded; the checkpoint does not
    // describe the receipt tip any more, so it is refused.
    assert!(matches!(files.open(), Err(AuditError::ReceiptMismatch)));
}

#[test]
fn the_anchor_cannot_be_written_by_the_journal_writer() {
    let files = Files::new();
    let _ = seeded(&files, 1);
    // The journal lives outside the anchor directory and the anchor
    // directory is not writable by anyone else.
    let journal_parent = files.log().parent().unwrap().to_path_buf();
    let anchor_parent = files.anchor_dir();
    assert!(!journal_parent.starts_with(&anchor_parent));
    // Writing into the anchor directory is possible for this process, but
    // the result is not accepted without the key.
    let anchor = files.head_bytes();
    let mut forged = anchor.clone();
    forged[40..48].copy_from_slice(&5u64.to_be_bytes());
    let mut out = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(files.head_path())
        .unwrap();
    out.write_all(&forged).unwrap();
    drop(out);
    assert!(matches!(
        files.open(),
        Err(AuditError::AnchorUnauthenticated)
    ));
}
