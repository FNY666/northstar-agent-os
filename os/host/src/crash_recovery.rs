//! Real process-death integration harness in the unit-test binary so failpoints
//! are absent from the production library (including release builds).
use std::{
    cell::RefCell,
    fs::{self, DirBuilder, File},
    num::NonZeroU64,
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use northstar_os_core::{
    permissions::{GrantId, IssuerId},
    process::IsolationDomainId,
    process_table::{ControlCommand, ControllerId, LifecycleScope, ProcessTable},
    resources::ResourceLimits,
};
use sha2::{Digest, Sha256};

use crate::{
    audit_chain::{AuditError, Hash, HostAnchor, ReceiptAudit},
    BridgeError, LocalExecutor, Phase, Status, StopProofs, TaskExit, Timeouts, Work,
};
use northstar_os_scheduler::Dispatch;

const TTL: Duration = Duration::from_secs(30);
const ROLE: &str = "NS_OS_TASK10_CHILD_ROLE";
const ROOT: &str = "NS_OS_TASK10_CHILD_ROOT";
const ORIGINAL: &[u8] = b"task10: original real file effect\n";
const FRESH: &[u8] = b"task10: explicitly new tool, not a replay\n";
const RECEIPT_DOMAIN: &[u8] = b"Northstar local executor receipt v1\0";
const FRAME_DOMAIN: &[u8] = b"Northstar receipt log v1\0";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Point {
    BeforeAppend,
    PartialAppend,
    BeforeAnchor,
    AfterReceipt,
    AfterAnchor,
}

impl Point {
    fn marker(self) -> &'static str {
        match self {
            Self::BeforeAppend => "before-append",
            Self::PartialAppend => "partial-append",
            Self::BeforeAnchor => "before-anchor",
            Self::AfterReceipt => "after-receipt",
            Self::AfterAnchor => "after-anchor",
        }
    }
}

thread_local! {
    static STOP_AT: RefCell<Option<(Point, PathBuf)>> = const { RefCell::new(None) };
}

pub(super) fn checkpoint(point: Point, partial_log: Option<&File>) {
    let target = STOP_AT.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.as_ref().is_some_and(|(p, _)| *p == point) {
            slot.take()
        } else {
            None
        }
    });
    if let Some((_, marker)) = target {
        // This extra sync is test-only: ensure the torn frame is observable
        // even without relying on dirty page-cache writeback after SIGKILL.
        if let Some(log) = partial_log {
            log.sync_all().unwrap();
        }
        fs::write(marker, point.marker()).unwrap();
        // The parent must deliver SIGKILL; normal return/unwind cannot happen.
        loop {
            thread::park();
        }
    }
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task10-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        for dir in [&root, &anchor_dir(&root), &root.join("log")] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let journal = ReceiptAudit::create(
            log_path(&root),
            HostAnchor::lock(anchor_dir(&root)).unwrap(),
        )
        .unwrap();
        assert_eq!(journal.head().entries, 0);
        drop(journal);
        Self(root)
    }
    fn child(&self, name: &str, role: &str) -> Child {
        let output = File::create(self.0.join(format!("{role}.output"))).unwrap();
        Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("crash_recovery::{name}"))
            .arg("--nocapture")
            .env(ROLE, role)
            .env(ROOT, &self.0)
            .stdin(Stdio::null())
            .stderr(output.try_clone().unwrap())
            .stdout(output)
            .spawn()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn anchor_dir(root: &Path) -> PathBuf {
    root.join("anchor")
}
fn log_path(root: &Path) -> PathBuf {
    root.join("log/journal")
}
fn head_bytes(root: &Path) -> Vec<u8> {
    fs::read(anchor_dir(root).join("head")).unwrap()
}
fn reopen(root: &Path) -> Result<ReceiptAudit, AuditError> {
    ReceiptAudit::open(log_path(root), HostAnchor::lock(anchor_dir(root))?)
}
fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn execute_tool(audit: ReceiptAudit, effect_path: &Path, payload: &[u8]) -> (u64, u64) {
    let (mut table, auth) = ProcessTable::new(IssuerId(nz(41)), TTL);
    let grant = |scope| auth.grant(GrantId(nz(42)), ControllerId(nz(43)), scope);
    let domain = IsolationDomainId(nz(44));
    let id = table
        .spawn(
            Some(&grant(LifecycleScope::Spawn(domain))),
            domain,
            ResourceLimits {
                context_tokens: 0,
                tool_calls: 1,
                wall_time: TTL,
            },
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    let now = Instant::now();
    table
        .control(
            Some(&grant(LifecycleScope::Control(id, ControlCommand::Run))),
            id,
            ControlCommand::Run,
            now,
        )
        .unwrap();
    let mut bridge = LocalExecutor::new(audit, effect_path).unwrap();
    let mut host = bridge.bind(table, Timeouts::uniform(TTL)).unwrap();
    host.attach_local(id, vec![Work::Append(payload.to_vec())])
        .unwrap();
    assert_eq!(
        host.drive().unwrap(),
        Dispatch::Exited(id, TaskExit::Returned)
    );
    host.begin(id, now).unwrap();
    let cancel = grant(LifecycleScope::CancelTask(id));
    let kill = grant(LifecycleScope::Control(id, ControlCommand::Kill));
    let confirm = grant(LifecycleScope::ConfirmStop(id));
    let proofs = StopProofs {
        cancel: Some(&cancel),
        kill: Some(&kill),
        confirm: Some(&confirm),
    };
    for expected in [
        Phase::Wake,
        Phase::AwaitUnwindAndUnmap,
        Phase::RequestKill,
        Phase::AwaitReceipts,
        Phase::ConfirmKilled,
    ] {
        assert!(
            matches!(host.poll(proofs, &mut bridge, || now).unwrap(), Status::Active { phase, .. } if phase == expected)
        );
    }
    let Status::Killed(receipts) = host.poll(proofs, &mut bridge, || now).unwrap() else {
        panic!("expected authenticated receipt delivery")
    };
    (receipts.exit.0.get(), receipts.effects_accounted.0.get())
}

// Verify the independently anchored records using the production replay path,
// checking that each effect receipt actually contains its corresponding bytes.
fn verify_receipts(audit: &mut ReceiptAudit, payloads: &[&[u8]]) {
    let mut rows = Vec::new();
    audit
        .verified_small_records(|row| rows.push(row.to_vec()))
        .unwrap();
    assert_eq!(audit.head().entries, (payloads.len() * 2) as u64);
    assert_eq!(rows.len(), payloads.len() * 2);
    for (index, (pair, payload)) in rows.chunks_exact(2).zip(payloads).enumerate() {
        let exit = pair[0].strip_prefix(RECEIPT_DOMAIN).unwrap();
        let effects = pair[1].strip_prefix(RECEIPT_DOMAIN).unwrap();
        assert_eq!((exit[0], effects[0]), (1, 2));
        assert_eq!(exit.len(), 57 + 2 + 32);
        assert_eq!(effects.len(), 57 + 24 + payload.len() + 32);
        // Same issuer fingerprint, process and ticket, distinct sequence IDs.
        assert_eq!(exit[1..49], effects[1..49]);
        assert_eq!(exit[33..41], exit[41..49]);
        assert_ne!(exit[33..41], [0; 8]);
        assert_eq!(exit[49..57], (index as u64 * 2 + 1).to_be_bytes());
        assert_eq!(effects[49..57], (index as u64 * 2 + 2).to_be_bytes());
        assert_eq!(exit[57..59], [1, 1]); // Returned / Completed, not crash recovery fiction
        assert_eq!(effects[57..65], 1u64.to_be_bytes());
        assert_eq!(effects[65..73], 0u64.to_be_bytes());
        assert_eq!(effects[73..81], (payload.len() as u64).to_be_bytes());
        assert_eq!(&effects[81..81 + payload.len()], *payload);
    }
}

// Also check the raw disk frames even when production open correctly refuses
// them. In particular BeforeAnchor is a complete, internally linked suffix,
// not merely a malformed log mistakenly reported as an anchor mismatch.
fn disk_frames(mut bytes: &[u8], seed: Hash) -> (Vec<u8>, Hash, &[u8]) {
    let mut prev = seed;
    let mut kinds = Vec::new();
    while bytes.len() >= 68 {
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        if len > bytes.len() - 68 {
            break;
        }
        assert_eq!(&bytes[4..36], &prev);
        let payload = &bytes[36..36 + len];
        kinds.push(payload.strip_prefix(RECEIPT_DOMAIN).unwrap()[0]);
        let number = kinds.len() as u64;
        let mut h = Sha256::new();
        h.update(FRAME_DOMAIN);
        h.update(seed);
        h.update(number.to_be_bytes());
        h.update(prev);
        h.update(&bytes[..4]);
        h.update(payload);
        prev = h.finalize().into();
        assert_eq!(prev.as_slice(), &bytes[36 + len..68 + len]);
        bytes = &bytes[68 + len..];
    }
    (kinds, prev, bytes)
}

fn wait_success(mut child: Child, output: &Path) {
    let deadline = Instant::now() + TTL;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("child timed out: {}", fs::read_to_string(output).unwrap());
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert!(
        status.success(),
        "child {status}: {}",
        fs::read_to_string(output).unwrap()
    );
}

fn kill_at(mut child: Child, root: &Path, point: Point) -> ExitStatus {
    let deadline = Instant::now() + TTL;
    loop {
        if fs::read_to_string(root.join("stage")).ok().as_deref() == Some(point.marker()) {
            // On Unix std::process::Child::kill sends SIGKILL to this exact process.
            child.kill().unwrap();
            let status = child.wait().unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            return status;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "writer reached {status} without checkpoint {point:?}: {}",
                fs::read_to_string(root.join("writer.output")).unwrap()
            );
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!(
                "checkpoint {point:?} timed out: {}",
                fs::read_to_string(root.join("writer.output")).unwrap()
            );
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_case(test: &str, point: Option<Point>) {
    // The --exact child uses the same harness function but only the given role.
    if let Some(role) = std::env::var_os(ROLE) {
        let root = PathBuf::from(std::env::var_os(ROOT).unwrap());
        match role.to_str().unwrap() {
            "writer" => {
                if let Some(p) = point {
                    STOP_AT.with(|slot| slot.replace(Some((p, root.join("stage")))));
                }
                assert_eq!(
                    execute_tool(
                        reopen(&root).unwrap(),
                        &root.join("original.effect"),
                        ORIGINAL
                    ),
                    (1, 2)
                );
                fs::write(root.join("original.confirmed"), b"confirmed by live host").unwrap();
            }
            "restart" => match point {
                Some(Point::BeforeAppend) => {
                    let mut audit = reopen(&root).unwrap();
                    verify_receipts(&mut audit, &[]);
                    // Existing bytes are not a recoverable execution identity:
                    // the real executor refuses to reuse this historical sink.
                    let sink = root.join("original.effect");
                    assert_eq!(fs::read(&sink).unwrap(), ORIGINAL);
                    assert!(
                        matches!(LocalExecutor::new(audit, &sink), Err(BridgeError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists)
                    );
                }
                Some(Point::PartialAppend) => {
                    assert!(matches!(reopen(&root), Err(AuditError::InvalidChain)))
                }
                Some(Point::BeforeAnchor) => {
                    assert!(matches!(reopen(&root), Err(AuditError::AnchorMismatch)))
                }
                Some(Point::AfterReceipt) => {
                    // The receipt is durable but the checkpoint that names it
                    // was not published: the two artifacts disagree and the
                    // host refuses to pick one of them.
                    assert!(matches!(reopen(&root), Err(AuditError::ReceiptMismatch)))
                }
                Some(Point::AfterAnchor) | None => {
                    let mut audit = reopen(&root).unwrap();
                    verify_receipts(&mut audit, &[ORIGINAL]);
                    assert_eq!(
                        execute_tool(audit, &root.join("fresh.effect"), FRESH),
                        (3, 4)
                    );
                    fs::write(root.join("fresh.confirmed"), b"new tool only").unwrap();
                }
            },
            other => panic!("unexpected child role: {other}"),
        }
        return;
    }

    let fixture = Fixture::new();
    let root = &fixture.0;
    let initial_anchor = head_bytes(root);
    let seed: Hash = initial_anchor[8..40].try_into().unwrap();
    let child = fixture.child(test, "writer");
    if let Some(p) = point {
        kill_at(child, root, p);
        assert!(!root.join("original.confirmed").exists());
    } else {
        wait_success(child, &root.join("writer.output"));
        assert!(root.join("original.confirmed").is_file());
    }
    let effect_before_restart = fs::read(root.join("original.effect")).unwrap();
    assert_eq!(effect_before_restart, ORIGINAL);
    let before_restart = fs::read(log_path(root)).unwrap();
    let anchor_before_restart = head_bytes(root);
    let (kinds, computed, tail) = disk_frames(&before_restart, seed);
    match point {
        Some(Point::BeforeAppend) => {
            assert!(before_restart.is_empty());
            assert_eq!(anchor_before_restart, initial_anchor);
        }
        Some(Point::PartialAppend) => {
            assert_eq!(kinds, [1]);
            assert_eq!(tail.len(), 36); // length + previous hash, no body/trailer
            assert_eq!(&tail[4..36], &computed);
            assert_eq!(anchor_before_restart, initial_anchor);
        }
        Some(Point::BeforeAnchor) => {
            assert_eq!(kinds, [1, 2]);
            assert!(tail.is_empty());
            assert_eq!(anchor_before_restart, initial_anchor);
            assert_ne!(computed, seed);
        }
        Some(Point::AfterReceipt) => {
            assert_eq!(kinds, [1, 2]);
            assert!(tail.is_empty());
            // The journal is complete, the receipt was appended, but the
            // checkpoint that names the receipt was not published yet.
            assert_eq!(anchor_before_restart, initial_anchor);
            assert_ne!(computed, seed);
        }
        Some(Point::AfterAnchor) | None => {
            assert_eq!(kinds, [1, 2]);
            assert!(tail.is_empty());
            assert_eq!(&anchor_before_restart[40..48], &2u64.to_be_bytes());
            assert_eq!(&anchor_before_restart[48..80], &computed);
        }
    }

    wait_success(fixture.child(test, "restart"), &root.join("restart.output"));
    assert_eq!(
        fs::read(root.join("original.effect")).unwrap(),
        effect_before_restart
    );
    assert_eq!(root.join("original.confirmed").exists(), point.is_none());
    if matches!(point, Some(Point::AfterAnchor) | None) {
        assert_eq!(fs::read(root.join("fresh.effect")).unwrap(), FRESH);
        assert!(root.join("fresh.confirmed").is_file());
        let after_restart = fs::read(log_path(root)).unwrap();
        assert!(after_restart.starts_with(&before_restart));
        let mut audit = reopen(root).unwrap();
        verify_receipts(&mut audit, &[ORIGINAL, FRESH]);
        assert_ne!(head_bytes(root), anchor_before_restart);
    } else {
        assert!(!root.join("fresh.effect").exists());
        assert_eq!(fs::read(log_path(root)).unwrap(), before_restart);
        assert_eq!(head_bytes(root), anchor_before_restart);
    }
}

#[test]
fn kill_before_append_does_not_claim_or_replay_the_written_effect() {
    run_case(
        "kill_before_append_does_not_claim_or_replay_the_written_effect",
        Some(Point::BeforeAppend),
    );
}
#[test]
fn kill_mid_frame_rejects_the_persisted_torn_record() {
    run_case(
        "kill_mid_frame_rejects_the_persisted_torn_record",
        Some(Point::PartialAppend),
    );
}
#[test]
fn kill_after_append_before_anchor_refuses_complete_unanchored_suffix() {
    run_case(
        "kill_after_append_before_anchor_refuses_complete_unanchored_suffix",
        Some(Point::BeforeAnchor),
    );
}
#[test]
fn kill_after_anchor_recovers_history_not_live_confirmation() {
    run_case(
        "kill_after_anchor_recovers_history_not_live_confirmation",
        Some(Point::AfterAnchor),
    );
}
#[test]
fn kill_after_receipt_before_anchor_refuses_the_unpublished_checkpoint() {
    run_case(
        "kill_after_receipt_before_anchor_refuses_the_unpublished_checkpoint",
        Some(Point::AfterReceipt),
    );
}
#[test]
fn clean_restart_verifies_and_appends_new_receipts() {
    run_case("clean_restart_verifies_and_appends_new_receipts", None);
}
