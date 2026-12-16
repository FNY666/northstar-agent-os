use std::{
    fs::{self, DirBuilder, OpenOptions},
    num::NonZeroU64,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use northstar_os_core::{
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControllerId, LifecycleCapability, LifecycleScope, ProcessTable,
        StopRequest,
    },
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{AuditError, AuditHead, HostAnchor, ReceiptAudit},
    AuditAction, BridgeError, ExitReason, LocalExecutor, Phase, ReceiptDelivery, Status,
    StopBridge, StopError, StopHost, StopProofs, Timeouts, Work,
};
use northstar_os_scheduler::{Dispatch, TaskExit};

const TTL: Duration = Duration::from_secs(60);
fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task6-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("anchor"))
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("journal"))
            .unwrap();
        Self(root)
    }
    fn anchor(&self) -> HostAnchor {
        HostAnchor::lock(self.0.join("anchor")).unwrap()
    }
    fn log(&self) -> PathBuf {
        self.0.join("journal/log")
    }
    fn sink(&self) -> PathBuf {
        self.0.join("effects")
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Fixture {
    executor: LocalExecutor,
    host: StopHost,
    process: ProcessId,
    caps: [LifecycleCapability; 3],
    now: Instant,
}
impl Fixture {
    fn new(dir: &Dir, program: Vec<Work>) -> Self {
        let audit = ReceiptAudit::create(dir.log(), dir.anchor()).unwrap();
        Self::bind(dir.sink(), audit, program)
    }
    fn bind(sink: PathBuf, audit: ReceiptAudit, program: Vec<Work>) -> Self {
        let (mut table, authority) = ProcessTable::new(IssuerId(nz(1)), TTL);
        let grant = |scope| authority.grant(GrantId(nz(1)), ControllerId(nz(1)), scope);
        let domain = IsolationDomainId(nz(1));
        let process = table
            .spawn(
                Some(&grant(LifecycleScope::Spawn(domain))),
                domain,
                ResourceLimits {
                    context_tokens: 10,
                    tool_calls: 5,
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
                Some(&grant(LifecycleScope::Control(
                    process,
                    ControlCommand::Run,
                ))),
                process,
                ControlCommand::Run,
                now,
            )
            .unwrap();
        let caps = [
            grant(LifecycleScope::CancelTask(process)),
            grant(LifecycleScope::Control(process, ControlCommand::Kill)),
            grant(LifecycleScope::ConfirmStop(process)),
        ];
        let mut executor = LocalExecutor::new(audit, sink).unwrap();
        let mut host = executor.bind(table, Timeouts::uniform(TTL)).unwrap();
        host.attach_local(process, program).unwrap();
        Self {
            executor,
            host,
            process,
            caps,
            now,
        }
    }
    // The name is the protocol step (the scripted flow waits for the request). It is
    // kept rather than renamed to avoid churn in a test helper.
    #[allow(clippy::wrong_self_convention)]
    fn to_await(&mut self) -> StopRequest {
        self.host.begin(self.process, self.now).unwrap();
        for expected in [
            Phase::Wake,
            Phase::AwaitUnwindAndUnmap,
            Phase::RequestKill,
            Phase::AwaitReceipts,
        ] {
            let status = self
                .host
                .poll(proofs(&self.caps), &mut self.executor, || self.now)
                .unwrap();
            assert!(matches!(status, Status::Active { phase, .. } if phase == expected));
        }
        self.host.table().stop_status(self.process).unwrap().request
    }
    fn forward(
        &mut self,
        transform: impl FnMut(&mut ReceiptDelivery),
    ) -> Result<Status, StopError> {
        let mut bridge = Transform {
            executor: &mut self.executor,
            transform,
        };
        self.host.poll(proofs(&self.caps), &mut bridge, || self.now)
    }
    fn finish(&mut self) -> Status {
        self.host
            .poll(proofs(&self.caps), &mut self.executor, || self.now)
            .unwrap()
    }
    fn state(&self) -> ProcessState {
        self.host.table().get(self.process).unwrap().state()
    }
}
fn proofs(caps: &[LifecycleCapability; 3]) -> StopProofs<'_> {
    StopProofs {
        cancel: Some(&caps[0]),
        kill: Some(&caps[1]),
        confirm: Some(&caps[2]),
    }
}

struct Transform<'a, F> {
    executor: &'a mut LocalExecutor,
    transform: F,
}
impl<F: FnMut(&mut ReceiptDelivery)> StopBridge for Transform<'_, F> {
    fn poll(&mut self, request: &StopRequest) -> Result<Option<ReceiptDelivery>, BridgeError> {
        let mut answer = self.executor.poll(request)?;
        if let Some(answer) = &mut answer {
            (self.transform)(answer);
        }
        Ok(answer)
    }
}

#[test]
fn cancelled_receipts_describe_actual_writes_not_the_unexecuted_suffix() {
    let dir = Dir::new();
    let mut f = Fixture::new(
        &dir,
        vec![
            Work::Append(b"first".to_vec()),
            Work::Yield,
            Work::Append(b"/second".to_vec()),
            Work::Block,
            Work::Append(b"/NEVER".to_vec()),
        ],
    );
    assert_eq!(f.host.drive().unwrap(), Dispatch::Yielded(f.process));
    assert_eq!(f.host.drive().unwrap(), Dispatch::Blocked(f.process));
    let request = f.to_await();
    let process = f.process;
    let mut seen = None;
    assert!(matches!(
        f.forward(|delivery| {
            let exit = delivery.exit.as_ref().unwrap();
            assert_eq!(
                (exit.process, exit.ticket, exit.status, exit.reason),
                (
                    process,
                    request.ticket,
                    TaskExit::Cancelled,
                    ExitReason::CooperativeCancellation
                )
            );
            let effects = delivery.effects.as_ref().unwrap();
            assert_eq!((effects.process, effects.ticket), (process, request.ticket));
            assert_eq!(effects.effects.len(), 2);
            assert_eq!(
                (
                    effects.effects[0].offset,
                    effects.effects[0].bytes.as_slice()
                ),
                (0, &b"first"[..])
            );
            assert_eq!(
                (
                    effects.effects[1].offset,
                    effects.effects[1].bytes.as_slice()
                ),
                (5, &b"/second"[..])
            );
            seen = Some(delivery.report);
        })
        .unwrap(),
        Status::Active {
            phase: Phase::ConfirmKilled,
            ..
        }
    ));
    let Status::Killed(confirmed) = f.finish() else {
        panic!("not confirmed")
    };
    let seen = seen.unwrap();
    assert_eq!(
        (Some(confirmed.exit), Some(confirmed.effects_accounted)),
        (seen.evidence.exit, seen.evidence.effects_accounted)
    );
    assert_eq!(fs::read(dir.sink()).unwrap(), b"first/second");
    assert_eq!(f.executor.head().entries, 2);
    assert_eq!(f.executor.poll(&request).unwrap().unwrap().report, seen);
    assert_eq!(f.executor.head().entries, 2);
}

#[test]
fn completed_work_has_a_natural_exit_receipt_not_a_false_cancellation() {
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![Work::Append(b"completed".to_vec())]);
    assert_eq!(
        f.host.drive().unwrap(),
        Dispatch::Exited(f.process, TaskExit::Returned)
    );
    f.to_await();
    assert!(f
        .host
        .audit()
        .iter()
        .any(|record| matches!(record.action, AuditAction::AlreadyExited(_))));
    f.forward(|delivery| {
        let exit = delivery.exit.as_ref().unwrap();
        assert_eq!(
            (exit.status, exit.reason),
            (TaskExit::Returned, ExitReason::Completed)
        );
    })
    .unwrap();
    assert!(matches!(f.finish(), Status::Killed(_)));
    assert_eq!(fs::read(dir.sink()).unwrap(), b"completed");
}

#[test]
fn incorrect_effect_list_is_rejected_even_when_its_ids_match() {
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![Work::Append(b"actual".to_vec()), Work::Block]);
    f.host.drive().unwrap();
    f.to_await();
    assert!(matches!(
        f.forward(
            |delivery| delivery.effects.as_mut().unwrap().effects[0].bytes = b"invented".to_vec()
        ),
        Err(StopError::UnauthenticatedReceipts)
    ));
    assert_eq!(f.state(), ProcessState::Stopping);
    assert_eq!(fs::read(dir.sink()).unwrap(), b"actual");
    assert!(matches!(
        f.finish(),
        Status::Failed {
            phase: Phase::AwaitReceipts,
            ..
        }
    ));
}

#[test]
fn shape_correct_forgery_signed_with_a_foreign_key_is_rejected() {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![]);
    f.to_await();
    let fake_key = [9; 32];
    let fake_issuer: [u8; 32] = Sha256::digest(fake_key).into();
    assert!(matches!(
        f.forward(|delivery| {
            let exit = delivery.exit.as_mut().unwrap();
            // Forge a correctly typed record and MAC with a different issuer,
            // retaining the intended process, ticket, receipt ID and exit data.
            exit.issuer = fake_issuer;
            let mut signer = Hmac::<Sha256>::new_from_slice(&fake_key).unwrap();
            signer.update(b"Northstar local executor receipt v1\0\x01");
            signer.update(&fake_issuer);
            signer.update(&exit.process.0.get().to_be_bytes());
            signer.update(&exit.ticket.process_id().0.get().to_be_bytes());
            signer.update(&exit.id.0.get().to_be_bytes());
            signer.update(&[2, 2]);
            exit.authentication = signer.finalize().into_bytes().into();
        }),
        Err(StopError::UnauthenticatedReceipts)
    ));
    assert_eq!(f.state(), ProcessState::Stopping);
    let expected = f.executor.head();
    drop(f);
    assert_eq!(
        ReceiptAudit::open(dir.log(), dir.anchor()).unwrap().head(),
        expected
    );
}

#[test]
fn either_missing_receipt_prevents_confirmation_even_with_both_ids() {
    for missing_exit in [true, false] {
        let dir = Dir::new();
        let mut f = Fixture::new(&dir, vec![]);
        f.to_await();
        assert!(matches!(
            f.forward(|delivery| if missing_exit {
                delivery.exit = None
            } else {
                delivery.effects = None
            })
            .unwrap(),
            Status::Active {
                phase: Phase::AwaitReceipts,
                ..
            }
        ));
        assert_eq!(f.state(), ProcessState::Stopping);
        assert!(!f
            .host
            .audit()
            .iter()
            .any(|entry| matches!(entry.action, AuditAction::Confirmed(_))));
    }
}

fn issued(dir: &Dir) -> AuditHead {
    let mut f = Fixture::new(dir, vec![Work::Append(b"stable".to_vec())]);
    f.host.drive().unwrap();
    f.to_await();
    assert!(matches!(
        f.finish(),
        Status::Active {
            phase: Phase::ConfirmKilled,
            ..
        }
    ));
    assert!(matches!(f.finish(), Status::Killed(_)));
    f.executor.head()
}

#[test]
fn deleting_the_latest_complete_entry_is_an_anchor_mismatch_not_a_valid_prefix() {
    let dir = Dir::new();
    issued(&dir);
    let bytes = fs::read(dir.log()).unwrap();
    let first = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as u64 + 68;
    OpenOptions::new()
        .write(true)
        .open(dir.log())
        .unwrap()
        .set_len(first)
        .unwrap();
    assert!(matches!(
        ReceiptAudit::open(dir.log(), dir.anchor()),
        Err(AuditError::AnchorMismatch)
    ));
}

#[test]
fn restart_replays_all_entries_then_can_append_to_the_same_chain() {
    if let Some(path) = std::env::var_os("NS_TASK6_TEST_ROOT") {
        let path = Path::new(&path);
        let audit = ReceiptAudit::open(
            path.join("journal/log"),
            HostAnchor::lock(path.join("anchor")).unwrap(),
        )
        .unwrap();
        assert_eq!(audit.head().entries, 2);
        assert_eq!(
            hex(audit.head().hash),
            std::env::var("NS_TASK6_TEST_HEAD").unwrap()
        );
        return;
    }
    let dir = Dir::new();
    let expected = issued(&dir);
    // Verify in a different OS process, not just via a new handle in this test.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("restart_replays_all_entries_then_can_append_to_the_same_chain")
        .env("NS_TASK6_TEST_ROOT", &dir.0)
        .env("NS_TASK6_TEST_HEAD", hex(expected.hash))
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(String::from_utf8_lossy(&status.stdout).contains("1 passed"));
    let reopened = ReceiptAudit::open(dir.log(), dir.anchor()).unwrap();
    assert_eq!(reopened.head(), expected);
    let mut f = Fixture::bind(dir.0.join("effects-after-restart"), reopened, vec![]);
    f.to_await();
    f.finish();
    assert!(matches!(f.finish(), Status::Killed(_)));
    let extended = f.executor.head();
    assert_eq!(extended.entries, 4);
    assert_ne!(extended.hash, expected.hash);
    drop(f);
    assert_eq!(
        ReceiptAudit::open(dir.log(), dir.anchor()).unwrap().head(),
        extended
    );
}

fn hex(hash: [u8; 32]) -> String {
    hash.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

#[test]
fn failed_anchor_update_does_not_deliver_receipts_or_repair_the_suffix() {
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![]);
    let request = f.to_await();
    let obstructed = dir.0.join("anchor/head.next");
    fs::create_dir(&obstructed).unwrap();
    assert!(matches!(
        f.host.poll(proofs(&f.caps), &mut f.executor, || f.now),
        Err(StopError::Bridge(BridgeError::Audit(_)))
    ));
    assert_eq!(f.state(), ProcessState::Stopping);
    assert!(matches!(
        f.executor.poll(&request),
        Err(BridgeError::Audit(AuditError::Poisoned))
    ));
    fs::remove_dir(obstructed).unwrap();
    drop(f);
    // The receipt was already appended when the checkpoint could not be
    // published, so the two artifacts disagree. The host refuses instead of
    // picking the receipt or the checkpoint.
    assert!(matches!(
        ReceiptAudit::open(dir.log(), dir.anchor()),
        Err(AuditError::ReceiptMismatch)
    ));
}

#[test]
fn a_fully_rehashed_replacement_still_cannot_move_the_host_anchor() {
    use sha2::{Digest, Sha256};
    let dir = Dir::new();
    issued(&dir);
    let mut log = fs::read(dir.log()).unwrap();
    // The log writer knows the genesis digest (the initial previous hash).
    let seed: [u8; 32] = log[4..36].try_into().unwrap();
    let mut previous = seed;
    let mut start = 0;
    for sequence in 1_u64..=2 {
        let length: [u8; 4] = log[start..start + 4].try_into().unwrap();
        let body = start + 36;
        let end = body + u32::from_be_bytes(length) as usize;
        log[start + 4..body].copy_from_slice(&previous);
        log[body] ^= 1;
        let mut hash = Sha256::new();
        hash.update(b"Northstar receipt log v1\0");
        hash.update(seed);
        hash.update(sequence.to_be_bytes());
        hash.update(previous);
        hash.update(length);
        hash.update(&log[body..end]);
        previous = hash.finalize().into();
        log[end..end + 32].copy_from_slice(&previous);
        start = end + 32;
    }
    fs::write(dir.log(), log).unwrap();
    assert!(matches!(
        ReceiptAudit::open(dir.log(), dir.anchor()),
        Err(AuditError::AnchorMismatch)
    ));
}

#[test]
fn a_replaced_live_journal_is_not_used_to_issue_receipts() {
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![]);
    f.to_await();
    fs::rename(dir.log(), dir.0.join("journal/removed")).unwrap();
    fs::File::create(dir.log()).unwrap();
    assert!(matches!(
        f.host.poll(proofs(&f.caps), &mut f.executor, || f.now),
        Err(StopError::Bridge(BridgeError::Audit(
            AuditError::InvalidChain
        )))
    ));
    assert_eq!(f.executor.head().entries, 0);
    assert_eq!(f.state(), ProcessState::Stopping);
}

#[test]
fn protected_anchor_rejects_nested_storage_and_a_second_host_writer() {
    let dir = Dir::new();
    let anchor_path = dir.0.join("anchor");
    assert!(matches!(
        ReceiptAudit::create(dir.0.join("unsafe-log"), dir.anchor()),
        Err(AuditError::SharedDirectory)
    ));
    assert!(matches!(
        ReceiptAudit::create(anchor_path.join("unsafe-log"), dir.anchor()),
        Err(AuditError::SharedDirectory)
    ));
    let f = Fixture::new(&dir, vec![]);
    assert!(
        matches!(HostAnchor::lock(&anchor_path), Err(AuditError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    drop(f);
    assert_eq!(
        ReceiptAudit::open(dir.log(), dir.anchor())
            .unwrap()
            .head()
            .entries,
        0
    );
}

#[test]
fn another_stop_request_cannot_use_the_same_executors_ledger() {
    let dir = Dir::new();
    let mut f = Fixture::new(&dir, vec![]);
    let mut request = f.to_await();
    request.requested_at += Duration::from_secs(1);
    assert!(matches!(
        f.executor.poll(&request),
        Err(BridgeError::NotOurRequest)
    ));
    assert_eq!(f.executor.head().entries, 0);
    assert_eq!(f.state(), ProcessState::Stopping);
}
