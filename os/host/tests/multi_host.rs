use northstar_os_core::{
    budget::{Budget, BudgetCommitError, BudgetIssuer, BudgetScope},
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, Priority, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControllerId, LifecycleAuthority, LifecycleCapability, LifecycleScope,
    },
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{HostAnchor, ReceiptAudit},
    multi_host::{MultiHostBuilder, MultiHostError, NativeJob, ShutdownProof},
    multi_ledger::{restore_budgets, BudgetKey, LedgerEvent},
};
use northstar_os_scheduler::{
    multi::{available_cpus, MeterEvent},
    ComputeProbe, Dispatch, NativeOp, TaskExit,
};
use std::{
    collections::BTreeMap,
    fs,
    num::NonZeroU64,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn domain() -> IsolationDomainId {
    IsolationDomainId(nz(1))
}
fn limits() -> ResourceLimits {
    ResourceLimits {
        context_tokens: 0,
        tool_calls: 0,
        wall_time: Duration::ZERO,
    }
}
fn budget(ms: u64, tools: u64) -> Budget {
    Budget {
        cpu: Duration::from_millis(ms),
        memory_bytes: 0,
        tool_calls: tools,
    }
}
fn life(a: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    a.grant(GrantId(nz(11)), ControllerId(nz(2)), scope)
}
fn run(a: &LifecycleAuthority, id: ProcessId) -> LifecycleCapability {
    life(a, LifecycleScope::Control(id, ControlCommand::Run))
}
fn job(pin: bool, program: Vec<NativeOp>, effects: &[&[u8]]) -> NativeJob {
    NativeJob {
        pin,
        slice: Duration::from_millis(20),
        program,
        probe: ComputeProbe::default(),
        effects: effects.iter().map(|b| b.to_vec()).collect(),
    }
}
struct Disk(PathBuf);
impl Disk {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "northstar-task14-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(p.join("anchor"))
            .unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(p.join("journal"))
            .unwrap();
        Self(p)
    }
    fn audit(&self, create: bool) -> ReceiptAudit {
        let lock = HostAnchor::lock(self.0.join("anchor")).unwrap();
        if create {
            ReceiptAudit::create(self.0.join("journal/log"), lock).unwrap()
        } else {
            ReceiptAudit::open(self.0.join("journal/log"), lock).unwrap()
        }
    }
    fn builder(
        &self,
        create: bool,
        cpus: Vec<usize>,
    ) -> (MultiHostBuilder, LifecycleAuthority, BudgetIssuer) {
        MultiHostBuilder::new(
            IssuerId(nz(1)),
            self.audit(create),
            self.0.join(if create { "effects" } else { "new-effects" }),
            cpus,
        )
        .unwrap()
    }
}
impl Drop for Disk {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn add(
    h: &mut MultiHostBuilder,
    a: &LifecycleAuthority,
    b: &BudgetIssuer,
    cpu: usize,
    priority: Priority,
    limit: Budget,
    plan: NativeJob,
) -> ProcessId {
    let id = h
        .grant(
            cpu,
            &life(a, LifecycleScope::Spawn(domain())),
            &b.grant(
                GrantId(nz(21)),
                ControllerId(nz(2)),
                BudgetScope::SetAtSpawn(domain()),
            ),
            domain(),
            limits(),
            limit,
            priority,
        )
        .unwrap();
    h.prepare(id, &run(a, id), plan).unwrap();
    id
}
fn stop_proofs(
    a: &LifecycleAuthority,
    ids: &[ProcessId],
) -> Vec<(ProcessId, LifecycleCapability, LifecycleCapability)> {
    ids.iter()
        .map(|&id| {
            (
                id,
                life(a, LifecycleScope::Control(id, ControlCommand::Kill)),
                life(a, LifecycleScope::ConfirmStop(id)),
            )
        })
        .collect()
}
fn proofs(
    caps: &[(ProcessId, LifecycleCapability, LifecycleCapability)],
) -> BTreeMap<ProcessId, ShutdownProof<'_>> {
    caps.iter()
        .map(|(id, kill, confirm)| (*id, ShutdownProof { kill, confirm }))
        .collect()
}

#[test]
fn migrated_cpu_usage_appears_exactly_once_per_dispatch_in_the_anchored_chain() {
    let cpus = available_cpus().unwrap();
    if cpus.len() < 2 {
        assert!(std::env::var_os("NORTHSTAR_REQUIRE_TWO_CPUS").is_none());
        return;
    }
    let (src, dst) = (cpus[0], cpus[1]);
    let files = Disk::new();
    let (mut b, a, issuer) = files.builder(true, vec![src, dst]);
    let mobile = add(
        &mut b,
        &a,
        &issuer,
        src,
        Priority::High,
        budget(1000, 0),
        job(
            false,
            vec![
                NativeOp::Compute(nz(200_000)),
                NativeOp::Compute(nz(200_000)),
            ],
            &[],
        ),
    );
    let keeper = add(
        &mut b,
        &a,
        &issuer,
        src,
        Priority::Low,
        budget(1000, 0),
        job(true, vec![NativeOp::Compute(nz(1000))], &[]),
    );
    let mut host = b.start().unwrap();
    let session = host.session();
    assert_eq!(
        host.drive_cpu(src).unwrap().dispatch,
        Dispatch::Yielded(mobile)
    );
    let before = host.status(mobile).unwrap().1.unwrap().cpu_used;
    assert!(before > Duration::ZERO);
    let stolen = host.drive_cpu(dst).unwrap();
    assert_eq!(
        (stolen.stolen_from, stolen.dispatch),
        (Some(src), Dispatch::Exited(mobile, TaskExit::Returned))
    );
    let total = host.status(mobile).unwrap().1.unwrap().cpu_used;
    let shutdown = host
        .shutdown(&proofs(&stop_proofs(&a, &[mobile, keeper])), 4)
        .unwrap();
    assert_eq!(shutdown.confirmed.len(), 2);
    drop(host);
    let recovery = restore_budgets(&mut files.audit(false)).unwrap();
    let key = BudgetKey {
        session,
        process: mobile,
    };
    assert_eq!(recovery.get(key).unwrap().status.cpu_used, total);
    assert_eq!(recovery.get(key).unwrap().turns, 2);
    let resumed: Vec<_> = recovery
        .records()
        .iter()
        .filter_map(|r| match r.event {
            LedgerEvent::Charge(MeterEvent::Charge {
                process,
                cpu,
                turn,
                delta,
                total,
                ..
            }) if process == mobile => Some((cpu, turn, delta, total)),
            _ => None,
        })
        .collect();
    assert_eq!(resumed.len(), 2);
    assert_eq!(resumed[0], (src, 1, before, before));
    assert_eq!((resumed[1].0, resumed[1].1, resumed[1].3), (dst, 2, total));
    assert_eq!(before + resumed[1].2, total);
    let events: Vec<_> = recovery.records().iter().map(|r| r.event).collect();
    assert_eq!(
        events
            .windows(2)
            .filter(|p| *p
                == [
                    LedgerEvent::Steal(mobile, src, dst),
                    LedgerEvent::Migrate(mobile, src, dst)
                ])
            .count(),
        1
    );
    assert!(recovery.is_sealed(session));
}

#[test]
fn an_increase_is_anchored_before_resume_and_a_failed_increase_changes_nothing() {
    let cpu = available_cpus().unwrap()[0];
    let files = Disk::new();
    let (mut b, a, issuer) = files.builder(true, vec![cpu]);
    let original = budget(5, 0);
    let id = add(
        &mut b,
        &a,
        &issuer,
        cpu,
        Priority::High,
        original,
        job(true, vec![NativeOp::Spin], &[]),
    );
    let mut host = b.start().unwrap();
    for _ in 0..4 {
        if host.drive_cpu(cpu).unwrap().budget_event.is_some() {
            break;
        }
    }
    assert_eq!(host.status(id).unwrap().0, ProcessState::Suspended);
    let proof = issuer.grant(
        GrantId(nz(30)),
        ControllerId(nz(2)),
        BudgetScope::Change(id),
    );
    let loosen = issuer.grant_loosen(GrantId(nz(31)), ControllerId(nz(2)), id);
    let next = budget(100, 0);
    let head = host.audit_head();
    assert!(host.change_budget(id, next, &proof, None).is_err());
    assert_eq!(host.audit_head(), head);
    host.change_budget(id, next, &proof, Some(&loosen)).unwrap();
    assert_eq!(host.audit_head().entries, head.entries + 1);
    assert_eq!(host.status(id).unwrap().0, ProcessState::Suspended);
    host.resume(
        id,
        &life(&a, LifecycleScope::Control(id, ControlCommand::Resume)),
    )
    .unwrap();
    let before = host.status(id).unwrap();
    fs::rename(files.0.join("anchor/head"), files.0.join("anchor/held")).unwrap();
    assert!(matches!(
        host.change_budget(id, budget(200, 0), &proof, Some(&loosen)),
        Err(MultiHostError::Budget(BudgetCommitError::Journal(_)))
    ));
    assert_eq!(host.status(id).unwrap(), before);
    assert!(matches!(host.drive_cpu(cpu), Err(MultiHostError::Failed)));
    let key = BudgetKey {
        session: host.session(),
        process: id,
    };
    drop(host);
    fs::rename(files.0.join("anchor/held"), files.0.join("anchor/head")).unwrap();
    let recovery = restore_budgets(&mut files.audit(false)).unwrap();
    assert_eq!(recovery.get(key).unwrap().status.limit, next);
}

#[test]
fn drain_drives_work_collects_individual_effects_and_confirms_only_after_seal() {
    let cpu = available_cpus().unwrap()[0];
    let files = Disk::new();
    let (mut b, a, issuer) = files.builder(true, vec![cpu]);
    let waiting = add(
        &mut b,
        &a,
        &issuer,
        cpu,
        Priority::High,
        budget(1000, 1),
        job(
            true,
            vec![NativeOp::Block, NativeOp::Compute(nz(1000))],
            &[b"C"],
        ),
    );
    let ready = add(
        &mut b,
        &a,
        &issuer,
        cpu,
        Priority::Low,
        budget(1000, 2),
        job(true, vec![NativeOp::Compute(nz(1000))], &[b"A", b"B"]),
    );
    let caps = stop_proofs(&a, &[waiting, ready]);
    let proofs = proofs(&caps);
    let mut host = b.start().unwrap();
    let head = host.audit_head();
    assert!(matches!(
        host.shutdown(&proofs, 0),
        Err(MultiHostError::Incomplete(_))
    ));
    assert_eq!(host.audit_head(), head);
    assert!(
        matches!(host.shutdown(&proofs,10),Err(MultiHostError::Incomplete(ref ids)) if ids == &[waiting])
    );
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"AB");
    assert_eq!(host.status(ready).unwrap().0, ProcessState::Running);
    assert!(host.readiness(waiting).unwrap().notify().unwrap());
    let done = host.shutdown(&proofs, 10).unwrap();
    assert_eq!(host.status(waiting).unwrap().0, ProcessState::Killed);
    assert_eq!(host.status(ready).unwrap().0, ProcessState::Killed);
    assert_eq!(done.confirmed.len(), 2);
    assert_eq!(done.task_receipts.len(), 2);
    assert_eq!(done.effect_receipts.len(), 3);
    assert!(done
        .effect_receipts
        .iter()
        .all(|r| r.effects.len() == 1 && r.id.0.get() < done.sealed_head.entries));
    assert!(done
        .task_receipts
        .iter()
        .all(|r| r.exit.as_ref().unwrap().id.0.get() < done.sealed_head.entries));
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"ABC");
    assert!(matches!(
        host.shutdown(&proofs, 1),
        Err(MultiHostError::Sealed)
    ));
    drop(host);
    let mut audit = files.audit(false);
    assert_eq!(audit.verify().unwrap(), done.sealed_head);
    let snapshot = restore_budgets(&mut audit).unwrap();
    assert!(snapshot.is_sealed(done.session));
    assert_eq!(
        snapshot.records().last().unwrap().event,
        LedgerEvent::Seal(2)
    );
}

#[test]
fn restart_replays_limit_cpu_and_tool_debt_without_reexecuting_an_effect() {
    let cpu = available_cpus().unwrap()[0];
    let files = Disk::new();
    let (mut b, a, issuer) = files.builder(true, vec![cpu]);
    let id = add(
        &mut b,
        &a,
        &issuer,
        cpu,
        Priority::Normal,
        budget(1000, 2),
        job(true, vec![NativeOp::Compute(nz(10_000))], &[b"old"]),
    );
    let mut old = b.start().unwrap();
    let key = BudgetKey {
        session: old.session(),
        process: id,
    };
    old.shutdown(&proofs(&stop_proofs(&a, &[id])), 4).unwrap();
    let saved = old.status(id).unwrap().1.unwrap();
    assert_eq!(saved.tools_used, 1);
    assert!(saved.cpu_used > Duration::ZERO);
    drop(old);
    let (mut b, a, issuer) = files.builder(false, vec![cpu]);
    let spawn = life(&a, LifecycleScope::Spawn(domain()));
    let budget_cap = issuer.grant(
        GrantId(nz(25)),
        ControllerId(nz(2)),
        BudgetScope::SetAtSpawn(domain()),
    );
    let fresh = b
        .restore_job_budget(
            cpu,
            &spawn,
            &budget_cap,
            domain(),
            limits(),
            key,
            Priority::Normal,
        )
        .unwrap();
    assert_ne!(fresh, id);
    assert!(matches!(
        b.restore_job_budget(
            cpu,
            &spawn,
            &budget_cap,
            domain(),
            limits(),
            key,
            Priority::Normal
        ),
        Err(MultiHostError::UnknownProcess)
    ));
    b.prepare(
        fresh,
        &run(&a, fresh),
        job(true, vec![NativeOp::Compute(nz(10_000))], &[b"new"]),
    )
    .unwrap();
    let mut reopened = b.start().unwrap();
    let new_key = BudgetKey {
        session: reopened.session(),
        process: fresh,
    };
    assert_eq!(reopened.status(fresh).unwrap().1.unwrap(), saved);
    reopened
        .shutdown(&proofs(&stop_proofs(&a, &[fresh])), 4)
        .unwrap();
    drop(reopened);
    let snapshot = restore_budgets(&mut files.audit(false)).unwrap();
    let restored = snapshot.get(new_key).unwrap();
    assert_eq!(restored.status.limit, saved.limit);
    assert_eq!(restored.status.tools_used, 2);
    assert!(restored.status.cpu_used > saved.cpu_used);
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"old");
    assert_eq!(fs::read(files.0.join("new-effects")).unwrap(), b"new");
}
