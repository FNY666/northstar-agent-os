use northstar_os_core::{
    budget::{Budget, BudgetError, BudgetEvent, BudgetIssuer, BudgetScope},
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControllerId, LifecycleAuthority, LifecycleCapability, LifecycleScope,
        TableError,
    },
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{HostAnchor, ReceiptAudit},
    budget_host::{
        read_budget_records, BudgetDispatch, BudgetHost, BudgetHostError, BudgetWork, Operation,
    },
};
use northstar_os_scheduler::{ComputeProbe, Dispatch, TaskExit};
use std::{
    fs::{self, DirBuilder},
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
    IsolationDomainId(nz(7))
}
fn limits() -> ResourceLimits {
    ResourceLimits {
        context_tokens: 0,
        tool_calls: 0,
        wall_time: Duration::ZERO,
    }
}
fn generous() -> Budget {
    Budget {
        cpu: Duration::from_secs(10),
        memory_bytes: 32,
        tool_calls: 2,
    }
}

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task8-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        for path in [&root, &root.join("anchor"), &root.join("journal")] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        Self(root)
    }
    fn audit(&self, create: bool) -> ReceiptAudit {
        let path = self.0.join("journal/log");
        let anchor = HostAnchor::lock(self.0.join("anchor")).unwrap();
        if create {
            ReceiptAudit::create(path, anchor).unwrap()
        } else {
            ReceiptAudit::open(path, anchor).unwrap()
        }
    }
    fn host(&self) -> (BudgetHost, LifecycleAuthority, BudgetIssuer) {
        BudgetHost::new(IssuerId(nz(80)), self.audit(true), self.0.join("effects")).unwrap()
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn lifecycle(auth: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    auth.grant(GrantId(nz(1)), ControllerId(nz(2)), scope)
}
fn spawn(
    host: &mut BudgetHost,
    life: &LifecycleAuthority,
    authority: &BudgetIssuer,
    budget: Budget,
) -> ProcessId {
    let start = lifecycle(life, LifecycleScope::Spawn(domain()));
    let budget_cap = authority.grant(
        GrantId(nz(101)),
        ControllerId(nz(11)),
        BudgetScope::SetAtSpawn(domain()),
    );
    let id = host
        .spawn(Some(&start), domain(), limits(), Some(&budget_cap), budget)
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    host.start(
        id,
        Some(&lifecycle(
            life,
            LifecycleScope::Control(id, ControlCommand::Run),
        )),
    )
    .unwrap();
    id
}
fn operation(host: &mut BudgetHost, process: ProcessId, expected: Operation) {
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Operation {
            process,
            result: expected
        }
    );
}

#[test]
fn memory_failure_is_recoverable_and_a_task_can_branch_on_it() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let id = spawn(&mut host, &life, &authority, generous());
    host.attach(
        id,
        Duration::from_secs(1),
        vec![
            BudgetWork::Allocate {
                bytes: 24,
                fill: 0xaa,
            },
            BudgetWork::Allocate {
                bytes: usize::MAX,
                fill: 0x33,
            },
            BudgetWork::AppendByteIf {
                previous: Operation::MemoryLimit,
                byte: b'!',
            },
            BudgetWork::Allocate {
                bytes: 8,
                fill: 0xbb,
            },
            BudgetWork::Allocate {
                bytes: 1,
                fill: 0xcc,
            },
            BudgetWork::FreeLast,
            BudgetWork::Allocate {
                bytes: 7,
                fill: 0xdd,
            },
        ],
        ComputeProbe::default(),
    )
    .unwrap();
    operation(&mut host, id, Operation::Allocated { bytes: 24 });
    assert_eq!(host.buffer(id, 0).unwrap(), &[0xaa; 24]);
    operation(&mut host, id, Operation::MemoryLimit);
    assert_eq!(host.table().budget(id).unwrap().memory_live, 24);
    assert!(host.buffer(id, 1).is_none());
    operation(&mut host, id, Operation::ToolRan);
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"!");
    operation(&mut host, id, Operation::Allocated { bytes: 8 });
    assert_eq!(host.buffer(id, 1).unwrap(), &[0xbb; 8]);
    operation(&mut host, id, Operation::MemoryLimit);
    operation(&mut host, id, Operation::Freed { bytes: 8 });
    operation(&mut host, id, Operation::Allocated { bytes: 7 });
    assert_eq!(host.buffer(id, 1).unwrap(), &[0xdd; 7]);
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Exited(id, TaskExit::Returned))
    );
    assert_eq!(host.table().budget(id).unwrap().memory_live, 0);
}

#[test]
fn infinite_cpu_is_suspended_and_only_audited_more_budget_allows_resume() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let initial = Budget {
        cpu: Duration::from_millis(3),
        ..generous()
    };
    let id = spawn(&mut host, &life, &authority, initial);
    let probe = ComputeProbe::default();
    host.attach(
        id,
        Duration::from_secs(1),
        vec![BudgetWork::Spin],
        probe.clone(),
    )
    .unwrap();
    let await_suspended = |host: &mut BudgetHost| {
        for _ in 0..8 {
            match host.drive().unwrap() {
                BudgetDispatch::CpuSuspended { process, status } => {
                    assert_eq!(process, id);
                    return status;
                }
                BudgetDispatch::Native(Dispatch::Preempted(process)) => assert_eq!(process, id),
                other => panic!("unexpected dispatch {other:?}"),
            }
        }
        panic!("the timer never suspended the infinite loop")
    };
    let first = await_suspended(&mut host);
    assert!(first.cpu_used >= initial.cpu && first.cpu_used < Duration::from_millis(200));
    assert_eq!(
        host.table().get(id).unwrap().state(),
        ProcessState::Suspended
    );
    assert!(host.table().stop_status(id).is_none());
    let progress = probe.iterations();
    assert!(progress > 0);
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Idle)
    );
    assert_eq!(probe.iterations(), progress);
    let resume = lifecycle(&life, LifecycleScope::Control(id, ControlCommand::Resume));
    assert!(matches!(
        host.resume(id, Some(&resume)),
        Err(BudgetHostError::Policy(BudgetError::Table(
            TableError::CpuBudgetExhausted
        )))
    ));
    let change = authority.grant(
        GrantId(nz(102)),
        ControllerId(nz(12)),
        BudgetScope::Change(id),
    );
    let loosen = authority.grant_loosen(GrantId(nz(103)), ControllerId(nz(12)), id);
    let next = Budget {
        cpu: first.cpu_used + Duration::from_millis(4),
        ..initial
    };
    assert!(matches!(
        host.change_budget(id, next, Some(&change), None),
        Err(BudgetHostError::Policy(BudgetError::LoosenRequired))
    ));
    let granted = host
        .change_budget(id, next, Some(&change), Some(&loosen))
        .unwrap();
    assert_eq!(granted.cpu_used, first.cpu_used);
    assert_eq!(
        host.table().get(id).unwrap().state(),
        ProcessState::Suspended
    );
    assert!(host.resume(id, None).is_err());
    host.resume(id, Some(&resume)).unwrap();
    let second = await_suspended(&mut host);
    assert!(second.cpu_used >= next.cpu);
    assert!(probe.iterations() > progress);
    assert_eq!(probe.guard_drops(), 0);
    drop(host);
    let mut log = files.audit(false);
    let records = read_budget_records(&mut log).unwrap();
    assert!(
        matches!(records.iter().map(|r| r.event).collect::<Vec<_>>().as_slice(), [BudgetEvent::Set { previous: None, .. }, BudgetEvent::CpuSuspended { .. }, BudgetEvent::Set { loosen: Some(id), .. }, BudgetEvent::CpuSuspended { .. }] if *id == GrantId(nz(103)))
    );
}

#[test]
fn over_limit_tool_never_runs_and_refusal_survives_reopen() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let id = spawn(&mut host, &life, &authority, generous());
    host.attach(
        id,
        Duration::from_secs(1),
        vec![
            BudgetWork::AppendByte(b'A'),
            BudgetWork::AppendByte(b'B'),
            BudgetWork::AppendByte(b'X'),
        ],
        ComputeProbe::default(),
    )
    .unwrap();
    operation(&mut host, id, Operation::ToolRan);
    operation(&mut host, id, Operation::ToolRan);
    operation(&mut host, id, Operation::ToolDenied);
    assert_eq!(host.table().budget(id).unwrap().tools_used, 2);
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Exited(id, TaskExit::Returned))
    );
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"AB");
    drop(host);
    let mut log = files.audit(false);
    assert_eq!(log.head().entries, 2);
    let records = read_budget_records(&mut log).unwrap();
    assert_eq!(
        records[1].event,
        BudgetEvent::ToolDenied {
            process: id,
            used: 2,
            limit: 2
        }
    );
}

#[test]
fn changes_require_exact_actor_bound_authority_and_audit_before_commit() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let initial = generous();
    let spawn_life = lifecycle(&life, LifecycleScope::Spawn(domain()));
    assert!(matches!(
        host.spawn(Some(&spawn_life), domain(), limits(), None, initial),
        Err(BudgetHostError::Policy(BudgetError::Denied))
    ));
    let id = spawn(&mut host, &life, &authority, initial);
    let tidy = authority.grant(
        GrantId(nz(99)),
        ControllerId(nz(22)),
        BudgetScope::Change(id),
    );
    let tighter = Budget {
        cpu: Duration::from_secs(3),
        memory_bytes: 16,
        tool_calls: 1,
    };
    host.change_budget(id, tighter, Some(&tidy), None).unwrap();
    let wrong_actor = authority.grant_loosen(GrantId(nz(91)), ControllerId(nz(23)), id);
    let mixed = Budget {
        memory_bytes: 17,
        tool_calls: 0,
        ..tighter
    };
    assert!(matches!(
        host.change_budget(id, mixed, Some(&tidy), Some(&wrong_actor)),
        Err(BudgetHostError::Policy(BudgetError::LoosenRequired))
    ));
    let (_, _, foreign) = northstar_os_core::process_table::ProcessTable::new_governed(
        IssuerId(nz(80)),
        Duration::ZERO,
    );
    let spoof = foreign.grant_loosen(GrantId(nz(92)), ControllerId(nz(22)), id);
    assert!(matches!(
        host.change_budget(id, mixed, Some(&tidy), Some(&spoof)),
        Err(BudgetHostError::Policy(BudgetError::LoosenRequired))
    ));
    let loosen = authority.grant_loosen(GrantId(nz(93)), ControllerId(nz(22)), id);
    host.change_budget(id, mixed, Some(&tidy), Some(&loosen))
        .unwrap();
    let records = host.audit_records().unwrap();
    assert_eq!(records.len(), 3);
    assert!(
        matches!(records[0].event, BudgetEvent::Set { actor, previous: None, .. } if actor.controller == ControllerId(nz(11)) && actor.grant == GrantId(nz(101)))
    );
    assert!(
        matches!(records[1].event, BudgetEvent::Set { actor, previous: Some(old), next, loosen: None, .. } if actor.controller == ControllerId(nz(22)) && actor.issuer == IssuerId(nz(80)) && actor.grant == GrantId(nz(99)) && old == initial && next == tighter)
    );
    assert!(
        matches!(records[2].event, BudgetEvent::Set { actor, previous: Some(old), next, loosen: Some(proof), .. } if actor.controller == ControllerId(nz(22)) && old == tighter && next == mixed && proof == GrantId(nz(93)))
    );
    assert!(records.iter().all(|r| r.session == records[0].session));
    let obstruction = files.0.join("anchor/head.next");
    fs::create_dir(&obstruction).unwrap();
    assert!(matches!(
        host.change_budget(id, tighter, Some(&tidy), Some(&loosen)),
        Err(BudgetHostError::Audit(_))
    ));
    assert_eq!(host.table().budget(id).unwrap().limit, mixed);
    assert!(matches!(host.drive(), Err(BudgetHostError::Unavailable)));
}

#[test]
fn zero_cpu_cannot_run_and_governed_table_cannot_use_legacy_spawn_or_dispatch() {
    use northstar_os_core::process_table::ProcessTable;
    use northstar_os_scheduler::{NativeOp, ScheduleError, Scheduler};
    let (mut t, auth, issuer) = ProcessTable::new_governed(IssuerId(nz(80)), Duration::ZERO);
    let life = lifecycle(&auth, LifecycleScope::Spawn(domain()));
    assert!(matches!(
        t.spawn(Some(&life), domain(), limits()),
        Err(TableError::BudgetRequired)
    ));
    let cap = issuer.grant(
        GrantId(nz(13)),
        ControllerId(nz(1)),
        BudgetScope::SetAtSpawn(domain()),
    );
    let id = t
        .spawn_budgeted(
            Some(&life),
            domain(),
            limits(),
            Some(&cap),
            Budget {
                cpu: Duration::ZERO,
                ..generous()
            },
            |_| Ok::<(), ()>(()),
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    let run = lifecycle(&auth, LifecycleScope::Control(id, ControlCommand::Run));
    assert!(matches!(
        t.control(
            Some(&run),
            id,
            ControlCommand::Run,
            std::time::Instant::now()
        ),
        Err(TableError::CpuBudgetExhausted)
    ));
    let change = issuer.grant(
        GrantId(nz(14)),
        ControllerId(nz(1)),
        BudgetScope::Change(id),
    );
    let loosen = issuer.grant_loosen(GrantId(nz(15)), ControllerId(nz(1)), id);
    t.change_budget(id, generous(), Some(&change), Some(&loosen), |_| {
        Ok::<(), ()>(())
    })
    .unwrap();
    t.control(
        Some(&run),
        id,
        ControlCommand::Run,
        std::time::Instant::now(),
    )
    .unwrap();
    let mut s = Scheduler::new(|| {});
    assert!(matches!(
        s.attach(&t, id, |_| panic!("not a governed runnable")),
        Err(ScheduleError::MeterRequired(_))
    ));
    let probe = ComputeProbe::default();
    s.attach_native(
        &t,
        id,
        Duration::from_secs(1),
        vec![NativeOp::Compute(nz(1000))],
        probe.clone(),
    )
    .unwrap();
    assert!(matches!(s.step(&t), Err(ScheduleError::MeterRequired(_))));
    assert_eq!(probe.iterations(), 0);
    assert_eq!(
        s.step_metered(&mut t).unwrap().0,
        Dispatch::Exited(id, TaskExit::Returned)
    );
    assert!(t.budget(id).unwrap().cpu_used > Duration::ZERO);
}

#[test]
fn zero_tool_cap_and_anchor_fault_fail_closed_before_the_effect() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let id = spawn(
        &mut host,
        &life,
        &authority,
        Budget {
            tool_calls: 0,
            ..generous()
        },
    );
    host.attach(
        id,
        Duration::from_secs(1),
        vec![BudgetWork::AppendByte(b'X')],
        ComputeProbe::default(),
    )
    .unwrap();
    fs::create_dir(files.0.join("anchor/head.next")).unwrap();
    assert!(matches!(host.drive(), Err(BudgetHostError::Audit(_))));
    assert!(matches!(host.drive(), Err(BudgetHostError::Unavailable)));
    assert_eq!(host.table().budget(id).unwrap().tools_used, 0);
    assert!(fs::read(files.0.join("effects")).unwrap().is_empty());
}

#[test]
fn budget_entries_and_task6_receipts_can_share_one_persistent_chain() {
    use northstar_os_core::process_table::ProcessTable;
    use northstar_os_host::{LocalExecutor, Status, StopProofs, Timeouts, Work};
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let governed = spawn(&mut host, &life, &authority, generous());
    drop(host);
    let (mut table, auth) = ProcessTable::new(IssuerId(nz(81)), Duration::from_secs(5));
    let spawn = lifecycle(&auth, LifecycleScope::Spawn(domain()));
    let id = table
        .spawn(Some(&spawn), domain(), limits())
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    let now = std::time::Instant::now();
    table
        .control(
            Some(&lifecycle(
                &auth,
                LifecycleScope::Control(id, ControlCommand::Run),
            )),
            id,
            ControlCommand::Run,
            now,
        )
        .unwrap();
    let mut executor =
        LocalExecutor::new(files.audit(false), files.0.join("receipt-effects")).unwrap();
    let mut stop = executor
        .bind(table, Timeouts::uniform(Duration::from_secs(2)))
        .unwrap();
    stop.attach_local(id, vec![Work::Append(vec![4])]).unwrap();
    assert_eq!(
        stop.drive().unwrap(),
        Dispatch::Exited(id, TaskExit::Returned)
    );
    stop.begin(id, now).unwrap();
    let cancel = lifecycle(&auth, LifecycleScope::CancelTask(id));
    let kill = lifecycle(&auth, LifecycleScope::Control(id, ControlCommand::Kill));
    let confirm = lifecycle(&auth, LifecycleScope::ConfirmStop(id));
    let mut status = Status::Idle;
    for _ in 0..6 {
        status = stop
            .poll(
                StopProofs {
                    cancel: Some(&cancel),
                    kill: Some(&kill),
                    confirm: Some(&confirm),
                },
                &mut executor,
                || now,
            )
            .unwrap();
    }
    let Status::Killed(done) = status else {
        panic!("stop did not verify the receipt pair")
    };
    assert_eq!((done.exit.0.get(), done.effects_accounted.0.get()), (2, 3));
    drop(executor);
    let mut audit = files.audit(false);
    assert_eq!(audit.head().entries, 3);
    let records = read_budget_records(&mut audit).unwrap();
    assert!(
        matches!(records.as_slice(), [record] if matches!(record.event, BudgetEvent::Set { process, .. } if process == governed))
    );
}

#[test]
fn cpu_tightening_suspends_a_ready_task_and_live_buffers_cannot_be_underfunded() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let initial = generous();
    let id = spawn(&mut host, &life, &authority, initial);
    let probe = ComputeProbe::default();
    host.attach(
        id,
        Duration::from_secs(1),
        vec![
            BudgetWork::Allocate { bytes: 16, fill: 9 },
            BudgetWork::Compute(nz(1000)),
        ],
        probe.clone(),
    )
    .unwrap();
    operation(&mut host, id, Operation::Allocated { bytes: 16 });
    let manager = authority.grant(
        GrantId(nz(104)),
        ControllerId(nz(13)),
        BudgetScope::Change(id),
    );
    assert!(matches!(
        host.change_budget(
            id,
            Budget {
                memory_bytes: 15,
                ..initial
            },
            Some(&manager),
            None
        ),
        Err(BudgetHostError::Policy(BudgetError::MemoryLimit))
    ));
    let frozen = Budget {
        cpu: Duration::ZERO,
        memory_bytes: 16,
        ..initial
    };
    host.change_budget(id, frozen, Some(&manager), None)
        .unwrap();
    assert!(
        matches!(host.drive().unwrap(), BudgetDispatch::CpuSuspended { process, status } if process == id && status.limit == frozen)
    );
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Idle)
    );
    assert_eq!(probe.iterations(), 0);
    assert_eq!(host.buffer(id, 0).unwrap(), &[9; 16]);
    let extra = authority.grant_loosen(GrantId(nz(105)), ControllerId(nz(13)), id);
    host.change_budget(id, initial, Some(&manager), Some(&extra))
        .unwrap();
    let resume = lifecycle(&life, LifecycleScope::Control(id, ControlCommand::Resume));
    host.resume(id, Some(&resume)).unwrap();
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Exited(id, TaskExit::Returned))
    );
    assert_eq!(probe.iterations(), 1000);
}

#[test]
fn cpu_exhaustion_at_a_mediation_boundary_defers_the_effect_until_authorized_resume() {
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    let budget = Budget {
        cpu: Duration::from_nanos(1),
        ..generous()
    };
    let id = spawn(&mut host, &life, &authority, budget);
    // The only native instruction is Block; no signal-unmasked compute is
    // needed for the thread-CPU sample to detect exhaustion at this boundary.
    host.attach(
        id,
        Duration::from_secs(1),
        vec![BudgetWork::AppendByte(b'!')],
        ComputeProbe::default(),
    )
    .unwrap();
    assert!(
        matches!(host.drive().unwrap(), BudgetDispatch::CpuSuspended { process, .. } if process == id)
    );
    assert!(fs::read(files.0.join("effects")).unwrap().is_empty());
    assert_eq!(host.table().budget(id).unwrap().tools_used, 0);
    let change = authority.grant(
        GrantId(nz(111)),
        ControllerId(nz(13)),
        BudgetScope::Change(id),
    );
    let loosen = authority.grant_loosen(GrantId(nz(112)), ControllerId(nz(13)), id);
    host.change_budget(id, generous(), Some(&change), Some(&loosen))
        .unwrap();
    let resume = lifecycle(&life, LifecycleScope::Control(id, ControlCommand::Resume));
    host.resume(id, Some(&resume)).unwrap();
    operation(&mut host, id, Operation::ToolRan);
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Exited(id, TaskExit::Returned))
    );
    assert_eq!(fs::read(files.0.join("effects")).unwrap(), b"!");
}

#[test]
fn high_priority_does_not_bypass_cpu_budget_and_a_low_task_can_run_after_suspension() {
    use northstar_os_core::process::Priority;
    let files = Files::new();
    let (mut host, life, authority) = files.host();
    // Admit low first, then construct a high-priority job at spawn time.
    let low = spawn(&mut host, &life, &authority, generous());
    let lower = lifecycle(&life, LifecycleScope::SetPriority(low));
    host.set_priority(low, Some(&lower), Priority::Low).unwrap();
    let spawn_cap = lifecycle(&life, LifecycleScope::Spawn(domain()));
    let budget_cap = authority.grant(
        GrantId(nz(151)),
        ControllerId(nz(11)),
        BudgetScope::SetAtSpawn(domain()),
    );
    let cap = Budget {
        cpu: Duration::from_millis(3),
        ..generous()
    };
    let high = host
        .spawn_with_priority(
            Some(&spawn_cap),
            domain(),
            limits(),
            Some(&budget_cap),
            cap,
            Priority::High,
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    host.start(
        high,
        Some(&lifecycle(
            &life,
            LifecycleScope::Control(high, ControlCommand::Run),
        )),
    )
    .unwrap();
    let low_probe = ComputeProbe::default();
    let high_probe = ComputeProbe::default();
    host.attach(
        low,
        Duration::from_secs(1),
        vec![BudgetWork::Compute(nz(1000))],
        low_probe.clone(),
    )
    .unwrap();
    host.attach(
        high,
        Duration::from_secs(1),
        vec![BudgetWork::Spin],
        high_probe.clone(),
    )
    .unwrap();
    let mut exhausted = false;
    for _ in 0..3 {
        match host.drive().unwrap() {
            BudgetDispatch::Native(Dispatch::Preempted(id)) => assert_eq!(id, high),
            BudgetDispatch::CpuSuspended { process, status } => {
                assert_eq!(process, high);
                assert!(status.cpu_used >= cap.cpu && status.cpu_used < Duration::from_millis(200));
                exhausted = true;
                break;
            }
            other => panic!("high should run before low: {other:?}"),
        }
    }
    assert!(exhausted);
    assert_eq!(low_probe.iterations(), 0);
    let saved = high_probe.iterations();
    assert!(saved > 0);
    assert_eq!(
        host.table().get(high).unwrap().state(),
        ProcessState::Suspended
    );
    assert_eq!(host.table().get(high).unwrap().priority(), Priority::High);
    let change = lifecycle(&life, LifecycleScope::SetPriority(high));
    for next in [Priority::Low, Priority::High] {
        host.set_priority(high, Some(&change), next).unwrap();
        assert_eq!(
            host.table().get(high).unwrap().state(),
            ProcessState::Suspended
        );
    }
    assert!(matches!(
        host.resume(
            high,
            Some(&lifecycle(
                &life,
                LifecycleScope::Control(high, ControlCommand::Resume)
            ))
        ),
        Err(BudgetHostError::Policy(BudgetError::Table(
            TableError::CpuBudgetExhausted
        )))
    ));
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Exited(low, TaskExit::Returned))
    );
    assert_eq!(low_probe.iterations(), 1000);
    assert_eq!(
        host.drive().unwrap(),
        BudgetDispatch::Native(Dispatch::Idle)
    );
    assert_eq!(high_probe.iterations(), saved);
    assert!(host.audit_records().unwrap().iter().any(|record| matches!(record.event, BudgetEvent::CpuSuspended { process, .. } if process == high)));
}
