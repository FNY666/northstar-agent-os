use std::{
    cell::Cell,
    num::NonZeroU64,
    rc::Rc,
    time::{Duration, Instant},
};

use crate::{
    stack_snapshot, AuditAction, BridgeError, BridgeReport, DisposalCause, Phase, ReceiptDelivery,
    StackHolder, Status, StopBridge, StopError, StopHost, StopProofs, Timeouts,
};
use northstar_os_core::{
    permissions::{GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControlOutcome, ControllerId, EffectLedgerReceiptId, ExitReceiptId,
        LifecycleAuthority, LifecycleCapability, LifecycleScope, ProcessTable, StopEvidence,
        StopRequest, StopTicket,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{Dispatch, Scheduler, StackState};

const LIMIT: Duration = Duration::from_secs(3);
fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn register(table: &mut ProcessTable, authority: &LifecycleAuthority) -> ProcessId {
    let domain = IsolationDomainId(nz(1));
    let cap = grant(authority, LifecycleScope::Spawn(domain));
    let id = table
        .spawn(
            Some(&cap),
            domain,
            ResourceLimits {
                context_tokens: 1,
                tool_calls: 1,
                wall_time: Duration::from_secs(10),
            },
        )
        .unwrap()
        .lifecycle
        .transition
        .process
        .id;
    let run = grant(authority, LifecycleScope::Control(id, ControlCommand::Run));
    table
        .control(Some(&run), id, ControlCommand::Run, Instant::now())
        .unwrap();
    id
}

fn grant(a: &LifecycleAuthority, scope: LifecycleScope) -> LifecycleCapability {
    a.grant(GrantId(nz(2)), ControllerId(nz(3)), scope)
}

struct Drops(Rc<Cell<u32>>);
impl Drop for Drops {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

struct Fixture {
    host: StopHost,
    now: Instant,
    id: ProcessId,
    cancel: LifecycleCapability,
    kill: LifecycleCapability,
    confirm: LifecycleCapability,
    drops: Rc<Cell<u32>>,
}

impl Fixture {
    fn blocked(timeouts: Timeouts) -> Self {
        let (mut table, authority) = ProcessTable::new(IssuerId(nz(1)), Duration::from_secs(60));
        let id = register(&mut table, &authority);
        let cancel = grant(&authority, LifecycleScope::CancelTask(id));
        let kill = grant(
            &authority,
            LifecycleScope::Control(id, ControlCommand::Kill),
        );
        let confirm = grant(&authority, LifecycleScope::ConfirmStop(id));
        let drops = Rc::new(Cell::new(0));
        let counter = Rc::clone(&drops);
        let mut scheduler = Scheduler::new(|| {});
        scheduler
            .attach(&table, id, move |y| {
                let _guard = Drops(counter);
                y.block();
                panic!("cancelled task must not reach user code here");
            })
            .unwrap();
        assert_eq!(scheduler.step(&table).unwrap(), Dispatch::Blocked(id));
        let mut host = StopHost::new(table, scheduler, timeouts);
        let now = Instant::now();
        host.begin(id, now).unwrap();
        Self {
            host,
            now,
            id,
            cancel,
            kill,
            confirm,
            drops,
        }
    }

    fn poll(&mut self, at: Instant, bridge: &mut impl StopBridge) -> Result<Status, StopError> {
        self.host.poll(
            StopProofs {
                cancel: Some(&self.cancel),
                kill: Some(&self.kill),
                confirm: Some(&self.confirm),
            },
            bridge,
            || at,
        )
    }
}

struct Bridge {
    exit: bool,
    effects: bool,
    other_ticket: Option<StopTicket>,
    calls: usize,
}
impl Bridge {
    fn complete() -> Self {
        Self {
            exit: true,
            effects: true,
            other_ticket: None,
            calls: 0,
        }
    }
}
impl StopBridge for Bridge {
    fn poll(&mut self, request: &StopRequest) -> Result<Option<ReceiptDelivery>, BridgeError> {
        self.calls += 1;
        Ok(Some(ReceiptDelivery {
            report: BridgeReport {
                ticket: self.other_ticket.unwrap_or(request.ticket),
                evidence: StopEvidence {
                    exit: self.exit.then_some(ExitReceiptId(nz(7))),
                    effects_accounted: self.effects.then_some(EffectLedgerReceiptId(nz(8))),
                },
            },
            exit: None,
            effects: None,
        }))
    }
}

#[test]
fn complete_blocked_stop_preserves_cancel_wake_unmap_kill_and_confirmation_order() {
    let mut f = Fixture::blocked(Timeouts::uniform(LIMIT));
    let mut bridge = Bridge::complete();
    let now = f.now;
    let phases = [
        Phase::Wake,
        Phase::AwaitUnwindAndUnmap,
        Phase::RequestKill,
        Phase::AwaitReceipts,
        Phase::ConfirmKilled,
    ];
    for (idx, phase) in phases.into_iter().enumerate() {
        assert!(
            matches!(f.poll(now, &mut bridge).unwrap(), Status::Active { phase: actual, .. } if actual == phase)
        );
        assert_eq!(f.drops.get(), u32::from(idx >= 2));
        assert_eq!(
            f.host.table().get(f.id).unwrap().state(),
            if idx < 3 {
                ProcessState::Running
            } else {
                ProcessState::Stopping
            }
        );
        assert_eq!(bridge.calls, usize::from(idx >= 4));
    }
    let Status::Killed(confirmed) = f.poll(now, &mut bridge).unwrap() else {
        panic!("expected Killed")
    };
    assert_eq!(
        f.host.table().get(f.id).unwrap().state(),
        ProcessState::Killed
    );
    assert_eq!(confirmed.exit, ExitReceiptId(nz(7)));
    assert_eq!(confirmed.effects_accounted, EffectLedgerReceiptId(nz(8)));
    let actions: Vec<_> = f.host.audit().iter().map(|x| x.action).collect();
    assert!(matches!(actions.as_slice(), [
        AuditAction::Begin, AuditAction::CancelAccepted(_), AuditAction::WakeChecked { enqueued: true },
        AuditAction::StackUnmapped(report), AuditAction::KillRequested(_), AuditAction::ReceiptsReceived(_), AuditAction::Confirmed(_),
    ] if report.state == StackState::Unmapped && report.unmap_attempts == 1));
    assert_eq!(f.poll(now, &mut bridge).unwrap(), Status::Killed(confirmed));
    assert_eq!(f.host.audit().len(), actions.len());
}

#[test]
fn each_phase_deadline_is_terminal_and_audits_the_exact_stalled_step() {
    for (idx, expected) in [
        Phase::RequestCancel,
        Phase::Wake,
        Phase::AwaitUnwindAndUnmap,
        Phase::RequestKill,
        Phase::AwaitReceipts,
        Phase::ConfirmKilled,
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = Fixture::blocked(Timeouts::uniform(LIMIT));
        let mut bridge = Bridge::complete();
        for _ in 0..idx {
            f.poll(f.now, &mut bridge).unwrap();
        }
        let audit_len = f.host.audit().len();
        let Status::TimedOut { process, timeout } = f.poll(f.now + LIMIT, &mut bridge).unwrap()
        else {
            panic!("expected timeout at {expected:?}")
        };
        assert_eq!(process, f.id);
        assert_eq!(timeout.phase, expected);
        assert_eq!(timeout.deadline, f.now + LIMIT);
        assert_eq!(
            f.host.audit().last().unwrap().action,
            AuditAction::TimedOut(timeout)
        );
        assert_eq!(
            f.host.table().get(f.id).unwrap().state(),
            if idx <= 3 {
                ProcessState::Running
            } else {
                ProcessState::Stopping
            }
        );
        f.poll(f.now + LIMIT * 2, &mut bridge).unwrap();
        assert_eq!(f.host.audit().len(), audit_len + 1);
    }
}

#[test]
fn incomplete_bridge_receipts_cannot_confirm_or_advance() {
    let mut f = Fixture::blocked(Timeouts {
        receipts: Duration::from_secs(2),
        ..Timeouts::uniform(LIMIT)
    });
    let mut bridge = Bridge {
        effects: false,
        ..Bridge::complete()
    };
    for _ in 0..4 {
        f.poll(f.now, &mut bridge).unwrap();
    }
    assert!(matches!(
        f.poll(f.now + Duration::from_secs(1), &mut bridge).unwrap(),
        Status::Active {
            phase: Phase::AwaitReceipts,
            ..
        }
    ));
    assert_eq!(
        f.host.table().get(f.id).unwrap().state(),
        ProcessState::Stopping
    );
    assert!(
        matches!(f.poll(f.now + Duration::from_secs(2), &mut bridge).unwrap(), Status::TimedOut { timeout, .. } if timeout.phase == Phase::AwaitReceipts)
    );
    assert!(!f.host.audit().iter().any(|r| matches!(
        r.action,
        AuditAction::ReceiptsReceived(_) | AuditAction::Confirmed(_)
    )));
}

#[test]
fn late_complete_bridge_response_is_not_used_for_confirmation() {
    struct Late<'a> {
        clock: &'a Cell<Instant>,
    }
    impl StopBridge for Late<'_> {
        fn poll(&mut self, request: &StopRequest) -> Result<Option<ReceiptDelivery>, BridgeError> {
            self.clock.set(self.clock.get() + LIMIT);
            Bridge::complete().poll(request)
        }
    }
    let mut f = Fixture::blocked(Timeouts::uniform(LIMIT));
    let mut bridge = Bridge::complete();
    for _ in 0..4 {
        f.poll(f.now, &mut bridge).unwrap();
    }
    let clock = Cell::new(f.now);
    let result = f
        .host
        .poll(
            StopProofs {
                cancel: Some(&f.cancel),
                kill: Some(&f.kill),
                confirm: Some(&f.confirm),
            },
            &mut Late { clock: &clock },
            || clock.get(),
        )
        .unwrap();
    assert!(
        matches!(result, Status::TimedOut { timeout, .. } if timeout.phase == Phase::AwaitReceipts)
    );
    assert_eq!(
        f.host.table().get(f.id).unwrap().state(),
        ProcessState::Stopping
    );
}

fn kill(table: &mut ProcessTable, authority: &LifecycleAuthority, id: ProcessId) -> StopRequest {
    let cap = grant(authority, LifecycleScope::Control(id, ControlCommand::Kill));
    let ControlOutcome::StopRequested(request) = table
        .control(Some(&cap), id, ControlCommand::Kill, Instant::now())
        .unwrap()
    else {
        panic!("kill did not request stop")
    };
    request
}

#[test]
fn bridge_must_match_the_pending_stop_ticket() {
    let (mut other_table, authority) = ProcessTable::new(IssuerId(nz(1)), LIMIT);
    let other = register(&mut other_table, &authority);
    let other_stop = kill(&mut other_table, &authority, other);
    let mut f = Fixture::blocked(Timeouts::uniform(LIMIT));
    let mut bridge = Bridge {
        other_ticket: Some(other_stop.ticket),
        ..Bridge::complete()
    };
    for _ in 0..4 {
        f.poll(f.now, &mut bridge).unwrap();
    }
    assert!(matches!(
        f.poll(f.now, &mut bridge),
        Err(StopError::WrongStopTicket)
    ));
    assert_eq!(
        f.host.status(),
        Status::Failed {
            process: f.id,
            phase: Phase::AwaitReceipts
        }
    );
    assert_eq!(
        f.host.table().get(f.id).unwrap().state(),
        ProcessState::Stopping
    );
}

#[test]
fn retention_report_has_holder_reason_time_and_survives_table_reap_and_driver_drop() {
    let (mut table, authority) = ProcessTable::new(IssuerId(nz(1)), LIMIT);
    let id = register(&mut table, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler.attach(&table, id, |y| y.block()).unwrap();
    assert_eq!(scheduler.step(&table).unwrap(), Dispatch::Blocked(id));
    let before = stack_snapshot();
    assert!(!before.retained.iter().any(|r| r.process == id));
    let stop = kill(&mut table, &authority, id);
    assert!(
        matches!(scheduler.step(&table).unwrap(), Dispatch::Detached(actual, s) if actual == id && s.state == StackState::RetainedLiveFrames)
    );
    let mut snapshot = stack_snapshot();
    assert_eq!(snapshot.retained_count, snapshot.retained.len());
    assert!(snapshot.retained_count > before.retained_count);
    let entry = *snapshot.retained.iter().find(|r| r.process == id).unwrap();
    assert_eq!(entry.cause, DisposalCause::LogicalStop);
    assert_eq!(
        entry.holder,
        StackHolder::IntentionallyRetainedFiberAllocation
    );
    assert_eq!(entry.stack.unmap_attempts, 0);
    assert!(entry.retained_since >= before.observed_at);
    assert_eq!(
        entry.retained_for,
        snapshot.observed_at.duration_since(entry.retained_since)
    );
    let ack = grant(&authority, LifecycleScope::ConfirmStop(id));
    let evidence = Bridge::complete()
        .poll(&stop)
        .unwrap()
        .unwrap()
        .report
        .evidence;
    table
        .confirm_stop(Some(&ack), stop.ticket, evidence)
        .unwrap();
    let reap = grant(&authority, LifecycleScope::Reap(id));
    table.reap(Some(&reap), id).unwrap();
    drop(scheduler);
    drop(table);
    snapshot.retained.clear(); // modifying one snapshot never mutates reports
    let after = stack_snapshot();
    assert_eq!(after.retained.iter().filter(|r| r.process == id).count(), 1);
    let retained = after.retained.iter().find(|r| r.process == id).unwrap();
    assert_eq!(retained.retained_since, entry.retained_since);
    assert!(retained.retained_for >= entry.retained_for);
}

#[test]
fn dropping_driver_directly_records_parked_stacks_and_counts_reclaimed_stacks() {
    let (mut table, authority) = ProcessTable::new(IssuerId(nz(1)), LIMIT);
    let parked = register(&mut table, &authority);
    let done = register(&mut table, &authority);
    let mut scheduler = Scheduler::new(|| {});
    scheduler.attach(&table, parked, |y| y.block()).unwrap();
    scheduler.attach(&table, done, |_| {}).unwrap();
    let before = stack_snapshot().reclaimed_count;
    assert_eq!(scheduler.step(&table).unwrap(), Dispatch::Blocked(parked));
    assert!(
        matches!(scheduler.step(&table).unwrap(), Dispatch::Exited(actual, _) if actual == done)
    );
    drop(scheduler);
    let report = stack_snapshot();
    assert!(report.reclaimed_count > before);
    assert!(!report.retained.iter().any(|r| r.process == done));
    let entry = report
        .retained
        .iter()
        .find(|r| r.process == parked)
        .unwrap();
    assert_eq!(entry.cause, DisposalCause::SchedulerDropped);
    assert_eq!(
        entry.holder,
        StackHolder::IntentionallyRetainedFiberAllocation
    );
}

#[test]
fn none_of_the_three_authorized_actions_can_be_substituted() {
    for (phase_index, expected) in [
        (0, Phase::RequestCancel),
        (3, Phase::RequestKill),
        (5, Phase::ConfirmKilled),
    ] {
        let mut f = Fixture::blocked(Timeouts::uniform(LIMIT));
        let mut bridge = Bridge::complete();
        for _ in 0..phase_index {
            f.poll(f.now, &mut bridge).unwrap();
        }
        let proofs = StopProofs {
            cancel: (expected != Phase::RequestCancel).then_some(&f.cancel),
            kill: (expected != Phase::RequestKill).then_some(&f.kill),
            confirm: (expected != Phase::ConfirmKilled).then_some(&f.confirm),
        };
        assert!(f.host.poll(proofs, &mut bridge, || f.now).is_err());
        assert_eq!(
            f.host.status(),
            Status::Failed {
                process: f.id,
                phase: expected
            }
        );
        assert_eq!(
            f.host.table().get(f.id).unwrap().state(),
            if phase_index < 5 {
                ProcessState::Running
            } else {
                ProcessState::Stopping
            }
        );
        assert_eq!(f.host.audit().last().unwrap().action, AuditAction::Failed);
    }
}

#[test]
fn late_local_unwind_is_recorded_as_stalled_and_never_kills() {
    struct AdvanceClock(Rc<Cell<Instant>>);
    impl Drop for AdvanceClock {
        fn drop(&mut self) {
            self.0.set(self.0.get() + LIMIT);
        }
    }
    let (mut table, authority) = ProcessTable::new(IssuerId(nz(1)), LIMIT);
    let id = register(&mut table, &authority);
    let clock = Rc::new(Cell::new(Instant::now()));
    let task_clock = Rc::clone(&clock);
    let mut scheduler = Scheduler::new(|| {});
    scheduler
        .attach(&table, id, move |y| {
            let _guard = AdvanceClock(task_clock);
            y.block();
        })
        .unwrap();
    assert_eq!(scheduler.step(&table).unwrap(), Dispatch::Blocked(id));
    let probe = scheduler.stack_probe(id).unwrap();
    let mut host = StopHost::new(table, scheduler, Timeouts::uniform(LIMIT));
    host.begin(id, clock.get()).unwrap();
    let cancel = grant(&authority, LifecycleScope::CancelTask(id));
    let kill = grant(
        &authority,
        LifecycleScope::Control(id, ControlCommand::Kill),
    );
    let proofs = StopProofs {
        cancel: Some(&cancel),
        kill: Some(&kill),
        confirm: None,
    };
    let mut bridge = Bridge::complete();
    host.poll(proofs, &mut bridge, || clock.get()).unwrap();
    host.poll(proofs, &mut bridge, || clock.get()).unwrap();
    assert!(
        matches!(host.poll(proofs, &mut bridge, || clock.get()).unwrap(), Status::TimedOut { timeout, .. } if timeout.phase == Phase::AwaitUnwindAndUnmap)
    );
    assert_eq!(probe.report().state, StackState::Unmapped);
    assert_eq!(host.table().get(id).unwrap().state(), ProcessState::Running);
    assert_eq!(host.table().stop_status(id), None);
    assert_eq!(bridge.calls, 0);
}
