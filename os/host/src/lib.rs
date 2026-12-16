//! Trusted host-side stop coordination. No timers, resource enforcement, or OS signals.
#![forbid(unsafe_code)]

pub mod audit_chain;
pub mod budget_host;
mod budget_journal;
#[cfg(test)]
mod crash_recovery;
mod local_executor;
pub mod multi_host;
pub mod multi_ledger;
#[cfg(test)]
mod shutdown;
pub mod wasm;
mod wasm_child;
mod wasm_scratch;
mod wasm_wire;

/// Kernel isolation primitives used by the trusted host. The host never
/// relaxes them silently: an unavailable Landlock ruleset or an uninstallable
/// seccomp filter is an error.
pub mod landlock {
    pub use northstar_os_isolation::landlock::*;
}

/// The syscall filter primitives. A filter is installed completely or the
/// workload does not run.
pub mod seccomp {
    pub use northstar_os_isolation::seccomp::*;
}

/// The namespace primitives. The requested namespaces are created completely
/// or the workload does not run in the host namespaces.
pub mod namespace {
    pub use northstar_os_isolation::namespace::*;
}

pub mod capability {
    pub use northstar_os_isolation::capability::*;
}

use local_executor::LocalRecords;
pub use local_executor::{
    BridgeError, Effect, EffectsReceipt, ExitReason, ExitReceipt, LocalExecutor, ReceiptDelivery,
    Work,
};

use std::{
    error::Error,
    fmt,
    rc::Rc,
    time::{Duration, Instant},
};

use northstar_os_core::{
    process::{ProcessId, ProcessState},
    process_table::{
        ControlCommand, ControlOutcome, LifecycleCapability, LifecycleGrant, ProcessTable,
        StopConfirmed, StopEvidence, StopRequest, StopTicket, TableError,
    },
};
pub use northstar_os_scheduler::{
    stack_snapshot, DisposalCause, RetainedStack, StackHolder, StackSnapshot,
};
use northstar_os_scheduler::{
    CancellationRequest, Dispatch, ScheduleError, Scheduler, StackReport, StackState, TaskExit,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    RequestCancel,
    Wake,
    AwaitUnwindAndUnmap,
    RequestKill,
    AwaitReceipts,
    ConfirmKilled,
}

#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub cancel: Duration,
    pub wake: Duration,
    pub unwind: Duration,
    pub kill: Duration,
    pub receipts: Duration,
    pub confirm: Duration,
}

impl Timeouts {
    pub fn uniform(timeout: Duration) -> Self {
        Self {
            cancel: timeout,
            wake: timeout,
            unwind: timeout,
            kill: timeout,
            receipts: timeout,
            confirm: timeout,
        }
    }

    fn for_phase(self, phase: Phase) -> Duration {
        match phase {
            Phase::RequestCancel => self.cancel,
            Phase::Wake => self.wake,
            Phase::AwaitUnwindAndUnmap => self.unwind,
            Phase::RequestKill => self.kill,
            Phase::AwaitReceipts => self.receipts,
            Phase::ConfirmKilled => self.confirm,
        }
    }
}

/// Borrow separate capabilities; the host workflow does not mint or infer rights.
#[derive(Clone, Copy)]
pub struct StopProofs<'a> {
    pub cancel: Option<&'a LifecycleCapability>,
    pub kill: Option<&'a LifecycleCapability>,
    pub confirm: Option<&'a LifecycleCapability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeReport {
    pub ticket: StopTicket,
    pub evidence: StopEvidence,
}

/// Delivery interface, not a source of trust. A local host pins an executor
/// independently and checks both signed, anchored receipts before confirmation.
pub trait StopBridge {
    fn poll(&mut self, request: &StopRequest) -> Result<Option<ReceiptDelivery>, BridgeError>;
}

#[derive(Debug)]
pub enum StopError {
    Busy,
    NotRunning(ProcessId),
    NoLiveTask(ProcessId),
    DeadlineOverflow(Phase),
    Schedule(ScheduleError),
    Table(TableError),
    StackNotReclaimed(StackReport),
    UnexpectedTaskExit(TaskExit),
    UnexpectedLifecycle,
    WrongStopTicket,
    UnauthenticatedReceipts,
    NoLocalExecutor,
    Bridge(BridgeError),
}

impl fmt::Display for StopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host stop: {self:?}")
    }
}

impl Error for StopError {}

impl From<ScheduleError> for StopError {
    fn from(error: ScheduleError) -> Self {
        Self::Schedule(error)
    }
}

impl From<TableError> for StopError {
    fn from(error: TableError) -> Self {
        Self::Table(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhaseTimeout {
    pub phase: Phase,
    pub entered_at: Instant,
    pub deadline: Instant,
    pub observed_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Idle,
    Active {
        process: ProcessId,
        phase: Phase,
        entered_at: Instant,
        deadline: Instant,
    },
    TimedOut {
        process: ProcessId,
        timeout: PhaseTimeout,
    },
    Failed {
        process: ProcessId,
        phase: Phase,
    },
    Killed(StopConfirmed),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    Begin,
    CancelAccepted(CancellationRequest),
    AlreadyExited(LifecycleGrant),
    WakeChecked { enqueued: bool },
    StackUnmapped(StackReport),
    KillRequested(StopRequest),
    ReceiptsReceived(BridgeReport),
    Confirmed(StopConfirmed),
    TimedOut(PhaseTimeout),
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRecord {
    pub process: ProcessId,
    pub phase: Phase,
    pub at: Instant,
    pub action: AuditAction,
}

enum Progress {
    Pending,
    Advance(Phase, AuditAction),
    Done(StopConfirmed),
}

/// One host-driven stop workflow at a time. Owns the authoritative table and
/// its scheduler so phases cannot be bypassed through mutable accessors.
pub struct StopHost {
    table: ProcessTable,
    scheduler: Scheduler,
    timeouts: Timeouts,
    status: Status,
    request: Option<StopRequest>,
    evidence: Option<BridgeReport>,
    audit: Vec<AuditRecord>,
    local: Option<Rc<LocalRecords>>,
}

impl StopHost {
    fn new(table: ProcessTable, scheduler: Scheduler, timeouts: Timeouts) -> Self {
        Self {
            table,
            scheduler,
            timeouts,
            status: Status::Idle,
            request: None,
            evidence: None,
            audit: Vec::new(),
            local: None,
        }
    }

    pub fn table(&self) -> &ProcessTable {
        &self.table
    }
    pub fn audit(&self) -> &[AuditRecord] {
        &self.audit
    }
    pub fn status(&self) -> Status {
        self.status
    }

    pub fn attach_local(
        &mut self,
        process: ProcessId,
        program: Vec<Work>,
    ) -> Result<(), StopError> {
        self.require_inactive()?;
        self.local
            .as_ref()
            .ok_or(StopError::NoLocalExecutor)?
            .attach(&mut self.scheduler, &self.table, process, program)
    }

    pub fn drive(&mut self) -> Result<Dispatch, StopError> {
        self.require_inactive()?;
        self.drive_once()
    }

    pub fn wake_local(&mut self, process: ProcessId) -> Result<bool, StopError> {
        self.require_inactive()?;
        Ok(self.scheduler.wake(&self.table, process)?)
    }

    fn require_inactive(&self) -> Result<(), StopError> {
        if matches!(self.status, Status::Active { .. }) {
            Err(StopError::Busy)
        } else {
            Ok(())
        }
    }

    fn drive_once(&mut self) -> Result<Dispatch, StopError> {
        let dispatch = self.scheduler.step(&self.table)?;
        if let Some(local) = &self.local {
            local.observe(dispatch);
        }
        Ok(dispatch)
    }

    fn local_exited(&self, process: ProcessId) -> bool {
        self.local
            .as_ref()
            .is_some_and(|local| local.exited(process))
    }

    fn record(&mut self, process: ProcessId, phase: Phase, at: Instant, action: AuditAction) {
        self.audit.push(AuditRecord {
            process,
            phase,
            at,
            action,
        });
    }

    fn enter(&mut self, process: ProcessId, phase: Phase, now: Instant) -> Result<(), StopError> {
        let deadline = now
            .checked_add(self.timeouts.for_phase(phase))
            .ok_or(StopError::DeadlineOverflow(phase))?;
        self.status = Status::Active {
            process,
            phase,
            entered_at: now,
            deadline,
        };
        Ok(())
    }

    pub fn begin(&mut self, process: ProcessId, now: Instant) -> Result<(), StopError> {
        self.require_inactive()?;
        if !self
            .table
            .get(process)
            .is_some_and(|p| p.state() == ProcessState::Running)
        {
            return Err(StopError::NotRunning(process));
        }
        if !self.scheduler.stack_probe(process).is_some_and(|p| {
            p.report().state == StackState::Mapped
                || self.local_exited(process) && p.report().state == StackState::Unmapped
        }) {
            return Err(StopError::NoLiveTask(process));
        }
        self.enter(process, Phase::RequestCancel, now)?;
        self.request = None;
        self.evidence = None;
        self.record(process, Phase::RequestCancel, now, AuditAction::Begin);
        Ok(())
    }

    fn timeout(
        &mut self,
        process: ProcessId,
        phase: Phase,
        entered_at: Instant,
        deadline: Instant,
        observed_at: Instant,
    ) -> Status {
        let timeout = PhaseTimeout {
            phase,
            entered_at,
            deadline,
            observed_at,
        };
        self.record(process, phase, observed_at, AuditAction::TimedOut(timeout));
        self.status = Status::TimedOut { process, timeout };
        self.status
    }

    /// Advance at most one phase. The caller's clock must be monotonic. An
    /// expired phase is terminal for this workflow; no later command is sent.
    /// A non-yielding task/bridge can delay observation, never be preempted here.
    pub fn poll(
        &mut self,
        proofs: StopProofs<'_>,
        bridge: &mut impl StopBridge,
        clock: impl Fn() -> Instant,
    ) -> Result<Status, StopError> {
        let Status::Active {
            process,
            phase,
            entered_at,
            deadline,
        } = self.status
        else {
            return Ok(self.status);
        };
        let before = clock();
        if before >= deadline {
            return Ok(self.timeout(process, phase, entered_at, deadline, before));
        }
        let progress = self.perform(process, phase, proofs, bridge, before);
        // These two stages invoke task/bridge code. A late result cannot
        // advance the phase, even if the operation eventually returned.
        let observed = if matches!(phase, Phase::AwaitUnwindAndUnmap | Phase::AwaitReceipts) {
            clock()
        } else {
            before
        };
        if observed >= deadline {
            return Ok(self.timeout(process, phase, entered_at, deadline, observed));
        }
        match progress {
            Ok(Progress::Pending) => {}
            Ok(Progress::Advance(next, action)) => {
                self.record(process, phase, observed, action);
                if let Err(error) = self.enter(process, next, observed) {
                    self.record(process, next, observed, AuditAction::Failed);
                    self.status = Status::Failed {
                        process,
                        phase: next,
                    };
                    return Err(error);
                }
            }
            Ok(Progress::Done(confirmed)) => {
                self.record(process, phase, observed, AuditAction::Confirmed(confirmed));
                self.status = Status::Killed(confirmed);
            }
            Err(error) => {
                self.record(process, phase, observed, AuditAction::Failed);
                self.status = Status::Failed { process, phase };
                return Err(error);
            }
        }
        Ok(self.status)
    }

    fn checked_unwind(&self, process: ProcessId) -> Result<Option<StackReport>, StopError> {
        let report = self
            .scheduler
            .stack_probe(process)
            .ok_or(StopError::NoLiveTask(process))?
            .report();
        match self.scheduler.task_exit(process) {
            Some(exit)
                if (exit == TaskExit::Cancelled || self.local_exited(process))
                    && report.state == StackState::Unmapped
                    && report.unmap_attempts == 1 =>
            {
                Ok(Some(report))
            }
            Some(exit) if exit == TaskExit::Cancelled || self.local_exited(process) => {
                Err(StopError::StackNotReclaimed(report))
            }
            Some(other) => Err(StopError::UnexpectedTaskExit(other)),
            None if report.state == StackState::Mapped => Ok(None),
            None => Err(StopError::StackNotReclaimed(report)),
        }
    }

    fn perform(
        &mut self,
        process: ProcessId,
        phase: Phase,
        proofs: StopProofs<'_>,
        bridge: &mut impl StopBridge,
        now: Instant,
    ) -> Result<Progress, StopError> {
        match phase {
            Phase::RequestCancel => {
                if self.local_exited(process) {
                    let grant = self.table.authorize_task_cancel(proofs.cancel, process)?;
                    return Ok(Progress::Advance(
                        Phase::Wake,
                        AuditAction::AlreadyExited(grant),
                    ));
                }
                let request = self
                    .scheduler
                    .request_cancel(&self.table, proofs.cancel, process)?;
                Ok(Progress::Advance(
                    Phase::Wake,
                    AuditAction::CancelAccepted(request),
                ))
            }
            Phase::Wake => {
                let enqueued =
                    !self.local_exited(process) && self.scheduler.wake(&self.table, process)?;
                Ok(Progress::Advance(
                    Phase::AwaitUnwindAndUnmap,
                    AuditAction::WakeChecked { enqueued },
                ))
            }
            Phase::AwaitUnwindAndUnmap => {
                if self.checked_unwind(process)?.is_none() {
                    self.drive_once()?;
                }
                Ok(match self.checked_unwind(process)? {
                    Some(report) => {
                        Progress::Advance(Phase::RequestKill, AuditAction::StackUnmapped(report))
                    }
                    None => Progress::Pending,
                })
            }
            Phase::RequestKill => {
                self.checked_unwind(process)?
                    .ok_or(StopError::UnexpectedLifecycle)?;
                let ControlOutcome::StopRequested(request) =
                    self.table
                        .control(proofs.kill, process, ControlCommand::Kill, now)?
                else {
                    return Err(StopError::UnexpectedLifecycle);
                };
                if let Some(local) = &self.local {
                    local.authorize_issuance(request)?;
                }
                self.request = Some(request);
                Ok(Progress::Advance(
                    Phase::AwaitReceipts,
                    AuditAction::KillRequested(request),
                ))
            }
            Phase::AwaitReceipts => {
                let request = self.pending_request(process)?;
                let Some(delivery) = bridge.poll(&request).map_err(StopError::Bridge)? else {
                    return Ok(Progress::Pending);
                };
                let report = delivery.report;
                if report.ticket != request.ticket {
                    return Err(StopError::WrongStopTicket);
                }
                if report.evidence.exit.is_none() || report.evidence.effects_accounted.is_none() {
                    return Ok(Progress::Pending);
                }
                if let Some(local) = &self.local {
                    if delivery.exit.is_none() || delivery.effects.is_none() {
                        return Ok(Progress::Pending);
                    }
                    if !local.verifies(&delivery, &request) {
                        return Err(StopError::UnauthenticatedReceipts);
                    }
                } else if !cfg!(test) {
                    return Err(StopError::NoLocalExecutor);
                }
                self.evidence = Some(report);
                Ok(Progress::Advance(
                    Phase::ConfirmKilled,
                    AuditAction::ReceiptsReceived(report),
                ))
            }
            Phase::ConfirmKilled => {
                let request = self.pending_request(process)?;
                let report = self.evidence.ok_or(StopError::UnexpectedLifecycle)?;
                if report.ticket != request.ticket {
                    return Err(StopError::WrongStopTicket);
                }
                let confirmed =
                    self.table
                        .confirm_stop(proofs.confirm, request.ticket, report.evidence)?;
                if confirmed.lifecycle.transition.to != ProcessState::Killed {
                    return Err(StopError::UnexpectedLifecycle);
                }
                Ok(Progress::Done(confirmed))
            }
        }
    }

    fn pending_request(&self, process: ProcessId) -> Result<StopRequest, StopError> {
        let request = self.request.ok_or(StopError::UnexpectedLifecycle)?;
        if self.table.stop_status(process).map(|status| status.request) != Some(request) {
            return Err(StopError::UnexpectedLifecycle);
        }
        Ok(request)
    }
}
