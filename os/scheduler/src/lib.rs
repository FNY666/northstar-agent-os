//! Single-driver priority scheduling with FIFO aging and optional native preemption.
#![forbid(unsafe_code)]

mod stack_observability;
use stack_observability::ObserveDisposal;
pub use stack_observability::{
    stack_snapshot, DisposalCause, RetainedStack, StackHolder, StackSnapshot,
};

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt, io,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

pub use northstar_os_context::{
    ComputeProbe, ComputeProgress, NativeOp, StackProbe, StackReport, StackState, TaskExit, Yielder,
};
use northstar_os_context::{ContextError, Fiber, Outcome, WakeInterrupt};
use northstar_os_core::{
    budget::{BudgetError, BudgetEvent},
    process::{Priority, ProcessId, ProcessState},
    process_table::{LifecycleCapability, LifecycleGrant, ProcessTable, TableError},
};

#[derive(Debug)]
pub enum ScheduleError {
    NotRunnable(ProcessId),
    InvalidTimeSlice,
    MeterRequired(ProcessId),
    Accounting(BudgetError),
    DuplicateTask(ProcessId),
    UnknownTask(ProcessId),
    Context(ContextError),
    Authorization(TableError),
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunnable(id) => {
                write!(f, "process {id:?} is not Running in the process table")
            }
            Self::InvalidTimeSlice => {
                f.write_str("native time slice must be nonzero and fit in Linux timespec")
            }
            Self::Accounting(error) => write!(f, "task budget accounting: {error:?}"),
            Self::MeterRequired(id) => {
                write!(f, "governed process {id:?} needs native metered dispatch")
            }
            Self::DuplicateTask(id) => write!(f, "process {id:?} already has or finished a task"),
            Self::UnknownTask(id) => write!(f, "process {id:?} has no attached live task"),
            Self::Context(error) => write!(f, "task context: {error}"),
            Self::Authorization(error) => write!(f, "task cancellation: {error}"),
        }
    }
}

impl Error for ScheduleError {}

impl From<ContextError> for ScheduleError {
    fn from(err: ContextError) -> Self {
        Self::Context(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    Preempted(ProcessId),
    PriorityPreempted(ProcessId),
    Yielded(ProcessId),
    Blocked(ProcessId),
    Exited(ProcessId, TaskExit),
    /// Detached without a fiber exit acknowledgment; inspect the stack report.
    Detached(ProcessId, StackReport),
    Idle,
}

struct Task {
    id: ProcessId,
    fiber: Option<Fiber>,
    cause: DisposalCause,
    queued: bool,
    queued_at: u64,
    parked: bool,
    cancelling: bool,
    slice: Option<Duration>,
}

impl Task {
    fn fiber(&self) -> &Fiber {
        self.fiber.as_ref().expect("live task has a fiber")
    }

    fn fiber_mut(&mut self) -> &mut Fiber {
        self.fiber.as_mut().expect("live task has a fiber")
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(fiber) = self.fiber.take() {
            let observer = ObserveDisposal {
                process: self.id,
                cause: self.cause,
                probe: fiber.stack_probe(),
            };
            drop(fiber);
            drop(observer);
        }
    }
}

struct RetiredTask {
    probe: StackProbe,
    exit: Option<TaskExit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancellationRequest {
    pub grant: LifecycleGrant,
    pub newly_requested: bool,
}

/// After this many other successful dispatches, use FIFO ahead of base priority.
pub const AGING_DISPATCHES: u64 = 3;

#[derive(Default)]
struct Inbox {
    eligible: HashMap<ProcessId, Priority>,
    pending: VecDeque<ProcessId>,
    active: Option<(Priority, WakeInterrupt)>,
}

/// Trusted, target-bound readiness publisher. May be moved to an event thread;
/// does not run a task or confer rights to change its lifecycle or priority.
#[derive(Clone)]
pub struct WakeHandle {
    id: ProcessId,
    inbox: Weak<Mutex<Inbox>>,
}
impl WakeHandle {
    pub fn notify(&self) -> io::Result<bool> {
        let Some(inbox) = self.inbox.upgrade() else {
            return Ok(false);
        };
        let mut inbox = inbox.lock().unwrap_or_else(|e| e.into_inner());
        let Some(priority) = inbox.eligible.remove(&self.id) else {
            return Ok(false);
        };
        inbox.pending.push_back(self.id);
        if let Some((running, interrupt)) = &inbox.active {
            if priority > *running {
                interrupt.request()?;
            }
        }
        Ok(true)
    }
}

/// Trusted, synchronous host-side driver; there is only one running fiber.
/// The inbox permits notification, not scheduling or table mutation.
pub struct Scheduler {
    ready: VecDeque<ProcessId>,
    dispatches: u64,
    inbox: Arc<Mutex<Inbox>>,
    tasks: HashMap<ProcessId, Task>,
    retired: HashMap<ProcessId, RetiredTask>,
    current: Option<ProcessId>,
    preemption: bool,
    idle: Box<dyn FnMut()>,
}

impl Scheduler {
    pub fn new(idle: impl FnMut() + 'static) -> Self {
        Self {
            ready: VecDeque::new(),
            dispatches: 0,
            inbox: Arc::default(),
            tasks: HashMap::new(),
            retired: HashMap::new(),
            current: None,
            preemption: false,
            idle: Box::new(idle),
        }
    }

    pub fn current(&self) -> Option<ProcessId> {
        self.current
    }

    pub fn ready_count(&self) -> usize {
        self.ready.len()
    }

    fn runnable(table: &ProcessTable, id: ProcessId) -> bool {
        table
            .get(id)
            .is_some_and(|p| p.state() == ProcessState::Running)
    }

    /// Attach a trusted entry to an already authorized Running process. The
    /// host owns the one scheduler and supplies its authoritative table.
    pub fn attach(
        &mut self,
        table: &ProcessTable,
        id: ProcessId,
        entry: impl FnOnce(&Yielder<'_>) + 'static,
    ) -> Result<(), ScheduleError> {
        if table.budget(id).is_some() {
            return Err(ScheduleError::MeterRequired(id));
        }
        self.attach_fiber(table, id, None, || Fiber::new(entry))
    }

    /// Opt in only data-only native jobs; arbitrary Rust closures remain cooperative.
    pub fn attach_native(
        &mut self,
        table: &ProcessTable,
        id: ProcessId,
        slice: Duration,
        program: Vec<NativeOp>,
        probe: ComputeProbe,
    ) -> Result<(), ScheduleError> {
        if slice.is_zero() || slice.as_secs() > i64::MAX as u64 {
            return Err(ScheduleError::InvalidTimeSlice);
        }
        self.attach_fiber(table, id, Some(slice), || Fiber::native(program, probe))
    }

    pub fn set_preemption(&mut self, enabled: bool) {
        self.preemption = enabled;
    }

    fn attach_fiber(
        &mut self,
        table: &ProcessTable,
        id: ProcessId,
        slice: Option<Duration>,
        fiber: impl FnOnce() -> Result<Fiber, ContextError>,
    ) -> Result<(), ScheduleError> {
        if !Self::runnable(table, id) {
            return Err(ScheduleError::NotRunnable(id));
        }
        if self.tasks.contains_key(&id) || self.retired.contains_key(&id) {
            return Err(ScheduleError::DuplicateTask(id));
        }
        let fiber = fiber()?;
        self.tasks.insert(
            id,
            Task {
                id,
                fiber: Some(fiber),
                cause: DisposalCause::SchedulerDropped,
                queued: true,
                queued_at: self.dispatches,
                parked: false,
                cancelling: false,
                slice,
            },
        );
        self.ready.push_back(id);
        Ok(())
    }

    pub fn stack_probe(&self, id: ProcessId) -> Option<StackProbe> {
        self.tasks
            .get(&id)
            .map(|task| task.fiber().stack_probe())
            .or_else(|| self.retired.get(&id).map(|task| task.probe.clone()))
    }

    /// Observed fiber exit, distinct from a detached task or a host exit receipt.
    pub fn task_exit(&self, id: ProcessId) -> Option<TaskExit> {
        self.retired.get(&id)?.exit
    }

    /// Authorize a task-only cancellation. This neither changes table state
    /// nor wakes a parked task: it arms the next eligible cleanup continuation.
    pub fn request_cancel(
        &mut self,
        table: &ProcessTable,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
    ) -> Result<CancellationRequest, ScheduleError> {
        let grant = table
            .authorize_task_cancel(capability, id)
            .map_err(ScheduleError::Authorization)?;
        if !Self::runnable(table, id) {
            return Err(ScheduleError::NotRunnable(id));
        }
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(ScheduleError::UnknownTask(id))?;
        let newly_requested = task.fiber_mut().request_cancel()?;
        task.cancelling = true;
        Ok(CancellationRequest {
            grant,
            newly_requested,
        })
    }

    fn retire(
        &mut self,
        id: ProcessId,
        cause: DisposalCause,
        exit: Option<TaskExit>,
    ) -> StackReport {
        let mut task = self.tasks.remove(&id).expect("registered task exists");
        task.cause = cause;
        let probe = task.fiber().stack_probe();
        self.ready.retain(|queued| *queued != id);
        self.retired.insert(
            id,
            RetiredTask {
                probe: probe.clone(),
                exit,
            },
        );
        drop(task);
        probe.report()
    }

    /// Give a trusted readiness source a token for exactly this task.
    pub fn wake_handle(&self, id: ProcessId) -> Result<WakeHandle, ScheduleError> {
        if !self.tasks.contains_key(&id) {
            return Err(ScheduleError::UnknownTask(id));
        }
        Ok(WakeHandle {
            id,
            inbox: Arc::downgrade(&self.inbox),
        })
    }

    /// Synchronous host wake at a driver boundary.
    pub fn wake(&mut self, table: &ProcessTable, id: ProcessId) -> Result<bool, ScheduleError> {
        let inbox = Arc::clone(&self.inbox);
        let mut inbox = inbox.lock().unwrap_or_else(|e| e.into_inner());
        let result = self.enqueue_wake(table, id)?;
        inbox.eligible.remove(&id);
        inbox.pending.retain(|pending| *pending != id);
        Ok(result)
    }

    fn enqueue_wake(&mut self, table: &ProcessTable, id: ProcessId) -> Result<bool, ScheduleError> {
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(ScheduleError::UnknownTask(id))?;
        if !Self::runnable(table, id) {
            return Err(ScheduleError::NotRunnable(id));
        }
        if task.queued {
            return Ok(false);
        }
        task.queued = true;
        task.parked = false;
        task.queued_at = self.dispatches;
        self.ready.push_back(id);
        Ok(true)
    }

    fn publish_parked(&self, table: &ProcessTable, inbox: &mut Inbox) {
        inbox.eligible.clear();
        for id in self
            .tasks
            .iter()
            .filter(|(_, task)| task.parked)
            .map(|(id, _)| *id)
        {
            if let Some(process) = table.get(id).filter(|p| p.state() == ProcessState::Running) {
                if !inbox.pending.contains(&id) {
                    inbox.eligible.insert(id, process.priority());
                }
            }
        }
    }

    fn select(&self, table: &ProcessTable) -> Option<(usize, bool)> {
        let mut best = None;
        for (index, id) in self.ready.iter().enumerate() {
            let priority = table.get(*id).expect("ready process exists").priority();
            if self.dispatches.wrapping_sub(self.tasks[id].queued_at) >= AGING_DISPATCHES {
                return Some((index, true)); // first (oldest) aged entry
            }
            if best.is_none_or(|(_, previous)| priority > previous) {
                best = Some((index, priority));
            }
        }
        best.map(|(index, _)| (index, false))
    }

    /// Run one task until it yields, blocks, exits, or its native slice expires. Use at bootstrap or at
    /// a cooperative/idle boundary. The caller drives the following dispatch.
    pub fn step(&mut self, table: &ProcessTable) -> Result<Dispatch, ScheduleError> {
        self.step_inner(table, &mut None, false)
    }

    /// Dispatch and charge the governed process before returning to the host.
    pub fn step_metered(
        &mut self,
        table: &mut ProcessTable,
    ) -> Result<(Dispatch, Option<BudgetEvent>), ScheduleError> {
        let mut sample = None;
        let dispatch = self.step_inner(table, &mut sample, true)?;
        let suspended = if let Some((id, elapsed)) = sample {
            table
                .charge_cpu(id, elapsed, !matches!(dispatch, Dispatch::Exited(..)))
                .map_err(ScheduleError::Accounting)?
        } else {
            None
        };
        Ok((dispatch, suspended))
    }

    fn step_inner(
        &mut self,
        table: &ProcessTable,
        sample: &mut Option<(ProcessId, Duration)>,
        metered: bool,
    ) -> Result<Dispatch, ScheduleError> {
        // Includes blocked tasks that have no run-queue entry. Do not resume
        // any observed Stopping/Killed fiber, even for cancellation cleanup.
        if let Some(id) = self
            .tasks
            .keys()
            .copied()
            .filter(|id| {
                table.get(*id).is_some_and(|p| {
                    matches!(p.state(), ProcessState::Stopping | ProcessState::Killed)
                })
            })
            .min_by_key(|id| id.0)
        {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            inbox.eligible.remove(&id);
            inbox.pending.retain(|pending| *pending != id);
            drop(inbox);
            return Ok(Dispatch::Detached(
                id,
                self.retire(id, DisposalCause::LogicalStop, None),
            ));
        }
        let inbox_ref = Arc::clone(&self.inbox);
        let mut inbox = inbox_ref.lock().unwrap_or_else(|e| e.into_inner());
        // Consume the notifications and publish the next current dispatch
        // under one lock: a concurrent higher wake cannot fall into a gap.
        for id in std::mem::take(&mut inbox.pending) {
            if self.tasks.get(&id).is_some_and(|task| task.parked) && Self::runnable(table, id) {
                self.enqueue_wake(table, id)?;
            }
        }
        self.ready.retain(|id| {
            if Self::runnable(table, *id) {
                true
            } else {
                self.tasks.get_mut(id).expect("queued task").queued = false;
                false
            }
        });
        self.publish_parked(table, &mut inbox);
        while let Some((index, aged)) = self.select(table) {
            let id = self.ready.remove(index).expect("selected queue index");
            let task = self.tasks.get_mut(&id).expect("queued task exists");
            task.queued = false;
            task.parked = false;
            let budget = table.budget(id);
            if budget.is_some() && (!metered || task.slice.is_none() || task.cancelling) {
                task.queued = true;
                self.ready.insert(index, id);
                return Err(ScheduleError::MeterRequired(id));
            }
            let slice = if let Some(budget) = budget {
                let remaining = budget.cpu_left();
                if remaining.is_zero() {
                    continue;
                }
                task.slice.map(|s| s.min(remaining))
            } else {
                task.slice.filter(|_| self.preemption)
            };
            // Aged turns are protected from higher-wake shortening, but not
            // from ordinary timer expiry or the remaining budget.
            let interrupt =
                (slice.is_some() && !aged && !task.cancelling).then(WakeInterrupt::default);
            inbox.active = interrupt.as_ref().map(|interrupt| {
                (
                    table.get(id).expect("selected process").priority(),
                    interrupt.clone(),
                )
            });
            drop(inbox);
            self.current = Some(id);
            let outcome = if task.cancelling {
                task.fiber_mut().resume_cancelled()
            } else if let Some(slice) = slice {
                task.fiber_mut()
                    .resume_sliced_with_wake(slice, interrupt.as_ref())
            } else {
                task.fiber_mut().resume()
            };
            self.current = None;
            let mut inbox = inbox_ref.lock().unwrap_or_else(|e| e.into_inner());
            inbox.active = None;
            let shortened = interrupt.is_some_and(|i| i.was_shortened());
            if outcome.is_ok() {
                self.dispatches = self.dispatches.wrapping_add(1);
            }
            if budget.is_some() && outcome.is_ok() {
                *sample = Some((id, task.fiber().last_cpu()));
            }
            let result = match outcome {
                Ok(Outcome::Preempted | Outcome::Yielded | Outcome::Blocked) if task.cancelling => {
                    // Fiber disposal can drop host-captured values. Never
                    // hold the notification lock across user destructors.
                    drop(inbox);
                    return Ok(Dispatch::Detached(
                        id,
                        self.retire(id, DisposalCause::CleanupIncomplete, None),
                    ));
                }
                Ok(Outcome::Preempted) => {
                    task.queued = true;
                    task.queued_at = self.dispatches;
                    self.ready.push_back(id);
                    Ok(if shortened {
                        Dispatch::PriorityPreempted(id)
                    } else {
                        Dispatch::Preempted(id)
                    })
                }
                Ok(Outcome::Yielded) => {
                    task.queued = true;
                    task.queued_at = self.dispatches;
                    self.ready.push_back(id);
                    Ok(Dispatch::Yielded(id))
                }
                Ok(Outcome::Blocked) => {
                    task.parked = true;
                    Ok(Dispatch::Blocked(id))
                }
                Ok(Outcome::Exited(exit)) => {
                    drop(inbox);
                    self.retire(id, DisposalCause::TaskExited, Some(exit));
                    return Ok(Dispatch::Exited(id, exit));
                }
                Err(err) => {
                    task.queued = true;
                    self.ready.insert(index, id);
                    Err(err.into())
                }
            };
            self.publish_parked(table, &mut inbox);
            return result;
        }
        drop(inbox);
        (self.idle)();
        Ok(Dispatch::Idle)
    }
}

pub mod multi;
