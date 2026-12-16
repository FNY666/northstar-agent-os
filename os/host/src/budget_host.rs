//! Governed local work: native CPU dispatch plus mediated buffer and tool operations.
use std::{
    collections::{HashMap, VecDeque},
    fs::{File, OpenOptions},
    io::{self, Write},
    num::NonZeroU64,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};

pub use crate::budget_journal::{read_budget_records, BudgetRecord};
use crate::{
    audit_chain::{random, AuditError, Hash, ReceiptAudit},
    budget_journal,
    wasm::{self, CallGrants, HostCallRecord, ToolResult, WasmCompletion, WasmError, WasmSandbox},
};
use northstar_os_core::{
    budget::{
        Budget, BudgetAuthority, BudgetCommitError, BudgetError, BudgetEvent, BudgetIssuer,
        BudgetStatus, LoosenBudget,
    },
    permissions::IssuerId,
    process::{IsolationDomainId, Priority, ProcessId, ProcessState},
    process_table::{
        ControlCommand, LifecycleAuthority, LifecycleCapability, PriorityChanged, ProcessTable,
        Registration, TableError,
    },
    resources::ResourceLimits,
};
use northstar_os_scheduler::{ComputeProbe, Dispatch, NativeOp, ScheduleError, Scheduler};

#[derive(Debug)]
pub enum BudgetWork {
    Compute(NonZeroU64),
    Spin,
    Yield,
    Allocate { bytes: usize, fill: u8 },
    FreeLast,
    AppendByte(u8),
    AppendByteIf { previous: Operation, byte: u8 },
}

enum Request {
    Allocate { bytes: usize, fill: u8 },
    FreeLast,
    AppendByte(u8),
    AppendByteIf { previous: Operation, byte: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Allocated { bytes: usize },
    MemoryLimit,
    AllocationFailed,
    Freed { bytes: usize },
    Skipped,
    ToolRan,
    ToolDenied,
    ToolFailed(io::ErrorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDispatch {
    Native(Dispatch),
    Operation {
        process: ProcessId,
        result: Operation,
    },
    CpuSuspended {
        process: ProcessId,
        status: BudgetStatus,
    },
}

#[derive(Debug)]
pub enum BudgetHostError {
    Audit(AuditError),
    Wasm(WasmError),
    Policy(BudgetError),
    Schedule(ScheduleError),
    Io(io::Error),
    Unavailable,
}
impl From<ScheduleError> for BudgetHostError {
    fn from(e: ScheduleError) -> Self {
        Self::Schedule(e)
    }
}
impl From<BudgetError> for BudgetHostError {
    fn from(e: BudgetError) -> Self {
        Self::Policy(e)
    }
}
impl From<TableError> for BudgetHostError {
    fn from(e: TableError) -> Self {
        Self::Policy(e.into())
    }
}
impl From<io::Error> for BudgetHostError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

struct Job {
    requests: VecDeque<Request>,
    buffers: Vec<Vec<u8>>,
    pending: bool,
    previous: Option<Operation>,
}

/// The table, scheduler and resource handles cannot be borrowed mutably from
/// outside. Only governed, data-only jobs are admitted to this driver.
pub struct BudgetHost {
    table: ProcessTable,
    scheduler: Scheduler,
    audit: ReceiptAudit,
    session: Hash,
    sink: File,
    jobs: HashMap<ProcessId, Job>,
    ready_notices: VecDeque<BudgetDispatch>,
    unavailable: bool,
}

impl BudgetHost {
    pub fn new(
        issuer: IssuerId,
        audit: ReceiptAudit,
        effect_path: impl AsRef<Path>,
    ) -> Result<(Self, LifecycleAuthority, BudgetIssuer), BudgetHostError> {
        let (table, lifecycle, budget) =
            ProcessTable::new_governed(issuer, Duration::from_secs(60));
        let sink = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(effect_path)?;
        Ok((
            Self {
                table,
                scheduler: Scheduler::new(|| {}),
                audit,
                session: random()?,
                sink,
                jobs: HashMap::new(),
                ready_notices: VecDeque::new(),
                unavailable: false,
            },
            lifecycle,
            budget,
        ))
    }

    pub fn table(&self) -> &ProcessTable {
        &self.table
    }
    pub fn buffer(&self, id: ProcessId, index: usize) -> Option<&[u8]> {
        Some(self.jobs.get(&id)?.buffers.get(index)?.as_slice())
    }
    pub fn audit_records(&mut self) -> Result<Vec<BudgetRecord>, BudgetHostError> {
        let result = read_budget_records(&mut self.audit);
        self.journal_result(result)
    }

    pub fn wasm_host_calls(&mut self) -> Result<Vec<HostCallRecord>, BudgetHostError> {
        let result = wasm::read_host_calls(&mut self.audit);
        self.journal_result(result)
    }

    pub fn wasm_completions(&mut self) -> Result<Vec<WasmCompletion>, BudgetHostError> {
        let result = wasm::read_wasm_completions(&mut self.audit);
        self.journal_result(result)
    }

    /// One admitted execution attempt consumes one tool call. Guest fuel is
    /// separate from the task-7 native thread-CPU meter.
    pub fn invoke_wasm(
        &mut self,
        sandbox: &WasmSandbox,
        process: ProcessId,
        module: &[u8],
        input: i32,
        fuel: u64,
        grants: CallGrants<'_>,
    ) -> Result<ToolResult, BudgetHostError> {
        self.require_available()?;
        let verified = self.audit.verify();
        self.journal_result(verified)?;
        let audit = &mut self.audit;
        let session = self.session;
        let admission = self.table.reserve_tool(process, |event| {
            budget_journal::write(audit, session, event)
        });
        self.commit_result(admission)?;
        let caller = self.table.get(process).ok_or(BudgetError::NotConfigured)?;
        match sandbox.invoke(caller, &mut self.audit, module, input, fuel, grants) {
            Ok(result) => Ok(result),
            Err(WasmError::Audit(error)) => self.journal_result(Err(error)),
            Err(error) => Err(BudgetHostError::Wasm(error)),
        }
    }

    fn require_available(&self) -> Result<(), BudgetHostError> {
        if self.unavailable {
            Err(BudgetHostError::Unavailable)
        } else {
            Ok(())
        }
    }
    fn journal_result<T>(&mut self, result: Result<T, AuditError>) -> Result<T, BudgetHostError> {
        result.map_err(|error| {
            self.unavailable = true;
            BudgetHostError::Audit(error)
        })
    }
    fn commit_result<T>(
        &mut self,
        result: Result<T, BudgetCommitError<AuditError>>,
    ) -> Result<T, BudgetHostError> {
        match result {
            Ok(value) => Ok(value),
            Err(BudgetCommitError::Policy(error)) => Err(error.into()),
            Err(BudgetCommitError::Journal(error)) => self.journal_result(Err(error)),
        }
    }

    pub fn spawn(
        &mut self,
        lifecycle: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        authority: Option<&BudgetAuthority>,
        budget: Budget,
    ) -> Result<Registration, BudgetHostError> {
        self.spawn_with_priority(
            lifecycle,
            domain,
            limits,
            authority,
            budget,
            Priority::Normal,
        )
    }

    pub fn spawn_with_priority(
        &mut self,
        lifecycle: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        authority: Option<&BudgetAuthority>,
        budget: Budget,
        priority: Priority,
    ) -> Result<Registration, BudgetHostError> {
        self.require_available()?;
        let audit = &mut self.audit;
        let session = self.session;
        let result = self.table.spawn_budgeted_with_priority(
            lifecycle,
            domain,
            limits,
            authority,
            budget,
            priority,
            |event| budget_journal::write(audit, session, event),
        );
        self.commit_result(result)
    }

    pub fn set_priority(
        &mut self,
        process: ProcessId,
        proof: Option<&LifecycleCapability>,
        next: Priority,
    ) -> Result<PriorityChanged, BudgetHostError> {
        self.require_available()?;
        Ok(self.table.set_priority(proof, process, next)?)
    }

    pub fn change_budget(
        &mut self,
        process: ProcessId,
        next: Budget,
        authority: Option<&BudgetAuthority>,
        loosen: Option<&LoosenBudget>,
    ) -> Result<BudgetStatus, BudgetHostError> {
        self.require_available()?;
        let was_running = self
            .table
            .get(process)
            .is_some_and(|p| p.state() == ProcessState::Running);
        let audit = &mut self.audit;
        let session = self.session;
        let result = self
            .table
            .change_budget(process, next, authority, loosen, |event| {
                budget_journal::write(audit, session, event)
            });
        let status = self.commit_result(result)?;
        if was_running
            && self
                .table
                .get(process)
                .is_some_and(|p| p.state() == ProcessState::Suspended)
        {
            self.ready_notices
                .push_back(BudgetDispatch::CpuSuspended { process, status });
        }
        Ok(status)
    }

    pub fn start(
        &mut self,
        process: ProcessId,
        run: Option<&LifecycleCapability>,
    ) -> Result<(), BudgetHostError> {
        self.require_available()?;
        self.table
            .control(run, process, ControlCommand::Run, Instant::now())?;
        Ok(())
    }

    pub fn attach(
        &mut self,
        process: ProcessId,
        slice: Duration,
        program: Vec<BudgetWork>,
        probe: ComputeProbe,
    ) -> Result<(), BudgetHostError> {
        self.require_available()?;
        let mut native = Vec::new();
        let mut requests = VecDeque::new();
        for op in program {
            let request = match op {
                BudgetWork::Compute(n) => {
                    native.push(NativeOp::Compute(n));
                    continue;
                }
                BudgetWork::Spin => {
                    native.push(NativeOp::Spin);
                    continue;
                }
                BudgetWork::Yield => {
                    native.push(NativeOp::Yield);
                    continue;
                }
                BudgetWork::Allocate { bytes, fill } => Request::Allocate { bytes, fill },
                BudgetWork::FreeLast => Request::FreeLast,
                BudgetWork::AppendByte(byte) => Request::AppendByte(byte),
                BudgetWork::AppendByteIf { previous, byte } => {
                    Request::AppendByteIf { previous, byte }
                }
            };
            native.push(NativeOp::Block);
            requests.push_back(request);
        }
        self.scheduler
            .attach_native(&self.table, process, slice, native, probe)?;
        self.jobs.insert(
            process,
            Job {
                requests,
                buffers: Vec::new(),
                pending: false,
                previous: None,
            },
        );
        Ok(())
    }

    /// New headroom is necessary but not sufficient: still requires Resume.
    pub fn resume(
        &mut self,
        process: ProcessId,
        resume: Option<&LifecycleCapability>,
    ) -> Result<(), BudgetHostError> {
        self.require_available()?;
        self.table
            .control(resume, process, ControlCommand::Resume, Instant::now())?;
        if let Some(job) = self.jobs.get(&process) {
            if job.pending {
                let result = self.mediate(process)?;
                self.ready_notices
                    .push_back(BudgetDispatch::Operation { process, result });
            }
            self.scheduler.wake(&self.table, process)?;
        }
        Ok(())
    }

    pub fn drive(&mut self) -> Result<BudgetDispatch, BudgetHostError> {
        self.require_available()?;
        if let Some(notice) = self.ready_notices.pop_front() {
            return Ok(notice);
        }
        let (dispatch, suspended) = self.scheduler.step_metered(&mut self.table)?;
        if let Dispatch::Blocked(id) = dispatch {
            self.jobs
                .get_mut(&id)
                .ok_or(BudgetError::AccountingInvariant)?
                .pending = true;
        }
        if let Some(event @ BudgetEvent::CpuSuspended { process, .. }) = suspended {
            let result = budget_journal::write(&mut self.audit, self.session, event);
            self.journal_result(result)?;
            let status = self
                .table
                .budget(process)
                .ok_or(BudgetError::AccountingInvariant)?;
            return Ok(BudgetDispatch::CpuSuspended { process, status });
        }
        match dispatch {
            Dispatch::Blocked(process) => {
                let result = self.mediate(process)?;
                self.scheduler.wake(&self.table, process)?;
                Ok(BudgetDispatch::Operation { process, result })
            }
            Dispatch::Exited(process, _) | Dispatch::Detached(process, _) => {
                if let Some(job) = self.jobs.remove(&process) {
                    for buffer in job.buffers {
                        let bytes = buffer.len() as u64;
                        drop(buffer);
                        self.table.release_memory(process, bytes)?;
                    }
                }
                Ok(BudgetDispatch::Native(dispatch))
            }
            _ => Ok(BudgetDispatch::Native(dispatch)),
        }
    }

    fn mediate(&mut self, process: ProcessId) -> Result<Operation, BudgetHostError> {
        let result = self.perform_request(process)?;
        self.jobs
            .get_mut(&process)
            .ok_or(BudgetError::AccountingInvariant)?
            .previous = Some(result);
        Ok(result)
    }

    fn perform_request(&mut self, process: ProcessId) -> Result<Operation, BudgetHostError> {
        let job = self
            .jobs
            .get_mut(&process)
            .ok_or(BudgetError::AccountingInvariant)?;
        let request = job
            .requests
            .pop_front()
            .ok_or(BudgetError::AccountingInvariant)?;
        job.pending = false;
        let request = match request {
            Request::AppendByteIf { previous, byte } if job.previous == Some(previous) => {
                Request::AppendByte(byte)
            }
            Request::AppendByteIf { .. } => return Ok(Operation::Skipped),
            other => other,
        };
        match request {
            Request::AppendByteIf { .. } => Err(BudgetError::AccountingInvariant.into()),
            Request::Allocate { bytes, fill } => {
                match self.table.reserve_memory(process, bytes as u64) {
                    Err(BudgetError::MemoryLimit) => return Ok(Operation::MemoryLimit),
                    other => other?,
                }
                let mut buffer = Vec::new();
                if job.buffers.try_reserve(1).is_err() || buffer.try_reserve_exact(bytes).is_err() {
                    self.table.release_memory(process, bytes as u64)?;
                    return Ok(Operation::AllocationFailed);
                }
                buffer.resize(bytes, fill);
                job.buffers.push(buffer);
                Ok(Operation::Allocated { bytes })
            }
            Request::FreeLast => {
                let bytes = if let Some(buffer) = job.buffers.pop() {
                    let bytes = buffer.len();
                    drop(buffer);
                    self.table.release_memory(process, bytes as u64)?;
                    bytes
                } else {
                    0
                };
                Ok(Operation::Freed { bytes })
            }
            Request::AppendByte(byte) => {
                let audit = &mut self.audit;
                let session = self.session;
                let admitted = self.table.reserve_tool(process, |event| {
                    budget_journal::write(audit, session, event)
                });
                match self.commit_result(admitted) {
                    Ok(()) => Ok(match self.sink.write_all(&[byte]) {
                        Ok(()) => Operation::ToolRan,
                        Err(error) => Operation::ToolFailed(error.kind()),
                    }),
                    Err(BudgetHostError::Policy(BudgetError::ToolLimit)) => {
                        Ok(Operation::ToolDenied)
                    }
                    Err(other) => Err(other),
                }
            }
        }
    }
}
