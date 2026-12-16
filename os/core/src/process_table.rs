//! Trusted-host process registry and lifecycle coordination, not an executor.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use crate::budget::{
    Budget, BudgetAuthority, BudgetCommitError, BudgetError, BudgetEvent, BudgetIssuer,
    BudgetScope, BudgetStatus, LoosenBudget,
};
use crate::{
    permissions::{GrantAuthority, GrantId, IssuerId},
    process::{
        InvalidTransition, IsolationDomainId, Priority, Process, ProcessCommand, ProcessId,
        ProcessIdentity, ProcessState, TransitionRecord,
    },
    resources::ResourceLimits,
};

// The process-lifetime high-water mark is shared by every table in this core
// instance. Zero is the permanent exhausted sentinel, never an allocated ID.
static NEXT_PROCESS_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_id(next: &AtomicU64) -> Result<ProcessId, TableError> {
    let raw = next
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            if current == 0 {
                None
            } else {
                Some(current.checked_add(1).unwrap_or(0))
            }
        })
        .map_err(|_| TableError::IdExhausted)?;
    NonZeroU64::new(raw)
        .map(ProcessId)
        .ok_or(TableError::IdExhausted)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    Run,
    Suspend,
    Resume,
    Kill,
}

impl From<ControlCommand> for ProcessCommand {
    fn from(command: ControlCommand) -> Self {
        match command {
            ControlCommand::Run => Self::Run,
            ControlCommand::Suspend => Self::Suspend,
            ControlCommand::Resume => Self::Resume,
            ControlCommand::Kill => Self::Kill,
        }
    }
}

/// One exact command and target/domain; no scope implies another scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleScope {
    Spawn(IsolationDomainId),
    Control(ProcessId, ControlCommand),
    ConfirmStop(ProcessId),
    CancelTask(ProcessId),
    SetPriority(ProcessId),
    EscalateStop(ProcessId),
    Reap(ProcessId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControllerId(pub NonZeroU64);

/// Audit metadata, not a transferable credential or identity assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleGrant {
    pub id: GrantId,
    pub issuer: IssuerId,
    pub controller: ControllerId,
    pub scope: LifecycleScope,
}

/// A local bearer capability. A trusted host delivers it only to the relevant
/// component. Its copied metadata cannot be presented in place of the proof.
#[derive(Debug)]
pub struct LifecycleCapability {
    grant: LifecycleGrant,
    table: Arc<()>,
}

/// Kept by the trusted bootstrap host, never given to an agent or executor.
#[derive(Debug)]
pub struct LifecycleAuthority {
    issuer: IssuerId,
    table: Arc<()>,
}

impl LifecycleAuthority {
    pub fn grant(
        &self,
        id: GrantId,
        controller: ControllerId,
        scope: LifecycleScope,
    ) -> LifecycleCapability {
        LifecycleCapability {
            grant: LifecycleGrant {
                id,
                issuer: self.issuer,
                controller,
                scope,
            },
            table: Arc::clone(&self.table),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDenial {
    MissingCapability,
    WrongTable,
    ScopeMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableError {
    Denied {
        requested: LifecycleScope,
        presented: Option<LifecycleGrant>,
        reason: AuthorizationDenial,
    },
    IdExhausted,
    NotFound(ProcessId),
    InvalidTransition(InvalidTransition),
    DeadlineOverflow,
    NotStopping(ProcessId),
    IncompleteStopEvidence(ProcessId),
    NotKilled(ProcessId),
    BudgetRequired,
    CpuBudgetExhausted,
    PriorityStopped(ProcessId),
}

impl fmt::Display for TableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "process table: {self:?}")
    }
}

impl Error for TableError {}

impl From<InvalidTransition> for TableError {
    fn from(error: InvalidTransition) -> Self {
        Self::InvalidTransition(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleTransition {
    pub transition: TransitionRecord,
    pub grant: LifecycleGrant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityChanged {
    pub process: ProcessId,
    pub previous: Priority,
    pub next: Priority,
    pub grant: LifecycleGrant,
}

/// The returned data-access grant authority is separate from lifecycle rights.
#[derive(Debug)]
pub struct Registration {
    pub lifecycle: LifecycleTransition,
    pub access_grants: GrantAuthority,
}

/// A request correlation handle, not authorization. Each process can enter
/// Stopping once, and allocated IDs cannot be reused during this host lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopTicket(ProcessId);

impl StopTicket {
    pub fn process_id(self) -> ProcessId {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRequest {
    pub ticket: StopTicket,
    pub lifecycle: LifecycleTransition,
    pub requested_at: Instant,
    pub deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlOutcome {
    Transition(LifecycleTransition),
    StopRequested(StopRequest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitReceiptId(pub NonZeroU64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectLedgerReceiptId(pub NonZeroU64);

/// Only an authenticated executor bridge may attest these references. The
/// core checks both are present; it does not verify a host exit or a ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopEvidence {
    pub exit: Option<ExitReceiptId>,
    pub effects_accounted: Option<EffectLedgerReceiptId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopConfirmed {
    pub ticket: StopTicket,
    pub lifecycle: LifecycleTransition,
    pub exit: ExitReceiptId,
    pub effects_accounted: EffectLedgerReceiptId,
    pub escalation: Option<StopEscalation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationAction {
    /// The host must handle the request; the core does not terminate anything.
    RequestHostForcedStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopEscalation {
    pub action: EscalationAction,
    pub request: StopRequest,
    pub observed_at: Instant,
    /// Authorizes this notification only, not physical termination.
    pub grant: LifecycleGrant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reaped {
    pub process: ProcessIdentity,
    pub grant: LifecycleGrant,
}

#[derive(Debug)]
struct Entry {
    process: Process,
    pending_stop: Option<StopStatus>,
    budget: Option<BudgetStatus>,
}

/// Read-only snapshot of the stop request and any recorded escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopStatus {
    pub request: StopRequest,
    pub escalation: Option<StopEscalation>,
}

/// Registry mutation requires exclusive access plus an exact capability. Read
/// lookup does not expose a mutable process or an authority to change state.
#[derive(Debug)]
pub struct ProcessTable {
    entries: HashMap<ProcessId, Entry>,
    table: Arc<()>,
    issuer: IssuerId,
    stop_grace: Duration,
    governed: bool,
}

impl ProcessTable {
    /// `stop_grace` is host configuration; zero means immediate eligibility
    /// for escalation. The table does not poll time or spawn tasks.
    pub fn new(issuer: IssuerId, stop_grace: Duration) -> (Self, LifecycleAuthority) {
        let table = Arc::new(());
        let authority = LifecycleAuthority {
            issuer,
            table: Arc::clone(&table),
        };
        (
            Self {
                entries: HashMap::new(),
                table,
                issuer,
                stop_grace,
                governed: false,
            },
            authority,
        )
    }

    pub fn new_governed(
        issuer: IssuerId,
        stop_grace: Duration,
    ) -> (Self, LifecycleAuthority, BudgetIssuer) {
        let (mut table, lifecycle) = Self::new(issuer, stop_grace);
        table.governed = true;
        let budget = BudgetIssuer {
            table: Arc::clone(&table.table),
            issuer,
        };
        (table, lifecycle, budget)
    }

    pub fn budget(&self, id: ProcessId) -> Option<BudgetStatus> {
        self.entries.get(&id)?.budget
    }

    fn authorize_budget(
        &self,
        proof: Option<&BudgetAuthority>,
        scope: BudgetScope,
    ) -> Result<crate::budget::BudgetActor, BudgetError> {
        proof
            .filter(|p| p.scope == scope && Arc::ptr_eq(&p.table, &self.table))
            .map(|p| p.actor)
            .ok_or(BudgetError::Denied)
    }

    pub fn spawn_budgeted<E>(
        &mut self,
        spawn: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        proof: Option<&BudgetAuthority>,
        budget: Budget,
        journal: impl FnOnce(BudgetEvent) -> Result<(), E>,
    ) -> Result<Registration, BudgetCommitError<E>> {
        self.spawn_budgeted_with_priority(
            spawn,
            domain,
            limits,
            proof,
            budget,
            Priority::Normal,
            journal,
        )
    }

    // The argument list is the public contract of this method. Grouping it into a
    // struct would change the signature, which this cleanup does not do.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_budgeted_with_priority<E>(
        &mut self,
        spawn: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        proof: Option<&BudgetAuthority>,
        budget: Budget,
        priority: Priority,
        journal: impl FnOnce(BudgetEvent) -> Result<(), E>,
    ) -> Result<Registration, BudgetCommitError<E>> {
        self.spawn_budgeted_with_debt(
            spawn,
            domain,
            limits,
            proof,
            budget,
            priority,
            Duration::ZERO,
            0,
            journal,
        )
    }

    /// Re-admission with authenticated recovery debt, never a resurrection of an old PID or stack.
    /// The trusted owner persists the grant and the debt in its journal callback before insertion.
    // The argument list is the public contract of this method. Grouping it into a
    // struct would change the signature, which this cleanup does not do.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_budgeted_with_debt<E>(
        &mut self,
        spawn: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        proof: Option<&BudgetAuthority>,
        budget: Budget,
        priority: Priority,
        cpu_used: Duration,
        tools_used: u64,
        journal: impl FnOnce(BudgetEvent) -> Result<(), E>,
    ) -> Result<Registration, BudgetCommitError<E>> {
        let grant = self.authorize(spawn, LifecycleScope::Spawn(domain))?;
        let actor = self.authorize_budget(proof, BudgetScope::SetAtSpawn(domain))?;
        let id = allocate_id(&NEXT_PROCESS_ID)?;
        journal(BudgetEvent::Set {
            process: id,
            actor,
            loosen: None,
            previous: None,
            next: budget,
        })
        .map_err(BudgetCommitError::Journal)?;
        Ok(self.insert_process(
            id,
            domain,
            limits,
            grant,
            Some(BudgetStatus {
                cpu_used,
                tools_used,
                ..BudgetStatus::new(budget)
            }),
            priority,
        )?)
    }

    pub fn change_budget<E>(
        &mut self,
        id: ProcessId,
        next: Budget,
        proof: Option<&BudgetAuthority>,
        loosen: Option<&LoosenBudget>,
        journal: impl FnOnce(BudgetEvent) -> Result<(), E>,
    ) -> Result<BudgetStatus, BudgetCommitError<E>> {
        let actor = self.authorize_budget(proof, BudgetScope::Change(id))?;
        let mut status = self.budget(id).ok_or(BudgetError::NotConfigured)?;
        let old = status.limit;
        let raises = next.cpu > old.cpu
            || next.memory_bytes > old.memory_bytes
            || next.tool_calls > old.tool_calls;
        let loosen = if raises {
            Some(
                loosen
                    .filter(|p| {
                        p.process == id
                            && p.actor.controller == actor.controller
                            && Arc::ptr_eq(&self.table, &p.table)
                    })
                    .ok_or(BudgetError::LoosenRequired)?
                    .actor
                    .grant,
            )
        } else {
            None
        };
        if next.memory_bytes < status.memory_live {
            return Err(BudgetError::MemoryLimit.into());
        }
        if next == old {
            return Ok(status);
        }
        journal(BudgetEvent::Set {
            process: id,
            actor,
            loosen,
            previous: Some(old),
            next,
        })
        .map_err(BudgetCommitError::Journal)?;
        status.limit = next;
        let entry = self.entry_mut(id)?;
        entry.budget = Some(status);
        if status.cpu_left().is_zero()
            && entry.process.state() == crate::process::ProcessState::Running
        {
            entry
                .process
                .transition(ProcessCommand::Suspend)
                .map_err(TableError::from)?;
        }
        Ok(status)
    }

    /// Called only by the owner of the table with a trusted thread-CPU sample.
    /// Does not clear usage or reenable a suspended process.
    pub fn charge_cpu(
        &mut self,
        id: ProcessId,
        used: Duration,
        live: bool,
    ) -> Result<Option<BudgetEvent>, BudgetError> {
        let entry = self.entry_mut(id)?;
        let status = entry.budget.as_mut().ok_or(BudgetError::NotConfigured)?;
        status.cpu_used = status.cpu_used.saturating_add(used);
        if live
            && status.cpu_left().is_zero()
            && entry.process.state() == crate::process::ProcessState::Running
        {
            entry
                .process
                .transition(ProcessCommand::Suspend)
                .map_err(TableError::from)?;
            return Ok(Some(BudgetEvent::CpuSuspended {
                process: id,
                limit: status.limit.cpu,
                used: status.cpu_used,
            }));
        }
        Ok(None)
    }

    pub fn reserve_memory(&mut self, id: ProcessId, bytes: u64) -> Result<(), BudgetError> {
        let entry = self.entry_mut(id)?;
        if entry.process.state() != crate::process::ProcessState::Running {
            return Err(BudgetError::NotRunning);
        }
        let status = entry.budget.as_mut().ok_or(BudgetError::NotConfigured)?;
        status.memory_live = status
            .memory_live
            .checked_add(bytes)
            .filter(|n| *n <= status.limit.memory_bytes)
            .ok_or(BudgetError::MemoryLimit)?;
        Ok(())
    }

    pub fn release_memory(&mut self, id: ProcessId, bytes: u64) -> Result<(), BudgetError> {
        let status = self
            .entry_mut(id)?
            .budget
            .as_mut()
            .ok_or(BudgetError::NotConfigured)?;
        status.memory_live = status
            .memory_live
            .checked_sub(bytes)
            .ok_or(BudgetError::AccountingInvariant)?;
        Ok(())
    }

    /// Count actual admitted attempts, even if their tool subsequently fails.
    pub fn reserve_tool<E>(
        &mut self,
        id: ProcessId,
        journal: impl FnOnce(BudgetEvent) -> Result<(), E>,
    ) -> Result<(), BudgetCommitError<E>> {
        self.reserve_tool_accounted(id, |event| match event {
            Ok(_) => Ok(()),
            Err(event) => journal(event),
        })
    }

    /// Trusted execution owners may durably account admitted attempts as well as denials.
    pub fn reserve_tool_accounted<E>(
        &mut self,
        id: ProcessId,
        journal: impl FnOnce(Result<u64, BudgetEvent>) -> Result<(), E>,
    ) -> Result<(), BudgetCommitError<E>> {
        let entry = self.entry_mut(id)?;
        if entry.process.state() != crate::process::ProcessState::Running {
            return Err(BudgetError::NotRunning.into());
        }
        let status = entry.budget.as_mut().ok_or(BudgetError::NotConfigured)?;
        if status.tools_used >= status.limit.tool_calls {
            journal(Err(BudgetEvent::ToolDenied {
                process: id,
                used: status.tools_used,
                limit: status.limit.tool_calls,
            }))
            .map_err(BudgetCommitError::Journal)?;
            return Err(BudgetError::ToolLimit.into());
        }
        let used = status.tools_used + 1;
        journal(Ok(used)).map_err(BudgetCommitError::Journal)?;
        status.tools_used = used;
        Ok(())
    }

    pub fn get(&self, id: ProcessId) -> Option<&Process> {
        self.entries.get(&id).map(|entry| &entry.process)
    }

    pub fn stop_status(&self, id: ProcessId) -> Option<StopStatus> {
        self.entries.get(&id)?.pending_stop
    }

    pub fn authorize(
        &self,
        capability: Option<&LifecycleCapability>,
        requested: LifecycleScope,
    ) -> Result<LifecycleGrant, TableError> {
        let denied = |reason| TableError::Denied {
            requested,
            presented: capability.map(|proof| proof.grant),
            reason,
        };
        let proof = capability.ok_or_else(|| denied(AuthorizationDenial::MissingCapability))?;
        if !Arc::ptr_eq(&self.table, &proof.table) {
            return Err(denied(AuthorizationDenial::WrongTable));
        }
        if proof.grant.scope != requested {
            return Err(denied(AuthorizationDenial::ScopeMismatch));
        }
        Ok(proof.grant)
    }

    /// Authenticate a cooperative task cancellation request without changing
    /// the logical process state. This grant does not imply Kill or ConfirmStop.
    pub fn authorize_task_cancel(
        &self,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
    ) -> Result<LifecycleGrant, TableError> {
        let grant = self.authorize(capability, LifecycleScope::CancelTask(id))?;
        self.get(id).ok_or(TableError::NotFound(id))?;
        Ok(grant)
    }

    fn entry_mut(&mut self, id: ProcessId) -> Result<&mut Entry, TableError> {
        self.entries.get_mut(&id).ok_or(TableError::NotFound(id))
    }

    pub fn spawn(
        &mut self,
        capability: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
    ) -> Result<Registration, TableError> {
        self.spawn_with_priority(capability, domain, limits, Priority::Normal)
    }

    pub fn spawn_with_priority(
        &mut self,
        capability: Option<&LifecycleCapability>,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        priority: Priority,
    ) -> Result<Registration, TableError> {
        let grant = self.authorize(capability, LifecycleScope::Spawn(domain))?;
        if self.governed {
            return Err(TableError::BudgetRequired);
        }
        let id = allocate_id(&NEXT_PROCESS_ID)?;
        self.insert_process(id, domain, limits, grant, None, priority)
    }

    fn insert_process(
        &mut self,
        id: ProcessId,
        domain: IsolationDomainId,
        limits: ResourceLimits,
        grant: LifecycleGrant,
        budget: Option<BudgetStatus>,
        priority: Priority,
    ) -> Result<Registration, TableError> {
        let (mut process, access_grants) =
            Process::new(ProcessIdentity { id, domain }, limits, self.issuer);
        process.replace_priority(priority);
        let transition = process.transition(ProcessCommand::Spawn)?;
        self.entries.insert(
            id,
            Entry {
                process,
                pending_stop: None,
                budget,
            },
        );
        Ok(Registration {
            lifecycle: LifecycleTransition { transition, grant },
            access_grants,
        })
    }

    pub fn set_priority(
        &mut self,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
        next: Priority,
    ) -> Result<PriorityChanged, TableError> {
        let grant = self.authorize(capability, LifecycleScope::SetPriority(id))?;
        let entry = self.entry_mut(id)?;
        if matches!(
            entry.process.state(),
            ProcessState::Stopping | ProcessState::Killed
        ) {
            return Err(TableError::PriorityStopped(id));
        }
        let previous = entry.process.replace_priority(next);
        Ok(PriorityChanged {
            process: id,
            previous,
            next,
            grant,
        })
    }

    /// `now` must come from the trusted host's monotonic clock. For a kill we
    /// construct the deadline before changing state, so overflow has no effect.
    pub fn control(
        &mut self,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
        command: ControlCommand,
        now: Instant,
    ) -> Result<ControlOutcome, TableError> {
        let grant = self.authorize(capability, LifecycleScope::Control(id, command))?;
        let deadline = if command == ControlCommand::Kill {
            Some(
                now.checked_add(self.stop_grace)
                    .ok_or(TableError::DeadlineOverflow)?,
            )
        } else {
            None
        };
        let entry = self.entry_mut(id)?;
        if matches!(command, ControlCommand::Run | ControlCommand::Resume)
            && entry.budget.is_some_and(|b| b.cpu_left().is_zero())
        {
            return Err(TableError::CpuBudgetExhausted);
        }
        let transition = entry.process.transition(command.into())?;
        let lifecycle = LifecycleTransition { transition, grant };
        if let Some(deadline) = deadline {
            let request = StopRequest {
                ticket: StopTicket(id),
                lifecycle,
                requested_at: now,
                deadline,
            };
            entry.pending_stop = Some(StopStatus {
                request,
                escalation: None,
            });
            Ok(ControlOutcome::StopRequested(request))
        } else {
            Ok(ControlOutcome::Transition(lifecycle))
        }
    }

    pub fn confirm_stop(
        &mut self,
        capability: Option<&LifecycleCapability>,
        ticket: StopTicket,
        evidence: StopEvidence,
    ) -> Result<StopConfirmed, TableError> {
        let id = ticket.process_id();
        let grant = self.authorize(capability, LifecycleScope::ConfirmStop(id))?;
        let entry = self.entry_mut(id)?;
        let pending = entry.pending_stop.ok_or(TableError::NotStopping(id))?;
        let (Some(exit), Some(effects_accounted)) = (evidence.exit, evidence.effects_accounted)
        else {
            return Err(TableError::IncompleteStopEvidence(id));
        };
        let transition = entry.process.transition(ProcessCommand::ConfirmStopped)?;
        entry.pending_stop = None;
        Ok(StopConfirmed {
            ticket,
            lifecycle: LifecycleTransition { transition, grant },
            exit,
            effects_accounted,
            escalation: pending.escalation,
        })
    }

    /// At or after the deadline, emit one host escalation notification while
    /// remaining Stopping. Taking this record does not kill or account effects.
    pub fn escalate_if_due(
        &mut self,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
        now: Instant,
    ) -> Result<Option<StopEscalation>, TableError> {
        let grant = self.authorize(capability, LifecycleScope::EscalateStop(id))?;
        let pending = self
            .entry_mut(id)?
            .pending_stop
            .as_mut()
            .ok_or(TableError::NotStopping(id))?;
        if now < pending.request.deadline || pending.escalation.is_some() {
            return Ok(None);
        }
        let escalation = StopEscalation {
            action: EscalationAction::RequestHostForcedStop,
            request: pending.request,
            observed_at: now,
            grant,
        };
        pending.escalation = Some(escalation);
        Ok(Some(escalation))
    }

    /// Authorized explicit reaping, only after stop confirmation. Removing an
    /// entry never returns its ID to the allocator.
    pub fn reap(
        &mut self,
        capability: Option<&LifecycleCapability>,
        id: ProcessId,
    ) -> Result<Reaped, TableError> {
        let grant = self.authorize(capability, LifecycleScope::Reap(id))?;
        let process = self.get(id).ok_or(TableError::NotFound(id))?;
        if process.state() != ProcessState::Killed {
            return Err(TableError::NotKilled(id));
        }
        let identity = process.identity();
        self.entries.remove(&id);
        Ok(Reaped {
            process: identity,
            grant,
        })
    }
}

#[cfg(test)]
mod tests;
