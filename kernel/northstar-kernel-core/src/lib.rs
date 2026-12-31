#![no_std]
#![deny(unsafe_code)]

//! Freestanding reference core for Northstar's kernel-owned principal and task
//! control plane.
//!
//! This crate intentionally has no host-process, POSIX UID, systemd, filesystem,
//! or allocator dependency. Architecture-specific trap entry must create a
//! [`SyscallContext`] from the kernel's current-task state and call
//! [`Kernel::dispatch`]. The context constructor is crate private, so ordinary
//! safe userspace code cannot supply an arbitrary caller ID via this API. This
//! reference core is not a bootable kernel and does not schedule CPU time or
//! kill host processes.

pub mod agent_contract;
pub mod hex_contract;

#[cfg(test)]
extern crate std;

pub const MAX_TASKS: usize = 64;
pub const MAX_PRINCIPALS: usize = 64;
pub const MAX_AUDIT_RECORDS: usize = 256;
pub const MAX_IPC_MESSAGES_PER_TASK: usize = 8;

use agent_contract::{
    AgentContract, BudgetRecord, CapabilityHandle, CapabilityRecord, CapabilityRights, NamespaceId,
    ROOT_NAMESPACE_ID,
};

/// The built-in Northstar OS root principal, created only by [`Kernel::boot`].
pub const ROOT_PRINCIPAL_ID: PrincipalId = PrincipalId(1);
/// The initial kernel control task bound to [`ROOT_PRINCIPAL_ID`].
pub const ROOT_TASK_ID: TaskId = TaskId(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
pub struct PrincipalId(u32);

impl PrincipalId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
pub struct TaskId(u32);

impl TaskId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Capabilities understood by this kernel task-control slice.
///
/// The tuple field is private: callers cannot manufacture capability masks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct Capabilities(u16);

impl Capabilities {
    const TASK_CREATE: Self = Self(1 << 0);
    const TASK_START_ANY: Self = Self(1 << 1);
    const TASK_INSPECT_ANY: Self = Self(1 << 2);
    const TASK_TERMINATE_ANY: Self = Self(1 << 3);
    const TASK_INSPECT_SELF: Self = Self(1 << 4);
    const TASK_EXIT_SELF: Self = Self(1 << 5);
    const TASK_FAULT_SELF: Self = Self(1 << 6);
    const TASK_YIELD_SELF: Self = Self(1 << 7);
    const IPC_SEND: Self = Self(1 << 8);
    const IPC_RECEIVE: Self = Self(1 << 9);
    const TASK_SLEEP_SELF: Self = Self(1 << 10);
    const TASK_REAP_ANY: Self = Self(1 << 11);
    const AGENT_CONTRACT_ADMIN: Self = Self(1 << 12);

    const ROOT: Self = Self(
        Self::TASK_CREATE.0
            | Self::TASK_START_ANY.0
            | Self::TASK_INSPECT_ANY.0
            | Self::TASK_TERMINATE_ANY.0
            | Self::TASK_REAP_ANY.0
            | Self::AGENT_CONTRACT_ADMIN.0
            | Self::TASK_INSPECT_SELF.0
            | Self::TASK_EXIT_SELF.0
            | Self::TASK_FAULT_SELF.0
            | Self::TASK_YIELD_SELF.0,
    );
    const NON_ROOT: Self = Self(
        Self::TASK_INSPECT_SELF.0
            | Self::TASK_EXIT_SELF.0
            | Self::TASK_FAULT_SELF.0
            | Self::TASK_YIELD_SELF.0
            | Self::IPC_SEND.0
            | Self::IPC_RECEIVE.0
            | Self::TASK_SLEEP_SELF.0,
    );

    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Least-privilege rights granted to an OS_ROOT-spawned Agent child.
    pub const fn agent_child() -> Self {
        Self::NON_ROOT
    }

    const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalKind {
    OsRoot,
    SystemService,
    Agent,
    UntrustedSkill,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskClass {
    SystemService,
    Agent,
    UntrustedSkill,
}

impl TaskClass {
    const fn principal_kind(self) -> PrincipalKind {
        match self {
            Self::SystemService => PrincipalKind::SystemService,
            Self::Agent => PrincipalKind::Agent,
            Self::UntrustedSkill => PrincipalKind::UntrustedSkill,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskState {
    Ready,
    Running,
    Blocked,
    Exited,
    Terminated,
    Faulted,
}

/// Immutable kernel-owned principal metadata; it contains no host UID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrincipalRecord {
    pub id: PrincipalId,
    pub parent: Option<PrincipalId>,
    pub kind: PrincipalKind,
    pub capabilities: Capabilities,
}

/// Kernel task metadata and explicit run/job/session correlation identifiers.
///
/// The identifiers are opaque correlation values only. They do not grant
/// authority and contain no user-provided strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskRecord {
    pub id: TaskId,
    pub principal_id: PrincipalId,
    pub parent_task: Option<TaskId>,
    pub class: TaskClass,
    pub state: TaskState,
    pub job_id: u64,
    pub run_id: u64,
    pub session_id: u64,
    pub exit_code: Option<i32>,
}

/// A scalar kernel-mediated message; payload pointers are never accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpcMessage {
    pub sequence: u64,
    pub sender: TaskId,
    pub payload: u64,
}

#[derive(Clone, Copy)]
struct IpcMailbox {
    messages: [Option<IpcMessage>; MAX_IPC_MESSAGES_PER_TASK],
    head: usize,
    len: usize,
}

const EMPTY_IPC_MAILBOX: IpcMailbox = IpcMailbox {
    messages: [None; MAX_IPC_MESSAGES_PER_TASK],
    head: 0,
    len: 0,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Syscall {
    CreateRootTask {
        job_id: u64,
        run_id: u64,
        session_id: u64,
    },
    CreateTask {
        class: TaskClass,
        job_id: u64,
        run_id: u64,
        session_id: u64,
    },
    SpawnChildTask {
        job_id: u64,
        run_id: u64,
        session_id: u64,
    },
    /// Spawn a direct child with an independent Agent principal and only NON_ROOT rights.
    SpawnAgentChildTask {
        job_id: u64,
        run_id: u64,
        session_id: u64,
    },
    StartTask {
        task_id: TaskId,
    },
    InspectTask {
        task_id: TaskId,
    },
    TerminateTask {
        task_id: TaskId,
        exit_code: i32,
    },
    ReapTask {
        task_id: TaskId,
    },
    /// Reap only a terminal child owned by the calling task.
    ReapChild {
        task_id: TaskId,
    },
    WaitChild {
        task_id: TaskId,
    },
    /// Direct child only. Zero polls; expiry never terminates or reaps the child.
    WaitChildTimeout {
        task_id: TaskId,
        timeout_ticks: u64,
    },
    ExitSelf {
        exit_code: i32,
    },
    YieldSelf,
    FaultSelf {
        fault_code: i32,
    },
    SendMessage {
        target_task: TaskId,
        payload: u64,
    },
    ReceiveMessage,
    /// Block for a message up to a monotonic tick budget; zero is a poll.
    ReceiveMessageTimeout {
        timeout_ticks: u64,
    },
    SleepSelf {
        ticks: u64,
    },
    CreateNamespace {
        parent: Option<NamespaceId>,
    },
    BindNamespace {
        task_id: TaskId,
        namespace: NamespaceId,
    },
    IssueCapability {
        task_id: TaskId,
        namespace: NamespaceId,
        resource: u64,
        rights: CapabilityRights,
    },
    IssueCapabilityWithLifetime {
        task_id: TaskId,
        namespace: NamespaceId,
        resource: u64,
        rights: CapabilityRights,
        remaining_uses: u32,
        expires_at_step: Option<u64>,
        parent: Option<CapabilityHandle>,
    },
    RevokeCapability {
        handle: CapabilityHandle,
    },
    DeleteCapability {
        handle: CapabilityHandle,
    },
    ConsumeCapability {
        handle: CapabilityHandle,
        required: CapabilityRights,
        io_bytes: u64,
    },
    DelegateCapability {
        target_task: TaskId,
        parent: CapabilityHandle,
        rights: CapabilityRights,
        remaining_uses: u32,
    },
    SetBudget {
        task_id: TaskId,
        step_limit: u64,
        io_limit: u64,
    },
    ChargeBudget {
        steps: u64,
        io_bytes: u64,
    },
    QueryContract,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelReply {
    TaskCreated(TaskId),
    TaskStarted(TaskId),
    Task(TaskRecord),
    TaskTerminated(TaskId),
    TaskReaped(TaskId),
    TaskExited(TaskId),
    TaskYielded(TaskId),
    TaskFaulted(TaskId),
    TaskBlocked(TaskId),
    MessageSent {
        recipient: TaskId,
        sequence: u64,
    },
    MessageReceived(IpcMessage),
    MessageTimedOut(TaskId),
    /// Carries the requested child ID, not the waiting parent.
    ChildWaitTimedOut(TaskId),
    NamespaceCreated(NamespaceId),
    CapabilityIssued(CapabilityHandle),
    CapabilityRevoked(CapabilityHandle),
    CapabilityConsumed(CapabilityHandle),
    CapabilityDelegated(CapabilityHandle),
    Budget(BudgetRecord),
    Contract {
        namespace: NamespaceId,
        budget: BudgetRecord,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelError {
    InvalidCaller,
    PermissionDenied,
    TaskNotFound,
    InvalidTaskState,
    RootProtected,
    TaskTableFull,
    PrincipalTableFull,
    IdentifierExhausted,
    AuditFull,
    IpcQueueFull,
    NamespaceTableFull,
    NamespaceNotFound,
    CapabilityTableFull,
    CapabilityNotFound,
    InvalidCapability,
    BudgetExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    KernelBoot,
    CreateRootTask,
    CreateTask,
    SpawnChildTask,
    StartTask,
    InspectTask,
    TerminateTask,
    ReapTask,
    WaitChild,
    ExitSelf,
    YieldSelf,
    FaultSelf,
    SendMessage,
    ReceiveMessage,
    SleepSelf,
    CreateNamespace,
    BindNamespace,
    IssueCapability,
    RevokeCapability,
    DeleteCapability,
    ConsumeCapability,
    DelegateCapability,
    SetBudget,
    ChargeBudget,
    QueryContract,
    SpawnAgentChildTask,
    ReapChild,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    InvalidCaller,
    Denied,
    NotFound,
    InvalidState,
    RootProtected,
    CapacityExceeded,
    IdentifierExhausted,
    QueueFull,
    Blocked,
    TimedOut,
}

/// Machine-checkable reason attached to a failed capability operation.
///
/// `AuditFull` is returned fail-closed before an event can be appended; it is
/// therefore represented for callers/tests but never silently synthesized as
/// a successful audit record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditReason {
    NoAuthority,
    CapabilityRevoked,
    CapabilityDeleted,
    CapabilityExpired,
    CapabilityExhausted,
    AuditFull,
    BudgetExceeded,
    InvalidCapability,
}

/// Append-only audit entry for a control-plane operation.
///
/// `actor_*` is derived from kernel task state, never from syscall arguments.
/// `target_*` is recorded when the target exists; failed lookups still preserve
/// the requested target task ID. Context IDs are copied from the actor task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub actor_task: Option<TaskId>,
    pub actor_principal: Option<PrincipalId>,
    pub actor_job_id: u64,
    pub actor_run_id: u64,
    pub actor_session_id: u64,
    pub target_task: Option<TaskId>,
    pub target_principal: Option<PrincipalId>,
    pub target_capability: Option<CapabilityHandle>,
    pub operation: Operation,
    pub outcome: Outcome,
    pub reason: Option<AuditReason>,
    /// Non-cryptographic chained integrity tag; this is tamper-evidence, not
    /// a cryptographic authenticity or collision-resistance guarantee.
    pub integrity_tag: u64,
}

fn audit_mix(mut state: u64, value: u64) -> u64 {
    state ^= value;
    state = state.wrapping_mul(0x1000_0000_01b3);
    state.rotate_left(13)
}

fn audit_option_id<T>(state: u64, value: Option<T>, id: impl FnOnce(T) -> u64) -> u64 {
    match value {
        Some(value) => audit_mix(audit_mix(state, 1), id(value)),
        None => audit_mix(state, 0),
    }
}

fn audit_operation_id(operation: Operation) -> u64 {
    operation as u64
}

fn audit_outcome_id(outcome: Outcome) -> u64 {
    outcome as u64
}

fn audit_reason_id(reason: AuditReason) -> u64 {
    reason as u64
}

fn audit_fingerprint(record: &AuditRecord, previous: u64) -> u64 {
    let mut state = audit_mix(0xcbf2_9ce4_8422_2325, previous);
    state = audit_mix(state, record.sequence);
    state = audit_option_id(state, record.actor_task, |task| task.get() as u64);
    state = audit_option_id(state, record.actor_principal, |principal| {
        principal.get() as u64
    });
    state = audit_mix(state, record.actor_job_id);
    state = audit_mix(state, record.actor_run_id);
    state = audit_mix(state, record.actor_session_id);
    state = audit_option_id(state, record.target_task, |task| task.get() as u64);
    state = audit_option_id(state, record.target_principal, |principal| {
        principal.get() as u64
    });
    state = audit_option_id(state, record.target_capability, |handle| {
        handle.get() as u64
    });
    state = audit_mix(state, audit_operation_id(record.operation));
    state = audit_mix(state, audit_outcome_id(record.outcome));
    audit_option_id(state, record.reason, audit_reason_id)
}

/// Kernel-created trap identity. Only crate-internal architecture glue may
/// construct this value from the scheduler's current-task register/state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyscallContext {
    caller_task: TaskId,
}

impl SyscallContext {
    // Reserved for the future architecture trap-entry/scheduler adapter.
    // Until that adapter exists this factory is intentionally unused by the
    // freestanding library build; tests exercise the same internal boundary.
    #[allow(dead_code)]
    pub(crate) const fn from_kernel_current_task(caller_task: TaskId) -> Self {
        Self { caller_task }
    }

    /// Mint a syscall context from the architecture scheduler's current task.
    ///
    /// # Safety
    /// `caller_task_id` must come from trusted kernel scheduler state for the
    /// task that was interrupted. It must never be copied from user registers
    /// or another user-controlled request field, or this lets a caller forge
    /// the kernel's audit identity and authority.
    #[allow(unsafe_code)]
    pub unsafe fn from_arch_current_task(caller_task_id: u32) -> Self {
        Self {
            caller_task: TaskId(caller_task_id),
        }
    }
}

/// Fixed-capacity, freestanding kernel task-control state.
///
/// The public constructor is the kernel boot path, not a userspace endpoint.
/// The context constructor is crate-private for architecture trap-entry
/// code; no POSIX UID, Linux capability, `sudo`, or systemd state is
/// consulted.
pub struct Kernel {
    principals: [Option<PrincipalRecord>; MAX_PRINCIPALS],
    tasks: [Option<TaskRecord>; MAX_TASKS],
    mailboxes: [IpcMailbox; MAX_TASKS],
    audit: [Option<AuditRecord>; MAX_AUDIT_RECORDS],
    principal_count: usize,
    task_count: usize,
    audit_count: usize,
    timer_preemptions: u64,
    timer_ticks: u64,
    timer_wakeups: u64,
    sleep_deadlines: [Option<u64>; MAX_TASKS],
    receive_deadlines: [Option<u64>; MAX_TASKS],
    receive_timeout_pending: [bool; MAX_TASKS],
    child_wait_targets: [Option<TaskId>; MAX_TASKS],
    child_wait_deadlines: [Option<u64>; MAX_TASKS],
    child_wait_timeout_pending: [bool; MAX_TASKS],
    waiting_for_child: [Option<TaskId>; MAX_TASKS],
    next_principal_id: u32,
    next_task_id: u32,
    next_ipc_sequence: u64,
    next_audit_sequence: u64,
    audit_sealed: bool,
    agent_contract: AgentContract,
}

impl Kernel {
    /// Initialize the built-in OS root principal and the initial control task.
    pub fn boot() -> Self {
        let root_principal = PrincipalRecord {
            id: ROOT_PRINCIPAL_ID,
            parent: None,
            kind: PrincipalKind::OsRoot,
            capabilities: Capabilities::ROOT,
        };
        let root_task = TaskRecord {
            id: ROOT_TASK_ID,
            principal_id: ROOT_PRINCIPAL_ID,
            parent_task: None,
            class: TaskClass::SystemService,
            state: TaskState::Running,
            job_id: 0,
            run_id: 0,
            session_id: 0,
            exit_code: None,
        };
        let mut principals = [None; MAX_PRINCIPALS];
        let mut tasks = [None; MAX_TASKS];
        let mailboxes = [EMPTY_IPC_MAILBOX; MAX_TASKS];
        let mut audit = [None; MAX_AUDIT_RECORDS];
        principals[0] = Some(root_principal);
        tasks[0] = Some(root_task);
        audit[0] = Some(AuditRecord {
            sequence: 0,
            actor_task: Some(ROOT_TASK_ID),
            actor_principal: Some(ROOT_PRINCIPAL_ID),
            actor_job_id: 0,
            actor_run_id: 0,
            actor_session_id: 0,
            target_task: Some(ROOT_TASK_ID),
            target_principal: Some(ROOT_PRINCIPAL_ID),
            target_capability: None,
            operation: Operation::KernelBoot,
            outcome: Outcome::Success,
            reason: None,
            integrity_tag: 0,
        });
        let genesis = audit[0].as_mut().expect("genesis audit record exists");
        genesis.integrity_tag = audit_fingerprint(genesis, 0);
        Self {
            principals,
            tasks,
            mailboxes,
            audit,
            principal_count: 1,
            task_count: 1,
            audit_count: 1,
            timer_preemptions: 0,
            timer_ticks: 0,
            timer_wakeups: 0,
            sleep_deadlines: [None; MAX_TASKS],
            receive_deadlines: [None; MAX_TASKS],
            receive_timeout_pending: [false; MAX_TASKS],
            child_wait_targets: [None; MAX_TASKS],
            child_wait_deadlines: [None; MAX_TASKS],
            child_wait_timeout_pending: [false; MAX_TASKS],
            waiting_for_child: [None; MAX_TASKS],
            next_principal_id: 2,
            next_task_id: 2,
            next_ipc_sequence: 1,
            next_audit_sequence: 1,
            audit_sealed: false,
            agent_contract: AgentContract::boot(ROOT_PRINCIPAL_ID),
        }
    }

    /// The kernel's initial control task; this is not a host process identifier.
    pub const fn root_task_id(&self) -> TaskId {
        ROOT_TASK_ID
    }

    /// Kernel-internal system-call dispatch entry for an architecture adapter.
    ///
    /// The caller identity comes from [`SyscallContext`], which must be minted
    /// by trusted trap-entry code from the kernel's current-task state. The
    /// request cannot supply or override a principal identity.
    pub fn dispatch(
        &mut self,
        context: SyscallContext,
        call: Syscall,
    ) -> Result<KernelReply, KernelError> {
        // Ledger corruption is terminal for dispatch: do not mutate the
        // ledger, seal bit, capabilities, tasks, or any other kernel state.
        // This check intentionally precedes AuditFull, so corruption remains
        // distinguishable and deterministic even when capacity is exhausted.
        if !self.audit_integrity_check() {
            return Err(KernelError::InvalidTaskState);
        }
        let Some(next_audit_sequence) = self.next_audit_sequence.checked_add(1) else {
            self.audit_sealed = true;
            return Err(KernelError::AuditFull);
        };
        if self.audit_sealed || self.audit_count >= MAX_AUDIT_RECORDS {
            self.audit_sealed = true;
            return Err(KernelError::AuditFull);
        }

        let caller = self.task_record(context.caller_task);
        let actor_principal = caller.map(|task| task.principal_id);
        let requested_capability = Self::capability_handle(call);
        let capability_before =
            requested_capability.and_then(|handle| self.agent_contract.capability_record(handle));
        let capability_was_deleted =
            requested_capability.is_some_and(|handle| self.agent_contract.was_deleted(handle));
        let current_step = self
            .task_slot(context.caller_task)
            .map(|slot| self.agent_contract.budget_for(slot).steps_used)
            .unwrap_or(0);
        let (operation, requested_target) = Self::describe_call(call);
        let requested_target_principal = requested_target
            .and_then(|target| self.task_record(target))
            .map(|task| task.principal_id);
        let result = self.apply(context.caller_task, call);
        let outcome = match result {
            Ok(KernelReply::TaskBlocked(_)) => Outcome::Blocked,
            Ok(KernelReply::MessageTimedOut(_) | KernelReply::ChildWaitTimedOut(_)) => {
                Outcome::TimedOut
            }
            Ok(_) => Outcome::Success,
            Err(KernelError::InvalidCaller) => Outcome::InvalidCaller,
            Err(KernelError::PermissionDenied) => Outcome::Denied,
            Err(KernelError::TaskNotFound) => Outcome::NotFound,
            Err(KernelError::InvalidTaskState) => Outcome::InvalidState,
            Err(KernelError::RootProtected) => Outcome::RootProtected,
            Err(KernelError::TaskTableFull | KernelError::PrincipalTableFull) => {
                Outcome::CapacityExceeded
            }
            Err(KernelError::IdentifierExhausted) => Outcome::IdentifierExhausted,
            Err(KernelError::AuditFull) => Outcome::CapacityExceeded,
            Err(KernelError::IpcQueueFull) => Outcome::QueueFull,
            Err(KernelError::NamespaceTableFull | KernelError::CapabilityTableFull) => {
                Outcome::CapacityExceeded
            }
            Err(KernelError::NamespaceNotFound | KernelError::CapabilityNotFound) => {
                Outcome::NotFound
            }
            Err(KernelError::InvalidCapability | KernelError::BudgetExceeded) => {
                Outcome::InvalidState
            }
        };
        let final_target = match result {
            Ok(KernelReply::TaskBlocked(_)) if operation == Operation::WaitChild => {
                requested_target
            }
            Ok(
                KernelReply::TaskCreated(task_id)
                | KernelReply::TaskStarted(task_id)
                | KernelReply::TaskYielded(task_id)
                | KernelReply::TaskTerminated(task_id)
                | KernelReply::TaskReaped(task_id)
                | KernelReply::TaskExited(task_id)
                | KernelReply::ChildWaitTimedOut(task_id)
                | KernelReply::TaskFaulted(task_id),
            ) => Some(task_id),
            Ok(KernelReply::TaskBlocked(task_id) | KernelReply::MessageTimedOut(task_id)) => {
                Some(task_id)
            }
            Ok(KernelReply::Task(task)) => Some(task.id),
            Ok(KernelReply::MessageSent { recipient, .. }) => Some(recipient),
            Ok(KernelReply::MessageReceived(message)) => Some(message.sender),
            Ok(
                KernelReply::Budget(_)
                | KernelReply::NamespaceCreated(_)
                | KernelReply::CapabilityIssued(_)
                | KernelReply::CapabilityRevoked(_)
                | KernelReply::CapabilityConsumed(_)
                | KernelReply::CapabilityDelegated(_)
                | KernelReply::Contract { .. },
            ) => requested_target,
            Err(_) => requested_target,
        };
        let final_target_principal = final_target
            .and_then(|target| self.task_record(target))
            .map(|task| task.principal_id)
            .or(requested_target_principal);
        let target_capability = match result {
            Ok(
                KernelReply::CapabilityIssued(handle)
                | KernelReply::CapabilityRevoked(handle)
                | KernelReply::CapabilityConsumed(handle)
                | KernelReply::CapabilityDelegated(handle),
            ) => Some(handle),
            _ => requested_capability,
        };
        let reason = Self::capability_audit_reason(
            call,
            result,
            capability_before,
            capability_was_deleted,
            current_step,
        );
        let actor_context = caller.unwrap_or(TaskRecord {
            id: context.caller_task,
            principal_id: PrincipalId(0),
            parent_task: None,
            class: TaskClass::Agent,
            state: TaskState::Faulted,
            job_id: 0,
            run_id: 0,
            session_id: 0,
            exit_code: None,
        });
        let mut event = AuditRecord {
            sequence: self.next_audit_sequence,
            actor_task: caller.map(|task| task.id),
            actor_principal,
            actor_job_id: actor_context.job_id,
            actor_run_id: actor_context.run_id,
            actor_session_id: actor_context.session_id,
            target_task: final_target,
            target_principal: final_target_principal,
            target_capability,
            operation,
            outcome,
            reason,
            integrity_tag: 0,
        };
        let previous_tag = self.audit[self.audit_count - 1]
            .expect("append-only audit prefix exists")
            .integrity_tag;
        event.integrity_tag = audit_fingerprint(&event, previous_tag);
        self.audit[self.audit_count] = Some(event);
        self.audit_count += 1;
        if self.audit_count == MAX_AUDIT_RECORDS {
            self.audit_sealed = true;
        }
        self.next_audit_sequence = next_audit_sequence;
        result
    }

    /// Transition the interrupted task to Ready and its selected peer to
    /// Running as one timer-driven scheduler operation. Hardware timer ticks
    /// are counted separately rather than appended to the bounded syscall
    /// security ledger, so regular preemption cannot exhaust that ledger.
    ///
    /// # Safety
    /// The caller must be trusted kernel scheduler code handling a timer
    /// interrupt from a user task. Both task IDs must come from kernel-owned
    /// scheduler state; the current task must own the interrupted frame.
    #[allow(unsafe_code)]
    pub unsafe fn timer_preempt(
        &mut self,
        current_task_id: u32,
        next_task_id: u32,
    ) -> Result<(), KernelError> {
        if current_task_id == next_task_id {
            return Err(KernelError::InvalidTaskState);
        }
        let current_id = TaskId(current_task_id);
        let next_id = TaskId(next_task_id);
        if current_id == ROOT_TASK_ID || next_id == ROOT_TASK_ID {
            return Err(KernelError::RootProtected);
        }
        let current_slot = self
            .task_slot(current_id)
            .ok_or(KernelError::TaskNotFound)?;
        let next_slot = self.task_slot(next_id).ok_or(KernelError::TaskNotFound)?;
        let mut current = self.tasks[current_slot].ok_or(KernelError::TaskNotFound)?;
        let mut next = self.tasks[next_slot].ok_or(KernelError::TaskNotFound)?;
        if current.state != TaskState::Running || next.state != TaskState::Ready {
            return Err(KernelError::InvalidTaskState);
        }
        current.state = TaskState::Ready;
        next.state = TaskState::Running;
        self.tasks[current_slot] = Some(current);
        self.tasks[next_slot] = Some(next);
        self.timer_preemptions = self.timer_preemptions.saturating_add(1);
        Ok(())
    }

    /// Number of architecture timer preemptions since boot. These are separate
    /// from the bounded syscall security audit log.
    pub const fn timer_preemptions(&self) -> u64 {
        self.timer_preemptions
    }

    /// Advance the monotonic hardware-tick clock and make expired sleepers
    /// Ready. PIT activity is outside the bounded syscall audit log.
    pub fn timer_tick(&mut self) -> usize {
        self.timer_ticks = self.timer_ticks.saturating_add(1);
        let now = self.timer_ticks;
        let mut woken = 0usize;
        for index in 0..MAX_TASKS {
            let Some(deadline) = self.sleep_deadlines[index] else {
                continue;
            };
            if deadline > now {
                continue;
            }
            self.sleep_deadlines[index] = None;
            if let Some(mut task) = self.tasks[index] {
                if task.state == TaskState::Blocked {
                    task.state = TaskState::Ready;
                    self.tasks[index] = Some(task);
                    woken += 1;
                }
            }
        }
        for index in 0..MAX_TASKS {
            let Some(deadline) = self.receive_deadlines[index] else {
                continue;
            };
            if deadline > now {
                continue;
            }
            self.receive_deadlines[index] = None;
            if self.sleep_deadlines[index].is_none() && self.waiting_for_child[index].is_none() {
                if let Some(mut task) = self.tasks[index] {
                    if task.state == TaskState::Blocked {
                        task.state = TaskState::Ready;
                        self.tasks[index] = Some(task);
                        self.receive_timeout_pending[index] = true;
                        woken += 1;
                    }
                }
            }
        }
        for index in 0..MAX_TASKS {
            let Some(deadline) = self.child_wait_deadlines[index] else {
                continue;
            };
            if deadline > now {
                continue;
            }
            self.child_wait_deadlines[index] = None;
            self.waiting_for_child[index] = None;
            if let Some(mut task) = self.tasks[index] {
                if task.state == TaskState::Blocked {
                    task.state = TaskState::Ready;
                    self.tasks[index] = Some(task);
                    self.child_wait_timeout_pending[index] = true;
                    woken += 1;
                }
            }
        }
        self.timer_wakeups = self.timer_wakeups.saturating_add(woken as u64);
        woken
    }

    /// A timed child-wait deadline expired and its waiter is ready.
    /// Architecture glue uses this only to schedule the waiter at that tick.
    pub fn has_ready_timed_child_wait(&self) -> bool {
        (0..MAX_TASKS).any(|slot| {
            // Keep the timed target until replay consumes either timeout or
            // terminal status. That includes a child exit before its deadline.
            self.child_wait_targets[slot].is_some()
                && self.tasks[slot].is_some_and(|task| task.state == TaskState::Ready)
        })
    }

    /// Number of PIT ticks used by task sleep deadlines since boot.
    pub const fn timer_ticks(&self) -> u64 {
        self.timer_ticks
    }

    /// Number of tasks transitioned from Blocked to Ready by timer expiry.
    pub const fn timer_wakeups(&self) -> u64 {
        self.timer_wakeups
    }

    /// Whether a non-root task is blocked and the architecture scheduler
    /// should wait in its kernel idle context rather than declare completion.
    pub fn has_blocked_user_tasks(&self) -> bool {
        self.tasks
            .iter()
            .flatten()
            .any(|task| task.id != ROOT_TASK_ID && task.state == TaskState::Blocked)
    }

    /// Whether at least one user task exists and every user task is Blocked.
    pub fn all_user_tasks_blocked(&self) -> bool {
        let mut found_user_task = false;
        for task in self.tasks.iter().flatten() {
            if task.id == ROOT_TASK_ID {
                continue;
            }
            found_user_task = true;
            if task.state != TaskState::Blocked {
                return false;
            }
        }
        found_user_task
    }

    fn capability_handle(call: Syscall) -> Option<CapabilityHandle> {
        match call {
            Syscall::RevokeCapability { handle }
            | Syscall::DeleteCapability { handle }
            | Syscall::ConsumeCapability { handle, .. }
            | Syscall::DelegateCapability { parent: handle, .. } => Some(handle),
            _ => None,
        }
    }

    fn capability_audit_reason(
        call: Syscall,
        result: Result<KernelReply, KernelError>,
        record: Option<CapabilityRecord>,
        was_deleted: bool,
        current_step: u64,
    ) -> Option<AuditReason> {
        let error = match result {
            Ok(_) => return None,
            Err(error) => error,
        };
        match error {
            KernelError::PermissionDenied => match (call, record) {
                (
                    Syscall::ConsumeCapability { .. } | Syscall::DelegateCapability { .. },
                    Some(record),
                ) if record.revoked => Some(AuditReason::CapabilityRevoked),
                (
                    Syscall::ConsumeCapability { .. } | Syscall::DelegateCapability { .. },
                    Some(record),
                ) if record.remaining_uses == 0 => Some(AuditReason::CapabilityExhausted),
                (
                    Syscall::ConsumeCapability { .. } | Syscall::DelegateCapability { .. },
                    Some(record),
                ) if record
                    .expires_at_step
                    .is_some_and(|expiry| current_step >= expiry) =>
                {
                    Some(AuditReason::CapabilityExpired)
                }
                _ => Some(AuditReason::NoAuthority),
            },
            KernelError::CapabilityNotFound => Some(if was_deleted {
                AuditReason::CapabilityDeleted
            } else {
                AuditReason::InvalidCapability
            }),
            KernelError::BudgetExceeded => Some(AuditReason::BudgetExceeded),
            KernelError::InvalidCapability => Some(AuditReason::InvalidCapability),
            KernelError::AuditFull => Some(AuditReason::AuditFull),
            _ => None,
        }
    }

    fn describe_call(call: Syscall) -> (Operation, Option<TaskId>) {
        match call {
            Syscall::CreateRootTask { .. } => (Operation::CreateRootTask, None),
            Syscall::CreateTask { .. } => (Operation::CreateTask, None),
            Syscall::SpawnChildTask { .. } => (Operation::SpawnChildTask, None),
            Syscall::SpawnAgentChildTask { .. } => (Operation::SpawnAgentChildTask, None),
            Syscall::StartTask { task_id } => (Operation::StartTask, Some(task_id)),
            Syscall::InspectTask { task_id } => (Operation::InspectTask, Some(task_id)),
            Syscall::TerminateTask { task_id, .. } => (Operation::TerminateTask, Some(task_id)),
            Syscall::ReapTask { task_id } => (Operation::ReapTask, Some(task_id)),
            Syscall::ReapChild { task_id } => (Operation::ReapChild, Some(task_id)),
            Syscall::WaitChild { task_id } | Syscall::WaitChildTimeout { task_id, .. } => {
                (Operation::WaitChild, Some(task_id))
            }
            Syscall::ExitSelf { .. } => (Operation::ExitSelf, None),
            Syscall::YieldSelf => (Operation::YieldSelf, None),
            Syscall::FaultSelf { .. } => (Operation::FaultSelf, None),
            Syscall::SendMessage { target_task, .. } => (Operation::SendMessage, Some(target_task)),
            Syscall::ReceiveMessage | Syscall::ReceiveMessageTimeout { .. } => {
                (Operation::ReceiveMessage, None)
            }
            Syscall::SleepSelf { .. } => (Operation::SleepSelf, None),
            Syscall::CreateNamespace { .. } => (Operation::CreateNamespace, None),
            Syscall::BindNamespace { task_id, .. } => (Operation::BindNamespace, Some(task_id)),
            Syscall::IssueCapability { task_id, .. }
            | Syscall::IssueCapabilityWithLifetime { task_id, .. } => {
                (Operation::IssueCapability, Some(task_id))
            }
            Syscall::RevokeCapability { .. } => (Operation::RevokeCapability, None),
            Syscall::DeleteCapability { .. } => (Operation::DeleteCapability, None),
            Syscall::ConsumeCapability { .. } => (Operation::ConsumeCapability, None),
            Syscall::DelegateCapability { target_task, .. } => {
                (Operation::DelegateCapability, Some(target_task))
            }
            Syscall::SetBudget { task_id, .. } => (Operation::SetBudget, Some(task_id)),
            Syscall::ChargeBudget { .. } => (Operation::ChargeBudget, None),
            Syscall::QueryContract => (Operation::QueryContract, None),
        }
    }

    fn reap_terminal_task(&mut self, task_id: TaskId) -> Result<KernelReply, KernelError> {
        if task_id == ROOT_TASK_ID {
            return Err(KernelError::RootProtected);
        }
        let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
        let target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
        if !matches!(
            target.state,
            TaskState::Exited | TaskState::Terminated | TaskState::Faulted
        ) {
            return Err(KernelError::InvalidTaskState);
        }
        self.agent_contract.clear_task(target_slot, task_id);
        let principal_is_shared = self
            .tasks
            .iter()
            .flatten()
            .any(|task| task.id != task_id && task.principal_id == target.principal_id);
        let principal_slot = if principal_is_shared {
            None
        } else {
            Some(
                self.principals
                    .iter()
                    .position(|record| {
                        record.is_some_and(|record| record.id == target.principal_id)
                    })
                    .ok_or(KernelError::InvalidCaller)?,
            )
        };
        self.tasks[target_slot] = None;
        if let Some(principal_slot) = principal_slot {
            self.principals[principal_slot] = None;
            self.principal_count -= 1;
        }
        self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
        self.sleep_deadlines[target_slot] = None;
        self.receive_deadlines[target_slot] = None;
        self.receive_timeout_pending[target_slot] = false;
        self.child_wait_targets[target_slot] = None;
        self.child_wait_deadlines[target_slot] = None;
        self.child_wait_timeout_pending[target_slot] = false;
        self.waiting_for_child[target_slot] = None;
        self.task_count -= 1;
        Ok(KernelReply::TaskReaped(task_id))
    }

    fn apply(&mut self, caller_task_id: TaskId, call: Syscall) -> Result<KernelReply, KernelError> {
        let caller = self
            .task_record(caller_task_id)
            .ok_or(KernelError::InvalidCaller)?;
        let principal = self
            .principal_record(caller.principal_id)
            .ok_or(KernelError::InvalidCaller)?;
        if let Some(slot) = self.task_slot(caller_task_id) {
            if !matches!(call, Syscall::ReceiveMessageTimeout { .. }) {
                self.receive_timeout_pending[slot] = false;
            }
            let timed_wait_replay = matches!(call,
                Syscall::WaitChildTimeout { task_id, .. }
                    if self.child_wait_targets[slot] == Some(task_id));
            if !timed_wait_replay {
                self.child_wait_targets[slot] = None;
                self.child_wait_deadlines[slot] = None;
                self.child_wait_timeout_pending[slot] = false;
            }
        }

        match call {
            Syscall::CreateRootTask {
                job_id,
                run_id,
                session_id,
            } => {
                if caller_task_id != ROOT_TASK_ID || principal.kind != PrincipalKind::OsRoot {
                    return Err(KernelError::PermissionDenied);
                }
                if self.task_count >= MAX_TASKS {
                    return Err(KernelError::TaskTableFull);
                }
                let task_slot = self
                    .tasks
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::TaskTableFull)?;
                let following_task_id = self
                    .next_task_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let task_id = TaskId(self.next_task_id);
                self.tasks[task_slot] = Some(TaskRecord {
                    id: task_id,
                    principal_id: principal.id,
                    parent_task: Some(caller_task_id),
                    class: TaskClass::SystemService,
                    state: TaskState::Ready,
                    job_id,
                    run_id,
                    session_id,
                    exit_code: None,
                });
                self.mailboxes[task_slot] = EMPTY_IPC_MAILBOX;
                self.waiting_for_child[task_slot] = None;
                self.receive_deadlines[task_slot] = None;
                self.receive_timeout_pending[task_slot] = false;
                self.child_wait_targets[task_slot] = None;
                self.child_wait_deadlines[task_slot] = None;
                self.child_wait_timeout_pending[task_slot] = false;
                self.agent_contract
                    .initialize_task(task_slot, ROOT_NAMESPACE_ID);
                self.task_count += 1;
                self.next_task_id = following_task_id;
                Ok(KernelReply::TaskCreated(task_id))
            }
            Syscall::CreateTask {
                class,
                job_id,
                run_id,
                session_id,
            } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal.capabilities.contains(Capabilities::TASK_CREATE)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if self.task_count >= MAX_TASKS {
                    return Err(KernelError::TaskTableFull);
                }
                if self.principal_count >= MAX_PRINCIPALS {
                    return Err(KernelError::PrincipalTableFull);
                }
                let principal_slot = self
                    .principals
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::PrincipalTableFull)?;
                let task_slot = self
                    .tasks
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::TaskTableFull)?;
                let following_principal_id = self
                    .next_principal_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let following_task_id = self
                    .next_task_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let principal_id = PrincipalId(self.next_principal_id);
                let task_id = TaskId(self.next_task_id);
                let child_principal = PrincipalRecord {
                    id: principal_id,
                    parent: Some(principal.id),
                    kind: class.principal_kind(),
                    capabilities: Capabilities::NON_ROOT,
                };
                let child_task = TaskRecord {
                    id: task_id,
                    principal_id,
                    parent_task: Some(caller_task_id),
                    class,
                    state: TaskState::Ready,
                    job_id,
                    run_id,
                    session_id,
                    exit_code: None,
                };
                self.principals[principal_slot] = Some(child_principal);
                self.tasks[task_slot] = Some(child_task);
                self.mailboxes[task_slot] = EMPTY_IPC_MAILBOX;
                self.waiting_for_child[task_slot] = None;
                self.receive_deadlines[task_slot] = None;
                self.receive_timeout_pending[task_slot] = false;
                self.child_wait_targets[task_slot] = None;
                self.child_wait_deadlines[task_slot] = None;
                self.child_wait_timeout_pending[task_slot] = false;
                self.agent_contract
                    .initialize_task(task_slot, ROOT_NAMESPACE_ID);
                self.principal_count += 1;
                self.task_count += 1;
                self.next_principal_id = following_principal_id;
                self.next_task_id = following_task_id;
                Ok(KernelReply::TaskCreated(task_id))
            }
            Syscall::SpawnChildTask {
                job_id,
                run_id,
                session_id,
            } => {
                if caller_task_id == ROOT_TASK_ID
                    || caller.state != TaskState::Running
                    || principal.kind != PrincipalKind::OsRoot
                {
                    return Err(KernelError::PermissionDenied);
                }
                if self.task_count >= MAX_TASKS {
                    return Err(KernelError::TaskTableFull);
                }
                let task_slot = self
                    .tasks
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::TaskTableFull)?;
                let following_task_id = self
                    .next_task_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let task_id = TaskId(self.next_task_id);
                let child_task = TaskRecord {
                    id: task_id,
                    principal_id: principal.id,
                    parent_task: Some(caller_task_id),
                    class: caller.class,
                    state: TaskState::Ready,
                    job_id,
                    run_id,
                    session_id,
                    exit_code: None,
                };
                self.tasks[task_slot] = Some(child_task);
                self.mailboxes[task_slot] = EMPTY_IPC_MAILBOX;
                self.waiting_for_child[task_slot] = None;
                self.receive_deadlines[task_slot] = None;
                self.receive_timeout_pending[task_slot] = false;
                let parent_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let namespace = self.agent_contract.namespace_for(parent_slot);
                self.agent_contract.initialize_task(task_slot, namespace);
                self.task_count += 1;
                self.next_task_id = following_task_id;
                Ok(KernelReply::TaskCreated(task_id))
            }
            Syscall::SpawnAgentChildTask {
                job_id,
                run_id,
                session_id,
            } => {
                if caller_task_id == ROOT_TASK_ID
                    || caller.state != TaskState::Running
                    || principal.kind != PrincipalKind::OsRoot
                {
                    return Err(KernelError::PermissionDenied);
                }
                if self.task_count >= MAX_TASKS {
                    return Err(KernelError::TaskTableFull);
                }
                let task_slot = self
                    .tasks
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::TaskTableFull)?;
                let principal_slot = self
                    .principals
                    .iter()
                    .position(Option::is_none)
                    .ok_or(KernelError::PrincipalTableFull)?;
                let following_task_id = self
                    .next_task_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let following_principal_id = self
                    .next_principal_id
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let task_id = TaskId(self.next_task_id);
                let principal_id = PrincipalId(self.next_principal_id);
                let child_principal = PrincipalRecord {
                    id: principal_id,
                    parent: Some(principal.id),
                    kind: PrincipalKind::Agent,
                    capabilities: Capabilities::NON_ROOT,
                };
                let child_task = TaskRecord {
                    id: task_id,
                    principal_id,
                    parent_task: Some(caller_task_id),
                    class: TaskClass::Agent,
                    state: TaskState::Ready,
                    job_id,
                    run_id,
                    session_id,
                    exit_code: None,
                };
                self.principals[principal_slot] = Some(child_principal);
                self.tasks[task_slot] = Some(child_task);
                self.mailboxes[task_slot] = EMPTY_IPC_MAILBOX;
                self.waiting_for_child[task_slot] = None;
                self.receive_deadlines[task_slot] = None;
                self.receive_timeout_pending[task_slot] = false;
                let parent_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let namespace = self.agent_contract.namespace_for(parent_slot);
                self.agent_contract.initialize_task(task_slot, namespace);
                self.principal_count += 1;
                self.task_count += 1;
                self.next_principal_id = following_principal_id;
                self.next_task_id = following_task_id;
                Ok(KernelReply::TaskCreated(task_id))
            }
            Syscall::CreateNamespace { parent } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let namespace = self.agent_contract.create_namespace(parent, principal.id)?;
                Ok(KernelReply::NamespaceCreated(namespace))
            }
            Syscall::BindNamespace { task_id, namespace } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                self.agent_contract.bind_namespace(slot, namespace)?;
                Ok(KernelReply::Budget(self.agent_contract.budget_for(slot)))
            }
            Syscall::IssueCapability {
                task_id,
                namespace,
                resource,
                rights,
            } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let handle = self
                    .agent_contract
                    .issue_capability(task_id, namespace, resource, rights)?;
                Ok(KernelReply::CapabilityIssued(handle))
            }
            Syscall::IssueCapabilityWithLifetime {
                task_id,
                namespace,
                resource,
                rights,
                remaining_uses,
                expires_at_step,
                parent,
            } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let handle = self
                    .agent_contract
                    .issue_capability_with_lineage_and_expiry(
                        task_id,
                        ROOT_PRINCIPAL_ID,
                        parent,
                        namespace,
                        resource,
                        rights,
                        remaining_uses,
                        expires_at_step,
                    )?;
                Ok(KernelReply::CapabilityIssued(handle))
            }
            Syscall::DeleteCapability { handle } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                self.agent_contract.delete_capability(handle)?;
                Ok(KernelReply::CapabilityRevoked(handle))
            }
            Syscall::RevokeCapability { handle } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                self.agent_contract.revoke_capability(handle)?;
                Ok(KernelReply::CapabilityRevoked(handle))
            }
            Syscall::ConsumeCapability {
                handle,
                required,
                io_bytes,
            } => {
                let slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let now_step = self.agent_contract.budget_for(slot).steps_used;
                let record = self.agent_contract.consume_capability(
                    slot,
                    caller_task_id,
                    handle,
                    required,
                    io_bytes,
                    now_step,
                )?;
                Ok(KernelReply::CapabilityConsumed(record.handle))
            }
            Syscall::DelegateCapability {
                target_task,
                parent,
                rights,
                remaining_uses,
            } => {
                self.task_slot(target_task)
                    .ok_or(KernelError::TaskNotFound)?;
                let handle = self.agent_contract.delegate_capability(
                    caller_task_id,
                    principal.id,
                    parent,
                    target_task,
                    rights,
                    remaining_uses,
                    self.agent_contract
                        .budget_for(
                            self.task_slot(caller_task_id)
                                .ok_or(KernelError::InvalidCaller)?,
                        )
                        .steps_used,
                )?;
                Ok(KernelReply::CapabilityDelegated(handle))
            }
            Syscall::SetBudget {
                task_id,
                step_limit,
                io_limit,
            } => {
                if caller_task_id != ROOT_TASK_ID
                    || !principal
                        .capabilities
                        .contains(Capabilities::AGENT_CONTRACT_ADMIN)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                self.agent_contract.set_budget(slot, step_limit, io_limit);
                Ok(KernelReply::Budget(self.agent_contract.budget_for(slot)))
            }
            Syscall::ChargeBudget { steps, io_bytes } => {
                let slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                Ok(KernelReply::Budget(
                    self.agent_contract.charge_budget(slot, steps, io_bytes)?,
                ))
            }
            Syscall::QueryContract => {
                let slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                Ok(KernelReply::Contract {
                    namespace: self.agent_contract.namespace_for(slot),
                    budget: self.agent_contract.budget_for(slot),
                })
            }
            Syscall::StartTask { task_id } => {
                if !principal
                    .capabilities
                    .contains(Capabilities::TASK_START_ANY)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                if target.state != TaskState::Ready {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = TaskState::Running;
                self.tasks[target_slot] = Some(target);
                Ok(KernelReply::TaskStarted(task_id))
            }
            Syscall::InspectTask { task_id } => {
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                let may_inspect_any = principal
                    .capabilities
                    .contains(Capabilities::TASK_INSPECT_ANY);
                let may_inspect_self = task_id == caller_task_id
                    && principal
                        .capabilities
                        .contains(Capabilities::TASK_INSPECT_SELF);
                if !may_inspect_any && !may_inspect_self {
                    return Err(KernelError::PermissionDenied);
                }
                Ok(KernelReply::Task(target))
            }
            Syscall::TerminateTask { task_id, exit_code } => {
                if task_id == ROOT_TASK_ID {
                    return Err(KernelError::RootProtected);
                }
                let is_self = task_id == caller_task_id;
                if is_self {
                    if !principal
                        .capabilities
                        .contains(Capabilities::TASK_EXIT_SELF)
                    {
                        return Err(KernelError::PermissionDenied);
                    }
                } else if !principal
                    .capabilities
                    .contains(Capabilities::TASK_TERMINATE_ANY)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                if !matches!(
                    target.state,
                    TaskState::Ready | TaskState::Running | TaskState::Blocked
                ) {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = if is_self {
                    TaskState::Exited
                } else {
                    TaskState::Terminated
                };
                target.exit_code = Some(exit_code);
                self.tasks[target_slot] = Some(target);
                self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
                self.sleep_deadlines[target_slot] = None;
                self.receive_deadlines[target_slot] = None;
                self.receive_timeout_pending[target_slot] = false;
                self.wake_waiting_parent(task_id);
                if is_self {
                    Ok(KernelReply::TaskExited(task_id))
                } else {
                    Ok(KernelReply::TaskTerminated(task_id))
                }
            }
            Syscall::ReapTask { task_id } => {
                if !principal.capabilities.contains(Capabilities::TASK_REAP_ANY) {
                    return Err(KernelError::PermissionDenied);
                }
                self.reap_terminal_task(task_id)
            }
            Syscall::ReapChild { task_id } => {
                if caller_task_id == ROOT_TASK_ID || caller.state != TaskState::Running {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                if target.parent_task != Some(caller_task_id) {
                    return Err(KernelError::PermissionDenied);
                }
                self.reap_terminal_task(task_id)
            }
            Syscall::WaitChild { task_id } => {
                if caller_task_id == ROOT_TASK_ID || caller.state != TaskState::Running {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                if target.parent_task != Some(caller_task_id) {
                    return Err(KernelError::PermissionDenied);
                }
                if matches!(
                    target.state,
                    TaskState::Exited | TaskState::Terminated | TaskState::Faulted
                ) {
                    return Ok(KernelReply::Task(target));
                }
                self.block_parent_for_child(caller_task_id, task_id)
            }
            Syscall::WaitChildTimeout {
                task_id,
                timeout_ticks,
            } => {
                if caller_task_id == ROOT_TASK_ID || caller.state != TaskState::Running {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self.task_slot(task_id).ok_or(KernelError::TaskNotFound)?;
                let target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                if target.parent_task != Some(caller_task_id) {
                    return Err(KernelError::PermissionDenied);
                }
                let caller_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                if self.child_wait_timeout_pending[caller_slot]
                    && self.child_wait_targets[caller_slot] == Some(task_id)
                {
                    self.child_wait_timeout_pending[caller_slot] = false;
                    self.child_wait_targets[caller_slot] = None;
                    self.child_wait_deadlines[caller_slot] = None;
                    return Ok(KernelReply::ChildWaitTimedOut(task_id));
                }
                if matches!(
                    target.state,
                    TaskState::Exited | TaskState::Terminated | TaskState::Faulted
                ) {
                    self.child_wait_targets[caller_slot] = None;
                    self.child_wait_deadlines[caller_slot] = None;
                    self.child_wait_timeout_pending[caller_slot] = false;
                    self.waiting_for_child[caller_slot] = None;
                    return Ok(KernelReply::Task(target));
                }
                if timeout_ticks == 0 {
                    return Ok(KernelReply::ChildWaitTimedOut(task_id));
                }
                let deadline = match self.child_wait_targets[caller_slot] {
                    Some(existing) if existing == task_id => {
                        if let Some(deadline) = self.child_wait_deadlines[caller_slot] {
                            deadline
                        } else {
                            return Err(KernelError::InvalidTaskState);
                        }
                    }
                    Some(_) => return Err(KernelError::InvalidTaskState),
                    None => self
                        .timer_ticks
                        .checked_add(timeout_ticks)
                        .ok_or(KernelError::InvalidTaskState)?,
                };
                if deadline <= self.timer_ticks {
                    self.child_wait_targets[caller_slot] = None;
                    self.child_wait_deadlines[caller_slot] = None;
                    return Ok(KernelReply::ChildWaitTimedOut(task_id));
                }
                self.child_wait_targets[caller_slot] = Some(task_id);
                self.child_wait_deadlines[caller_slot] = Some(deadline);
                self.block_parent_for_child(caller_task_id, task_id)
            }
            Syscall::ExitSelf { exit_code } => {
                if !principal
                    .capabilities
                    .contains(Capabilities::TASK_EXIT_SELF)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::InvalidCaller)?;
                if target.id == ROOT_TASK_ID {
                    return Err(KernelError::RootProtected);
                }
                if !matches!(target.state, TaskState::Ready | TaskState::Running) {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = TaskState::Exited;
                target.exit_code = Some(exit_code);
                self.tasks[target_slot] = Some(target);
                self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
                self.sleep_deadlines[target_slot] = None;
                self.receive_deadlines[target_slot] = None;
                self.receive_timeout_pending[target_slot] = false;
                self.wake_waiting_parent(caller_task_id);
                Ok(KernelReply::TaskExited(caller_task_id))
            }
            Syscall::YieldSelf => {
                if !principal
                    .capabilities
                    .contains(Capabilities::TASK_YIELD_SELF)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if caller_task_id == ROOT_TASK_ID {
                    return Err(KernelError::RootProtected);
                }
                let target_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::InvalidCaller)?;
                if target.state != TaskState::Running {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = TaskState::Ready;
                self.tasks[target_slot] = Some(target);
                Ok(KernelReply::TaskYielded(caller_task_id))
            }
            Syscall::SleepSelf { ticks } => {
                if !principal
                    .capabilities
                    .contains(Capabilities::TASK_SLEEP_SELF)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if caller_task_id == ROOT_TASK_ID || ticks == 0 {
                    return Err(KernelError::InvalidTaskState);
                }
                let deadline = self
                    .timer_ticks
                    .checked_add(ticks)
                    .ok_or(KernelError::InvalidTaskState)?;
                let target_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::InvalidCaller)?;
                if target.state != TaskState::Running {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = TaskState::Blocked;
                self.tasks[target_slot] = Some(target);
                self.receive_deadlines[target_slot] = None;
                self.receive_timeout_pending[target_slot] = false;
                self.sleep_deadlines[target_slot] = Some(deadline);
                Ok(KernelReply::TaskBlocked(caller_task_id))
            }
            Syscall::FaultSelf { fault_code } => {
                if !principal
                    .capabilities
                    .contains(Capabilities::TASK_FAULT_SELF)
                {
                    return Err(KernelError::PermissionDenied);
                }
                let target_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::InvalidCaller)?;
                if target.id == ROOT_TASK_ID {
                    return Err(KernelError::RootProtected);
                }
                if !matches!(target.state, TaskState::Ready | TaskState::Running) {
                    return Err(KernelError::InvalidTaskState);
                }
                target.state = TaskState::Faulted;
                target.exit_code = Some(fault_code);
                self.tasks[target_slot] = Some(target);
                self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
                self.sleep_deadlines[target_slot] = None;
                self.receive_deadlines[target_slot] = None;
                self.receive_timeout_pending[target_slot] = false;
                self.wake_waiting_parent(caller_task_id);
                Ok(KernelReply::TaskFaulted(caller_task_id))
            }
            Syscall::SendMessage {
                target_task,
                payload,
            } => {
                if caller_task_id == ROOT_TASK_ID
                    || !principal.capabilities.contains(Capabilities::IPC_SEND)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if caller.state != TaskState::Running {
                    return Err(KernelError::InvalidTaskState);
                }
                let target_slot = self
                    .task_slot(target_task)
                    .ok_or(KernelError::TaskNotFound)?;
                let mut target = self.tasks[target_slot].ok_or(KernelError::TaskNotFound)?;
                // job_id is correlation metadata; IPC authorization is scoped by parent/run/session.
                if target.id == ROOT_TASK_ID
                    || target.parent_task != caller.parent_task
                    || target.run_id != caller.run_id
                    || target.session_id != caller.session_id
                {
                    return Err(KernelError::PermissionDenied);
                }
                if !matches!(
                    target.state,
                    TaskState::Ready | TaskState::Running | TaskState::Blocked
                ) {
                    return Err(KernelError::InvalidTaskState);
                }
                let mailbox = self.mailboxes[target_slot];
                if mailbox.len >= MAX_IPC_MESSAGES_PER_TASK {
                    return Err(KernelError::IpcQueueFull);
                }
                let sequence = self.next_ipc_sequence;
                let following_sequence = sequence
                    .checked_add(1)
                    .ok_or(KernelError::IdentifierExhausted)?;
                let tail = (mailbox.head + mailbox.len) % MAX_IPC_MESSAGES_PER_TASK;
                if mailbox.messages[tail].is_some() {
                    return Err(KernelError::InvalidTaskState);
                }
                self.mailboxes[target_slot].messages[tail] = Some(IpcMessage {
                    sequence,
                    sender: caller_task_id,
                    payload,
                });
                self.mailboxes[target_slot].len += 1;
                if target.state == TaskState::Blocked
                    && self.sleep_deadlines[target_slot].is_none()
                    && self.waiting_for_child[target_slot].is_none()
                {
                    self.receive_deadlines[target_slot] = None;
                    self.receive_timeout_pending[target_slot] = false;
                    target.state = TaskState::Ready;
                    self.tasks[target_slot] = Some(target);
                }
                self.next_ipc_sequence = following_sequence;
                Ok(KernelReply::MessageSent {
                    recipient: target_task,
                    sequence,
                })
            }
            Syscall::ReceiveMessageTimeout { timeout_ticks } => {
                if caller_task_id == ROOT_TASK_ID
                    || !principal.capabilities.contains(Capabilities::IPC_RECEIVE)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if caller.state != TaskState::Running {
                    return Err(KernelError::InvalidTaskState);
                }
                let caller_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                if self.receive_timeout_pending[caller_slot] {
                    self.receive_timeout_pending[caller_slot] = false;
                    return Ok(KernelReply::MessageTimedOut(caller_task_id));
                }
                if self.mailboxes[caller_slot].len != 0 {
                    let mailbox = &mut self.mailboxes[caller_slot];
                    let Some(message) = mailbox.messages[mailbox.head].take() else {
                        return Err(KernelError::InvalidTaskState);
                    };
                    mailbox.head = (mailbox.head + 1) % MAX_IPC_MESSAGES_PER_TASK;
                    mailbox.len -= 1;
                    self.receive_deadlines[caller_slot] = None;
                    return Ok(KernelReply::MessageReceived(message));
                }
                if timeout_ticks == 0 {
                    self.receive_deadlines[caller_slot] = None;
                    return Ok(KernelReply::MessageTimedOut(caller_task_id));
                }
                let deadline = match self.receive_deadlines[caller_slot] {
                    Some(deadline) => deadline,
                    None => self
                        .timer_ticks
                        .checked_add(timeout_ticks)
                        .ok_or(KernelError::InvalidTaskState)?,
                };
                if deadline <= self.timer_ticks {
                    self.receive_deadlines[caller_slot] = None;
                    return Ok(KernelReply::MessageTimedOut(caller_task_id));
                }
                self.receive_deadlines[caller_slot] = Some(deadline);
                let mut blocked = caller;
                blocked.state = TaskState::Blocked;
                self.tasks[caller_slot] = Some(blocked);
                self.sleep_deadlines[caller_slot] = None;
                self.waiting_for_child[caller_slot] = None;
                Ok(KernelReply::TaskBlocked(caller_task_id))
            }
            Syscall::ReceiveMessage => {
                if caller_task_id == ROOT_TASK_ID
                    || !principal.capabilities.contains(Capabilities::IPC_RECEIVE)
                {
                    return Err(KernelError::PermissionDenied);
                }
                if caller.state != TaskState::Running {
                    return Err(KernelError::InvalidTaskState);
                }
                let caller_slot = self
                    .task_slot(caller_task_id)
                    .ok_or(KernelError::InvalidCaller)?;
                self.receive_deadlines[caller_slot] = None;
                self.receive_timeout_pending[caller_slot] = false;
                let mailbox = &mut self.mailboxes[caller_slot];
                if mailbox.len == 0 {
                    let mut blocked = caller;
                    blocked.state = TaskState::Blocked;
                    self.tasks[caller_slot] = Some(blocked);
                    return Ok(KernelReply::TaskBlocked(caller_task_id));
                }
                let Some(message) = mailbox.messages[mailbox.head].take() else {
                    return Err(KernelError::InvalidTaskState);
                };
                mailbox.head = (mailbox.head + 1) % MAX_IPC_MESSAGES_PER_TASK;
                mailbox.len -= 1;
                Ok(KernelReply::MessageReceived(message))
            }
        }
    }

    fn block_parent_for_child(
        &mut self,
        parent_task_id: TaskId,
        child_task_id: TaskId,
    ) -> Result<KernelReply, KernelError> {
        let caller_slot = self
            .task_slot(parent_task_id)
            .ok_or(KernelError::InvalidCaller)?;
        let mut caller = self.tasks[caller_slot].ok_or(KernelError::InvalidCaller)?;
        caller.state = TaskState::Blocked;
        self.tasks[caller_slot] = Some(caller);
        self.waiting_for_child[caller_slot] = Some(child_task_id);
        self.sleep_deadlines[caller_slot] = None;
        self.receive_deadlines[caller_slot] = None;
        self.receive_timeout_pending[caller_slot] = false;
        Ok(KernelReply::TaskBlocked(parent_task_id))
    }

    fn wake_waiting_parent(&mut self, child_task_id: TaskId) {
        let Some(child) = self.task_record(child_task_id) else {
            return;
        };
        let Some(parent_task_id) = child.parent_task else {
            return;
        };
        let Some(parent_slot) = self.task_slot(parent_task_id) else {
            return;
        };
        if self.waiting_for_child[parent_slot] != Some(child_task_id) {
            return;
        }
        if let Some(mut parent) = self.tasks[parent_slot] {
            if parent.state == TaskState::Blocked {
                parent.state = TaskState::Ready;
                self.tasks[parent_slot] = Some(parent);
            }
        }
        self.waiting_for_child[parent_slot] = None;
        let timed_wait_matches = self.child_wait_targets[parent_slot] == Some(child_task_id);
        if timed_wait_matches {
            // The parent is Ready but the saved trap still has to replay the
            // timed wait to collect the terminal record. Keep the target as a
            // scheduling hint until that result is consumed.
            self.child_wait_deadlines[parent_slot] = None;
            self.child_wait_timeout_pending[parent_slot] = false;
        } else {
            self.child_wait_targets[parent_slot] = None;
            self.child_wait_deadlines[parent_slot] = None;
            self.child_wait_timeout_pending[parent_slot] = false;
        }
    }

    fn task_slot(&self, task_id: TaskId) -> Option<usize> {
        self.tasks
            .iter()
            .position(|record| record.is_some_and(|task| task.id == task_id))
    }

    pub fn task_record(&self, task_id: TaskId) -> Option<TaskRecord> {
        self.task_slot(task_id).and_then(|index| self.tasks[index])
    }

    /// Contain a user exception when the append-only ledger is already sealed.
    /// The transition is not a user capability operation: once full, the
    /// ledger cannot emit a self-referential FaultSelf event, but a faulting
    /// CPL3 task must still not return to user mode.
    pub fn contain_fault_after_audit_full(
        &mut self,
        caller_task_id: TaskId,
        fault_code: i32,
    ) -> Option<KernelReply> {
        if !self.audit_sealed {
            return None;
        }
        let target_slot = self.task_slot(caller_task_id)?;
        let mut target = self.tasks[target_slot]?;
        if target.id == ROOT_TASK_ID
            || !matches!(target.state, TaskState::Ready | TaskState::Running)
        {
            return None;
        }
        target.state = TaskState::Faulted;
        target.exit_code = Some(fault_code);
        self.tasks[target_slot] = Some(target);
        self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
        self.sleep_deadlines[target_slot] = None;
        self.wake_waiting_parent(caller_task_id);
        Some(KernelReply::TaskFaulted(caller_task_id))
    }

    /// Contain a user exception after the append-only ledger has failed its
    /// integrity check.  This is an internal safety transition, not a
    /// capability operation; it deliberately emits no event and performs no
    /// ledger repair, while ensuring CPL3 cannot resume after a fault.
    pub fn contain_fault_after_audit_integrity_failure(
        &mut self,
        caller_task_id: TaskId,
        fault_code: i32,
    ) -> Option<KernelReply> {
        if self.audit_integrity_check() {
            return None;
        }
        let target_slot = self.task_slot(caller_task_id)?;
        let mut target = self.tasks[target_slot]?;
        if target.id == ROOT_TASK_ID
            || !matches!(target.state, TaskState::Ready | TaskState::Running)
        {
            return None;
        }
        target.state = TaskState::Faulted;
        target.exit_code = Some(fault_code);
        self.tasks[target_slot] = Some(target);
        self.mailboxes[target_slot] = EMPTY_IPC_MAILBOX;
        self.sleep_deadlines[target_slot] = None;
        self.wake_waiting_parent(caller_task_id);
        Some(KernelReply::TaskFaulted(caller_task_id))
    }

    /// Resume a scheduler-ready task after the ledger has sealed. Scheduling
    /// is a kernel-internal transition and must not deadlock merely because a
    /// user-visible StartTask audit event can no longer be appended.
    pub fn start_task_after_audit_full(&mut self, task_id: TaskId) -> Option<KernelReply> {
        if !self.audit_sealed {
            return None;
        }
        let target_slot = self.task_slot(task_id)?;
        let mut target = self.tasks[target_slot]?;
        if target.state != TaskState::Ready {
            return None;
        }
        target.state = TaskState::Running;
        self.tasks[target_slot] = Some(target);
        Some(KernelReply::TaskStarted(task_id))
    }

    /// Start a ready task after integrity failure without appending an event;
    /// this is an internal scheduler transition and never repairs the ledger.
    pub fn start_task_after_audit_integrity_failure(
        &mut self,
        task_id: TaskId,
    ) -> Option<KernelReply> {
        if self.audit_integrity_check() {
            return None;
        }
        let target_slot = self.task_slot(task_id)?;
        let mut target = self.tasks[target_slot]?;
        if target.state != TaskState::Ready {
            return None;
        }
        target.state = TaskState::Running;
        self.tasks[target_slot] = Some(target);
        Some(KernelReply::TaskStarted(task_id))
    }

    /// Number of queued scalar messages for an existing task. This is a
    /// read-only kernel inspection aid; it does not expose mailbox storage.
    pub fn pending_message_count(&self, task_id: TaskId) -> Option<usize> {
        self.task_slot(task_id)
            .map(|index| self.mailboxes[index].len)
    }

    /// Resolve an untrusted numeric task reference to an existing opaque ID.
    /// The returned identifier grants no capability; dispatch still applies
    /// the caller's kernel-owned principal policy.
    pub fn lookup_task_id(&self, raw_id: u32) -> Option<TaskId> {
        self.tasks
            .iter()
            .flatten()
            .find(|task| task.id.get() == raw_id)
            .map(|task| task.id)
    }

    /// Number of append-only audit records retained by this kernel instance.
    pub const fn audit_count(&self) -> usize {
        self.audit_count
    }

    /// Return one immutable kernel audit record by its zero-based sequence slot.
    pub fn audit_record(&self, index: usize) -> Option<AuditRecord> {
        if index < self.audit_count {
            self.audit[index]
        } else {
            None
        }
    }

    /// Validate append order and non-cryptographic chained fingerprints.
    /// This detects ordinary truncation, reordering, duplication, sequence
    /// gaps, and field edits, but is not cryptographic tamper resistance.
    pub fn audit_integrity_check(&self) -> bool {
        if self.audit_count == 0 || self.audit_count > MAX_AUDIT_RECORDS {
            return false;
        }
        if self.audit_sealed != (self.audit_count == MAX_AUDIT_RECORDS) {
            return false;
        }
        let mut previous_tag = 0;
        for index in 0..self.audit_count {
            let Some(record) = self.audit[index] else {
                return false;
            };
            if record.sequence != index as u64
                || record.integrity_tag != audit_fingerprint(&record, previous_tag)
            {
                return false;
            }
            previous_tag = record.integrity_tag;
        }
        self.audit[self.audit_count..].iter().all(Option::is_none)
    }

    /// Whether the append-only audit ledger has entered its terminal full state.
    pub const fn audit_is_sealed(&self) -> bool {
        self.audit_sealed
    }

    /// Corrupt one audit field for the dedicated integrity-tamper boot test.
    /// This is not reachable through dispatch or any syscall ABI; production
    /// callers must never invoke it.
    #[doc(hidden)]
    pub fn audit_integrity_test_corrupt_outcome(&mut self) -> bool {
        let Some(record) = self.audit.get_mut(1).and_then(Option::as_mut) else {
            return false;
        };
        record.outcome = match record.outcome {
            Outcome::Success => Outcome::Denied,
            _ => Outcome::Success,
        };
        true
    }

    pub fn principal_record(&self, principal_id: PrincipalId) -> Option<PrincipalRecord> {
        self.principals
            .iter()
            .flatten()
            .copied()
            .find(|principal| principal.id == principal_id)
    }

    #[cfg(test)]
    fn audit_records(&self) -> impl Iterator<Item = AuditRecord> + '_ {
        self.audit[..self.audit_count].iter().flatten().copied()
    }

    #[cfg(test)]
    fn task_count(&self) -> usize {
        self.task_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_contract::MAX_CAPABILITIES;

    fn root_context() -> SyscallContext {
        SyscallContext::from_kernel_current_task(ROOT_TASK_ID)
    }

    fn dispatch_root(kernel: &mut Kernel, call: Syscall) -> Result<KernelReply, KernelError> {
        kernel.dispatch(root_context(), call)
    }

    fn create_running_skill(kernel: &mut Kernel) -> TaskId {
        let task_id = match dispatch_root(
            kernel,
            Syscall::CreateTask {
                class: TaskClass::UntrustedSkill,
                job_id: 101,
                run_id: 202,
                session_id: 303,
            },
        )
        .expect("root can create a skill task")
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        dispatch_root(kernel, Syscall::StartTask { task_id }).expect("root can start a task");
        task_id
    }

    fn create_running_root_service(kernel: &mut Kernel) -> TaskId {
        let task_id = match dispatch_root(
            kernel,
            Syscall::CreateRootTask {
                job_id: 901,
                run_id: 902,
                session_id: 903,
            },
        )
        .expect("kernel root can create a root-owned service task")
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        dispatch_root(kernel, Syscall::StartTask { task_id }).expect("root can start a task");
        task_id
    }

    #[test]
    fn boot_installs_kernel_owned_root_and_an_explicit_genesis_record() {
        let kernel = Kernel::boot();
        let root = kernel.principal_record(ROOT_PRINCIPAL_ID).unwrap();
        assert_eq!(root.kind, PrincipalKind::OsRoot);
        assert_eq!(root.parent, None);
        assert_eq!(root.capabilities, Capabilities::ROOT);
        assert_eq!(kernel.root_task_id(), ROOT_TASK_ID);
        assert_eq!(
            kernel.task_record(ROOT_TASK_ID).unwrap().principal_id,
            ROOT_PRINCIPAL_ID
        );
        assert_eq!(
            kernel.task_record(ROOT_TASK_ID).unwrap().state,
            TaskState::Running
        );

        let genesis = kernel.audit_records().next().unwrap();
        assert_eq!(genesis.operation, Operation::KernelBoot);
        assert_eq!(genesis.actor_principal, Some(ROOT_PRINCIPAL_ID));
        assert_eq!(genesis.target_principal, Some(ROOT_PRINCIPAL_ID));
        assert_eq!(genesis.outcome, Outcome::Success);
    }

    #[test]
    fn root_can_create_and_start_a_task_with_explicit_job_run_session_subjects() {
        let mut kernel = Kernel::boot();
        let task_id = match dispatch_root(
            &mut kernel,
            Syscall::CreateTask {
                class: TaskClass::Agent,
                job_id: 11,
                run_id: 22,
                session_id: 33,
            },
        )
        .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(
            kernel.task_record(task_id),
            Some(TaskRecord {
                id: task_id,
                principal_id: PrincipalId(2),
                parent_task: Some(ROOT_TASK_ID),
                class: TaskClass::Agent,
                state: TaskState::Ready,
                job_id: 11,
                run_id: 22,
                session_id: 33,
                exit_code: None,
            })
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id }).unwrap();
        assert_eq!(
            kernel.task_record(task_id).unwrap().state,
            TaskState::Running
        );

        let records: std::vec::Vec<_> = kernel.audit_records().collect();
        let created = records
            .iter()
            .find(|entry| entry.operation == Operation::CreateTask)
            .unwrap();
        assert_eq!(created.actor_task, Some(ROOT_TASK_ID));
        assert_eq!(created.actor_principal, Some(ROOT_PRINCIPAL_ID));
        assert_eq!(
            (
                created.actor_job_id,
                created.actor_run_id,
                created.actor_session_id
            ),
            (0, 0, 0)
        );
        assert_eq!(created.target_task, Some(task_id));
        assert_eq!(
            created.target_principal,
            Some(kernel.task_record(task_id).unwrap().principal_id)
        );
        let started = records
            .iter()
            .find(|entry| entry.operation == Operation::StartTask)
            .unwrap();
        assert_eq!(started.target_task, Some(task_id));
        assert_eq!(started.outcome, Outcome::Success);
    }

    #[test]
    fn untrusted_skill_syscalls_cannot_manage_other_tasks_or_self_elevate() {
        let mut kernel = Kernel::boot();
        let skill = create_running_skill(&mut kernel);
        let unrelated = create_running_skill(&mut kernel);
        let skill_principal = kernel.task_record(skill).unwrap().principal_id;
        let before = kernel.task_record(unrelated).unwrap();
        let skill_context = SyscallContext::from_kernel_current_task(skill);

        assert_eq!(
            kernel.dispatch(
                skill_context,
                Syscall::CreateTask {
                    class: TaskClass::SystemService,
                    job_id: 0,
                    run_id: 0,
                    session_id: 0,
                }
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(skill_context, Syscall::StartTask { task_id: unrelated }),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(skill_context, Syscall::InspectTask { task_id: unrelated }),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(
                skill_context,
                Syscall::TerminateTask {
                    task_id: unrelated,
                    exit_code: 9,
                }
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(skill_context, Syscall::ReapTask { task_id: unrelated }),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(kernel.task_record(unrelated), Some(before));

        let denied: std::vec::Vec<_> = kernel
            .audit_records()
            .filter(|entry| entry.actor_task == Some(skill))
            .collect();
        assert_eq!(denied.len(), 5);
        assert!(denied.iter().all(|entry| {
            entry.actor_principal == Some(skill_principal) && entry.outcome == Outcome::Denied
        }));

        assert_eq!(
            kernel.dispatch(skill_context, Syscall::ExitSelf { exit_code: 0 }),
            Ok(KernelReply::TaskExited(skill))
        );
        assert_eq!(kernel.task_record(skill).unwrap().state, TaskState::Exited);
        assert_eq!(
            kernel.task_record(unrelated).unwrap().state,
            TaskState::Running
        );
    }

    #[test]
    fn malicious_cpl3_delete_capability_fuzz_is_fail_closed() {
        let mut kernel = Kernel::boot();
        let attacker_a = create_running_skill(&mut kernel);
        let attacker_b = create_running_skill(&mut kernel);
        let parent = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: attacker_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xDE1E7E,
                rights: CapabilityRights::READ,
                remaining_uses: u32::MAX,
                expires_at_step: None,
                parent: None,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected parent reply: {other:?}"),
        };
        let child = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: attacker_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xDE1E7E,
                rights: CapabilityRights::READ,
                remaining_uses: u32::MAX,
                expires_at_step: None,
                parent: Some(parent),
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected child reply: {other:?}"),
        };

        // Fixed-seed xorshift64* gives reproducible fuzz cases without an
        // allocator or external fuzzing crate in the freestanding core.
        let mut state = 0xD311_E7E5_AFE5_2026u64;
        let mut denied = 0usize;
        for iteration in 0..200 {
            state ^= state << 7;
            state ^= state >> 9;
            state ^= state << 8;
            let caller = if iteration & 1 == 0 {
                attacker_a
            } else {
                attacker_b
            };
            let raw_handle = match iteration {
                0 => 0,
                1 => parent.get(),
                2 => child.get(),
                3 => u32::MAX,
                _ => state as u32,
            };
            let handle = CapabilityHandle::from_raw(raw_handle)
                .unwrap_or(CapabilityHandle::from_raw(1).unwrap());
            assert_eq!(
                kernel.dispatch(
                    SyscallContext::from_kernel_current_task(caller),
                    Syscall::DeleteCapability { handle },
                ),
                Err(KernelError::PermissionDenied),
                "iteration={iteration} caller={} raw_handle={raw_handle}",
                caller.get()
            );
            denied += 1;
        }
        assert_eq!(denied, 200);

        // Prove the attack sequence did not mutate the lineage. Root can
        // delete the parent, and the existing child is reclaimed with it.
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::DeleteCapability { handle: parent },),
            Ok(KernelReply::CapabilityRevoked(parent))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: child,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::CapabilityNotFound)
        );
        let denied_delete_audits = kernel
            .audit_records()
            .filter(|record| {
                record.operation == Operation::DeleteCapability
                    && record.outcome == Outcome::Denied
                    && (record.actor_task == Some(attacker_a)
                        || record.actor_task == Some(attacker_b))
            })
            .count();
        assert_eq!(denied_delete_audits, 200);
    }

    #[test]
    fn capability_audit_events_cover_success_and_denied_reason_paths() {
        let mut kernel = Kernel::boot();
        let attacker_a = create_running_skill(&mut kernel);
        let attacker_b = create_running_skill(&mut kernel);
        let issue = |kernel: &mut Kernel, owner: TaskId, uses: u32, expiry: Option<u64>| {
            match dispatch_root(
                kernel,
                Syscall::IssueCapabilityWithLifetime {
                    task_id: owner,
                    namespace: NamespaceId::from_raw(1).unwrap(),
                    resource: 0xA11D17,
                    rights: CapabilityRights::READ,
                    remaining_uses: uses,
                    expires_at_step: expiry,
                    parent: None,
                },
            )
            .unwrap()
            {
                KernelReply::CapabilityIssued(handle) => handle,
                other => panic!("unexpected issue reply: {other:?}"),
            }
        };

        let parent = issue(&mut kernel, attacker_a, u32::MAX, None);
        let child = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(attacker_a),
                Syscall::DelegateCapability {
                    target_task: attacker_b,
                    parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
            )
            .unwrap()
        {
            KernelReply::CapabilityDelegated(handle) => handle,
            other => panic!("unexpected delegate reply: {other:?}"),
        };
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: child,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(child))
        );

        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::DeleteCapability { handle: parent },
            ),
            Err(KernelError::PermissionDenied)
        );

        let one_shot = issue(&mut kernel, attacker_b, 1, None);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: one_shot,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(one_shot))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: one_shot,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );

        let expired = issue(&mut kernel, attacker_b, u32::MAX, Some(0));
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: expired,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );

        let revoked_parent = issue(&mut kernel, attacker_a, u32::MAX, None);
        let revoked_child = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(attacker_a),
                Syscall::DelegateCapability {
                    target_task: attacker_b,
                    parent: revoked_parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
            )
            .unwrap()
        {
            KernelReply::CapabilityDelegated(handle) => handle,
            other => panic!("unexpected revoked-child reply: {other:?}"),
        };
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::RevokeCapability {
                    handle: revoked_parent,
                },
            ),
            Ok(KernelReply::CapabilityRevoked(revoked_parent))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: revoked_child,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );

        let deleted = issue(&mut kernel, attacker_b, u32::MAX, None);
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::DeleteCapability { handle: deleted }),
            Ok(KernelReply::CapabilityRevoked(deleted))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker_b),
                Syscall::ConsumeCapability {
                    handle: deleted,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::CapabilityNotFound)
        );

        let events: std::vec::Vec<_> = kernel.audit_records().collect();
        assert!(
            events
                .windows(2)
                .all(|window| window[0].sequence < window[1].sequence)
        );
        let has = |operation, actor, outcome, reason, capability| {
            events.iter().any(|event| {
                event.operation == operation
                    && event.actor_task == Some(actor)
                    && event.target_capability == Some(capability)
                    && event.outcome == outcome
                    && event.reason == reason
                    && event.sequence > 0
            })
        };
        assert!(has(
            Operation::IssueCapability,
            ROOT_TASK_ID,
            Outcome::Success,
            None,
            parent
        ));
        assert!(has(
            Operation::DelegateCapability,
            attacker_a,
            Outcome::Success,
            None,
            child
        ));
        assert!(has(
            Operation::ConsumeCapability,
            attacker_b,
            Outcome::Success,
            None,
            child
        ));
        assert!(has(
            Operation::DeleteCapability,
            attacker_b,
            Outcome::Denied,
            Some(AuditReason::NoAuthority),
            parent
        ));
        assert!(has(
            Operation::ConsumeCapability,
            attacker_b,
            Outcome::Denied,
            Some(AuditReason::CapabilityExhausted),
            one_shot
        ));
        assert!(has(
            Operation::ConsumeCapability,
            attacker_b,
            Outcome::Denied,
            Some(AuditReason::CapabilityExpired),
            expired
        ));
        assert!(has(
            Operation::RevokeCapability,
            ROOT_TASK_ID,
            Outcome::Success,
            None,
            revoked_parent
        ));
        assert!(has(
            Operation::ConsumeCapability,
            attacker_b,
            Outcome::Denied,
            Some(AuditReason::CapabilityRevoked),
            revoked_child
        ));
        assert!(has(
            Operation::DeleteCapability,
            ROOT_TASK_ID,
            Outcome::Success,
            None,
            deleted
        ));
        assert!(has(
            Operation::ConsumeCapability,
            attacker_b,
            Outcome::NotFound,
            Some(AuditReason::CapabilityDeleted),
            deleted
        ));
    }

    #[test]
    fn delegate_consume_audit_reason_matrix_is_fail_closed_and_side_effect_free() {
        let mut kernel = Kernel::boot();
        let task_a = create_running_skill(&mut kernel);
        let task_b = create_running_skill(&mut kernel);
        let issue = |kernel: &mut Kernel, owner: TaskId, uses: u32, expiry: Option<u64>| {
            match dispatch_root(
                kernel,
                Syscall::IssueCapabilityWithLifetime {
                    task_id: owner,
                    namespace: NamespaceId::from_raw(1).unwrap(),
                    resource: 0xD3E6_A7E,
                    rights: CapabilityRights::READ,
                    remaining_uses: uses,
                    expires_at_step: expiry,
                    parent: None,
                },
            )
            .unwrap()
            {
                KernelReply::CapabilityIssued(handle) => handle,
                other => panic!("unexpected issue reply: {other:?}"),
            }
        };
        let audit = |kernel: &Kernel| kernel.audit_records().last().unwrap();
        let assert_delegate_denied =
            |kernel: &mut Kernel, caller: TaskId, parent: CapabilityHandle, reason: AuditReason| {
                let before_parent = kernel.agent_contract.capability_record(parent);
                let before_audits = kernel.audit_count();
                let before_sequence = audit(kernel).sequence;
                assert_eq!(
                    kernel.dispatch(
                        SyscallContext::from_kernel_current_task(caller),
                        Syscall::DelegateCapability {
                            target_task: task_b,
                            parent,
                            rights: CapabilityRights::READ,
                            remaining_uses: u32::MAX,
                        },
                    ),
                    if reason == AuditReason::CapabilityDeleted
                        || reason == AuditReason::InvalidCapability
                    {
                        Err(KernelError::CapabilityNotFound)
                    } else {
                        Err(KernelError::PermissionDenied)
                    }
                );
                assert_eq!(kernel.audit_count(), before_audits + 1);
                assert_eq!(
                    kernel.agent_contract.capability_record(parent),
                    before_parent
                );
                let event = audit(kernel);
                assert_eq!(event.sequence, before_sequence + 1);
                assert_eq!(event.actor_task, Some(caller));
                assert_eq!(event.target_capability, Some(parent));
                assert_eq!(event.operation, Operation::DelegateCapability);
                assert_eq!(
                    event.outcome,
                    if reason == AuditReason::CapabilityDeleted
                        || reason == AuditReason::InvalidCapability
                    {
                        Outcome::NotFound
                    } else {
                        Outcome::Denied
                    }
                );
                assert_eq!(event.reason, Some(reason));
            };
        let assert_consume_denied =
            |kernel: &mut Kernel, caller: TaskId, handle: CapabilityHandle, reason: AuditReason| {
                let before_record = kernel.agent_contract.capability_record(handle);
                let before_budget = kernel
                    .task_slot(caller)
                    .map(|slot| kernel.agent_contract.budget_for(slot));
                let before_audits = kernel.audit_count();
                let before_sequence = audit(kernel).sequence;
                assert_eq!(
                    kernel.dispatch(
                        SyscallContext::from_kernel_current_task(caller),
                        Syscall::ConsumeCapability {
                            handle,
                            required: CapabilityRights::READ,
                            io_bytes: 1,
                        },
                    ),
                    if reason == AuditReason::CapabilityDeleted
                        || reason == AuditReason::InvalidCapability
                    {
                        Err(KernelError::CapabilityNotFound)
                    } else if reason == AuditReason::BudgetExceeded {
                        Err(KernelError::BudgetExceeded)
                    } else {
                        Err(KernelError::PermissionDenied)
                    }
                );
                assert_eq!(kernel.audit_count(), before_audits + 1);
                assert_eq!(
                    kernel.agent_contract.capability_record(handle),
                    before_record
                );
                assert_eq!(
                    kernel
                        .task_slot(caller)
                        .map(|slot| kernel.agent_contract.budget_for(slot)),
                    before_budget
                );
                let event = audit(kernel);
                assert_eq!(event.sequence, before_sequence + 1);
                assert_eq!(event.actor_task, Some(caller));
                assert_eq!(event.target_capability, Some(handle));
                assert_eq!(event.operation, Operation::ConsumeCapability);
                assert_eq!(
                    event.outcome,
                    if reason == AuditReason::CapabilityDeleted
                        || reason == AuditReason::InvalidCapability
                    {
                        Outcome::NotFound
                    } else if reason == AuditReason::BudgetExceeded {
                        Outcome::InvalidState
                    } else {
                        Outcome::Denied
                    }
                );
                assert_eq!(event.reason, Some(reason));
            };

        let delegate_parent = issue(&mut kernel, task_a, u32::MAX, None);
        let before_parent = kernel.agent_contract.capability_record(delegate_parent);
        let before_audits = kernel.audit_count();
        let delegated = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent: delegate_parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
            )
            .unwrap()
        {
            KernelReply::CapabilityDelegated(handle) => handle,
            other => panic!("unexpected delegate reply: {other:?}"),
        };
        assert_eq!(kernel.audit_count(), before_audits + 1);
        assert_eq!(
            kernel.agent_contract.capability_record(delegate_parent),
            before_parent
        );
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(delegated)
                .unwrap()
                .parent,
            Some(delegate_parent)
        );
        assert_eq!(audit(&kernel).actor_task, Some(task_a));
        assert_eq!(audit(&kernel).target_capability, Some(delegated));
        assert_eq!(audit(&kernel).operation, Operation::DelegateCapability);
        assert_eq!(audit(&kernel).outcome, Outcome::Success);
        assert_eq!(audit(&kernel).reason, None);

        let non_holder = issue(&mut kernel, task_a, u32::MAX, None);
        assert_delegate_denied(&mut kernel, task_b, non_holder, AuditReason::NoAuthority);
        let revoked_delegate = issue(&mut kernel, task_a, u32::MAX, None);
        dispatch_root(
            &mut kernel,
            Syscall::RevokeCapability {
                handle: revoked_delegate,
            },
        )
        .unwrap();
        assert_delegate_denied(
            &mut kernel,
            task_a,
            revoked_delegate,
            AuditReason::CapabilityRevoked,
        );
        let expired_delegate = issue(&mut kernel, task_a, u32::MAX, Some(0));
        assert_delegate_denied(
            &mut kernel,
            task_a,
            expired_delegate,
            AuditReason::CapabilityExpired,
        );
        let exhausted_delegate = issue(&mut kernel, task_a, 1, None);
        let _ = kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent: exhausted_delegate,
                    rights: CapabilityRights::READ,
                    remaining_uses: 1,
                },
            )
            .unwrap();
        assert_delegate_denied(
            &mut kernel,
            task_a,
            exhausted_delegate,
            AuditReason::CapabilityExhausted,
        );
        let deleted_delegate = issue(&mut kernel, task_a, u32::MAX, None);
        dispatch_root(
            &mut kernel,
            Syscall::DeleteCapability {
                handle: deleted_delegate,
            },
        )
        .unwrap();
        assert_delegate_denied(
            &mut kernel,
            task_a,
            deleted_delegate,
            AuditReason::CapabilityDeleted,
        );
        let invalid_handle = CapabilityHandle::from_raw(0xDEAD_BEEF).unwrap();
        assert_delegate_denied(
            &mut kernel,
            task_a,
            invalid_handle,
            AuditReason::InvalidCapability,
        );

        let consume_success = issue(&mut kernel, task_b, u32::MAX, None);
        let before_success_budget = kernel
            .task_slot(task_b)
            .map(|slot| kernel.agent_contract.budget_for(slot));
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_b),
                Syscall::ConsumeCapability {
                    handle: consume_success,
                    required: CapabilityRights::READ,
                    io_bytes: 1,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(consume_success))
        );
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(consume_success)
                .unwrap()
                .remaining_uses,
            u32::MAX
        );
        assert_eq!(
            kernel
                .task_slot(task_b)
                .map(|slot| kernel.agent_contract.budget_for(slot).steps_used),
            before_success_budget.map(|budget| budget.steps_used + 1)
        );
        assert_eq!(audit(&kernel).actor_task, Some(task_b));
        assert_eq!(audit(&kernel).target_capability, Some(consume_success));
        assert_eq!(audit(&kernel).operation, Operation::ConsumeCapability);
        assert_eq!(audit(&kernel).outcome, Outcome::Success);
        assert_eq!(audit(&kernel).reason, None);

        let consume_non_holder = issue(&mut kernel, task_a, u32::MAX, None);
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_non_holder,
            AuditReason::NoAuthority,
        );
        let consume_revoked = issue(&mut kernel, task_b, u32::MAX, None);
        dispatch_root(
            &mut kernel,
            Syscall::RevokeCapability {
                handle: consume_revoked,
            },
        )
        .unwrap();
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_revoked,
            AuditReason::CapabilityRevoked,
        );
        let consume_expired = issue(&mut kernel, task_b, u32::MAX, Some(0));
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_expired,
            AuditReason::CapabilityExpired,
        );
        let consume_exhausted = issue(&mut kernel, task_b, 1, None);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_b),
                Syscall::ConsumeCapability {
                    handle: consume_exhausted,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(consume_exhausted))
        );
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_exhausted,
            AuditReason::CapabilityExhausted,
        );
        let consume_deleted = issue(&mut kernel, task_b, u32::MAX, None);
        dispatch_root(
            &mut kernel,
            Syscall::DeleteCapability {
                handle: consume_deleted,
            },
        )
        .unwrap();
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_deleted,
            AuditReason::CapabilityDeleted,
        );
        assert_consume_denied(
            &mut kernel,
            task_b,
            invalid_handle,
            AuditReason::InvalidCapability,
        );
        let consume_budget = issue(&mut kernel, task_b, u32::MAX, None);
        dispatch_root(
            &mut kernel,
            Syscall::SetBudget {
                task_id: task_b,
                step_limit: 0,
                io_limit: 0,
            },
        )
        .unwrap();
        assert_consume_denied(
            &mut kernel,
            task_b,
            consume_budget,
            AuditReason::BudgetExceeded,
        );

        let events: std::vec::Vec<_> = kernel.audit_records().collect();
        assert!(
            events
                .windows(2)
                .all(|window| window[0].sequence + 1 == window[1].sequence)
        );
        assert!(events.iter().all(|event| {
            (event.operation == Operation::DelegateCapability)
                == (event.target_capability.is_some()
                    && events.iter().any(|candidate| {
                        candidate.sequence == event.sequence
                            && candidate.operation == Operation::DelegateCapability
                    }))
                || event.operation != Operation::DelegateCapability
        }));
    }

    #[test]
    fn root_cannot_be_terminated_and_failed_operations_do_not_partially_mutate() {
        let mut kernel = Kernel::boot();
        let before_count = kernel.task_count();
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::TerminateTask {
                    task_id: ROOT_TASK_ID,
                    exit_code: -1,
                }
            ),
            Err(KernelError::RootProtected)
        );
        assert_eq!(kernel.task_count(), before_count);
        assert_eq!(
            kernel.task_record(ROOT_TASK_ID).unwrap().state,
            TaskState::Running
        );

        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::StartTask {
                    task_id: TaskId(999)
                }
            ),
            Err(KernelError::TaskNotFound)
        );
        assert_eq!(kernel.task_count(), before_count);
        let last = kernel.audit_records().last().unwrap();
        assert_eq!(last.operation, Operation::StartTask);
        assert_eq!(last.target_task, Some(TaskId(999)));
        assert_eq!(last.outcome, Outcome::NotFound);
    }

    #[test]
    fn caller_identity_is_derived_from_kernel_task_state_not_syscall_payload() {
        let mut kernel = Kernel::boot();
        let skill = create_running_skill(&mut kernel);
        let skill_principal = kernel.task_record(skill).unwrap().principal_id;
        let skill_context = SyscallContext::from_kernel_current_task(skill);
        kernel
            .dispatch(skill_context, Syscall::InspectTask { task_id: skill })
            .unwrap();
        let last = kernel.audit_records().last().unwrap();
        assert_eq!(last.actor_task, Some(skill));
        assert_eq!(last.actor_principal, Some(skill_principal));
        assert_eq!(
            (last.actor_job_id, last.actor_run_id, last.actor_session_id),
            (101, 202, 303)
        );
        assert_eq!(last.target_task, Some(skill));
        assert_eq!(last.operation, Operation::InspectTask);
    }

    #[test]
    fn task_fault_is_contained_to_the_faulting_task() {
        let mut kernel = Kernel::boot();
        let skill = create_running_skill(&mut kernel);
        let skill_principal = kernel.task_record(skill).unwrap().principal_id;
        let before_root = kernel.task_record(ROOT_TASK_ID).unwrap();
        let context = SyscallContext::from_kernel_current_task(skill);
        assert_eq!(
            kernel.dispatch(context, Syscall::FaultSelf { fault_code: 71 }),
            Ok(KernelReply::TaskFaulted(skill))
        );
        assert_eq!(kernel.task_record(skill).unwrap().state, TaskState::Faulted);
        assert_eq!(kernel.task_record(skill).unwrap().exit_code, Some(71));
        assert_eq!(kernel.task_record(ROOT_TASK_ID), Some(before_root));
        let last = kernel.audit_records().last().unwrap();
        assert_eq!(last.actor_principal, Some(skill_principal));
        assert_eq!(last.outcome, Outcome::Success);
    }

    #[test]
    fn root_reaps_faulted_task_after_fault_clears_its_mailbox() {
        let mut kernel = Kernel::boot();
        let skill = create_running_skill(&mut kernel);
        let skill_principal = kernel.task_record(skill).unwrap().principal_id;
        let skill_context = SyscallContext::from_kernel_current_task(skill);
        let root_before = kernel.task_record(ROOT_TASK_ID).unwrap();

        assert_eq!(
            kernel.dispatch(
                skill_context,
                Syscall::SendMessage {
                    target_task: skill,
                    payload: 0xfeed_face,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient: skill,
                sequence: 1,
            })
        );
        assert_eq!(kernel.pending_message_count(skill), Some(1));
        assert_eq!(
            kernel.dispatch(
                skill_context,
                Syscall::FaultSelf {
                    fault_code: 0x0e0004
                }
            ),
            Ok(KernelReply::TaskFaulted(skill))
        );
        assert_eq!(kernel.task_record(skill).unwrap().state, TaskState::Faulted);
        assert_eq!(kernel.task_record(skill).unwrap().exit_code, Some(0x0e0004));
        assert_eq!(kernel.pending_message_count(skill), Some(0));
        assert!(
            kernel.mailboxes[kernel.task_slot(skill).unwrap()]
                .messages
                .iter()
                .all(Option::is_none)
        );

        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: skill }),
            Ok(KernelReply::TaskReaped(skill))
        );
        assert_eq!(kernel.task_record(skill), None);
        assert_eq!(kernel.principal_record(skill_principal), None);
        assert_eq!(kernel.pending_message_count(skill), None);
        assert_eq!(kernel.task_record(ROOT_TASK_ID), Some(root_before));
        let reaped = kernel.audit_records().last().unwrap();
        assert_eq!(reaped.actor_task, Some(ROOT_TASK_ID));
        assert_eq!(reaped.target_task, Some(skill));
        assert_eq!(reaped.operation, Operation::ReapTask);
        assert_eq!(reaped.outcome, Outcome::Success);
    }

    #[test]
    fn untrusted_task_can_yield_only_its_own_running_state() {
        let mut kernel = Kernel::boot();
        let skill = create_running_skill(&mut kernel);
        let context = SyscallContext::from_kernel_current_task(skill);

        assert_eq!(
            kernel.dispatch(context, Syscall::YieldSelf),
            Ok(KernelReply::TaskYielded(skill))
        );
        assert_eq!(kernel.task_record(skill).unwrap().state, TaskState::Ready);
        let last = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(last.actor_task, Some(skill));
        assert_eq!(last.operation, Operation::YieldSelf);
        assert_eq!(last.outcome, Outcome::Success);

        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(ROOT_TASK_ID),
                Syscall::YieldSelf
            ),
            Err(KernelError::RootProtected)
        );
        assert_eq!(
            kernel.task_record(ROOT_TASK_ID).unwrap().state,
            TaskState::Running
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn hardware_timer_preemption_is_atomic_and_does_not_consume_syscall_audit() {
        let mut kernel = Kernel::boot();
        let current = create_running_skill(&mut kernel);
        let next = match dispatch_root(
            &mut kernel,
            Syscall::CreateTask {
                class: TaskClass::UntrustedSkill,
                job_id: 404,
                run_id: 1,
                session_id: 1,
            },
        )
        .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        let audit_before = kernel.audit_count();

        unsafe { kernel.timer_preempt(current.get(), next.get()) }.unwrap();
        assert_eq!(kernel.task_record(current).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.task_record(next).unwrap().state, TaskState::Running);
        assert_eq!(kernel.timer_preemptions(), 1);
        assert_eq!(kernel.audit_count(), audit_before);

        unsafe { kernel.timer_preempt(next.get(), current.get()) }.unwrap();
        assert_eq!(
            kernel.task_record(current).unwrap().state,
            TaskState::Running
        );
        assert_eq!(kernel.task_record(next).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.timer_preemptions(), 2);
        assert_eq!(kernel.audit_count(), audit_before);
    }

    #[test]
    #[allow(unsafe_code)]
    fn invalid_hardware_timer_preemption_leaves_task_states_unchanged() {
        let mut kernel = Kernel::boot();
        let running = create_running_skill(&mut kernel);
        let ready = match dispatch_root(
            &mut kernel,
            Syscall::CreateTask {
                class: TaskClass::UntrustedSkill,
                job_id: 505,
                run_id: 1,
                session_id: 1,
            },
        )
        .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        let audit_before = kernel.audit_count();

        assert_eq!(
            unsafe { kernel.timer_preempt(ready.get(), running.get()) },
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(
            kernel.task_record(running).unwrap().state,
            TaskState::Running
        );
        assert_eq!(kernel.task_record(ready).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.timer_preemptions(), 0);
        assert_eq!(kernel.audit_count(), audit_before);
    }

    #[test]
    fn task_table_exhaustion_is_audited_and_leaves_state_unchanged() {
        let mut kernel = Kernel::boot();
        for ordinal in 1..MAX_TASKS {
            dispatch_root(
                &mut kernel,
                Syscall::CreateTask {
                    class: TaskClass::Agent,
                    job_id: ordinal as u64,
                    run_id: 1,
                    session_id: 1,
                },
            )
            .unwrap();
        }
        assert_eq!(kernel.task_count(), MAX_TASKS);
        let audit_count = kernel.audit_records().count();
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::CreateTask {
                    class: TaskClass::Agent,
                    job_id: 999,
                    run_id: 999,
                    session_id: 999,
                }
            ),
            Err(KernelError::TaskTableFull)
        );
        assert_eq!(kernel.task_count(), MAX_TASKS);
        assert_eq!(kernel.audit_records().count(), audit_count + 1);
        assert_eq!(
            kernel.audit_records().last().unwrap().outcome,
            Outcome::CapacityExceeded
        );
    }

    #[test]
    fn delete_capability_audit_exhaustion_fuzz_transitions_to_audit_full() {
        let mut kernel = Kernel::boot();
        let attacker = create_running_skill(&mut kernel);
        let mut state = 0xA0D1_0000_0000_2026u64;
        let mut permission_denied = 0usize;
        let mut transition_iteration = None;

        for iteration in 0..=MAX_AUDIT_RECORDS {
            state ^= state << 7;
            state ^= state >> 9;
            state ^= state << 8;
            let raw_handle = match iteration {
                0 => 0,
                1 => u32::MAX,
                _ => state as u32,
            };
            let handle = CapabilityHandle::from_raw(raw_handle)
                .unwrap_or(CapabilityHandle::from_raw(1).unwrap());
            match kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker),
                Syscall::DeleteCapability { handle },
            ) {
                Err(KernelError::PermissionDenied) => permission_denied += 1,
                Err(KernelError::AuditFull) => {
                    transition_iteration = Some(iteration);
                    break;
                }
                other => panic!(
                    "unexpected result at iteration={iteration} raw_handle={raw_handle}: {other:?}"
                ),
            }
        }

        assert!(permission_denied > 0);
        assert_eq!(transition_iteration, Some(MAX_AUDIT_RECORDS - 3));
        assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS);
        assert!(kernel.audit_is_sealed());
        let sealed_audit_count = kernel.audit_count();
        let replay_handle = CapabilityHandle::from_raw(1).unwrap();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(attacker),
                Syscall::DeleteCapability {
                    handle: replay_handle,
                },
            ),
            Err(KernelError::AuditFull)
        );
        assert_eq!(kernel.audit_count(), sealed_audit_count);
    }

    #[test]
    fn audit_capacity_exhaustion_fails_closed_before_state_change() {
        let mut kernel = Kernel::boot();
        for _ in 0..(MAX_AUDIT_RECORDS - 1) {
            dispatch_root(
                &mut kernel,
                Syscall::InspectTask {
                    task_id: ROOT_TASK_ID,
                },
            )
            .unwrap();
        }
        assert_eq!(kernel.audit_records().count(), MAX_AUDIT_RECORDS);
        let task_count = kernel.task_count();
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::CreateTask {
                    class: TaskClass::Agent,
                    job_id: 1,
                    run_id: 1,
                    session_id: 1,
                }
            ),
            Err(KernelError::AuditFull)
        );
        assert_eq!(kernel.task_count(), task_count);
        assert_eq!(kernel.audit_records().count(), MAX_AUDIT_RECORDS);
        assert!(kernel.audit_is_sealed());
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::InspectTask {
                    task_id: ROOT_TASK_ID
                }
            ),
            Err(KernelError::AuditFull)
        );
    }

    #[test]
    fn audit_full_is_atomic_for_capability_success_and_denial_candidates() {
        for operation_kind in 0..4 {
            let mut kernel = Kernel::boot();
            let task_a = create_running_skill(&mut kernel);
            let task_b = create_running_skill(&mut kernel);
            let parent = kernel
                .agent_contract
                .issue_capability(
                    task_a,
                    NamespaceId::from_raw(1).unwrap(),
                    0xA0D1_F00D,
                    CapabilityRights::READ,
                )
                .unwrap();

            // Independent capacity model: one dispatch consumes one slot until
            // the fixed 256-record ledger is full; full calls consume none.
            while kernel.audit_count() < MAX_AUDIT_RECORDS - 1 {
                dispatch_root(&mut kernel, Syscall::QueryContract).unwrap();
            }
            assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS - 1);
            assert!(kernel.audit_integrity_check());

            let final_call = match operation_kind {
                0 => Syscall::ConsumeCapability {
                    handle: parent,
                    required: CapabilityRights::READ,
                    io_bytes: 1,
                },
                1 => Syscall::DelegateCapability {
                    target_task: task_b,
                    parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
                2 => Syscall::RevokeCapability { handle: parent },
                3 => Syscall::DeleteCapability { handle: parent },
                _ => unreachable!(),
            };
            let final_actor = if operation_kind < 2 {
                task_a
            } else {
                ROOT_TASK_ID
            };
            let final_result = kernel.dispatch(
                SyscallContext::from_kernel_current_task(final_actor),
                final_call,
            );
            assert!(matches!(
                (operation_kind, final_result),
                (0, Ok(KernelReply::CapabilityConsumed(_)))
                    | (1, Ok(KernelReply::CapabilityDelegated(_)))
                    | (2, Ok(KernelReply::CapabilityRevoked(_)))
                    | (3, Ok(KernelReply::CapabilityRevoked(_)))
            ));
            assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS);
            assert!(kernel.audit_integrity_check());
            assert_eq!(
                kernel.audit_record(MAX_AUDIT_RECORDS - 1).unwrap().sequence,
                (MAX_AUDIT_RECORDS - 1) as u64
            );

            let attempts = [
                (
                    task_a,
                    Syscall::ConsumeCapability {
                        handle: parent,
                        required: CapabilityRights::READ,
                        io_bytes: 1,
                    },
                ),
                (
                    task_b,
                    Syscall::ConsumeCapability {
                        handle: parent,
                        required: CapabilityRights::READ,
                        io_bytes: 1,
                    },
                ),
                (
                    task_a,
                    Syscall::DelegateCapability {
                        target_task: task_b,
                        parent,
                        rights: CapabilityRights::READ,
                        remaining_uses: u32::MAX,
                    },
                ),
                (ROOT_TASK_ID, Syscall::RevokeCapability { handle: parent }),
                (ROOT_TASK_ID, Syscall::DeleteCapability { handle: parent }),
                (
                    task_a,
                    Syscall::ConsumeCapability {
                        handle: CapabilityHandle::from_raw(0xFFFF_FFFE).unwrap(),
                        required: CapabilityRights::READ,
                        io_bytes: 1,
                    },
                ),
            ];
            for (actor, call) in attempts {
                let contract_before = kernel.agent_contract;
                let task_a_before = kernel.task_record(task_a);
                let task_b_before = kernel.task_record(task_b);
                let audit_before: std::vec::Vec<_> = kernel.audit_records().collect();
                let count_before = kernel.audit_count();
                let first_before = kernel.audit_record(0);
                let last_before = kernel.audit_record(count_before - 1);
                assert_eq!(
                    kernel.dispatch(SyscallContext::from_kernel_current_task(actor), call),
                    Err(KernelError::AuditFull)
                );
                assert_eq!(kernel.agent_contract, contract_before);
                assert_eq!(kernel.task_record(task_a), task_a_before);
                assert_eq!(kernel.task_record(task_b), task_b_before);
                assert_eq!(kernel.audit_count(), count_before);
                assert_eq!(
                    kernel.audit_records().collect::<std::vec::Vec<_>>(),
                    audit_before
                );
                assert_eq!(kernel.audit_record(0), first_before);
                assert_eq!(kernel.audit_record(count_before - 1), last_before);
                assert!(kernel.audit_is_sealed());
                assert!(kernel.audit_integrity_check());
            }
        }
    }

    #[test]
    fn revoke_use_linearization_matrix_is_serialized_and_fail_closed() {
        let mut kernel = Kernel::boot();
        let task_a = create_running_skill(&mut kernel);
        let task_b = create_running_skill(&mut kernel);
        let issue = |kernel: &mut Kernel, owner: TaskId, uses: u32| match dispatch_root(
            kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: owner,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xC0DE,
                rights: CapabilityRights::READ,
                remaining_uses: uses,
                expires_at_step: None,
                parent: None,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected issue reply: {other:?}"),
        };
        let last = |kernel: &Kernel| kernel.audit_records().last().unwrap();

        // revoke -> use: both use attempts linearize after revoke.
        let revoked_first = issue(&mut kernel, task_a, u32::MAX);
        dispatch_root(
            &mut kernel,
            Syscall::RevokeCapability {
                handle: revoked_first,
            },
        )
        .unwrap();
        let record_before = kernel.agent_contract.capability_record(revoked_first);
        let budget_before = kernel
            .task_slot(task_a)
            .map(|slot| kernel.agent_contract.budget_for(slot));
        for call in [
            Syscall::ConsumeCapability {
                handle: revoked_first,
                required: CapabilityRights::READ,
                io_bytes: 1,
            },
            Syscall::DelegateCapability {
                target_task: task_b,
                parent: revoked_first,
                rights: CapabilityRights::READ,
                remaining_uses: 1,
            },
        ] {
            assert_eq!(
                kernel.dispatch(SyscallContext::from_kernel_current_task(task_a), call),
                Err(KernelError::PermissionDenied)
            );
            assert_eq!(last(&kernel).reason, Some(AuditReason::CapabilityRevoked));
            assert_eq!(
                kernel.agent_contract.capability_record(revoked_first),
                record_before
            );
        }
        assert_eq!(
            kernel
                .task_slot(task_a)
                .map(|slot| kernel.agent_contract.budget_for(slot)),
            budget_before
        );

        // consume -> revoke: the first operation spends exactly once; revoke
        // then prevents the second use without restoring the spent use.
        let consume_first = issue(&mut kernel, task_a, 2);
        assert!(
            kernel
                .dispatch(
                    SyscallContext::from_kernel_current_task(task_a),
                    Syscall::ConsumeCapability {
                        handle: consume_first,
                        required: CapabilityRights::READ,
                        io_bytes: 2,
                    },
                )
                .is_ok()
        );
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(consume_first)
                .unwrap()
                .remaining_uses,
            1
        );
        dispatch_root(
            &mut kernel,
            Syscall::RevokeCapability {
                handle: consume_first,
            },
        )
        .unwrap();
        let budget_after_revoke = kernel
            .task_slot(task_a)
            .map(|slot| kernel.agent_contract.budget_for(slot));
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::ConsumeCapability {
                    handle: consume_first,
                    required: CapabilityRights::READ,
                    io_bytes: 2,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(last(&kernel).reason, Some(AuditReason::CapabilityRevoked));
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(consume_first)
                .unwrap()
                .remaining_uses,
            1
        );
        assert_eq!(
            kernel
                .task_slot(task_a)
                .map(|slot| kernel.agent_contract.budget_for(slot)),
            budget_after_revoke
        );

        // delegate -> revoke: parent revoke cascades to the child before use.
        let parent = issue(&mut kernel, task_a, 2);
        let child = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: 1,
                },
            )
            .unwrap()
        {
            KernelReply::CapabilityDelegated(handle) => handle,
            other => panic!("unexpected delegate reply: {other:?}"),
        };
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(parent)
                .unwrap()
                .remaining_uses,
            1
        );
        dispatch_root(&mut kernel, Syscall::RevokeCapability { handle: parent }).unwrap();
        let child_before = kernel.agent_contract.capability_record(child);
        assert!(child_before.unwrap().revoked);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_b),
                Syscall::ConsumeCapability {
                    handle: child,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(last(&kernel).reason, Some(AuditReason::CapabilityRevoked));
        assert_eq!(kernel.agent_contract.capability_record(child), child_before);

        // Two serialized contenders: one one-shot consume and one one-use
        // delegate produce one success and one exhausted denial each.
        let one_shot = issue(&mut kernel, task_a, 1);
        assert!(
            kernel
                .dispatch(
                    SyscallContext::from_kernel_current_task(task_a),
                    Syscall::ConsumeCapability {
                        handle: one_shot,
                        required: CapabilityRights::READ,
                        io_bytes: 0,
                    },
                )
                .is_ok()
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::ConsumeCapability {
                    handle: one_shot,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(last(&kernel).reason, Some(AuditReason::CapabilityExhausted));
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(one_shot)
                .unwrap()
                .remaining_uses,
            0
        );

        let delegate_once = issue(&mut kernel, task_a, 1);
        assert!(
            kernel
                .dispatch(
                    SyscallContext::from_kernel_current_task(task_a),
                    Syscall::DelegateCapability {
                        target_task: task_b,
                        parent: delegate_once,
                        rights: CapabilityRights::READ,
                        remaining_uses: 1,
                    },
                )
                .is_ok()
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent: delegate_once,
                    rights: CapabilityRights::READ,
                    remaining_uses: 1,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(last(&kernel).reason, Some(AuditReason::CapabilityExhausted));
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(delegate_once)
                .unwrap()
                .remaining_uses,
            0
        );

        // Revoke is terminal: the second call is a stable denied operation
        // with no capability state effect.
        let duplicate = issue(&mut kernel, task_a, u32::MAX);
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::RevokeCapability { handle: duplicate }),
            Ok(KernelReply::CapabilityRevoked(duplicate))
        );
        let snapshot = kernel.agent_contract.capability_record(duplicate);
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::RevokeCapability { handle: duplicate }),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(kernel.agent_contract.capability_record(duplicate), snapshot);
        assert_eq!(last(&kernel).operation, Operation::RevokeCapability);
        assert_eq!(last(&kernel).outcome, Outcome::Denied);

        let events: std::vec::Vec<_> = kernel.audit_records().collect();
        assert!(
            events
                .windows(2)
                .all(|window| window[0].sequence + 1 == window[1].sequence)
        );
    }

    fn create_running_task(
        kernel: &mut Kernel,
        class: TaskClass,
        job_id: u64,
        run_id: u64,
        session_id: u64,
    ) -> TaskId {
        let task_id = match dispatch_root(
            kernel,
            Syscall::CreateTask {
                class,
                job_id,
                run_id,
                session_id,
            },
        )
        .expect("root can create a task")
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        dispatch_root(kernel, Syscall::StartTask { task_id }).expect("root can start a task");
        task_id
    }

    #[test]
    fn sibling_tasks_exchange_scalar_messages_with_kernel_sender_provenance() {
        let mut kernel = Kernel::boot();
        let sender = create_running_skill(&mut kernel);
        let recipient = create_running_task(&mut kernel, TaskClass::Agent, 999, 202, 303);
        let payload = 0xfeed_cafe_d00d_1234;

        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: recipient,
                    payload,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient,
                sequence: 1,
            })
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(recipient),
                Syscall::ReceiveMessage,
            ),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 1,
                sender,
                payload,
            }))
        );

        let sent = kernel.audit_record(kernel.audit_count() - 2).unwrap();
        assert_eq!(sent.actor_task, Some(sender));
        assert_eq!(sent.target_task, Some(recipient));
        assert_eq!(sent.operation, Operation::SendMessage);
        assert_eq!(sent.outcome, Outcome::Success);
        assert_eq!((sent.actor_run_id, sent.actor_session_id), (202, 303));
        let received = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(received.actor_task, Some(recipient));
        assert_eq!(received.target_task, Some(sender));
        assert_eq!(received.operation, Operation::ReceiveMessage);
        assert_eq!(received.outcome, Outcome::Success);
    }

    #[test]
    fn timed_receive_wakes_at_deadline_and_reports_timeout() {
        let mut kernel = Kernel::boot();
        let receiver = create_running_skill(&mut kernel);
        let context = SyscallContext::from_kernel_current_task(receiver);
        let timed = Syscall::ReceiveMessageTimeout { timeout_ticks: 3 };
        assert_eq!(
            kernel.dispatch(context, timed),
            Ok(KernelReply::TaskBlocked(receiver))
        );
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.timer_tick(), 1);
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Ready
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: receiver }).unwrap();
        assert_eq!(
            kernel.dispatch(context, timed),
            Ok(KernelReply::MessageTimedOut(receiver))
        );
        let timeout = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(timeout.actor_task, Some(receiver));
        assert_eq!(timeout.operation, Operation::ReceiveMessage);
        assert_eq!(timeout.outcome, Outcome::TimedOut);
    }

    #[test]
    fn timed_receive_message_arriving_before_deadline_cancels_timeout() {
        let mut kernel = Kernel::boot();
        let receiver = create_running_task(&mut kernel, TaskClass::Agent, 1, 2, 3);
        let sender = create_running_task(&mut kernel, TaskClass::Agent, 1, 2, 3);
        let timed = Syscall::ReceiveMessageTimeout { timeout_ticks: 3 };
        assert_eq!(
            kernel.dispatch(SyscallContext::from_kernel_current_task(receiver), timed),
            Ok(KernelReply::TaskBlocked(receiver))
        );
        let payload = 0x9876;
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: receiver,
                    payload
                }
            ),
            Ok(KernelReply::MessageSent {
                recipient: receiver,
                sequence: 1
            })
        );
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Ready
        );
        for _ in 0..4 {
            kernel.timer_tick();
        }
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Ready
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: receiver }).unwrap();
        assert_eq!(
            kernel.dispatch(SyscallContext::from_kernel_current_task(receiver), timed),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 1,
                sender,
                payload
            }))
        );
    }

    #[test]
    fn timeout_preserves_a_message_arriving_after_deadline() {
        let mut kernel = Kernel::boot();
        let receiver = create_running_task(&mut kernel, TaskClass::Agent, 1, 2, 3);
        let sender = create_running_task(&mut kernel, TaskClass::Agent, 1, 2, 3);
        let context = SyscallContext::from_kernel_current_task(receiver);
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessageTimeout { timeout_ticks: 0 }),
            Ok(KernelReply::MessageTimedOut(receiver))
        );
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Running
        );
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessageTimeout { timeout_ticks: 1 }),
            Ok(KernelReply::TaskBlocked(receiver))
        );
        assert_eq!(kernel.timer_tick(), 1);
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Ready
        );
        let payload = 0xfeed;
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: receiver,
                    payload
                }
            ),
            Ok(KernelReply::MessageSent {
                recipient: receiver,
                sequence: 1
            })
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: receiver }).unwrap();
        assert_eq!(
            kernel.dispatch(
                context,
                Syscall::ReceiveMessageTimeout { timeout_ticks: 10 }
            ),
            Ok(KernelReply::MessageTimedOut(receiver))
        );
        assert_eq!(kernel.mailboxes[kernel.task_slot(receiver).unwrap()].len, 1);
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessage),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 1,
                sender,
                payload
            }))
        );
        let poll_payload = 0xcafe;
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: receiver,
                    payload: poll_payload
                }
            ),
            Ok(KernelReply::MessageSent {
                recipient: receiver,
                sequence: 2
            })
        );
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessageTimeout { timeout_ticks: 0 }),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 2,
                sender,
                payload: poll_payload
            }))
        );
    }

    #[test]
    fn timed_receive_deadline_overflow_is_atomic() {
        let mut kernel = Kernel::boot();
        let receiver = create_running_task(&mut kernel, TaskClass::Agent, 1, 2, 3);
        kernel.timer_ticks = u64::MAX - 1;
        let context = SyscallContext::from_kernel_current_task(receiver);
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessageTimeout { timeout_ticks: 2 }),
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Running
        );
        assert_eq!(
            kernel.receive_deadlines[kernel.task_slot(receiver).unwrap()],
            None
        );
    }

    #[test]
    fn empty_receive_blocks_then_authorized_send_wakes_with_exact_message() {
        let mut kernel = Kernel::boot();
        let sender = create_running_skill(&mut kernel);
        let recipient = create_running_task(&mut kernel, TaskClass::Agent, 808, 202, 303);
        let other_run = create_running_task(&mut kernel, TaskClass::Agent, 809, 999, 303);
        let sender_context = SyscallContext::from_kernel_current_task(sender);
        let other_run_context = SyscallContext::from_kernel_current_task(other_run);
        let recipient_context = SyscallContext::from_kernel_current_task(recipient);
        let payload = 0x0123_4567_89ab_cdef;

        assert_eq!(
            kernel.dispatch(recipient_context, Syscall::ReceiveMessage),
            Ok(KernelReply::TaskBlocked(recipient))
        );
        assert_eq!(
            kernel.task_record(recipient).unwrap().state,
            TaskState::Blocked
        );
        let blocked = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(blocked.actor_task, Some(recipient));
        assert_eq!(blocked.target_task, Some(recipient));
        assert_eq!(blocked.operation, Operation::ReceiveMessage);
        assert_eq!(blocked.outcome, Outcome::Blocked);

        assert_eq!(
            kernel.dispatch(
                other_run_context,
                Syscall::SendMessage {
                    target_task: recipient,
                    payload: 0,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.task_record(recipient).unwrap().state,
            TaskState::Blocked
        );
        let recipient_slot = kernel.task_slot(recipient).unwrap();
        assert_eq!(kernel.mailboxes[recipient_slot].len, 0);
        assert_eq!(
            kernel
                .audit_record(kernel.audit_count() - 1)
                .unwrap()
                .outcome,
            Outcome::Denied
        );

        assert_eq!(
            kernel.dispatch(
                sender_context,
                Syscall::SendMessage {
                    target_task: recipient,
                    payload,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient,
                sequence: 1,
            })
        );
        assert_eq!(
            kernel.task_record(recipient).unwrap().state,
            TaskState::Ready
        );
        let sent = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(sent.actor_task, Some(sender));
        assert_eq!(sent.target_task, Some(recipient));
        assert_eq!(sent.operation, Operation::SendMessage);
        assert_eq!(sent.outcome, Outcome::Success);

        assert_eq!(
            dispatch_root(&mut kernel, Syscall::StartTask { task_id: recipient }),
            Ok(KernelReply::TaskStarted(recipient))
        );
        assert_eq!(
            kernel.dispatch(recipient_context, Syscall::ReceiveMessage),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 1,
                sender,
                payload,
            }))
        );
        let received = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(received.actor_task, Some(recipient));
        assert_eq!(received.target_task, Some(sender));
        assert_eq!(received.operation, Operation::ReceiveMessage);
        assert_eq!(received.outcome, Outcome::Success);
    }

    #[test]
    fn root_can_terminate_a_blocked_task_and_terminal_state_clears_mailbox() {
        let mut kernel = Kernel::boot();
        let blocked = create_running_skill(&mut kernel);
        let context = SyscallContext::from_kernel_current_task(blocked);
        assert_eq!(
            kernel.dispatch(context, Syscall::ReceiveMessage),
            Ok(KernelReply::TaskBlocked(blocked))
        );

        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::TerminateTask {
                    task_id: blocked,
                    exit_code: 23,
                },
            ),
            Ok(KernelReply::TaskTerminated(blocked))
        );
        let task = kernel.task_record(blocked).unwrap();
        assert_eq!(task.state, TaskState::Terminated);
        assert_eq!(task.exit_code, Some(23));
        let slot = kernel.task_slot(blocked).unwrap();
        assert_eq!(kernel.mailboxes[slot].len, 0);
        assert!(kernel.mailboxes[slot].messages.iter().all(Option::is_none));
    }

    #[test]
    fn root_reaps_only_terminal_tasks_and_reuses_slots_without_reusing_identity() {
        let mut kernel = Kernel::boot();
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::ReapTask {
                    task_id: ROOT_TASK_ID
                }
            ),
            Err(KernelError::RootProtected)
        );
        let first = create_running_skill(&mut kernel);
        let first_slot = kernel.task_slot(first).unwrap();
        let first_context = SyscallContext::from_kernel_current_task(first);
        assert_eq!(
            kernel.dispatch(
                first_context,
                Syscall::SendMessage {
                    target_task: first,
                    payload: 0xfeed,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient: first,
                sequence: 1,
            })
        );
        assert_eq!(kernel.pending_message_count(first), Some(1));
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: first }),
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(kernel.task_record(first).unwrap().state, TaskState::Running);

        assert_eq!(
            kernel.dispatch(first_context, Syscall::ExitSelf { exit_code: 17 }),
            Ok(KernelReply::TaskExited(first))
        );
        assert_eq!(kernel.pending_message_count(first), Some(0));
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: first }),
            Ok(KernelReply::TaskReaped(first))
        );
        assert_eq!(kernel.task_record(first), None);
        assert_eq!(kernel.lookup_task_id(first.get()), None);
        assert_eq!(kernel.pending_message_count(first), None);

        let second = match dispatch_root(
            &mut kernel,
            Syscall::CreateTask {
                class: TaskClass::Agent,
                job_id: 808,
                run_id: 909,
                session_id: 1001,
            },
        )
        .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_ne!(first, second);
        assert_eq!(kernel.task_slot(second), Some(first_slot));
        assert_eq!(kernel.pending_message_count(second), Some(0));
        assert_eq!(
            kernel.task_record(second).unwrap().principal_id,
            PrincipalId(3)
        );
        let reaped = kernel
            .audit_records()
            .find(|record| {
                record.operation == Operation::ReapTask && record.outcome == Outcome::Success
            })
            .unwrap();
        assert_eq!(reaped.actor_task, Some(ROOT_TASK_ID));
        assert_eq!(reaped.target_task, Some(first));
        assert_eq!(reaped.outcome, Outcome::Success);
    }

    #[test]
    fn ipc_mailbox_is_fifo_bounded_and_blocks_when_empty() {
        let mut kernel = Kernel::boot();
        let sender = create_running_skill(&mut kernel);
        let recipient = create_running_skill(&mut kernel);
        let sender_context = SyscallContext::from_kernel_current_task(sender);
        let recipient_context = SyscallContext::from_kernel_current_task(recipient);

        for ordinal in 0..MAX_IPC_MESSAGES_PER_TASK {
            let payload = 0xcafe_0000 + ordinal as u64;
            assert_eq!(
                kernel.dispatch(
                    sender_context,
                    Syscall::SendMessage {
                        target_task: recipient,
                        payload,
                    },
                ),
                Ok(KernelReply::MessageSent {
                    recipient,
                    sequence: ordinal as u64 + 1,
                })
            );
        }
        assert_eq!(
            kernel.dispatch(
                sender_context,
                Syscall::SendMessage {
                    target_task: recipient,
                    payload: 0,
                },
            ),
            Err(KernelError::IpcQueueFull)
        );
        let full = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(full.target_task, Some(recipient));
        assert_eq!(full.operation, Operation::SendMessage);
        assert_eq!(full.outcome, Outcome::QueueFull);

        for ordinal in 0..MAX_IPC_MESSAGES_PER_TASK {
            assert_eq!(
                kernel.dispatch(recipient_context, Syscall::ReceiveMessage),
                Ok(KernelReply::MessageReceived(IpcMessage {
                    sequence: ordinal as u64 + 1,
                    sender,
                    payload: 0xcafe_0000 + ordinal as u64,
                }))
            );
        }
        assert_eq!(
            kernel.dispatch(recipient_context, Syscall::ReceiveMessage),
            Ok(KernelReply::TaskBlocked(recipient))
        );
        assert_eq!(
            kernel.task_record(recipient).unwrap().state,
            TaskState::Blocked
        );
        let empty = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(empty.operation, Operation::ReceiveMessage);
        assert_eq!(empty.outcome, Outcome::Blocked);

        assert_eq!(
            kernel.dispatch(
                sender_context,
                Syscall::SendMessage {
                    target_task: recipient,
                    payload: 0x55,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient,
                sequence: MAX_IPC_MESSAGES_PER_TASK as u64 + 1,
            })
        );
        assert_eq!(
            kernel.task_record(recipient).unwrap().state,
            TaskState::Ready
        );
    }

    #[test]
    fn ipc_rejects_other_runs_sessions_and_root_with_audited_denials() {
        let mut kernel = Kernel::boot();
        let sender = create_running_skill(&mut kernel);
        let other_session = create_running_task(&mut kernel, TaskClass::Agent, 101, 202, 404);
        let other_run = create_running_task(&mut kernel, TaskClass::Agent, 101, 999, 303);
        let sender_context = SyscallContext::from_kernel_current_task(sender);

        for target_task in [other_session, other_run] {
            assert_eq!(
                kernel.dispatch(
                    sender_context,
                    Syscall::SendMessage {
                        target_task,
                        payload: 7,
                    },
                ),
                Err(KernelError::PermissionDenied)
            );
            let denied = kernel.audit_record(kernel.audit_count() - 1).unwrap();
            assert_eq!(denied.actor_task, Some(sender));
            assert_eq!(denied.target_task, Some(target_task));
            assert_eq!(denied.operation, Operation::SendMessage);
            assert_eq!(denied.outcome, Outcome::Denied);
        }
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::SendMessage {
                    target_task: sender,
                    payload: 8,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReceiveMessage),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(sender_context, Syscall::ReceiveMessage),
            Ok(KernelReply::TaskBlocked(sender))
        );
        assert_eq!(
            kernel.task_record(sender).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(
            kernel
                .audit_record(kernel.audit_count() - 1)
                .unwrap()
                .outcome,
            Outcome::Blocked
        );
    }

    #[test]
    fn root_principal_parent_spawns_root_child_and_waits_for_exit() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let unrelated_parent = create_running_skill(&mut kernel);
        let parent_principal = kernel.task_record(parent).unwrap().principal_id;
        let parent_context = SyscallContext::from_kernel_current_task(parent);
        let child = match kernel
            .dispatch(
                parent_context,
                Syscall::SpawnChildTask {
                    job_id: 12,
                    run_id: 23,
                    session_id: 34,
                },
            )
            .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected child spawn reply: {other:?}"),
        };
        let child_record = kernel.task_record(child).unwrap();
        assert_eq!(child_record.parent_task, Some(parent));
        assert_eq!(child_record.class, TaskClass::SystemService);
        assert_eq!(child_record.principal_id, parent_principal);
        assert_eq!(child_record.state, TaskState::Ready);
        let child_principal = kernel.principal_record(child_record.principal_id).unwrap();
        assert_eq!(child_principal.kind, PrincipalKind::OsRoot);
        assert_eq!(child_principal.capabilities, Capabilities::ROOT);
        assert_eq!(
            kernel.dispatch(
                parent_context,
                Syscall::CreateTask {
                    class: TaskClass::UntrustedSkill,
                    job_id: 1,
                    run_id: 1,
                    session_id: 1,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(unrelated_parent),
                Syscall::WaitChild { task_id: child },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(parent_context, Syscall::WaitChild { task_id: child }),
            Ok(KernelReply::TaskBlocked(parent))
        );
        let wait_audit = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(wait_audit.actor_task, Some(parent));
        assert_eq!(wait_audit.target_task, Some(child));
        assert_eq!(wait_audit.operation, Operation::WaitChild);
        assert_eq!(wait_audit.outcome, Outcome::Blocked);
        assert_eq!(
            kernel.task_record(parent).unwrap().state,
            TaskState::Blocked
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::ExitSelf { exit_code: 23 },
            ),
            Ok(KernelReply::TaskExited(child))
        );
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert_eq!(
            kernel.dispatch(parent_context, Syscall::WaitChild { task_id: child }),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Exited,
                exit_code: Some(23),
                ..child_record
            }))
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: child }),
            Ok(KernelReply::TaskReaped(child))
        );
        assert!(kernel.task_record(child).is_none());
        assert_eq!(
            kernel.principal_record(parent_principal).unwrap().kind,
            PrincipalKind::OsRoot
        );
        assert_eq!(kernel.principal_count, 2);
        assert!(kernel.audit_records().any(|record| {
            record.operation == Operation::SpawnChildTask
                && record.actor_task == Some(parent)
                && record.target_task == Some(child)
                && record.outcome == Outcome::Success
        }));
    }

    #[test]
    fn root_service_spawns_scoped_agent_children_with_sibling_ipc_and_reaped_principals() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let parent_principal = kernel.task_record(parent).unwrap().principal_id;
        let spawn = |kernel: &mut Kernel| match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::SpawnAgentChildTask {
                    job_id: 901,
                    run_id: 77,
                    session_id: 88,
                },
            )
            .unwrap()
        {
            KernelReply::TaskCreated(id) => id,
            other => panic!("unexpected Agent child spawn reply: {other:?}"),
        };
        let receiver = spawn(&mut kernel);
        let sender = spawn(&mut kernel);
        let receiver_record = kernel.task_record(receiver).unwrap();
        let sender_record = kernel.task_record(sender).unwrap();
        assert_eq!(receiver_record.parent_task, Some(parent));
        assert_eq!(sender_record.parent_task, Some(parent));
        assert_eq!(receiver_record.class, TaskClass::Agent);
        assert_eq!(sender_record.class, TaskClass::Agent);
        assert_ne!(receiver_record.principal_id, parent_principal);
        assert_ne!(sender_record.principal_id, parent_principal);
        assert_ne!(receiver_record.principal_id, sender_record.principal_id);
        for record in [receiver_record, sender_record] {
            let principal = kernel.principal_record(record.principal_id).unwrap();
            assert_eq!(principal.parent, Some(parent_principal));
            assert_eq!(principal.kind, PrincipalKind::Agent);
            assert_eq!(principal.capabilities, Capabilities::NON_ROOT);
        }
        assert_eq!(kernel.principal_count, 3);
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::StartTask { task_id: receiver }),
            Ok(KernelReply::TaskStarted(receiver)),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(receiver),
                Syscall::ReceiveMessage,
            ),
            Ok(KernelReply::TaskBlocked(receiver)),
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::StartTask { task_id: sender }),
            Ok(KernelReply::TaskStarted(sender)),
        );
        let payload = 0x1122_3344_5566_7788;
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: receiver,
                    payload
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient: receiver,
                sequence: 1
            }),
        );
        assert_eq!(
            kernel.task_record(receiver).unwrap().state,
            TaskState::Ready
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::StartTask { task_id: receiver }),
            Ok(KernelReply::TaskStarted(receiver)),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(receiver),
                Syscall::ReceiveMessage,
            ),
            Ok(KernelReply::MessageReceived(IpcMessage {
                sequence: 1,
                sender,
                payload,
            })),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SpawnChildTask {
                    job_id: 1,
                    run_id: 1,
                    session_id: 1
                },
            ),
            Err(KernelError::PermissionDenied),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::ReapTask { task_id: receiver },
            ),
            Err(KernelError::PermissionDenied),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::ReapChild { task_id: receiver },
            ),
            Err(KernelError::PermissionDenied),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::ReapChild { task_id: receiver },
            ),
            Err(KernelError::InvalidTaskState),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(receiver),
                Syscall::ExitSelf { exit_code: 0 },
            ),
            Ok(KernelReply::TaskExited(receiver)),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::ExitSelf { exit_code: 0 },
            ),
            Ok(KernelReply::TaskExited(sender)),
        );
        let parent_principal_id = kernel.task_record(parent).unwrap().principal_id;
        let parent_principal_slot = kernel
            .principals
            .iter()
            .position(|principal| {
                principal.is_some_and(|principal| principal.id == parent_principal_id)
            })
            .unwrap();
        let mut parent_principal = kernel.principals[parent_principal_slot].unwrap();
        parent_principal.capabilities = Capabilities::NON_ROOT;
        kernel.principals[parent_principal_slot] = Some(parent_principal);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::ReapChild { task_id: receiver },
            ),
            Ok(KernelReply::TaskReaped(receiver))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::ReapChild { task_id: sender },
            ),
            Ok(KernelReply::TaskReaped(sender))
        );
        let scoped_reap = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(scoped_reap.actor_task, Some(parent));
        assert_eq!(scoped_reap.target_task, Some(sender));
        assert_eq!(scoped_reap.operation, Operation::ReapChild);
        assert_eq!(scoped_reap.outcome, Outcome::Success);
        assert_eq!(
            kernel.principal_count, 1,
            "per-child Agent principals are reclaimed"
        );
        assert_eq!(kernel.task_count(), 2);
        assert!(kernel.audit_records().any(|record| {
            record.operation == Operation::SpawnAgentChildTask
                && record.actor_task == Some(parent)
                && record.target_task == Some(receiver)
                && record.outcome == Outcome::Success
        }));
    }

    #[test]
    fn scoped_agent_children_share_ipc_across_jobs_but_not_runs_or_sessions() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let spawn = |kernel: &mut Kernel, job_id, run_id, session_id| match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::SpawnAgentChildTask {
                    job_id,
                    run_id,
                    session_id,
                },
            )
            .unwrap()
        {
            KernelReply::TaskCreated(task) => task,
            other => panic!("unexpected Agent spawn reply: {other:?}"),
        };
        let sender = spawn(&mut kernel, 1, 10, 20);
        let wrong_job = spawn(&mut kernel, 2, 10, 20);
        let wrong_run = spawn(&mut kernel, 1, 11, 20);
        let wrong_session = spawn(&mut kernel, 1, 10, 21);
        for task in [sender, wrong_job, wrong_run, wrong_session] {
            dispatch_root(&mut kernel, Syscall::StartTask { task_id: task }).unwrap();
        }
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: wrong_job,
                    payload: 0xabc
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient: wrong_job,
                sequence: 1
            }),
        );
        let job_scoped = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(job_scoped.outcome, Outcome::Success);
        assert_eq!(
            kernel.mailboxes[kernel.task_slot(wrong_job).unwrap()].len,
            1
        );
        for target in [wrong_run, wrong_session] {
            assert_eq!(
                kernel.dispatch(
                    SyscallContext::from_kernel_current_task(sender),
                    Syscall::SendMessage {
                        target_task: target,
                        payload: 0xabc
                    },
                ),
                Err(KernelError::PermissionDenied),
            );
            let denied = kernel.audit_record(kernel.audit_count() - 1).unwrap();
            assert_eq!(denied.actor_task, Some(sender));
            assert_eq!(denied.target_task, Some(target));
            assert_eq!(denied.operation, Operation::SendMessage);
            assert_eq!(denied.outcome, Outcome::Denied);
            let slot = kernel.task_slot(target).unwrap();
            assert_eq!(
                kernel.mailboxes[slot].len, 0,
                "denied IPC leaves no message"
            );
        }
        for task in [sender, wrong_job, wrong_run, wrong_session] {
            assert_eq!(
                kernel.dispatch(
                    SyscallContext::from_kernel_current_task(task),
                    Syscall::ExitSelf { exit_code: 0 },
                ),
                Ok(KernelReply::TaskExited(task)),
            );
            assert_eq!(
                dispatch_root(&mut kernel, Syscall::ReapTask { task_id: task }),
                Ok(KernelReply::TaskReaped(task)),
            );
        }
        assert_eq!(kernel.principal_count, 1);
        assert_eq!(kernel.task_count(), 2);
    }

    #[test]
    fn untrusted_parent_cannot_spawn_a_root_child_or_consume_a_task_slot() {
        let mut kernel = Kernel::boot();
        let parent = create_running_skill(&mut kernel);
        let before_count = kernel.task_count();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::SpawnChildTask {
                    job_id: 1,
                    run_id: 2,
                    session_id: 3,
                },
            ),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(kernel.task_count(), before_count);
        assert_eq!(
            kernel.task_record(parent).unwrap().principal_id,
            PrincipalId(2)
        );
        assert_eq!(
            kernel
                .audit_record(kernel.audit_count() - 1)
                .unwrap()
                .outcome,
            Outcome::Denied
        );
    }

    fn spawn_wait_child(kernel: &mut Kernel, parent: TaskId) -> TaskId {
        let reply = kernel.dispatch(
            SyscallContext::from_kernel_current_task(parent),
            Syscall::SpawnChildTask {
                job_id: 1,
                run_id: 2,
                session_id: 3,
            },
        );
        match reply {
            Ok(KernelReply::TaskCreated(child)) => child,
            other => panic!("unexpected spawn: {other:?}"),
        }
    }

    fn bounded_wait(task_id: TaskId, timeout_ticks: u64) -> Syscall {
        Syscall::WaitChildTimeout {
            task_id,
            timeout_ticks,
        }
    }

    #[test]
    fn bounded_wait_expires_once_without_touching_the_child_or_resetting_on_replay() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        let before = kernel.task_record(child).unwrap();
        kernel.timer_tick();
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 3)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        let audit_count = kernel.audit_count();
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(
            kernel.task_record(parent).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.timer_tick(), 1);
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(kernel.audit_count(), audit_count);
        assert_eq!(kernel.timer_wakeups(), 1);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 300)),
            Ok(KernelReply::ChildWaitTimedOut(child))
        );
        let event = kernel.audit_record(kernel.audit_count() - 1).unwrap();
        assert_eq!(event.operation, Operation::WaitChild);
        assert_eq!(event.actor_task, Some(parent));
        assert_eq!(event.target_task, Some(child));
        assert_eq!(event.outcome, Outcome::TimedOut);
        assert_eq!(kernel.task_record(child), Some(before));
        assert_eq!(
            kernel.dispatch(ctxt, Syscall::ReapChild { task_id: child }),
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 2)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(kernel.timer_tick(), 1);
    }

    #[test]
    fn bounded_wait_late_exit_preserves_status_for_a_fresh_wait() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 1)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        assert_eq!(kernel.timer_tick(), 1);
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::ExitSelf { exit_code: -110 },
            )
            .unwrap();
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 1)),
            Ok(KernelReply::ChildWaitTimedOut(child))
        );
        assert!(matches!(
            kernel.dispatch(ctxt, bounded_wait(child, 0)),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Exited,
                exit_code: Some(-110),
                ..
            }))
        ));
        assert_eq!(
            kernel.dispatch(ctxt, Syscall::ReapChild { task_id: child }),
            Ok(KernelReply::TaskReaped(child))
        );
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 0)),
            Err(KernelError::TaskNotFound)
        );
    }

    #[test]
    fn bounded_wait_child_exit_before_deadline_keeps_ready_waiter_schedulable() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let parent_context = SyscallContext::from_kernel_current_task(parent);
        assert_eq!(
            kernel.dispatch(parent_context, bounded_wait(child, 10)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::ExitSelf { exit_code: 42 },
            )
            .unwrap();
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        assert!(kernel.has_ready_timed_child_wait());

        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert!(matches!(
            kernel.dispatch(parent_context, bounded_wait(child, 10)),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Exited,
                exit_code: Some(42),
                ..
            }))
        ));
        assert!(!kernel.has_ready_timed_child_wait());
        assert_eq!(
            kernel.dispatch(parent_context, Syscall::ReapChild { task_id: child }),
            Ok(KernelReply::TaskReaped(child))
        );
    }

    #[test]
    fn bounded_wait_zero_poll_checks_parent_first_and_does_not_block() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let stranger = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        let poll = bounded_wait(child, 0);
        assert_eq!(
            dispatch_root(&mut kernel, poll),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(SyscallContext::from_kernel_current_task(stranger), poll),
            Err(KernelError::PermissionDenied)
        );
        assert_eq!(
            kernel.dispatch(ctxt, poll),
            Ok(KernelReply::ChildWaitTimedOut(child))
        );
        assert_eq!(
            kernel.task_record(parent).unwrap().state,
            TaskState::Running
        );
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: child,
                exit_code: 77,
            },
        )
        .unwrap();
        assert!(matches!(
            kernel.dispatch(ctxt, poll),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Terminated,
                exit_code: Some(77),
                ..
            }))
        ));
    }

    #[test]
    fn bounded_wait_overflow_is_atomic_but_terminal_child_wins() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        kernel.timer_ticks = u64::MAX - 1;
        let prior = kernel.task_record(parent);
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 2)),
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(kernel.task_record(parent), prior);
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: child,
                exit_code: 5,
            },
        )
        .unwrap();
        assert!(matches!(
            kernel.dispatch(ctxt, bounded_wait(child, 2)),
            Ok(KernelReply::Task(TaskRecord {
                exit_code: Some(5),
                ..
            }))
        ));
    }

    #[test]
    fn bounded_wait_ignores_ipc_and_other_exit_but_target_fault_cancels_deadline() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let other = spawn_wait_child(&mut kernel, parent);
        let sender = create_running_task(&mut kernel, TaskClass::Agent, 901, 902, 903);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 2)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        assert_eq!(kernel.timer_tick(), 0);
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: parent,
                    payload: 42,
                },
            )
            .unwrap();
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: other,
                exit_code: 8,
            },
        )
        .unwrap();
        assert_eq!(
            kernel.task_record(parent).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.pending_message_count(parent), Some(1));
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::FaultSelf { fault_code: 6 },
            )
            .unwrap();
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert!(matches!(
            kernel.dispatch(ctxt, bounded_wait(child, 2)),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Faulted,
                exit_code: Some(6),
                ..
            }))
        ));
        assert_eq!(kernel.timer_wakeups(), 0);
    }

    #[test]
    fn bounded_wait_timeout_does_not_apply_to_a_different_child_or_legacy_wait() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let first = spawn_wait_child(&mut kernel, parent);
        let second = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(first, 1)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        assert_eq!(kernel.timer_tick(), 1);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(second, 2)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: first,
                exit_code: 4,
            },
        )
        .unwrap();
        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(kernel.timer_tick(), 1);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert_eq!(
            kernel.dispatch(ctxt, Syscall::WaitChild { task_id: second }),
            Ok(KernelReply::TaskBlocked(parent))
        );
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: second,
                exit_code: 8,
            },
        )
        .unwrap();
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
    }

    #[test]
    fn bounded_wait_terminated_parent_cannot_wake_a_reused_slot() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let slot = kernel.task_slot(parent);
        let child = spawn_wait_child(&mut kernel, parent);
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                bounded_wait(child, 1),
            )
            .unwrap();
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: parent,
                exit_code: 9,
            },
        )
        .unwrap();
        dispatch_root(&mut kernel, Syscall::ReapTask { task_id: parent }).unwrap();
        let replacement = create_running_skill(&mut kernel);
        assert_eq!(kernel.task_slot(replacement), slot);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(replacement),
                Syscall::ReceiveMessage
            ),
            Ok(KernelReply::TaskBlocked(replacement))
        );
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(
            &mut kernel,
            Syscall::TerminateTask {
                task_id: child,
                exit_code: 5,
            },
        )
        .unwrap();
        assert_eq!(
            kernel.task_record(replacement).unwrap().state,
            TaskState::Blocked
        );
    }

    #[test]
    fn child_exit_before_deadline_beats_timeout_and_keeps_signed_status_distinct() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = spawn_wait_child(&mut kernel, parent);
        let ctxt = SyscallContext::from_kernel_current_task(parent);
        assert_eq!(
            kernel.dispatch(ctxt, bounded_wait(child, 3)),
            Ok(KernelReply::TaskBlocked(parent))
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::ExitSelf { exit_code: -110 },
            )
            .unwrap();
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        assert_eq!(kernel.timer_tick(), 0);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert!(matches!(
            kernel.dispatch(ctxt, bounded_wait(child, 3)),
            Ok(KernelReply::Task(TaskRecord {
                state: TaskState::Exited,
                exit_code: Some(-110),
                ..
            }))
        ));
        assert_eq!(
            kernel.dispatch(ctxt, Syscall::ReapChild { task_id: child }),
            Ok(KernelReply::TaskReaped(child))
        );
    }
    #[test]
    fn child_fault_wakes_only_the_parent_waiting_for_that_child() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::SpawnChildTask {
                    job_id: 1,
                    run_id: 1,
                    session_id: 1,
                },
            )
            .unwrap()
        {
            KernelReply::TaskCreated(task_id) => task_id,
            other => panic!("unexpected child spawn reply: {other:?}"),
        };
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::WaitChild { task_id: child },
            ),
            Ok(KernelReply::TaskBlocked(parent))
        );
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::FaultSelf {
                    fault_code: 0x000e_0005
                },
            ),
            Ok(KernelReply::TaskFaulted(child))
        );
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        let result = kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::WaitChild { task_id: child },
            )
            .unwrap();
        assert!(matches!(
            result,
            KernelReply::Task(TaskRecord {
                state: TaskState::Faulted,
                exit_code: Some(0x000e_0005),
                ..
            })
        ));
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: child }),
            Ok(KernelReply::TaskReaped(child))
        );
    }

    #[test]
    fn ipc_send_does_not_interrupt_parent_waiting_for_child() {
        let mut kernel = Kernel::boot();
        let parent = create_running_root_service(&mut kernel);
        let child = match kernel
            .dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::SpawnChildTask {
                    job_id: 901,
                    run_id: 902,
                    session_id: 903,
                },
            )
            .unwrap()
        {
            KernelReply::TaskCreated(task) => task,
            other => panic!("unexpected child spawn: {other:?}"),
        };
        let sender = create_running_task(&mut kernel, TaskClass::Agent, 901, 902, 903);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::WaitChild { task_id: child }
            ),
            Ok(KernelReply::TaskBlocked(parent)),
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: parent,
                    payload: 0x55
                }
            ),
            Ok(KernelReply::MessageSent {
                recipient: parent,
                sequence: 1
            }),
        );
        assert_eq!(
            kernel.task_record(parent).unwrap().state,
            TaskState::Blocked,
            "an unrelated IPC event must not complete a child wait"
        );
        assert_eq!(kernel.task_record(child).unwrap().state, TaskState::Ready);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: child }).unwrap();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(child),
                Syscall::ExitSelf { exit_code: 7 }
            ),
            Ok(KernelReply::TaskExited(child))
        );
        assert_eq!(kernel.task_record(parent).unwrap().state, TaskState::Ready);
        dispatch_root(&mut kernel, Syscall::StartTask { task_id: parent }).unwrap();
        assert!(matches!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::WaitChild { task_id: child }
            ),
            Ok(KernelReply::Task(TaskRecord {
                exit_code: Some(7),
                ..
            }))
        ));
        assert_eq!(kernel.mailboxes[kernel.task_slot(parent).unwrap()].len, 1);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(parent),
                Syscall::ReapChild { task_id: child }
            ),
            Ok(KernelReply::TaskReaped(child))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::ExitSelf { exit_code: 0 }
            ),
            Ok(KernelReply::TaskExited(sender))
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::ReapTask { task_id: sender }),
            Ok(KernelReply::TaskReaped(sender))
        );
    }

    #[test]
    fn all_blocked_users_idle_until_only_the_due_sleeper_becomes_ready() {
        let mut kernel = Kernel::boot();
        let sleeper = create_running_skill(&mut kernel);
        let ipc_waiter = create_running_task(&mut kernel, TaskClass::Agent, 102, 202, 303);
        let sender = create_running_task(&mut kernel, TaskClass::Agent, 103, 202, 303);

        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(ipc_waiter),
                Syscall::ReceiveMessage,
            ),
            Ok(KernelReply::TaskBlocked(ipc_waiter))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sleeper),
                Syscall::SleepSelf { ticks: 2 },
            ),
            Ok(KernelReply::TaskBlocked(sleeper))
        );
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SendMessage {
                    target_task: sleeper,
                    payload: 0x55,
                },
            ),
            Ok(KernelReply::MessageSent {
                recipient: sleeper,
                sequence: 1,
            })
        );
        assert_eq!(
            kernel.task_record(sleeper).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.mailboxes[kernel.task_slot(sleeper).unwrap()].len, 1);
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(sender),
                Syscall::SleepSelf { ticks: 4 },
            ),
            Ok(KernelReply::TaskBlocked(sender))
        );
        let audit_before_ticks = kernel.audit_count();
        assert_eq!(
            kernel.task_record(sleeper).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(
            kernel.task_record(ipc_waiter).unwrap().state,
            TaskState::Blocked
        );
        assert!(kernel.has_blocked_user_tasks());
        assert!(kernel.all_user_tasks_blocked());

        assert_eq!(kernel.timer_tick(), 0);
        assert_eq!(
            kernel.task_record(sleeper).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(
            kernel.task_record(ipc_waiter).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(
            kernel.task_record(sender).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(kernel.timer_tick(), 1);
        assert_eq!(kernel.task_record(sleeper).unwrap().state, TaskState::Ready);
        assert_eq!(
            kernel.task_record(ipc_waiter).unwrap().state,
            TaskState::Blocked
        );
        assert_eq!(
            kernel.task_record(sender).unwrap().state,
            TaskState::Blocked
        );
        assert!(kernel.has_blocked_user_tasks());
        assert!(!kernel.all_user_tasks_blocked());
        assert_eq!(kernel.timer_ticks(), 2);
        assert_eq!(kernel.timer_wakeups(), 1);
        assert_eq!(kernel.audit_count(), audit_before_ticks);

        let sleep_audit = kernel
            .audit_records()
            .find(|record| {
                record.actor_task == Some(sleeper) && record.operation == Operation::SleepSelf
            })
            .unwrap();
        assert_eq!(sleep_audit.actor_task, Some(sleeper));
        assert_eq!(sleep_audit.operation, Operation::SleepSelf);
        assert_eq!(sleep_audit.outcome, Outcome::Blocked);
    }

    #[test]
    fn invalid_sleep_deadlines_leave_the_running_task_unchanged() {
        let mut kernel = Kernel::boot();
        let task = create_running_skill(&mut kernel);
        let context = SyscallContext::from_kernel_current_task(task);

        assert_eq!(
            kernel.dispatch(context, Syscall::SleepSelf { ticks: 0 }),
            Err(KernelError::InvalidTaskState)
        );
        kernel.timer_tick();
        assert_eq!(
            kernel.dispatch(context, Syscall::SleepSelf { ticks: u64::MAX }),
            Err(KernelError::InvalidTaskState)
        );
        assert_eq!(kernel.task_record(task).unwrap().state, TaskState::Running);
        assert!(!kernel.has_blocked_user_tasks());
    }

    #[test]
    fn audit_integrity_detects_structural_and_field_tampering() {
        for mutation in 0..7 {
            let mut kernel = Kernel::boot();
            dispatch_root(
                &mut kernel,
                Syscall::InspectTask {
                    task_id: ROOT_TASK_ID,
                },
            )
            .unwrap();
            assert!(kernel.audit_integrity_check());
            match mutation {
                0 => kernel.audit_count -= 1,
                1 => kernel.audit.swap(0, 1),
                2 => kernel.audit[1] = kernel.audit[0],
                3 => kernel.audit[1].as_mut().unwrap().sequence += 1,
                4 => kernel.audit[1].as_mut().unwrap().actor_task = None,
                5 => kernel.audit[1].as_mut().unwrap().outcome = Outcome::Denied,
                6 => kernel.audit[1].as_mut().unwrap().reason = Some(AuditReason::NoAuthority),
                _ => unreachable!(),
            }
            assert!(
                !kernel.audit_integrity_check(),
                "mutation {mutation} escaped"
            );
        }
    }

    #[test]
    fn audit_integrity_tamper_is_fail_closed_and_side_effect_free() {
        for mutation in 0..12 {
            let mut kernel = Kernel::boot();
            let task = create_running_skill(&mut kernel);
            let handle = match dispatch_root(
                &mut kernel,
                Syscall::IssueCapabilityWithLifetime {
                    task_id: task,
                    namespace: NamespaceId::from_raw(1).unwrap(),
                    resource: 0xCAFE,
                    rights: CapabilityRights::from_bits(1),
                    remaining_uses: 2,
                    expires_at_step: None,
                    parent: None,
                },
            )
            .unwrap()
            {
                KernelReply::CapabilityIssued(handle) => handle,
                other => panic!("unexpected capability issue reply: {other:?}"),
            };
            assert!(kernel.audit_integrity_check());
            let count_before = kernel.audit_count;
            let contract_before = kernel.agent_contract;
            let tasks_before = kernel.tasks;

            match mutation {
                0 => kernel.audit[0].as_mut().unwrap().sequence += 1,
                1 => kernel.audit[0].as_mut().unwrap().integrity_tag ^= 1,
                2 => kernel.audit[1].as_mut().unwrap().actor_task = None,
                3 => kernel.audit[1].as_mut().unwrap().target_capability = Some(handle),
                4 => kernel.audit[1].as_mut().unwrap().reason = Some(AuditReason::NoAuthority),
                5 => kernel.audit[1].as_mut().unwrap().outcome = Outcome::Denied,
                6 => kernel.audit[1].as_mut().unwrap().integrity_tag ^= 1,
                7 => kernel.audit[2].as_mut().unwrap().sequence += 1,
                8 => kernel.audit.swap(1, 2),
                9 => kernel.audit[count_before] = kernel.audit[0],
                10 => kernel.audit_count = MAX_AUDIT_RECORDS + 1,
                11 => kernel.audit_sealed = true,
                _ => unreachable!(),
            }
            assert!(
                !kernel.audit_integrity_check(),
                "mutation {mutation} escaped"
            );
            let tampered_audit = kernel.audit;
            let tampered_count = kernel.audit_count;
            let tampered_sequence = kernel.next_audit_sequence;
            let tampered_sealed = kernel.audit_sealed;

            for _ in 0..2 {
                let calls = [
                    (
                        task,
                        Syscall::ConsumeCapability {
                            handle,
                            required: CapabilityRights::from_bits(1),
                            io_bytes: 1,
                        },
                    ),
                    (
                        ROOT_TASK_ID,
                        Syscall::ConsumeCapability {
                            handle,
                            required: CapabilityRights::from_bits(1),
                            io_bytes: 1,
                        },
                    ),
                    (
                        task,
                        Syscall::ConsumeCapability {
                            handle: CapabilityHandle::from_raw(99).unwrap(),
                            required: CapabilityRights::from_bits(1),
                            io_bytes: 1,
                        },
                    ),
                    (
                        task,
                        Syscall::DelegateCapability {
                            target_task: ROOT_TASK_ID,
                            parent: handle,
                            rights: CapabilityRights::from_bits(1),
                            remaining_uses: 1,
                        },
                    ),
                    (task, Syscall::RevokeCapability { handle }),
                    (task, Syscall::DeleteCapability { handle }),
                ];
                for (caller, call) in calls {
                    assert_eq!(
                        kernel.dispatch(SyscallContext::from_kernel_current_task(caller), call),
                        Err(KernelError::InvalidTaskState)
                    );
                    assert_eq!(kernel.agent_contract, contract_before);
                    assert_eq!(kernel.tasks, tasks_before);
                    assert_eq!(kernel.audit, tampered_audit);
                    assert_eq!(kernel.audit_count, tampered_count);
                    assert_eq!(kernel.next_audit_sequence, tampered_sequence);
                    assert_eq!(kernel.audit_sealed, tampered_sealed);
                }
            }
        }
    }

    #[test]
    fn audit_integrity_covers_capacity_minus_one_full_and_audit_full() {
        let mut kernel = Kernel::boot();
        for _ in 0..(MAX_AUDIT_RECORDS - 2) {
            dispatch_root(
                &mut kernel,
                Syscall::InspectTask {
                    task_id: ROOT_TASK_ID,
                },
            )
            .unwrap();
        }
        assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS - 1);
        assert!(kernel.audit_integrity_check());
        dispatch_root(
            &mut kernel,
            Syscall::InspectTask {
                task_id: ROOT_TASK_ID,
            },
        )
        .unwrap();
        assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS);
        assert!(kernel.audit_integrity_check());
        let before = kernel.task_count();
        assert_eq!(
            dispatch_root(
                &mut kernel,
                Syscall::CreateTask {
                    class: TaskClass::Agent,
                    job_id: 9001,
                    run_id: 1,
                    session_id: 1,
                },
            ),
            Err(KernelError::AuditFull)
        );
        assert_eq!(kernel.task_count(), before);
        assert_eq!(kernel.audit_count(), MAX_AUDIT_RECORDS);
        assert!(kernel.audit_is_sealed());
        assert!(kernel.audit_integrity_check());
    }

    #[test]
    fn capability_validation_reference_oracle_matches_every_step() {
        let mut kernel = Kernel::boot();
        let task_a = create_running_skill(&mut kernel);
        let task_b = create_running_skill(&mut kernel);
        let context = |task| SyscallContext::from_kernel_current_task(task);
        let audit = |kernel: &Kernel| kernel.audit_record(kernel.audit_count() - 1).unwrap();
        let assert_rejected = |kernel: &mut Kernel,
                               caller: TaskId,
                               call: Syscall,
                               operation: Operation,
                               handle: CapabilityHandle,
                               expected_error: KernelError,
                               expected_reason: AuditReason| {
            let contract_before = kernel.agent_contract;
            let task_a_before = kernel.task_record(task_a);
            let task_b_before = kernel.task_record(task_b);
            let budget_a_before = kernel
                .task_slot(task_a)
                .map(|slot| kernel.agent_contract.budget_for(slot));
            let budget_b_before = kernel
                .task_slot(task_b)
                .map(|slot| kernel.agent_contract.budget_for(slot));
            let count_before = kernel.audit_count();
            let sequence_before = audit(kernel).sequence;
            assert_eq!(kernel.dispatch(context(caller), call), Err(expected_error));
            assert_eq!(kernel.agent_contract, contract_before);
            assert_eq!(kernel.task_record(task_a), task_a_before);
            assert_eq!(kernel.task_record(task_b), task_b_before);
            assert_eq!(
                kernel
                    .task_slot(task_a)
                    .map(|slot| kernel.agent_contract.budget_for(slot)),
                budget_a_before
            );
            assert_eq!(
                kernel
                    .task_slot(task_b)
                    .map(|slot| kernel.agent_contract.budget_for(slot)),
                budget_b_before
            );
            assert_eq!(kernel.audit_count(), count_before + 1);
            let event = audit(kernel);
            assert_eq!(event.sequence, sequence_before + 1);
            assert_eq!(event.actor_task, Some(caller));
            assert_eq!(event.target_capability, Some(handle));
            assert_eq!(event.operation, operation);
            assert_eq!(
                event.outcome,
                if expected_error == KernelError::CapabilityNotFound {
                    Outcome::NotFound
                } else {
                    Outcome::Denied
                }
            );
            assert_eq!(event.reason, Some(expected_reason));
            assert!(kernel.audit_integrity_check());
        };

        // Oracle state: parent(owner=A, READ|WRITE, uses=2), then child
        // (owner=B, READ, uses=1). Every subsequent expected result is fixed
        // by this state machine rather than inferred from the implementation.
        let parent = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xD1FF,
                rights: CapabilityRights::from_bits(3),
                remaining_uses: 2,
                expires_at_step: None,
                parent: None,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected parent issue reply: {other:?}"),
        };
        assert!(kernel.audit_integrity_check());
        let child = match kernel
            .dispatch(
                context(task_a),
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent,
                    rights: CapabilityRights::READ,
                    remaining_uses: 1,
                },
            )
            .unwrap()
        {
            KernelReply::CapabilityDelegated(handle) => handle,
            other => panic!("unexpected child delegation reply: {other:?}"),
        };
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(parent)
                .unwrap()
                .remaining_uses,
            1
        );
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(child)
                .unwrap()
                .parent,
            Some(parent)
        );
        assert!(kernel.audit_integrity_check());

        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::DelegateCapability {
                target_task: task_a,
                parent,
                rights: CapabilityRights::INVOKE,
                remaining_uses: 1,
            },
            Operation::DelegateCapability,
            parent,
            KernelError::PermissionDenied,
            AuditReason::NoAuthority,
        );
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: child,
                required: CapabilityRights::WRITE,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            child,
            KernelError::PermissionDenied,
            AuditReason::NoAuthority,
        );
        assert_eq!(
            kernel.dispatch(
                context(task_b),
                Syscall::ConsumeCapability {
                    handle: child,
                    required: CapabilityRights::READ,
                    io_bytes: 1,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(child))
        );
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(child)
                .unwrap()
                .remaining_uses,
            0
        );
        assert!(kernel.audit_integrity_check());
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: child,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            child,
            KernelError::PermissionDenied,
            AuditReason::CapabilityExhausted,
        );
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::RevokeCapability { handle: parent }),
            Ok(KernelReply::CapabilityRevoked(parent))
        );
        assert!(
            kernel
                .agent_contract
                .capability_record(child)
                .unwrap()
                .revoked
        );
        assert!(kernel.audit_integrity_check());
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: child,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            child,
            KernelError::PermissionDenied,
            AuditReason::CapabilityRevoked,
        );

        let expired = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xE,
                rights: CapabilityRights::READ,
                remaining_uses: u32::MAX,
                expires_at_step: Some(0),
                parent: None,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected expiry issue reply: {other:?}"),
        };
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: expired,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            expired,
            KernelError::PermissionDenied,
            AuditReason::CapabilityExpired,
        );

        let one_shot = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xF,
                rights: CapabilityRights::READ,
                remaining_uses: 1,
                expires_at_step: None,
                parent: None,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected one-shot issue reply: {other:?}"),
        };
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: one_shot,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            one_shot,
            KernelError::PermissionDenied,
            AuditReason::NoAuthority,
        );
        assert_eq!(
            kernel.dispatch(
                context(task_a),
                Syscall::ConsumeCapability {
                    handle: one_shot,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Ok(KernelReply::CapabilityConsumed(one_shot))
        );
        assert_rejected(
            &mut kernel,
            task_a,
            Syscall::ConsumeCapability {
                handle: one_shot,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            one_shot,
            KernelError::PermissionDenied,
            AuditReason::CapabilityExhausted,
        );

        let deleted = match dispatch_root(
            &mut kernel,
            Syscall::IssueCapability {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0x10,
                rights: CapabilityRights::READ,
            },
        )
        .unwrap()
        {
            KernelReply::CapabilityIssued(handle) => handle,
            other => panic!("unexpected deleted issue reply: {other:?}"),
        };
        assert_eq!(
            dispatch_root(&mut kernel, Syscall::DeleteCapability { handle: deleted }),
            Ok(KernelReply::CapabilityRevoked(deleted))
        );
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: deleted,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            deleted,
            KernelError::CapabilityNotFound,
            AuditReason::CapabilityDeleted,
        );
        let invalid = CapabilityHandle::from_raw(0xfeed).unwrap();
        assert_rejected(
            &mut kernel,
            task_b,
            Syscall::ConsumeCapability {
                handle: invalid,
                required: CapabilityRights::READ,
                io_bytes: 0,
            },
            Operation::ConsumeCapability,
            invalid,
            KernelError::CapabilityNotFound,
            AuditReason::InvalidCapability,
        );
        assert!(kernel.audit_integrity_check());
    }

    #[test]
    fn raw_zero_and_tombstone_overflow_are_stepwise_fail_closed() {
        let mut kernel = Kernel::boot();
        let task_a = create_running_skill(&mut kernel);
        let task_b = create_running_skill(&mut kernel);
        assert_eq!(CapabilityHandle::from_raw(0), None);
        let namespace = NamespaceId::from_raw(1).unwrap();
        let live = kernel
            .agent_contract
            .issue_capability(task_a, namespace, 0xBEEF, CapabilityRights::READ)
            .unwrap();
        let raw_zero = CapabilityHandle::from_dispatch_raw(0);

        let before = kernel.audit_count();
        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_a),
                Syscall::ConsumeCapability {
                    handle: raw_zero,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
            ),
            Err(KernelError::CapabilityNotFound)
        );
        assert_eq!(kernel.audit_count(), before + 1);
        let event = kernel.audit_records().last().unwrap();
        assert_eq!(
            (
                event.operation,
                event.actor_task,
                event.target_capability,
                event.outcome,
                event.reason
            ),
            (
                Operation::ConsumeCapability,
                Some(task_a),
                Some(raw_zero),
                Outcome::NotFound,
                Some(AuditReason::InvalidCapability)
            )
        );
        let first_sequence = event.sequence;
        assert!(kernel.audit_integrity_check());

        assert_eq!(
            kernel.dispatch(
                SyscallContext::from_kernel_current_task(task_b),
                Syscall::DelegateCapability {
                    target_task: task_a,
                    parent: raw_zero,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
            ),
            Err(KernelError::CapabilityNotFound)
        );
        let event = kernel.audit_records().last().unwrap();
        assert_eq!(event.sequence, first_sequence + 1);
        assert_eq!(event.operation, Operation::DelegateCapability);
        assert_eq!(event.actor_task, Some(task_b));
        assert_eq!(event.target_capability, Some(raw_zero));
        assert_eq!(event.outcome, Outcome::NotFound);
        assert_eq!(event.reason, Some(AuditReason::InvalidCapability));
        assert!(kernel.audit_integrity_check());

        let mut oldest = None;
        let mut newest = None;
        for index in 0..=MAX_CAPABILITIES {
            let candidate = kernel
                .agent_contract
                .issue_capability(
                    task_a,
                    namespace,
                    0xC000 + index as u64,
                    CapabilityRights::READ,
                )
                .unwrap();
            if index == 0 {
                oldest = Some(candidate);
            }
            newest = Some(candidate);
            assert_eq!(
                dispatch_root(&mut kernel, Syscall::DeleteCapability { handle: candidate }),
                Ok(KernelReply::CapabilityRevoked(candidate))
            );
            let event = kernel.audit_records().last().unwrap();
            assert_eq!(event.operation, Operation::DeleteCapability);
            assert_eq!(event.outcome, Outcome::Success);
            assert_eq!(event.target_capability, Some(candidate));
            assert!(kernel.audit_integrity_check());
        }
        let oldest = oldest.unwrap();
        let newest = newest.unwrap();
        assert!(!kernel.agent_contract.was_deleted(oldest));
        assert!(kernel.agent_contract.was_deleted(newest));
        assert_eq!(
            kernel
                .agent_contract
                .capability_record(live)
                .unwrap()
                .resource,
            0xBEEF
        );

        let before_record = kernel.agent_contract.capability_record(live);
        let before_budget = kernel
            .task_slot(task_a)
            .map(|slot| kernel.agent_contract.budget_for(slot));
        for (actor, call, operation) in [
            (
                task_b,
                Syscall::ConsumeCapability {
                    handle: oldest,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
                Operation::ConsumeCapability,
            ),
            (
                task_b,
                Syscall::DelegateCapability {
                    target_task: task_a,
                    parent: oldest,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
                Operation::DelegateCapability,
            ),
            (
                ROOT_TASK_ID,
                Syscall::DeleteCapability { handle: oldest },
                Operation::DeleteCapability,
            ),
        ] {
            let before_audits = kernel.audit_count();
            assert_eq!(
                kernel.dispatch(SyscallContext::from_kernel_current_task(actor), call),
                Err(KernelError::CapabilityNotFound)
            );
            assert_eq!(kernel.audit_count(), before_audits + 1);
            assert_eq!(kernel.agent_contract.capability_record(live), before_record);
            assert_eq!(
                kernel
                    .task_slot(task_a)
                    .map(|slot| kernel.agent_contract.budget_for(slot)),
                before_budget
            );
            let event = kernel.audit_records().last().unwrap();
            assert_eq!(event.operation, operation);
            assert_eq!(event.actor_task, Some(actor));
            assert_eq!(event.target_capability, Some(oldest));
            assert_eq!(event.outcome, Outcome::NotFound);
            assert_eq!(event.reason, Some(AuditReason::InvalidCapability));
            assert!(kernel.audit_integrity_check());
        }

        for (actor, call, operation) in [
            (
                task_a,
                Syscall::ConsumeCapability {
                    handle: newest,
                    required: CapabilityRights::READ,
                    io_bytes: 0,
                },
                Operation::ConsumeCapability,
            ),
            (
                task_a,
                Syscall::DelegateCapability {
                    target_task: task_b,
                    parent: newest,
                    rights: CapabilityRights::READ,
                    remaining_uses: u32::MAX,
                },
                Operation::DelegateCapability,
            ),
            (
                ROOT_TASK_ID,
                Syscall::DeleteCapability { handle: newest },
                Operation::DeleteCapability,
            ),
        ] {
            assert_eq!(
                kernel.dispatch(SyscallContext::from_kernel_current_task(actor), call),
                Err(KernelError::CapabilityNotFound)
            );
            let event = kernel.audit_records().last().unwrap();
            assert_eq!(event.operation, operation);
            assert_eq!(event.actor_task, Some(actor));
            assert_eq!(event.target_capability, Some(newest));
            assert_eq!(event.outcome, Outcome::NotFound);
            assert_eq!(event.reason, Some(AuditReason::CapabilityDeleted));
            assert!(kernel.audit_integrity_check());
        }
        assert!(kernel.agent_contract.capability_record(live).is_some());
        assert!(kernel.audit_integrity_check());
    }
}
