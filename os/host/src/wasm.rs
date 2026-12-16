//! Trusted parent-side WASM broker; no Wasmi dependency in this execution path.
pub use crate::wasm_scratch::Scratch;
use crate::{
    audit_chain::{random, AuditError, Hash, ReceiptAudit},
    capability::CapabilityState,
    landlock::{Availability, Isolation, LandlockError, LandlockPolicy},
    namespace::{NamespaceAvailability, NamespaceError, NamespaceIsolation, NamespaceSet},
    seccomp::{SeccompAvailability, SeccompError, SeccompIsolation},
    wasm_child::Worker,
    wasm_scratch::ScratchError,
    wasm_wire::*,
};
use northstar_os_core::{
    permissions::{
        Capability, FileObjectId, FileOperation, GrantId, GrantMetadata, IssuerId, PermissionScope,
    },
    process::{IsolationDomainId, Process, ProcessId},
};
use northstar_os_isolation::spawn;
use sha2::{Digest, Sha256};
use std::{fmt, num::NonZeroU64, path::PathBuf, time::Duration};

const MAX_CALLS: u32 = 32;
const PREFIX: &[u8] = b"Northstar wasm host call v1\0";
const COMPLETION: &[u8] = b"Northstar wasm completion v1\0";

#[derive(Clone, Copy, Default)]
pub struct CallGrants<'a> {
    pub scratch: Option<&'a Scratch>,
    pub scratch_read: Option<&'a Capability>,
    pub scratch_write: Option<&'a Capability>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HostCall {
    ScratchRead = 1,
    ScratchWrite = 2,
    NetworkConnect = 3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CallOutcome {
    Authorized = 1,
    Completed = 2,
    CapabilityDenied = 3,
    PathDenied = 4,
    GuestBufferDenied = 5,
    IoFailed = 6,
    LimitDenied = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCallRecord {
    pub process: ProcessId,
    pub domain: IsolationDomainId,
    pub invocation: Hash,
    pub module: Hash,
    pub ordinal: u32,
    pub operation: HostCall,
    pub outcome: CallOutcome,
    pub object: Option<FileObjectId>,
    pub issuer: Option<IssuerId>,
    pub grant: Option<GrantId>,
    pub path_hash: Option<Hash>,
}

#[derive(Debug)]
pub enum WasmError {
    InvalidFuel,
    InvalidTimeout,
    ModuleTooLarge,
    InvalidModule,
    LinkDenied,
    StartDenied,
    InvalidEntrypoint,
    FuelExhausted,
    GuestTrap,
    HostCall(CallOutcome),
    Audit(AuditError),
    Entropy(std::io::Error),
    WorkerStart(std::io::Error),
    WorkerCrash {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// The kernel cannot enforce the filesystem isolation the caller asked
    /// for. The workload is not started.
    Landlock(LandlockError),
    /// The worker came up without the ruleset the host required.
    IsolationNotApplied,
    /// The kernel cannot install the syscall filter the caller asked for.
    /// The workload is not started.
    Seccomp(SeccompError),
    /// The worker came up without the syscall filter the host required.
    SeccompNotApplied,
    /// The kernel or its policy does not allow the requested namespaces, or
    /// the namespace setup failed. The workload is not started.
    Namespace(NamespaceError),
    /// The worker came up in the host namespaces while the host required
    /// namespace isolation.
    NamespaceNotApplied,
    /// The worker came up with a different set of namespaces than the host
    /// asked for.
    NamespaceSetMismatch {
        expected: u8,
        actual: u8,
    },
    /// The worker still holds capabilities, or the kernel does not report
    /// that it dropped them. The workload is not started.
    CapabilityNotDropped {
        reason: String,
    },
    /// The worker inherited more than the host allowed it to inherit. The
    /// workload is not started.
    SpawnInheritance(spawn::SpawnError),
    /// The worker refused to start and named the reason.
    IsolationFailed {
        reason: String,
    },
    WorkerTimeout,
    Protocol,
}
impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wasm tool: {self:?}")
    }
}
impl From<std::io::Error> for WasmError {
    fn from(error: std::io::Error) -> Self {
        Self::WorkerStart(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolResult {
    pub output: i32,
    pub fuel_remaining: u64,
}

/// A trusted-host observation of a completed worker, not a StopBridge receipt
/// and not a promise of exactly-once effects or native-code attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmCompletion {
    pub process: ProcessId,
    pub domain: IsolationDomainId,
    pub invocation: Hash,
    pub module: Hash,
    pub worker_pid: u32,
    pub result: ToolResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerEvent {
    Ready { pid: u32 },
    BrokerCompleted { pid: u32, ordinal: u32 },
}

pub struct WasmSandbox {
    worker: PathBuf,
    timeout: Duration,
    observer: Option<Box<dyn Fn(WorkerEvent)>>,
    isolation: Isolation,
    policy: LandlockPolicy,
    availability: Availability,
    seccomp: SeccompIsolation,
    seccomp_availability: SeccompAvailability,
    namespaces: NamespaceIsolation,
    namespace_set: NamespaceSet,
    namespace_availability: NamespaceAvailability,
}
impl WasmSandbox {
    /// The executable path must be absolute and under trusted deployment control.
    /// The workload runs under a Landlock ruleset that denies every
    /// filesystem access unless an allowlist is named. A kernel without
    /// Landlock is a hard error: the workload does not run.
    pub fn new(worker: impl Into<PathBuf>) -> Self {
        Self {
            worker: worker.into(),
            timeout: Duration::from_secs(5),
            observer: None,
            isolation: Isolation::Required,
            policy: LandlockPolicy::deny_all(),
            availability: Availability::Kernel,
            seccomp: SeccompIsolation::Required,
            seccomp_availability: SeccompAvailability::Kernel,
            namespaces: NamespaceIsolation::Required,
            namespace_set: NamespaceSet::full(),
            namespace_availability: NamespaceAvailability::Kernel,
        }
    }
    /// Narrow the filesystem allowlist of the workload.
    pub fn with_landlock_policy(mut self, policy: LandlockPolicy) -> Self {
        self.policy = policy;
        self
    }
    /// Explicit opt-out: the workload runs without a Landlock ruleset. This
    /// is named on purpose so that an unisolated workload is always a
    /// decision and never a fallback.
    pub fn without_landlock(mut self) -> Self {
        self.isolation = Isolation::Disabled;
        self
    }
    /// Override the availability probe. Used by capability reporting and by
    /// tests; the ruleset itself is always built by the real kernel.
    pub fn with_landlock_availability(mut self, availability: Availability) -> Self {
        self.availability = availability;
        self
    }
    /// Explicit opt-out: the workload runs without a seccomp filter. This is
    /// named on purpose so that an unfiltered workload is always a decision
    /// and never a fallback.
    pub fn without_seccomp(mut self) -> Self {
        self.seccomp = SeccompIsolation::Disabled;
        self
    }
    /// Override the seccomp availability probe. Used by capability reporting
    /// and by tests; the filter itself is always installed by the real kernel.
    pub fn with_seccomp_availability(mut self, availability: SeccompAvailability) -> Self {
        self.seccomp_availability = availability;
        self
    }
    /// Explicit opt-out: the workload runs in the host namespaces. This is
    /// named on purpose so that an unsandboxed workload is always a decision
    /// and never a fallback.
    pub fn without_namespaces(mut self) -> Self {
        self.namespaces = NamespaceIsolation::Disabled;
        // The opt-out means no namespace at all. A set that is still named
        // would contradict it, and the contradiction is refused when the
        // workload starts.
        self.namespace_set = NamespaceSet::none();
        self
    }
    /// Narrow the requested namespace set.
    pub fn with_namespace_set(mut self, set: NamespaceSet) -> Self {
        self.namespace_set = set;
        self
    }
    /// Override the namespace availability probe. Used by capability
    /// reporting and by tests; the namespaces themselves are always real.
    pub fn with_namespace_availability(mut self, availability: NamespaceAvailability) -> Self {
        self.namespace_availability = availability;
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    /// Trusted supervisor hook, not guest code. Keep observers nonblocking.
    pub fn with_observer(mut self, observer: impl Fn(WorkerEvent) + 'static) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }
    /// Refuse to start anything when the requested isolation cannot exist.
    fn require_isolation(&self) -> Result<(), WasmError> {
        match self.isolation {
            Isolation::Disabled => Ok(()),
            Isolation::Required => {
                let abi = self.availability.abi_version();
                if abi == 0 {
                    return Err(WasmError::Landlock(LandlockError::Unsupported { abi }));
                }
                Ok(())
            }
        }
    }
    /// Refuse to start anything when the requested syscall filter cannot be
    /// installed on this kernel.
    fn require_seccomp(&self) -> Result<(), WasmError> {
        match self.seccomp {
            SeccompIsolation::Disabled => Ok(()),
            SeccompIsolation::Required => {
                if !self.seccomp_availability.supported() {
                    return Err(WasmError::Seccomp(SeccompError::Unsupported));
                }
                Ok(())
            }
        }
    }
    /// The worker installs the ruleset itself: Landlock restricts the thread
    /// that asks for it, so the parent cannot apply it on its behalf.
    fn isolation_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        match self.isolation {
            Isolation::Required => {
                args.push("--isolation=required".to_string());
                for path in &self.policy.read_paths {
                    args.push(format!("--allow-read={}", path.display()));
                }
                for path in &self.policy.write_paths {
                    args.push(format!("--allow-write={}", path.display()));
                }
            }
            Isolation::Disabled => args.push("--isolation=disabled".to_string()),
        }
        match self.seccomp {
            SeccompIsolation::Required => args.push("--seccomp=required".to_string()),
            SeccompIsolation::Disabled => args.push("--seccomp=disabled".to_string()),
        }
        match self.namespaces {
            NamespaceIsolation::Required => {
                args.push("--namespaces=required".to_string());
                // The set travels with the request, so the worker knows
                // exactly which namespaces it has to establish.
                args.push(format!("--namespace-set={}", self.namespace_set.token()));
            }
            NamespaceIsolation::Disabled => args.push("--namespaces=disabled".to_string()),
        }
        args
    }
    /// Refuse to start anything when the requested namespaces cannot exist.
    fn require_namespaces(&self) -> Result<(), WasmError> {
        match self.namespaces {
            NamespaceIsolation::Disabled => {
                if !self.namespace_set.is_empty() {
                    return Err(WasmError::Namespace(NamespaceError::InvalidRequest {
                        reason: "the namespace isolation is disabled but a namespace set was named"
                            .to_string(),
                    }));
                }
                Ok(())
            }
            NamespaceIsolation::Required => {
                if self.namespace_set.is_empty() {
                    return Err(WasmError::Namespace(NamespaceError::InvalidRequest {
                        reason: "the required namespace isolation has no namespaces".to_string(),
                    }));
                }
                if self.namespace_set.needs_user_namespace() && !self.namespace_set.user {
                    return Err(WasmError::Namespace(NamespaceError::InvalidRequest {
                        reason: "the mount, pid, network, ipc and uts namespaces need the \
                                 capabilities of a user namespace"
                            .to_string(),
                    }));
                }
                if self.namespace_set.needs_mount_namespace() {
                    return Err(WasmError::Namespace(NamespaceError::InvalidRequest {
                        reason: "a PID namespace needs a mount namespace for a private /proc"
                            .to_string(),
                    }));
                }
                if !self.namespace_availability.supported() {
                    return Err(WasmError::Namespace(NamespaceError::Unsupported));
                }
                Ok(())
            }
        }
    }
    /// Check the namespaces of the worker against the namespaces of the host.    ///
    /// The worker asks for its id maps before it drops its privileges, so
    /// the host can still read the namespaces it is in. A worker that claims
    /// to be isolated but still shares the host namespaces is refused.
    fn verify_worker_namespaces(&self, pid: u32) -> Result<(), WasmError> {
        let host = crate::namespace::identity().map_err(|error| {
            WasmError::Namespace(NamespaceError::SelfCheckFailed {
                reason: format!("cannot read the namespace identity of the host: {error}"),
            })
        })?;
        let worker = crate::namespace::identity_of(pid).map_err(|error| {
            WasmError::Namespace(NamespaceError::SelfCheckFailed {
                reason: format!("cannot read the namespace identity of the worker: {error}"),
            })
        })?;
        crate::namespace::verify_externally(self.namespace_set, &host, &worker)
            .map_err(WasmError::Namespace)
    }
    /// Check the capability state the worker reported with its ready frame.
    ///
    /// The worker measures its own state after it dropped its privileges and
    /// reports it with the frame. The host requires a worker that holds no
    /// capability at all, that may not gain privileges through an `execve`,
    /// and whose bounding set is empty when the host asked for namespaces: a
    /// worker in a user namespace holds `CAP_SETPCAP`, so it can empty the
    /// set and has to.
    fn verify_capabilities(&self, state: &CapabilityState) -> Result<(), WasmError> {
        if !state.holds_nothing() {
            return Err(WasmError::CapabilityNotDropped {
                reason: format!(
                    "the worker still holds capabilities (effective {:#x}, permitted {:#x}, \
                     inheritable {:#x}, ambient {:#x})",
                    state.effective, state.permitted, state.inheritable, state.ambient
                ),
            });
        }
        if !state.no_new_privs {
            return Err(WasmError::CapabilityNotDropped {
                reason: "the worker may still gain privileges through an execve".to_string(),
            });
        }
        if self.namespaces == NamespaceIsolation::Required && !state.bounding_is_empty() {
            return Err(WasmError::CapabilityNotDropped {
                reason: format!("the bounding set of the worker is {:#x}", state.bounding),
            });
        }
        Ok(())
    }
    /// Check the privileges of the worker from the outside.
    ///
    /// The host reads the state the kernel reports for the process it
    /// started. A worker that claims to have dropped its privileges while
    /// the kernel still reports them is refused.
    ///
    /// Only the bounding set and the `PR_SET_NO_NEW_PRIVS` flag are read
    /// here: the worker empties the bounding set and locks its privileges
    /// before it forks the workload, so both are already in place for the
    /// process the host started. The effective set of that process is
    /// cleared after the fork, so the host does not read it here.
    fn verify_worker_privileges(&self, pid: u32) -> Result<(), WasmError> {
        let state = crate::capability::read(Some(pid)).map_err(|error| {
            WasmError::CapabilityNotDropped {
                reason: format!("cannot read the capability state of the worker: {error}"),
            }
        })?;
        if !state.no_new_privs {
            return Err(WasmError::CapabilityNotDropped {
                reason: "the worker may still gain privileges through an execve".to_string(),
            });
        }
        if self.namespaces == NamespaceIsolation::Required && !state.bounding_is_empty() {
            return Err(WasmError::CapabilityNotDropped {
                reason: format!("the bounding set of the worker is {:#x}", state.bounding),
            });
        }
        Ok(())
    }
    /// Turn the worker's failure frame into a typed error.
    fn failure(&self, kind: u8, detail: &[u8]) -> WasmError {
        let errno = if detail.len() >= 4 {
            i32::from_le_bytes([detail[0], detail[1], detail[2], detail[3]])
        } else {
            0
        };
        let reason = String::from_utf8_lossy(detail.get(4..).unwrap_or_default()).into_owned();
        match kind {
            FAIL_SECCOMP_UNSUPPORTED => WasmError::Seccomp(SeccompError::Unsupported),
            FAIL_SECCOMP_INSTALL => WasmError::Seccomp(SeccompError::InstallFailed { errno }),
            FAIL_NAMESPACE_UNSUPPORTED => WasmError::Namespace(NamespaceError::Unsupported),
            FAIL_NAMESPACE_REQUEST => {
                WasmError::Namespace(NamespaceError::InvalidRequest { reason })
            }
            FAIL_NAMESPACE_UNSHARE => WasmError::Namespace(NamespaceError::UnshareFailed { errno }),
            FAIL_NAMESPACE_MAPPING => WasmError::Namespace(NamespaceError::MappingFailed { errno }),
            FAIL_NAMESPACE_MOUNT => WasmError::Namespace(NamespaceError::MountFailed { errno }),
            FAIL_NAMESPACE_SELFCHECK => {
                WasmError::Namespace(NamespaceError::SelfCheckFailed { reason })
            }
            FAIL_LANDLOCK => WasmError::IsolationFailed { reason },
            FAIL_CAPABILITY => WasmError::CapabilityNotDropped { reason },
            _ => WasmError::Protocol,
        }
    }
    fn observe(&self, event: WorkerEvent) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }

    pub(crate) fn invoke(
        &self,
        process: &Process,
        audit: &mut ReceiptAudit,
        bytes: &[u8],
        input: i32,
        fuel: u64,
        grants: CallGrants<'_>,
    ) -> Result<ToolResult, WasmError> {
        if !(1..=MAX_FUEL).contains(&fuel) {
            return Err(WasmError::InvalidFuel);
        }
        if bytes.len() > MAX_MODULE {
            return Err(WasmError::ModuleTooLarge);
        }
        if !self.worker.is_absolute() {
            return Err(WasmError::WorkerStart(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "worker path must be absolute",
            )));
        }
        self.require_isolation()?;
        self.require_seccomp()?;
        self.require_namespaces()?;
        let mut invocation = Invocation {
            process,
            grants,
            audit,
            module: Sha256::digest(bytes).into(),
            id: random().map_err(WasmError::Entropy)?,
            calls: 0,
        };
        let mut worker = Worker::spawn(&self.worker, self.timeout, &self.isolation_args())?;
        let (landlock, seccomp, namespace, namespace_set, capabilities) = {
            let mut handshake = false;
            loop {
                let frame = worker.recv()?;
                match frame.first() {
                    Some(&SETUP) => {
                        if self.namespaces != NamespaceIsolation::Required || handshake {
                            return Err(WasmError::Protocol);
                        }
                        let Some(pid) = frame.get(1..) else {
                            return Err(WasmError::Protocol);
                        };
                        let Some(bytes) = <[u8; 5]>::try_from(pid).ok() else {
                            return Err(WasmError::Protocol);
                        };
                        let pid = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                        // The set the worker works on has to be the set the
                        // host asked for.
                        let expected = self.namespace_set.bitmap();
                        if bytes[4] != expected {
                            return Err(WasmError::NamespaceSetMismatch {
                                expected,
                                actual: bytes[4],
                            });
                        }
                        // The worker may only ask for the id maps of its own
                        // user namespace. A worker that names another process
                        // would make the host write the maps of a process it
                        // knows nothing about.
                        if pid != worker.pid() {
                            return Err(WasmError::Protocol);
                        }
                        // The worker has not dropped its privileges yet, so
                        // the host can read the namespaces it is in.
                        self.verify_worker_namespaces(pid)?;
                        // The worker may not inherit more than the host
                        // allowed it to inherit: no capability the host does
                        // not hold, no environment variable and no
                        // descriptor the plan does not name. The audit runs
                        // before the host confirms the id maps, so a worker
                        // that inherited too much never gets any authority
                        // and never runs the workload.
                        worker
                            .audit_inheritance()
                            .map_err(WasmError::SpawnInheritance)?;
                        crate::namespace::write_id_maps(pid).map_err(WasmError::Namespace)?;
                        worker.send(&[GO])?;
                        handshake = true;
                    }
                    Some(&FAIL) => {
                        let kind = frame.get(1).copied().unwrap_or(0);
                        let detail = frame.get(2..).unwrap_or_default();
                        return Err(self.failure(kind, detail));
                    }
                    Some(&READY) => {
                        if self.namespaces == NamespaceIsolation::Required && !handshake {
                            // The worker skipped the handshake. The host
                            // cannot check its namespaces, so it does not
                            // take the word of the frame.
                            return Err(WasmError::Protocol);
                        }
                        // The ready frame is fixed: the version, the Landlock
                        // state, the seccomp state, the namespace state, the
                        // exact set of namespaces that are in force and the
                        // capability state the worker measured for itself.
                        if frame.len() != READY_FRAME || frame[1] != VERSION {
                            return Err(WasmError::Protocol);
                        }
                        let mut masks = [0u64; READY_CAPABILITY_MASKS];
                        for (index, mask) in masks.iter_mut().enumerate() {
                            let start = READY_CAPABILITY_OFFSET + index * 8;
                            let Some(bytes) = <[u8; 8]>::try_from(&frame[start..start + 8]).ok()
                            else {
                                return Err(WasmError::Protocol);
                            };
                            *mask = u64::from_le_bytes(bytes);
                        }
                        let capabilities = CapabilityState {
                            inheritable: masks[0],
                            permitted: masks[1],
                            effective: masks[2],
                            ambient: masks[3],
                            bounding: masks[4],
                            no_new_privs: frame[READY_NO_NEW_PRIVS_OFFSET] != 0,
                        };
                        break (frame[2], frame[3], frame[4], frame[5], capabilities);
                    }
                    _ => return Err(WasmError::Protocol),
                }
            }
        };
        // The worker has to prove the isolation the host asked for. An
        // unknown status byte is a protocol error, not a pass.
        match landlock {
            LANDLOCK_APPLIED => {}
            LANDLOCK_DISABLED if self.isolation == Isolation::Disabled => {}
            LANDLOCK_DISABLED => return Err(WasmError::IsolationNotApplied),
            _ => return Err(WasmError::Protocol),
        }
        match seccomp {
            SECCOMP_APPLIED => {}
            SECCOMP_DISABLED if self.seccomp == SeccompIsolation::Disabled => {}
            SECCOMP_DISABLED => return Err(WasmError::SeccompNotApplied),
            _ => return Err(WasmError::Protocol),
        }
        match namespace {
            NAMESPACE_APPLIED => {}
            NAMESPACE_DISABLED if self.namespaces == NamespaceIsolation::Disabled => {}
            NAMESPACE_DISABLED => return Err(WasmError::NamespaceNotApplied),
            _ => return Err(WasmError::Protocol),
        }
        // The worker has to be in exactly the namespaces the host asked
        // for. A flag alone would not say which ones are in force.
        let expected = self.namespace_set.bitmap();
        if namespace_set != expected {
            return Err(WasmError::NamespaceSetMismatch {
                expected,
                actual: namespace_set,
            });
        }
        // The worker has to have dropped its privileges. The host does not
        // take the word of the worker: it checks the state the worker
        // measured for itself and the state the kernel reports for the
        // process it started.
        self.verify_capabilities(&capabilities)?;
        self.verify_worker_privileges(worker.pid())?;
        let pid = worker.pid();
        self.observe(WorkerEvent::Ready { pid });
        let mut request = vec![RUN];
        request.extend(fuel.to_be_bytes());
        request.extend(input.to_be_bytes());
        request.extend(bytes);
        worker.send(&request)?;
        loop {
            let message = worker.recv()?;
            match message.split_first() {
                Some((&CALL, call)) => {
                    let reply = invocation.broker(call)?;
                    // At this checkpoint the Wasm call has executed, but the VM
                    // is stopped waiting for its reply, not at a terminal frame.
                    self.observe(WorkerEvent::BrokerCompleted {
                        pid,
                        ordinal: invocation.calls,
                    });
                    worker.send(&reply)?;
                }
                Some((&RESULT, result)) => {
                    let result = parse_result(result, fuel)?;
                    // Never promote the terminal frame alone to a receipt.
                    worker.finish()?;
                    let result = result?;
                    let identity = process.identity();
                    let event = WasmCompletion {
                        process: identity.id,
                        domain: identity.domain,
                        invocation: invocation.id,
                        module: invocation.module,
                        worker_pid: pid,
                        result,
                    };
                    invocation
                        .audit
                        .commit(&[&encode_completion(event)])
                        .map_err(WasmError::Audit)?;
                    return Ok(result);
                }
                _ => return Err(WasmError::Protocol),
            }
        }
    }
}

fn parse_result(mut bytes: &[u8], fuel: u64) -> Result<Result<ToolResult, WasmError>, WasmError> {
    let [code] = take(&mut bytes).ok_or(WasmError::Protocol)?;
    if code == OK {
        let output = i32::from_be_bytes(take(&mut bytes).ok_or(WasmError::Protocol)?);
        let fuel_remaining = u64::from_be_bytes(take(&mut bytes).ok_or(WasmError::Protocol)?);
        if !bytes.is_empty() || fuel_remaining > fuel {
            return Err(WasmError::Protocol);
        }
        return Ok(Ok(ToolResult {
            output,
            fuel_remaining,
        }));
    }
    if !bytes.is_empty() {
        return Err(WasmError::Protocol);
    }
    Ok(Err(match code {
        INVALID_MODULE => WasmError::InvalidModule,
        LINK_DENIED => WasmError::LinkDenied,
        START_DENIED => WasmError::StartDenied,
        ENTRYPOINT => WasmError::InvalidEntrypoint,
        OUT_OF_FUEL => WasmError::FuelExhausted,
        GUEST_TRAP => WasmError::GuestTrap,
        _ => return Err(WasmError::Protocol),
    }))
}

struct Invocation<'a> {
    process: &'a Process,
    grants: CallGrants<'a>,
    audit: &'a mut ReceiptAudit,
    module: Hash,
    id: Hash,
    calls: u32,
}
impl Invocation<'_> {
    fn next(&mut self, operation: HostCall) -> HostCallRecord {
        self.calls += 1;
        let identity = self.process.identity();
        HostCallRecord {
            process: identity.id,
            domain: identity.domain,
            invocation: self.id,
            module: self.module,
            ordinal: self.calls,
            operation,
            outcome: CallOutcome::CapabilityDenied,
            object: None,
            issuer: None,
            grant: None,
            path_hash: None,
        }
    }
    fn authorize(&self, call: HostCall) -> Option<(&Scratch, GrantMetadata)> {
        let scratch = self.grants.scratch?;
        let (operation, proof) = match call {
            HostCall::ScratchRead => (FileOperation::Read, self.grants.scratch_read),
            HostCall::ScratchWrite => (FileOperation::Write, self.grants.scratch_write),
            HostCall::NetworkConnect => return None,
        };
        let grant = self
            .process
            .authorize_access(
                proof,
                PermissionScope::File {
                    object: scratch.object(),
                    operation,
                },
            )
            .ok()?;
        Some((scratch, grant))
    }
    fn record(&mut self, mut event: HostCallRecord, outcome: CallOutcome) -> Result<(), WasmError> {
        event.outcome = outcome;
        self.audit
            .commit(&[&encode(event)])
            .map_err(WasmError::Audit)?;
        Ok(())
    }
    fn deny<T>(&mut self, event: HostCallRecord, outcome: CallOutcome) -> Result<T, WasmError> {
        self.record(event, outcome)?;
        Err(WasmError::HostCall(outcome))
    }
    // Validate all child messages independently. No supplied PID, object ID,
    // grant, file descriptor, or audit data is accepted from the interpreter.
    fn broker(&mut self, mut bytes: &[u8]) -> Result<Vec<u8>, WasmError> {
        let [code, shape] = take(&mut bytes).ok_or(WasmError::Protocol)?;
        let op = match code {
            OP_READ => HostCall::ScratchRead,
            OP_WRITE => HostCall::ScratchWrite,
            OP_NET => HostCall::NetworkConnect,
            _ => return Err(WasmError::Protocol),
        };
        let mut event = self.next(op);
        if event.ordinal > MAX_CALLS {
            return self.deny(event, CallOutcome::LimitDenied);
        }
        let Some((_, grant)) = self.authorize(op) else {
            return self.deny(event, CallOutcome::CapabilityDenied);
        };
        event.issuer = Some(grant.issuer);
        event.grant = Some(grant.id);
        if let PermissionScope::File { object, .. } = grant.scope {
            event.object = Some(object);
        }
        match shape {
            CALL_OK => {}
            CALL_BUFFER if bytes.is_empty() => {
                return self.deny(event, CallOutcome::GuestBufferDenied)
            }
            CALL_FUEL if bytes.is_empty() => {
                self.record(event, CallOutcome::LimitDenied)?;
                return Err(WasmError::FuelExhausted);
            }
            _ => return Err(WasmError::Protocol),
        }
        let path_len = u16::from_be_bytes(take(&mut bytes).ok_or(WasmError::Protocol)?) as usize;
        let len = u32::from_be_bytes(take(&mut bytes).ok_or(WasmError::Protocol)?) as usize;
        if path_len > MAX_PATH || len > MAX_IO {
            return Err(WasmError::Protocol);
        }
        let (path, data) = bytes
            .split_at_checked(path_len)
            .ok_or(WasmError::Protocol)?;
        if (op == HostCall::ScratchWrite && data.len() != len)
            || (op == HostCall::ScratchRead && !data.is_empty())
        {
            return Err(WasmError::Protocol);
        }
        event.path_hash = Some(Sha256::digest(path).into());
        let Some(path) = Scratch::valid_path(path) else {
            return self.deny(event, CallOutcome::PathDenied);
        };
        self.record(event, CallOutcome::Authorized)?;
        let scratch = self.grants.scratch.expect("authorized descriptor");
        let result = match op {
            HostCall::ScratchRead => scratch.read(path, len).map(|data| (data.len(), Some(data))),
            HostCall::ScratchWrite => scratch.write(path, data).map(|()| (len, None)),
            HostCall::NetworkConnect => unreachable!("not in scratch ABI"),
        };
        let (done, data) = match result {
            Ok(ok) => ok,
            Err(ScratchError::Path) => return self.deny(event, CallOutcome::PathDenied),
            Err(ScratchError::Io) => return self.deny(event, CallOutcome::IoFailed),
        };
        self.record(event, CallOutcome::Completed)?;
        let mut reply = vec![REPLY];
        reply.extend((done as u32).to_be_bytes());
        if let Some(data) = data {
            reply.extend(data);
        }
        Ok(reply)
    }
}

fn encode_completion(event: WasmCompletion) -> Vec<u8> {
    let mut out = COMPLETION.to_vec();
    out.extend(event.invocation);
    out.extend(event.module);
    out.extend(event.process.0.get().to_be_bytes());
    out.extend(event.domain.0.get().to_be_bytes());
    out.extend(event.worker_pid.to_be_bytes());
    out.extend(event.result.output.to_be_bytes());
    out.extend(event.result.fuel_remaining.to_be_bytes());
    out
}

fn decode_completion(mut bytes: &[u8]) -> Option<WasmCompletion> {
    bytes = bytes.strip_prefix(COMPLETION)?;
    let invocation = take(&mut bytes)?;
    let module = take(&mut bytes)?;
    let process = ProcessId(NonZeroU64::new(u64::from_be_bytes(take(&mut bytes)?))?);
    let domain = IsolationDomainId(NonZeroU64::new(u64::from_be_bytes(take(&mut bytes)?))?);
    let worker_pid = u32::from_be_bytes(take(&mut bytes)?);
    let output = i32::from_be_bytes(take(&mut bytes)?);
    let fuel_remaining = u64::from_be_bytes(take(&mut bytes)?);
    bytes.is_empty().then_some(WasmCompletion {
        invocation,
        module,
        process,
        domain,
        worker_pid,
        result: ToolResult {
            output,
            fuel_remaining,
        },
    })
}

pub fn read_wasm_completions(audit: &mut ReceiptAudit) -> Result<Vec<WasmCompletion>, AuditError> {
    let mut records = Vec::new();
    let mut malformed = false;
    audit.verified_small_records(|bytes| {
        if bytes.starts_with(COMPLETION) {
            if let Some(event) = decode_completion(bytes) {
                records.push(event);
            } else {
                malformed = true;
            }
        }
    })?;
    if malformed {
        return Err(AuditError::InvalidChain);
    }
    Ok(records)
}

fn encode(event: HostCallRecord) -> Vec<u8> {
    let mut out = PREFIX.to_vec();
    out.extend(event.invocation);
    out.extend(event.module);
    out.extend(event.ordinal.to_be_bytes());
    out.extend([
        event.operation as u8,
        event.outcome as u8,
        u8::from(event.path_hash.is_some()),
    ]);
    for value in [
        event.process.0.get(),
        event.domain.0.get(),
        event.object.map_or(0, |x| x.0.get()),
        event.issuer.map_or(0, |x| x.0.get()),
        event.grant.map_or(0, |x| x.0.get()),
    ] {
        out.extend(value.to_be_bytes());
    }
    out.extend(event.path_hash.unwrap_or_default());
    out
}

fn decode(mut bytes: &[u8]) -> Option<HostCallRecord> {
    fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
        let (a, b) = bytes.split_at_checked(N)?;
        *bytes = b;
        a.try_into().ok()
    }
    fn number(bytes: &mut &[u8]) -> Option<u64> {
        Some(u64::from_be_bytes(take(bytes)?))
    }
    bytes = bytes.strip_prefix(PREFIX)?;
    let invocation = take(&mut bytes)?;
    let module = take(&mut bytes)?;
    let ordinal = u32::from_be_bytes(take(&mut bytes)?);
    let [op, result, has_path] = take(&mut bytes)?;
    let operation = match op {
        1 => HostCall::ScratchRead,
        2 => HostCall::ScratchWrite,
        3 => HostCall::NetworkConnect,
        _ => return None,
    };
    let outcome = match result {
        1 => CallOutcome::Authorized,
        2 => CallOutcome::Completed,
        3 => CallOutcome::CapabilityDenied,
        4 => CallOutcome::PathDenied,
        5 => CallOutcome::GuestBufferDenied,
        6 => CallOutcome::IoFailed,
        7 => CallOutcome::LimitDenied,
        _ => return None,
    };
    let process = ProcessId(NonZeroU64::new(number(&mut bytes)?)?);
    let domain = IsolationDomainId(NonZeroU64::new(number(&mut bytes)?)?);
    let object = NonZeroU64::new(number(&mut bytes)?).map(FileObjectId);
    let issuer = NonZeroU64::new(number(&mut bytes)?).map(IssuerId);
    let grant = NonZeroU64::new(number(&mut bytes)?).map(GrantId);
    let path = take(&mut bytes)?;
    let path_hash = match has_path {
        0 => None,
        1 => Some(path),
        _ => return None,
    };
    bytes.is_empty().then_some(HostCallRecord {
        process,
        domain,
        invocation,
        module,
        ordinal,
        operation,
        outcome,
        object,
        issuer,
        grant,
        path_hash,
    })
}

pub fn read_host_calls(audit: &mut ReceiptAudit) -> Result<Vec<HostCallRecord>, AuditError> {
    let mut records = Vec::new();
    let mut malformed = false;
    audit.verified_small_records(|bytes| {
        if bytes.starts_with(PREFIX) {
            if let Some(event) = decode(bytes) {
                records.push(event);
            } else {
                malformed = true;
            }
        }
    })?;
    if malformed {
        return Err(AuditError::InvalidChain);
    }
    Ok(records)
}
