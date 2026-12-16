//! Task 21: the spawn inheritance audit.
//!
//! A spawned child inherits more than the capabilities the parent meant to
//! hand over. It inherits the environment, the open file descriptors, the
//! working directory and the identity of its parent, and the capabilities
//! of the parent are the ceiling of what the child may ever hold.
//!
//! Two rules govern a spawn:
//!
//! 1. **Attenuation only.** The authority of a child must be a subset of
//!    the authority of its parent. A child may drop authority; it may never
//!    gain any.
//! 2. **Ambient authority is inventoried.** Everything a child inherits
//!    besides its capabilities is listed, and every entry has to match the
//!    plan the parent made.
//!
//! The scenarios below are produced by a deterministic byte edit or by a
//! real child process. No test sleeps, retries or depends on timing, and
//! the same operation always yields the same classification.

use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, DirBuilder, File},
    io::{Read, Write},
    num::NonZeroU64,
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt, io::AsRawFd},
    path::PathBuf,
    process::{Child, ChildStderr, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use northstar_os_core::{
    budget::{Budget, BudgetIssuer, BudgetScope},
    permissions::{GrantAuthority, GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId},
    process_table::{ControllerId, LifecycleAuthority, LifecycleScope},
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{HostAnchor, ReceiptAudit},
    budget_host::BudgetHost,
    wasm::{CallGrants, WasmSandbox},
};
use northstar_os_isolation::spawn::{
    self, AmbientAuthority, Authority, CapabilityAuthority, CapabilityScope, CapabilitySet,
    Descriptor, Identity, Inheritance, SpawnError, WideningSource,
};

/// The environment variable that makes this process the child half of the
/// inheritance tests.
const CHILD_ROLE: &str = "NORTHSTAR_TASK21_ROLE";
/// The marker the child writes once it has been exec'd, so the parent knows
/// that the state the kernel recorded for it is final.
const READY_MARKER: &str = "NORTHSTAR-TASK21-READY";
/// The name of the test that runs the child half.
const CHILD_TEST: &str = "the_child_process_waits_for_the_parent";

fn nz(i: u64) -> NonZeroU64 {
    NonZeroU64::new(i).unwrap()
}

fn wat(text: impl AsRef<str>) -> Vec<u8> {
    wat::parse_str(text.as_ref()).unwrap()
}

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task21-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        for path in [
            &root,
            &root.join("anchor"),
            &root.join("journal"),
            &root.join("scratch"),
        ] {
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
    fn fixture(&self) -> Fixture {
        let (host, lifecycle, budgets) = BudgetHost::new(
            IssuerId(nz(91)),
            self.audit(true),
            self.0.join("external-tool"),
        )
        .unwrap();
        Fixture {
            host,
            lifecycle,
            budgets,
            runtime: WasmSandbox::new(env!("CARGO_BIN_EXE_northstar-wasm-worker")),
        }
    }
    /// Start the child half of the inheritance tests.
    ///
    /// The child is the test binary again, started in the child role. The
    /// parent waits until the child has been exec'd, so the state the
    /// kernel records for it is the state it really inherited.
    ///
    /// Every descriptor of the host besides the standard three is closed
    /// in the child, except the ones in `keep`. The child therefore has a
    /// known set of descriptors, and the test does not depend on what the
    /// other tests of the suite happen to hold open.
    fn start_child(&self, env: &[(&str, &str)], keep: &[i32]) -> Inherited {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .arg("--exact")
            .arg(CHILD_TEST)
            .arg("--nocapture")
            .env(CHILD_ROLE, "child")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (name, value) in env {
            command.env(name, value);
        }
        spawn::close_stray_descriptors(&mut command, keep).unwrap();
        let mut child = command.spawn().unwrap();
        let stderr = child.stderr.take().expect("the child has a pipe");
        wait_for_ready(&mut child, stderr);
        Inherited {
            child,
            _stderr: None,
            leaked: None,
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A child that has been exec'd and whose state can be measured.
struct Inherited {
    child: Child,
    _stderr: Option<ChildStderr>,
    /// The descriptor the parent leaked into the child, if any.
    leaked: Option<i32>,
}

impl Inherited {
    /// The ambient authority the kernel recorded for the child.
    fn ambient(&self) -> AmbientAuthority {
        AmbientAuthority::of(self.child.id()).expect("the kernel reports the child")
    }
    /// The whole authority of the child.
    fn authority(&self) -> Authority {
        Authority::of(self.child.id()).expect("the kernel reports the child")
    }
}

impl Drop for Inherited {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(fd) = self.leaked {
            // SAFETY: the descriptor was opened by this process and is not
            // used any more.
            unsafe { libc::close(fd) };
        }
    }
}

/// Wait until the child has been exec'd.
///
/// The child writes the marker to its standard error. The parent reads
/// until the marker arrives, so the measurement never depends on a sleep
/// or on a retry.
fn wait_for_ready(child: &mut Child, mut stderr: ChildStderr) {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = stderr.read(&mut byte).expect("the child reports");
        if read == 0 {
            panic!("the child stopped before it was ready");
        }
        seen.push(byte[0]);
        if seen
            .windows(READY_MARKER.len())
            .any(|window| window == READY_MARKER.as_bytes())
        {
            // The pipe stays open: the child writes the marker only once.
            std::mem::forget(stderr);
            let _ = child;
            return;
        }
    }
}

/// The plan a parent makes for a child that may keep the environment and
/// the descriptors the parent itself holds.
///
/// `allowed` names the variables the parent adds to the child on purpose.
/// A variable the parent does not name in the plan is a variable the child
/// may not have, however it got there.
fn plan_of(parent: &Authority, allowed: &[(&str, &str)]) -> Inheritance {
    let mut environment = parent.ambient.environment.clone();
    for (name, value) in allowed {
        environment.insert(name.to_string(), value.to_string());
    }
    Inheritance {
        capabilities: parent.capabilities,
        environment: Some(environment),
        // The children of these tests hold a known set of descriptors:
        // the standard three and, in one test, the leak.
        descriptors: Vec::new(),
        working_directory: Some(parent.ambient.working_directory.clone()),
        identity: None,
    }
}

/// A parent that holds a known set of capabilities.
fn parent_with(permitted: u64, effective: u64) -> Authority {
    Authority {
        capabilities: CapabilityAuthority {
            inheritable: 0,
            permitted,
            effective,
            ambient: 0,
            bounding: permitted | effective,
            no_new_privs: true,
        },
        ambient: AmbientAuthority {
            environment: BTreeMap::new(),
            descriptors: vec![
                Descriptor {
                    fd: 0,
                    target: "socket:[7]".to_string(),
                    survives_exec: true,
                },
                Descriptor {
                    fd: 1,
                    target: "socket:[7]".to_string(),
                    survives_exec: true,
                },
                Descriptor {
                    fd: 2,
                    target: "/dev/null".to_string(),
                    survives_exec: true,
                },
            ],
            working_directory: PathBuf::from("/"),
            identity: Identity {
                uid: 1000,
                gid: 1000,
                groups: vec![1000],
            },
        },
    }
}

/// The plan of a parent that hands over everything it holds.
fn request_of(parent: &Authority) -> Inheritance {
    Inheritance {
        capabilities: parent.capabilities,
        environment: Some(parent.ambient.environment.clone()),
        descriptors: Vec::new(),
        working_directory: Some(parent.ambient.working_directory.clone()),
        identity: None,
    }
}

// ---------------------------------------------------------------------
// The attenuation-only derivation.
// ---------------------------------------------------------------------

#[test]
fn a_child_that_holds_less_than_its_parent_is_an_attenuation() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.capabilities.permitted = 0b0100;
    child.capabilities.effective = 0b0100;
    assert!(parent.capabilities.is_attenuation_of(&child.capabilities));
    assert!(spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared
    )
    .is_ok());
}

#[test]
fn a_child_that_holds_more_than_its_parent_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.capabilities.permitted |= 0b1_0000;
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    match error {
        SpawnError::CapabilityWidened(widening) => {
            assert_eq!(widening.set, CapabilitySet::Permitted);
            assert_eq!(widening.source, WideningSource::Child);
            assert_eq!(widening.parent, 0b0110);
            assert_eq!(widening.child, 0b1_0110);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_request_that_asks_for_more_than_the_parent_holds_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut request = request_of(&parent);
    request.capabilities.effective |= 0b1_0000;
    let error = spawn::check(&parent, &request, &parent, CapabilityScope::Shared).unwrap_err();
    match error {
        SpawnError::CapabilityWidened(widening) => {
            assert_eq!(widening.set, CapabilitySet::Effective);
            assert_eq!(widening.source, WideningSource::Request);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_child_that_may_gain_privileges_through_an_execve_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.capabilities.no_new_privs = false;
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    assert!(matches!(error, SpawnError::PrivilegesUnlocked));
}

// ---------------------------------------------------------------------
// The ambient authority inventory.
// ---------------------------------------------------------------------

#[test]
fn a_child_that_inherits_an_environment_variable_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child
        .ambient
        .environment
        .insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    match error {
        SpawnError::EnvironmentInherited { name, value } => {
            assert_eq!(name, "LD_PRELOAD");
            assert_eq!(value, "/tmp/evil.so");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_child_that_inherits_a_descriptor_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.ambient.descriptors.push(Descriptor {
        fd: 9,
        target: "/run/host/audit.log".to_string(),
        survives_exec: true,
    });
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    match error {
        SpawnError::DescriptorInherited { fd, target } => {
            assert_eq!(fd, 9);
            assert_eq!(target, "/run/host/audit.log");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_child_that_changes_an_environment_variable_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut allowed = BTreeMap::new();
    allowed.insert("MODE".to_string(), "safe".to_string());
    let mut child = parent.clone();
    child
        .ambient
        .environment
        .insert("MODE".to_string(), "unsafe".to_string());
    let mut request = request_of(&parent);
    request.environment = Some(allowed);
    let error = spawn::check(&parent, &request, &child, CapabilityScope::Shared).unwrap_err();
    match error {
        SpawnError::EnvironmentChanged {
            name,
            expected,
            actual,
        } => {
            assert_eq!(name, "MODE");
            assert_eq!(expected, "safe");
            assert_eq!(actual, "unsafe");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_child_in_another_working_directory_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.ambient.working_directory = PathBuf::from("/home/user");
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        SpawnError::WorkingDirectoryInherited { .. }
    ));
}

#[test]
fn a_child_with_another_identity_is_refused() {
    let parent = parent_with(0b0110, 0b0110);
    let mut child = parent.clone();
    child.ambient.identity = Identity {
        uid: 0,
        gid: 0,
        groups: vec![0],
    };
    let error = spawn::check(
        &parent,
        &request_of(&parent),
        &child,
        CapabilityScope::Shared,
    )
    .unwrap_err();
    assert!(matches!(error, SpawnError::IdentityWidened { .. }));
}

#[test]
fn the_standard_descriptors_are_always_allowed() {
    let parent = parent_with(0b0110, 0b0110);
    assert!(spawn::check(
        &parent,
        &request_of(&parent),
        &parent,
        CapabilityScope::Shared
    )
    .is_ok());
}

// ---------------------------------------------------------------------
// The measurement of the real processes.
// ---------------------------------------------------------------------

#[test]
fn the_authority_of_the_calling_process_can_be_measured() {
    let authority = Authority::of_self().expect("the kernel reports the state");
    // The state is a real measurement: the process has a working
    // directory, an identity and at least the standard descriptors.
    assert!(!authority.ambient.working_directory.as_os_str().is_empty());
    assert!(authority.ambient.descriptors.iter().any(|d| d.fd == 0));
    assert!(authority.ambient.descriptors.iter().any(|d| d.fd == 1));
    assert!(authority.ambient.descriptors.iter().any(|d| d.fd == 2));
    // The environment is read from the kernel, not from the process.
    assert_eq!(
        authority.ambient.environment,
        read_own_environment(),
        "the measured environment is the one the kernel recorded"
    );
}

/// Read the environment of this process the same way the audit does.
fn read_own_environment() -> BTreeMap<String, String> {
    let mut bytes = Vec::new();
    File::open("/proc/self/environ")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let mut out = BTreeMap::new();
    for entry in bytes.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(entry);
        let Some((name, value)) = text.split_once('=') else {
            continue;
        };
        out.insert(name.to_string(), value.to_string());
    }
    out
}

#[test]
fn two_processes_of_the_same_user_namespace_share_the_capability_scope() {
    let scope = spawn::capability_scope(std::process::id(), std::process::id()).unwrap();
    assert_eq!(scope, CapabilityScope::Shared);
}

#[test]
fn a_descriptor_that_is_closed_on_exec_does_not_survive_it() {
    // The audit reads the close-on-exec flag from the kernel, so a
    // descriptor that Rust opened is not inherited by a child.
    let path =
        std::env::temp_dir().join(format!("northstar-task21-cloexec-{}", std::process::id()));
    fs::write(&path, b"x").unwrap();
    let file = File::open(&path).unwrap();
    let fd = file.as_raw_fd();
    let ambient = AmbientAuthority::of(std::process::id()).unwrap();
    let descriptor = ambient
        .descriptors
        .iter()
        .find(|descriptor| descriptor.fd == fd)
        .expect("the descriptor is open");
    assert!(
        !descriptor.survives_exec,
        "a descriptor of the host must not survive the execve of a child"
    );
    drop(file);
    let _ = fs::remove_file(&path);
}

// ---------------------------------------------------------------------
// The real child processes.
// ---------------------------------------------------------------------

#[test]
fn a_real_child_that_inherits_an_environment_variable_is_detected() {
    let files = Files::new();
    // The parent is measured before the child is started, so the plan
    // names exactly the environment the parent had.
    let parent = Authority::of_self().unwrap();
    let child = files.start_child(&[("LD_PRELOAD", "/tmp/evil.so")], &[]);
    let ambient = child.ambient();
    // The child really has the variable the parent did not have.
    assert_eq!(
        ambient.environment.get("LD_PRELOAD").map(String::as_str),
        Some("/tmp/evil.so"),
        "the child really inherited the variable"
    );
    // The plan names the variable the parent adds on purpose and the
    // variable the parent already had, but not the one that was smuggled
    // in.
    let error = spawn::check(
        &parent,
        &plan_of(&parent, &[(CHILD_ROLE, "child")]),
        &child.authority(),
        CapabilityScope::Shared,
    )
    .unwrap_err();
    match error {
        SpawnError::EnvironmentInherited { name, value } => {
            assert_eq!(name, "LD_PRELOAD");
            assert_eq!(value, "/tmp/evil.so");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_real_child_that_inherits_a_descriptor_is_detected() {
    let files = Files::new();
    let secret = files.0.join("host-audit.log");
    fs::write(&secret, b"the audit log of the host").unwrap();
    let parent = Authority::of_self().unwrap();
    // A descriptor that is not close-on-exec survives the execve of the
    // child. This is the leak the audit has to notice.
    let raw = CString::new(secret.as_os_str().as_bytes()).unwrap();
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "cannot open the descriptor to leak");
    let child = files.start_child(&[], &[fd]);
    let ambient = child.ambient();
    // The child really holds the descriptor the parent did not name.
    assert!(
        ambient
            .descriptors
            .iter()
            .any(|descriptor| descriptor.fd > 2 && descriptor.target.contains("host-audit.log")),
        "the child really inherited the descriptor: {ambient:?}"
    );
    let error = spawn::check(
        &parent,
        &plan_of(&parent, &[(CHILD_ROLE, "child")]),
        &child.authority(),
        CapabilityScope::Shared,
    )
    .unwrap_err();
    assert!(
        matches!(error, SpawnError::DescriptorInherited { .. }),
        "unexpected error: {error:?}"
    );
}

#[test]
fn a_real_child_that_inherits_nothing_extra_is_accepted() {
    let files = Files::new();
    let parent = Authority::of_self().unwrap();
    let child = files.start_child(&[], &[]);
    // The child holds no capability the parent does not hold: it inherited
    // them, which is not a widening.
    let scope = spawn::capability_scope(std::process::id(), child.child.id()).unwrap();
    assert_eq!(scope, CapabilityScope::Shared);
    assert!(spawn::check(
        &parent,
        &plan_of(&parent, &[(CHILD_ROLE, "child")]),
        &child.authority(),
        scope
    )
    .is_ok());
}

/// The child half of the inheritance tests.
///
/// The parent starts the test binary again in the child role. The child
/// tells the parent that it has been exec'd, so the parent can measure the
/// state the kernel recorded for it, and then it waits until the parent
/// closes the pipe. It never sleeps and never polls.
#[test]
fn the_child_process_waits_for_the_parent() {
    if std::env::var(CHILD_ROLE).as_deref() != Ok("child") {
        // The test also runs in the normal test suite, where there is no
        // child to wait for.
        return;
    }
    let mut stderr = std::io::stderr();
    writeln!(stderr, "{READY_MARKER}").expect("the parent reads this");
    stderr.flush().expect("the parent reads this");
    // The parent keeps the write end of the pipe open until it has
    // measured the child, so this blocks and never returns on its own.
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
}

// ---------------------------------------------------------------------
// The production spawn path.
// ---------------------------------------------------------------------

struct Fixture {
    host: BudgetHost,
    lifecycle: LifecycleAuthority,
    budgets: BudgetIssuer,
    runtime: WasmSandbox,
}

impl Fixture {
    fn process(&mut self, tools: u64) -> (ProcessId, GrantAuthority) {
        let domain = IsolationDomainId(nz(4));
        let spawn = self.lifecycle.grant(
            GrantId(nz(1)),
            ControllerId(nz(2)),
            LifecycleScope::Spawn(domain),
        );
        let budget_cap = self.budgets.grant(
            GrantId(nz(2)),
            ControllerId(nz(2)),
            BudgetScope::SetAtSpawn(domain),
        );
        let r = self
            .host
            .spawn(
                Some(&spawn),
                domain,
                ResourceLimits {
                    tool_calls: 0,
                    context_tokens: 0,
                    wall_time: Duration::ZERO,
                },
                Some(&budget_cap),
                Budget {
                    cpu: Duration::from_secs(3),
                    memory_bytes: 0,
                    tool_calls: tools,
                },
            )
            .unwrap();
        let id = r.lifecycle.transition.process.id;
        let run = self.lifecycle.grant(
            GrantId(nz(3)),
            ControllerId(nz(2)),
            LifecycleScope::Control(id, northstar_os_core::process_table::ControlCommand::Run),
        );
        self.host.start(id, Some(&run)).unwrap();
        (id, r.access_grants)
    }
    fn call(
        &mut self,
        process: ProcessId,
        module: &[u8],
        grants: CallGrants<'_>,
    ) -> Result<i32, northstar_os_host::budget_host::BudgetHostError> {
        self.host
            .invoke_wasm(&self.runtime, process, module, 12, 30_000, grants)
            .map(|out| out.output)
    }
}

#[test]
fn the_audited_spawn_still_runs_a_workload() {
    // The real spawn path audits what the worker inherited before the host
    // confirms the id maps. A worker that inherited nothing it may not
    // inherit runs the workload as before.
    let files = Files::new();
    let mut fixture = files.fixture();
    let (id, _) = fixture.process(1);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 3 i32.add))"#,
    );
    assert_eq!(
        fixture.call(id, &module, CallGrants::default()).unwrap(),
        15
    );
}
