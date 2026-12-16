//! Task 16: the seccomp filter is fail-closed and the network is closed.
//!
//! A caller that asks for the syscall filter gets a hard error when the
//! kernel cannot install it, and the workload does not run. The only way to
//! run without a filter is the named opt-out, and it is visible in the ready
//! frame.

use std::{
    env,
    fs::{self, DirBuilder},
    io::{Read, Write},
    num::NonZeroU64,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use northstar_os_core::{
    budget::{Budget, BudgetIssuer, BudgetScope},
    permissions::{GrantAuthority, GrantId, IssuerId},
    process::{IsolationDomainId, ProcessId},
    process_table::{ControlCommand, ControllerId, LifecycleAuthority, LifecycleScope},
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{HostAnchor, ReceiptAudit},
    budget_host::{BudgetHost, BudgetHostError},
    seccomp::{SeccompAvailability, SeccompError, SeccompIsolation},
    wasm::{CallGrants, WasmError, WasmSandbox, WorkerEvent},
};

const FUEL: u64 = 30_000;
const CHILD_ENV: &str = "NORTHSTAR_SECCOMP_CHILD";
const CHILD_MARK: &str = "seccomp-network-denied";

/// The wire constants the worker and the host share.
const READY: u8 = 1;
const VERSION: u8 = 1;
const LANDLOCK_APPLIED: u8 = 1;
const LANDLOCK_DISABLED: u8 = 0;
const SECCOMP_APPLIED: u8 = 1;
const SECCOMP_DISABLED: u8 = 0;
const NAMESPACE_APPLIED: u8 = 1;
const NAMESPACE_DISABLED: u8 = 0;
const FAIL: u8 = 6;
const FAIL_SECCOMP_UNSUPPORTED: u8 = 2;
const FAIL_SECCOMP_INSTALL: u8 = 3;
const SETUP: u8 = 7;
const GO: u8 = 8;
/// Every namespace the worker creates by default.
const FULL_SET: u8 = 63;
/// The length of the ready frame: the six state bytes and the capability
/// state the worker measured for itself.
const READY_FRAME: usize = 47;

/// Build a ready frame.
///
/// The last 41 bytes are the evidence of the privilege drop: the five
/// capability masks (inheritable, permitted, effective, ambient and
/// bounding) and the `PR_SET_NO_NEW_PRIVS` flag.
fn ready_frame(landlock: u8, seccomp: u8, namespace: u8, namespace_set: u8) -> Vec<u8> {
    let mut frame = vec![READY, VERSION, landlock, seccomp, namespace, namespace_set];
    // The five masks, all empty: the worker holds nothing.
    frame.extend_from_slice(&[0u8; 40]);
    // The privileges are locked.
    frame.push(1);
    assert_eq!(frame.len(), READY_FRAME);
    frame
}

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
        let root = env::temp_dir().join(format!(
            "northstar-task16-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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
    fn fixture(&self, sandbox: WasmSandbox) -> Fixture {
        let (host, lifecycle, budgets) = BudgetHost::new(
            IssuerId(nz(69)),
            self.audit(true),
            self.0.join("external-tool"),
        )
        .unwrap();
        Fixture {
            host,
            lifecycle,
            budgets,
            runtime: sandbox,
        }
    }
    /// A stand-in worker that answers with one fixed frame.
    fn fake_worker(&self, name: &str, frame: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        let mut script = String::from("#!/bin/sh\nprintf '");
        // The wire format is a four byte length followed by the payload.
        for byte in (frame.len() as u32).to_be_bytes().iter().chain(frame) {
            script.push_str(&format!("\\{byte:03o}"));
        }
        script.push_str("'\n");
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    host: BudgetHost,
    lifecycle: LifecycleAuthority,
    budgets: BudgetIssuer,
    runtime: WasmSandbox,
}
impl Fixture {
    fn process(&mut self, tools: u64) -> (ProcessId, GrantAuthority) {
        let domain = IsolationDomainId(nz(3));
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
        let spawned = self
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
        let id = spawned.lifecycle.transition.process.id;
        let run = self.lifecycle.grant(
            GrantId(nz(3)),
            ControllerId(nz(2)),
            LifecycleScope::Control(id, ControlCommand::Run),
        );
        self.host.start(id, Some(&run)).unwrap();
        (id, spawned.access_grants)
    }
    fn call(&mut self, process: ProcessId, module: &[u8]) -> Result<i32, BudgetHostError> {
        self.host
            .invoke_wasm(
                &self.runtime,
                process,
                module,
                11,
                FUEL,
                CallGrants::default(),
            )
            .map(|out| out.output)
    }
}

fn worker() -> WasmSandbox {
    WasmSandbox::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
}

fn module() -> Vec<u8> {
    wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    )
}

/// Read the first frame a worker sends, and complete the id map handshake if
/// the worker asks for it.
fn worker_frame(args: &[&str]) -> Vec<u8> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut payload = read_frame(&mut stdout);
    if payload.first() == Some(&SETUP) {
        // The worker created its user namespace and asks the host to write
        // the id maps. The helper is its parent, so it may write them.
        assert_eq!(
            payload.len(),
            6,
            "a setup frame carries the pid and the set"
        );
        let pid = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        assert_eq!(payload[5], FULL_SET, "the worker announces its set");
        write_id_maps(pid);
        send_frame(&mut stdin, &[GO]);
        payload = read_frame(&mut stdout);
    }
    // Closing the input ends the worker; it never got a module.
    drop(stdin);
    let _ = child.wait();
    payload
}

/// Read one length prefixed frame.
fn read_frame(reader: &mut impl Read) -> Vec<u8> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).expect("a frame");
    let len = u32::from_be_bytes(header) as usize;
    assert!(len <= 64, "unexpected frame length {len}");
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).expect("a frame");
    payload
}

/// Write one length prefixed frame.
fn send_frame(writer: &mut impl Write, payload: &[u8]) {
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("a frame");
    writer.write_all(payload).expect("a frame");
    writer.flush().expect("a frame");
}

/// Write the id maps of a worker that asked for them.
///
/// The helper is the parent of the worker and shares its user namespace, so
/// it is allowed to write the maps of the new user namespace exactly once.
fn write_id_maps(pid: u32) {
    // SAFETY: geteuid takes no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    fs::write(format!("/proc/{pid}/setgroups"), "deny\n").expect("setgroups");
    fs::write(format!("/proc/{pid}/uid_map"), format!("{uid} {uid} 1\n")).expect("uid map");
    fs::write(format!("/proc/{pid}/gid_map"), format!("{gid} {gid} 1\n")).expect("gid map");
}

/// (a) The filter refuses the network: a TCP socket cannot be created and an
/// inherited socket cannot be connected.
#[test]
fn the_filter_refuses_a_tcp_socket_and_an_outgoing_connection() {
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", "seccomp_child_helper", "--nocapture"])
        .env(CHILD_ENV, "1")
        .output()
        .expect("the child probe runs");
    assert!(
        output.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(CHILD_MARK),
        "child did not report enforcement: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The child half of the check above. It installs the worker filter and then
/// probes what the kernel still allows.
#[test]
fn seccomp_child_helper() {
    if env::var(CHILD_ENV).is_err() {
        return;
    }
    // A socket created before the filter exists: the filter must still
    // refuse to use it for an outgoing connection.
    // SAFETY: a plain socket call with constant arguments.
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(socket >= 0, "the socket was created before the filter");
    // An unprivileged process may only install a filter after this call.
    northstar_os_host::seccomp::set_no_new_privs().expect("no_new_privs is set");
    let policy = northstar_os_host::seccomp::worker_policy();
    northstar_os_host::seccomp::install(policy.program()).expect("the filter installs");
    fn denied(rc: libc::c_long) -> bool {
        rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    let mut address = [0u8; 16];
    // SAFETY: deliberate raw syscall probes with valid pointers.
    unsafe {
        assert!(
            denied(libc::syscall(
                libc::SYS_socket,
                libc::AF_INET,
                libc::SOCK_STREAM,
                0
            )),
            "socket() must be refused"
        );
        assert!(
            denied(libc::syscall(
                libc::SYS_connect,
                socket,
                address.as_mut_ptr(),
                16usize
            )),
            "connect() must be refused"
        );
        assert!(
            denied(libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                c"/".as_ptr(),
                libc::O_RDONLY,
                0
            )),
            "openat() must be refused"
        );
    }
    println!("{CHILD_MARK}");
    let _ = std::io::stdout().flush();
    // The filter cannot be undone, so leave before the harness does more.
    std::process::exit(0);
}

/// (a) The worker reports the filter as in force, and its own self-check
/// refused a socket and a connection before it accepted the module.
#[test]
fn the_worker_reports_the_filter_and_the_workload_runs_under_it() {
    let frame = worker_frame(&["--isolation=required", "--seccomp=required"]);
    assert_eq!(
        frame,
        ready_frame(
            LANDLOCK_APPLIED,
            SECCOMP_APPLIED,
            NAMESPACE_APPLIED,
            FULL_SET
        ),
        "the worker must report both isolations and the namespace set"
    );
    let files = Files::new();
    let mut f = files.fixture(worker());
    let (id, _) = f.process(4);
    assert_eq!(f.call(id, &module()).unwrap(), 12);
    assert_eq!(f.host.wasm_completions().unwrap().len(), 1);
}

/// (b) The kernel cannot install a filter: the host refuses before it starts
/// anything.
#[test]
fn a_kernel_without_seccomp_is_a_hard_error_and_nothing_runs() {
    let files = Files::new();
    let started = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&started);
    let mut f = files.fixture(
        worker()
            .with_seccomp_availability(SeccompAvailability::Recorded(false))
            .with_observer(move |event| {
                if matches!(event, WorkerEvent::Ready { .. }) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }),
    );
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("an unavailable seccomp must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::Seccomp(SeccompError::Unsupported)) => {}
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(started.load(Ordering::SeqCst), 0);
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// (b) The installation fails inside the worker: the worker reports it and
/// the host never sees a ready frame.
#[test]
fn a_failed_installation_aborts_startup_before_the_workload_runs() {
    let files = Files::new();
    // A worker that reports a failed installation instead of a ready frame.
    let mut frame = vec![FAIL, FAIL_SECCOMP_INSTALL];
    frame.extend_from_slice(&1i32.to_le_bytes());
    let fake = files.fake_worker("failing-worker", &frame);
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a failed installation must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::Seccomp(SeccompError::InstallFailed { errno })) => {
            assert_eq!(errno, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// (b) The same for a kernel that cannot do seccomp at all.
#[test]
fn a_worker_that_reports_an_unsupported_kernel_is_refused() {
    let files = Files::new();
    let mut frame = vec![FAIL, FAIL_SECCOMP_UNSUPPORTED];
    frame.extend_from_slice(&0i32.to_le_bytes());
    let fake = files.fake_worker("unsupported-worker", &frame);
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("an unsupported kernel must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::Seccomp(SeccompError::Unsupported)) => {}
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// The host does not take the worker's word for it: a worker that reports no
/// filter while the host required one is refused.
#[test]
fn a_worker_without_a_filter_is_refused_while_the_host_required_one() {
    let files = Files::new();
    let fake = files.fake_worker(
        "unfiltered-worker",
        &ready_frame(LANDLOCK_APPLIED, SECCOMP_DISABLED, NAMESPACE_DISABLED, 0),
    );
    // The fake worker never creates a namespace, so the host does not ask
    // for one: the namespace state of the frame has to match the opt-out.
    let mut f = files.fixture(WasmSandbox::new(fake).without_namespaces());
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker without a filter must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::SeccompNotApplied) => {}
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// (c) The named opt-out works and is visibly distinct in the ready frame.
#[test]
fn only_the_named_opt_out_runs_without_a_filter() {
    let frame = worker_frame(&["--isolation=required", "--seccomp=disabled"]);
    assert_eq!(
        frame,
        ready_frame(
            LANDLOCK_APPLIED,
            SECCOMP_DISABLED,
            NAMESPACE_APPLIED,
            FULL_SET
        ),
        "the opt-out must be visible in the ready frame"
    );
    let files = Files::new();
    let mut f = files.fixture(worker().without_seccomp());
    let (id, _) = f.process(4);
    assert_eq!(f.call(id, &module()).unwrap(), 12);
    assert_eq!(f.host.wasm_completions().unwrap().len(), 1);
}

/// The host accepts a worker that reports no filter only when it asked for
/// that itself.
#[test]
fn the_host_accepts_a_disabled_filter_only_when_it_asked_for_it() {
    let files = Files::new();
    let fake = files.fake_worker(
        "unfiltered-worker",
        &ready_frame(LANDLOCK_APPLIED, SECCOMP_DISABLED, NAMESPACE_DISABLED, 0),
    );
    let mut f = files.fixture(
        WasmSandbox::new(fake)
            .without_seccomp()
            .without_namespaces(),
    );
    let (id, _) = f.process(4);
    // The fake worker does not answer a module, so the call fails, but it
    // must fail with the protocol, not with a missing filter.
    let error = f
        .call(id, &module())
        .expect_err("the fake worker ends the call");
    assert!(
        !matches!(error, BudgetHostError::Wasm(WasmError::SeccompNotApplied)),
        "unexpected error: {error:?}"
    );
}

/// The isolation knobs are independent: asking for the filter without
/// Landlock is allowed and the other way round too.
#[test]
fn the_two_isolations_are_independent() {
    let frame = worker_frame(&["--isolation=disabled", "--seccomp=required"]);
    assert_eq!(
        frame,
        ready_frame(
            LANDLOCK_DISABLED,
            SECCOMP_APPLIED,
            NAMESPACE_APPLIED,
            FULL_SET
        )
    );
    let frame = worker_frame(&["--isolation=required", "--seccomp=disabled"]);
    assert_eq!(
        frame,
        ready_frame(
            LANDLOCK_APPLIED,
            SECCOMP_DISABLED,
            NAMESPACE_APPLIED,
            FULL_SET
        )
    );
    // The opt-out is named on the command line; an unknown one is refused.
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(["--seccomp=maybe"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let status = child.wait().expect("the worker exits");
    assert_eq!(status.code(), Some(126));
}

/// The default of the host is the strict one.
#[test]
fn the_default_asks_for_both_isolations() {
    let frame = worker_frame(&[]);
    assert_eq!(
        frame,
        ready_frame(
            LANDLOCK_APPLIED,
            SECCOMP_APPLIED,
            NAMESPACE_APPLIED,
            FULL_SET
        )
    );
    let _ = SeccompIsolation::Required;
}
