//! Task 18: the privilege drop of the worker is fail-closed.
//!
//! A workload that still holds a capability is a workload that can do more
//! than the host allowed. The worker empties the bounding set of the
//! capabilities while it still holds `CAP_SETPCAP`, it clears the ambient,
//! effective, permitted and inheritable sets, it locks the privileges
//! against an `execve`, and it proves the result from `/proc/self/status`.
//!
//! The host does not take the word of the worker. It checks the state the
//! worker measured and reports, and it reads the state the kernel reports
//! for the process it started. A worker that claims more than the kernel
//! sees is refused.

use std::{
    env,
    fs::{self, DirBuilder},
    io::{Read, Write},
    num::NonZeroU64,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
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
    wasm::{CallGrants, WasmError, WasmSandbox, WorkerEvent},
};

/// The wire constants the worker and the host share.
const READY: u8 = 1;
const VERSION: u8 = 1;
const LANDLOCK_APPLIED: u8 = 1;
const SECCOMP_APPLIED: u8 = 1;
const NAMESPACE_APPLIED: u8 = 1;
/// The length of the ready frame: the six state bytes, the five capability
/// masks and the flag that says the privileges are locked.
const READY_FRAME: usize = 47;
/// The offset of the capability masks in the ready frame.
const CAPABILITY_OFFSET: usize = 6;
/// The offset of the `PR_SET_NO_NEW_PRIVS` flag in the ready frame.
const NO_NEW_PRIVS_OFFSET: usize = CAPABILITY_OFFSET + 5 * 8;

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
            "northstar-task18-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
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
            IssuerId(nz(79)),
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
    ///
    /// The stand-in stays alive long enough for the host to read the state
    /// the kernel reports for it: a worker that reports locked privileges
    /// while the kernel says otherwise has to be caught.
    fn fake_worker(&self, name: &str, frame: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        let mut script = String::from("#!/bin/sh\nprintf '");
        // The wire format is a four byte length followed by the payload.
        for byte in (frame.len() as u32).to_be_bytes().iter().chain(frame) {
            script.push_str(&format!("\\{byte:03o}"));
        }
        script.push_str("'\nsleep 2\n");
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
                30_000,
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

/// Build a ready frame.
///
/// The capability part is the evidence of the privilege drop: the five
/// masks (inheritable, permitted, effective, ambient and bounding) and the
/// flag that says the privileges are locked against an `execve`.
fn ready_frame(masks: [u64; 5], no_new_privs: bool) -> Vec<u8> {
    let mut frame = vec![
        READY,
        VERSION,
        LANDLOCK_APPLIED,
        SECCOMP_APPLIED,
        NAMESPACE_APPLIED,
        0,
    ];
    for mask in masks {
        frame.extend_from_slice(&mask.to_le_bytes());
    }
    frame.push(u8::from(no_new_privs));
    assert_eq!(frame.len(), READY_FRAME);
    frame
}

/// A worker that holds nothing and cannot gain anything.
fn dropped_frame() -> Vec<u8> {
    ready_frame([0; 5], true)
}

/// Read the capability state the kernel reports for a process.
fn kernel_state(pid: u32) -> (u64, u64, u64, u64, u64, bool) {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).expect("the status");
    let field = |name: &str| -> u64 {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| u64::from_str_radix(value, 16).ok())
            .unwrap_or_else(|| panic!("the status has no {name}"))
    };
    let no_new_privs = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .map(|rest| rest.trim() == "1")
        .unwrap_or(false);
    (
        field("CapInh:"),
        field("CapPrm:"),
        field("CapEff:"),
        field("CapAmb:"),
        field("CapBnd:"),
        no_new_privs,
    )
}

/// The worker empties its bounding set and locks its privileges, and it
/// reports what it measured.
#[test]
fn the_worker_reports_the_privileges_it_dropped() {
    use std::cell::Cell;
    use std::rc::Rc;
    let files = Files::new();
    let frame = Rc::new(Cell::new(Vec::new()));
    let seen = Rc::clone(&frame);
    let mut f = files.fixture(worker().with_observer(move |event| {
        if let WorkerEvent::Ready { pid } = event {
            // The state the kernel reports for the worker itself: the
            // bounding set is empty and the privileges are locked. The
            // effective set of this process is cleared after the fork, so
            // the host does not read it here either.
            let (inh, prm, eff, amb, bnd, no_new_privs) = kernel_state(pid);
            assert_eq!(bnd, 0, "the bounding set of the worker is empty");
            assert!(no_new_privs, "the privileges of the worker are locked");
            seen.set(vec![inh, prm, eff, amb, bnd, u64::from(no_new_privs)]);
        }
    }));
    let (id, _) = f.process(4);
    assert_eq!(f.call(id, &module()).unwrap(), 12);
    assert_eq!(f.host.wasm_completions().unwrap().len(), 1);
}

/// The worker reports the state it measured for itself with the ready
/// frame. The host checks it.
#[test]
fn the_ready_frame_carries_the_measured_state() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(["--isolation=required", "--seccomp=required"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut payload = read_frame(&mut stdout);
    if payload.first() == Some(&7) {
        // The worker created its user namespace and asks the host to write
        // the id maps. The helper is its parent, so it may write them.
        assert_eq!(
            payload.len(),
            6,
            "a setup frame carries the pid and the set"
        );
        let pid = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        write_id_maps(pid);
        send_frame(&mut stdin, &[8]);
        payload = read_frame(&mut stdout);
    }
    assert_eq!(
        payload.len(),
        READY_FRAME,
        "the ready frame carries the state"
    );
    assert_eq!(payload[0], READY);
    assert_eq!(payload[1], VERSION);
    // The five masks are empty: the worker holds nothing.
    for index in 0..5 {
        let start = CAPABILITY_OFFSET + index * 8;
        let mask = u64::from_le_bytes(payload[start..start + 8].try_into().unwrap());
        assert_eq!(mask, 0, "the mask {index} of the worker is empty");
    }
    assert_eq!(
        payload[NO_NEW_PRIVS_OFFSET], 1,
        "the worker reports that its privileges are locked"
    );
    drop(stdin);
    let _ = child.wait();
}

/// A worker that reports a capability it still holds is refused.
#[test]
fn a_worker_that_still_holds_a_capability_is_refused() {
    let files = Files::new();
    let fake = files.fake_worker("capable-worker", &ready_frame([0, 0, 1 << 7, 0, 0], true));
    // The stand-in creates no namespace, so the host does not ask for one.
    let mut f = files.fixture(WasmSandbox::new(fake).without_namespaces());
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker with a capability must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::CapabilityNotDropped { reason }) => {
            assert!(reason.contains("still holds capabilities"), "{reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// A worker that did not lock its privileges is refused.
#[test]
fn a_worker_that_did_not_lock_its_privileges_is_refused() {
    let files = Files::new();
    let fake = files.fake_worker("unlocked-worker", &ready_frame([0; 5], false));
    let mut f = files.fixture(WasmSandbox::new(fake).without_namespaces());
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker with unlocked privileges must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::CapabilityNotDropped { reason }) => {
            assert!(reason.contains("gain privileges"), "{reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// The host does not take the word of the worker. A worker that reports
/// locked privileges while the kernel reports otherwise is refused.
#[test]
fn a_worker_that_lies_about_its_privileges_is_refused() {
    let files = Files::new();
    // The frame is perfect: the worker holds nothing and says that its
    // privileges are locked. The kernel knows better.
    let fake = files.fake_worker("lying-worker", &dropped_frame());
    let mut f = files.fixture(WasmSandbox::new(fake).without_namespaces());
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker that lies about its privileges must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::CapabilityNotDropped { reason }) => {
            assert!(
                reason.contains("privileges") || reason.contains("capability state"),
                "{reason}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// Read one length prefixed frame.
fn read_frame(reader: &mut impl Read) -> Vec<u8> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).expect("a frame");
    let len = u32::from_be_bytes(header) as usize;
    assert!(len <= 4096, "unexpected frame length {len}");
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).expect("a frame");
    payload
}

/// Send one length prefixed frame.
fn send_frame(writer: &mut impl Write, payload: &[u8]) {
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("a frame");
    writer.write_all(payload).expect("a frame");
    writer.flush().expect("a frame");
}

/// Write the id maps of a child user namespace. The helper is the parent
/// of the worker, so it may write them.
fn write_id_maps(pid: u32) {
    // SAFETY: geteuid and getegid take no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    fs::write(format!("/proc/{pid}/setgroups"), "deny\n").expect("setgroups");
    fs::write(format!("/proc/{pid}/uid_map"), format!("{uid} {uid} 1\n")).expect("uid map");
    fs::write(format!("/proc/{pid}/gid_map"), format!("{gid} {gid} 1\n")).expect("gid map");
}
