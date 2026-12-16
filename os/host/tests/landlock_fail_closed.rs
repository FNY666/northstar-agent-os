//! Task 15: Landlock isolation is fail-closed.
//!
//! A caller that asks for Landlock isolation gets a hard error when the
//! kernel cannot provide it, and the workload does not run. The only way to
//! run without a ruleset is the named opt-out.

use std::{
    env,
    fs::{self, DirBuilder, File},
    io::{Read, Write},
    num::NonZeroU64,
    os::unix::fs::DirBuilderExt,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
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
    landlock::{Availability, Isolation, LandlockError, LandlockPolicy},
    wasm::{CallGrants, WasmError, WasmSandbox, WorkerEvent},
};

const FUEL: u64 = 30_000;
const CHILD_ENV: &str = "NORTHSTAR_LANDLOCK_CHILD";
const CHILD_ALLOWED: &str = "NORTHSTAR_LANDLOCK_ALLOWED";
const CHILD_DENIED: &str = "NORTHSTAR_LANDLOCK_DENIED";
const CHILD_MARK: &str = "landlock-enforced";

/// The wire constants the worker and the host share.
const SETUP: u8 = 7;
const GO: u8 = 8;
/// Every namespace the worker creates by default.
const FULL_SET: u8 = 63;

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
            "northstar-task15-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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

/// (a) Isolation was requested and the kernel cannot provide it: the host
/// returns a hard error and the workload is never started.
#[test]
fn requested_isolation_without_landlock_is_a_hard_error_and_nothing_runs() {
    let files = Files::new();
    let started = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&started);
    let mut f = files.fixture(
        worker()
            .with_landlock_availability(Availability::Recorded(0))
            .with_observer(move |event| {
                if matches!(event, WorkerEvent::Ready { .. }) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }),
    );
    let (id, _) = f.process(4);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    );
    let error = f
        .call(id, &module)
        .expect_err("an unavailable Landlock must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::Landlock(LandlockError::Unsupported { abi })) => {
            assert_eq!(abi, 0);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    // The worker was never started and no guest code was interpreted.
    assert_eq!(started.load(Ordering::SeqCst), 0);
    assert!(f.host.wasm_completions().unwrap().is_empty());
    assert!(f.host.wasm_host_calls().unwrap().is_empty());
}

/// The host does not take the worker's word for it: a worker that reports
/// no ruleset while the host required one is refused, and nothing runs.
#[test]
fn a_worker_without_a_ruleset_is_refused_while_the_host_required_one() {
    let files = Files::new();
    let fake = files.0.join("fake-worker");
    // A ready frame that claims "no ruleset": READY, VERSION, landlock
    // disabled, seccomp applied, namespaces disabled, no namespace set,
    // and the capability state of a worker that dropped its privileges.
    fs::write(
        &fake,
        "#!/bin/sh\nprintf '\\000\\000\\000\\057\\001\\001\\000\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001'\n",
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    // The fake worker never creates a namespace, so the host does not ask
    // for one: the namespace state of the frame has to match the opt-out.
    let mut f = files.fixture(WasmSandbox::new(&fake).without_namespaces());
    let (id, _) = f.process(4);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    );
    let error = f
        .call(id, &module)
        .expect_err("a worker without a ruleset must not run the workload");
    assert!(
        matches!(error, BudgetHostError::Wasm(WasmError::IsolationNotApplied)),
        "unexpected error: {error:?}"
    );
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// (b) Isolation was requested and the kernel supports it: the ruleset is
/// applied and the workload runs under it.
#[test]
fn requested_isolation_applies_a_ruleset_and_the_workload_runs() {
    let files = Files::new();
    let mut f = files.fixture(worker());
    let (id, _) = f.process(4);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    );
    // The host refuses to start a worker that cannot prove its ruleset, so
    // a successful call means the worker installed one.
    assert_eq!(f.call(id, &module).unwrap(), 12);
    assert_eq!(f.host.wasm_completions().unwrap().len(), 1);
}

/// (b) The ruleset itself denies what is not on the allowlist. The check
/// runs in a child process because a Landlock domain cannot be undone.
#[test]
fn a_ruleset_denies_every_path_outside_the_allowlist() {
    let files = Files::new();
    let allowed = files.0.join("scratch");
    let denied = files.0.join("outside.txt");
    fs::write(&denied, b"secret").unwrap();
    let allowed_file = allowed.join("allowed.txt");
    fs::write(&allowed_file, b"public").unwrap();
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", "landlock_child_helper", "--nocapture"])
        .env(CHILD_ENV, "1")
        .env(CHILD_ALLOWED, &allowed)
        .env(CHILD_DENIED, &denied)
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

/// The child half of the check above. It applies a ruleset to itself and
/// then probes what the kernel allows.
#[test]
fn landlock_child_helper() {
    if env::var(CHILD_ENV).is_err() {
        return;
    }
    let allowed = env::var(CHILD_ALLOWED).unwrap();
    let denied = env::var(CHILD_DENIED).unwrap();
    let policy = LandlockPolicy {
        read_paths: vec![PathBuf::from(&allowed)],
        write_paths: Vec::new(),
    };
    let outcome =
        northstar_os_host::landlock::enforce(Availability::Kernel, Isolation::Required, &policy)
            .expect("the kernel must be able to enforce the ruleset");
    assert!(outcome.applied);
    assert_eq!(outcome.rules, 1);
    // Inside the allowlist the path is still readable.
    assert!(File::open(Path::new(&allowed).join("allowed.txt")).is_ok());
    // Outside it the kernel denies the access.
    let error = File::open(&denied).expect_err("the denied path must not open");
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    println!("{CHILD_MARK}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    // The domain cannot be undone, so leave before the harness does more.
    std::process::exit(0);
}

/// A rule that cannot be granted is a hard failure, not a smaller policy.
#[test]
fn a_rule_that_cannot_be_granted_stops_the_workload() {
    let files = Files::new();
    let mut f = files.fixture(worker().with_landlock_policy(LandlockPolicy {
        read_paths: vec![files.0.join("does-not-exist")],
        write_paths: Vec::new(),
    }));
    let (id, _) = f.process(4);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    );
    let error = f
        .call(id, &module)
        .expect_err("a partial policy must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::IsolationFailed { reason }) => {
            assert!(reason.contains("landlock rule for"), "{reason}");
            assert!(reason.contains("does-not-exist"), "{reason}");
            assert!(reason.contains("refusing to run the workload"), "{reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// The worker reports the failure itself when the ruleset cannot be built.
#[test]
fn the_worker_names_the_reason_it_refused_to_run() {
    // The worker establishes its namespaces first and asks the host for the
    // id maps, so the helper has to answer before the ruleset is built.
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(["--isolation=required", "--allow-read=/nonexistent-task15"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker runs");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let payload = read_frame(&mut stdout);
    if payload.first() == Some(&SETUP) {
        // The helper is the parent of the worker, so it may write the id
        // maps of the user namespace the worker created.
        assert_eq!(
            payload.len(),
            6,
            "a setup frame carries the pid and the set"
        );
        let pid = u32::from_le_bytes(payload[1..5].try_into().unwrap());
        assert_eq!(payload[5], FULL_SET, "the worker announces its set");
        write_id_maps(pid);
        send_frame(&mut stdin, &[GO]);
    }
    drop(stdin);
    let status = child.wait().expect("the worker exits");
    assert_eq!(status.code(), Some(126));
    // The reason travels over the protocol pipe: standard error is closed
    // by the lockdown before the ruleset is built.
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).expect("the reason");
    let stdout = String::from_utf8_lossy(&rest);
    assert!(
        stdout.contains("landlock rule for /nonexistent-task15 failed"),
        "unexpected output: {stdout}"
    );
    assert!(stdout.contains("refusing to run the workload"));
}

/// Read one length prefixed frame.
fn read_frame(reader: &mut impl Read) -> Vec<u8> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).expect("a frame");
    let len = u32::from_be_bytes(header) as usize;
    // A failure frame carries the reason in words, so it is longer than
    // the fixed size frames.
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

/// Write the id maps of a child user namespace. The helper is the parent of
/// the worker, so it may write them.
fn write_id_maps(pid: u32) {
    // SAFETY: geteuid and getegid take no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    fs::write(format!("/proc/{pid}/setgroups"), "deny\n").expect("setgroups");
    fs::write(format!("/proc/{pid}/uid_map"), format!("{uid} {uid} 1\n")).expect("uid map");
    fs::write(format!("/proc/{pid}/gid_map"), format!("{gid} {gid} 1\n")).expect("gid map");
}

/// The named opt-out is the only way to run without a ruleset.
#[test]
fn only_the_named_opt_out_runs_without_a_ruleset() {
    let files = Files::new();
    let mut f = files.fixture(worker().without_landlock());
    let (id, _) = f.process(4);
    let module = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 1 i32.add))"#,
    );
    assert_eq!(f.call(id, &module).unwrap(), 12);
}
