//! Task 17: the namespace isolation is fail-closed.
//!
//! A caller that asks for namespaces gets a hard error when the kernel or
//! the worker cannot provide them, and the workload does not run. The host
//! does not take the word of the worker: it reads the namespaces of the
//! worker itself, it checks the exact set that was asked for, and it refuses
//! a worker that works on a different set.

use std::{
    env,
    fs::{self, DirBuilder},
    io::Read,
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
    namespace::{NamespaceAvailability, NamespaceError, NamespaceSet},
    wasm::{CallGrants, WasmError, WasmSandbox, WorkerEvent},
};

/// Every namespace of the default set.
const FULL_SET: u8 = 63;
/// The user namespace alone.
const USER_ONLY: u8 = 1;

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
            "northstar-task17-{}-{}",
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
    fn fake_worker(&self, name: &str, script: &str) -> PathBuf {
        let path = self.0.join(name);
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

/// A request that is not satisfiable is refused before a worker starts.
#[test]
fn an_unsatisfiable_request_never_starts_a_worker() {
    let cases: Vec<(&str, NamespaceSet)> = vec![
        ("an empty set", NamespaceSet::none()),
        (
            "a set without a user namespace",
            NamespaceSet {
                user: false,
                mount: true,
                pid: true,
                network: true,
                ipc: true,
                uts: true,
            },
        ),
        (
            "a pid namespace without a mount namespace",
            NamespaceSet {
                user: true,
                mount: false,
                pid: true,
                network: false,
                ipc: false,
                uts: false,
            },
        ),
    ];
    for (name, set) in cases {
        let files = Files::new();
        let started = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&started);
        let mut f = files.fixture(
            worker()
                .with_namespace_set(set)
                .with_observer(move |event| {
                    if matches!(event, WorkerEvent::Ready { .. }) {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                }),
        );
        let (id, _) = f.process(4);
        let error = f
            .call(id, &module())
            .expect_err("an unsatisfiable request must not run the workload");
        match error {
            BudgetHostError::Wasm(WasmError::Namespace(NamespaceError::InvalidRequest {
                ..
            })) => {}
            other => panic!("{name}: unexpected error: {other:?}"),
        }
        assert_eq!(
            started.load(Ordering::SeqCst),
            0,
            "{name}: a worker started"
        );
        assert!(f.host.wasm_completions().unwrap().is_empty(), "{name}");
    }
}

/// The opt-out and a named set contradict each other.
#[test]
fn the_opt_out_and_a_named_set_cannot_stand_next_to_each_other() {
    let files = Files::new();
    let mut f = files.fixture(
        worker()
            .without_namespaces()
            .with_namespace_set(NamespaceSet::full()),
    );
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a contradiction must not run the workload");
    assert!(
        matches!(
            error,
            BudgetHostError::Wasm(WasmError::Namespace(NamespaceError::InvalidRequest { .. }))
        ),
        "unexpected error: {error:?}"
    );
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// A kernel that does not allow the namespaces is a hard error.
#[test]
fn a_kernel_without_namespaces_is_a_hard_error_and_nothing_runs() {
    let files = Files::new();
    let started = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&started);
    let mut f = files.fixture(
        worker()
            .with_namespace_availability(NamespaceAvailability::Recorded(false))
            .with_observer(move |event| {
                if matches!(event, WorkerEvent::Ready { .. }) {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }),
    );
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("an unavailable namespace must not run the workload");
    assert!(
        matches!(
            error,
            BudgetHostError::Wasm(WasmError::Namespace(NamespaceError::Unsupported))
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(started.load(Ordering::SeqCst), 0);
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// A worker that skips the handshake cannot be checked, so it is refused.
#[test]
fn a_worker_that_skips_the_handshake_is_refused() {
    let files = Files::new();
    // A ready frame that claims the full set without asking for the id maps.
    let fake = files.fake_worker(
        "skipping-worker",
        "#!/bin/sh\nprintf '\\000\\000\\000\\057\\001\\001\\001\\001\\001\\077\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001'\n",
    );
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker that skips the handshake must not run the workload");
    assert!(
        matches!(error, BudgetHostError::Wasm(WasmError::Protocol)),
        "unexpected error: {error:?}"
    );
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// A worker that asks for the id maps of another process is refused.
#[test]
fn a_worker_that_asks_for_the_maps_of_another_process_is_refused() {
    let files = Files::new();
    // A setup frame that names the process with the pid 1, which is not the
    // worker itself.
    let fake = files.fake_worker(
        "foreign-worker",
        "#!/bin/sh\nprintf '\\000\\000\\000\\006\\007\\001\\000\\000\\000\\077'\n",
    );
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker with a foreign pid must not run the workload");
    assert!(
        matches!(error, BudgetHostError::Wasm(WasmError::Protocol)),
        "unexpected error: {error:?}"
    );
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// A worker that works on a different set than the host asked for is
/// refused, even when it says so honestly.
#[test]
fn a_worker_that_works_on_another_set_is_refused() {
    let files = Files::new();
    // A setup frame that claims the user namespace alone while the host
    // asked for all of them.
    let fake = files.fake_worker(
        "narrow-worker",
        "#!/bin/sh\nprintf '\\000\\000\\000\\006\\007\\000\\000\\000\\000\\001'\n",
    );
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker with another set must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::NamespaceSetMismatch { expected, actual }) => {
            assert_eq!(expected, FULL_SET);
            assert_eq!(actual, USER_ONLY);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// The host does not take the word of the worker. A worker that claims the
/// set but still shares the namespaces of the host is refused.
#[test]
fn a_worker_that_claims_the_set_but_shares_the_host_namespaces_is_refused() {
    let files = Files::new();
    // A setup frame with the pid of the worker itself and the set the host
    // asked for. The worker is a plain shell: it is in the namespaces of
    // the host.
    let fake = files.fake_worker(
        "lying-worker",
        "#!/bin/sh\n\
         p=$$\n\
         b0=$(( p % 256 ))\n\
         b1=$(( (p / 256) % 256 ))\n\
         b2=$(( (p / 65536) % 256 ))\n\
         b3=$(( (p / 16777216) % 256 ))\n\
         printf '\\000\\000\\000\\006\\007'\n\
         printf \"$(printf '\\\\%03o' $b0)$(printf '\\\\%03o' $b1)$(printf '\\\\%03o' $b2)$(printf '\\\\%03o' $b3)\"\n\
         printf '\\077'\n",
    );
    let mut f = files.fixture(WasmSandbox::new(fake));
    let (id, _) = f.process(4);
    let error = f
        .call(id, &module())
        .expect_err("a worker that shares the host namespaces must not run the workload");
    match error {
        BudgetHostError::Wasm(WasmError::Namespace(NamespaceError::SelfCheckFailed { reason })) => {
            assert!(
                reason.contains("namespace"),
                "the reason has to name the namespace: {reason}"
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(f.host.wasm_completions().unwrap().is_empty());
}

/// The real worker gets the requested set and runs the workload inside the
/// namespaces. The host reads the namespaces of the worker itself.
#[test]
fn the_real_worker_runs_the_workload_in_the_requested_namespaces() {
    use std::cell::Cell;
    use std::rc::Rc;
    let files = Files::new();
    let mut f = files.fixture(worker());
    let (id, _) = f.process(4);
    let observed = Rc::new(Cell::new(0u32));
    let from_worker = Rc::clone(&observed);
    let nspid = Rc::new(Cell::new(0usize));
    let from_namespace = Rc::clone(&nspid);
    let set = NamespaceSet {
        user: true,
        mount: true,
        pid: true,
        network: true,
        ipc: true,
        uts: true,
    };
    f.runtime = f
        .runtime
        .with_namespace_set(set)
        .with_observer(move |event| {
            if let WorkerEvent::Ready { pid } = event {
                // The request names the set, so the worker is told exactly
                // which namespaces it has to establish.
                let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
                let cmdline = String::from_utf8_lossy(&cmdline).into_owned();
                assert!(
                    cmdline.contains(&format!("--namespace-set={}", set.token())),
                    "the set must travel with the request: {cmdline}"
                );
                // The workload runs in its own PID namespace: the worker is the
                // supervisor of a child that is the init process of that
                // namespace. The child is only visible while the supervisor
                // lives, so it has to be read here.
                let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
                    .unwrap_or_default();
                let workload: u32 = children
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .parse()
                    .unwrap();
                let status =
                    fs::read_to_string(format!("/proc/{workload}/status")).unwrap_or_default();
                let depth = status
                    .lines()
                    .find_map(|line| line.strip_prefix("NSpid:"))
                    .map(|rest| rest.split_whitespace().count())
                    .unwrap_or(0);
                from_namespace.set(depth);
                from_worker.set(pid);
            }
        });
    assert_eq!(f.call(id, &module()).unwrap(), 12);
    let receipts = f.host.wasm_completions().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].worker_pid, observed.get());
    assert!(
        nspid.get() >= 2,
        "the workload must be in a PID namespace of its own"
    );
}

/// The workload of a worker that runs in the namespaces of the host is not
/// accepted: the host checks the namespaces itself.
#[test]
fn the_host_checks_the_namespaces_of_the_worker_itself() {
    let files = Files::new();
    let mut f = files.fixture(worker());
    let (id, _) = f.process(4);
    // The identity of the host and of a process that did not create a
    // namespace are the same, so the check has to fail.
    let host = northstar_os_host::namespace::identity().unwrap();
    let error = northstar_os_host::namespace::verify_externally(NamespaceSet::full(), &host, &host)
        .expect_err("the host namespaces are not a private one");
    assert!(matches!(error, NamespaceError::SelfCheckFailed { .. }));
    // The workload itself still runs: the check is about the identity, not
    // about the kernel.
    assert_eq!(f.call(id, &module()).unwrap(), 12);
}

/// A worker that is started with a set it cannot satisfy says so instead of
/// running the workload in the host namespaces.
#[test]
fn a_worker_refuses_a_set_it_cannot_satisfy() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(["--namespaces=required", "--namespace-set=mount,pid"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut header = [0u8; 4];
    stdout.read_exact(&mut header).expect("a frame");
    let len = u32::from_be_bytes(header) as usize;
    let mut payload = vec![0u8; len];
    stdout.read_exact(&mut payload).expect("a frame");
    let status = child.wait().expect("the worker exits");
    assert_eq!(status.code(), Some(126));
    // The worker refuses the request itself instead of running the workload
    // in the host namespaces.
    assert_eq!(payload[0], 6, "the worker has to report a failure");
}

/// An unknown namespace in the request is an error, never a narrower set.
#[test]
fn an_unknown_namespace_in_the_request_is_refused() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"))
        .args(["--namespaces=required", "--namespace-set=user,wormhole"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let status = child.wait().expect("the worker exits");
    assert_eq!(status.code(), Some(126));
}
