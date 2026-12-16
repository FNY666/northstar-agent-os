use std::{
    fs::{self, DirBuilder},
    num::NonZeroU64,
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use northstar_os_core::{
    budget::{Budget, BudgetError, BudgetIssuer, BudgetScope},
    permissions::{Capability, FileOperation, GrantAuthority, GrantId, IssuerId, PermissionScope},
    process::{IsolationDomainId, ProcessId},
    process_table::{ControlCommand, ControllerId, LifecycleAuthority, LifecycleScope},
    resources::ResourceLimits,
};
use northstar_os_host::{
    audit_chain::{HostAnchor, ReceiptAudit},
    budget_host::{BudgetHost, BudgetHostError},
    wasm::{read_host_calls, CallGrants, CallOutcome, HostCall, Scratch, WasmError, WasmSandbox},
};

const FUEL: u64 = 30_000;
fn nz(i: u64) -> NonZeroU64 {
    NonZeroU64::new(i).unwrap()
}

struct Files(PathBuf);
impl Files {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "northstar-task9-{}-{}",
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
    fn scratch(&self) -> Scratch {
        Scratch::open(self.0.join("scratch")).unwrap()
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
            IssuerId(nz(69)),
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
}
impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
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
            LifecycleScope::Control(id, ControlCommand::Run),
        );
        self.host.start(id, Some(&run)).unwrap();
        (id, r.access_grants)
    }
    fn call(
        &mut self,
        process: ProcessId,
        module: &[u8],
        grants: CallGrants<'_>,
    ) -> Result<i32, BudgetHostError> {
        self.host
            .invoke_wasm(&self.runtime, process, module, 11, FUEL, grants)
            .map(|out| out.output)
    }
}

fn wat(text: impl AsRef<str>) -> Vec<u8> {
    wat::parse_str(text.as_ref()).unwrap()
}
fn escape(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("\\{b:02x}"))
        .collect::<Vec<_>>()
        .concat()
}
fn writer(path: impl AsRef<Path>) -> Vec<u8> {
    let bytes = path.as_ref().as_os_str().as_encoded_bytes();
    wat(format!(
        r#"(module
        (import "northstar" "scratch_write" (func $write (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "{}") (data (i32.const 1024) "real-wasm")
        (func (export "run") (param i32) (result i32)
          i32.const 0 i32.const {} i32.const 1024 i32.const 9 call $write))"#,
        escape(bytes),
        bytes.len()
    ))
}
fn reader(path: &str) -> Vec<u8> {
    wat(format!(
        r#"(module
        (import "northstar" "scratch_read" (func $read (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "{}")
        (func (export "run") (param i32) (result i32)
          i32.const 0 i32.const {} i32.const 1024 i32.const 9 call $read drop
          i32.const 1024 i32.load8_u))"#,
        escape(path.as_bytes()),
        path.len()
    ))
}
fn cap(issuer: &GrantAuthority, scratch: &Scratch, operation: FileOperation) -> Capability {
    issuer.grant(
        GrantId(nz(if operation == FileOperation::Read {
            71
        } else {
            72
        })),
        PermissionScope::File {
            object: scratch.object(),
            operation,
        },
    )
}
fn write_grants<'a>(scratch: &'a Scratch, proof: &'a Capability) -> CallGrants<'a> {
    CallGrants {
        scratch: Some(scratch),
        scratch_write: Some(proof),
        ..CallGrants::default()
    }
}

#[test]
fn infinite_loop_exhausts_real_fuel_and_the_host_can_run_another_tool() {
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(2);
    let loop_forever = wat(
        r#"(module (func (export "run") (param i32) (result i32) (loop $forever br $forever) i32.const 0))"#,
    );
    assert!(matches!(
        f.call(id, &loop_forever, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::FuelExhausted))
    ));
    let ordinary = wat(
        r#"(module (func (export "run") (param i32) (result i32) local.get 0 i32.const 3 i32.add))"#,
    );
    assert_eq!(f.call(id, &ordinary, CallGrants::default()).unwrap(), 14);
    assert!(matches!(
        f.call(id, &ordinary, CallGrants::default()),
        Err(BudgetHostError::Policy(BudgetError::ToolLimit))
    ));
    assert_eq!(f.host.table().budget(id).unwrap().tools_used, 2);
}

#[test]
fn lexical_absolute_symlink_and_hardlink_escapes_are_denied_and_audited() {
    let files = Files::new();
    let scratch = files.scratch();
    let outside = files.0.join("outside");
    fs::write(&outside, b"untouched").unwrap();
    symlink(&outside, files.0.join("scratch/file-link")).unwrap();
    symlink(&files.0, files.0.join("scratch/dir-link")).unwrap();
    fs::hard_link(&outside, files.0.join("scratch/hard-link")).unwrap();
    let mut f = files.fixture();
    let (id, issuer) = f.process(8);
    let proof = cap(&issuer, &scratch, FileOperation::Write);
    let grants = write_grants(&scratch, &proof);
    for path in [
        &outside,
        Path::new("../outside"),
        Path::new("sub/../inside"),
        Path::new("file-link"),
        Path::new("dir-link/outside"),
        Path::new("hard-link"),
    ] {
        assert!(
            matches!(
                f.call(id, &writer(path), grants),
                Err(BudgetHostError::Wasm(WasmError::HostCall(
                    CallOutcome::PathDenied
                )))
            ),
            "{path:?}"
        );
    }
    let read_proof = cap(&issuer, &scratch, FileOperation::Read);
    assert!(matches!(
        f.call(
            id,
            &reader("dir-link/outside"),
            CallGrants {
                scratch: Some(&scratch),
                scratch_read: Some(&read_proof),
                scratch_write: None
            }
        ),
        Err(BudgetHostError::Wasm(WasmError::HostCall(
            CallOutcome::PathDenied
        )))
    ));
    assert_eq!(fs::read(outside).unwrap(), b"untouched");
    assert!(!files.0.join("scratch/inside").exists());
    drop(f);
    let mut audit = files.audit(false);
    let records = read_host_calls(&mut audit).unwrap();
    let denied: Vec<_> = records
        .iter()
        .filter(|r| r.outcome == CallOutcome::PathDenied)
        .collect();
    assert_eq!(denied.len(), 7);
    assert!(denied
        .iter()
        .all(|r| r.process == id && r.path_hash.is_some() && r.object == Some(scratch.object())));
    assert!(records.iter().all(|r| r.outcome != CallOutcome::Completed));
}

#[test]
fn ungranted_network_is_audited_and_unknown_wasi_clock_and_random_do_not_link() {
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(4);
    let network = wat(
        r#"(module (import "northstar" "net_connect" (func $net (result i32))) (func (export "run") (param i32) (result i32) call $net))"#,
    );
    assert!(matches!(
        f.call(id, &network, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::HostCall(
            CallOutcome::CapabilityDenied
        )))
    ));
    for name in ["clock_time_get", "random_get", "path_open"] {
        let module = wat(format!(
            r#"(module (import "wasi_snapshot_preview1" "{name}" (func $external)) (func (export "run") (param i32) (result i32) call $external i32.const 1))"#
        ));
        assert!(matches!(
            f.call(id, &module, CallGrants::default()),
            Err(BudgetHostError::Wasm(WasmError::LinkDenied))
        ));
    }
    let records = f.host.wasm_host_calls().unwrap();
    assert!(
        matches!(records.as_slice(), [r] if r.operation == HostCall::NetworkConnect && r.process == id && r.outcome == CallOutcome::CapabilityDenied && r.grant.is_none())
    );
}

#[test]
fn granted_read_and_write_use_only_the_preopened_scratch_and_persist() {
    let files = Files::new();
    fs::create_dir(files.0.join("scratch/sub")).unwrap();
    let scratch = files.scratch();
    // Rename the host path after preopen: authority stays with the open directory.
    fs::rename(files.0.join("scratch"), files.0.join("retained")).unwrap();
    fs::create_dir(files.0.join("scratch")).unwrap();
    let mut f = files.fixture();
    let (id, issuer) = f.process(3);
    let read = cap(&issuer, &scratch, FileOperation::Read);
    let write = cap(&issuer, &scratch, FileOperation::Write);
    assert_eq!(
        f.call(id, &writer("sub/result"), write_grants(&scratch, &write))
            .unwrap(),
        9
    );
    assert_eq!(
        fs::read(files.0.join("retained/sub/result")).unwrap(),
        b"real-wasm"
    );
    assert!(!files.0.join("scratch/sub/result").exists());
    let grants = CallGrants {
        scratch: Some(&scratch),
        scratch_read: Some(&read),
        scratch_write: None,
    };
    assert_eq!(
        f.call(id, &reader("sub/result"), grants).unwrap(),
        i32::from(b'r')
    );
    assert_eq!(
        f.call(id, &reader("sub/result"), grants).unwrap(),
        i32::from(b'r')
    );
    drop(f);
    let mut log = files.audit(false);
    let records = read_host_calls(&mut log).unwrap();
    assert_eq!(records.len(), 6);
    for pair in records.chunks_exact(2) {
        assert_eq!(
            (pair[0].outcome, pair[1].outcome),
            (CallOutcome::Authorized, CallOutcome::Completed)
        );
        assert_eq!(pair[0].invocation, pair[1].invocation);
        assert_eq!(pair[0].module, pair[1].module);
        assert_eq!(pair[0].process, id);
        assert_eq!(pair[0].issuer, Some(IssuerId(nz(69))));
        assert_eq!(
            pair[0].grant,
            Some(GrantId(nz(
                if pair[0].operation == HostCall::ScratchWrite {
                    72
                } else {
                    71
                }
            )))
        );
    }
    assert_ne!(records[2].invocation, records[4].invocation);
}

#[test]
fn presenting_scratch_or_a_foreign_wrong_operation_or_wrong_object_proof_is_not_enough() {
    let files = Files::new();
    let scratch = files.scratch();
    let second_open = files.scratch();
    let mut f = files.fixture();
    let (id, issuer) = f.process(5);
    let (_, foreign) = f.process(1);
    let foreign_grant = cap(&foreign, &scratch, FileOperation::Write);
    let read = cap(&issuer, &scratch, FileOperation::Read);
    let wrong_object = cap(&issuer, &second_open, FileOperation::Write);
    let write = cap(&issuer, &scratch, FileOperation::Write);
    let module = writer("should-not-exist");
    for grants in [
        CallGrants::default(),
        CallGrants {
            scratch: Some(&scratch),
            ..CallGrants::default()
        },
        write_grants(&scratch, &foreign_grant),
        write_grants(&scratch, &read),
        write_grants(&scratch, &wrong_object),
    ] {
        assert!(matches!(
            f.call(id, &module, grants),
            Err(BudgetHostError::Wasm(WasmError::HostCall(
                CallOutcome::CapabilityDenied
            )))
        ));
    }
    assert!(!files.0.join("scratch/should-not-exist").exists());
    assert_eq!(f.host.wasm_host_calls().unwrap().len(), 5);
    assert_eq!(write.metadata().subject.id, id);
}

#[test]
fn fresh_integer_only_instances_reproduce_output_and_fuel() {
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(3);
    let module = wat(r#"(module (global $state (mut i32) (i32.const 7))
       (func (export "run") (param i32) (result i32)
        global.get $state local.get 0 i32.mul global.set $state global.get $state))"#);
    let first = f
        .host
        .invoke_wasm(&f.runtime, id, &module, 13, FUEL, CallGrants::default())
        .unwrap();
    let second = f
        .host
        .invoke_wasm(&f.runtime, id, &module, 13, FUEL, CallGrants::default())
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.output, 91);
    assert!(first.fuel_remaining < FUEL);
    let floats = wat(
        r#"(module (func (export "run") (param i32) (result i32) f32.const 0 i32.reinterpret_f32))"#,
    );
    assert!(matches!(
        f.call(id, &floats, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::InvalidModule))
    ));
}

#[test]
fn invalid_guest_range_and_insufficient_host_fuel_cannot_create_a_file() {
    let files = Files::new();
    let scratch = files.scratch();
    let mut f = files.fixture();
    let (id, issuer) = f.process(2);
    let write = cap(&issuer, &scratch, FileOperation::Write);
    let grants = write_grants(&scratch, &write);
    let invalid = wat(r#"(module
      (import "northstar" "scratch_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 0) "invalid-pointer")
      (func (export "run") (param i32) (result i32)
        i32.const 0 i32.const 15 i32.const 65535 i32.const 2 call $write))"#);
    assert!(matches!(
        f.call(id, &invalid, grants),
        Err(BudgetHostError::Wasm(WasmError::HostCall(
            CallOutcome::GuestBufferDenied
        )))
    ));
    assert!(matches!(
        f.host
            .invoke_wasm(&f.runtime, id, &writer("no-fuel"), 0, 100, grants),
        Err(BudgetHostError::Wasm(WasmError::FuelExhausted))
    ));
    assert!(fs::read_dir(files.0.join("scratch"))
        .unwrap()
        .next()
        .is_none());
    let records = f.host.wasm_host_calls().unwrap();
    assert_eq!(
        records.iter().map(|r| r.outcome).collect::<Vec<_>>(),
        [CallOutcome::GuestBufferDenied, CallOutcome::LimitDenied]
    );
}

#[test]
fn unavailable_anchor_prevents_even_authorized_scratch_writes() {
    let files = Files::new();
    let scratch = files.scratch();
    let mut f = files.fixture();
    let (id, issuer) = f.process(2);
    let write = cap(&issuer, &scratch, FileOperation::Write);
    fs::create_dir(files.0.join("anchor/head.next")).unwrap();
    let module = writer("uncommitted");
    assert!(matches!(
        f.call(id, &module, write_grants(&scratch, &write)),
        Err(BudgetHostError::Audit(_))
    ));
    assert!(!files.0.join("scratch/uncommitted").exists());
    assert!(matches!(
        f.call(id, &module, write_grants(&scratch, &write)),
        Err(BudgetHostError::Unavailable)
    ));
}

#[test]
fn start_functions_are_not_executed_and_linear_memory_is_limited() {
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(3);
    let with_start = wat(
        r#"(module (func $start (loop $forever br $forever)) (start $start) (func (export "run") (param i32) (result i32) i32.const 0))"#,
    );
    assert!(matches!(
        f.call(id, &with_start, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::StartDenied))
    ));
    let grow = wat(
        r#"(module (memory 1) (func (export "run") (param i32) (result i32) i32.const 16 memory.grow))"#,
    );
    assert_eq!(f.call(id, &grow, CallGrants::default()).unwrap(), -1);
    let initial =
        wat(r#"(module (memory 17) (func (export "run") (param i32) (result i32) i32.const 1))"#);
    assert!(matches!(
        f.call(id, &initial, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::LinkDenied))
    ));
}

#[test]
fn a_single_invocation_cannot_make_unbounded_audited_host_calls() {
    let files = Files::new();
    let scratch = files.scratch();
    let mut f = files.fixture();
    let (id, issuer) = f.process(1);
    let grant = cap(&issuer, &scratch, FileOperation::Write);
    let module = wat(r#"(module
      (import "northstar" "scratch_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 0) "file")
      (func (export "run") (param i32) (result i32)
        (local $n i32)
        (loop $repeat
          i32.const 100 local.get $n i32.store8
          i32.const 0 i32.const 4 i32.const 100 i32.const 1 call $write drop
          local.get $n i32.const 1 i32.add local.tee $n i32.const 33 i32.lt_u br_if $repeat)
        local.get $n))"#);
    assert!(matches!(
        f.call(id, &module, write_grants(&scratch, &grant)),
        Err(BudgetHostError::Wasm(WasmError::HostCall(
            CallOutcome::LimitDenied
        )))
    ));
    assert_eq!(fs::read(files.0.join("scratch/file")).unwrap(), [31]);
    let records = f.host.wasm_host_calls().unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.outcome == CallOutcome::Completed)
            .count(),
        32
    );
    assert!(
        matches!(records.last(), Some(record) if record.ordinal == 33 && record.outcome == CallOutcome::LimitDenied)
    );
}

#[test]
fn real_worker_has_a_distinct_pid_and_kernel_sandbox_before_it_receives_the_module() {
    use northstar_os_host::wasm::WorkerEvent;
    use std::{cell::Cell, rc::Rc};
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(1);
    let observed = Rc::new(Cell::new(0));
    let from_worker = Rc::clone(&observed);
    f.runtime = f.runtime.with_observer(move |event| {
        if let WorkerEvent::Ready { pid } = event {
            assert_ne!(pid, std::process::id());
            let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            let field = |key: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .unwrap()
                    .trim()
            };
            assert_eq!(field("PPid:").parse::<u32>().unwrap(), std::process::id());
            assert_eq!(field("NoNewPrivs:"), "1");
            assert_eq!(field("Seccomp:"), "2");
            assert!(field("Seccomp_filters:").parse::<u32>().unwrap() >= 1);
            assert_eq!(field("CapEff:"), "0000000000000000");
            assert!(field("Uid:").split_whitespace().all(|uid| uid != "0"));
            from_worker.set(pid);
        }
    });
    let module = wat(r#"(module (func (export "run") (param i32) (result i32) local.get 0))"#);
    assert_eq!(f.call(id, &module, CallGrants::default()).unwrap(), 11);
    let receipts = f.host.wasm_completions().unwrap();
    assert!(
        matches!(receipts.as_slice(), [r] if r.process == id && r.worker_pid == observed.get() && r.result.output == 11)
    );
    assert_ne!(observed.get(), 0);
    assert!(!Path::new(&format!("/proc/{}", observed.get())).exists());
}

#[test]
fn sigkill_during_broker_roundtrip_never_issues_completion_and_explicit_retry_matches() {
    use northstar_os_host::wasm::{read_wasm_completions, WorkerEvent};
    use rustix::process::{kill_process, Pid, Signal};
    use std::{cell::Cell, rc::Rc};
    let files = Files::new();
    let scratch = files.scratch();
    let mut f = files.fixture();
    let (id, issuer) = f.process(3);
    let grant = cap(&issuer, &scratch, FileOperation::Write);
    let grants = write_grants(&scratch, &grant);
    let module = writer("effect-before-kill");
    let reference = f.call(id, &module, grants).unwrap();
    let pid = Rc::new(Cell::new(0));
    let observed = Rc::clone(&pid);
    f.runtime = f.runtime.with_observer(move |event| {
        if let WorkerEvent::BrokerCompleted { pid, ordinal: 1 } = event {
            // The worker is executing Wasm, inside its imported function and
            // still blocked on its first reply, which the host has not sent.
            assert_ne!(pid, std::process::id());
            observed.set(pid);
            kill_process(Pid::from_raw(pid as i32).unwrap(), Signal::KILL).unwrap();
        }
    });
    assert!(matches!(
        f.call(id, &module, grants),
        Err(BudgetHostError::Wasm(WasmError::WorkerCrash {
            code: None,
            signal: Some(libc::SIGKILL)
        }))
    ));
    assert_ne!(pid.get(), 0);
    assert!(!Path::new(&format!("/proc/{}", pid.get())).exists());
    assert_eq!(
        fs::read(files.0.join("scratch/effect-before-kill")).unwrap(),
        b"real-wasm"
    );
    let effects = f.host.wasm_host_calls().unwrap();
    assert_eq!(effects.len(), 4);
    let interrupted = effects[3].invocation;
    assert_eq!(effects[3].outcome, CallOutcome::Completed); // actual write, not tool completion
    let before_retry = f.host.wasm_completions().unwrap();
    assert_eq!(before_retry.len(), 1);
    assert_ne!(before_retry[0].invocation, interrupted);
    f.runtime = WasmSandbox::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"));
    assert_eq!(f.call(id, &module, grants).unwrap(), reference);
    assert_eq!(f.host.table().budget(id).unwrap().tools_used, 3);
    drop(f);
    let records = read_wasm_completions(&mut files.audit(false)).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].result, records[1].result);
    assert_eq!(records[0].module, records[1].module);
    assert_ne!(records[0].invocation, records[1].invocation);
    assert!(records
        .iter()
        .all(|r| r.invocation != interrupted && r.worker_pid != pid.get()));
}

#[test]
fn timeout_kills_and_reaps_a_stopped_worker_without_blocking_future_tools() {
    use northstar_os_host::wasm::WorkerEvent;
    use rustix::process::{kill_process, Pid, Signal};
    use std::{cell::Cell, rc::Rc};
    let files = Files::new();
    let mut f = files.fixture();
    let (id, _) = f.process(2);
    let pid = Rc::new(Cell::new(0));
    let stopped = Rc::clone(&pid);
    f.runtime = f
        .runtime
        .with_timeout(Duration::from_secs(1))
        .with_observer(move |event| {
            if let WorkerEvent::Ready { pid } = event {
                stopped.set(pid);
                kill_process(Pid::from_raw(pid as i32).unwrap(), Signal::STOP).unwrap();
            }
        });
    let module = wat(r#"(module (func (export "run") (param i32) (result i32) i32.const 8))"#);
    assert!(matches!(
        f.call(id, &module, CallGrants::default()),
        Err(BudgetHostError::Wasm(WasmError::WorkerTimeout))
    ));
    assert_ne!(pid.get(), 0);
    assert!(!Path::new(&format!("/proc/{}", pid.get())).exists());
    assert!(f.host.wasm_completions().unwrap().is_empty());
    f.runtime = WasmSandbox::new(env!("CARGO_BIN_EXE_northstar-wasm-worker"));
    assert_eq!(f.call(id, &module, CallGrants::default()).unwrap(), 8);
}
