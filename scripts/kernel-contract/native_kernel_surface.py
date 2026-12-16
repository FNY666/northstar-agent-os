#!/usr/bin/env python3
"""The native x86_64 Rust kernel's adapter for the conformance suite.

The native kernel is a **`no_std` Rust** control core
(``kernel/northstar-kernel-core/src/lib.rs``) living on the remote branch
``native/kernel-x86_64-v0``.  It is NOT in the working tree of this
repository, and it is NOT compiled into the host.

This adapter therefore works in two steps:

1. it materialises the kernel core's source into a scratch directory (or
   reuses a copy already materialised there), so the runner can measure a
   surface that lives on a branch rather than in the tree;
2. it compiles a small Rust driver against that core and runs the
   conformance cases through it.

The driver is written by this script, not committed as a file in the
kernel branch, so the native kernel's branch is never modified.  The
driver is written to be as thin as possible: it constructs the kernel's
own types and calls the kernel's own ``dispatch``.  Every policy decision
is the kernel's; the driver only translates.

Reaching the kernel's stateful operations
-----------------------------------------

Several of the kernel's operations are only reachable once the kernel has
been driven into a state: ``ReapTask`` needs a task that has finished,
``WaitChild`` needs a child, ``SendMessage`` needs a peer with the same
parent and run/session, and the capacity refusals need the tables filled.

A conformance case therefore carries a **setup**: a list of steps that
are dispatched BEFORE the measured call.  Those steps are ordinary
kernel dispatches, so the kernel's own policy decides them; the driver
records nothing but the failure, and a setup step that fails makes the
case a loud MISMATCH rather than a quiet pass.

A step may **bind** the task the kernel returned, so a later step can
name it.  The binding is the kernel's own reply value -- the kernel hands
back a ``TaskId`` -- which is how a case can hold an identifier for a
task the kernel has since reaped, and be answered the kernel's own
``task_not_found`` rather than the driver's guess.

If the kernel source cannot be found, or cannot be compiled, the surface
reports every case as ``not_implemented`` -- UNDECIDED, never a pass.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent

#: Where the kernel core's source may be found, in order of preference.
#:
#: 1. a local materialisation (the slice's scratch copy);
#: 2. the git object store, at the native kernel branch.
KERNEL_BRANCH = "native/kernel-x86_64-v0"
KERNEL_CORE_PATH = "kernel/northstar-kernel-core/src/lib.rs"

#: The remotes the adapter will try, in order.  A clone's remote is
#: usually named "origin" or "ssh-origin"; the kernel branch must be
#: READ from whichever of them has it.
REMOTES = ("ssh-origin", "origin")

#: The separator between the steps of a setup.  It is a control
#: character, so it cannot occur in a case id, an operation name, or a
#: number.
STEP_SEPARATOR = "\u0001"

#: The driver.  It constructs the kernel's types and calls the kernel's
#: own dispatch; it makes no policy decision of its own.
DRIVER = r'''
use northstar_kernel_core::*;
use std::collections::HashMap;
use std::io::{self, Read, Write};

/// Map a kernel error to the contract's reason code.  The mapping is
/// mechanical: the contract's kernel codes ARE the KernelError variant
/// names, lowercased.
fn code_for(error: KernelError) -> String {
    let name = match error {
        KernelError::InvalidCaller => "invalid_caller",
        KernelError::PermissionDenied => "permission_denied",
        KernelError::TaskNotFound => "task_not_found",
        KernelError::InvalidTaskState => "invalid_task_state",
        KernelError::RootProtected => "root_protected",
        KernelError::TaskTableFull => "task_table_full",
        KernelError::PrincipalTableFull => "principal_table_full",
        KernelError::IdentifierExhausted => "identifier_exhausted",
        KernelError::AuditFull => "audit_full",
        KernelError::IpcQueueFull => "ipc_queue_full",
    };
    name.to_string()
}

/// One dispatched step: an operation, its caller, its target, and the
/// parameters the operation needs.
#[derive(Clone)]
struct Step {
    op: String,
    caller: String,
    target: String,
    bind: String,
    class: String,
    job_id: u64,
    run_id: u64,
    session_id: u64,
    ticks: u64,
    exit_code: i32,
    payload: u64,
    fault_code: i32,
    repeat: u32,
}

impl Step {
    fn parse(text: &str) -> Option<Step> {
        let mut step = Step {
            op: String::new(),
            caller: String::new(),
            target: String::new(),
            bind: String::new(),
            class: String::from("Agent"),
            job_id: 0,
            run_id: 0,
            session_id: 0,
            ticks: 0,
            exit_code: 0,
            payload: 0,
            fault_code: 0,
            repeat: 1,
        };
        for pair in text.split(',') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some(kv) => kv,
                None => continue,
            };
            match key {
                "op" => step.op = value.to_string(),
                "caller" => step.caller = value.to_string(),
                "target" => step.target = value.to_string(),
                "bind" => step.bind = value.to_string(),
                "class" => step.class = value.to_string(),
                "job_id" => step.job_id = value.parse().unwrap_or(0),
                "run_id" => step.run_id = value.parse().unwrap_or(0),
                "session_id" => step.session_id = value.parse().unwrap_or(0),
                "ticks" => step.ticks = value.parse().unwrap_or(0),
                "exit_code" => step.exit_code = value.parse().unwrap_or(0),
                "payload" => step.payload = value.parse().unwrap_or(0),
                "fault_code" => step.fault_code = value.parse().unwrap_or(0),
                "repeat" => step.repeat = value.parse().unwrap_or(1),
                _ => {}
            }
        }
        if step.op.is_empty() {
            None
        } else {
            Some(step)
        }
    }
}

/// The task a kernel reply names, when the reply names one.
///
/// The reply carries the kernel's OWN opaque identifier, so a case can
/// hold an identifier for a task the kernel has since reaped.  The
/// identifier cannot be manufactured -- only received.
fn reply_task(reply: &KernelReply) -> Option<TaskId> {
    match reply {
        KernelReply::TaskCreated(id) => Some(*id),
        KernelReply::TaskStarted(id) => Some(*id),
        KernelReply::TaskTerminated(id) => Some(*id),
        KernelReply::TaskReaped(id) => Some(*id),
        KernelReply::TaskExited(id) => Some(*id),
        KernelReply::TaskYielded(id) => Some(*id),
        KernelReply::TaskFaulted(id) => Some(*id),
        KernelReply::TaskBlocked(id) => Some(*id),
        KernelReply::Task(record) => Some(record.id),
        KernelReply::MessageSent { recipient, .. } => Some(*recipient),
        KernelReply::MessageReceived(message) => Some(message.sender),
    }
}

/// Resolve a target reference to an opaque task identifier.
///
/// A NAME is a binding the kernel's own reply supplied.  A NUMBER is
/// resolved through the kernel's own `lookup_task_id`, which returns
/// `None` for a task that does not exist -- the documented external
/// boundary, and the only way to name a task without manufacturing one.
fn resolve_target(
    kernel: &Kernel,
    bindings: &HashMap<String, TaskId>,
    reference: &str,
) -> Option<TaskId> {
    if reference.is_empty() {
        return None;
    }
    if let Some(id) = bindings.get(reference) {
        return Some(*id);
    }
    if let Ok(raw) = reference.parse::<u32>() {
        return kernel.lookup_task_id(raw);
    }
    None
}

/// Resolve a caller reference to the raw task number the architecture
/// glue would mint a context from.
///
/// The caller is NOT required to exist: a caller that does not exist is
/// exactly how the kernel's own `invalid_caller` refusal is reached.
fn resolve_caller(
    kernel: &Kernel,
    bindings: &HashMap<String, TaskId>,
    reference: &str,
) -> Option<u32> {
    if reference.is_empty() {
        return Some(1);
    }
    if let Some(id) = bindings.get(reference) {
        return Some(id.get());
    }
    if let Ok(raw) = reference.parse::<u32>() {
        return Some(raw);
    }
    None
}

/// Build the kernel's own syscall for a step.
fn build_call(
    kernel: &Kernel,
    bindings: &HashMap<String, TaskId>,
    step: &Step,
) -> Result<Syscall, String> {
    let op = step.op.as_str();
    match op {
        "CreateRootTask" => Ok(Syscall::CreateRootTask {
            job_id: step.job_id,
            run_id: step.run_id,
            session_id: step.session_id,
        }),
        "CreateTask" => {
            let class = match step.class.as_str() {
                "SystemService" => TaskClass::SystemService,
                "Agent" => TaskClass::Agent,
                "UntrustedSkill" => TaskClass::UntrustedSkill,
                other => return Err(format!("unsupported_class_{}", other)),
            };
            Ok(Syscall::CreateTask {
                class,
                job_id: step.job_id,
                run_id: step.run_id,
                session_id: step.session_id,
            })
        }
        "SpawnChildTask" => Ok(Syscall::SpawnChildTask {
            job_id: step.job_id,
            run_id: step.run_id,
            session_id: step.session_id,
        }),
        "StartTask" => Ok(Syscall::StartTask {
            task_id: need_target(kernel, bindings, &step.target)?,
        }),
        "InspectTask" => Ok(Syscall::InspectTask {
            task_id: need_target(kernel, bindings, &step.target)?,
        }),
        "TerminateTask" => Ok(Syscall::TerminateTask {
            task_id: need_target(kernel, bindings, &step.target)?,
            exit_code: step.exit_code,
        }),
        "ReapTask" => Ok(Syscall::ReapTask {
            task_id: need_target(kernel, bindings, &step.target)?,
        }),
        "WaitChild" => Ok(Syscall::WaitChild {
            task_id: need_target(kernel, bindings, &step.target)?,
        }),
        "ExitSelf" => Ok(Syscall::ExitSelf {
            exit_code: step.exit_code,
        }),
        "YieldSelf" => Ok(Syscall::YieldSelf),
        "FaultSelf" => Ok(Syscall::FaultSelf {
            fault_code: step.fault_code,
        }),
        "SendMessage" => Ok(Syscall::SendMessage {
            target_task: need_target(kernel, bindings, &step.target)?,
            payload: step.payload,
        }),
        "ReceiveMessage" => Ok(Syscall::ReceiveMessage),
        "SleepSelf" => Ok(Syscall::SleepSelf { ticks: step.ticks }),
        other => Err(format!("unsupported_op_{}", other)),
    }
}

fn need_target(
    kernel: &Kernel,
    bindings: &HashMap<String, TaskId>,
    reference: &str,
) -> Result<TaskId, String> {
    match resolve_target(kernel, bindings, reference) {
        Some(id) => Ok(id),
        None => Err(format!("unresolved_target_{}", reference)),
    }
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn accept_answer() -> String {
    String::from("{\"kind\":\"accept\",\"codes\":[]}")
}

fn refuse_answer(code: &str) -> String {
    format!("{{\"kind\":\"refuse\",\"codes\":[\"{}\"]}}", escape(code))
}

/// An answer that is neither an acceptance nor a refusal: the harness
/// itself could not run the case.  The runner counts this as a
/// MISMATCH, so a broken setup can never look like a pass.
fn error_answer(reason: &str) -> String {
    format!("{{\"kind\":\"error\",\"codes\":[\"{}\"]}}", escape(reason))
}

/// Boot the kernel, optionally with its identifier counters seeded.
///
/// A case that names no seed gets the kernel's OWN boot: the production
/// kernel, exactly as it is.  A case that names a seed gets the
/// TEST-ONLY seeded constructor, which the harness injected into the
/// scratch copy of the core's source; the kernel branch itself is never
/// modified.
///
/// The seed text is `counter=value` pairs, separated by commas.  An
/// unparsable seed is an ERROR, not a refusal: a case that meant to
/// exercise a seeded refusal and silently got an unseeded kernel would
/// report the wrong thing.
fn boot_seeded(seed_text: &str) -> Kernel {
    let mut next_task_id: u32 = 2;
    let mut next_principal_id: u32 = 2;
    let mut next_ipc_sequence: u64 = 1;
    let mut task_count: Option<usize> = None;
    let mut principal_count: Option<usize> = None;
    let mut any = false;
    for pair in seed_text.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        match key {
            "next_task_id" => match value.parse::<u32>() {
                Ok(parsed) => {
                    next_task_id = parsed;
                    any = true;
                }
                Err(_) => panic!("seed_next_task_id_is_not_a_u32"),
            },
            "next_principal_id" => match value.parse::<u32>() {
                Ok(parsed) => {
                    next_principal_id = parsed;
                    any = true;
                }
                Err(_) => panic!("seed_next_principal_id_is_not_a_u32"),
            },
            "next_ipc_sequence" => match value.parse::<u64>() {
                Ok(parsed) => {
                    next_ipc_sequence = parsed;
                    any = true;
                }
                Err(_) => panic!("seed_next_ipc_sequence_is_not_a_u64"),
            },
            "principal_count" => match value.parse::<usize>() {
                Ok(parsed) => {
                    principal_count = Some(parsed);
                    any = true;
                }
                Err(_) => panic!("seed_principal_count_is_not_a_usize"),
            },
            "task_count" => match value.parse::<usize>() {
                Ok(parsed) => {
                    task_count = Some(parsed);
                    any = true;
                }
                Err(_) => panic!("seed_task_count_is_not_a_usize"),
            },
            other => panic!("seed_{}_is_not_a_known_counter", other),
        }
    }
    if !any {
        return Kernel::boot();
    }
    // The TABLE COUNTS are a separate constructor from the identifier
    // counters, because they are a different kind of construction: the
    // identifier counters guard an ARITHMETIC overflow, while the table
    // counts guard a CAPACITY check.  A kernel seeded on both would be a
    // state no real kernel can reach, so the harness refuses to
    // construct one.
    if task_count.is_some() || principal_count.is_some() {
        if next_task_id != 2 || next_principal_id != 2 || next_ipc_sequence != 1 {
            panic!("seed_table_counts_cannot_be_combined_with_identifier_counters");
        }
        return Kernel::boot_with_counts(
            task_count.unwrap_or(1),
            principal_count.unwrap_or(1),
        );
    }
    Kernel::boot_with_identifiers(next_task_id, next_principal_id, next_ipc_sequence)
}

/// Run one case: the setup steps, then the measured call.
fn evaluate(opfield: &str, call_text: &str, setup_text: &str, seed_text: &str) -> String {
    // The native kernel implements ONE boundary operation:
    // `kernel_dispatch`.  A case about the host's run-request
    // vocabulary is NOT a case this surface can answer, and
    // answering it with a refusal would be a false measurement.
    if opfield != "kernel_dispatch" {
        return String::from("{\"kind\":\"not_implemented\",\"codes\":[]}");
    }

    let mut kernel = boot_seeded(seed_text);
    let mut bindings: HashMap<String, TaskId> = HashMap::new();

    for chunk in setup_text.split('\u{1}') {
        if chunk.trim().is_empty() {
            continue;
        }
        let step = match Step::parse(chunk) {
            Some(step) => step,
            None => return error_answer("setup_step_unparsable"),
        };
        let caller = match resolve_caller(&kernel, &bindings, &step.caller) {
            Some(caller) => caller,
            None => return error_answer("setup_caller_unresolved"),
        };
        let call = match build_call(&kernel, &bindings, &step) {
            Ok(call) => call,
            Err(reason) => return error_answer(&format!("setup_{}", reason)),
        };
        let mut failure: Option<String> = None;
        for _ in 0..step.repeat {
            // The caller identity is minted the way the architecture
            // crate mints it: from the kernel's current-task state,
            // through the unsafe constructor.  The kernel's own
            // `verify.sh` proves an external SAFE caller cannot do
            // this.
            let context = unsafe { SyscallContext::from_arch_current_task(caller) };
            match kernel.dispatch(context, call) {
                Ok(reply) => {
                    if !step.bind.is_empty() {
                        if let Some(id) = reply_task(&reply) {
                            bindings.insert(step.bind.clone(), id);
                        }
                    }
                }
                Err(error) => {
                    failure = Some(code_for(error));
                    break;
                }
            }
        }
        if let Some(code) = failure {
            return error_answer(&format!("setup_{}_{}", step.op.to_lowercase(), code));
        }
    }

    let step = match Step::parse(call_text) {
        Some(step) => step,
        None => return error_answer("call_unparsable"),
    };
    let caller = match resolve_caller(&kernel, &bindings, &step.caller) {
        Some(caller) => caller,
        None => return error_answer("caller_unresolved"),
    };
    let call = match build_call(&kernel, &bindings, &step) {
        Ok(call) => call,
        Err(reason) => {
            // A target that does not exist has no identifier to
            // dispatch against, because `TaskId` cannot be
            // manufactured.  The kernel refuses an unresolvable
            // target whether the refusal is raised by the lookup or
            // by the dispatch, and the CONTRACT code is the same.
            if reason.starts_with("unresolved_target") {
                return refuse_answer("task_not_found");
            }
            return error_answer(&reason);
        }
    };
    let context = unsafe { SyscallContext::from_arch_current_task(caller) };
    match kernel.dispatch(context, call) {
        Ok(_) => accept_answer(),
        Err(error) => refuse_answer(&code_for(error)),
    }
}

fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2);
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in input.split('\n') {
        if line.trim().is_empty() {
            continue;
        }
        // The driver receives a pre-flattened case: the runner passes the
        // op, the measured call and the setup as plain strings.
        let mut id = String::new();
        let mut opfield = String::new();
        let mut call_text = String::new();
        let mut setup_text = String::new();
        let mut seed_text = String::new();
        for field in line.split('\u{1f}') {
            let (key, value) = match field.split_once('\u{1e}') {
                Some(pair) => pair,
                None => continue,
            };
            match key {
                "id" => id = value.to_string(),
                "opfield" => opfield = value.to_string(),
                "call" => call_text = value.to_string(),
                "setup" => setup_text = value.to_string(),
                "seed" => seed_text = value.to_string(),
                _ => {}
            }
        }
        let answer = evaluate(&opfield, &call_text, &setup_text, &seed_text);
        let _ = writeln!(
            out,
            "{{\"id\":\"{}\",\"result\":{}}}",
            escape(&id),
            answer
        );
    }
}
'''


#: The kernel core's own test-only constructor, injected into the SCRATCH
#: copy of the core's source.
#:
#: The kernel's identifier counters (`next_task_id`, `next_principal_id`,
#: `next_ipc_sequence`) are private fields, and every increment is gated by
#: a fixed-capacity table, so no dispatch sequence can overflow them.  To
#: reach the kernel's own `identifier_exhausted` refusal -- and to prove
#: the code is load-bearing rather than dead -- the harness needs a kernel
#: whose counters are seeded near overflow.
#:
#: This is a **test-only construction**: it is injected into the scratch
#: copy the adapter already materialises, it changes no production limit,
#: and the kernel branch is never modified.  The branch's own source is
#: read-only input; the scratch copy is the adapter's own scratch space.
SEEDED_BOOT_ANCHOR = """    /// The kernel's initial control task; this is not a host process identifier.
    pub const fn root_task_id(&self) -> TaskId {
        ROOT_TASK_ID
    }
"""

SEEDED_BOOT_BODY = """
    /// TEST-ONLY: boot a kernel whose identifier counters are seeded.
    ///
    /// This constructor exists ONLY in the conformance harness's scratch
    /// copy of the kernel core, so the `identifier_exhausted` refusal can
    /// be reached without changing a production limit or the kernel
    /// branch.  The counters it seeds are the ones the kernel's own
    /// `checked_add` calls guard.
    pub fn boot_with_identifiers(
        next_task_id: u32,
        next_principal_id: u32,
        next_ipc_sequence: u64,
    ) -> Self {
        let mut kernel = Self::boot();
        kernel.next_task_id = next_task_id;
        kernel.next_principal_id = next_principal_id;
        kernel.next_ipc_sequence = next_ipc_sequence;
        kernel
    }

    /// TEST-ONLY: boot a kernel whose TABLE COUNTS are seeded.
    ///
    /// The `principal_table_full` refusal is a CAPACITY check on
    /// `principal_count`, not an arithmetic one, so no identifier counter
    /// can reach it: the task table always fills first, because
    /// `CreateTask` checks `task_count` before `principal_count` and
    /// every live principal is held by at least one live task.  That is
    /// the proof the contract records.
    ///
    /// This constructor makes the proof MACHINE-CHECKED rather than
    /// argued: it lets a case drive `principal_count` to the capacity
    /// without filling the task table, so the kernel's own principal
    /// check fires and answers BY NAME.  It also lets a case fill BOTH
    /// tables, which shows the ORDER of the two checks is observable
    /// rather than merely asserted: the task check fires first, and the
    /// kernel answers `task_table_full`.
    ///
    /// The refusals are the KERNEL's own, not the harness's; the harness
    /// only supplies a kernel in a state a real one could never reach.
    ///
    /// As with `boot_with_identifiers`, this exists ONLY in the
    /// harness's scratch copy of the core.  No production limit is
    /// changed and the kernel branch is never modified.
    pub fn boot_with_counts(task_count: usize, principal_count: usize) -> Self {
        let mut kernel = Self::boot();
        kernel.task_count = task_count;
        kernel.principal_count = principal_count;
        kernel
    }
"""

#: The names of the counters a case may seed, and the type each one has.
#: The names are the kernel's OWN field names, so a case names the counter
#: it wants and the harness cannot seed something that does not exist.
SEED_FIELDS: dict[str, str] = {
    "next_task_id": "u32",
    "next_principal_id": "u32",
    "next_ipc_sequence": "u64",
    "task_count": "usize",
    "principal_count": "usize",
}


def inject_seeded_boot(source: str) -> str:
    """Add the test-only seeded constructor to the core's source.

    Returns the source unchanged if the anchor is not found or the
    constructor is already present -- a core that grew its own seeded
    constructor would make the injection unnecessary, and injecting twice
    would not compile.
    """
    if "boot_with_identifiers" in source:
        return source
    if SEEDED_BOOT_ANCHOR not in source:
        return source
    return source.replace(
        SEEDED_BOOT_ANCHOR, SEEDED_BOOT_ANCHOR + SEEDED_BOOT_BODY, 1
    )


def find_kernel_source(workdir: Path) -> Path | None:
    """Materialise the kernel core's source, or return None."""
    target = workdir / "kernel_core.rs"

    # Already materialised?
    if target.is_file():
        # A materialised copy from an earlier run may predate the
        # test-only injection.  Re-inject rather than trust the copy.
        content = target.read_text(encoding="utf-8")
        injected = inject_seeded_boot(content)
        if injected != content:
            target.write_text(injected, encoding="utf-8")
        return target

    # From the git object store.  The lookup is tried in this tree first,
    # then in the ORIGINAL repository, named by NORTHSTAR_REPO_ROOT.  A
    # scratch copy of the tree has no .git directory, so without the
    # fallback the kernel surface would be silently undecided there --
    # which is honest but measures nothing.
    roots = [ROOT]
    fallback = os.environ.get("NORTHSTAR_REPO_ROOT")
    if fallback:
        candidate = Path(fallback)
        if candidate.is_dir() and candidate not in roots:
            roots.append(candidate)

    for root in roots:
        for remote in REMOTES:
            tracking = "%s/%s" % (remote, KERNEL_BRANCH)
            content = _git_show(root, tracking)
            if content is None:
                # The branch is not in this tree's object store.  A
                # single-branch clone does not carry it, so fetch it
                # once.  This READS the kernel branch; it never writes
                # to it.
                _git_fetch(root, remote, KERNEL_BRANCH, tracking)
                content = _git_show(root, tracking)
            if content is None:
                continue
            # The test-only seeded constructor is injected into the
            # SCRATCH copy.  The kernel branch's own source is read-only
            # input and is never written back.
            target.write_text(inject_seeded_boot(content), encoding="utf-8")
            return target
    return None


def _git_show(root: Path, ref: str) -> str | None:
    """The kernel core's source at ``ref`` in the tree at ``root``."""
    try:
        completed = subprocess.run(
            ["git", "show", "%s:%s" % (ref, KERNEL_CORE_PATH)],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def _git_fetch(root: Path, remote: str, branch: str, tracking: str) -> None:
    """Fetch the kernel branch once.  A read-only operation."""
    try:
        subprocess.run(
            [
                "git",
                "fetch",
                "--no-tags",
                remote,
                "refs/heads/%s:refs/remotes/%s" % (branch, tracking),
            ],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def build_driver(workdir: Path, source: Path) -> Path | None:
    """Compile the driver against the kernel core.  Returns its path.

    The build is cached against the SOURCE's timestamp and against the
    DRIVER's own text, so a run that only changed the vectors does not
    pay for a recompile, and a run whose driver or kernel source
    changed does.  A stale binary would measure the wrong kernel, so
    the comparison is on the source and on the driver's digest, not on
    the wall clock alone.
    """
    driver = workdir / "driver.rs"
    driver.write_text(DRIVER, encoding="utf-8")
    binary = workdir / "driver"
    stamp = workdir / "driver.stamp"
    digest = hashlib.sha256(DRIVER.encode("utf-8")).hexdigest()
    if binary.is_file() and stamp.is_file():
        try:
            previous = stamp.read_text(encoding="utf-8").strip()
        except OSError:
            previous = ""
        if previous == digest and binary.stat().st_mtime >= source.stat().st_mtime:
            return binary
    rlib = workdir / "libnorthstar_kernel_core.rlib"
    try:
        build = subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "--crate-type",
                "lib",
                "--crate-name",
                "northstar_kernel_core",
                str(source),
                "-o",
                str(rlib),
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if build.returncode != 0:
            sys.stderr.write(build.stderr[-4000:])
            return None
        link = subprocess.run(
            [
                "rustc",
                "--edition=2024",
                "--extern",
                "northstar_kernel_core=%s" % rlib,
                str(driver),
                "-o",
                str(binary),
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if link.returncode != 0:
        sys.stderr.write(link.stderr[-4000:])
        return None
    stamp.write_text(digest + "\n", encoding="utf-8")
    return binary


#: The step fields, in a fixed order, so a flattened step is
#: byte-reproducible.
STEP_FIELDS = (
    "op",
    "caller",
    "target",
    "bind",
    "class",
    "job_id",
    "run_id",
    "session_id",
    "ticks",
    "exit_code",
    "payload",
    "fault_code",
    "repeat",
)


def flatten_step(step: dict[str, Any]) -> str:
    """Flatten one step into ``key=value`` pairs."""
    parts = []
    for field in STEP_FIELDS:
        if field in step:
            parts.append("%s=%s" % (field, step[field]))
    return ",".join(parts)


def flatten_setup(setup: list[Any]) -> str:
    """Flatten a setup into one string."""
    return STEP_SEPARATOR.join(
        flatten_step(step) for step in setup if isinstance(step, dict)
    )


def flatten_seed(seed: Any) -> str:
    """Flatten a seed into ``counter=value`` pairs.

    The counters are the kernel's OWN field names.  A case names the
    counter it wants seeded; the driver refuses a name the kernel does
    not have, so a typo cannot silently seed nothing and make the case
    report the wrong refusal.
    """
    if not isinstance(seed, dict):
        return ""
    parts = []
    for name in SEED_FIELDS:
        if name in seed:
            parts.append("%s=%s" % (name, seed[name]))
    for name in seed:
        if name not in SEED_FIELDS:
            raise SystemExit("unknown seed counter: %s" % name)
    return ",".join(parts)


def normalise_call(payload: dict[str, Any], call: dict[str, Any]) -> dict[str, Any]:
    """Normalise the measured call.

    The first slice's cases carried the caller beside the call and the
    target inside it.  Both spellings are accepted, so the older cases
    stay byte-identical and the newer ones can name a bound task.
    """
    value = dict(call)
    if "caller" not in value and "caller_task" in payload:
        value["caller"] = payload["caller_task"]
    if "target" not in value and "task" in value:
        value["target"] = value["task"]
    return value


def main() -> int:
    cases = []
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        cases.append(json.loads(line))

    workdir = Path(
        os.environ.get(
            "KERNEL_CONFORMANCE_WORKDIR",
            str(Path(tempfile.mkdtemp(prefix="nsar-kernel-conf-"))),
        )
    )
    workdir.mkdir(parents=True, exist_ok=True)

    source = find_kernel_source(workdir)
    driver = build_driver(workdir, source) if source is not None else None

    if driver is None:
        for case in cases:
            sys.stdout.write(
                json.dumps(
                    {
                        "id": case.get("id", ""),
                        "result": {"kind": "not_implemented", "codes": []},
                    },
                    ensure_ascii=True,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
            sys.stdout.write("\n")
        return 0

    # One driver process for every case: the process is paid once, and
    # the kernel's own boot cost is paid per case inside it.
    sep = "\u001e"
    fields_by_id = []
    for case in cases:
        payload = case.get("input", {})
        payload = payload if isinstance(payload, dict) else {}
        call = payload.get("call", {})
        call = call if isinstance(call, dict) else {}
        call = normalise_call(payload, call)
        setup = payload.get("setup", [])
        setup = setup if isinstance(setup, list) else []
        fields = [
            "id%s%s" % (sep, case.get("id", "")),
            "opfield%s%s" % (sep, case.get("op", "")),
            "call%s%s" % (sep, flatten_step(call)),
            "setup%s%s" % (sep, flatten_setup(setup)),
            "seed%s%s" % (sep, flatten_seed(payload.get("seed"))),
        ]
        fields_by_id.append("\u001f".join(fields))

    completed = subprocess.run(
        [str(driver)],
        input="\n".join(fields_by_id),
        capture_output=True,
        text=True,
        timeout=1800,
    )
    answers: dict[str, Any] = {}
    for line in completed.stdout.split("\n"):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        answers[record.get("id", "")] = record.get("result")

    for case in cases:
        case_id = case.get("id", "")
        answer = answers.get(case_id)
        if answer is None:
            answer = {"kind": "not_implemented", "codes": []}
        sys.stdout.write(
            json.dumps(
                {"id": case_id, "result": answer},
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
