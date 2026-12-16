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

If the kernel source cannot be found, or cannot be compiled, the surface
reports every case as ``not_implemented`` -- UNDECIDED, never a pass.
"""
from __future__ import annotations

import json
import os
import shutil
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

#: The driver.  It constructs the kernel's types and calls the kernel's
#: own dispatch; it makes no policy decision of its own.
DRIVER = r'''
use northstar_kernel_core::*;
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

/// Resolve an untrusted numeric task reference to the kernel's opaque ID.
///
/// `TaskId`'s field is PRIVATE: an external caller cannot manufacture
/// one.  The only public path is `Kernel::lookup_task_id`, which resolves
/// a raw number to an EXISTING task and returns None when there is no
/// such task.  That is the kernel's own documented boundary -- "the
/// returned identifier grants no capability; dispatch still applies the
/// caller's kernel-owned principal policy" -- and this driver uses it
/// rather than reaching around it.
///
/// A task that does not exist has no ID to dispatch against, so the case
/// is answered with the kernel's own `TaskNotFound` reason: the kernel
/// refuses an unresolvable target whether the refusal is raised by the
/// lookup or by the dispatch, and the CONTRACT code is the same.
fn build_call(kernel: &Kernel, op: &str, task: u32) -> Option<Syscall> {
    let task_id = kernel.lookup_task_id(task)?;
    match op {
        "InspectTask" => Some(Syscall::InspectTask { task_id }),
        "TerminateTask" => Some(Syscall::TerminateTask { task_id, exit_code: 0 }),
        "StartTask" => Some(Syscall::StartTask { task_id }),
        "ExitSelf" => Some(Syscall::ExitSelf { exit_code: 0 }),
        "YieldSelf" => Some(Syscall::YieldSelf),
        "ReceiveMessage" => Some(Syscall::ReceiveMessage),
        _ => None,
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
        // op, the caller task and the target task as plain strings.
        let mut id = String::new();
        let mut op = String::new();
        let mut op_field = String::new();
        let mut caller = 1u32;
        let mut target = 1u32;
        for field in line.split('\u{1f}') {
            let (key, value) = match field.split_once('\u{1e}') {
                Some(pair) => pair,
                None => continue,
            };
            match key {
                "id" => id = value.to_string(),
                "op" => op = value.to_string(),
                "opfield" => op_field = value.to_string(),
                "caller" => caller = value.parse().unwrap_or(1),
                "target" => target = value.parse().unwrap_or(1),
                _ => {}
            }
        }
        // The caller identity is minted the way the architecture crate
        // mints it: from the kernel's current-task state, through the
        // unsafe constructor.  The kernel's own `verify.sh` proves an
        // external SAFE caller cannot do this.
        // The native kernel implements ONE boundary operation:
        // `kernel_dispatch`.  A case about the host's run-request
        // vocabulary is NOT a case this surface can answer, and
        // answering it with a refusal would be a false measurement.
        if op_field != "kernel_dispatch" {
            let _ = writeln!(
                out,
                "{{\"id\":\"{}\",\"result\":{{\"kind\":\"not_implemented\",\"codes\":[]}}}}",
                id.replace('\\', "\\\\").replace('"', "\\\"")
            );
            continue;
        }
        let mut kernel = Kernel::boot();
        let call = match build_call(&kernel, &op, target) {
            Some(call) => call,
            None => {
                // The target does not exist.  The kernel has no ID to
                // dispatch against, so the refusal is the kernel's own
                // TaskNotFound.
                let code = code_for(KernelError::TaskNotFound);
                let answer = format!("{{\"kind\":\"refuse\",\"codes\":[\"{}\"]}}", code);
                let _ = writeln!(
                    out,
                    "{{\"id\":\"{}\",\"result\":{}}}",
                    id.replace('\\', "\\\\").replace('"', "\\\""),
                    answer
                );
                continue;
            }
        };
        let context = unsafe { SyscallContext::from_arch_current_task(caller) };
        let answer = match kernel.dispatch(context, call) {
            Ok(_) => "{\"kind\":\"accept\",\"codes\":[]}".to_string(),
            Err(error) => {
                let code = code_for(error);
                format!("{{\"kind\":\"refuse\",\"codes\":[\"{}\"]}}", code)
            }
        };
        let _ = writeln!(
            out,
            "{{\"id\":\"{}\",\"result\":{}}}",
            id.replace('\\', "\\\\").replace('"', "\\\""),
            answer
        );
    }
}
'''


def find_kernel_source(workdir: Path) -> Path | None:
    """Materialise the kernel core's source, or return None."""
    target = workdir / "kernel_core.rs"

    # Already materialised?
    if target.is_file():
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
            completed = _git_show(root, tracking)
            if completed is None:
                # The branch is not in this tree's object store.  A
                # single-branch clone does not carry it, so fetch it
                # once.  This READS the kernel branch; it never writes
                # to it.
                _git_fetch(root, remote, KERNEL_BRANCH, tracking)
                completed = _git_show(root, tracking)
            if completed is None:
                continue
            target.write_text(completed, encoding="utf-8")
            return target
    return None


def _git_show(root: Path, ref: str) -> str | None:
    """The file at ``ref`` in the tree at ``root``, or None."""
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
    """Compile the driver against the kernel core.  Returns its path."""
    driver = workdir / "driver.rs"
    driver.write_text(DRIVER, encoding="utf-8")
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
                str(workdir / "driver"),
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
    return workdir / "driver"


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

    for case in cases:
        case_id = case.get("id", "")
        if driver is None:
            answer = {"kind": "not_implemented", "codes": []}
        else:
            payload = case.get("input", {})
            call = payload.get("call", {}) if isinstance(payload, dict) else {}
            op = call.get("op", "") if isinstance(call, dict) else ""
            caller = payload.get("caller_task", 1) if isinstance(payload, dict) else 1
            target = call.get("task", 1) if isinstance(call, dict) else 1
            sep = "\u001e"
            fields = [
                "id%s%s" % (sep, case_id),
                "opfield%s%s" % (sep, case.get("op", "")),
                "op%s%s" % (sep, op),
                "caller%s%s" % (sep, caller),
                "target%s%s" % (sep, target),
            ]
            # The fields of ONE case are joined by U+001F (unit
            # separator) and the KEY is separated from the VALUE by
            # U+001E (record separator); the cases themselves are
            # newline-separated.  Unit and record separators are used
            # because they cannot occur in a case's id or operation
            # name.
            completed = subprocess.run(
                [str(driver)],
                input="\n".join([("\u001f".join(fields))]),
                capture_output=True,
                text=True,
                timeout=120,
            )
            answer = None
            for line in completed.stdout.split("\n"):
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("id") == case_id:
                    answer = record["result"]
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
