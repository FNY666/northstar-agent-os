"""OS-level execution backends for governed command tools (Shell).

Two backends, one contract:

* **bwrap** (preferred) — bubblewrap with a read-only host view, a writable
  bind of the workspace, an unshared network namespace, a seccomp-BPF denylist over
  escape primitives (``tools/seccomp.py``), and die-with-parent. This is the
  isolation level the threat model calls a *sandbox*.
* **process** (fallback) — a scrubbed subprocess with cwd pinned inside the
  workspace, resource limits, and process-group cleanup, plus the same
  seccomp-BPF denylist applied via a prctl wrapper (Linux only). This is *not*
  OS isolation: a determined command can still reach the rest of the host via
  absolute paths. Doctor and the Shell tool both say so out loud.

The runtime never invents a third, quieter mode. ``auto`` picks bwrap when the
binary exists and can start a throwaway probe; otherwise process. An operator
who asks for bwrap on a host without it gets a configuration error, not a
silent downgrade — a run advertised as sandboxed that quietly is not would be
the exact lie this project refuses to tell.

This module is importable without bwrap installed. Every public function is
pure or side-effect-bounded so the deterministic test suite can exercise the
process backend and the policy surface offline.
"""
from __future__ import annotations

import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Sequence

from tools.capdrop import (
    CapDropError,
    bwrap_capability_args,
    capdrop_loader_argv,
    parse_whitelist,
    summarize_report,
)
from tools.sandbox import (
    LANDLOCK_MODES,
    default_profile,
    landlock_loader_argv,
    landlock_report as parse_landlock_report,
    landlock_supported,
)
from tools.seccomp import SECCOMP_MODES, SeccompError, build_default_filter, prctl_loader_argv
from tools.pledge import (
    PROMISES,
    PledgeContext,
    PledgeError,
    PledgeViolation,
    enforcement_report,
    filesystem_rules,
    pledge_loader_argv,
    validate_promises,
)

#: Hard ceilings a single Shell invocation may not exceed. Operators may only
#: tighten these (via tool payload or run config), never widen past the runtime.
DEFAULT_TIMEOUT_MS = 30_000
MAX_TIMEOUT_MS = 300_000
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 512 * 1024
DEFAULT_MAX_ARGV = 64
MAX_ARGV_BYTES = 32 * 1024
DEFAULT_MAX_ENV = 32
MAX_ENV_BYTES = 32 * 1024
DEFAULT_MAX_MEMORY_BYTES = 2 * 1024 * 1024 * 1024
MAX_MEMORY_BYTES = DEFAULT_MAX_MEMORY_BYTES
DEFAULT_MAX_FILE_SIZE_BYTES = 1024 * 1024 * 1024
MAX_FILE_SIZE_BYTES = DEFAULT_MAX_FILE_SIZE_BYTES
MAX_CPU_SECONDS = MAX_TIMEOUT_MS // 1000
MAX_TASKS = 128

BACKENDS = ("auto", "bwrap", "process")

#: The isolation classes a run can actually get, strongest first.
#:
#: ``os``
#:     A bubblewrap sandbox: mount namespace, unshared network namespace.
#: ``fs``
#:     A Landlock path allowlist on the process backend: the filesystem is
#:     deny-by-default outside the allowlist, so a command cannot read the
#:     host's files.  No network namespace; the seccomp denylist still
#:     denies socket creation where it applies.
#: ``none``
#:     Neither: the process backend on a host without Landlock.  The
#:     command runs with cwd pinned and env scrubbed, and **the host
#:     filesystem is reachable**.
#:
#: The class is a property of the HOST, not of the request: two runs with
#: the same configuration get different classes on different hosts, so a
#: class can only be *resolved*, never asserted.
ISOLATION_CLASSES = ("os", "fs", "none")

#: The classes ordered weakest-first, so "at least" is a comparison.
#:
#: ``none`` < ``fs`` < ``os``.  A class a host acknowledges is a MINIMUM:
#: naming ``fs`` means "at least a filesystem boundary", and a host that
#: gets ``os`` has more than it asked for, which is never a downgrade.
ISOLATION_LADDER = ("none", "fs", "os")

#: The class the default (``auto``) requires.
#:
#: ``auto`` means "this host's best", but with a floor: a run whose
#: effective class is ``none`` has NO filesystem boundary, and that is a
#: boundary, not a performance knob.  ``auto`` therefore refuses a
#: boundary-less run rather than accepting it silently — which is exactly
#: the P1-3 defect.  A host that genuinely wants the boundary-less run
#: says so by naming ``none``.
DEFAULT_ISOLATION_CLASS = "fs"

#: The class a run must not get without the host saying so explicitly.
#:
#: A host that wants ``fs`` or ``none`` has to name it, exactly as it has
#: to name ``--allow-tool Shell`` to get the Shell tool at all.  This is
#: the P1-3 rule: an ``auto`` that silently lands on a weaker class is a
#: filesystem boundary the host never agreed to.
REQUIRED_ISOLATION_CLASS = "os"


class SandboxError(RuntimeError):
    """The sandbox refused to start or enforce. Message is operator-facing."""


@dataclass(frozen=True)
class SandboxCapabilities:
    """What this host can actually offer. Doctor and init records both use it."""

    bwrap_path: str | None
    bwrap_usable: bool
    bwrap_detail: str
    bwrap_cap_drop: bool = False
    bwrap_seccomp: bool = False
    bwrap_seccomp_detail: str = "not probed"
    process_available: bool = True
    preferred: str = "process"

    def as_dict(self) -> dict[str, Any]:
        return {
            "bwrap_path": self.bwrap_path,
            "bwrap_usable": self.bwrap_usable,
            "bwrap_detail": self.bwrap_detail,
            "bwrap_cap_drop": self.bwrap_cap_drop,
            "bwrap_seccomp": self.bwrap_seccomp,
            "bwrap_seccomp_detail": self.bwrap_seccomp_detail,
            "process_available": self.process_available,
            "preferred": self.preferred,
            "isolation": "os" if self.preferred == "bwrap" and self.bwrap_usable else "process",
        }


@dataclass(frozen=True)
class SandboxRequest:
    """One command the sandbox is asked to run."""

    argv: tuple[str, ...]
    cwd: Path
    workspace: Path
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    cpu_limit_seconds: int = DEFAULT_TIMEOUT_MS // 1000
    memory_limit_bytes: int = DEFAULT_MAX_MEMORY_BYTES
    file_size_limit_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES
    env: Mapping[str, str] | None = None
    network: bool = False  # reserved: bwrap always unshares net today; True is refused
    seccomp: str = "auto"  # auto (apply when supported) | on (require) | off
    #: Linux capability whitelist for the tool-effect child. ``()`` (the
    #: default) is deny-all; ``None`` disables the launcher entirely
    #: (operator escape hatch — the Shell tool only passes None when the
    #: operator configured ``--capdrop off``).
    capdrop_whitelist: tuple[str, ...] | None = ()
    landlock: str = "auto"  # landlock path allowlist (process backend, Linux):
    # auto (apply when the kernel supports it, degrade loudly to seccomp-only)
    # | on (require; refuse without Landlock) | off. Tighten-only per call.
    pledges: tuple[str, ...] | None = None  # pledge-style promise set; None = no pledge layer
    aggregate_resource_scope: str = "off"  # off | systemd (PID-1-owned process-tree limits)
    max_tasks: int = MAX_TASKS  # aggregate TasksMax; per-call values may only tighten
    #: Bytes fed to the child's stdin, then closed.  ``None`` means the
    #: child gets EOF immediately.  It exists so a host helper that reads
    #: its input (git apply) can run INSIDE the sandbox.
    stdin: bytes | None = None


@dataclass(frozen=True)
class SandboxResult:
    """Outcome of one sandboxed command. Always returned, never raised for exit≠0."""

    argv: tuple[str, ...]
    backend: str
    isolation: str  # "os" | "process"
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool = False
    detail: str = ""
    #: Audit report from the capability-drop launcher (process backend,
    #: Linux only): whitelist, before/after capability sets, per-operation
    #: results. ``None`` when the launcher did not run.
    capdrop: dict[str, Any] | None = None
    #: Outcome of the Landlock layer (process backend, Linux only): whether
    #: the filesystem boundary was actually ESTABLISHED, and the step that
    #: failed if it was not. ``None`` when the Landlock loader did not run
    #: (the layer was off, or the backend is not the process backend).
    #: A caller that needs a boundary reads ``landlock["established"]`` --
    #: it must not infer the boundary from the absence of a warning.
    landlock: dict[str, Any] | None = None
    aggregate_setup_failed: bool = False
    aggregate_cleanup_failed: bool = False
    #: The isolation CLASS this run actually got: ``os`` (mount + network
    #: namespace), ``fs`` (Landlock path allowlist, no namespace) or ``none``
    #: (no filesystem boundary — the host filesystem is reachable).  The
    #: ``isolation`` field above says which BACKEND ran; this says what
    #: boundary that backend delivered on THIS host, which is the fact a
    #: reader needs and which the backend name alone cannot carry.
    isolation_class: str = "none"

    @property
    def ok(self) -> bool:
        return (
            (not self.timed_out)
            and (not self.aggregate_setup_failed)
            and (not self.aggregate_cleanup_failed)
            and self.exit_code == 0
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "backend": self.backend,
            "isolation": self.isolation,
            "isolation_class": self.isolation_class,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stdout_chars": len(self.stdout),
            "stderr_chars": len(self.stderr),
            "duration_ms": self.duration_ms,
            "truncated": self.truncated,
            "detail": self.detail,
            "capdrop": self.capdrop,
            "landlock": self.landlock,
            "aggregate_cleanup_failed": self.aggregate_cleanup_failed,
            "aggregate_setup_failed": self.aggregate_setup_failed,
        }

    def render(self) -> str:
        """Human/model-facing body: exit, streams, and an honest isolation line."""
        lines = [
            f"exit={self.exit_code if self.exit_code is not None else 'n/a'}"
            + (" timed_out=true" if self.timed_out else ""),
            f"backend={self.backend} isolation={self.isolation} "
            f"class={self.isolation_class}",
        ]
        if self.detail:
            lines.append(f"note: {self.detail}")
        if self.stdout:
            lines.append("--- stdout ---")
            lines.append(self.stdout if not self.stdout.endswith("\n") else self.stdout.rstrip("\n"))
        if self.stderr:
            lines.append("--- stderr ---")
            lines.append(self.stderr if not self.stderr.endswith("\n") else self.stderr.rstrip("\n"))
        if not self.stdout and not self.stderr:
            lines.append("(no output)")
        if self.truncated:
            lines.append("[output truncated by the runtime sandbox cap]")
        return "\n".join(lines)


_CAP_CACHE: SandboxCapabilities | None = None


def _probe_bwrap_feature(
    path: str,
    *,
    cap_drop: bool = False,
    seccomp_fd: int | None = None,
) -> subprocess.CompletedProcess[str]:
    """Exercise a bwrap feature by actually starting a disposable child."""
    argv = [
        path,
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-net",
    ]
    if cap_drop:
        argv.extend(["--cap-drop", "ALL"])
    if seccomp_fd is not None:
        argv.extend(["--seccomp", str(seccomp_fd)])
    argv.extend([
        "--ro-bind", "/", "/",
        "--tmpfs", "/tmp",
        "--dev", "/dev",
        "--proc", "/proc",
        "--chdir", "/",
        "true",
    ])
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": 5,
        "check": False,
    }
    if seccomp_fd is not None:
        kwargs["pass_fds"] = (seccomp_fd,)
    return subprocess.run(argv, **kwargs)


def reset_capabilities_cache() -> None:
    """Tests only: drop the cached probe so a fixture can re-run discovery."""
    global _CAP_CACHE
    _CAP_CACHE = None


def probe_capabilities(*, force: bool = False, bwrap_bin: str | None = None) -> SandboxCapabilities:
    """Discover what isolation this host can provide (cached after first call)."""
    global _CAP_CACHE
    if _CAP_CACHE is not None and not force:
        return _CAP_CACHE
    path = bwrap_bin or shutil.which("bwrap")
    usable = False
    detail = "bwrap not found on PATH"
    if path:
        try:
            # A real, empty sandbox is the only honest probe: --version alone does
            # not prove user namespaces or seccomp work on this kernel.
            completed = subprocess.run(
                [
                    path,
                    "--die-with-parent",
                    "--unshare-pid",
                    "--unshare-net",
                    "--ro-bind",
                    "/",
                    "/",
                    "--tmpfs",
                    "/tmp",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--chdir",
                    "/",
                    "true",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if completed.returncode == 0:
                usable = True
                detail = f"bwrap usable at {path}"
            else:
                err = (completed.stderr or completed.stdout or "").strip().splitlines()
                detail = f"bwrap at {path} failed probe: {(err[-1] if err else 'exit ' + str(completed.returncode))[:200]}"
        except (OSError, subprocess.TimeoutExpired) as error:
            detail = f"bwrap at {path} could not be probed: {error}"
    cap_drop = False
    seccomp_usable = False
    seccomp_detail = "bwrap unavailable; not probed"
    if usable and path:
        # Probe behavior, not --help output: a flag being present does not prove
        # this kernel and user namespace can enforce it.
        try:
            cap_probe = _probe_bwrap_feature(path, cap_drop=True)
            cap_drop = cap_probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            cap_drop = False
        try:
            from tools.seccomp import build_default_filter

            with tempfile.TemporaryFile() as filter_file:
                filter_file.write(build_default_filter())
                filter_file.flush()
                # bwrap reads the filter from the fd's CURRENT OFFSET, so
                # the fd has to be rewound.  Without this the offset is
                # EOF, bwrap reads zero bytes of program, and its
                # prctl(PR_SET_SECCOMP) fails with EINVAL -- which the
                # probe then reports as "this kernel has no
                # CONFIG_SECCOMP_FILTER".  It does not: the kernel is
                # fine, and the probe was reading nothing.
                filter_file.seek(0)
                seccomp_probe = _probe_bwrap_feature(path, seccomp_fd=filter_file.fileno())
            seccomp_usable = seccomp_probe.returncode == 0
            seccomp_output = (seccomp_probe.stderr or seccomp_probe.stdout or "").strip().splitlines()
            seccomp_detail = (
                "bwrap seccomp child probe passed"
                if seccomp_usable
                else f"bwrap seccomp child probe failed: {(seccomp_output[-1] if seccomp_output else 'non-zero exit')[:200]}"
            )
        except Exception as error:  # noqa: BLE001 - a failed probe never implies support
            seccomp_detail = f"bwrap seccomp child probe unavailable: {str(error)[:200]}"
        detail += (
            f"; cap-drop child probe {'passed' if cap_drop else 'failed'}"
            f"; {seccomp_detail}"
        )
    preferred = "bwrap" if usable else "process"
    caps = SandboxCapabilities(
        bwrap_path=path if path else None,
        bwrap_usable=usable,
        bwrap_detail=detail,
        bwrap_cap_drop=cap_drop,
        bwrap_seccomp=seccomp_usable,
        bwrap_seccomp_detail=seccomp_detail,
        preferred=preferred,
    )
    _CAP_CACHE = caps
    return caps


def resolve_backend(requested: str, *, capabilities: SandboxCapabilities | None = None) -> str:
    """Map ``auto|bwrap|process`` to the backend that will actually run."""
    choice = (requested or "auto").strip().lower()
    if choice not in BACKENDS:
        raise SandboxError(f"unknown sandbox backend {requested!r}; choose one of {', '.join(BACKENDS)}")
    caps = capabilities or probe_capabilities()
    if choice == "auto":
        return caps.preferred
    if choice == "bwrap" and not caps.bwrap_usable:
        raise SandboxError(
            f"sandbox backend 'bwrap' was requested but is not usable on this host ({caps.bwrap_detail}). "
            "Install bubblewrap, or pass --sandbox process and accept process-level isolation only"
        )
    return choice


def resolve_isolation_class(
    requested: str,
    *,
    capabilities: SandboxCapabilities | None = None,
    landlock: bool | None = None,
    landlock_mode: str = "auto",
) -> str:
    """The isolation class a backend actually delivers on THIS host.

    ``requested`` is the backend (``auto`` | ``bwrap`` | ``process``); the
    answer is a class from :data:`ISOLATION_CLASSES`.

    The class is **resolved**, never asserted:

    * ``bwrap`` gives ``os`` — a mount namespace and an unshared network
      namespace.  ``resolve_backend`` has already refused the request if
      bwrap is unusable, so a caller that reaches here with ``bwrap`` has a
      working sandbox.
    * ``process`` gives ``fs`` when this kernel can enforce Landlock (the
      path allowlist is deny-by-default outside the workspace, so the host
      filesystem is NOT reachable) and ``none`` when it cannot.

    ``landlock_mode`` is the operator's Landlock setting.  ``off`` disables
    the path layer, so the class is ``none`` even on a kernel that supports
    Landlock: the operator turned the boundary off, and the class follows
    the setting, not the kernel.

    The ``none`` case is the one that matters: it is a host without
    bubblewrap and without Landlock, where a command reaches the whole
    host filesystem.  ``auto`` lands there silently, which is exactly what
    P1-3 is about, so the class is reported rather than left implicit.
    """
    backend = resolve_backend(requested, capabilities=capabilities)
    if backend == "bwrap":
        return "os"
    if (landlock_mode or "auto").strip().lower() == "off":
        return "none"
    has_landlock = landlock_supported() if landlock is None else bool(landlock)
    return "fs" if has_landlock else "none"


def isolation_class_at_least(effective: str, required: str) -> bool:
    """True when ``effective`` is at least as strong as ``required``.

    The comparison is on :data:`ISOLATION_LADDER`, so a host that
    acknowledged ``fs`` and got ``os`` has MORE than it asked for, which
    is never a downgrade and never a refusal.
    """
    if effective not in ISOLATION_LADDER:
        raise SandboxError(f"unknown isolation class {effective!r}")
    if required not in ISOLATION_LADDER:
        raise SandboxError(f"unknown isolation class {required!r}")
    return ISOLATION_LADDER.index(effective) >= ISOLATION_LADDER.index(required)


def isolation_class_detail(
    isolation_class: str,
    *,
    capabilities: SandboxCapabilities | None = None,
    landlock: bool | None = None,
) -> str:
    """One honest sentence about the boundary a class does (or does not) give."""
    caps = capabilities or probe_capabilities()
    if isolation_class == "os":
        return (
            "OS isolation: bwrap mount namespace, unshared network namespace, "
            "read-only host view outside the workspace"
        )
    if isolation_class == "fs":
        return (
            "filesystem isolation only: the process backend with a Landlock path "
            "allowlist (deny-by-default outside the workspace); no mount namespace "
            "and no unshared network namespace"
        )
    if isolation_class == "none":
        return (
            "no filesystem isolation: the process backend on a host without Landlock, "
            "so the host filesystem IS reachable (cwd is pinned and env is scrubbed, "
            "and the seccomp denylist still applies where it can)"
        )
    raise SandboxError(f"unknown isolation class {isolation_class!r}")


def _scrubbed_env(extra: Mapping[str, str] | None, *, workspace: Path) -> dict[str, str]:
    """Environment the child may see: no parent secrets, no surprise PATH games."""
    path = os.environ.get("PATH") or "/usr/bin:/bin"
    lang = os.environ.get("LANG") or "C.UTF-8"
    env = {
        "PATH": path,
        "LANG": lang,
        "LC_ALL": lang,
        "HOME": str(workspace),
        "TMPDIR": str(workspace / ".northstar" / "tmp"),
        "NORTHSTAR_SANDBOX": "1",
    }
    if extra:
        if len(extra) > DEFAULT_MAX_ENV:
            raise SandboxError(f"env map exceeds {DEFAULT_MAX_ENV} entries")
        for key, value in extra.items():
            if not isinstance(key, str) or not key or any(ch in key for ch in "=/\x00"):
                raise SandboxError(f"invalid env key {key!r}")
            if not isinstance(value, str) or "\x00" in value:
                raise SandboxError(f"env {key!r} must be a string without NUL")
            # Never let a tool payload override the scrub markers or HOME escape.
            if key in {"HOME", "TMPDIR", "NORTHSTAR_SANDBOX", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH"}:
                raise SandboxError(f"env key {key!r} is reserved by the sandbox")
            env[key] = value
    return env


def _validate_request(request: SandboxRequest) -> None:
    if not request.argv:
        raise SandboxError("argv must not be empty")
    if len(request.argv) > DEFAULT_MAX_ARGV:
        raise SandboxError(f"argv exceeds {DEFAULT_MAX_ARGV} entries")
    total = 0
    for item in request.argv:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise SandboxError("each argv entry must be a non-empty string without NUL")
        try:
            total += len(item.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise SandboxError("argv entries must be valid UTF-8 strings") from error
    if total > MAX_ARGV_BYTES:
        raise SandboxError(f"argv total size exceeds {MAX_ARGV_BYTES} bytes")
    if request.env is not None:
        if not isinstance(request.env, Mapping):
            raise SandboxError("env must be a mapping of string keys to string values")
        if len(request.env) > DEFAULT_MAX_ENV:
            raise SandboxError(f"env map exceeds {DEFAULT_MAX_ENV} entries")
        env_bytes = 0
        for key, value in request.env.items():
            if not isinstance(key, str) or not key or any(ch in key for ch in "=/\x00"):
                raise SandboxError(f"invalid env key {key!r}")
            if not isinstance(value, str) or "\x00" in value:
                raise SandboxError(f"env {key!r} must be a string without NUL")
            try:
                env_bytes += len(key.encode("utf-8")) + 1 + len(value.encode("utf-8"))
            except UnicodeEncodeError as error:
                raise SandboxError(f"env {key!r} must contain valid UTF-8 text") from error
        if env_bytes > MAX_ENV_BYTES:
            raise SandboxError(f"env total size exceeds {MAX_ENV_BYTES} bytes")
    if request.network:
        raise SandboxError(
            "network=true is not offered yet: the bwrap backend always unshares the network "
            "namespace, and the process backend cannot honestly promise egress control"
        )
    if isinstance(request.timeout_ms, bool) or not isinstance(request.timeout_ms, int) or not (1 <= request.timeout_ms <= MAX_TIMEOUT_MS):
        raise SandboxError(f"timeout_ms must be an integer in 1..{MAX_TIMEOUT_MS}")
    if isinstance(request.max_output_bytes, bool) or not isinstance(request.max_output_bytes, int) or not (1 <= request.max_output_bytes <= MAX_OUTPUT_BYTES):
        raise SandboxError(f"max_output_bytes must be an integer in 1..{MAX_OUTPUT_BYTES}")
    if isinstance(request.cpu_limit_seconds, bool) or not isinstance(request.cpu_limit_seconds, int) or not (1 <= request.cpu_limit_seconds <= MAX_CPU_SECONDS):
        raise SandboxError(f"cpu_limit_seconds must be an integer in 1..{MAX_CPU_SECONDS}")
    if isinstance(request.memory_limit_bytes, bool) or not isinstance(request.memory_limit_bytes, int) or not (1 <= request.memory_limit_bytes <= MAX_MEMORY_BYTES):
        raise SandboxError(f"memory_limit_bytes must be an integer in 1..{MAX_MEMORY_BYTES}")
    if isinstance(request.file_size_limit_bytes, bool) or not isinstance(request.file_size_limit_bytes, int) or not (1 <= request.file_size_limit_bytes <= MAX_FILE_SIZE_BYTES):
        raise SandboxError(f"file_size_limit_bytes must be an integer in 1..{MAX_FILE_SIZE_BYTES}")
    if request.aggregate_resource_scope not in {"off", "systemd"}:
        raise SandboxError("aggregate_resource_scope must be off or systemd")
    if isinstance(request.max_tasks, bool) or not isinstance(request.max_tasks, int) or not (1 <= request.max_tasks <= MAX_TASKS):
        raise SandboxError(f"max_tasks must be an integer in 1..{MAX_TASKS}")
    if request.aggregate_resource_scope == "systemd":
        if (request.seccomp or "auto").strip().lower() == "off":
            raise SandboxError("aggregate systemd scopes require seccomp to prevent workload access to the user/session control bus")
        from tools.systemd_scope import SystemdScopeError, validate_systemd_scope_host

        try:
            validate_systemd_scope_host()
        except SystemdScopeError as error:
            raise SandboxError(str(error)) from error
    workspace = Path(os.path.realpath(str(request.workspace)))
    cwd = Path(os.path.realpath(str(request.cwd)))
    try:
        cwd.relative_to(workspace)
    except ValueError as error:
        raise SandboxError(f"cwd {cwd} escapes workspace {workspace}") from error
    if not cwd.is_dir():
        raise SandboxError(f"cwd is not a directory: {cwd}")
    if not workspace.is_dir():
        raise SandboxError(f"workspace is not a directory: {workspace}")
    seccomp = (request.seccomp or "auto").strip().lower()
    if seccomp not in SECCOMP_MODES:
        raise SandboxError(
            f"unknown seccomp mode {request.seccomp!r}; choose one of {', '.join(SECCOMP_MODES)}"
        )
    if request.capdrop_whitelist is not None:
        try:
            whitelist = parse_whitelist(request.capdrop_whitelist)
        except CapDropError as error:
            raise SandboxError(f"invalid capdrop whitelist: {error}") from error
        if whitelist and not sys.platform.startswith("linux"):
            raise SandboxError(
                "a capdrop whitelist requires Linux (capset/prctl); "
                f"this host is {sys.platform}"
            )
    landlock = (request.landlock or "auto").strip().lower()
    if landlock not in LANDLOCK_MODES:
        raise SandboxError(
            f"unknown landlock mode {request.landlock!r}; choose one of {', '.join(LANDLOCK_MODES)}"
        )
    if request.pledges is not None:
        try:
            validate_promises(request.pledges)
        except PledgeError as error:
            raise SandboxError(f"invalid pledges: {error}") from error


def _read_capped(stream: Any, limit: int) -> tuple[bytes, bool]:
    data = stream.read(limit + 1) if stream is not None else b""
    if data is None:
        data = b""
    truncated = len(data) > limit
    return data[:limit], truncated


def _run_popen(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_ms: int,
    max_output_bytes: int,
    backend: str,
    isolation: str,
    isolation_class: str = "none",
    detail: str = "",
    pass_fds: Sequence[int] = (),
    stdin: bytes | None = None,
) -> SandboxResult:
    """Shared runner: process-group kill on timeout, capped pipes, no shell=True.

    *stdin* is fed to the child as a pipe and then closed.  It exists so
    a HOST HELPER (git) can run inside the sandbox with its input: a
    helper that needs stdin and cannot have it would be a helper that has
    to run outside the sandbox, which is exactly the gap this closes.
    """
    # Ensure TMPDIR exists for the child (workspace-scoped).
    tmp = Path(env.get("TMPDIR") or (cwd / ".northstar" / "tmp"))
    try:
        tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        pass

    started = time.monotonic()
    # Create the selector before spawning so an initialization failure cannot
    # leave a child behind with no cleanup machinery.
    selector = selectors.DefaultSelector()
    popen_kwargs: dict[str, Any] = {}
    if pass_fds:
        popen_kwargs["pass_fds"] = tuple(pass_fds)
    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            env=dict(env),
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,  # own process group → TERM/KILL the tree
            close_fds=True,
            **popen_kwargs,
        )
    except OSError as error:
        selector.close()
        return SandboxResult(
            argv=tuple(argv),
            backend=backend,
            isolation=isolation,
            isolation_class=isolation_class,
            exit_code=None,
            timed_out=False,
            stdout="",
            stderr="",
            duration_ms=int((time.monotonic() - started) * 1000),
            detail=f"failed to start: {error}",
        )
    except BaseException:
        selector.close()
        raise

    timed_out = False
    truncated = False
    output_limited = False
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    streams = (("stdout", proc.stdout), ("stderr", proc.stderr))

    # Feed the child's stdin, if the caller supplied any, and close it so
    # the child sees EOF rather than waiting forever for more.
    if stdin is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin)
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

    deadline = started + timeout_ms / 1000.0
    stop_reason = ""
    term_deadline: float | None = None
    kill_deadline: float | None = None
    kill_sent = False

    def signal_group(sig: int) -> None:
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            pass

    def group_exists() -> bool:
        try:
            os.killpg(proc.pid, 0)
            return True
        except ProcessLookupError:
            return False
        except (PermissionError, OSError):
            # If presence cannot be disproved, keep the cleanup path fail-safe.
            return True

    try:
        for name, stream in streams:
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
        while True:
            now = time.monotonic()
            if not stop_reason and now >= deadline:
                timed_out = True
                stop_reason = "timeout"
                signal_group(signal.SIGTERM)
                term_deadline = now + 2.0
            elif stop_reason and not kill_sent and term_deadline is not None and now >= term_deadline:
                signal_group(signal.SIGKILL)
                kill_sent = True
                kill_deadline = now + 1.0
            elif kill_sent and kill_deadline is not None and now >= kill_deadline:
                break

            if proc.poll() is not None and not selector.get_map():
                if not stop_reason and group_exists():
                    # A command may daemonize a same-group child and close its
                    # inherited pipes. The leader exiting is not completion:
                    # keep the invocation's process group from outliving it.
                    stop_reason = "leader_exit"
                    signal_group(signal.SIGTERM)
                    term_deadline = now + 0.25
                    continue
                if stop_reason and not kill_sent:
                    # The group may still contain a child that closed both pipes
                    # and ignored TERM after the original process exited.
                    signal_group(signal.SIGKILL)
                    kill_sent = True
                    kill_deadline = now + 0.1
                    continue
                if kill_sent and kill_deadline is not None and now < kill_deadline:
                    time.sleep(min(0.05, kill_deadline - now))
                    continue
                break
            wait_for = 0.05
            if not stop_reason:
                wait_for = min(wait_for, max(0.0, deadline - now))
            elif not kill_sent and term_deadline is not None:
                wait_for = min(wait_for, max(0.0, term_deadline - now))
            elif kill_deadline is not None:
                wait_for = min(wait_for, max(0.0, kill_deadline - now))

            ready = selector.select(wait_for) if selector.get_map() else ()
            if not ready:
                if not selector.get_map():
                    time.sleep(wait_for)
                continue
            for key, _mask in ready:
                stream = key.fileobj
                name = key.data
                try:
                    chunk = os.read(stream.fileno(), 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(stream)
                    stream.close()
                    continue
                buffer = captured[name]
                # One command gets one combined output budget. Applying the
                # limit separately to stdout and stderr doubled the promised
                # memory bound when a child wrote to both streams.
                remaining = max_output_bytes - sum(len(part) for part in captured.values())
                if len(chunk) > remaining:
                    if remaining > 0:
                        buffer.extend(chunk[:remaining])
                    truncated = True
                    if not stop_reason:
                        output_limited = True
                        stop_reason = "output_limit"
                        signal_group(signal.SIGTERM)
                        term_deadline = time.monotonic() + 2.0
                else:
                    buffer.extend(chunk)
    except BaseException:
        # Parent-side cancellation or pipe/selector failures must not orphan
        # an already-started command. Kill the whole session even when its
        # leader has exited and only descendants remain.
        signal_group(signal.SIGTERM)
        try:
            proc.wait(timeout=0.1)
        except subprocess.TimeoutExpired:
            pass
        signal_group(signal.SIGKILL)
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        selector.close()
        for _name, stream in streams:
            if stream is not None and not stream.closed:
                stream.close()

    if proc.poll() is None:
        signal_group(signal.SIGKILL)
    try:
        exit_code = proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        exit_code = proc.poll()
    raw_out = bytes(captured["stdout"])
    raw_err = bytes(captured["stderr"])

    def decode(blob: bytes) -> str:
        return blob.decode("utf-8", "replace")

    note = detail
    if timed_out:
        note = (note + "; " if note else "") + f"killed after {timeout_ms}ms (process group TERM→KILL)"
    elif output_limited:
        note = (note + "; " if note else "") + "output cap reached; process group terminated (TERM→KILL)"
    elif stop_reason == "leader_exit":
        note = (note + "; " if note else "") + "remaining process-group descendants terminated after leader exit"

    return SandboxResult(
        argv=tuple(argv),
        backend=backend,
        isolation=isolation,
        isolation_class=isolation_class,
        exit_code=exit_code,
        timed_out=timed_out,
        stdout=decode(raw_out),
        stderr=decode(raw_err),
        duration_ms=int((time.monotonic() - started) * 1000),
        truncated=truncated,
        detail=note,
    )


def _run_scoped_popen(
    argv: Sequence[str],
    *,
    aggregate_resource_scope: str,
    memory_max_bytes: int,
    max_tasks: int,
    **kwargs: Any,
) -> SandboxResult:
    """Run under PID-1-owned aggregate limits and tear down the whole scope."""
    if aggregate_resource_scope == "off":
        return _run_popen(argv, **kwargs)
    from tools.systemd_scope import SystemdScopeError, cleanup_systemd_scope, systemd_scope_argv

    marker_read, marker_write = os.pipe()
    marker_loader = (
        "import os,sys; fd=int(sys.argv[1]); os.write(fd,b'\\x01'); os.close(fd); "
        "os.execvp(sys.argv[2],sys.argv[2:])"
    )
    marker_command = (sys.executable, "-c", marker_loader, str(marker_write), *argv)
    try:
        scoped_argv, unit = systemd_scope_argv(
            marker_command,
            memory_max_bytes=memory_max_bytes,
            tasks_max=max_tasks,
        )
    except SystemdScopeError as error:
        os.close(marker_read)
        os.close(marker_write)
        raise SandboxError(str(error)) from error
    existing_pass_fds = tuple(kwargs.get("pass_fds", ()))
    kwargs["pass_fds"] = (*existing_pass_fds, marker_write)
    result: SandboxResult | None = None
    try:
        try:
            result = _run_popen(scoped_argv, **kwargs)
        finally:
            os.close(marker_write)
            marker_write = -1
            try:
                marker = os.read(marker_read, 2)
            except OSError:
                marker = b""
            os.close(marker_read)
            marker_read = -1
    finally:
        for fd in (marker_write, marker_read):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            cleaned, cleanup_detail = cleanup_systemd_scope(unit)
        except Exception as error:  # cleanup diagnostics must not hide a child failure
            cleaned = False
            cleanup_detail = f"systemd scope cleanup raised {type(error).__name__}; descendants may remain"
    assert result is not None
    detail = result.detail
    if detail:
        detail += "; "
    setup_failed = marker != b"\x01"
    if setup_failed:
        detail += "; systemd did not start the scoped command; aggregate limits were not established"
    else:
        detail += (
            f"aggregate cgroup enforced by systemd system scope (MemoryMax={memory_max_bytes}, "
            f"TasksMax={max_tasks}, CPUQuota=100%)"
        )
    if cleanup_detail:
        detail += "; " + cleanup_detail
    return replace(
        result,
        argv=tuple(argv),
        detail=detail,
        aggregate_setup_failed=setup_failed,
        aggregate_cleanup_failed=not cleaned,
    )


def _minimal_identity_files() -> tuple[str, str]:
    """Synthesize minimal /etc/passwd and /etc/group contents for the sandbox.

    Only the invoking uid/gid gets an entry; every other host user stays
    invisible inside the sandbox (threat-model residual risk #2). The current
    user's name, home and shell are preserved verbatim, so getpwuid/getpwnam,
    whoami, id and git keep working exactly as outside; enumeration
    (getpwent) simply sees one user. ``pwd``/``grp`` are imported locally so
    this module still imports on platforms without them.
    """
    import grp
    import pwd

    uid, gid = os.getuid(), os.getgid()
    try:
        entry = pwd.getpwuid(uid)
        user, home, shell = entry.pw_name, entry.pw_dir, entry.pw_shell or "/bin/sh"
    except KeyError:
        # NSS-backed user (sssd/LDAP) with no file entry: the numeric ids are
        # still everything a tool needs to resolve the current user.
        user, home, shell = f"user{uid}", "/", "/bin/sh"
    try:
        group = grp.getgrgid(gid).gr_name
    except KeyError:
        group = f"group{gid}"
    passwd = f"{user}:x:{uid}:{gid}::{home}:{shell}\n"
    groups = f"{group}:x:{gid}:\n"
    return passwd, groups


def _bwrap_argv(
    request: SandboxRequest,
    *,
    bwrap_path: str,
    seccomp_fd: int | None = None,
    passwd_path: str | None = None,
    group_path: str | None = None,
    capdrop_whitelist: tuple[str, ...] | None = None,
    cap_drop_supported: bool = False,
) -> list[str]:
    """Build a conservative bubblewrap command line around the user argv."""
    workspace = Path(os.path.realpath(str(request.workspace)))
    cwd = Path(os.path.realpath(str(request.cwd)))
    # Pledge enforcement at the mount layer: a declared promise set without
    # wpath/cpath turns the workspace bind read-only. The semantic layer
    # (PledgeContext.require) fails closed too; this is defense in depth.
    pledges = frozenset(request.pledges or ())
    temporary_writable = request.pledges is None or "tmppath" in pledges
    workspace_bind = "--bind"
    if request.pledges is not None and not ({"wpath", "cpath"} & pledges):
        workspace_bind = "--ro-bind"
    # Host paths the child needs to actually execute anything useful. Bound
    # read-only; the workspace is the only writable bind.
    #
    # Deliberately NOT bound: /etc/resolv.conf and /etc/ssl — the network
    # namespace is always unshared (network=true is refused), so nothing
    # inside can do DNS or TLS anyway, and resolv.conf leaks the operator's
    # internal DNS layout; the real /etc/passwd and /etc/group — replaced by
    # single-user synthetic files (see _minimal_identity_files) so the other
    # host users stay invisible.
    ro_binds = []
    for host_path in ("/usr", "/bin", "/lib", "/lib64", "/sbin"):
        if Path(host_path).exists():
            ro_binds.extend(["--ro-bind", host_path, host_path])
    identity_binds: list[str] = []
    if passwd_path is not None:
        identity_binds.extend(["--ro-bind", passwd_path, "/etc/passwd"])
    if group_path is not None:
        identity_binds.extend(["--ro-bind", group_path, "/etc/group"])
    seccomp_args: list[str] = []
    if seccomp_fd is not None:
        # bwrap reads the BPF program from this fd at exec time; the caller
        # keeps it open via Popen(pass_fds=[...]).
        seccomp_args = ["--seccomp", str(seccomp_fd)]
    cap_args: list[str] = []
    if capdrop_whitelist is not None and cap_drop_supported:
        # --cap-drop ALL then --cap-add per whitelist entry: bwrap(1)
        # processes the two in command-line order, so the adds survive.
        cap_args = bwrap_capability_args(capdrop_whitelist)
    governance_mounts: list[str] = []
    governance = workspace / ".northstar"
    if governance.is_symlink():
        raise SandboxError("workspace .northstar is a symlink; refusing to sandbox governance through an alias")
    if governance.is_dir():
        governance_mounts.extend(["--ro-bind", str(governance), str(governance)])
        sandbox_tmp = governance / "tmp"
        if sandbox_tmp.is_symlink():
            raise SandboxError("workspace .northstar/tmp is a symlink; refusing an unsafe sandbox temp mount")
        if sandbox_tmp.is_dir() and temporary_writable:
            # Tempfiles used by the runtime are passed by fd. The command gets
            # an ephemeral tmpfs at the same path, never a writable view of
            # governance files.
            governance_mounts.extend(["--tmpfs", str(sandbox_tmp)])
    tmp_mount_args = ["--tmpfs", "/tmp"] if temporary_writable else ["--dir", "/tmp"]
    argv = [
        bwrap_path,
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        *seccomp_args,
        *cap_args,
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        *tmp_mount_args,
        "--dir",
        "/var",
        "--dir",
        "/run",
        *ro_binds,
        *identity_binds,
        workspace_bind,
        str(workspace),
        str(workspace),
        *governance_mounts,
        "--chdir",
        str(cwd),
        "--",
        *request.argv,
    ]
    return argv


def run_sandboxed(
    request: SandboxRequest,
    *,
    backend: str = "auto",
    capabilities: SandboxCapabilities | None = None,
) -> SandboxResult:
    """Run ``request`` under the resolved backend. Never uses ``shell=True``."""
    _validate_request(request)
    caps = capabilities or probe_capabilities()
    chosen = resolve_backend(backend, capabilities=caps)
    workspace = Path(os.path.realpath(str(request.workspace)))
    cwd = Path(os.path.realpath(str(request.cwd)))
    env = _scrubbed_env(request.env, workspace=workspace)
    seccomp_mode = (request.seccomp or "auto").strip().lower()

    # Pledge semantic layer: declare before anything runs. A Shell execution
    # inherently spawns and execs, so a pledge set without proc+exec is
    # refused here — fail closed, before the command exists.
    pledge_ctx: PledgeContext | None = None
    if request.pledges is not None:
        try:
            pledge_ctx = PledgeContext.pledge(request.pledges)
            pledge_ctx.require("proc")
            pledge_ctx.require("exec")
        except (PledgeError, PledgeViolation) as error:
            raise SandboxError(f"pledge refused: {error}") from error

    if chosen == "bwrap":
        assert caps.bwrap_path  # resolve_backend guaranteed usable
        if request.capdrop_whitelist is not None and not caps.bwrap_cap_drop:
            raise SandboxError(
                "bwrap capability drop was requested but its live --cap-drop probe failed; "
                "refusing to run without the configured capability boundary (set capdrop=off only by operator choice)"
            )
        if seccomp_mode != "off" and not caps.bwrap_seccomp:
            raise SandboxError(
                "bwrap seccomp was requested but its live filter probe failed; "
                "refusing to run without the configured syscall boundary (set seccomp=off only by operator choice)"
            )
        seccomp_fd: int | None = None
        seccomp_file = None
        pass_fds: list[int] = []
        # The sandbox gets a synthetic identity: only the invoking user
        # exists inside (see _minimal_identity_files). The temp files live
        # under the workspace tmp dir, next to the seccomp program.
        tmpdir = workspace / ".northstar" / "tmp"
        governance = workspace / ".northstar"
        if governance.is_symlink():
            raise SandboxError("workspace .northstar is a symlink; refusing bwrap governance protection")
        if governance.exists() and not governance.is_dir():
            raise SandboxError("workspace .northstar exists but is not a directory")
        governance.mkdir(parents=True, exist_ok=True, mode=0o700)
        if tmpdir.is_symlink():
            raise SandboxError("workspace .northstar/tmp is a symlink; refusing bwrap temp setup")
        tmpdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        passwd_content, group_content = _minimal_identity_files()
        identity_paths: list[str] = []
        try:
            for prefix, content in (("passwd-", passwd_content), ("group-", group_content)):
                fh = tempfile.NamedTemporaryFile(prefix=prefix, dir=str(tmpdir), delete=False)
                try:
                    fh.write(content.encode("utf-8"))
                    fh.flush()
                finally:
                    fh.close()
                identity_paths.append(fh.name)
        except Exception:
            for name in identity_paths:
                try:
                    os.unlink(name)
                except OSError:
                    pass
            raise
        passwd_path, group_path = identity_paths
        detail = "network namespace unshared; workspace writable, .northstar read-only (ephemeral temp mount)"
        if request.capdrop_whitelist is None:
            detail += "; capability drop disabled by operator"
        if (request.landlock or "auto").strip().lower() != "off":
            # Landlock is a process-backend mechanism; bwrap already confines
            # paths more strongly via read-only mounts, so there is nothing
            # to add here. Stated, not silently assumed.
            detail += "; landlock n/a (bwrap mounts already confine paths)"
        if pledge_ctx is not None and not ({"wpath", "cpath"} & pledge_ctx.promises):
            detail = "network namespace unshared; workspace is read-only (pledge: no wpath/cpath)"
        if seccomp_mode != "off":
            # The BPF denylist rides into bwrap on an inherited fd
            # (``bwrap --seccomp FD``). A temp file under the workspace tmp dir
            # keeps the bytes off any shared location.
            seccomp_file = tempfile.NamedTemporaryFile(
                prefix="seccomp-", suffix=".bpf", dir=str(tmpdir), delete=False
            )
            try:
                seccomp_file.write(build_default_filter())
                seccomp_file.flush()
                # Rewind for the same reason as the probe above: bwrap
                # reads the program from the fd's current offset.
                seccomp_file.seek(0)
                seccomp_fd = seccomp_file.fileno()
                pass_fds.append(seccomp_fd)
                detail += "; seccomp denies network socket creation and escape syscalls (EPERM)"
            except Exception:
                seccomp_file.close()
                raise
        else:
            detail += "; seccomp disabled by operator"
        try:
            wrapped = _bwrap_argv(
                request,
                bwrap_path=caps.bwrap_path,
                seccomp_fd=seccomp_fd,
                passwd_path=passwd_path,
                group_path=group_path,
                capdrop_whitelist=request.capdrop_whitelist,
                cap_drop_supported=caps.bwrap_cap_drop,
            )
            from tools.resource_limits import MAX_OPEN_FILES, resource_limits_loader_argv

            wrapped = resource_limits_loader_argv(
                wrapped,
                {
                    "cpu_seconds": request.cpu_limit_seconds,
                    "memory_bytes": request.memory_limit_bytes,
                    "file_size_bytes": request.file_size_limit_bytes,
                    "open_files": MAX_OPEN_FILES,
                },
            )
            detail += (
                f"; per-process resource ceilings: CPU {request.cpu_limit_seconds}s, "
                f"address space {request.memory_limit_bytes} bytes, "
                f"file size {request.file_size_limit_bytes} bytes, "
                f"open files {MAX_OPEN_FILES}, core dumps disabled (not aggregate quotas)"
            )
            if request.capdrop_whitelist is not None:
                wl = ",".join(sorted(parse_whitelist(request.capdrop_whitelist))) or "deny-all"
                detail += f"; capdrop: --cap-drop ALL (+{wl})"
            result = _run_scoped_popen(
                wrapped,
                aggregate_resource_scope=request.aggregate_resource_scope,
                memory_max_bytes=request.memory_limit_bytes,
                max_tasks=request.max_tasks,
                cwd=cwd,  # bwrap --chdir is authoritative; cwd here is best-effort
                env=env,
                timeout_ms=request.timeout_ms,
                max_output_bytes=request.max_output_bytes,
                backend="bwrap",
                isolation="os",
                isolation_class="os",
                detail=detail,
                pass_fds=pass_fds,
                stdin=request.stdin,
            )
        finally:
            if seccomp_file is not None:
                seccomp_file.close()
            unlink_names = identity_paths
            if seccomp_file is not None:
                unlink_names = [seccomp_file.name] + unlink_names
            for name in unlink_names:
                try:
                    os.unlink(name)
                except OSError:
                    pass
        return result

    if seccomp_mode == "on" and not sys.platform.startswith("linux"):
        # No silent downgrade: the operator required the filter, and this
        # platform cannot apply one on any backend.
        raise SandboxError(
            f"seccomp='on' requires a platform that can load a BPF filter "
            f"(this host is {sys.platform})."
        )
    landlock_mode = (request.landlock or "auto").strip().lower()
    if landlock_mode == "on" and not (
        sys.platform.startswith("linux") and landlock_supported()
    ):
        # No silent downgrade either: the operator required the path
        # allowlist, and this host cannot enforce one.
        raise SandboxError(
            "landlock='on' requires a Linux kernel with Landlock "
            f"(this host: {sys.platform}, landlock_supported={landlock_supported()})."
        )
    landlock_available = sys.platform.startswith("linux") and landlock_supported()
    pledge_is_narrowed = (
        pledge_ctx is not None and pledge_ctx.promises != frozenset(PROMISES)
    )
    if pledge_is_narrowed and (landlock_mode == "off" or not landlock_available):
        detail = "landlock='off'" if landlock_mode == "off" else "Landlock is unavailable"
        raise SandboxError(
            f"narrowed Shell pledges require Landlock; {detail}, refusing to run unrestricted"
        )
    if pledge_is_narrowed and seccomp_mode == "off":
        raise SandboxError(
            "narrowed Shell pledges cannot be enforced with seccomp='off' by the current "
            "process launcher; refusing to run with weaker controls"
        )
    base_detail = (
        "process backend: cwd pinned and env scrubbed, but the host filesystem "
        "is still reachable, and governance paths receive no separate "
        "read-only mount — install bubblewrap for OS isolation"
    )
    exec_argv: Sequence[str] = request.argv
    # This interpreter bootstraps the security wrappers before the target
    # command. Never resolve it through the (potentially writable) child PATH.
    python = sys.executable
    if seccomp_mode != "off" and sys.platform.startswith("linux"):
        # The filter rides in on a python wrapper that prctl()s it before
        # exec (see tools/seccomp.py: no preexec_fn, so no fork-in-threads
        # hazard). The audit trail keeps the original argv; the wrapper is
        # an implementation detail named in `detail`.
        python = sys.executable
        if pledge_ctx is not None and landlock_available and landlock_mode != "off":
            # Pledge mechanism layer: Landlock self-restriction (filesystem
            # promises -> PATH_BENEATH rules) + the same seccomp denylist,
            # applied irreversibly before exec. Reported honestly in `detail`.
            tmpdir = str(workspace / ".northstar" / "tmp")
            rules = filesystem_rules(
                pledge_ctx.promises, workspace=str(workspace), tmpdir=tmpdir
            )
            exec_argv = pledge_loader_argv(rules, request.argv, python=python)
            report = enforcement_report(pledge_ctx.promises, backend="process")
            detail = (
                base_detail
                + f"; pledge {sorted(pledge_ctx.promises)}; landlock self-restriction active"
                + "; seccomp denies network socket creation"
            )
        elif pledge_ctx is not None:
            # The default full promise set adds no per-call restrictions. On
            # hosts where Landlock is unavailable (or explicitly off), keep
            # the ordinary seccomp process backend usable and report the
            # missing path layer; narrowed promises were rejected above.
            exec_argv = prctl_loader_argv(request.argv, python=python)
            report = enforcement_report(pledge_ctx.promises, backend="process")
            detail = (
                base_detail
                + f"; pledge {sorted(pledge_ctx.promises)}; no narrower pledge requested; "
                + f"landlock not applied ({report['landlock']['detail']})"
                + "; seccomp denies network socket creation"
            )
        else:
            exec_argv = prctl_loader_argv(request.argv, python=python)
            detail = base_detail + "; seccomp denies network socket creation and escape syscalls (prctl, EPERM on deny)"
    else:
        detail = base_detail + "; network sockets are not confined because seccomp is unavailable or disabled"
        if seccomp_mode != "off":
            detail += f" ({sys.platform} cannot load a BPF filter)"
        if pledge_ctx is not None and pledge_is_narrowed:
            # Landlock is the mechanism for narrowed filesystem promises even
            # when the operator disables the seccomp denylist.
            rules = filesystem_rules(
                pledge_ctx.promises,
                workspace=str(workspace),
                tmpdir=str(workspace / ".northstar" / "tmp"),
            )
            exec_argv = landlock_loader_argv(request.argv, {
                "mode": "on",
                "workspace": str(workspace),
                "rules": [rule.as_dict() for rule in rules],
            }, python=python)
            detail += "; pledge path restrictions enforced by Landlock"
    # Capability drop: outermost wrapper, so the report fd is written and
    # closed before the next exec and the drop is the last gate the tool
    # command passes. Linux only; elsewhere the request is refused loudly
    # only when an explicit whitelist was asked for (validated above).
    capdrop_report: dict[str, Any] | None = None
    cap_pipe_r: int | None = None
    cap_pipe_w: int | None = None
    capdrop_pass_fds: list[int] = []
    if request.capdrop_whitelist is not None:
        if sys.platform.startswith("linux"):
            python = sys.executable
            cap_pipe_r, cap_pipe_w = os.pipe()
            exec_argv = capdrop_loader_argv(
                exec_argv,
                sorted(parse_whitelist(request.capdrop_whitelist)),
                fd=cap_pipe_w,
                python=python,
            )
            capdrop_pass_fds.append(cap_pipe_w)
            detail += "; capdrop launcher active (capset zeroing, fail-closed)"
        else:
            detail += "; capdrop not applied (non-Linux: no capset/prctl)"
    landlock_report: dict[str, Any] | None = None
    landlock_pipe_r: int | None = None
    landlock_pipe_w: int | None = None
    if landlock_mode != "off" and sys.platform.startswith("linux") and landlock_supported():
        # The Landlock allowlist rides in on an outer python wrapper (see
        # tools/sandbox.py): path layer outside, syscall layer inside.
        spec = default_profile(str(workspace))
        spec["mode"] = landlock_mode
        # The loader reports its outcome through this pipe, so the caller
        # can tell "the boundary was established" from "the boundary could
        # not be established and we ran anyway".  A stderr warning alone
        # would not be a programmatic answer.
        landlock_pipe_r, landlock_pipe_w = os.pipe()
        exec_argv = landlock_loader_argv(
            exec_argv, spec, python=python, report_fd=landlock_pipe_w
        )
        capdrop_pass_fds.append(landlock_pipe_w)
        detail += "; landlock path allowlist active (FS deny-by-default, TCP denied)"
    elif landlock_mode != "off":
        # Graceful degradation, stated out loud: the loader would also warn
        # on stderr, but the detail line is what the operator reads.
        detail += "; landlock not applied (kernel lacks Landlock; seccomp layer still enforced)"
    from tools.resource_limits import MAX_OPEN_FILES, resource_limits_loader_argv

    exec_argv = resource_limits_loader_argv(
        exec_argv,
        {
            "cpu_seconds": request.cpu_limit_seconds,
            "memory_bytes": request.memory_limit_bytes,
            "file_size_bytes": request.file_size_limit_bytes,
            "open_files": MAX_OPEN_FILES,
        },
        python=python,
    )
    detail += (
        f"; per-process resource ceilings: CPU {request.cpu_limit_seconds}s, "
        f"address space {request.memory_limit_bytes} bytes, "
        f"file size {request.file_size_limit_bytes} bytes, "
        f"open files {MAX_OPEN_FILES}, core dumps disabled (not aggregate quotas)"
    )
    result = _run_scoped_popen(
        exec_argv,
        aggregate_resource_scope=request.aggregate_resource_scope,
        memory_max_bytes=request.memory_limit_bytes,
        max_tasks=request.max_tasks,
        cwd=cwd,
        env=env,
        timeout_ms=request.timeout_ms,
        max_output_bytes=request.max_output_bytes,
        backend="process",
        isolation="process",
        stdin=request.stdin,
        # The optimistic class, corrected below once the Landlock loader has
        # reported whether the boundary was ACTUALLY established.  A class
        # that is claimed before the fact and never corrected is exactly the
        # quiet lie this class exists to prevent.
        isolation_class=(
            "fs" if (landlock_available and landlock_mode != "off") else "none"
        ),
        detail=detail,
        pass_fds=capdrop_pass_fds,
    )
    effective_class = result.isolation_class
    if cap_pipe_r is not None:
        # The loader closes the write end before exec; the child is reaped
        # by now, so every write end is gone and the read terminates.
        assert cap_pipe_w is not None
        os.close(cap_pipe_w)
        try:
            with os.fdopen(cap_pipe_r, "r", encoding="utf-8") as handle:
                raw_report = handle.read(1 << 20)
        except OSError:
            raw_report = ""
            cap_pipe_r = None
        if raw_report.strip():
            try:
                parsed = json.loads(raw_report)
                capdrop_report = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                capdrop_report = None
        # Append onto the detail _run_popen returned: it may carry
        # timeout/output-cap notes, which must not be clobbered.
        final_detail = result.detail
        if capdrop_report is not None:
            final_detail = final_detail + "; " + summarize_report(capdrop_report)
        else:
            final_detail = final_detail + "; capdrop report unreadable (child killed before reporting?)"
    else:
        final_detail = result.detail
    if landlock_pipe_r is not None:
        # Same discipline as the capdrop report: the loader closes the write
        # end before exec, the child is reaped, so the read terminates.  A
        # report that cannot be read is NOT evidence of a restriction --
        # landlock_report() says so, and the result carries that verdict.
        assert landlock_pipe_w is not None
        os.close(landlock_pipe_w)
        try:
            with os.fdopen(landlock_pipe_r, "r", encoding="utf-8") as handle:
                raw_landlock = handle.read(1 << 20)
        except OSError:
            raw_landlock = ""
            landlock_pipe_r = None
        landlock_report = parse_landlock_report(raw_landlock)
        if landlock_report.get("established"):
            final_detail = final_detail + "; landlock established (ABI %s)" % (
                landlock_report.get("abi", "?"),
            )
        else:
            # The honest line: the boundary was NOT established, and why.
            final_detail = final_detail + "; landlock NOT established (%s: %s)" % (
                landlock_report.get("step") or "unknown",
                landlock_report.get("detail") or "no detail",
            )
            # The class follows the FACT, not the intent: a Landlock layer
            # that did not establish leaves the host filesystem reachable,
            # so the run's class is `none` and not `fs`.  The optimistic
            # class is corrected here, after the report, for exactly this
            # reason.
            effective_class = "none"
    # The audit trail records what the caller asked for, not the wrapper.
    return replace(
        result,
        argv=request.argv,
        capdrop=capdrop_report,
        landlock=landlock_report,
        isolation_class=effective_class,
        detail=final_detail,
    )


__all__ = [
    "BACKENDS",
    "DEFAULT_ISOLATION_CLASS",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_TIMEOUT_MS",
    "ISOLATION_CLASSES",
    "ISOLATION_LADDER",
    "MAX_OUTPUT_BYTES",
    "MAX_TASKS",
    "MAX_TIMEOUT_MS",
    "REQUIRED_ISOLATION_CLASS",
    "SECCOMP_MODES",
    "SandboxCapabilities",
    "SandboxError",
    "SandboxRequest",
    "SandboxResult",
    "isolation_class_at_least",
    "isolation_class_detail",
    "probe_capabilities",
    "reset_capabilities_cache",
    "resolve_backend",
    "resolve_isolation_class",
    "run_sandboxed",
]
