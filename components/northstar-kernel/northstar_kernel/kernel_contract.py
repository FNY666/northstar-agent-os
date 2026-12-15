"""Process-model contracts for the Northstar Agent OS kernel.

The kernel is deliberately small: it owns *processes*, not prompts.  A process
is an argv vector launched in its own session/process group, with a workspace
cwd, a wall-clock timeout, a priority and an append-only log.  The kernel
records what it launched and what it observed; it never claims that a model
"thought" or that an external effect happened.

Why argv instead of a shell string
----------------------------------
A shell string is an injection surface.  The kernel accepts a JSON argv list,
executes it with ``subprocess.Popen`` (no ``shell=True``) and refuses NUL,
empty arguments and absurd sizes.  Callers that need a shell can invoke
``/bin/sh -c`` explicitly; that choice is then visible in the process table.

Why a kernel-assigned pid
-------------------------
The OS pid can be reused after a process exits.  The kernel keeps its own
monotonic ``pid`` (``p-000001`` style integer) and records ``os_pid``
separately.  A record is authoritative for the kernel pid; ``os_pid`` is an
observation that is only meaningful while the record is ``running``.

Schema: ``northstar.kernel.process.v1``.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

SCHEMA = "northstar.kernel.process.v1"

#: Kernel pid namespace.  Integers are issued by SQLite AUTOINCREMENT; the
#: public spelling is stable and sortable.
PID_PREFIX = "p-"

MAX_ARGV = 64
MAX_ARG_CHARS = 4096
MAX_CWD_CHARS = 4096
MAX_LABELS = 32
MAX_LABEL_KEY_CHARS = 64
MAX_LABEL_VALUE_CHARS = 256
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 24 * 3600.0
MIN_PRIORITY = 0
MAX_PRIORITY = 1000

MIN_MEMORY_BYTES = 1024 * 1024
MAX_MEMORY_BYTES = 1024**4
MAX_PIDS = 100_000
MIN_CPU_QUOTA_US = 1_000
MAX_CPU_QUOTA_US = 10**9
MIN_CPU_PERIOD_US = 1_000
MAX_CPU_PERIOD_US = 10**9
MAX_ISOLATION_PATHS = 16
MAX_ISOLATION_PATH_CHARS = 4096
MAX_ROOTFS_BINDS = 8

_ROOTFS_BIND_RESERVED_PREFIXES = (
    "/proc",
    "/tmp",
    "/dev",
    "/workspace",
    "/.oldroot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc",
)

_ROOTFS_BIND_FORBIDDEN_SOURCES = (
    "/",
    "/proc",
    "/sys",
    "/dev",
    "/run",
)

#: Paths that must never become writable under a filesystem confinement
#: policy.  The root itself is special-cased; the other entries also protect
#: their descendants (a writable ``/usr/local/work`` would otherwise punch a
#: hole through the read-only system tree).
PROTECTED_WRITE_ROOTS = ("/", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/usr/local", "/opt")

#: Isolation backends understood by this kernel.  ``landlock`` is a
#: filesystem-only backend; it is not a namespace, seccomp or cgroup
#: replacement.
ISOLATION_BACKENDS = ("landlock",)

#: States a record can be in.  ``exited`` means exit code 0; ``failed`` means
#: a non-zero exit that the kernel observed; ``killed`` means the kernel sent
#: the signal; ``timed_out`` means the deadline fired; ``lost`` means the
#: kernel cannot account for the process (crash/orphan), never "probably ok".
STATES = ("queued", "running", "exited", "failed", "killed", "timed_out", "lost")
TERMINAL_STATES = frozenset({"exited", "failed", "killed", "timed_out", "lost"})

_LABEL_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


class KernelContractError(ValueError):
    """A process request or record violates the kernel contract."""


@dataclass(frozen=True)
class ResourceLimits:
    """Optional cgroup v2 limits for one process.

    ``None`` means "do not write this controller".  A requested limit is
    fail-closed: if the host cannot create the cgroup or write the file, the
    process is not started, because running it unlimited after the caller
    asked for a limit would be a silent policy downgrade.
    """

    memory_bytes: int | None = None
    pids_max: int | None = None
    cpu_quota_us: int | None = None
    cpu_period_us: int = 100_000

    def __post_init__(self) -> None:
        if self.memory_bytes is not None:
            if isinstance(self.memory_bytes, bool) or not isinstance(self.memory_bytes, int):
                raise KernelContractError("memory_bytes must be an integer")
            if not MIN_MEMORY_BYTES <= self.memory_bytes <= MAX_MEMORY_BYTES:
                raise KernelContractError("memory_bytes is out of range")
        if self.pids_max is not None:
            if isinstance(self.pids_max, bool) or not isinstance(self.pids_max, int):
                raise KernelContractError("pids_max must be an integer")
            if not 1 <= self.pids_max <= MAX_PIDS:
                raise KernelContractError("pids_max is out of range")
        if self.cpu_quota_us is not None:
            if isinstance(self.cpu_quota_us, bool) or not isinstance(self.cpu_quota_us, int):
                raise KernelContractError("cpu_quota_us must be an integer")
            if not MIN_CPU_QUOTA_US <= self.cpu_quota_us <= MAX_CPU_QUOTA_US:
                raise KernelContractError("cpu_quota_us is out of range")
        if isinstance(self.cpu_period_us, bool) or not isinstance(self.cpu_period_us, int):
            raise KernelContractError("cpu_period_us must be an integer")
        if not MIN_CPU_PERIOD_US <= self.cpu_period_us <= MAX_CPU_PERIOD_US:
            raise KernelContractError("cpu_period_us is out of range")
        if self.cpu_quota_us is not None and self.cpu_quota_us > self.cpu_period_us * 1000:
            raise KernelContractError("cpu_quota_us is unreasonably large for the period")

    @property
    def requested(self) -> bool:
        return self.memory_bytes is not None or self.pids_max is not None or self.cpu_quota_us is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "memory_bytes": self.memory_bytes,
            "pids_max": self.pids_max,
            "cpu_quota_us": self.cpu_quota_us,
            "cpu_period_us": self.cpu_period_us,
        }


def kernel_pid(value: int) -> str:
    """Render an integer kernel pid in its public form."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise KernelContractError("kernel pid must be a positive integer")
    return f"{PID_PREFIX}{value:06d}"


def parse_kernel_pid(value: str | int) -> int:
    """Parse ``p-000001`` (or a bare positive integer) into an integer."""
    if isinstance(value, bool):
        raise KernelContractError("kernel pid must not be a bool")
    if isinstance(value, int):
        if value <= 0:
            raise KernelContractError("kernel pid must be positive")
        return value
    if not isinstance(value, str):
        raise KernelContractError("kernel pid must be a string or integer")
    text = value.strip()
    if text.startswith(PID_PREFIX):
        text = text[len(PID_PREFIX) :]
    if not text.isdigit() or int(text) <= 0:
        raise KernelContractError("kernel pid is invalid")
    return int(text)


def _clean_string(value: Any, name: str, *, max_chars: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise KernelContractError(f"{name} must be a string")
    if "\x00" in value:
        raise KernelContractError(f"{name} must not contain NUL")
    text = value.strip()
    if not text and not allow_empty:
        raise KernelContractError(f"{name} must not be empty")
    if len(text) > max_chars:
        raise KernelContractError(f"{name} is too long")
    return text


def _clean_isolation_paths(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise KernelContractError(f"{name} must be a tuple or list")
    if len(value) > MAX_ISOLATION_PATHS:
        raise KernelContractError(f"{name} has too many paths")
    cleaned: list[str] = []
    for index, item in enumerate(value):
        text = _clean_string(
            item,
            f"{name}[{index}]",
            max_chars=MAX_ISOLATION_PATH_CHARS,
        )
        path = Path(text).expanduser()
        if not path.is_absolute():
            raise KernelContractError(f"{name}[{index}] must be absolute")
        path = path.resolve()
        if not path.exists():
            raise KernelContractError(f"{name}[{index}] does not exist")
        cleaned.append(str(path))
    if len(set(cleaned)) != len(cleaned):
        raise KernelContractError(f"{name} contains duplicate paths")
    return tuple(cleaned)


def _clean_rootfs_binds(value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, (tuple, list)):
        raise KernelContractError("isolation.rootfs_binds must be a tuple or list")
    if len(value) > MAX_ROOTFS_BINDS:
        raise KernelContractError("isolation.rootfs_binds has too many entries")
    cleaned: list[tuple[str, str]] = []
    destinations: set[str] = set()
    for index, item in enumerate(value):
        if isinstance(item, dict):
            source = item.get("source")
            destination = item.get("destination")
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            source, destination = item
        else:
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}] must be a source/destination pair"
            )
        source_text = _clean_string(
            source,
            f"isolation.rootfs_binds[{index}].source",
            max_chars=MAX_ISOLATION_PATH_CHARS,
        )
        source_path = Path(source_text).expanduser()
        if not source_path.is_absolute():
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].source must be absolute"
            )
        source_path = source_path.resolve()
        if not source_path.is_dir():
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].source must be an existing directory"
            )
        if any(
            source_path == Path(root)
            or (root != "/" and source_path.is_relative_to(Path(root)))
            for root in _ROOTFS_BIND_FORBIDDEN_SOURCES
        ):
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].source is a host pseudo-filesystem "
                "or the host root and cannot be exposed inside the rootfs"
            )
        destination_text = _clean_string(
            destination,
            f"isolation.rootfs_binds[{index}].destination",
            max_chars=MAX_ISOLATION_PATH_CHARS,
        )
        destination_path = Path(destination_text)
        if not destination_path.is_absolute():
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].destination must be absolute"
            )
        if ".." in destination_path.parts:
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].destination must not contain .."
            )
        destination_norm = destination_path.as_posix()
        if destination_norm == "/":
            raise KernelContractError(
                "isolation.rootfs_binds destination must not be /"
            )
        if any(
            destination_norm == prefix or destination_norm.startswith(prefix + "/")
            for prefix in _ROOTFS_BIND_RESERVED_PREFIXES
        ):
            raise KernelContractError(
                f"isolation.rootfs_binds[{index}].destination is a reserved rootfs path"
            )
        if destination_norm in destinations:
            raise KernelContractError("isolation.rootfs_binds has duplicate destinations")
        destinations.add(destination_norm)
        cleaned.append((str(source_path), destination_norm))
    return tuple(cleaned)


def _is_protected_write_path(path: Path) -> bool:
    if path == Path("/"):
        return True
    return any(
        path == Path(root) or Path(root) in path.parents
        for root in PROTECTED_WRITE_ROOTS
        if root != "/"
    )


@dataclass(frozen=True)
class IsolationPolicy:
    """Optional confinement for one process.

    ``landlock`` is the only backend.  The cwd is always writable; standard
    runtime paths are read-only; callers may add explicit read-only or
    writable paths.  A writable ``/`` or a writable protected system root is
    refused because it would silently disable the policy.  ``seccomp`` adds a
    syscall denylist on top of Landlock.  ``namespaces`` adds the optional
    rootless user + mount + PID namespace launcher; it is a separate layer,
    not a different filesystem backend, and defaults to off.  ``netns`` adds
    a private network namespace with only a loopback interface; it requires
    ``namespaces`` and defaults to off.  ``rootfs`` additionally builds a
    private root filesystem and pivots into it; it requires ``namespaces``
    and defaults to off.
    """

    backend: str = "landlock"
    read_only_paths: tuple[str, ...] = ()
    writable_paths: tuple[str, ...] = ()
    seccomp: bool = False
    namespaces: bool = False
    netns: bool = False
    rootfs: bool = False
    rootfs_binds: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        backend = _clean_string(self.backend, "isolation.backend", max_chars=32)
        if backend not in ISOLATION_BACKENDS:
            raise KernelContractError("isolation backend is not supported")
        if not isinstance(self.seccomp, bool):
            raise KernelContractError("isolation.seccomp must be a boolean")
        if not isinstance(self.namespaces, bool):
            raise KernelContractError("isolation.namespaces must be a boolean")
        if not isinstance(self.netns, bool):
            raise KernelContractError("isolation.netns must be a boolean")
        if not isinstance(self.rootfs, bool):
            raise KernelContractError("isolation.rootfs must be a boolean")
        if not isinstance(self.rootfs_binds, (tuple, list)):
            raise KernelContractError("isolation.rootfs_binds must be a tuple or list")
        if self.namespaces and backend != "landlock":
            raise KernelContractError("isolation.namespaces requires the landlock backend")
        if self.netns and not self.namespaces:
            raise KernelContractError("isolation.netns requires namespaces")
        if self.rootfs and not self.namespaces:
            raise KernelContractError("isolation.rootfs requires namespaces")
        if self.rootfs_binds and not self.rootfs:
            raise KernelContractError("isolation.rootfs_binds requires rootfs")
        object.__setattr__(self, "backend", backend)
        read_only = _clean_isolation_paths(self.read_only_paths, "isolation.read_only_paths")
        writable = _clean_isolation_paths(self.writable_paths, "isolation.writable_paths")
        if any(_is_protected_write_path(Path(path)) for path in writable):
            raise KernelContractError(
                "isolation.writable_paths must not contain / or a protected system path"
            )
        if set(read_only) & set(writable):
            raise KernelContractError("isolation paths must not be both read-only and writable")
        object.__setattr__(self, "read_only_paths", read_only)
        object.__setattr__(self, "writable_paths", writable)
        object.__setattr__(self, "rootfs_binds", _clean_rootfs_binds(self.rootfs_binds))

    def as_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "read_only_paths": list(self.read_only_paths),
            "writable_paths": list(self.writable_paths),
            "seccomp": self.seccomp,
            "namespaces": self.namespaces,
            "netns": self.netns,
            "rootfs": self.rootfs,
            "rootfs_binds": [
                {"source": source, "destination": destination}
                for source, destination in self.rootfs_binds
            ],
        }


@dataclass(frozen=True)
class ProcessSpec:
    """What the caller asks the kernel to launch.

    ``cwd`` is resolved at validation time.  It must exist and be a directory.
    The kernel does not silently create it: a missing workspace is a caller
    error, not a process to run in ``/``.
    """

    argv: tuple[str, ...]
    cwd: str
    timeout_seconds: float = 300.0
    priority: int = 100
    labels: Mapping[str, str] = field(default_factory=dict)
    resources: ResourceLimits | None = None
    isolation: IsolationPolicy | None = None

    def __post_init__(self) -> None:
        argv = self.argv
        if not isinstance(argv, (tuple, list)):
            raise KernelContractError("argv must be a tuple or list")
        if not argv:
            raise KernelContractError("argv must not be empty")
        if len(argv) > MAX_ARGV:
            raise KernelContractError("argv has too many elements")
        cleaned: list[str] = []
        for index, item in enumerate(argv):
            cleaned.append(_clean_string(item, f"argv[{index}]", max_chars=MAX_ARG_CHARS))
        if not cleaned[0]:
            raise KernelContractError("argv[0] must not be empty")
        object.__setattr__(self, "argv", tuple(cleaned))

        cwd = _clean_string(self.cwd, "cwd", max_chars=MAX_CWD_CHARS)
        path = Path(cwd).expanduser()
        if not path.is_absolute():
            path = Path(os.getcwd()) / path
        path = path.resolve()
        if not path.exists():
            raise KernelContractError("cwd does not exist")
        if not path.is_dir():
            raise KernelContractError("cwd is not a directory")
        object.__setattr__(self, "cwd", str(path))

        timeout = self.timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise KernelContractError("timeout_seconds must be a number")
        timeout = float(timeout)
        if not math.isfinite(timeout) or timeout < MIN_TIMEOUT_SECONDS or timeout > MAX_TIMEOUT_SECONDS:
            raise KernelContractError("timeout_seconds is out of range")
        object.__setattr__(self, "timeout_seconds", timeout)

        priority = self.priority
        if isinstance(priority, bool) or not isinstance(priority, int):
            raise KernelContractError("priority must be an integer")
        if priority < MIN_PRIORITY or priority > MAX_PRIORITY:
            raise KernelContractError("priority is out of range")
        object.__setattr__(self, "priority", priority)

        labels = self.labels or {}
        if not isinstance(labels, Mapping):
            raise KernelContractError("labels must be a mapping")
        if len(labels) > MAX_LABELS:
            raise KernelContractError("too many labels")
        clean_labels: dict[str, str] = {}
        for key, value in labels.items():
            if not isinstance(key, str) or not _LABEL_KEY_RE.match(key):
                raise KernelContractError("label key is invalid")
            if not isinstance(value, str) or len(value) > MAX_LABEL_VALUE_CHARS or "\x00" in value:
                raise KernelContractError("label value is invalid")
            clean_labels[key] = value
        object.__setattr__(self, "labels", clean_labels)

        if self.resources is not None and not isinstance(self.resources, ResourceLimits):
            raise KernelContractError("resources must be a ResourceLimits")
        if self.isolation is not None and not isinstance(self.isolation, IsolationPolicy):
            raise KernelContractError("isolation must be an IsolationPolicy")
        if self.isolation is not None and _is_protected_write_path(Path(self.cwd)):
            raise KernelContractError(
                "cwd must not be / or a protected system path when isolation is enabled"
            )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "argv": list(self.argv),
            "cwd": self.cwd,
            "timeout_seconds": self.timeout_seconds,
            "priority": self.priority,
            "labels": dict(sorted(self.labels.items())),
            "resources": None if self.resources is None else self.resources.as_dict(),
            "isolation": None if self.isolation is None else self.isolation.as_dict(),
        }


@dataclass(frozen=True)
class ProcessRecord:
    """The kernel's view of one process."""

    pid: int
    spec: ProcessSpec
    state: str
    os_pid: int | None = None
    exit_code: int | None = None
    error: str = ""
    log_path: str = ""
    created_at: float = 0.0
    started_at: float | None = None
    ended_at: float | None = None
    timed_out: bool = False
    cgroup_path: str = ""
    memory_peak_bytes: int | None = None
    cpu_usage_usec: int | None = None
    pids_peak: int | None = None

    def __post_init__(self) -> None:
        if self.state not in STATES:
            raise KernelContractError("state is invalid")
        if self.os_pid is not None and (isinstance(self.os_pid, bool) or self.os_pid <= 0):
            raise KernelContractError("os_pid must be a positive integer")
        if self.exit_code is not None and (isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)):
            raise KernelContractError("exit_code must be an integer")
        if "\x00" in self.cgroup_path:
            raise KernelContractError("cgroup_path must not contain NUL")
        for name, value in (
            ("memory_peak_bytes", self.memory_peak_bytes),
            ("cpu_usage_usec", self.cpu_usage_usec),
            ("pids_peak", self.pids_peak),
        ):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                raise KernelContractError(f"{name} must be a non-negative integer or None")

    @property
    def public_pid(self) -> str:
        return kernel_pid(self.pid)

    @property
    def terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "pid": self.public_pid,
            "state": self.state,
            "os_pid": self.os_pid,
            "exit_code": self.exit_code,
            "error": self.error or None,
            "log_path": self.log_path,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "timed_out": self.timed_out,
            "cgroup_path": self.cgroup_path,
            "resource_usage": {
                "memory_peak_bytes": self.memory_peak_bytes,
                "cpu_usage_usec": self.cpu_usage_usec,
                "pids_peak": self.pids_peak,
            },
            "process": self.spec.as_dict(),
        }
