"""Optional rootless user + mount + PID namespace launcher.

The launcher is deliberately split into three processes:

* ``L`` is the Popen child.  It creates the user namespace, maps the caller's
  UID/GID to root inside it, makes mount propagation private, and waits for
  ``I``.
* ``I`` is PID 1 in the new PID namespace.  It mounts a private procfs, forks
  the target, and reaps descendants.  It is a fixed, trusted helper; target
  code never runs before the security filters are applied.
* ``T`` is PID 2.  It adds the new ``/proc`` to the inherited Landlock ruleset,
  applies Landlock and seccomp, then execs the requested argv.

Why not let the target be PID 1?  Arbitrary agent programs do not necessarily
implement init semantics (orphan reaping, signal handling).  Keeping init in a
small helper lets the target remain an ordinary process, while still ensuring
that when the namespace init exits the kernel kills every remaining process in
the namespace.

This is Linux-only and fail-closed.  A missing user namespace, PID/mount
namespace support, UID/GID mapping, private mount propagation, procfs mount or
cgroup migration raises :class:`NamespaceUnavailable` or exits 126 before the
target execs.  It is not a network, UTS, IPC, cgroup or time namespace, and it
is not a full container or VM.
"""

from __future__ import annotations

import ctypes
import errno
import os
import signal
import sys
from pathlib import Path
from typing import Iterable

from .landlock import LandlockRuleset
from .seccomp import SeccompFilter

PROFILE = "northstar-ns-v1"

# Linux UAPI constants (x86_64 and aarch64 share these namespace flags).
_CLONE_NEWNS = 0x00020000
_CLONE_NEWPID = 0x20000000
_CLONE_NEWUSER = 0x10000000

_MS_REC = 0x4000
_MS_PRIVATE = 1 << 18
_MS_NOSUID = 0x2
_MS_NODEV = 0x4
_MS_NOEXEC = 0x8

_EXIT_NAMESPACE = 126
_EXIT_EXEC = 127

_LIBC: ctypes.CDLL | None = None


class NamespaceUnavailable(RuntimeError):
    """The requested user/mount/PID namespace policy cannot be enforced."""


def _libc() -> ctypes.CDLL:
    global _LIBC
    if _LIBC is None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError as error:
            raise NamespaceUnavailable(f"cannot load libc: {error}") from error
        if not hasattr(libc, "unshare") or not hasattr(libc, "mount"):
            raise NamespaceUnavailable("libc does not expose unshare/mount")
        libc.unshare.argtypes = [ctypes.c_int]
        libc.unshare.restype = ctypes.c_int
        libc.mount.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ]
        libc.mount.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def _errno_message(operation: str, error: int) -> str:
    return f"{operation}: {os.strerror(error)} (errno {error})"


def _check(result: int, operation: str) -> None:
    if result != 0:
        raise NamespaceUnavailable(_errno_message(operation, ctypes.get_errno()))


def _write_text(path: str | Path, text: str) -> None:
    data = text.encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CLOEXEC)
    try:
        while data:
            written = os.write(fd, data)
            if written <= 0:
                raise NamespaceUnavailable(f"short write to {path}")
            data = data[written:]
    finally:
        os.close(fd)


def _write_stderr(prefix: str, error: BaseException) -> None:
    try:
        os.write(2, f"{prefix}: {error}\n".encode("utf-8", "replace"))
    except OSError:
        pass


def _exit_code(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return _EXIT_NAMESPACE


def _wait_pid(pid: int) -> int:
    while True:
        try:
            _pid, status = os.waitpid(pid, 0)
            return status
        except InterruptedError:
            continue
        except ChildProcessError as error:
            raise NamespaceUnavailable(f"cannot wait for namespace child {pid}: {error}") from error


def _noop_signal(_signum: int, _frame: object) -> None:
    # L and I must not exit before T.  T resets these dispositions to SIG_DFL
    # immediately before exec, because ignored dispositions survive execve.
    return None


def _hold_signals() -> None:
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, _noop_signal)


def _reset_signals() -> None:
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, signal.SIG_DFL)


class NamespaceLauncher:
    """Build and enforce one ``northstar-ns-v1`` namespace policy."""

    def __init__(
        self,
        argv: Iterable[str],
        *,
        landlock: LandlockRuleset | None = None,
        seccomp: SeccompFilter | None = None,
        cgroup_path: str | Path | None = None,
    ):
        if not sys.platform.startswith("linux"):
            raise NamespaceUnavailable("namespaces are Linux-only")
        target = tuple(argv)
        if not target or not target[0]:
            raise NamespaceUnavailable("namespace target argv is empty")
        _libc()
        self.argv = target
        self.landlock = landlock
        self.seccomp = seccomp
        self.cgroup_path = None if cgroup_path is None else str(cgroup_path)
        self.outer_uid = os.getuid()
        self.outer_gid = os.getgid()

    def preexec_fn(self):
        """Return the Popen hook that runs L, I and T.

        The hook never returns: the Popen child becomes L, and the target is
        exec'd by T.  A successful return would make Popen exec the target in
        L, outside the new PID namespace, so every path ends in ``_exit``.
        """
        launcher = self

        def start() -> None:
            try:
                launcher._launch()
            except BaseException as error:
                _write_stderr("namespace", error)
                os._exit(_EXIT_NAMESPACE)

        return start

    def summary(self) -> dict[str, object]:
        return {
            "backend": "namespace",
            "profile": PROFILE,
            "user": True,
            "mount": True,
            "pid": True,
            "uid_map": f"0:{self.outer_uid}:1",
            "gid_map": f"0:{self.outer_gid}:1",
            "pid_init": 1,
            "target_pid": 2,
        }

    # -- L -----------------------------------------------------------------
    def _launch(self) -> None:
        _hold_signals()
        if self.cgroup_path is not None:
            # L is the process created by Popen, so os.getpid() here is its
            # host PID.  Do this before unshare: cgroupfs writes use outer
            # credentials, and I/T inherit membership when they are forked.
            # The supervisor must not attach the leader afterwards, because by
            # then I/T may already exist in the old cgroup.
            _write_text(Path(self.cgroup_path) / "cgroup.procs", f"{os.getpid()}\n")
        _check(
            _libc().unshare(_CLONE_NEWUSER | _CLONE_NEWNS | _CLONE_NEWPID),
            "unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID)",
        )
        self._write_id_maps()
        _check(
            _libc().mount(None, b"/", None, _MS_REC | _MS_PRIVATE, None),
            "mount(MS_PRIVATE)",
        )

        init = os.fork()
        if init == 0:
            try:
                self._init()
            except BaseException as error:
                _write_stderr("namespace init", error)
                os._exit(_EXIT_NAMESPACE)
        status = _wait_pid(init)
        os._exit(_exit_code(status))

    def _write_id_maps(self) -> None:
        # The outer IDs must be captured before unshare.  After unshare, but
        # before the map is written, getuid() reports the overflow UID 65534.
        try:
            _write_text("/proc/self/setgroups", "deny\n")
        except FileNotFoundError:
            # Very old kernels do not expose setgroups; the gid_map write is
            # still the authoritative check.
            pass
        _write_text("/proc/self/uid_map", f"0 {self.outer_uid} 1\n")
        _write_text("/proc/self/gid_map", f"0 {self.outer_gid} 1\n")
        if os.getuid() != 0 or os.getgid() != 0:
            raise NamespaceUnavailable("UID/GID map did not make the namespace root")

    # -- I -----------------------------------------------------------------
    def _init(self) -> None:
        _hold_signals()
        if os.getpid() != 1:
            raise NamespaceUnavailable(f"namespace init has PID {os.getpid()}, expected 1")
        _check(
            _libc().mount(
                b"proc",
                b"/proc",
                b"proc",
                _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
                None,
            ),
            "mount(/proc)",
        )

        target = os.fork()
        if target == 0:
            self._target()
        target_status = self._wait_target(target)
        os._exit(_exit_code(target_status))

    def _wait_target(self, target: int) -> int:
        target_status: int | None = None
        while target_status is None:
            try:
                pid, status = os.waitpid(-1, 0)
            except InterruptedError:
                continue
            except ChildProcessError as error:
                raise NamespaceUnavailable(
                    f"namespace init lost its target {target}: {error}"
                ) from error
            if pid == target:
                target_status = status
            # Other children are orphaned descendants reparented to PID 1;
            # reaping them prevents zombie accumulation while T is alive.
        return target_status

    # -- T -----------------------------------------------------------------
    def _target(self) -> None:
        _reset_signals()
        try:
            if self.landlock is not None:
                # The parent ruleset covers host /proc.  The new procfs is a
                # different inode, so add it before restricting this process.
                self.landlock.add_read_only_path("/proc")
                self.landlock.enforce()
            if self.seccomp is not None:
                self.seccomp.enforce()
        except BaseException as error:
            _write_stderr("namespace target isolation", error)
            os._exit(_EXIT_NAMESPACE)

        try:
            os.execvpe(self.argv[0], self.argv, os.environ)
        except BaseException as error:
            _write_stderr("namespace exec", error)
            os._exit(_EXIT_EXEC)
