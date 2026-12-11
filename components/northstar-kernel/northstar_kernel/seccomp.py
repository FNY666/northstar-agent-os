"""Optional seccomp syscall denylist for one supervised process.

seccomp-BPF is a Linux syscall filter.  This module installs a small denylist
of high-risk syscalls after ``fork`` and before ``exec``; denied calls return
``EPERM`` so the child sees a normal Python ``PermissionError``/``OSError``.
It is *not* a filesystem, network or namespace sandbox, and it does not
replace Landlock, cgroups or namespaces.  The kernel only uses it when the
caller explicitly asks for it.

Policy
------
The default profile denies a fixed list of powerful or attack-surface-heavy
syscalls: mount operations, setns/unshare, module loading, reboot/kexec,
ptrace, cross-process memory access, keyrings, bpf, perf events, userfaultfd,
file handles, kcmp and io_uring.  The list is intentionally conservative; a
denylist cannot prove that a process is safe.  It cannot inspect syscall
arguments, so e.g. clone(CLONE_NEW*) remains available.  The filter checks the
audit architecture first and kills the process on a mismatch, so an
ABI/compat-mode mismatch cannot bypass the policy.  On x86_64 it also rejects
the x32 syscall range (bit 30) before the exact-number comparisons.

Fail-closed
-----------
The BPF program is built in the parent before ``fork``.  If the platform,
architecture or syscall table is unsupported, :class:`SeccompUnavailable` is
raised and the child is not started.  The child installs
``PR_SET_NO_NEW_PRIVS`` and the filter before ``exec``; an installation error
is written to stderr and exits 126, which the process table records as a
failure rather than silently running unfiltered.

The implementation uses ``prctl`` and raw BPF structures through ctypes
because the Python standard library has no seccomp binding.  Syscall numbers
are architecture-specific; the maps below cover x86_64 and aarch64 only.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import sys
from typing import Iterable

# BPF instruction encoding (Linux UAPI).
_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_JGE = 0x30
_BPF_K = 0x00
_BPF_RET = 0x06

_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_MODE_FILTER = 2
_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22

# Audit architecture values from <linux/audit.h>.
_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7
_X32_SYSCALL_BIT = 0x40000000

_MAX_DENIED_SYSCALLS = 64

# Fixed profile v1.  Keep names stable: they are part of the isolation event
# and of the operator-facing documentation.
DEFAULT_DENIED_SYSCALLS = (
    "add_key",
    "bpf",
    "delete_module",
    "finit_module",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "kcmp",
    "kexec_load",
    "keyctl",
    "mount",
    "mount_setattr",
    "move_mount",
    "name_to_handle_at",
    "open_by_handle_at",
    "open_tree",
    "perf_event_open",
    "pidfd_getfd",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "reboot",
    "request_key",
    "setns",
    "umount2",
    "unshare",
    "userfaultfd",
)

# Additional numbers used by tests and by operators extending the profile.
# They are deliberately not in DEFAULT_DENIED_SYSCALLS.
_X86_64_SYSCALLS = {
    "add_key": 248,
    "bpf": 321,
    "delete_module": 176,
    "finit_module": 313,
    "fsconfig": 431,
    "fsmount": 432,
    "fsopen": 430,
    "fspick": 433,
    "getpid": 39,
    "getppid": 110,
    "init_module": 175,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "io_uring_setup": 425,
    "kcmp": 312,
    "kexec_load": 246,
    "keyctl": 250,
    "kill": 62,
    "mount": 165,
    "mount_setattr": 442,
    "move_mount": 429,
    "name_to_handle_at": 303,
    "open_by_handle_at": 304,
    "open_tree": 428,
    "perf_event_open": 298,
    "pidfd_getfd": 438,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "ptrace": 101,
    "reboot": 169,
    "request_key": 249,
    "setns": 308,
    "umount2": 166,
    "unshare": 272,
    "userfaultfd": 323,
}

_AARCH64_SYSCALLS = {
    "add_key": 217,
    "bpf": 280,
    "delete_module": 106,
    "finit_module": 273,
    "fsconfig": 431,
    "fsmount": 432,
    "fsopen": 430,
    "fspick": 433,
    "getpid": 172,
    "getppid": 173,
    "init_module": 105,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "io_uring_setup": 425,
    "kcmp": 272,
    "kexec_load": 104,
    "keyctl": 219,
    "kill": 129,
    "mount": 40,
    "mount_setattr": 442,
    "move_mount": 429,
    "name_to_handle_at": 264,
    "open_by_handle_at": 265,
    "open_tree": 428,
    "perf_event_open": 241,
    "pidfd_getfd": 438,
    "process_vm_readv": 270,
    "process_vm_writev": 271,
    "ptrace": 117,
    "reboot": 142,
    "request_key": 218,
    "setns": 268,
    "umount2": 39,
    "unshare": 97,
    "userfaultfd": 282,
}

# machine spelling -> (audit arch, syscall table)
_ARCHITECTURES: dict[str, tuple[int, dict[str, int]]] = {
    "x86_64": (_AUDIT_ARCH_X86_64, _X86_64_SYSCALLS),
    "amd64": (_AUDIT_ARCH_X86_64, _X86_64_SYSCALLS),
    "aarch64": (_AUDIT_ARCH_AARCH64, _AARCH64_SYSCALLS),
    "arm64": (_AUDIT_ARCH_AARCH64, _AARCH64_SYSCALLS),
}


class SeccompUnavailable(RuntimeError):
    """The requested seccomp policy cannot be built or enforced."""


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_SockFilter)),
    ]


_LIBC: ctypes.CDLL | None = None


def _libc() -> ctypes.CDLL:
    global _LIBC
    if _LIBC is None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError as error:
            raise SeccompUnavailable(f"cannot load libc: {error}") from error
        if not hasattr(libc, "prctl"):
            raise SeccompUnavailable("libc does not expose prctl")
        libc.prctl.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def _errno_message(operation: str, error: int) -> str:
    return f"{operation}: {os.strerror(error)} (errno {error})"


def _architecture() -> tuple[str, int, dict[str, int]]:
    if not sys.platform.startswith("linux"):
        raise SeccompUnavailable("seccomp is Linux-only")
    machine = platform.machine().lower()
    entry = _ARCHITECTURES.get(machine)
    if entry is None:
        raise SeccompUnavailable(f"unsupported seccomp architecture: {machine or 'unknown'}")
    audit_arch, table = entry
    return machine, audit_arch, table


class SeccompFilter:
    """A parent-built seccomp-BPF denylist inherited by one child at exec."""

    def __init__(self, denied_syscalls: Iterable[str] | None = None):
        machine, audit_arch, table = _architecture()
        _libc()
        names = DEFAULT_DENIED_SYSCALLS if denied_syscalls is None else tuple(denied_syscalls)
        if len(names) > _MAX_DENIED_SYSCALLS:
            raise SeccompUnavailable(f"too many denied syscalls (max {_MAX_DENIED_SYSCALLS})")

        cleaned: list[str] = []
        seen: set[str] = set()
        for item in names:
            if not isinstance(item, str) or not item:
                raise SeccompUnavailable("denied syscalls must be non-empty strings")
            if item not in table:
                raise SeccompUnavailable(f"unknown syscall for {machine}: {item}")
            if item not in seen:
                seen.add(item)
                cleaned.append(item)
        cleaned.sort()
        self.architecture = machine
        self.audit_arch = audit_arch
        self.denied_syscalls = tuple(cleaned)
        self.profile = "northstar-v1" if self.denied_syscalls == DEFAULT_DENIED_SYSCALLS else "custom"
        self._filters, self._program = self._build_program(
            audit_arch,
            tuple(table[name] for name in self.denied_syscalls),
        )

    @staticmethod
    def _build_program(
        audit_arch: int,
        syscall_numbers: tuple[int, ...],
    ) -> tuple[object, _SockFprog]:
        # seccomp_data: nr at offset 0, arch at offset 4.
        filters = [
            _SockFilter(_BPF_LD | _BPF_W | _BPF_ABS, 0, 0, 4),
            _SockFilter(_BPF_JMP | _BPF_JEQ | _BPF_K, 1, 0, audit_arch),
            _SockFilter(_BPF_RET | _BPF_K, 0, 0, _SECCOMP_RET_KILL_PROCESS),
            _SockFilter(_BPF_LD | _BPF_W | _BPF_ABS, 0, 0, 0),
        ]
        # x32 syscalls carry bit 30 in the syscall number while still using
        # AUDIT_ARCH_X86_64.  Exact comparisons against the x86_64 table would
        # miss them, so reject the whole x32 range before the denylist.  On
        # aarch64 this branch is unreachable but harmless.
        filters.append(
            _SockFilter(
                _BPF_JMP | _BPF_JGE | _BPF_K,
                0,
                1,
                _X32_SYSCALL_BIT,
            )
        )
        filters.append(
            _SockFilter(_BPF_RET | _BPF_K, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM)
        )
        for number in syscall_numbers:
            # Equal -> fall through to EPERM; not equal -> skip the EPERM
            # instruction and continue with the next comparison.
            filters.append(_SockFilter(_BPF_JMP | _BPF_JEQ | _BPF_K, 0, 1, number))
            filters.append(
                _SockFilter(_BPF_RET | _BPF_K, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM)
            )
        filters.append(_SockFilter(_BPF_RET | _BPF_K, 0, 0, _SECCOMP_RET_ALLOW))
        array = (_SockFilter * len(filters))(*filters)
        program = _SockFprog(len(filters), array)
        # A ctypes pointer does not own its pointee; keep the backing array
        # alive for as long as the program object is alive.
        program._keep = array  # type: ignore[attr-defined]
        return array, program

    def preexec_fn(self):
        """Return a ``subprocess.Popen`` pre-exec hook enforcing the filter."""
        seccomp_filter = self

        def enforce() -> None:
            try:
                seccomp_filter.enforce()
            except BaseException as error:
                try:
                    os.write(2, f"seccomp: {error}\n".encode("utf-8", "replace"))
                except OSError:
                    pass
                os._exit(126)

        return enforce

    def enforce(self) -> None:
        """Install this filter on the current process.

        Raises :class:`SeccompUnavailable` on failure; the Popen wrapper and
        the namespace target both translate that into exit 126.
        """
        libc = _libc()
        program = self._program
        ctypes.set_errno(0)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise SeccompUnavailable(
                _errno_message("prctl(PR_SET_NO_NEW_PRIVS)", ctypes.get_errno())
            )
        ctypes.set_errno(0)
        if libc.prctl(
            _PR_SET_SECCOMP,
            _SECCOMP_MODE_FILTER,
            ctypes.byref(program),
            0,
            0,
        ) != 0:
            raise SeccompUnavailable(
                _errno_message("prctl(PR_SET_SECCOMP)", ctypes.get_errno())
            )

    def summary(self) -> dict[str, object]:
        return {
            "backend": "seccomp",
            "profile": self.profile,
            "architecture": self.architecture,
            "denied_syscalls": list(self.denied_syscalls),
        }
