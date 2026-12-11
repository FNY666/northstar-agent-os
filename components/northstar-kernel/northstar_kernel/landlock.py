"""Landlock filesystem confinement for one supervised process.

Landlock is an unprivileged Linux LSM.  A process creates a ruleset, adds
``path_beneath`` allow rules, sets ``no_new_privs`` and restricts itself; the
policy is inherited by future children and cannot be removed.  This module is
deliberately a *filesystem* backend, not a general sandbox: it does not
provide namespaces, seccomp, network isolation or cgroup limits.

Policy
------
The child may read and execute the system directories needed by a normal
runtime (``/usr``, ``/bin``, ``/sbin``, ``/lib``, ``/lib64``, ``/etc`` and
``/usr/local`` and ``/opt`` when present), plus any explicit read-only paths.  Its cwd and
explicit writable paths are writable.  Everything else handled by the ruleset
is denied.  The root directory and the protected system roots cannot be
writable: a rule on ``/`` would turn a supposedly confined process into a
host-wide writer.

Fail-closed
-----------
Ruleset creation and rule installation happen in the parent before ``fork``.
If Landlock is unavailable or the host ABI is older than 3 (the first ABI that
can deny ``truncate``), :class:`LandlockUnavailable` is raised and the child is
not started.  Enforcement in the child happens after ``fork`` and before
``exec``; an enforcement error is written to the child's stderr and exits 126,
so the process table records a failure instead of silently running without the
requested policy.

The implementation uses the raw syscalls because Python's standard library has
no Landlock binding.  Syscall numbers 444/445/446 are the generic Linux
numbers used by the architectures supported by this component.
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import Iterable

from .kernel_contract import PROTECTED_WRITE_ROOTS

# Linux generic syscall numbers for landlock_create_ruleset(2),
# landlock_add_rule(2) and landlock_restrict_self(2).
_SYS_CREATE_RULESET = 444
_SYS_ADD_RULE = 445
_SYS_RESTRICT_SELF = 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

# Landlock filesystem access rights, stable UAPI bit assignments.
FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR = 1 << 6
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_BLOCK = 1 << 11
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14

MIN_ABI = 3
SYSTEM_READ_PATHS = tuple(root for root in PROTECTED_WRITE_ROOTS if root != "/")
_PROTECTED_ROOTS = tuple(Path(root) for root in PROTECTED_WRITE_ROOTS if root != "/")

_READ_ACCESS = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
_WRITE_ACCESS = (
    _READ_ACCESS
    | FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE
)
# Character/block device creation is handled (so it is denied by default) but
# never granted by this backend.
_HANDLED_ACCESS = _WRITE_ACCESS | FS_MAKE_CHAR | FS_MAKE_BLOCK


class LandlockUnavailable(RuntimeError):
    """The requested Landlock policy cannot be created or enforced."""


class _RulesetAttr(ctypes.Structure):
    # A filesystem-only ruleset only needs the first field.  Passing the
    # 8-byte size keeps the ABI request compatible with older kernels.
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


_LIBC: ctypes.CDLL | None = None


def _libc() -> ctypes.CDLL:
    global _LIBC
    if _LIBC is None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError as error:
            raise LandlockUnavailable(f"cannot load libc: {error}") from error
        if not hasattr(libc, "syscall") or not hasattr(libc, "prctl"):
            raise LandlockUnavailable("libc does not expose syscall/prctl")
        libc.syscall.restype = ctypes.c_long
        libc.prctl.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def _errno_message(operation: str, error: int) -> str:
    return f"{operation}: {os.strerror(error)} (errno {error})"


def _check_syscall(result: int, operation: str) -> int:
    if result < 0:
        raise LandlockUnavailable(_errno_message(operation, ctypes.get_errno()))
    return int(result)


def _is_protected_write_path(path: Path) -> bool:
    if path == Path("/"):
        return True
    return any(path == root or root in path.parents for root in _PROTECTED_ROOTS)


def landlock_abi_version() -> int:
    """Return the running kernel's Landlock ABI, or raise unavailable."""
    if not sys.platform.startswith("linux"):
        raise LandlockUnavailable("Landlock is Linux-only")
    if not hasattr(os, "O_PATH"):
        raise LandlockUnavailable("os.O_PATH is not available on this platform")
    libc = _libc()
    ctypes.set_errno(0)
    result = libc.syscall(_SYS_CREATE_RULESET, None, 0, _CREATE_RULESET_VERSION)
    return _check_syscall(result, "Landlock ABI probe")


class LandlockRuleset:
    """A parent-owned ruleset inherited by one child at ``exec`` time."""

    def __init__(
        self,
        cwd: str | Path,
        *,
        read_only_paths: Iterable[str | Path] = (),
        writable_paths: Iterable[str | Path] = (),
    ):
        self.abi = landlock_abi_version()
        if self.abi < MIN_ABI:
            raise LandlockUnavailable(
                f"Landlock ABI {self.abi} is too old; ABI {MIN_ABI} is required to control truncate"
            )

        self.cwd = Path(cwd).expanduser().resolve()
        if _is_protected_write_path(self.cwd):
            raise LandlockUnavailable(f"refusing to make protected path writable: {self.cwd}")

        self.fd = self._create_ruleset()
        self._closed = False
        try:
            for path in self._dedupe(SYSTEM_READ_PATHS):
                if path.exists():
                    self._add_path(path, read_only=True)
            for path in self._dedupe(read_only_paths):
                if path != self.cwd:
                    self._add_path(path, read_only=True)
            self._add_path(self.cwd, read_only=False)
            for path in self._dedupe(writable_paths):
                if _is_protected_write_path(path):
                    raise LandlockUnavailable(f"refusing to make protected path writable: {path}")
                if path != self.cwd:
                    self._add_path(path, read_only=False)
        except Exception:
            self.close()
            raise

    def _create_ruleset(self) -> int:
        attr = _RulesetAttr(_HANDLED_ACCESS)
        ctypes.set_errno(0)
        result = _libc().syscall(
            _SYS_CREATE_RULESET,
            ctypes.byref(attr),
            ctypes.sizeof(attr),
            0,
        )
        return _check_syscall(result, "landlock_create_ruleset")

    @staticmethod
    def _dedupe(paths: Iterable[str | Path]) -> tuple[Path, ...]:
        seen: set[Path] = set()
        result: list[Path] = []
        for item in paths:
            path = Path(item).expanduser().resolve()
            if path not in seen:
                seen.add(path)
                result.append(path)
        return tuple(result)

    @staticmethod
    def _access_for(path: Path, *, read_only: bool) -> int:
        if path.is_dir():
            return _READ_ACCESS if read_only else _WRITE_ACCESS
        return _READ_ACCESS & ~FS_READ_DIR if read_only else (
            FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE
        )

    def _add_path(
        self,
        path: Path,
        *,
        read_only: bool,
        access: int | None = None,
    ) -> None:
        if access is None:
            access = self._access_for(path, read_only=read_only)
        try:
            path_fd = os.open(str(path), os.O_PATH | os.O_CLOEXEC)
        except OSError as error:
            raise LandlockUnavailable(f"cannot open Landlock path {path}: {error}") from error
        try:
            rule = _PathBeneathAttr(access, path_fd)
            ctypes.set_errno(0)
            result = _libc().syscall(
                _SYS_ADD_RULE,
                self.fd,
                _RULE_PATH_BENEATH,
                ctypes.byref(rule),
                0,
            )
            _check_syscall(result, f"landlock_add_rule({path})")
        finally:
            os.close(path_fd)

    def add_read_only_path(self, path: str | Path) -> None:
        """Add one read-only path before :meth:`enforce`.

        This is used by the namespace launcher after it has mounted a new
        procfs: the parent-built ruleset references the host ``/proc`` inode,
        which does not cover the new procfs instance.  The child adds the new
        inode before restricting itself.
        """
        if self._closed:
            raise LandlockUnavailable("Landlock ruleset is closed")
        self._add_path(Path(path).expanduser().resolve(), read_only=True)

    def add_traverse_path(self, path: str | Path) -> None:
        """Allow directory lookup on ``path`` without granting file reads.

        The rootfs tools walk a workspace path from ``/`` with no-follow
        directory descriptors.  A read-only rule on ``/workspace`` alone does
        not let that walk open the private root directory itself.  This rule
        grants only ``FS_READ_DIR`` and ``FS_EXECUTE`` on the root; it does not
        grant ``FS_READ_FILE`` beneath it.
        """
        if self._closed:
            raise LandlockUnavailable("Landlock ruleset is closed")
        self._add_path(
            Path(path).expanduser().resolve(),
            read_only=True,
            access=FS_EXECUTE | FS_READ_DIR,
        )

    def add_writable_path(self, path: str | Path) -> None:
        """Add one writable path before :meth:`enforce`.

        The namespace rootfs launcher uses this for its private tmpfs
        ``/tmp``.  The path must already exist in the new mount namespace.
        This trusted helper still refuses ``/`` and protected system roots,
        matching the construction-time writable-path policy.
        """
        if self._closed:
            raise LandlockUnavailable("Landlock ruleset is closed")
        resolved = Path(path).expanduser().resolve()
        if _is_protected_write_path(resolved):
            raise LandlockUnavailable(f"refusing to make protected path writable: {resolved}")
        self._add_path(resolved, read_only=False)

    def enforce(self) -> None:
        """Apply this ruleset to the current process and close its fd.

        Unlike :meth:`preexec_fn`, this raises :class:`LandlockUnavailable`
        instead of exiting.  The namespace launcher needs to apply the same
        ruleset in its target process and report failures through its own
        status path.
        """
        if self._closed:
            raise LandlockUnavailable("Landlock ruleset is closed")
        libc = _libc()
        try:
            ctypes.set_errno(0)
            if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise LandlockUnavailable(
                    _errno_message("prctl(PR_SET_NO_NEW_PRIVS)", ctypes.get_errno())
                )
            ctypes.set_errno(0)
            result = libc.syscall(_SYS_RESTRICT_SELF, self.fd, 0)
            if result < 0:
                raise LandlockUnavailable(
                    _errno_message("landlock_restrict_self", ctypes.get_errno())
                )
        finally:
            self.close()

    def preexec_fn(self):
        """Return a ``subprocess.Popen`` pre-exec hook enforcing the policy."""
        ruleset = self

        def enforce() -> None:
            try:
                ruleset.enforce()
            except BaseException as error:
                try:
                    os.write(2, f"landlock: {error}\n".encode("utf-8", "replace"))
                except OSError:
                    pass
                os._exit(126)

        return enforce

    def summary(self) -> dict[str, object]:
        return {"backend": "landlock", "abi": self.abi, "cwd": str(self.cwd)}

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            os.close(self.fd)
        except OSError:
            pass

    def __enter__(self) -> "LandlockRuleset":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
