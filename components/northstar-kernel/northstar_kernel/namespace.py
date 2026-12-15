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
target execs.  An optional network namespace contains only a loopback
interface; it is not a UTS, IPC, cgroup or time namespace, and it is not a
full container or VM.
"""

from __future__ import annotations

import ctypes
import errno
import os
import shutil
import signal
import sys
import tempfile
from pathlib import Path
from typing import Iterable

from .landlock import LandlockRuleset
from .seccomp import SeccompFilter

PROFILE = "northstar-ns-v1"

# Linux UAPI constants (x86_64 and aarch64 share these namespace flags).
_CLONE_NEWNS = 0x00020000
_CLONE_NEWPID = 0x20000000
_CLONE_NEWUSER = 0x10000000
_CLONE_NEWNET = 0x40000000

_SIOCGIFFLAGS = 0x8913
_SIOCSIFFLAGS = 0x8914
_IFF_UP = 0x1

_MS_REC = 0x4000
_MS_BIND = 0x1000
_MS_RDONLY = 0x1
_MS_REMOUNT = 0x20
_MS_PRIVATE = 1 << 18
_MS_NOSUID = 0x2
_MS_NODEV = 0x4
_MS_NOEXEC = 0x8
_MNT_DETACH = 0x2

_AT_FDCWD = -100
_AT_RECURSIVE = 0x8000
_MOUNT_ATTR_RDONLY = 0x1

_ROOTFS_SYSTEM_DIRS = ("usr", "bin", "sbin", "lib", "lib64", "etc")
_ROOTFS_DEVICES = ("null", "zero", "random", "urandom")

_EXIT_NAMESPACE = 126
_EXIT_EXEC = 127

_LIBC: ctypes.CDLL | None = None


class _MountAttr(ctypes.Structure):
    """Linux ``struct mount_attr`` from ``linux/mount.h``."""

    _fields_ = [
        ("attr_set", ctypes.c_uint64),
        ("attr_clr", ctypes.c_uint64),
        ("propagation", ctypes.c_uint64),
        ("userns_fd", ctypes.c_uint64),
    ]


class NamespaceUnavailable(RuntimeError):
    """The requested user/mount/PID namespace policy cannot be enforced."""


def _libc() -> ctypes.CDLL:
    global _LIBC
    if _LIBC is None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
        except OSError as error:
            raise NamespaceUnavailable(f"cannot load libc: {error}") from error
        if (
            not hasattr(libc, "unshare")
            or not hasattr(libc, "mount")
            or not hasattr(libc, "pivot_root")
            or not hasattr(libc, "umount2")
        ):
            raise NamespaceUnavailable("libc does not expose unshare/mount/pivot_root/umount2")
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
        libc.pivot_root.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        libc.pivot_root.restype = ctypes.c_int
        libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.umount2.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def _errno_message(operation: str, error: int) -> str:
    return f"{operation}: {os.strerror(error)} (errno {error})"


def _check(result: int, operation: str) -> None:
    if result != 0:
        raise NamespaceUnavailable(_errno_message(operation, ctypes.get_errno()))


def _bring_loopback_up() -> None:
    """Enable ``lo`` in the caller's private network namespace."""

    import fcntl
    import socket
    import struct

    # Linux ``struct ifreq`` is 40 bytes on x86_64/aarch64: a 16-byte
    # interface name, a 16-bit flags field, and padding.  The padding matters:
    # the kernel copies sizeof(struct ifreq), not just the named fields.
    request = struct.pack("16sH22x", b"lo", 0)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        flags = struct.unpack(
            "16sH22x", fcntl.ioctl(sock.fileno(), _SIOCGIFFLAGS, request)
        )[1]
        fcntl.ioctl(
            sock.fileno(),
            _SIOCSIFFLAGS,
            struct.pack("16sH22x", b"lo", flags | _IFF_UP),
        )
    except OSError as error:
        raise NamespaceUnavailable(f"cannot bring loopback up: {error}") from error
    finally:
        sock.close()


def _mount(
    source: str | Path | None,
    target: str | Path,
    fstype: str | None,
    flags: int,
) -> int:
    return _libc().mount(
        None if source is None else os.fsencode(str(source)),
        os.fsencode(str(target)),
        None if fstype is None else fstype.encode("ascii"),
        flags,
        None,
    )


def _mount_setattr_read_only(target: str | Path) -> bool:
    """Make a bind mount and all of its submounts read-only.

    ``mount_setattr(AT_RECURSIVE)`` is the only interface that atomically
    applies a mount attribute to a whole mount tree.  Older libc/kernel
    combinations may not expose it; return ``False`` so the caller can fall
    back to a top-level ``MS_REMOUNT|MS_RDONLY``.
    """
    libc = _libc()
    if not hasattr(libc, "mount_setattr"):
        return False
    libc.mount_setattr.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
        ctypes.POINTER(_MountAttr),
        ctypes.c_size_t,
    ]
    libc.mount_setattr.restype = ctypes.c_int
    attributes = _MountAttr(attr_set=_MOUNT_ATTR_RDONLY, attr_clr=0, propagation=0, userns_fd=0)
    ctypes.set_errno(0)
    result = libc.mount_setattr(
        _AT_FDCWD,
        os.fsencode(str(target)),
        _AT_RECURSIVE,
        ctypes.byref(attributes),
        ctypes.sizeof(attributes),
    )
    if result == 0:
        return True
    error = ctypes.get_errno()
    if error in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP):
        return False
    raise NamespaceUnavailable(_errno_message(f"mount_setattr({target}, readonly)", error))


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
        netns: bool = False,
        rootfs: bool = False,
        rootfs_binds: Iterable[tuple[str, str]] = (),
    ):
        if not sys.platform.startswith("linux"):
            raise NamespaceUnavailable("namespaces are Linux-only")
        target = tuple(argv)
        if not target or not target[0]:
            raise NamespaceUnavailable("namespace target argv is empty")
        if rootfs and landlock is None:
            raise NamespaceUnavailable("rootfs requires a Landlock ruleset")
        if not isinstance(netns, bool):
            raise NamespaceUnavailable("netns must be a boolean")
        binds = tuple((str(source), str(destination)) for source, destination in rootfs_binds)
        if binds and not rootfs:
            raise NamespaceUnavailable("rootfs_binds requires rootfs")
        _libc()
        self.argv = target
        self.landlock = landlock
        self.seccomp = seccomp
        self.cgroup_path = None if cgroup_path is None else str(cgroup_path)
        self.netns = netns
        self.rootfs = bool(rootfs)
        self.rootfs_binds = binds
        self.rootfs_path: str | None = None
        self.target_cwd: str | None = None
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
            "netns": self.netns,
            "rootfs": self.rootfs,
            "rootfs_binds": [
                {"source": source, "destination": destination}
                for source, destination in self.rootfs_binds
            ],
        }

    # -- L -----------------------------------------------------------------
    def _launch(self) -> None:
        _hold_signals()
        self.target_cwd = os.getcwd()
        if self.cgroup_path is not None:
            # L is the process created by Popen, so os.getpid() here is its
            # host PID.  Do this before unshare: cgroupfs writes use outer
            # credentials, and I/T inherit membership when they are forked.
            # The supervisor must not attach the leader afterwards, because by
            # then I/T may already exist in the old cgroup.
            _write_text(Path(self.cgroup_path) / "cgroup.procs", f"{os.getpid()}\n")
        namespace_flags = _CLONE_NEWUSER | _CLONE_NEWNS | _CLONE_NEWPID
        namespace_names = ["CLONE_NEWUSER", "CLONE_NEWNS", "CLONE_NEWPID"]
        if self.netns:
            namespace_flags |= _CLONE_NEWNET
            namespace_names.append("CLONE_NEWNET")
        _check(
            _libc().unshare(namespace_flags),
            f"unshare({'|'.join(namespace_names)})",
        )
        self._write_id_maps()
        if self.netns:
            _bring_loopback_up()
        _check(
            _libc().mount(None, b"/", None, _MS_REC | _MS_PRIVATE, None),
            "mount(MS_PRIVATE)",
        )

        try:
            if self.rootfs:
                self._create_rootfs_dir()
            init = os.fork()
            if init == 0:
                try:
                    self._init()
                except BaseException as error:
                    _write_stderr("namespace init", error)
                    os._exit(_EXIT_NAMESPACE)
            status = _wait_pid(init)
        finally:
            self._cleanup_rootfs()
        os._exit(_exit_code(status))

    def _create_rootfs_dir(self) -> None:
        if self.target_cwd is None:
            raise NamespaceUnavailable("rootfs target cwd is unknown")
        target = Path(self.target_cwd)
        candidates = [Path("/tmp"), Path("/var/tmp")]
        runtime_dir = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
        if runtime_dir.is_absolute():
            candidates.append(runtime_dir)
        last_error: OSError | None = None
        for parent in candidates:
            if not parent.is_dir():
                continue
            try:
                candidate = Path(
                    tempfile.mkdtemp(prefix="northstar-rootfs-", dir=str(parent))
                )
            except OSError as error:
                last_error = error
                continue
            if candidate.is_relative_to(target):
                shutil.rmtree(candidate, ignore_errors=True)
                continue
            self.rootfs_path = str(candidate)
            return
        detail = f": {last_error}" if last_error is not None else ""
        raise NamespaceUnavailable(
            f"cannot create a rootfs staging directory outside {target}{detail}"
        )

    def _cleanup_rootfs(self) -> None:
        if self.rootfs_path is None:
            return
        # The mounts live in I's nested mount namespace.  L deliberately kept
        # the host mount namespace, so this directory is still an ordinary
        # directory here and can be removed after I exits.
        shutil.rmtree(self.rootfs_path, ignore_errors=True)
        self.rootfs_path = None

    @staticmethod
    def _bind_read_only(source: str | Path, destination: str | Path, label: str) -> None:
        """Bind ``source`` and make the resulting mount tree read-only.

        A bind mount inherits the source's writable flag.  Landlock already
        denies writes to these paths, but the mount itself should not remain
        writable if the LSM is bypassed or a future backend lacks Landlock.
        ``mount_setattr(AT_RECURSIVE)`` covers nested submounts when the kernel
        supports it; the ``MS_REMOUNT`` fallback protects the top-level mount
        on older kernels.
        """
        _check(
            _mount(source, destination, None, _MS_BIND | _MS_REC),
            f"bind({label})",
        )
        if _mount_setattr_read_only(destination):
            return
        _check(
            _mount(
                None,
                destination,
                None,
                _MS_BIND | _MS_REMOUNT | _MS_RDONLY,
            ),
            f"remount({label}, readonly)",
        )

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
        if self.rootfs:
            self._prepare_rootfs()
        else:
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

    def _prepare_rootfs(self) -> None:
        if self.rootfs_path is None or self.target_cwd is None:
            raise NamespaceUnavailable("rootfs state is incomplete")
        # I gets its own nested mount namespace.  L stays in the parent mount
        # namespace, so L can remove the empty staging directory after I exits.
        _check(
            _libc().unshare(_CLONE_NEWNS),
            "unshare(CLONE_NEWNS) for rootfs",
        )
        root = Path(self.rootfs_path)
        try:
            root.mkdir(mode=0o700, exist_ok=True)
        except OSError as error:
            raise NamespaceUnavailable(f"cannot create rootfs: {error}") from error
        _check(
            _mount("tmpfs", root, "tmpfs", _MS_NOSUID | _MS_NODEV),
            "mount(rootfs tmpfs)",
        )

        for name in _ROOTFS_SYSTEM_DIRS:
            source = Path("/") / name
            if not source.exists():
                continue
            try:
                resolved = source.resolve()
            except OSError as error:
                raise NamespaceUnavailable(f"cannot resolve {source}: {error}") from error
            destination = root / name
            try:
                destination.mkdir()
            except OSError as error:
                raise NamespaceUnavailable(f"cannot create rootfs {destination}: {error}") from error
            self._bind_read_only(resolved, destination, str(source))

        # The runtime and every subprocess need /dev/null; without it Python's
        # subprocess.Popen fails before the Shell tool can run.  Bind only the
        # four safe character devices, never the host /dev tree.
        dev_root = root / "dev"
        try:
            dev_root.mkdir()
        except OSError as error:
            raise NamespaceUnavailable(f"cannot create rootfs /dev: {error}") from error
        for name in _ROOTFS_DEVICES:
            source = Path("/dev") / name
            if not source.exists():
                continue
            destination = dev_root / name
            try:
                destination.touch(mode=0o666)
            except OSError as error:
                raise NamespaceUnavailable(
                    f"cannot create rootfs /dev/{name}: {error}"
                ) from error
            _check(
                _mount(source, destination, None, _MS_BIND),
                f"bind(/dev/{name})",
            )
        for name, target in (
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ):
            try:
                (dev_root / name).symlink_to(target)
            except OSError as error:
                raise NamespaceUnavailable(
                    f"cannot create rootfs /dev/{name}: {error}"
                ) from error

        for source, destination in self.rootfs_binds:
            destination_path = root / destination.lstrip("/")
            try:
                destination_path.mkdir(parents=True)
            except OSError as error:
                raise NamespaceUnavailable(
                    f"cannot create rootfs bind destination {destination}: {error}"
                ) from error
            self._bind_read_only(source, destination_path, destination)

        for name in ("proc", "tmp", "workspace", ".oldroot"):
            try:
                (root / name).mkdir()
            except OSError as error:
                raise NamespaceUnavailable(f"cannot create rootfs {name}: {error}") from error
        _check(
            _mount(self.target_cwd, root / "workspace", None, _MS_BIND | _MS_REC),
            "bind(workspace)",
        )
        _check(
            _mount(
                "proc",
                root / "proc",
                "proc",
                _MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
            ),
            "mount(rootfs /proc)",
        )
        _check(
            _mount("tmpfs", root / "tmp", "tmpfs", _MS_NOSUID | _MS_NODEV),
            "mount(rootfs /tmp)",
        )
        _check(
            _libc().pivot_root(
                os.fsencode(str(root)),
                os.fsencode(str(root / ".oldroot")),
            ),
            "pivot_root",
        )
        try:
            os.chdir("/workspace")
        except OSError as error:
            raise NamespaceUnavailable(f"cannot chdir /workspace: {error}") from error
        _check(
            _libc().umount2(b"/.oldroot", _MNT_DETACH),
            "umount2(/.oldroot)",
        )
        try:
            os.rmdir("/.oldroot")
        except OSError as error:
            raise NamespaceUnavailable(f"cannot remove /.oldroot: {error}") from error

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
                if self.rootfs:
                    # Tools walk /workspace from the private root with
                    # no-follow directory descriptors.  The host root rule
                    # does not cover the new tmpfs root; grant lookup on that
                    # root without granting file reads.
                    self.landlock.add_traverse_path("/")
                    self.landlock.add_traverse_path("/dev")
                    self.landlock.add_writable_path("/dev/null")
                    for device in ("/dev/zero", "/dev/random", "/dev/urandom"):
                        self.landlock.add_read_only_path(device)
                self.landlock.add_read_only_path("/proc")
                if self.rootfs:
                    # /tmp is a fresh tmpfs mounted by I; it has no rule in
                    # the inherited ruleset, unlike the host /tmp.
                    self.landlock.add_writable_path("/tmp")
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
