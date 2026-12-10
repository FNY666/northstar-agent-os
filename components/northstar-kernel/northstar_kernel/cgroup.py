"""Optional cgroup v2 limits and accounting.

cgroup v2 is a filesystem interface, not a Python API: a scope is a directory,
limits are writes to ``memory.max`` / ``pids.max`` / ``cpu.max``, and usage is
read back from ``memory.peak`` / ``cpu.stat`` / ``pids.peak``.  This module
keeps that interface small and explicit.

Fail-closed rule: when a caller requests a limit and the host cannot create the
cgroup or write the file, :meth:`CgroupScope.create` raises.  The supervisor
then refuses to start the process.  Running unlimited after a limit was
requested would be a silent policy downgrade.

The default root is ``/sys/fs/cgroup``.  Tests pass a temporary directory that
mirrors the files they need; the module never assumes a real cgroup mount.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .kernel_contract import ResourceLimits

DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")
PARENT_NAME = "northstar-kernel"


class CgroupUnavailable(RuntimeError):
    """The host cannot provide the requested cgroup scope."""


@dataclass(frozen=True)
class CgroupStats:
    memory_peak_bytes: int | None = None
    cpu_usage_usec: int | None = None
    pids_peak: int | None = None


def _read_int(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _write(path: Path, value: str) -> None:
    try:
        path.write_text(value, encoding="utf-8")
    except OSError as error:
        raise CgroupUnavailable(f"cannot write {path}: {error}") from error


class CgroupScope:
    """One cgroup directory for one process."""

    def __init__(self, path: Path):
        self.path = path
        self._closed = False

    @classmethod
    def available(cls, root: str | Path | None = None) -> bool:
        base = Path(root) if root is not None else DEFAULT_CGROUP_ROOT
        return (base / "cgroup.controllers").is_file()

    @classmethod
    def create(
        cls,
        root: str | Path,
        name: str,
        limits: ResourceLimits,
        *,
        require_limits: bool = True,
    ) -> "CgroupScope":
        base = Path(root)
        if not (base / "cgroup.controllers").is_file():
            raise CgroupUnavailable(f"cgroup v2 is not mounted at {base}")
        if not name or "/" in name or "\x00" in name:
            raise CgroupUnavailable("cgroup name is invalid")
        parent = base / PARENT_NAME
        try:
            parent.mkdir(exist_ok=True)
        except OSError as error:
            raise CgroupUnavailable(f"cannot create parent cgroup {parent}: {error}") from error

        # Enable the controllers we may use.  A controller already enabled (or
        # absent on this kernel) is not an error; the per-file write below is
        # the authoritative check.
        subtree = parent / "cgroup.subtree_control"
        if subtree.exists():
            wanted = []
            if limits.memory_bytes is not None:
                wanted.append("+memory")
            if limits.pids_max is not None:
                wanted.append("+pids")
            if limits.cpu_quota_us is not None:
                wanted.append("+cpu")
            if wanted:
                try:
                    subtree.write_text(" ".join(wanted), encoding="utf-8")
                except OSError:
                    pass

        path = parent / name
        try:
            path.mkdir()
        except FileExistsError:
            # A previous kernel may have crashed before removing the
            # directory.  A cgroup directory always contains control files, so
            # "empty" means no processes in cgroup.procs, not an empty
            # directory listing.  Never mix two live accounting buckets.
            try:
                procs = path / "cgroup.procs"
                if procs.exists() and procs.read_text(encoding="utf-8").strip():
                    raise CgroupUnavailable(f"cgroup {path} still has processes")
            except OSError as error:
                raise CgroupUnavailable(f"cannot inspect cgroup {path}: {error}") from error
        except OSError as error:
            raise CgroupUnavailable(f"cannot create cgroup {path}: {error}") from error

        scope = cls(path)
        try:
            if limits.memory_bytes is not None:
                _write(path / "memory.max", str(limits.memory_bytes))
            if limits.pids_max is not None:
                _write(path / "pids.max", str(limits.pids_max))
            if limits.cpu_quota_us is not None:
                _write(path / "cpu.max", f"{limits.cpu_quota_us} {limits.cpu_period_us}")
        except CgroupUnavailable:
            scope.close()
            raise
        if require_limits and limits.requested:
            for filename, wanted in (
                ("memory.max", limits.memory_bytes is not None),
                ("pids.max", limits.pids_max is not None),
                ("cpu.max", limits.cpu_quota_us is not None),
            ):
                if wanted and not (path / filename).exists():
                    scope.close()
                    raise CgroupUnavailable(f"cgroup did not expose {filename}")
        return scope

    def attach(self, os_pid: int) -> None:
        if isinstance(os_pid, bool) or not isinstance(os_pid, int) or os_pid <= 0:
            raise CgroupUnavailable("os_pid is invalid")
        _write(self.path / "cgroup.procs", str(os_pid))

    def stats(self) -> CgroupStats:
        memory = _read_int(self.path / "memory.peak")
        if memory is None:
            memory = _read_int(self.path / "memory.current")
        pids = _read_int(self.path / "pids.peak")
        if pids is None:
            pids = _read_int(self.path / "pids.current")
        cpu = None
        try:
            for line in (self.path / "cpu.stat").read_text(encoding="utf-8").splitlines():
                key, _, value = line.partition(" ")
                if key == "usage_usec":
                    cpu = int(value)
                    break
        except (OSError, ValueError):
            cpu = None
        return CgroupStats(memory_peak_bytes=memory, cpu_usage_usec=cpu, pids_peak=pids)

    def close(self) -> bool:
        """Remove the cgroup directory.  Returns False if it is still busy."""
        if self._closed:
            return True
        try:
            os.rmdir(self.path)
            self._closed = True
            return True
        except OSError:
            return False
