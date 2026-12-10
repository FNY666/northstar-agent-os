"""The kernel service: process table + supervisor + scheduler + singleton lock.

One kernel instance owns one state directory.  A second ``run``/``up`` process
is refused by an exclusive ``flock`` on ``kernel.lock``; ``submit`` and ``ps``
do not take the lock, so a CLI can enqueue work while the scheduler is running.

Crash recovery is deliberately conservative.  On acquiring the lock, every row
still marked ``running`` is marked ``lost``.  The new kernel did not spawn
those children and cannot reattach to them; pretending they are alive would be
a silent-success claim.  Nothing is restarted automatically.
"""

from __future__ import annotations

import fcntl
import json
import os
import signal
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .kernel_contract import KernelContractError, ProcessRecord, ProcessSpec
from .process_table import ProcessTable
from .scheduler import Scheduler
from .supervisor import Supervisor

KERNEL_DIR = ".northstar/kernel"


class KernelBusyError(RuntimeError):
    """Another kernel process owns the state directory."""


class KernelService:
    def __init__(
        self,
        root: str | Path,
        *,
        max_running: int = 2,
        cgroup_root: str | Path | None = None,
    ):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_dir = self.root / KERNEL_DIR
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "kernel.db"
        self.lock_path = self.state_dir / "kernel.lock"
        self.table = ProcessTable(self.db_path)
        self.supervisor = Supervisor(self.table, self.state_dir, cgroup_root=cgroup_root)
        self.scheduler = Scheduler(self.table, self.supervisor, max_running=max_running)
        self._lock_fd: int | None = None

    # -- singleton ---------------------------------------------------------
    @contextmanager
    def kernel_lock(self, *, wait_seconds: float = 0.0) -> Iterator["KernelService"]:
        """Acquire the exclusive kernel lock.

        ``wait_seconds=0`` is non-blocking: a second scheduler is refused
        immediately.  A positive value polls until the deadline and then
        raises :class:`KernelBusyError`.
        """
        if self._lock_fd is not None:
            raise KernelBusyError("kernel lock is already held by this service")
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + max(0.0, wait_seconds)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise KernelBusyError(f"another kernel holds {self.lock_path}") from None
                    time.sleep(0.05)
            os.ftruncate(fd, 0)
            os.write(
                fd,
                json.dumps({"pid": os.getpid(), "since": time.time()}).encode("utf-8"),
            )
            os.fsync(fd)
            self._lock_fd = fd
            try:
                yield self
            finally:
                self._lock_fd = None
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    @property
    def lock_held(self) -> bool:
        return self._lock_fd is not None

    def recover(self) -> list[ProcessRecord]:
        """Mark orphaned ``running`` rows lost.  Requires the kernel lock."""
        if not self.lock_held:
            raise KernelBusyError("recovery requires the kernel lock")
        return self.table.recover_orphans()

    # -- API ---------------------------------------------------------------
    def submit(self, spec: ProcessSpec, *, log_path: str | Path | None = None) -> ProcessRecord:
        if not isinstance(spec, ProcessSpec):
            raise KernelContractError("spec must be a ProcessSpec")
        record = self.table.add(spec)
        path = Path(log_path).expanduser().resolve() if log_path is not None else self.supervisor.log_path(record.pid)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.table.set_log_path(record.pid, str(path))
        return self.table.require(record.pid)

    def run(self, *, poll_interval: float = 0.05, max_seconds: float | None = None) -> None:
        """Own the kernel, recover orphans, and drain the current queue."""
        with self.kernel_lock():
            self.recover()
            self.scheduler.run_until_idle(poll_interval=poll_interval, max_seconds=max_seconds)

    def run_once(self) -> bool:
        """One tick without taking the lock.  Caller must own the lock."""
        if not self.lock_held:
            raise KernelBusyError("run_once requires the kernel lock")
        return self.scheduler.run_once()

    def ps(self, *, limit: int = 200) -> list[ProcessRecord]:
        return self.table.list(limit=limit)

    def show(self, pid: int) -> ProcessRecord:
        return self.table.require(pid)

    def signal(self, pid: int, signum: int) -> bool:
        return self.supervisor.signal(pid, signum)

    def read_log(self, pid: int, *, max_bytes: int = 64_000) -> str:
        record = self.table.require(pid)
        if not record.log_path:
            return ""
        path = Path(record.log_path)
        if not path.exists():
            return ""
        with path.open("rb") as handle:
            data = handle.read(max_bytes)
        return data.decode("utf-8", errors="replace")

    def shutdown(self, grace_seconds: float = 3.0) -> list[ProcessRecord]:
        return self.supervisor.shutdown(grace_seconds=grace_seconds)

    def close(self) -> None:
        self.shutdown()
        self.table.close()

    def __enter__(self) -> "KernelService":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def signal_by_name(name: str) -> int:
    """Map a small, explicit signal vocabulary to numbers."""
    mapping = {
        "TERM": signal.SIGTERM,
        "KILL": signal.SIGKILL,
        "INT": signal.SIGINT,
        "HUP": signal.SIGHUP,
    }
    key = name.upper()
    if key not in mapping:
        raise KernelContractError("signal must be one of TERM, KILL, INT, HUP")
    return mapping[key]
