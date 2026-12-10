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
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .kernel_contract import KernelContractError, ProcessRecord, ProcessSpec
from .process_table import ProcessTable
from .scheduler import Scheduler
from .status import KernelStatus, read_status, write_status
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
        self.status_path = self.state_dir / "kernel.status.json"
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

    def watch(
        self,
        *,
        poll_interval: float = 0.05,
        max_seconds: float | None = None,
        idle_timeout: float | None = None,
        stop_event: threading.Event | None = None,
        status_interval: float = 0.5,
    ) -> str:
        """Stay resident until stopped, idle or out of time.

        The kernel lock is held for the whole watch, so a second ``up`` is
        refused.  ``submit`` and ``ps`` remain lock-free.  On every exit path
        the live children are shut down and a final ``stopped`` heartbeat is
        written; the status file is advisory, the lock remains authoritative.
        """
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        if max_seconds is not None and max_seconds <= 0:
            raise ValueError("max_seconds must be positive")
        if idle_timeout is not None and idle_timeout < 0:
            raise ValueError("idle_timeout must be non-negative")
        if status_interval <= 0:
            raise ValueError("status_interval must be positive")

        stop = stop_event if stop_event is not None else threading.Event()
        started_at = time.time()
        started_mono = time.monotonic()
        last_work = started_mono
        last_status = 0.0
        reason = "stopped"

        with self.kernel_lock():
            self.recover()
            self._write_status(
                "running",
                started_at=started_at,
                reason="",
                poll_interval=poll_interval,
                status_interval=status_interval,
            )
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    if max_seconds is not None and now - started_mono >= max_seconds:
                        reason = "max_seconds"
                        raise TimeoutError("kernel watch reached max_seconds")
                    work = self.scheduler.run_once()
                    if work:
                        last_work = now
                    elif idle_timeout is not None and now - last_work >= idle_timeout:
                        reason = "idle"
                        break
                    if now - last_status >= status_interval:
                        self._write_status(
                            "running",
                            started_at=started_at,
                            reason="",
                            poll_interval=poll_interval,
                            status_interval=status_interval,
                        )
                        last_status = now
                    stop.wait(poll_interval)
            finally:
                if reason == "stopped" and stop.is_set():
                    reason = "signal"
                try:
                    self.shutdown()
                finally:
                    self._write_status(
                        "stopped",
                        started_at=started_at,
                        reason=reason,
                        poll_interval=poll_interval,
                        status_interval=status_interval,
                    )
        return reason

    def run_once(self) -> bool:
        """One tick without taking the lock.  Caller must own the lock."""
        if not self.lock_held:
            raise KernelBusyError("run_once requires the kernel lock")
        return self.scheduler.run_once()

    def ps(self, *, limit: int = 200) -> list[ProcessRecord]:
        return self.table.list(limit=limit)

    def status(self) -> KernelStatus | None:
        return read_status(self.status_path)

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

    # -- internals ---------------------------------------------------------
    def _write_status(
        self,
        state: str,
        *,
        started_at: float,
        reason: str,
        poll_interval: float,
        status_interval: float,
    ) -> None:
        try:
            counts = self.table.counts()
        except Exception:
            # A heartbeat is not a transaction: a transient database problem
            # must not turn into a second failure that hides the scheduler's
            # real state.
            counts = {}
        status = KernelStatus(
            pid=os.getpid(),
            state=state,
            started_at=started_at,
            updated_at=time.time(),
            reason=reason,
            max_running=self.scheduler.max_running,
            cgroup_root=str(self.supervisor.cgroup_root),
            poll_interval=poll_interval,
            status_interval=status_interval,
            counts=counts,
        )
        try:
            write_status(self.status_path, status)
        except OSError:
            # Status is advisory.  The lock and the process table are the
            # authoritative state; a read-only state directory already failed
            # before the kernel got here.
            pass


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
