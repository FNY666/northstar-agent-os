"""Admission control for the kernel.

The scheduler answers one question: given ``max_running`` slots, which queued
processes may start now?  It is deliberately not a fair-share scheduler.  The
queue order is ``priority ASC, pid ASC`` (lower number = higher urgency), and a
process that cannot start stays queued.  No process is ever preempted; a
running process keeps its slot until it exits or is signalled.

The scheduler owns no threads and no timers.  ``run_once`` is a synchronous
tick: admit what fits, reap what finished, return whether work remains.  That
makes a kernel run reproducible in tests and lets a host drive it from its own
event loop.
"""

from __future__ import annotations

import subprocess
import time
from typing import Callable

from .cgroup import CgroupUnavailable
from .landlock import LandlockUnavailable
from .namespace import NamespaceUnavailable
from .process_table import ProcessTable
from .seccomp import SeccompUnavailable
from .supervisor import Supervisor


class Scheduler:
    def __init__(
        self,
        table: ProcessTable,
        supervisor: Supervisor,
        *,
        max_running: int = 2,
        sleep: Callable[[float], None] = time.sleep,
    ):
        if isinstance(max_running, bool) or not isinstance(max_running, int) or max_running <= 0:
            raise ValueError("max_running must be a positive integer")
        self.table = table
        self.supervisor = supervisor
        self.max_running = max_running
        self._sleep = sleep

    def admit(self) -> list[int]:
        """Start as many queued processes as the concurrency limit allows."""
        started: list[int] = []
        while len(self.table.running()) < self.max_running:
            queued = self.table.queued(limit=1)
            if not queued:
                break
            record = queued[0]
            try:
                self.supervisor.start(record)
            except (
                OSError,
                subprocess.SubprocessError,
                CgroupUnavailable,
                LandlockUnavailable,
                NamespaceUnavailable,
                SeccompUnavailable,
            ):
                # The start failure is already recorded on the row; continue
                # with the next candidate instead of wedging the queue.
                continue
            started.append(record.pid)
        return started

    def run_once(self) -> bool:
        """One scheduling tick.  Returns True when queued/running work remains."""
        self.admit()
        self.supervisor.poll()
        return bool(self.table.queued(limit=1) or self.table.running())

    def run_until_idle(self, *, poll_interval: float = 0.05, max_seconds: float | None = None) -> None:
        """Drain the queue.  Raises TimeoutError if ``max_seconds`` expires."""
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        deadline = None if max_seconds is None else time.monotonic() + max_seconds
        while True:
            if self.run_once():
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError("kernel did not drain before max_seconds")
                self._sleep(poll_interval)
                continue
            return
