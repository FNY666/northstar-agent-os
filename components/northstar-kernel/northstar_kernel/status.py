"""Advisory kernel heartbeat for a resident ``up --watch`` process.

The lock on ``kernel.lock`` remains the authority for who owns the state
directory.  The status file answers a weaker, useful question: is a resident
kernel alive, what is it doing, and when did it last report?  A crashed kernel
cannot remove its status file, so readers must treat an old ``running`` record
as stale rather than as proof of life.
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .kernel_contract import STATES as PROCESS_STATES

STATUS_SCHEMA = "northstar.kernel.status.v1"
STATUS_STATES = ("starting", "running", "stopped")


class KernelStatusError(ValueError):
    """The status file is missing, corrupt or violates the status contract."""


@dataclass(frozen=True)
class KernelStatus:
    pid: int
    state: str
    started_at: float
    updated_at: float
    reason: str = ""
    max_running: int = 2
    cgroup_root: str | None = None
    poll_interval: float = 0.05
    status_interval: float = 0.5
    counts: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid <= 0:
            raise KernelStatusError("pid must be a positive integer")
        if self.state not in STATUS_STATES:
            raise KernelStatusError("status state is invalid")
        for name, value in (
            ("started_at", self.started_at),
            ("updated_at", self.updated_at),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
                raise KernelStatusError(f"{name} must be a finite number")
        if self.updated_at < self.started_at:
            raise KernelStatusError("updated_at must not precede started_at")
        if not isinstance(self.reason, str) or len(self.reason) > 200:
            raise KernelStatusError("reason is invalid")
        if isinstance(self.max_running, bool) or not isinstance(self.max_running, int) or self.max_running <= 0:
            raise KernelStatusError("max_running must be a positive integer")
        if self.cgroup_root is not None and (not isinstance(self.cgroup_root, str) or "\x00" in self.cgroup_root):
            raise KernelStatusError("cgroup_root is invalid")
        for name, value in (
            ("poll_interval", self.poll_interval),
            ("status_interval", self.status_interval),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or value <= 0:
                raise KernelStatusError(f"{name} must be positive")
        clean_counts: dict[str, int] = {}
        for state, count in dict(self.counts).items():
            if state not in PROCESS_STATES:
                raise KernelStatusError(f"unknown process state in counts: {state}")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise KernelStatusError("counts must be non-negative integers")
            clean_counts[state] = count
        object.__setattr__(self, "counts", clean_counts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": STATUS_SCHEMA,
            "pid": self.pid,
            "state": self.state,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "reason": self.reason,
            "max_running": self.max_running,
            "cgroup_root": self.cgroup_root,
            "poll_interval": self.poll_interval,
            "status_interval": self.status_interval,
            "counts": dict(sorted(self.counts.items())),
        }


def write_status(path: str | Path, status: KernelStatus) -> None:
    """Atomically replace the status file with mode 0600.

    A reader never sees a half-written JSON document: the new content is
    fsynced to a temporary file and then renamed over the old one.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(status.as_dict(), handle, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def read_status(path: str | Path) -> KernelStatus | None:
    """Read a status file, or return None when no kernel has written one."""
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as error:
        raise KernelStatusError(f"cannot read status file: {error}") from error
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise KernelStatusError(f"status file is not valid JSON: {error}") from error
    if not isinstance(data, dict):
        raise KernelStatusError("status file must contain a JSON object")
    if data.get("schema") != STATUS_SCHEMA:
        raise KernelStatusError("status schema is not supported")
    try:
        return KernelStatus(
            pid=data["pid"],
            state=data["state"],
            started_at=data["started_at"],
            updated_at=data["updated_at"],
            reason=data.get("reason", ""),
            max_running=data.get("max_running", 2),
            cgroup_root=data.get("cgroup_root"),
            poll_interval=data.get("poll_interval", 0.05),
            status_interval=data.get("status_interval", 0.5),
            counts=data.get("counts", {}),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise KernelStatusError(f"status file violates the contract: {error}") from error
