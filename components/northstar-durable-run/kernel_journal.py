"""Durable event and lease journal for one kernel-managed agent run.

The kernel owns process facts; this module records those facts in the
durable-run vocabulary without making the kernel depend on durable-run.  A
kernel process is represented as one durable run:

* ``run.created`` is appended once, before the kernel submits the process;
* ``run.started`` records the kernel process id after submission;
* ``run.finished`` or ``run.failed`` records the terminal kernel state.

The journal holds a single-owner :class:`LeaseManager` lease for the duration
of the live run and heartbeats it in a background thread.  Every append is
fence-checked against the current lease token, so a process whose lease was
taken over cannot interleave stale events with the new owner.

Opening an existing journal is idempotent: a terminal history is returned
without re-running anything, while an unfinished history is marked
``run.failed`` with reason ``lost`` once the previous lease has expired.  An
active lease is refused instead of being stolen.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from blob_store import BlobStore
from durable_contract import EVENT_SCHEMA_VERSION, EventContract, RunContract
from event_store import EventStore
from runner import FencingError, LeaseManager

KERNEL_JOURNAL_SCHEMA = "northstar.kernel-journal.v1"
TERMINAL_STATUSES = frozenset({"finished", "failed", "cancelled"})
RUN_STEP = "__run__"
DEFAULT_OWNER = "northstar-kernel-runtime"


class KernelJournalError(RuntimeError):
    """The kernel run journal cannot be opened or updated safely."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return BlobStore.digest(_canonical_json(value))


def _record_payload(record: Any) -> dict[str, Any]:
    """A small, JSON-safe terminal snapshot of a kernel ProcessRecord."""
    return {
        "schema": KERNEL_JOURNAL_SCHEMA,
        "kernel_pid": getattr(record, "public_pid", None),
        "os_pid": getattr(record, "os_pid", None),
        "state": getattr(record, "state", None),
        "exit_code": getattr(record, "exit_code", None),
        "error": getattr(record, "error", "") or None,
        "timed_out": bool(getattr(record, "timed_out", False)),
        "started_at": getattr(record, "started_at", None),
        "ended_at": getattr(record, "ended_at", None),
        "cgroup_path": getattr(record, "cgroup_path", "") or None,
        "resource_usage": {
            "memory_peak_bytes": getattr(record, "memory_peak_bytes", None),
            "cpu_usage_usec": getattr(record, "cpu_usage_usec", None),
            "pids_peak": getattr(record, "pids_peak", None),
        },
    }


class KernelRunJournal:
    """Record one kernel process as a durable run with a fenced lease."""

    def __init__(
        self,
        directory: str | Path,
        run: RunContract,
        *,
        owner_id: str = DEFAULT_OWNER,
        lease_ttl_seconds: int = 60,
        heartbeat_interval_seconds: int | None = None,
        clock: Callable[[], int] | None = None,
    ):
        if not isinstance(run, RunContract):
            raise KernelJournalError("run must be a RunContract")
        if not isinstance(owner_id, str) or not owner_id or any(
            character.isspace() or character in "/\\" for character in owner_id
        ):
            raise KernelJournalError("owner_id is invalid")
        if (
            not isinstance(lease_ttl_seconds, int)
            or isinstance(lease_ttl_seconds, bool)
            or lease_ttl_seconds <= 0
        ):
            raise KernelJournalError("lease_ttl_seconds must be a positive integer")
        interval = (
            max(1, lease_ttl_seconds // 3)
            if heartbeat_interval_seconds is None
            else heartbeat_interval_seconds
        )
        if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
            raise KernelJournalError("heartbeat_interval_seconds must be a positive integer")
        if interval >= lease_ttl_seconds:
            raise KernelJournalError(
                "heartbeat_interval_seconds must be shorter than lease_ttl_seconds"
            )
        if clock is not None and not callable(clock):
            raise KernelJournalError("clock must be callable")

        # EventStore is a single-run stream, so a shared durable root must not
        # mix runs in one events.jsonl.  RunContract has already rejected path
        # separators, but "." / ".." or a pre-created symlink could still
        # escape the root; resolve and require a direct child.
        root = Path(directory).absolute()
        try:
            resolved_root = root.resolve()
            expected_run = resolved_root / run.run_id
            resolved_run = expected_run.resolve()
        except OSError as error:
            raise KernelJournalError(f"cannot resolve journal directory: {error}") from error
        if resolved_run != expected_run or resolved_run.parent != resolved_root:
            raise KernelJournalError(
                "run_id must name a direct child of the journal directory"
            )
        self.directory = resolved_run
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.directory, 0o700)
        except OSError as error:
            raise KernelJournalError(f"cannot create journal directory: {error}") from error
        self.run = run
        self.owner_id = owner_id
        self.lease_ttl_seconds = lease_ttl_seconds
        self.heartbeat_interval_seconds = interval
        self.store = EventStore(self.directory / "events.jsonl")
        self.lease = LeaseManager(self.directory / "lease.json")
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._token: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._fenced = False

    # -- inspection ---------------------------------------------------------
    def _now(self) -> int:
        value = self._clock()
        if not isinstance(value, int) or isinstance(value, bool):
            raise KernelJournalError("clock must return an integer epoch second")
        return value

    def _history(self) -> list[EventContract]:
        if not self.store.path.exists():
            return []
        history = self.store.read_history(self.run.run_id)
        if history:
            first = history[0]
            if (
                first.task_id,
                first.thread_id,
                first.trace_id,
            ) != (self.run.task_id, self.run.thread_id, self.run.trace_id):
                raise KernelJournalError(
                    "journal event stream does not match this run identity"
                )
        return history

    def state(self) -> dict[str, Any] | None:
        """The current derived durable state, or ``None`` before creation."""
        with self._lock:
            history = self._history()
            if not history:
                return None
            return self.store.derive_state(self.run.run_id)

    def terminal_state(self) -> dict[str, Any] | None:
        state = self.state()
        if state is None or state["status"] not in TERMINAL_STATUSES:
            return None
        return state

    # -- lease and lifecycle -------------------------------------------------
    def open(self) -> dict[str, Any] | None:
        """Claim the run and create its first event.

        Returns an existing terminal state when this run has already
        finished.  Returns ``None`` for a newly claimed run.  An unfinished
        history is marked lost after its previous lease expires; an active
        lease is refused.
        """
        result: dict[str, Any] | None = None
        close_after = False
        with self._lock:
            existing = self.terminal_state()
            if existing is not None:
                return existing
            try:
                lease = self.lease.acquire(
                    self.owner_id,
                    now=self._now(),
                    ttl_seconds=self.lease_ttl_seconds,
                )
            except ValueError as error:
                raise KernelJournalError(f"cannot claim kernel run lease: {error}") from error
            self._token = int(lease["fencing_token"])
            self._fenced = False

            # Re-read after the claim: another process may have completed the
            # run between the first read and the lease acquisition.
            existing = self.terminal_state()
            if existing is not None:
                result = existing
                close_after = True
            else:
                state = self.state()
                if state is not None:
                    # The previous owner stopped heartbeating and its lease
                    # expired.  Do not re-execute an uncertain step: record the
                    # loss and let the caller reconcile it.
                    if state["status"] == "planned":
                        # A crash between run.created and run.started still needs
                        # the running state before the failed transition.
                        self._append(
                            "run.started",
                            "running",
                            "started",
                            payload={
                                "schema": KERNEL_JOURNAL_SCHEMA,
                                "kernel_pid": None,
                                "os_pid": None,
                                "started_at": None,
                            },
                        )
                    self._append(
                        "run.failed",
                        "failed",
                        "lost",
                        payload={
                            "schema": KERNEL_JOURNAL_SCHEMA,
                            "reason": "lost",
                            "previous_status": state["status"],
                        },
                    )
                    result = self.state()
                    close_after = True
                else:
                    self._append(
                        "run.created",
                        "planned",
                        "created",
                        payload={
                            "schema": KERNEL_JOURNAL_SCHEMA,
                            "run_id": self.run.run_id,
                            "task_id": self.run.task_id,
                            "thread_id": self.run.thread_id,
                            "trace_id": self.run.trace_id,
                            "deadline_at": self.run.deadline_at,
                            "scope_snapshot": list(self.run.scope_snapshot),
                        },
                    )
                    self._start_heartbeat()
        if close_after:
            # Releasing the lease must not run under self._lock: the heartbeat
            # thread may be waiting for that lock and close() joins it.
            self.close()
        return result

    def started(self, record: Any) -> dict[str, Any]:
        """Record the kernel process id after successful submission."""
        with self._lock:
            self._require_open()
            payload = {
                "schema": KERNEL_JOURNAL_SCHEMA,
                "kernel_pid": getattr(record, "public_pid", None),
                "os_pid": getattr(record, "os_pid", None),
                "started_at": getattr(record, "started_at", None),
            }
            self._append("run.started", "running", "started", payload=payload)
            state = self.state()
            assert state is not None
            return state

    def finish(self, record: Any) -> dict[str, Any]:
        """Record a terminal kernel record and release the lease."""
        with self._lock:
            self._require_open()
            succeeded = (
                getattr(record, "state", None) == "exited"
                and getattr(record, "exit_code", None) == 0
            )
            event_type = "run.finished" if succeeded else "run.failed"
            status = "finished" if succeeded else "failed"
            payload = _record_payload(record)
            if not succeeded:
                payload["reason"] = (
                    "lost" if getattr(record, "state", None) == "lost" else "kernel-exit"
                )
            self._append(event_type, status, "finished" if succeeded else "failed", payload=payload)
            state = self.state()
        self.close()
        assert state is not None
        return state

    def fail(self, message: str) -> dict[str, Any]:
        """Record a failure that happened before or during kernel execution."""
        with self._lock:
            self._require_open()
            state = self.state()
            if state is not None and state["status"] == "planned":
                self._append(
                    "run.started",
                    "running",
                    "started",
                    payload={
                        "schema": KERNEL_JOURNAL_SCHEMA,
                        "kernel_pid": None,
                        "os_pid": None,
                        "started_at": None,
                    },
                )
            state = self.state()
            if state is not None and state["status"] not in TERMINAL_STATUSES:
                self._append(
                    "run.failed",
                    "failed",
                    "failed",
                    payload={
                        "schema": KERNEL_JOURNAL_SCHEMA,
                        "reason": "runtime-error",
                        "error": str(message),
                    },
                )
            state = self.state()
        self.close()
        assert state is not None
        return state

    # -- internals -----------------------------------------------------------
    def _require_open(self) -> None:
        if self._token is None:
            raise KernelJournalError("journal is not open")
        if self._fenced:
            raise KernelJournalError("journal lease was fenced by another owner")
        try:
            self.lease.check_token(self.owner_id, token=self._token)
        except FencingError as error:
            self._fenced = True
            raise KernelJournalError(str(error)) from error

    def _append(
        self,
        event_type: str,
        status: str,
        key_suffix: str,
        *,
        payload: dict[str, Any],
    ) -> EventContract:
        self._require_open()
        history = self._history()
        idempotency_key = f"kernel:{self.run.run_id}:{key_suffix}"
        for existing in history:
            if existing.idempotency_key != idempotency_key:
                continue
            if existing.event_type != event_type or existing.status != status:
                raise KernelJournalError("journal event conflicts with existing history")
            if existing.payload_digest != _digest(payload):
                raise KernelJournalError("journal payload conflicts with existing history")
            return existing
        raw = _canonical_json(payload)
        event = EventContract.from_dict(
            {
                "schema_version": EVENT_SCHEMA_VERSION,
                "event_id": f"event-{len(history) + 1:06d}",
                "task_id": self.run.task_id,
                "thread_id": self.run.thread_id,
                "run_id": self.run.run_id,
                "step_id": RUN_STEP,
                "sequence": len(history) + 1,
                "event_type": event_type,
                "status": status,
                "occurred_at": self._now(),
                "idempotency_key": idempotency_key,
                "trace_id": self.run.trace_id,
                "payload_digest": _digest(payload),
                "blob_ref": self.store.blob_store.put(raw),
            }
        )
        return self.store.append_event(event)

    def _start_heartbeat(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()

        def heartbeat() -> None:
            while not self._stop.wait(self.heartbeat_interval_seconds):
                try:
                    with self._lock:
                        if self._token is None:
                            return
                        self.lease.heartbeat(
                            self.owner_id,
                            token=self._token,
                            now=self._now(),
                            ttl_seconds=self.lease_ttl_seconds,
                        )
                except (FencingError, ValueError):
                    self._fenced = True
                    return

        self._thread = threading.Thread(
            target=heartbeat,
            name=f"northstar-journal-{self.run.run_id}",
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        """Stop heartbeating and release this owner's lease, if held."""
        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread is not None:
            thread.join(timeout=2.0)
        if self._token is not None:
            token = self._token
            self._token = None
            try:
                # The token check matters when a stale process and a new owner
                # share the same owner_id: never delete the new epoch's lease.
                self.lease.release(self.owner_id, token=token)
            except (FencingError, ValueError):
                pass

    def __enter__(self) -> "KernelRunJournal":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()
