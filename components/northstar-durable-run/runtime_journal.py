"""Direct (host-side) durable journal for the runtime's turn/tool lifecycle.

One process owns a run's lease, appends run/turn/tool events to a local
``EventStore`` and periodically renews the lease.  Tool effects use the shared
:class:`ToolEffectLedger` two-phase API, with the runtime controlling when
``tool.started`` and ``tool.completed`` are written so the transcript is
always the earlier piece of evidence.  Cross-process resume is deliberately
out of scope; see ``docs/architecture/runtime-step-journal-resume.zh-CN.md``.

Event payloads are claim-checked into the store's content-addressed blob area.
The event itself only carries ``payload_digest`` and ``blob_ref``, so the
history stays small and payloads can be verified on replay.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from durable_contract import (
    EVENT_SCHEMA_VERSION,
    RUN_SCHEMA_VERSION,
    EventContract,
    RunContract,
)
from durable_wait import WaitError, WaitRef
from event_store import EventStore
from runner import LeaseManager
from tool_ledger import ToolEffectLedger

RUNTIME_JOURNAL_SCHEMA = "northstar.runtime-journal.v1"
RUNTIME_STEP_SCHEMA = "northstar.runtime-step.v1"
TERMINAL_EVENT_TYPES = frozenset({"run.finished", "run.failed", "run.cancelled"})
DEFAULT_OWNER = "runtime"


class RuntimeJournalError(RuntimeError):
    """The runtime journal could not be opened or updated safely."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def _require_wait_ref(
    value: Any,
    *,
    run_id: str,
    turn: int | None = None,
    attempt: int | None = None,
) -> dict[str, Any]:
    """Validate a journal wait reference and return its canonical form."""
    if not isinstance(value, Mapping):
        raise RuntimeJournalError("wait_ref must be a mapping")
    try:
        ref = WaitRef.from_dict(
            dict(value),
            expected_run_id=run_id,
            expected_turn=turn,
            expected_attempt=attempt,
        )
    except WaitError as error:
        raise RuntimeJournalError(f"wait_ref is invalid: {error}") from error
    return ref.to_dict()


def _require_positive_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise RuntimeJournalError(f"{field} must be a positive integer")
    return value


def verify_checkpoint_binding(
    directory: str | Path,
    *,
    run_id: str,
    sequence: int,
    head_digest: str,
    expected_wait_ref: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a checkpoint's durable binding without opening a writer.

    A fork may only copy a checkpoint whose journal event still exists at the
    recorded sequence and still hashes to the recorded head digest.  The parent
    journal is opened read-only; no lease, directory creation, or event append
    happens here.
    """
    if (
        not isinstance(run_id, str)
        or not run_id
        or len(run_id) > 128
        or any(character.isspace() or character in "/\\" for character in run_id)
    ):
        raise RuntimeJournalError("run_id is not a safe path component")
    sequence = _require_positive_int(sequence, "sequence")
    if (
        not isinstance(head_digest, str)
        or not head_digest.startswith("sha256:")
        or len(head_digest) != 71
    ):
        raise RuntimeJournalError("head_digest must be a sha256 digest")
    path = Path(directory).absolute() / run_id / "events.jsonl"
    if not path.is_file():
        raise RuntimeJournalError("parent journal does not exist")
    store = EventStore(path)
    history = store.read_history(run_id)
    for event in history:
        if event.sequence != sequence:
            continue
        actual = _digest(event.to_dict())
        if actual != head_digest:
            raise RuntimeJournalError(
                "checkpoint durable binding digest does not match the parent journal"
            )
        result = {
            "run_id": run_id,
            "sequence": event.sequence,
            "head_digest": actual,
            "event_type": event.event_type,
        }
        try:
            raw_payload = store.read_blob(event)
        except ValueError as error:
            raise RuntimeJournalError(
                "checkpoint durable binding payload cannot be read"
            ) from error
        payload: dict[str, Any] | None = None
        if raw_payload is not None:
            try:
                decoded = json.loads(raw_payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise RuntimeJournalError(
                    "checkpoint durable binding payload is not valid JSON"
                ) from error
            if not isinstance(decoded, dict):
                raise RuntimeJournalError(
                    "checkpoint durable binding payload must be an object"
                )
            payload = decoded
        wait_ref = payload.get("wait_ref") if payload is not None else None
        if wait_ref is not None:
            result["wait_ref"] = _require_wait_ref(wait_ref, run_id=run_id)
        if expected_wait_ref is not None:
            expected = _require_wait_ref(expected_wait_ref, run_id=run_id)
            if result.get("wait_ref") != expected:
                raise RuntimeJournalError(
                    "checkpoint durable binding wait_ref does not match"
                )
        return result
    raise RuntimeJournalError(
        "checkpoint durable binding sequence is missing from the parent journal"
    )


class RuntimeJournal:
    """Write one fresh runtime run's events under ``directory/<run_id>``."""

    enabled = True

    def __init__(
        self,
        directory: str | Path,
        run: RunContract,
        *,
        session_id: str,
        workspace: str | Path,
        owner_id: str = DEFAULT_OWNER,
        lease_ttl_seconds: int = 60,
        heartbeat_interval_seconds: int | None = None,
        clock: Callable[[], int] | None = None,
    ):
        if not isinstance(run, RunContract):
            raise RuntimeJournalError("run must be a RunContract")
        if not isinstance(session_id, str) or not session_id:
            raise RuntimeJournalError("session_id must be a non-empty string")
        if not isinstance(owner_id, str) or not owner_id or any(
            character.isspace() or character in "/\\" for character in owner_id
        ):
            raise RuntimeJournalError("owner_id is invalid")
        ttl = _require_positive_int(lease_ttl_seconds, "lease_ttl_seconds")
        interval = (
            max(1, ttl // 3)
            if heartbeat_interval_seconds is None
            else heartbeat_interval_seconds
        )
        if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
            raise RuntimeJournalError("heartbeat_interval_seconds must be a positive integer")
        if interval >= ttl:
            raise RuntimeJournalError(
                "heartbeat_interval_seconds must be shorter than lease_ttl_seconds"
            )
        if clock is not None and not callable(clock):
            raise RuntimeJournalError("clock must be callable")

        root = Path(directory).absolute()
        workspace_path = Path(workspace).absolute()
        try:
            resolved_root = root.resolve()
            resolved_workspace = workspace_path.resolve()
        except OSError as error:
            raise RuntimeJournalError(f"cannot resolve journal path: {error}") from error
        if resolved_root == resolved_workspace or resolved_root.is_relative_to(
            resolved_workspace
        ):
            raise RuntimeJournalError(
                "durable directory must be outside the agent workspace"
            )
        expected_run = resolved_root / run.run_id
        try:
            resolved_run = expected_run.resolve()
        except OSError as error:
            raise RuntimeJournalError(f"cannot resolve run directory: {error}") from error
        if resolved_run != expected_run or resolved_run.parent != resolved_root:
            raise RuntimeJournalError(
                "run_id must name a direct child of the durable directory"
            )
        self.directory = resolved_run
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(self.directory, 0o700)
        except OSError as error:
            raise RuntimeJournalError(f"cannot create journal directory: {error}") from error

        self.run = run
        self.session_id = session_id
        self.workspace = str(workspace_path)
        self.owner_id = owner_id
        self.lease_ttl_seconds = ttl
        self.heartbeat_interval_seconds = interval
        self.store = EventStore(self.directory / "events.jsonl")
        self.lease = LeaseManager(self.directory / "lease.json")
        self.tool_ledger = ToolEffectLedger(
            self.store,
            run_id=self.run.run_id,
            ledger_path=self.directory / "tool-results.json",
            append=self._ledger_append,
        )
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._lock = threading.RLock()
        self._token: int | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._closed = False
        self._last_finished_turn = 0
        self._resume_epoch = 0

    @classmethod
    def for_runtime(
        cls,
        directory: str | Path,
        *,
        run_id: str,
        session_id: str,
        workspace: str | Path,
        parent_run_id: str | None = None,
        owner_id: str = DEFAULT_OWNER,
        lease_ttl_seconds: int = 60,
        heartbeat_interval_seconds: int | None = None,
        clock: Callable[[], int] | None = None,
    ) -> "RuntimeJournal":
        now = (clock if clock is not None else lambda: int(time.time()))()
        if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
            raise RuntimeJournalError("clock must return a positive integer epoch second")
        run = RunContract.from_dict(
            {
                "schema_version": RUN_SCHEMA_VERSION,
                "task_id": run_id,
                "thread_id": session_id,
                "run_id": run_id,
                "parent_run_id": parent_run_id,
                "status": "running",
                "deadline_at": now + 86400,
                "scope_snapshot": ["runtime:main"],
                "trace_id": run_id,
            }
        )
        return cls(
            directory,
            run,
            session_id=session_id,
            workspace=workspace,
            owner_id=owner_id,
            lease_ttl_seconds=lease_ttl_seconds,
            heartbeat_interval_seconds=heartbeat_interval_seconds,
            clock=clock,
        )

    # -- inspection ---------------------------------------------------------
    def _now(self) -> int:
        value = self._clock()
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise RuntimeJournalError("clock must return a positive integer epoch second")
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
                raise RuntimeJournalError(
                    "journal event stream does not match this run identity"
                )
        return history

    def _head(self, history: list[EventContract] | None = None) -> EventContract | None:
        events = self._history() if history is None else history
        return events[-1] if events else None

    def binding(self) -> dict[str, Any] | None:
        """Return the checkpoint-facing binding for the current journal head."""
        with self._lock:
            head = self._head()
            if head is None:
                return None
            completed_tools, ambiguous_tools = self._tool_summary()
            return {
                "schema": "northstar.runtime-journal-binding.v1",
                "run_id": self.run.run_id,
                "sequence": head.sequence,
                "head_digest": _digest(head.to_dict()),
                "last_turn": self._last_finished_turn,
                "completed_tools": completed_tools,
                "ambiguous_tools": ambiguous_tools,
                "lease_epoch": int(self._token or 0),
                "resume_epoch": self._resume_epoch,
            }

    def _tool_summary(self) -> tuple[list[str], list[str]]:
        """Bounded checkpoint summaries; full detail stays in the event stream."""
        last_by_step: dict[str, Any] = {}
        for event in self._history():
            if event.event_type in {"tool.started", "tool.completed", "tool.failed"}:
                last_by_step[event.step_id] = event
        completed: list[str] = []
        ambiguous: list[str] = []
        for step_id, event in last_by_step.items():
            call_id = step_id.rsplit(":", 1)[-1]
            if event.event_type == "tool.completed":
                completed.append(call_id)
            elif event.event_type == "tool.failed":
                payload = self._event_payload(event)
                if payload.get("ambiguous"):
                    ambiguous.append(call_id)
        return completed[:256], ambiguous[:256]

    def _event_payload(self, event: Any) -> dict[str, Any]:
        try:
            raw = self.store.read_blob(event)
        except ValueError:
            return {}
        if raw is None:
            return {}
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    # -- lease and lifecycle -------------------------------------------------
    def start_run(
        self, *, metadata: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        """Claim the lease and append ``run.created`` for a fresh run."""
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, Mapping):
            raise RuntimeJournalError("metadata must be a mapping")
        with self._lock:
            if self._closed:
                raise RuntimeJournalError("journal is closed")
            if self._history():
                raise RuntimeJournalError(
                    "durable run already has history; v1a only starts fresh runs"
                )
            try:
                lease = self.lease.acquire(
                    self.owner_id, now=self._now(), ttl_seconds=self.lease_ttl_seconds
                )
            except ValueError as error:
                raise RuntimeJournalError(f"cannot claim runtime lease: {error}") from error
            self._token = int(lease["fencing_token"])
            self._resume_epoch = 0
            self._start_heartbeat()
            payload = {
                **dict(metadata),
                "schema": RUNTIME_JOURNAL_SCHEMA,
                "run_id": self.run.run_id,
                "task_id": self.run.task_id,
                "thread_id": self.run.thread_id,
                "trace_id": self.run.trace_id,
                "parent_run_id": self.run.parent_run_id,
                "session_id": self.session_id,
                "workspace": self.workspace,
                "deadline_at": self.run.deadline_at,
                "scope_snapshot": list(self.run.scope_snapshot),
            }
            self._append(
                "run.created",
                "planned",
                "created",
                "__run__",
                "runtime:%s:run:created" % self.run.run_id,
                payload,
            )
            binding = self.binding()
            assert binding is not None
            return binding

    def _event_record(self, event: Any) -> dict[str, Any]:
        """A plain, payload-included view for the resume planner."""
        return {
            "sequence": event.sequence,
            "event_type": event.event_type,
            "step_id": event.step_id,
            "status": event.status,
            "idempotency_key": event.idempotency_key,
            "occurred_at": event.occurred_at,
            "payload_digest": event.payload_digest,
            "canonical_digest": _digest(event.to_dict()),
            "payload": self._event_payload(event),
        }

    def snapshot(self) -> dict[str, Any]:
        """Return the current journal head and a payload-included event view."""
        with self._lock:
            history = self._history()
            state = self.store.derive_state(self.run.run_id) if history else None
            return {
                "run_id": self.run.run_id,
                "session_id": self.session_id,
                "run_status": state["status"] if state is not None else None,
                "events": tuple(self._event_record(event) for event in history),
                "binding": self.binding(),
            }

    def resume_run(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
        resume_from: str | None = None,
    ) -> dict[str, Any]:
        """Claim an existing run, fence the previous lease and return its snapshot.

        A resume is a writer change, not a new run.  The prior owner is read
        before the new lease is claimed so the ``run.fenced`` marker names the
        epoch that was superseded.  Terminal histories are refused; callers
        must use a fork instead of appending after ``run.finished``/``failed``.
        """
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, Mapping):
            raise RuntimeJournalError("metadata must be a mapping")
        with self._lock:
            if self._closed:
                raise RuntimeJournalError("journal is closed")
            history = self._history()
            if not history:
                raise RuntimeJournalError("durable resume needs an existing run")
            if history[0].event_type != "run.created":
                raise RuntimeJournalError(
                    "durable resume history must begin with run.created"
                )
            state = self.store.derive_state(self.run.run_id)
            if state["status"] in {"finished", "failed", "cancelled"}:
                raise RuntimeJournalError(
                    "durable resume cannot append to a terminal run"
                )
            prior = self.lease.peek()
            previous_owner = prior["owner_id"] if prior is not None else None
            previous_epoch = int(prior["fencing_token"]) if prior is not None else 0
            try:
                lease = self.lease.acquire(
                    self.owner_id,
                    now=self._now(),
                    ttl_seconds=self.lease_ttl_seconds,
                )
            except ValueError as error:
                raise RuntimeJournalError(
                    f"cannot claim runtime lease: {error}"
                ) from error
            self._token = int(lease["fencing_token"])
            self._start_heartbeat()
            try:
                if not any(event.event_type == "run.started" for event in history):
                    self._append(
                        "run.started",
                        "running",
                        "started",
                        "__run__",
                        "runtime:%s:run:started" % self.run.run_id,
                        self._run_payload({}),
                    )
                self._resume_epoch = (
                    sum(1 for event in history if event.event_type == "run.fenced") + 1
                )
                payload = {
                    **dict(metadata),
                    "schema": RUNTIME_JOURNAL_SCHEMA,
                    "run_id": self.run.run_id,
                    "session_id": self.session_id,
                    "reason": "resume",
                    "previous_owner": previous_owner,
                    "previous_lease_epoch": previous_epoch,
                    "lease_epoch": self._token,
                    "resume_epoch": self._resume_epoch,
                    "resume_from": resume_from,
                }
                self._append(
                    "run.fenced",
                    "running",
                    "fenced",
                    "__run__",
                    "runtime:%s:run:fenced:%d"
                    % (self.run.run_id, self._resume_epoch),
                    payload,
                )
            except Exception:
                self.close()
                raise
            return self.snapshot()

    def open_fresh(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
        started_payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create and start a fresh run in one call."""
        try:
            self.start_run(metadata=metadata)
            return self.run_started(payload=started_payload or {})
        except Exception:
            try:
                self.close()
            except Exception:  # noqa: BLE001 - preserve the startup failure
                pass
            raise

    def run_started(
        self, *, payload: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        with self._lock:
            history = self._history()
            if not history or history[0].event_type != "run.created":
                raise RuntimeJournalError(
                    "run.started requires a history that begins with run.created"
                )
            self._append(
                "run.started",
                "running",
                "started",
                "__run__",
                "runtime:%s:run:started" % self.run.run_id,
                self._run_payload(payload or {}),
            )
            binding = self.binding()
            assert binding is not None
            return binding

    def turn_started(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None:
        self._require_turn(turn, attempt)
        with self._lock:
            self._require_run_started()
            self._append(
                "step.started",
                "running",
                "started",
                f"turn:{turn}",
                self._turn_key(turn, attempt, "started"),
                self._turn_payload(turn, attempt, payload),
            )

    def turn_waiting(
        self,
        *,
        turn: int,
        attempt: int,
        payload: Mapping[str, Any],
        wait_ref: Mapping[str, Any] | None = None,
    ) -> None:
        self._require_turn(turn, attempt)
        with self._lock:
            self._require_run_started()
            body = self._turn_payload(turn, attempt, payload)
            if wait_ref is not None:
                body["wait_ref"] = _require_wait_ref(
                    wait_ref,
                    run_id=self.run.run_id,
                    turn=turn,
                    attempt=attempt,
                )
            self._append(
                "step.waiting",
                "waiting",
                "waiting",
                f"turn:{turn}",
                self._turn_key(turn, attempt, "waiting"),
                body,
            )

    def wait_ref(self, *, turn: int, attempt: int) -> dict[str, Any] | None:
        """Return the latest durable wait reference for one turn attempt.

        The lookup is read-only and ignores retry ``step.waiting`` events that
        do not carry a ``wait_ref``.  A malformed reference fails closed
        instead of being treated as absent.
        """
        self._require_turn(turn, attempt)
        with self._lock:
            for event in reversed(self._history()):
                if event.event_type != "step.waiting":
                    continue
                if event.step_id != f"turn:{turn}":
                    continue
                payload = self._event_payload(event)
                if payload.get("attempt") != attempt:
                    continue
                raw_ref = payload.get("wait_ref")
                if raw_ref is None:
                    continue
                return _require_wait_ref(
                    raw_ref,
                    run_id=self.run.run_id,
                    turn=turn,
                    attempt=attempt,
                )
        return None

    def turn_finished(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None:
        self._require_turn(turn, attempt)
        with self._lock:
            self._require_run_started()
            self._append(
                "step.finished",
                "finished",
                "finished",
                f"turn:{turn}",
                self._turn_key(turn, attempt, "finished"),
                self._turn_payload(turn, attempt, payload),
            )
            self._last_finished_turn = max(self._last_finished_turn, turn)

    def turn_failed(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None:
        self._require_turn(turn, attempt)
        with self._lock:
            self._require_run_started()
            self._append(
                "step.failed",
                "failed",
                "failed",
                f"turn:{turn}",
                self._turn_key(turn, attempt, "failed"),
                self._turn_payload(turn, attempt, payload),
            )

    # -- tool steps and effects ---------------------------------------------
    def tool_planned(
        self, *, step: Any, input_digest: str, payload: Mapping[str, Any]
    ) -> None:
        self._require_tool_step(step)
        self._require_digest(input_digest, "input_digest")
        with self._lock:
            self._require_run_started()
            self._append(
                "step.planned",
                "planned",
                "planned",
                step.step_id,
                self._tool_key(step, "planned", 1),
                self._tool_payload(
                    step,
                    attempt=1,
                    input_digest=input_digest,
                    payload=payload,
                ),
            )

    def tool_authorized(
        self, *, step: Any, input_digest: str, payload: Mapping[str, Any]
    ) -> None:
        self._require_tool_step(step)
        self._require_digest(input_digest, "input_digest")
        with self._lock:
            self._require_run_started()
            self._append(
                "step.started",
                "running",
                "authorized",
                step.step_id,
                self._tool_key(step, "started", 1),
                self._tool_payload(
                    step,
                    attempt=1,
                    input_digest=input_digest,
                    payload=payload,
                ),
            )

    def tool_effect_started(
        self, *, step: Any, payload: Mapping[str, Any]
    ) -> int:
        """Open the effect attempt after ``step.started`` and before the handler."""
        self._require_tool_step(step)
        with self._lock:
            self._require_run_started()
            if not self._has_tool_event(step, "step.started"):
                raise RuntimeJournalError(
                    "tool.started requires the tool step's step.started event"
                )
            input_digest = self._resolve_effect_input_digest(step, payload)
            self._require_effect_contract(step, input_digest, payload)
            metadata = {
                "tool": step.tool,
                "input_digest": input_digest,
                **{
                    field: payload[field]
                    for field in (
                        "tool_kind",
                        "tool_is_mutating",
                        "tool_side_effect",
                        "tool_idempotency_key",
                        "tool_schema_digest",
                        "resume_approval_id",
                        "resume_approver_id",
                        "resume_approval_digest",
                        "resume_approval_expires_at",
                    )
                    if field in payload
                },
            }
            attempt = self.tool_ledger.begin_effect(
                step_id=step.step_id,
                tool_call_id=step.call_id,
                idempotency_key=self._effect_key(step, input_digest),
                now=self._now(),
                metadata=metadata,
            )
            return attempt

    def tool_retry_started(
        self,
        *,
        step: Any,
        previous_attempt: int,
        payload: Mapping[str, Any],
    ) -> int:
        """Close an open/ambiguous attempt, then open the next one.

        This is the only journal path that may begin an effect while an
        earlier attempt exists.  The earlier attempt is closed as
        ``ambiguous=True`` because a crash proves only that the handler was
        released, not that it did not commit.  The caller must have a signed
        resume approval for a mutating tool; read-only retries still pass
        through this method so the attempt chain stays visible.
        """
        self._require_tool_step(step)
        self._require_turn(step.turn, previous_attempt)
        with self._lock:
            self._require_run_started()
            if payload.get("tool_side_effect") == "at_most_once":
                # The caller must reconcile the external receiver; a retry
                # would be a second application of an unknown effect.
                raise RuntimeJournalError(
                    "an at-most-once tool effect cannot be retried"
                )
            if not self._has_tool_event(step, "step.started"):
                raise RuntimeJournalError(
                    "tool retry requires the tool step's step.started event"
                )
            # Validate the caller's effect contract before touching the old
            # attempt.  A malformed key must leave the ledger exactly as it
            # was, not close an attempt on behalf of a request we reject.
            input_digest = self._resolve_effect_input_digest(step, payload)
            self._require_effect_contract(step, input_digest, payload)
            if payload.get("tool_side_effect") == "idempotent":
                recorded = self._latest_tool_payload(step, "tool.started").get(
                    "tool_side_effect"
                )
                if recorded != "idempotent":
                    # A declaration on this request is not evidence that the
                    # interrupted attempt was safe to repeat.  The previous
                    # tool.started must have positively recorded the same
                    # contract; old journals without the field are refused.
                    raise RuntimeJournalError(
                        "an idempotent retry requires the previous "
                        "tool.started to record idempotent effect semantics"
                    )
            state = self.tool_ledger.state_of(step.call_id)
            if state == "completed":
                raise RuntimeJournalError("a completed tool effect cannot be retried")
            if state == "started":
                self.tool_ledger.fail_effect(
                    tool_call_id=step.call_id,
                    attempt=previous_attempt,
                    error_class="ResumeRetry",
                    ambiguous=True,
                    now=self._now(),
                )
                # The old *attempt* is ambiguous, but the *step* stays open:
                # the approved retry executes inside the same step and will
                # close it with step.finished.  Writing step.failed here would
                # make the step terminal and the later completion invalid.
            elif state == "failed":
                failed = self._latest_tool_payload(step, "tool.failed")
                if not failed.get("ambiguous"):
                    raise RuntimeJournalError(
                        "a non-ambiguous tool failure cannot be retried"
                    )
            else:
                raise RuntimeJournalError(
                    "tool retry requires an open or ambiguous failed effect"
                )
            attempt = self.tool_ledger.begin_effect(
                step_id=step.step_id,
                tool_call_id=step.call_id,
                idempotency_key=self._effect_key(step, input_digest),
                now=self._now(),
                metadata={
                    "tool": step.tool,
                    "input_digest": input_digest,
                    **{
                        field: payload[field]
                        for field in (
                            "tool_kind",
                            "tool_is_mutating",
                            "tool_side_effect",
                            "tool_idempotency_key",
                            "tool_schema_digest",
                            "resume_approval_id",
                            "resume_approver_id",
                            "resume_approval_digest",
                            "resume_approval_expires_at",
                        )
                        if field in payload
                    },
                },
            )
            self._append(
                "resume.tool_retry_started",
                "running",
                "retrying",
                step.step_id,
                self._tool_key(step, "resume-retry", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    previous_attempt=previous_attempt,
                    input_digest=input_digest,
                    payload=payload,
                ),
            )
            return attempt

    def tool_cancelled(
        self, *, step: Any, outcome: str, payload: Mapping[str, Any]
    ) -> None:
        self._require_tool_step(step)
        if outcome not in {"denied", "not_executed"}:
            raise RuntimeJournalError(
                "tool cancellation outcome must be denied or not_executed"
            )
        with self._lock:
            self._require_run_started()
            self._append(
                "step.cancelled",
                "cancelled",
                outcome,
                step.step_id,
                self._tool_key(step, "cancelled", 1),
                self._tool_payload(step, attempt=1, payload=payload),
            )

    def tool_completed(
        self,
        *,
        step: Any,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
    ) -> None:
        self._require_tool_step(step)
        self._require_turn(step.turn, attempt)
        self._require_digest(result_digest, "result_digest")
        if not isinstance(result_is_error, bool):
            raise RuntimeJournalError("result_is_error must be a boolean")
        if not isinstance(duration_ms, int) or isinstance(duration_ms, bool) or duration_ms < 0:
            raise RuntimeJournalError("duration_ms must be a non-negative integer")
        if not isinstance(result, Mapping):
            raise RuntimeJournalError("result must be a mapping")
        with self._lock:
            self._require_run_started()
            self.tool_ledger.complete_effect(
                tool_call_id=step.call_id,
                attempt=attempt,
                result=dict(result),
                expected_result_digest=result_digest,
                now=self._now(),
            )
            self._append(
                "step.finished",
                "finished",
                "finished",
                step.step_id,
                self._tool_key(step, "finished", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    result_digest=result_digest,
                    result_is_error=result_is_error,
                    duration_ms=duration_ms,
                    payload=payload,
                ),
            )

    def _last_tool_event(self, step: Any, event_type: str) -> tuple[Any, dict[str, Any]] | None:
        """Return the last payload-included event of one type for a tool step."""
        found: tuple[Any, dict[str, Any]] | None = None
        for event in self._history():
            if event.step_id == step.step_id and event.event_type == event_type:
                found = (event, self._event_payload(event))
        return found

    def tool_step_finished(
        self,
        *,
        step: Any,
        attempt: int,
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        outcome: str = "finished",
    ) -> None:
        """Complete a tool step without re-running its handler or effect ledger.

        This is the ``finish``/``replay`` repair: the effect ledger already has
        ``tool.completed``, but the step terminal event was lost in the crash
        window.  It never writes a second ``tool.completed`` and never caches a
        result; the existing completed event remains the source of truth.
        """
        self._require_tool_step(step)
        self._require_turn(step.turn, attempt)
        self._require_digest(result_digest, "result_digest")
        if outcome not in {"finished", "replayed"}:
            raise RuntimeJournalError(
                "tool step finish outcome must be finished or replayed"
            )
        if not isinstance(result_is_error, bool):
            raise RuntimeJournalError("result_is_error must be a boolean")
        if not isinstance(duration_ms, int) or isinstance(duration_ms, bool) or duration_ms < 0:
            raise RuntimeJournalError("duration_ms must be a non-negative integer")
        with self._lock:
            self._require_run_started()
            completed = self._last_tool_event(step, "tool.completed")
            if completed is None:
                raise RuntimeJournalError(
                    "tool step cannot finish without a tool.completed event"
                )
            _, completed_payload = completed
            if completed_payload.get("attempt") != attempt:
                raise RuntimeJournalError(
                    "tool step finish attempt does not match tool.completed"
                )
            if completed_payload.get("result_digest") != result_digest:
                raise RuntimeJournalError(
                    "tool step finish digest does not match tool.completed"
                )
            self._append(
                "step.finished",
                "finished",
                outcome,
                step.step_id,
                self._tool_key(step, "finished", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    result_digest=result_digest,
                    result_is_error=result_is_error,
                    duration_ms=duration_ms,
                    replayed=outcome == "replayed",
                    payload=payload,
                ),
            )

    def tool_step_failed(
        self,
        *,
        step: Any,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None:
        """Write the missing ``step.failed`` for an already-failed tool effect."""
        self._require_tool_step(step)
        self._require_turn(step.turn, attempt)
        if not isinstance(error_class, str) or not error_class:
            raise RuntimeJournalError("error_class must be a non-empty string")
        if not isinstance(ambiguous, bool):
            raise RuntimeJournalError("ambiguous must be a boolean")
        with self._lock:
            self._require_run_started()
            failed = self._last_tool_event(step, "tool.failed")
            if failed is None:
                raise RuntimeJournalError(
                    "tool step cannot fail without a tool.failed event"
                )
            _, failed_payload = failed
            if failed_payload.get("attempt") != attempt:
                raise RuntimeJournalError(
                    "tool step failure attempt does not match tool.failed"
                )
            if bool(failed_payload.get("ambiguous")) != ambiguous:
                raise RuntimeJournalError(
                    "tool step failure ambiguity does not match tool.failed"
                )
            if failed_payload.get("error_class") != error_class:
                raise RuntimeJournalError(
                    "tool step failure class does not match tool.failed"
                )
            self._append(
                "step.failed",
                "failed",
                "unknown" if ambiguous else "failed",
                step.step_id,
                self._tool_key(step, "failed", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    error_class=error_class,
                    ambiguous=ambiguous,
                    payload=payload,
                ),
            )

    def tool_adopted(
        self,
        *,
        step: Any,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        input_digest: str | None = None,
    ) -> None:
        """Adopt a transcript-proven result and close the open attempt."""
        self._require_tool_step(step)
        self._require_turn(step.turn, attempt)
        self._require_digest(result_digest, "result_digest")
        if not isinstance(result, Mapping):
            raise RuntimeJournalError("result must be a mapping")
        if not isinstance(result_is_error, bool):
            raise RuntimeJournalError("result_is_error must be a boolean")
        if not isinstance(duration_ms, int) or isinstance(duration_ms, bool) or duration_ms < 0:
            raise RuntimeJournalError("duration_ms must be a non-negative integer")
        with self._lock:
            self._require_run_started()
            resolved_digest = self._resolve_effect_input_digest(
                step, payload, supplied=input_digest
            )
            self.tool_ledger.adopt_completed(
                step_id=step.step_id,
                tool_call_id=step.call_id,
                idempotency_key=self._effect_key(step, resolved_digest),
                attempt=attempt,
                now=self._now(),
                result=dict(result),
                expected_result_digest=result_digest,
            )
            self._append(
                "step.finished",
                "finished",
                "finished",
                step.step_id,
                self._tool_key(step, "finished", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    result_digest=result_digest,
                    result_is_error=result_is_error,
                    duration_ms=duration_ms,
                    adopted=True,
                    payload=payload,
                ),
            )

    def replay_tool_result(self, *, tool_call_id: str) -> tuple[bool, Any]:
        """Read a completed result from the effect ledger's replay cache."""
        with self._lock:
            return self.tool_ledger.replay_result(tool_call_id)

    def tool_failed(
        self,
        *,
        step: Any,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None:
        self._require_tool_step(step)
        self._require_turn(step.turn, attempt)
        if not isinstance(error_class, str) or not error_class:
            raise RuntimeJournalError("error_class must be a non-empty string")
        if not isinstance(ambiguous, bool):
            raise RuntimeJournalError("ambiguous must be a boolean")
        with self._lock:
            self._require_run_started()
            self.tool_ledger.fail_effect(
                tool_call_id=step.call_id,
                attempt=attempt,
                error_class=error_class,
                ambiguous=ambiguous,
                now=self._now(),
            )
            self._append(
                "step.failed",
                "failed",
                "unknown" if ambiguous else "failed",
                step.step_id,
                self._tool_key(step, "failed", attempt),
                self._tool_payload(
                    step,
                    attempt=attempt,
                    error_class=error_class,
                    ambiguous=ambiguous,
                    payload=payload,
                ),
            )

    def checkpoint_created(
        self,
        *,
        checkpoint_id: str,
        record_index: int,
        transcript_digest: str,
        sequence_before: int | None = None,
        payload: Mapping[str, Any],
        wait_ref: Mapping[str, Any] | None = None,
    ) -> None:
        if not isinstance(checkpoint_id, str) or not checkpoint_id:
            raise RuntimeJournalError("checkpoint_id must be a non-empty string")
        if not isinstance(record_index, int) or isinstance(record_index, bool) or record_index < 0:
            raise RuntimeJournalError("record_index must be a non-negative integer")
        if not isinstance(transcript_digest, str) or not transcript_digest:
            raise RuntimeJournalError("transcript_digest must be a non-empty string")
        with self._lock:
            self._require_run_started()
            if sequence_before is None:
                current = self.binding()
                if current is None:
                    raise RuntimeJournalError("run must be created before a checkpoint")
                sequence_before = int(current["sequence"])
            if (
                not isinstance(sequence_before, int)
                or isinstance(sequence_before, bool)
                or sequence_before < 1
            ):
                raise RuntimeJournalError("sequence_before must be a positive integer")
            body = {
                **dict(payload),
                "schema": RUNTIME_STEP_SCHEMA,
                "checkpoint_id": checkpoint_id,
                "record_index": record_index,
                "transcript_digest": transcript_digest,
                "sequence_before": sequence_before,
            }
            if wait_ref is not None:
                body["wait_ref"] = _require_wait_ref(
                    wait_ref, run_id=self.run.run_id
                )
            self._append(
                "checkpoint.created",
                "running",
                "created",
                "__run__",
                "runtime:%s:checkpoint:%d" % (self.run.run_id, record_index),
                body,
            )

    def finish_run(self, *, payload: Mapping[str, Any]) -> None:
        self._finish("run.finished", "finished", payload)

    def fail_run(self, *, payload: Mapping[str, Any]) -> None:
        self._finish("run.failed", "failed", payload)

    def cancel_run(self, *, payload: Mapping[str, Any]) -> None:
        self._finish("run.cancelled", "cancelled", payload)

    def _finish(self, event_type: str, status: str, payload: Mapping[str, Any]) -> None:
        with self._lock:
            history = self._history()
            if history and history[-1].event_type in TERMINAL_EVENT_TYPES:
                if history[-1].event_type == event_type:
                    return
                raise RuntimeJournalError("run already has a different terminal event")
            if self._closed:
                raise RuntimeJournalError("journal is closed")
            if not history:
                raise RuntimeJournalError("run must be created before it can finish")
            if history[-1].event_type == "run.created":
                self._append(
                    "run.started",
                    "running",
                    "started",
                    "__run__",
                    "runtime:%s:run:started" % self.run.run_id,
                    self._run_payload({}),
                )
            self._append(
                event_type,
                status,
                "finished" if event_type == "run.finished" else status,
                "__run__",
                "runtime:%s:%s" % (self.run.run_id, event_type.split(".", 1)[1]),
                self._run_payload(payload),
            )

    def close(self) -> None:
        """Stop heartbeating and release this owner's lease, if held."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(1.0, self.heartbeat_interval_seconds + 1))
        if self._token is not None:
            try:
                self.lease.release(self.owner_id, token=self._token)
            except ValueError:
                # A stale/fenced lease is already not ours to release.
                pass
            self._token = None

    # -- internals -----------------------------------------------------------
    def _start_heartbeat(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._heartbeat_loop,
            name=f"runtime-journal-heartbeat-{self.run.run_id}",
            daemon=True,
        )
        self._thread.start()

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self.heartbeat_interval_seconds):
            with self._lock:
                if self._closed or self._token is None:
                    return
                try:
                    self.lease.heartbeat(
                        self.owner_id,
                        token=self._token,
                        now=self._now(),
                        ttl_seconds=self.lease_ttl_seconds,
                    )
                except ValueError:
                    # Losing the lease is fatal for the writer: stop silently
                    # and let close() avoid pretending the lease is ours.
                    self._stop.set()
                    return

    def _ledger_append(
        self,
        *,
        event_type: str,
        status: str,
        step_id: str,
        idempotency_key: str,
        now: int,
        payload: Mapping[str, Any],
    ) -> None:
        """Adapt the ledger's append contract to the journal writer.

        ``now`` is supplied by the ledger for standalone stores; this writer
        owns its clock and deliberately uses that one so all events in a
        journal share the same time source.
        """
        del now
        if event_type == "tool.started":
            outcome = "started"
        elif event_type == "tool.completed":
            outcome = "finished"
        elif event_type == "tool.failed":
            outcome = str(dict(payload).get("outcome") or "failed")
        else:  # pragma: no cover - the ledger only writes tool events
            raise RuntimeJournalError(f"unsupported ledger event type: {event_type}")
        self._append(
            event_type,
            status,
            outcome,
            step_id,
            idempotency_key,
            payload,
        )

    @staticmethod
    def _short_component(value: str) -> str:
        return "sha256_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

    def _tool_key(self, step: Any, phase: str, attempt: int) -> str:
        run_id = self.run.run_id
        call_id = step.call_id
        key = (
            f"runtime:{run_id}:tool-step:{step.turn}:{step.ordinal}:"
            f"{call_id}:{phase}:attempt-{attempt}"
        )
        if len(key) <= 256:
            return key
        key = (
            f"runtime:{self._short_component(run_id)}:tool-step:{step.turn}:"
            f"{step.ordinal}:{self._short_component(call_id)}:{phase}:"
            f"attempt-{attempt}"
        )
        if len(key) > 256:  # pragma: no cover - fixed fields are small
            raise RuntimeJournalError("tool event idempotency key exceeds 256 characters")
        return key

    def _tool_payload(
        self,
        step: Any,
        *,
        attempt: int,
        payload: Mapping[str, Any],
        **fields: Any,
    ) -> dict[str, Any]:
        body = dict(payload)
        body.update(
            {
                "schema": RUNTIME_STEP_SCHEMA,
                "kind": "tool",
                "run_id": self.run.run_id,
                "session_id": self.session_id,
                "turn": step.turn,
                "ordinal": step.ordinal,
                "call_id": step.call_id,
                "call_id_raw_digest": step.call_id_raw_digest,
                "tool": step.tool,
                "attempt": attempt,
            }
        )
        body.update(fields)
        return body

    def _has_tool_event(self, step: Any, event_type: str) -> bool:
        return any(
            event.step_id == step.step_id and event.event_type == event_type
            for event in self._history()
        )

    def _latest_tool_payload(self, step: Any, event_type: str) -> dict[str, Any]:
        for event in reversed(self._history()):
            if event.step_id == step.step_id and event.event_type == event_type:
                return self._event_payload(event)
        return {}

    def _resolve_effect_input_digest(
        self,
        step: Any,
        payload: Mapping[str, Any],
        *,
        supplied: str | None = None,
    ) -> str:
        """Resolve and cross-check the digest that identifies one effect.

        The planned digest is pre-hook input; the authorized and effect
        digests are post-hook input.  A permission hook may legitimately
        rewrite arguments between planning and authorization, so the effect
        key must bind to the authorized/effect digest, never silently fall
        back to the pre-hook one.  When more than one post-hook record exists
        they must agree, otherwise the journal is internally inconsistent.
        """
        raw_supplied = supplied if supplied is not None else payload.get("input_digest")
        supplied_digest = (
            self._require_digest(raw_supplied, "input_digest")
            if raw_supplied is not None
            else None
        )
        authorized_raw = self._latest_tool_payload(step, "step.started").get(
            "input_digest"
        )
        authorized_digest = (
            self._require_digest(authorized_raw, "step.started input_digest")
            if authorized_raw is not None
            else None
        )
        recorded_raw = self._latest_tool_payload(step, "tool.started").get(
            "input_digest"
        )
        recorded_digest = (
            self._require_digest(recorded_raw, "tool.started input_digest")
            if recorded_raw is not None
            else None
        )
        if (
            authorized_digest is not None
            and recorded_digest is not None
            and authorized_digest != recorded_digest
        ):
            raise RuntimeJournalError(
                "authorized and recorded effect input digests disagree"
            )
        if (
            supplied_digest is not None
            and recorded_digest is not None
            and supplied_digest != recorded_digest
        ):
            raise RuntimeJournalError(
                "supplied input digest does not match the recorded effect"
            )
        if (
            supplied_digest is not None
            and authorized_digest is not None
            and supplied_digest != authorized_digest
        ):
            raise RuntimeJournalError(
                "supplied input digest does not match the authorization"
            )
        resolved = supplied_digest or recorded_digest or authorized_digest
        if resolved is None:
            raise RuntimeJournalError(
                "tool effect has no recorded input digest; refusing an unbound idempotency key"
            )
        return resolved

    def _effect_key(self, step: Any, input_digest: str) -> str:
        """Derive a stable, content-bound idempotency key.

        The key is owned by the runtime, not the model: it binds the run, the
        durable step identity, and the post-hook input digest.  Re-issuing the
        same step with the same payload reuses the key; changing the payload
        produces a different key and cannot silently deduplicate against the
        old operation.  The ledger's own event keys remain
        ``tool:<call_id>:attempt-<n>:<phase>`` for backward-compatible replay.
        """
        material = (
            f"{self.run.run_id}\n{step.step_id}\n{input_digest}".encode("utf-8")
        )
        return "tool:" + hashlib.sha256(material).hexdigest()

    def _require_effect_contract(
        self,
        step: Any,
        input_digest: str,
        payload: Mapping[str, Any],
    ) -> None:
        """Reject a payload whose effect contract contradicts the journal.

        The ledger owns the effect key; a caller-supplied key is audit data
        that must equal it.  A disagreement means the runtime and the journal
        would deduplicate different operations under one step.
        """
        declared = payload.get("tool_side_effect")
        if declared is not None and declared not in {
            "read_only",
            "idempotent",
            "at_most_once",
        }:
            raise RuntimeJournalError(
                "tool_side_effect is not a recognized effect semantic"
            )
        key = payload.get("tool_idempotency_key")
        if key is not None and key != self._effect_key(step, input_digest):
            raise RuntimeJournalError(
                "tool_idempotency_key does not match the journal's "
                "content-bound effect key"
            )

    @staticmethod
    def _require_tool_step(step: Any) -> None:
        required = (
            "turn",
            "ordinal",
            "call_id",
            "tool",
            "step_id",
            "call_id_raw_digest",
        )
        if any(not hasattr(step, field) for field in required):
            raise RuntimeJournalError("tool step identity is incomplete")
        RuntimeJournal._require_turn(step.turn, 1)
        if not isinstance(step.ordinal, int) or isinstance(step.ordinal, bool) or step.ordinal < 0:
            raise RuntimeJournalError("tool ordinal must be a non-negative integer")
        if not isinstance(step.call_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,128}", step.call_id
        ):
            raise RuntimeJournalError("tool call id is not ledger-compatible")
        if not isinstance(step.step_id, str) or not step.step_id.startswith("tool:"):
            raise RuntimeJournalError("tool step id must start with 'tool:'")
        if len(step.step_id) > 128:
            raise RuntimeJournalError("tool step id exceeds 128 characters")
        if step.step_id != f"tool:{step.turn}:{step.ordinal}:{step.call_id}":
            raise RuntimeJournalError(
                "tool step id does not match its turn/ordinal/call id"
            )
        if not isinstance(step.tool, str) or not step.tool:
            raise RuntimeJournalError("tool name must be a non-empty string")
        if not isinstance(step.call_id_raw_digest, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", step.call_id_raw_digest
        ):
            raise RuntimeJournalError("tool call id digest is invalid")

    @staticmethod
    def _require_digest(value: Any, field: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
            raise RuntimeJournalError(f"{field} must be a lowercase sha256 digest")
        return value

    def _run_payload(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return {
            **dict(payload),
            "schema": RUNTIME_JOURNAL_SCHEMA,
            "run_id": self.run.run_id,
            "session_id": self.session_id,
        }

    def _require_run_started(self) -> None:
        history = self._history()
        if not any(event.event_type == "run.started" for event in history):
            raise RuntimeJournalError(
                "turn and checkpoint events require run.started first"
            )

    def _turn_payload(
        self, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        return {
            **dict(payload),
            "schema": RUNTIME_STEP_SCHEMA,
            "kind": "turn",
            "run_id": self.run.run_id,
            "session_id": self.session_id,
            "turn": turn,
            "attempt": attempt,
        }

    def _turn_key(self, turn: int, attempt: int, phase: str) -> str:
        return "runtime:%s:turn:%d:%s:attempt-%d" % (
            self.run.run_id,
            turn,
            phase,
            attempt,
        )

    @staticmethod
    def _require_turn(turn: int, attempt: int) -> None:
        if not isinstance(turn, int) or isinstance(turn, bool) or turn < 1:
            raise RuntimeJournalError("turn must be a positive integer")
        if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
            raise RuntimeJournalError("attempt must be a positive integer")

    def _append(
        self,
        event_type: str,
        status: str,
        outcome: str,
        step_id: str,
        idempotency_key: str,
        payload: Mapping[str, Any],
    ) -> EventContract:
        body = {"outcome": outcome, **dict(payload)}
        raw = _canonical_json(body)
        payload_digest = _digest(body)
        history = self._history()
        for existing in history:
            if existing.idempotency_key == idempotency_key:
                if existing.payload_digest != payload_digest:
                    raise RuntimeJournalError(
                        "journal idempotency key conflicts with an existing event"
                    )
                return existing
        if history and history[-1].event_type in TERMINAL_EVENT_TYPES:
            raise RuntimeJournalError("cannot append after the run's terminal event")
        if self._token is None:
            raise RuntimeJournalError("journal lease is not held")
        try:
            self.lease.check_token(self.owner_id, token=self._token)
        except ValueError as error:
            raise RuntimeJournalError(f"journal lease was fenced: {error}") from error
        blob_ref = self.store.blob_store.put(raw)
        sequence = len(history) + 1
        event = EventContract.from_dict(
            {
                "schema_version": EVENT_SCHEMA_VERSION,
                "event_id": f"event-{sequence:06d}",
                "task_id": self.run.task_id,
                "thread_id": self.run.thread_id,
                "run_id": self.run.run_id,
                "step_id": step_id,
                "sequence": sequence,
                "event_type": event_type,
                "status": status,
                "occurred_at": self._now(),
                "idempotency_key": idempotency_key,
                "trace_id": self.run.trace_id,
                "payload_digest": payload_digest,
                "blob_ref": blob_ref,
            }
        )
        try:
            return self.store.append_event(event)
        except ValueError as error:
            raise RuntimeJournalError(f"cannot append journal event: {error}") from error


__all__ = [
    "RUNTIME_JOURNAL_SCHEMA",
    "RUNTIME_STEP_SCHEMA",
    "RuntimeJournal",
    "RuntimeJournalError",
]
