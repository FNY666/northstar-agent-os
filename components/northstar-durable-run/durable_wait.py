"""Durable waiting primitives for agent runs.

An agent often has to stop without holding a worker: waiting for an approval
webhook, a human reply, a child run, or a wall-clock deadline.  A sleep loop is
not durable: after a crash there is no record that the run was waiting, no way
to tell a duplicate signal from a new one, and no way to distinguish "nobody
answered" from "the answer was lost".

This module keeps that state in an append-only JSONL ledger.  It deliberately
does not own a scheduler or a process; it answers three questions and leaves
the caller free to release its worker:

* what is this run/step waiting for?
* has the wait been resolved, and by what?
* if it is a timer, when should the caller look again?

The ledger is single-host and local, like the rest of ``northstar-durable-run``.
It is not a distributed queue, does not provide exactly-once delivery, and does
not decide policy.  A signal is evidence that something happened; whether the
run may continue is still the caller's decision.

Storage is deliberately fail-closed.  The final ledger directory is private and
owned by the current user; the ledger and permanent lock are private regular
files opened relative to a pinned directory descriptor with ``O_NOFOLLOW``.
A corrupt, truncated, over-budget, or semantically impossible JSONL history is
not repaired or ignored: callers receive :class:`WaitError` and must recover
from an independently retained copy.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

try:  # POSIX-only durable writer; unsupported hosts fail closed below.
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = "northstar.durable-wait.v1"
WAIT_REF_SCHEMA = "northstar.durable-wait-ref.v1"
HEAD_SCHEMA_VERSION = "northstar.durable-wait-head.v1"
CONTINUATION_SCHEMA_VERSION = "northstar.durable-wait-continuation.v2"
_CONTINUATION_SCHEMA_V1 = "northstar.durable-wait-continuation.v1"
_LEDGER_FILE = "waits.jsonl"
_LOCK_FILE = ".waits.lock"
_HEAD_FILE = "waits.head"
_CONTINUED_FILE = "waits.continued"
_CONTINUATION_FILE = "continuation.json"
_LOCK_TOKEN_SIZE = 33
_LOCK_TOKEN_RE = re.compile(r"[0-9a-f]{32}\n")

MAX_ID_CHARS = 256
MAX_SIGNAL_CHARS = 512
MAX_PAYLOAD_BYTES = 4096
MAX_REASON_CHARS = 2000
# A wait ledger is a local control plane record, not a transcript.  A later
# continue-as-new/compaction slice must roll before either ceiling is reached.
MAX_RECORDS = 10_000
MAX_LEDGER_BYTES = 64 * 1024 * 1024
MAX_HEAD_BYTES = 4096
MAX_CONTINUATION_BYTES = 8192
MAX_CARRIED_WAITS = 64
DEFAULT_LOCK_TIMEOUT_SECONDS = 5.0
# Temporal warns at 20% of its event-history ceiling and limits an execution
# at 51,200 events / 50 MB.  Northstar keeps smaller local ceilings, but the
# same two-stage signal: warn early, then suggest continue-as-new before the
# writer itself starts rejecting appends.
BUDGET_WARNING_RATIO = 0.20
BUDGET_CONTINUE_AS_NEW_RATIO = 0.80

_ID_RE = re.compile(r"^[^\s/\\\x00-\x1f\x7f]+$")
_SIGNAL_RE = re.compile(r"^[^\x00-\x1f\x7f]+$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

WAIT_WAITING = "waiting"
WAIT_SIGNALLED = "signalled"
WAIT_TIMED_OUT = "timed_out"
WAIT_CANCELLED = "cancelled"
TERMINAL_STATUSES = frozenset({WAIT_SIGNALLED, WAIT_TIMED_OUT, WAIT_CANCELLED})

_KINDS = frozenset({"signal", "timer"})
_ALLOWED_TRANSITIONS = frozenset(
    {
        (WAIT_WAITING, WAIT_SIGNALLED),
        (WAIT_WAITING, WAIT_TIMED_OUT),
        (WAIT_WAITING, WAIT_CANCELLED),
    }
)


class WaitError(ValueError):
    """A wait record or ledger violates its schema or storage boundary."""


class WaitCommitUncertain(WaitError):
    """An append may have reached durable storage, but did not fully commit.

    A caller must reopen and reconcile the wait before trying an external
    action again.  Retrying a create/signal/cancel blindly could otherwise
    produce a conflicting durable history after a write or sync error.
    """


class WaitConflict(WaitError):
    """The caller asked to create or resolve a conflicting wait."""


class WaitNotFound(WaitError):
    """No wait exists for the requested run/step."""


class WaitMismatch(WaitError):
    """The signal name or kind does not match the active wait."""


class WaitUncommittedHistory(WaitError):
    """Non-empty ledger bytes exist without a head that commits them.

    This is the ambiguous crash window after the first append: either the
    ledger write survived and the head write did not, or a previously valid
    head was removed.  The ledger refuses to guess.  A caller that knows the
    first append failed may explicitly allow a reset; otherwise the history
    must be recovered from an independently retained copy.
    """


class WaitLedgerContinued(WaitError):
    """The source ledger was closed by an explicit continue-as-new rollover."""

    def __init__(self, message: str, *, destination: str | None = None) -> None:
        super().__init__(message)
        self.destination = destination


class _PartialWriteError(OSError):
    """Internal write failure that preserves the byte count already handed off."""

    def __init__(self, written: int) -> None:
        super().__init__("os.write failed while appending a durable wait record")
        self.written = written


def _require_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise WaitError(f"{field} must be a non-empty string")
    if len(value) > MAX_ID_CHARS:
        raise WaitError(f"{field} is longer than {MAX_ID_CHARS} characters")
    if not _ID_RE.fullmatch(value):
        raise WaitError(f"{field} contains a forbidden character")
    return value


def _require_signal(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise WaitError("signal_name must be a non-empty string")
    if len(value) > MAX_SIGNAL_CHARS:
        raise WaitError(f"signal_name is longer than {MAX_SIGNAL_CHARS} characters")
    if not _SIGNAL_RE.fullmatch(value):
        raise WaitError("signal_name contains a control character")
    return value


def _require_time(value: Any, field: str) -> int:
    if type(value) is not int or value < 0:
        raise WaitError(f"{field} must be a non-negative integer")
    return value


def _require_positive(value: Any, field: str) -> int:
    if type(value) is not int or value <= 0:
        raise WaitError(f"{field} must be a positive integer")
    return value


def _optional_time(value: Any, field: str) -> int | None:
    if value is None:
        return None
    return _require_time(value, field)


def _require_reason(value: Any) -> str:
    if not isinstance(value, str) or len(value) > MAX_REASON_CHARS:
        raise WaitError("reason is invalid")
    if any(
        ord(character) < 0x20 and character not in "\n\t"
        for character in value
    ):
        raise WaitError("reason contains a control character")
    return value


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise WaitError("payload must be strict JSON serializable") from error


def _strict_json_loads(raw: str) -> Any:
    """Decode strict JSON without silently accepting duplicate keys or NaN."""

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-standard JSON constant {value}")

    try:
        return json.loads(
            raw,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise WaitError("wait ledger record is not strict JSON") from error


def _payload(value: Mapping[str, Any] | None) -> tuple[dict[str, Any], str]:
    if value is None:
        candidate: dict[str, Any] = {}
    elif isinstance(value, Mapping):
        candidate = dict(value)
    else:
        raise WaitError("payload must be an object")
    encoded = _canonical_json(candidate)
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise WaitError(f"payload is larger than {MAX_PAYLOAD_BYTES} bytes")
    # Normalize nested tuples/mappings and make a detached JSON-compatible copy
    # before retaining it in a record or exposing it to a caller.
    normalized = _strict_json_loads(encoded.decode("utf-8"))
    if not isinstance(normalized, dict):  # defensive; candidate is an object
        raise WaitError("payload must be an object")
    return normalized, "sha256:" + hashlib.sha256(encoded).hexdigest()


def _wait_id(
    run_id: str,
    step_id: str,
    kind: str,
    signal_name: str | None,
    deadline_at: int | None,
    generation: int = 0,
) -> str:
    material = "\x00".join(
        (
            run_id,
            step_id,
            kind,
            signal_name or "",
            "" if deadline_at is None else str(deadline_at),
        )
    )
    # Generation 0 keeps the original identity bytes so every wait written
    # before this field existed remains byte-compatible.  A later round adds
    # an explicit suffix instead of overloading signal_name or deadline.
    if generation:
        material += f"\x00generation:{generation}"
    material = material.encode("utf-8")
    return "sha256:" + hashlib.sha256(material).hexdigest()


MAX_GENERATION = 2**31 - 1


def _require_generation(value: Any) -> int:
    if type(value) is not int or value < 0 or value > MAX_GENERATION:
        raise WaitError(
            f"generation must be an integer between 0 and {MAX_GENERATION}"
        )
    return value


@dataclass(frozen=True)
class WaitRecord:
    """One immutable ledger entry, not the derived wait state."""

    wait_id: str
    run_id: str
    step_id: str
    kind: str
    signal_name: str | None
    created_at: int
    deadline_at: int | None
    status: str
    resolved_at: int | None
    payload: dict[str, Any]
    payload_digest: str
    reason: str
    # ``create`` is the ordinary waiter path.  ``signal_with_start`` marks a
    # wait that an early signal created before its waiter arrived; keeping the
    # source lets create_wait reject a waiter with a different deadline
    # instead of silently starting a second, unsignalled wait.
    source: str = "create"
    # A generation distinguishes repeated waits for the same run/step/signal
    # (for example approval round 2 after round 1 was signalled).  Zero is
    # omitted from serialization and from the wait identity for compatibility
    # with records written before this field existed.
    generation: int = 0

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    def to_dict(self) -> dict[str, Any]:
        result = {
            "schema_version": SCHEMA_VERSION,
            "wait_id": self.wait_id,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "kind": self.kind,
            "signal_name": self.signal_name,
            "created_at": self.created_at,
            "deadline_at": self.deadline_at,
            "status": self.status,
            "resolved_at": self.resolved_at,
            "payload": self.payload,
            "payload_digest": self.payload_digest,
            "reason": self.reason,
        }
        if self.source != "create":
            result["source"] = self.source
        if self.generation:
            result["generation"] = self.generation
        return result

    @classmethod
    def from_dict(cls, value: Any) -> "WaitRecord":
        if not isinstance(value, dict):
            raise WaitError("wait record must be an object")
        expected = {
            "schema_version",
            "wait_id",
            "run_id",
            "step_id",
            "kind",
            "signal_name",
            "created_at",
            "deadline_at",
            "status",
            "resolved_at",
            "payload",
            "payload_digest",
            "reason",
        }
        if set(value) - {"source", "generation"} != expected or expected - set(value):
            raise WaitError("wait record has unknown or missing fields")
        if value["schema_version"] != SCHEMA_VERSION:
            raise WaitError("wait record schema_version is unsupported")
        wait_id = value["wait_id"]
        if not isinstance(wait_id, str) or not _DIGEST_RE.fullmatch(wait_id):
            raise WaitError("wait_id must be a lowercase sha256 digest")
        run_id = _require_id(value["run_id"], "run_id")
        step_id = _require_id(value["step_id"], "step_id")
        kind = value["kind"]
        if kind not in _KINDS:
            raise WaitError("kind must be 'signal' or 'timer'")
        raw_signal = value["signal_name"]
        if kind == "signal":
            signal_name = _require_signal(raw_signal)
        else:
            if raw_signal is not None:
                raise WaitError("a timer wait cannot carry signal_name")
            signal_name = None
        created_at = _require_time(value["created_at"], "created_at")
        deadline_at = _optional_time(value["deadline_at"], "deadline_at")
        if deadline_at is not None and deadline_at <= created_at:
            raise WaitError("deadline_at must be later than created_at")
        if kind == "timer" and deadline_at is None:
            raise WaitError("a timer wait requires deadline_at")
        status = value["status"]
        if status not in {WAIT_WAITING, *TERMINAL_STATUSES}:
            raise WaitError("status is invalid")
        resolved_at = _optional_time(value["resolved_at"], "resolved_at")
        if status == WAIT_WAITING and resolved_at is not None:
            raise WaitError("a waiting record cannot have resolved_at")
        if status in TERMINAL_STATUSES and resolved_at is None:
            raise WaitError("a terminal record must have resolved_at")
        if resolved_at is not None and resolved_at < created_at:
            raise WaitError("resolved_at must not precede created_at")
        body, digest = _payload(value["payload"])
        if value["payload_digest"] != digest:
            raise WaitError("payload_digest does not match payload")
        reason = _require_reason(value["reason"])
        source = value.get("source", "create")
        if source not in {"create", "signal_with_start"}:
            raise WaitError("source is invalid")
        generation = _require_generation(value.get("generation", 0))
        if wait_id != _wait_id(
            run_id, step_id, kind, signal_name, deadline_at, generation
        ):
            raise WaitError("wait_id does not match its record")

        # These constraints make timeout precedence and the state machine
        # reconstructible after a crash.  They reject a hand-edited history
        # which claims a signal won after its deadline, or a timer was signalled.
        if status == WAIT_SIGNALLED:
            if kind != "signal":
                raise WaitError("only a signal wait can be signalled")
            if deadline_at is not None and resolved_at is not None and resolved_at >= deadline_at:
                raise WaitError("a signal cannot resolve at or after its deadline")
        if status == WAIT_TIMED_OUT:
            if deadline_at is None:
                raise WaitError("a timed out wait requires deadline_at")
            if resolved_at is not None and resolved_at < deadline_at:
                raise WaitError("timed_out cannot precede deadline_at")
            if body:
                raise WaitError("a timed out wait cannot carry payload")
        if status == WAIT_CANCELLED:
            if deadline_at is not None and resolved_at is not None and resolved_at >= deadline_at:
                raise WaitError("a cancelled wait cannot supersede its deadline")
            if body:
                raise WaitError("a cancelled wait cannot carry payload")
        return cls(
            wait_id=wait_id,
            run_id=run_id,
            step_id=step_id,
            kind=kind,
            signal_name=signal_name,
            created_at=created_at,
            deadline_at=deadline_at,
            status=status,
            resolved_at=resolved_at,
            payload=body,
            payload_digest=digest,
            reason=reason,
            source=source,
            generation=generation,
        )


@dataclass(frozen=True)
class WaitDecision:
    """The caller's next move: continue, or release the worker and look later."""

    status: str
    wait_id: str
    run_id: str
    step_id: str
    kind: str
    signal_name: str | None
    generation: int
    created_at: int
    deadline_at: int | None
    resolved_at: int | None
    payload: dict[str, Any]
    reason: str

    @property
    def resolved(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @property
    def signalled(self) -> bool:
        return self.status == WAIT_SIGNALLED


def _deadline_digest(
    wait_id: str, generation: int, deadline_at: int | None
) -> str:
    """Bind a deadline to the exact wait identity without exposing a clock.

    ``wait_id`` already includes the deadline, so this digest is redundant for
    identity derivation.  It exists so a journal or checkpoint can carry a
    compact value that is cheap to compare and cannot be changed to another
    deadline while keeping the same wait id.
    """
    return "sha256:" + hashlib.sha256(
        _canonical_json(
            {
                "wait_id": wait_id,
                "generation": generation,
                "deadline_at": deadline_at,
            }
        )
    ).hexdigest()


@dataclass(frozen=True)
class WaitRef:
    """A journal-facing, immutable reference to one durable wait.

    The reference is deliberately smaller than a :class:`WaitDecision`: it
    names the wait and binds its identity to a runtime turn/attempt, but it
    does not copy the mutable status or payload.  Recovery must still call
    :meth:`WaitLedger.reconcile` and compare the returned decision; a journal
    reference is evidence of which wait was intended, never permission to
    execute.

    ``deadline_digest`` and ``ref_digest`` make accidental or hand-edited
    mismatches fail closed.  ``ref_digest`` covers the complete reference
    body, including ``deadline_digest``.
    """

    run_id: str
    step_id: str
    wait_id: str
    generation: int
    kind: str
    signal_name: str | None
    deadline_at: int | None
    deadline_digest: str
    turn: int
    attempt: int
    schema: str = WAIT_REF_SCHEMA

    def _body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "wait_id": self.wait_id,
            "generation": self.generation,
            "kind": self.kind,
            "signal_name": self.signal_name,
            "deadline_at": self.deadline_at,
            "deadline_digest": self.deadline_digest,
            "turn": self.turn,
            "attempt": self.attempt,
        }

    @property
    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(
            _canonical_json(self._body())
        ).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        result = self._body()
        result["ref_digest"] = self.digest
        return result

    @classmethod
    def from_decision(
        cls, decision: WaitDecision, *, turn: int, attempt: int
    ) -> "WaitRef":
        if not isinstance(decision, WaitDecision):
            raise WaitError("decision must be a WaitDecision")
        turn = _require_positive(turn, "turn")
        attempt = _require_positive(attempt, "attempt")
        return cls(
            run_id=decision.run_id,
            step_id=decision.step_id,
            wait_id=decision.wait_id,
            generation=decision.generation,
            kind=decision.kind,
            signal_name=decision.signal_name,
            deadline_at=decision.deadline_at,
            deadline_digest=_deadline_digest(
                decision.wait_id, decision.generation, decision.deadline_at
            ),
            turn=turn,
            attempt=attempt,
        )

    @classmethod
    def from_dict(
        cls,
        value: Any,
        *,
        expected_run_id: str | None = None,
        expected_turn: int | None = None,
        expected_attempt: int | None = None,
    ) -> "WaitRef":
        if not isinstance(value, dict):
            raise WaitError("wait reference must be an object")
        expected = {
            "schema",
            "run_id",
            "step_id",
            "wait_id",
            "generation",
            "kind",
            "signal_name",
            "deadline_at",
            "deadline_digest",
            "turn",
            "attempt",
            "ref_digest",
        }
        if set(value) != expected:
            raise WaitError("wait reference has unknown or missing fields")
        if value["schema"] != WAIT_REF_SCHEMA:
            raise WaitError("wait reference schema is unsupported")
        run_id = _require_id(value["run_id"], "run_id")
        step_id = _require_id(value["step_id"], "step_id")
        wait_id = value["wait_id"]
        if not isinstance(wait_id, str) or not _DIGEST_RE.fullmatch(wait_id):
            raise WaitError("wait_id must be a lowercase sha256 digest")
        generation = _require_generation(value["generation"])
        kind = value["kind"]
        if kind not in _KINDS:
            raise WaitError("kind must be 'signal' or 'timer'")
        raw_signal = value["signal_name"]
        if kind == "signal":
            signal_name = _require_signal(raw_signal)
        else:
            if raw_signal is not None:
                raise WaitError("a timer wait cannot carry signal_name")
            signal_name = None
        deadline_at = _optional_time(value["deadline_at"], "deadline_at")
        if kind == "timer" and deadline_at is None:
            raise WaitError("a timer wait requires deadline_at")
        if wait_id != _wait_id(
            run_id, step_id, kind, signal_name, deadline_at, generation
        ):
            raise WaitError("wait_id does not match its reference identity")
        deadline_digest = value["deadline_digest"]
        if deadline_digest != _deadline_digest(wait_id, generation, deadline_at):
            raise WaitError("deadline_digest does not match the referenced wait")
        turn = _require_positive(value["turn"], "turn")
        attempt = _require_positive(value["attempt"], "attempt")
        ref = cls(
            run_id=run_id,
            step_id=step_id,
            wait_id=wait_id,
            generation=generation,
            kind=kind,
            signal_name=signal_name,
            deadline_at=deadline_at,
            deadline_digest=deadline_digest,
            turn=turn,
            attempt=attempt,
        )
        supplied = value["ref_digest"]
        if not isinstance(supplied, str) or not _DIGEST_RE.fullmatch(supplied):
            raise WaitError("ref_digest must be a lowercase sha256 digest")
        if supplied != ref.digest:
            raise WaitError("ref_digest does not match the wait reference")
        if expected_run_id is not None and run_id != expected_run_id:
            raise WaitError("wait reference belongs to a different run")
        if expected_turn is not None and turn != expected_turn:
            raise WaitError("wait reference belongs to a different turn")
        if expected_attempt is not None and attempt != expected_attempt:
            raise WaitError("wait reference belongs to a different attempt")
        return ref

    def matches(self, decision: WaitDecision) -> bool:
        """Return whether a reconciled decision is the wait this ref names."""
        return (
            decision.run_id == self.run_id
            and decision.step_id == self.step_id
            and decision.wait_id == self.wait_id
            and decision.generation == self.generation
            and decision.kind == self.kind
            and decision.signal_name == self.signal_name
            and decision.deadline_at == self.deadline_at
        )


@dataclass(frozen=True)
class WaitRecovery:
    """What an explicit :meth:`WaitLedger.recover` changed, if anything.

    ``action`` is one of ``empty`` (nothing was written yet), ``unchanged``
    (the ledger already matched its head), ``removed_empty_ledger`` (an empty
    file left by a failed first append was removed), ``truncated_uncommitted``
    (bytes beyond the committed head were discarded), or ``reset_uncommitted``
    (an explicitly allowed reset of a non-empty ledger without a head).
    """

    action: str
    ledger_bytes: int
    record_count: int
    discarded_bytes: int
    ledger_digest: str | None


@dataclass(frozen=True)
class WaitLedgerHealth:
    """Read-only diagnosis of the committed boundary.

    ``state`` is ``empty`` (no ledger file or an empty uncommitted file),
    ``ok`` (the ledger matches its head exactly), ``uncommitted_tail`` (a
    committed head exists and bytes beyond it were never committed), or
    ``uncommitted_history`` (non-empty bytes exist without a head, so their
    meaning cannot be proven).  Corrupt or mismatched heads raise
    :class:`WaitError` instead of being classified.

    This is a supervisor hint, not a repair.  It never appends, truncates,
    removes, or publishes a head.  It may create the private directory and
    lock when they are missing, like :meth:`WaitLedger.list_active`.  A
    caller must not treat ``needs_recovery`` as permission to reset an
    unheaded history; that still requires independent evidence and an
    explicit ``recover(allow_uncommitted_reset=True)``.
    """

    state: str
    ledger_bytes: int
    committed_bytes: int
    committed_records: int
    active_waits: int
    uncommitted_bytes: int
    head_present: bool
    ledger_digest: str | None

    @property
    def needs_recovery(self) -> bool:
        return self.state in {"uncommitted_tail", "uncommitted_history"}


@dataclass(frozen=True)
class WaitBudget:
    """Read-only history budget for a wait ledger.

    The writer enforces hard ceilings of ``MAX_RECORDS`` and
    ``MAX_LEDGER_BYTES``.  This report adds the two softer thresholds a host
    needs before a continue-as-new rollover: ``warning`` at 20% of either
    ceiling and ``continue_as_new_suggested`` at 80%.  It never appends,
    truncates or repairs; ``state`` and ``needs_recovery`` come from
    :meth:`WaitLedger.health`.

    ``committed_records`` and ``committed_bytes`` describe the exact head
    boundary.  Uncommitted tail bytes are reported separately and do not make
    a continuation safe; recover them explicitly first.  ``continued_to`` is
    set after a successful rollover, and a continued ledger never suggests
    another rollover.
    """

    state: str
    committed_records: int
    record_limit: int
    records_remaining: int
    record_utilization: float
    committed_bytes: int
    byte_limit: int
    bytes_remaining: int
    byte_utilization: float
    active_waits: int
    uncommitted_bytes: int
    head_digest: str | None
    continued_to: str | None = None

    @property
    def warning(self) -> bool:
        return (
            self.record_utilization >= BUDGET_WARNING_RATIO
            or self.byte_utilization >= BUDGET_WARNING_RATIO
        )

    @property
    def continue_as_new_suggested(self) -> bool:
        if self.state != "ok" or self.continued_to is not None:
            return False
        return (
            self.record_utilization >= BUDGET_CONTINUE_AS_NEW_RATIO
            or self.byte_utilization >= BUDGET_CONTINUE_AS_NEW_RATIO
        )

    @property
    def at_limit(self) -> bool:
        return self.records_remaining <= 0 or self.bytes_remaining <= 0

    @property
    def needs_recovery(self) -> bool:
        return self.state in {"uncommitted_tail", "uncommitted_history"}


@dataclass(frozen=True)
class WaitContinuation:
    """The committed hand-off from one wait ledger to a fresh destination."""

    destination: str
    source_head_digest: str
    source_records: int
    source_bytes: int
    created_at: int
    reason: str
    manifest_digest: str
    carried_wait_ids: tuple[str, ...] = ()
    destination_head_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CONTINUATION_SCHEMA_VERSION,
            "destination": self.destination,
            "source_head_digest": self.source_head_digest,
            "source_records": self.source_records,
            "source_bytes": self.source_bytes,
            "created_at": self.created_at,
            "reason": self.reason,
            "manifest_digest": self.manifest_digest,
            "carried_wait_ids": list(self.carried_wait_ids),
            "destination_head_digest": self.destination_head_digest,
        }


def _decision(record: WaitRecord) -> WaitDecision:
    return WaitDecision(
        status=record.status,
        wait_id=record.wait_id,
        run_id=record.run_id,
        step_id=record.step_id,
        kind=record.kind,
        signal_name=record.signal_name,
        generation=record.generation,
        created_at=record.created_at,
        deadline_at=record.deadline_at,
        resolved_at=record.resolved_at,
        payload=dict(record.payload),
        reason=record.reason,
    )


class WaitLedger:
    """Append-only wait records under one private, local directory.

    The storage boundary requires a POSIX-like filesystem with ``O_NOFOLLOW``
    and directory file descriptors, plus ``fcntl.flock``.  The writer rejects
    a host missing any of these primitives rather than silently weakening a
    durable cross-process serialization guarantee.
    """

    def __init__(
        self,
        directory: str | os.PathLike[str],
        *,
        lock_timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
    ) -> None:
        raw_directory = os.fsdecode(os.fspath(directory))
        if isinstance(lock_timeout_seconds, bool) or not isinstance(
            lock_timeout_seconds, (int, float)
        ):
            raise WaitError("lock_timeout_seconds must be a finite positive number")
        timeout = float(lock_timeout_seconds)
        if not math.isfinite(timeout) or timeout <= 0:
            raise WaitError("lock_timeout_seconds must be a finite positive number")
        self.directory = Path(os.path.abspath(os.path.expanduser(raw_directory)))
        self.path = self.directory / _LEDGER_FILE
        self.lock_timeout_seconds = timeout
        self._thread_lock = threading.RLock()
        # A path is not an identity.  Once this instance has pinned the ledger
        # directory and its permanent lock, every later operation must see the
        # same inodes.  A rename/replacement between operations then fails
        # closed instead of silently reading or writing a fresh empty ledger.
        self._directory_identity: tuple[int, int] | None = None
        self._lock_token: str | None = None

    @property
    def cross_process_serialized(self) -> bool:
        """Whether this host exposes every primitive required by ledger writes."""
        return self._secure_storage_supported()

    # -- safe storage ----------------------------------------------------

    @staticmethod
    def _secure_storage_supported() -> bool:
        return (
            fcntl is not None
            and hasattr(fcntl, "flock")
            and hasattr(fcntl, "fcntl")
            and bool(getattr(os, "O_DIRECTORY", 0))
            and bool(getattr(os, "O_NOFOLLOW", 0))
            and all(
                call in os.supports_dir_fd
                for call in (os.open, os.mkdir, os.stat, os.rename, os.unlink)
            )
        )

    @classmethod
    def _require_secure_storage_support(cls) -> None:
        if not cls._secure_storage_supported():
            raise WaitError(
                "durable wait ledger requires POSIX directory descriptors, "
                "O_NOFOLLOW, O_DIRECTORY, and flock"
            )

    @classmethod
    def _directory_flags(cls) -> int:
        cls._require_secure_storage_support()
        return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

    @staticmethod
    def _private_regular(info: os.stat_result, label: str) -> None:
        if not stat.S_ISREG(info.st_mode):
            raise WaitError(f"{label} is not a regular file")
        if info.st_nlink != 1:
            raise WaitError(f"{label} must be a single-link regular file")
        if info.st_uid != os.geteuid():
            raise WaitError(f"{label} must be owned by the current user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            raise WaitError(f"{label} permissions must be 0600")

    def _check_directory_path(self) -> None:
        """Give precise errors for a stable final component before fd pinning."""
        try:
            info = self.directory.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            raise WaitError("wait ledger directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise WaitError("wait ledger directory is not a directory")
        if info.st_uid != os.geteuid():
            raise WaitError("wait ledger directory must be owned by the current user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise WaitError("wait ledger directory permissions must be 0700")

    @staticmethod
    def _validate_ancestor(info: os.stat_result, label: str) -> None:
        """Reject a parent entry another user could rename the ledger out of.

        The final directory is private and current-user owned, but its name is
        only as strong as its parent.  A group- or world-writable parent
        without the sticky bit lets another user rename the whole ledger
        directory and leave a fresh empty one behind.  Sticky shared
        directories such as ``/tmp`` are allowed: only the entry owner (or the
        directory owner) can rename an entry there.
        """
        if not stat.S_ISDIR(info.st_mode):
            raise WaitError(f"{label} is not a directory")
        if info.st_uid not in (0, os.geteuid()):
            raise WaitError(f"{label} must be owned by root or the current user")
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o022 and not mode & stat.S_ISVTX:
            raise WaitError(f"{label} is writable by other users")

    def _open_directory(self) -> int:
        """Pin the directory by descriptor, creating only missing components.

        Opening every component below ``/`` with ``O_NOFOLLOW`` avoids relying
        on a path check followed by a later name-based open.  Existing ancestor
        directories may legitimately be shared (for example sticky ``/tmp``),
        but every one of them must be owned by root or the current user and
        must not be renameable by another user.  The final ledger directory
        itself is always private and current-user owned.
        """
        self._check_directory_path()
        current_fd = -1
        try:
            current_fd = os.open(os.sep, self._directory_flags())
            self._validate_ancestor(os.fstat(current_fd), "wait ledger root directory")
            final_created = False
            parts = self.directory.parts
            for position, part in enumerate(parts[1:], start=1):
                created = False
                try:
                    next_fd = os.open(part, self._directory_flags(), dir_fd=current_fd)
                except FileNotFoundError:
                    try:
                        os.mkdir(part, 0o700, dir_fd=current_fd)
                        created = True
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, self._directory_flags(), dir_fd=current_fd)
                self._validate_ancestor(
                    os.fstat(next_fd),
                    f"wait ledger ancestor directory {part!r}",
                )
                if created:
                    # ``mkdirat`` changes the parent entry.  Persist it before
                    # releasing the parent descriptor; syncing only the final
                    # ledger directory would leave a newly created multi-level
                    # path unreachable after power loss.
                    try:
                        os.fsync(current_fd)
                    except OSError as error:
                        os.close(next_fd)
                        raise WaitError(
                            "wait ledger parent directory could not be synced"
                        ) from error
                os.close(current_fd)
                current_fd = next_fd
                if position == len(parts) - 1:
                    final_created = created
            info = os.fstat(current_fd)
            if not stat.S_ISDIR(info.st_mode):
                raise WaitError("wait ledger directory is not a directory")
            if info.st_uid != os.geteuid():
                raise WaitError("wait ledger directory must be owned by the current user")
            if final_created:
                os.fchmod(current_fd, 0o700)
                info = os.fstat(current_fd)
                try:
                    os.fsync(current_fd)
                except OSError as error:
                    raise WaitError("wait ledger directory could not be synced") from error
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise WaitError("wait ledger directory permissions must be 0700")
            identity = (info.st_dev, info.st_ino)
            if self._directory_identity is None:
                self._directory_identity = identity
            elif identity != self._directory_identity:
                raise WaitError("wait ledger directory was replaced while in use")
            try:
                named = os.stat(self.directory, follow_symlinks=False)
            except OSError as error:
                raise WaitError(
                    "wait ledger directory changed while being opened"
                ) from error
            if not stat.S_ISDIR(named.st_mode) or not self._same_file(named, info):
                raise WaitError("wait ledger directory changed while being opened")
            result = current_fd
            current_fd = -1
            return result
        except WaitError:
            raise
        except OSError as error:
            raise WaitError(
                "wait ledger directory contains a symlink, non-directory, or cannot be opened safely"
            ) from error
        finally:
            if current_fd >= 0:
                os.close(current_fd)

    @staticmethod
    def _stat_optional(directory_fd: int, name: str) -> os.stat_result | None:
        try:
            return os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise WaitError(f"wait ledger {name} metadata cannot be read") from error

    @staticmethod
    def _same_file(before: os.stat_result, after: os.stat_result) -> bool:
        return (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)

    def _assert_named_descriptor(
        self,
        directory_fd: int,
        name: str,
        descriptor: int,
        label: str,
    ) -> os.stat_result:
        """Confirm the current name still refers to the pinned private inode.

        ``O_NOFOLLOW`` protects the open itself.  This second comparison makes
        replacement between the metadata check and open/write observable before
        a caller receives a successful decision.  It is intentionally a
        fail-closed local-filesystem boundary, not a defense against a process
        that can continuously rewrite a private directory owned by this UID.
        """
        try:
            opened = os.fstat(descriptor)
        except OSError as error:
            raise WaitError(f"{label} metadata cannot be read") from error
        self._private_regular(opened, label)
        named = self._stat_optional(directory_fd, name)
        if named is None or not self._same_file(named, opened):
            raise WaitError(f"{label} changed while being used")
        self._private_regular(named, label)
        return opened

    def _verify_lock_token(self, lock_fd: int, directory_fd: int) -> None:
        """Bind this instance to the lock inode's random generation token.

        Inode numbers are recycled immediately after unlink on common local
        filesystems, so ``(st_dev, st_ino)`` cannot distinguish a replaced
        lock.  The token lives inside the lock file and is created only while
        holding ``flock``.  A fresh :class:`WaitLedger` adopts an existing
        token; an instance that already holds one refuses an empty or
        different token as a replacement.
        """
        try:
            os.lseek(lock_fd, 0, os.SEEK_SET)
            chunks: list[bytes] = []
            remaining = _LOCK_TOKEN_SIZE + 1
            while remaining:
                chunk = os.read(lock_fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        except OSError as error:
            raise WaitError("wait ledger lock token could not be read") from error
        if not raw:
            if self._lock_token is not None:
                raise WaitError("wait ledger lock was replaced while in use")
            token = uuid.uuid4().hex + "\n"
            try:
                os.lseek(lock_fd, 0, os.SEEK_SET)
                os.ftruncate(lock_fd, 0)
                self._write_all(lock_fd, token.encode("ascii"))
                os.fsync(lock_fd)
            except OSError as error:
                try:
                    os.ftruncate(lock_fd, 0)
                except OSError:
                    pass
                raise WaitError(
                    "wait ledger lock token could not be initialized"
                ) from error
            self._lock_token = token
            self._assert_named_descriptor(
                directory_fd, _LOCK_FILE, lock_fd, "wait ledger lock"
            )
            return
        try:
            token = raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise WaitError("wait ledger lock token is not valid ASCII") from error
        if not _LOCK_TOKEN_RE.fullmatch(token):
            raise WaitError("wait ledger lock token is invalid")
        if self._lock_token is None:
            self._lock_token = token
        elif token != self._lock_token:
            raise WaitError("wait ledger lock was replaced while in use")

    @contextmanager
    def _locked(self, *, allow_continued: bool = False) -> Iterator[int]:
        """Hold the permanent lock and yield a pinned ledger-directory fd."""
        directory_fd = -1
        lock_fd = -1
        locked = False
        thread_locked = self._thread_lock.acquire(timeout=self.lock_timeout_seconds)
        if not thread_locked:
            raise WaitError("timed out waiting for in-process wait ledger lock")
        try:
            self._require_secure_storage_support()
            directory_fd = self._open_directory()
            before = self._stat_optional(directory_fd, _LOCK_FILE)
            if before is not None:
                self._private_regular(before, "wait ledger lock")
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | os.O_NONBLOCK
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                lock_fd = os.open(_LOCK_FILE, flags, 0o600, dir_fd=directory_fd)
            except OSError as error:
                raise WaitError("wait ledger lock could not be opened safely") from error
            opened = os.fstat(lock_fd)
            if before is None:
                # A newly created lock may have been narrowed by umask.
                os.fchmod(lock_fd, 0o600)
                opened = os.fstat(lock_fd)
            elif not self._same_file(before, opened):
                raise WaitError("wait ledger lock changed while being opened")
            self._private_regular(opened, "wait ledger lock")
            assert fcntl is not None  # checked by _require_secure_storage_support()
            deadline = time.monotonic() + self.lock_timeout_seconds
            try:
                while True:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise WaitError(
                                "timed out waiting for wait ledger lock"
                            )
                        time.sleep(min(0.01, remaining))
            except WaitError:
                raise
            except OSError as error:
                raise WaitError("wait ledger lock could not be acquired") from error
            locked = True
            self._assert_named_descriptor(
                directory_fd, _LOCK_FILE, lock_fd, "wait ledger lock"
            )
            self._verify_lock_token(lock_fd, directory_fd)
            if not allow_continued:
                marker_raw = self._read_private_file_locked(
                    directory_fd,
                    _CONTINUED_FILE,
                    "wait ledger continuation marker",
                    max_bytes=MAX_CONTINUATION_BYTES,
                )
                if marker_raw is not None:
                    destination = None
                    try:
                        marker = self._load_continuation_marker_locked(
                            directory_fd
                        )
                    except WaitError:
                        marker = None
                    if marker is not None:
                        destination = marker["destination"]
                    raise WaitLedgerContinued(
                        "wait ledger was continued to a new destination",
                        destination=destination,
                    )
            yield directory_fd
        finally:
            try:
                if locked and fcntl is not None and lock_fd >= 0:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                if lock_fd >= 0:
                    os.close(lock_fd)
                if directory_fd >= 0:
                    os.close(directory_fd)
                self._thread_lock.release()

    def _ledger_info_locked(self, directory_fd: int) -> os.stat_result | None:
        info = self._stat_optional(directory_fd, _LEDGER_FILE)
        if info is not None:
            self._private_regular(info, "wait ledger")
            if info.st_size > MAX_LEDGER_BYTES:
                raise WaitError(
                    f"wait ledger exceeds the {MAX_LEDGER_BYTES}-byte history budget"
                )
        return info

    def _read_bytes_locked(self, directory_fd: int) -> bytes | None:
        before = self._ledger_info_locked(directory_fd)
        if before is None:
            return None
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(_LEDGER_FILE, flags, dir_fd=directory_fd)
        except OSError as error:
            raise WaitError("wait ledger could not be opened safely") from error
        try:
            opened = os.fstat(descriptor)
            if not self._same_file(before, opened):
                raise WaitError("wait ledger changed while being opened")
            self._private_regular(opened, "wait ledger")
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            if opened.st_size > MAX_LEDGER_BYTES:
                raise WaitError(
                    f"wait ledger exceeds the {MAX_LEDGER_BYTES}-byte history budget"
                )
            chunks: list[bytes] = []
            remaining = opened.st_size
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    raise WaitError("wait ledger was truncated while being read")
                chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(descriptor)
            if not self._same_file(before, after) or after.st_size != opened.st_size:
                raise WaitError("wait ledger changed while being read")
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            return b"".join(chunks)
        except WaitError:
            raise
        except OSError as error:
            raise WaitError("wait ledger is unreadable") from error
        finally:
            os.close(descriptor)

    @staticmethod
    def _write_all(descriptor: int, data: bytes) -> int:
        """Write all bytes and return progress for commit-uncertainty handling."""
        view = memoryview(data)
        written_total = 0
        while view:
            try:
                written = os.write(descriptor, view)
            except OSError as error:
                if written_total:
                    raise _PartialWriteError(written_total) from error
                raise
            if written <= 0:
                if written_total:
                    raise _PartialWriteError(written_total)
                raise OSError("os.write made no progress while appending a wait record")
            view = view[written:]
            written_total += written
        return written_total

    @staticmethod
    def _ensure_append(descriptor: int) -> None:
        if fcntl is None:  # defensive; _locked() already rejects this host.
            raise WaitError("wait ledger requires flock support")
        try:
            flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
            if not flags & os.O_APPEND:
                fcntl.fcntl(descriptor, fcntl.F_SETFL, flags | os.O_APPEND)
        except OSError as error:
            raise WaitError("wait ledger append mode could not be verified") from error

    @staticmethod
    def _history_digest(raw: bytes) -> str:
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    @staticmethod
    def _head_payload(raw: bytes, records: int) -> dict[str, Any]:
        return {
            "schema_version": HEAD_SCHEMA_VERSION,
            "ledger_bytes": len(raw),
            "record_count": records,
            "ledger_digest": WaitLedger._history_digest(raw),
        }

    @staticmethod
    def _validate_head(value: Any) -> dict[str, Any]:
        expected = {"schema_version", "ledger_bytes", "record_count", "ledger_digest"}
        if not isinstance(value, dict) or set(value) != expected:
            raise WaitError("wait ledger head has unknown or missing fields")
        if value["schema_version"] != HEAD_SCHEMA_VERSION:
            raise WaitError("wait ledger head schema_version is unsupported")
        if type(value["ledger_bytes"]) is not int or value["ledger_bytes"] <= 0:
            raise WaitError("wait ledger head ledger_bytes is invalid")
        if type(value["record_count"]) is not int or not 1 <= value["record_count"] <= MAX_RECORDS:
            raise WaitError("wait ledger head record_count is invalid")
        digest = value["ledger_digest"]
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            raise WaitError("wait ledger head ledger_digest is invalid")
        return value

    def _read_private_file_locked(
        self,
        directory_fd: int,
        name: str,
        label: str,
        *,
        max_bytes: int,
    ) -> bytes | None:
        before = self._stat_optional(directory_fd, name)
        if before is None:
            return None
        self._private_regular(before, label)
        if before.st_size > max_bytes:
            raise WaitError(f"{label} exceeds its size limit")
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(name, flags, dir_fd=directory_fd)
        except OSError as error:
            raise WaitError(f"{label} could not be opened safely") from error
        try:
            opened = self._assert_named_descriptor(directory_fd, name, descriptor, label)
            if not self._same_file(before, opened) or opened.st_size != before.st_size:
                raise WaitError(f"{label} changed while being opened")
            chunks: list[bytes] = []
            remaining = opened.st_size
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    raise WaitError(f"{label} was truncated while being read")
                chunks.append(chunk)
                remaining -= len(chunk)
            after = os.fstat(descriptor)
            if not self._same_file(opened, after) or after.st_size != opened.st_size:
                raise WaitError(f"{label} changed while being read")
            self._assert_named_descriptor(directory_fd, name, descriptor, label)
            return b"".join(chunks)
        except WaitError:
            raise
        except OSError as error:
            raise WaitError(f"{label} is unreadable") from error
        finally:
            os.close(descriptor)

    def _load_head_locked(self, directory_fd: int) -> dict[str, Any] | None:
        raw = self._read_private_file_locked(
            directory_fd, _HEAD_FILE, "wait ledger head", max_bytes=MAX_HEAD_BYTES
        )
        if raw is None:
            return None
        if not raw.endswith(b"\n"):
            raise WaitError("wait ledger head is incomplete")
        try:
            value = _strict_json_loads(raw[:-1].decode("utf-8"))
        except (UnicodeDecodeError, WaitError) as error:
            raise WaitError("wait ledger head is not valid JSON") from error
        return self._validate_head(value)

    def _commit_head_locked(
        self,
        directory_fd: int,
        raw: bytes,
        records: int,
    ) -> None:
        """Atomically publish the exact ledger prefix confirmed by this append."""
        payload = _canonical_json(self._head_payload(raw, records)) + b"\n"
        if len(payload) > MAX_HEAD_BYTES:
            raise WaitError("wait ledger head exceeds its size limit")
        temporary = f".{_HEAD_FILE}.{uuid.uuid4().hex}.tmp"
        descriptor = -1
        renamed = False
        progress = 0
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NONBLOCK
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=directory_fd,
            )
            os.fchmod(descriptor, 0o600)
            progress = self._write_all(descriptor, payload)
            os.fsync(descriptor)
            self._private_regular(os.fstat(descriptor), "wait ledger head")
            os.rename(temporary, _HEAD_FILE, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            renamed = True
            os.fsync(directory_fd)
            # Verify the new name after the directory flush instead of trusting
            # a successful rename alone.
            reread = self._load_head_locked(directory_fd)
            if reread != self._head_payload(raw, records):
                raise WaitError("wait ledger head does not match committed history")
        except WaitCommitUncertain:
            raise
        except WaitError as error:
            if progress or renamed:
                raise WaitCommitUncertain("wait ledger head commit is uncertain") from error
            raise
        except _PartialWriteError as error:
            raise WaitCommitUncertain("wait ledger head commit is uncertain") from error
        except OSError as error:
            if progress or renamed:
                raise WaitCommitUncertain("wait ledger head commit is uncertain") from error
            raise WaitError("wait ledger head could not be committed") from error
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if not renamed:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass

    def _write_private_file_locked(
        self,
        directory_fd: int,
        name: str,
        payload: bytes,
        *,
        max_bytes: int,
        label: str,
    ) -> None:
        """Write one 0600 single-link file with temp+rename and a directory sync."""
        if len(payload) > max_bytes:
            raise WaitError(f"{label} exceeds its size limit")
        temporary = f".{name}.{uuid.uuid4().hex}.tmp"
        descriptor = -1
        renamed = False
        try:
            descriptor = os.open(
                temporary,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NONBLOCK
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=directory_fd,
            )
            os.fchmod(descriptor, 0o600)
            self._write_all(descriptor, payload)
            os.fsync(descriptor)
            self._private_regular(os.fstat(descriptor), label)
            os.rename(
                temporary,
                name,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            renamed = True
            os.fsync(directory_fd)
            reread = self._read_private_file_locked(
                directory_fd, name, label, max_bytes=max_bytes
            )
            if reread != payload:
                raise WaitError(f"{label} does not match the written bytes")
        except WaitError:
            raise
        except _PartialWriteError as error:
            raise WaitCommitUncertain(f"{label} commit is uncertain") from error
        except OSError as error:
            if renamed:
                raise WaitCommitUncertain(f"{label} commit is uncertain") from error
            raise WaitError(f"{label} could not be written") from error
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if not renamed:
                try:
                    os.unlink(temporary, dir_fd=directory_fd)
                except OSError:
                    pass

    def _load_continuation_marker_locked(
        self, directory_fd: int
    ) -> dict[str, Any] | None:
        raw = self._read_private_file_locked(
            directory_fd,
            _CONTINUED_FILE,
            "wait ledger continuation marker",
            max_bytes=MAX_CONTINUATION_BYTES,
        )
        if raw is None:
            return None
        if not raw.endswith(b"\n"):
            raise WaitError("wait ledger continuation marker is incomplete")
        try:
            value = _strict_json_loads(raw[:-1].decode("utf-8"))
        except (UnicodeDecodeError, WaitError) as error:
            raise WaitError(
                "wait ledger continuation marker is not valid JSON"
            ) from error
        base_expected = {
            "schema_version",
            "destination",
            "source_head_digest",
            "source_records",
            "source_bytes",
            "created_at",
            "reason",
            "manifest_digest",
        }
        if not isinstance(value, dict):
            raise WaitError(
                "wait ledger continuation marker has unknown or missing fields"
            )
        schema = value.get("schema_version")
        if schema == _CONTINUATION_SCHEMA_V1:
            expected = base_expected
            legacy = True
        elif schema == CONTINUATION_SCHEMA_VERSION:
            expected = base_expected | {
                "carried_wait_ids",
                "destination_head_digest",
            }
            legacy = False
        else:
            raise WaitError("wait ledger continuation schema is unsupported")
        if set(value) != expected:
            raise WaitError(
                "wait ledger continuation marker has unknown or missing fields"
            )
        destination = value["destination"]
        if (
            not isinstance(destination, str)
            or not destination
            or "\x00" in destination
            or any(character in "\r\n" for character in destination)
        ):
            raise WaitError("wait ledger continuation destination is invalid")
        destination_path = Path(destination)
        if not destination_path.is_absolute():
            raise WaitError("wait ledger continuation destination must be absolute")
        if str(destination_path) != destination:
            raise WaitError(
                "wait ledger continuation destination must be canonical"
            )
        if (
            not isinstance(value["source_head_digest"], str)
            or not _DIGEST_RE.fullmatch(value["source_head_digest"])
        ):
            raise WaitError("wait ledger continuation head digest is invalid")
        if (
            not isinstance(value["manifest_digest"], str)
            or not _DIGEST_RE.fullmatch(value["manifest_digest"])
        ):
            raise WaitError("wait ledger continuation manifest digest is invalid")
        if (
            type(value["source_records"]) is not int
            or value["source_records"] < 1
            or type(value["source_bytes"]) is not int
            or value["source_bytes"] < 1
        ):
            raise WaitError("wait ledger continuation byte/record counts are invalid")
        if legacy:
            value["carried_wait_ids"] = []
            value["destination_head_digest"] = None
        else:
            carried = value["carried_wait_ids"]
            if not isinstance(carried, list) or len(carried) > MAX_CARRIED_WAITS:
                raise WaitError(
                    "wait ledger continuation carried wait ids are invalid"
                )
            if any(
                not isinstance(wait_id, str) or not _DIGEST_RE.fullmatch(wait_id)
                for wait_id in carried
            ):
                raise WaitError(
                    "wait ledger continuation carried wait ids are invalid"
                )
            if len(set(carried)) != len(carried) or carried != sorted(carried):
                raise WaitError(
                    "wait ledger continuation carried wait ids are not canonical"
                )
            destination_head_digest = value["destination_head_digest"]
            if carried:
                if (
                    not isinstance(destination_head_digest, str)
                    or not _DIGEST_RE.fullmatch(destination_head_digest)
                ):
                    raise WaitError(
                        "wait ledger continuation destination head digest is invalid"
                    )
            elif destination_head_digest is not None:
                raise WaitError(
                    "wait ledger continuation without carried waits has a destination head"
                )
        _require_time(value["created_at"], "created_at")
        _require_reason(value["reason"])
        return value

    def _seed_history_locked(
        self, directory_fd: int, records: list[WaitRecord]
    ) -> dict[str, Any]:
        """Publish an initial committed prefix into a fresh ledger directory."""
        if not records:
            raise WaitError("wait ledger seed requires at least one record")
        if len(records) > MAX_RECORDS:
            raise WaitError(
                f"wait ledger seed exceeds the {MAX_RECORDS}-record history budget"
            )
        lines = b""
        for record in records:
            validated = WaitRecord.from_dict(record.to_dict())
            lines += _canonical_json(validated.to_dict()) + b"\n"
        self._derive(list(records))
        if len(lines) > MAX_LEDGER_BYTES:
            raise WaitError(
                f"wait ledger seed exceeds the {MAX_LEDGER_BYTES}-byte history budget"
            )
        for name in (_LEDGER_FILE, _HEAD_FILE):
            if self._stat_optional(directory_fd, name) is not None:
                raise WaitError(
                    "continuation destination already contains wait history"
                )
        self._write_private_file_locked(
            directory_fd,
            _LEDGER_FILE,
            lines,
            max_bytes=MAX_LEDGER_BYTES,
            label="wait ledger",
        )
        self._commit_head_locked(directory_fd, lines, len(records))
        head = self._load_head_locked(directory_fd)
        if head is None:
            raise WaitError("wait ledger seed did not publish a committed head")
        return head

    def _validate_history_head_locked(
        self,
        directory_fd: int,
        raw: bytes | None,
        records: list[WaitRecord],
    ) -> None:
        head = self._load_head_locked(directory_fd)
        if raw is None:
            if head is not None:
                raise WaitError("wait ledger is missing its committed history")
            return
        if not raw:
            raise WaitError("wait ledger is unexpectedly empty")
        if head is None:
            raise WaitError("wait ledger is missing its committed head")
        expected = self._head_payload(raw, len(records))
        if head != expected:
            raise WaitError("wait ledger history does not match its committed head")

    def _truncate_ledger_locked(self, directory_fd: int, size: int) -> None:
        """Truncate the ledger to a prefix already committed by its head.

        This is only called for a size that is at most the current file size:
        extending a ledger with zero bytes would turn a recovery mistake into
        silent history corruption.
        """
        before = self._ledger_info_locked(directory_fd)
        if before is None:
            raise WaitError("wait ledger is missing during recovery")
        if before.st_size < size:
            raise WaitError("wait ledger is shorter than its committed prefix")
        flags = (
            os.O_WRONLY
            | os.O_NONBLOCK
            | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            descriptor = os.open(_LEDGER_FILE, flags, dir_fd=directory_fd)
        except OSError as error:
            raise WaitError("wait ledger could not be opened for recovery") from error
        changed = False
        try:
            opened = self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            if not self._same_file(before, opened):
                raise WaitError("wait ledger changed before recovery")
            os.ftruncate(descriptor, size)
            changed = True
            os.fsync(descriptor)
            after = os.fstat(descriptor)
            if after.st_size != size:
                raise WaitError("wait ledger did not truncate to its committed prefix")
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            os.fsync(directory_fd)
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
        except WaitCommitUncertain:
            raise
        except WaitError:
            raise
        except OSError as error:
            if changed:
                raise WaitCommitUncertain(
                    "wait ledger recovery truncation is uncertain"
                ) from error
            raise WaitError("wait ledger could not be truncated for recovery") from error
        finally:
            os.close(descriptor)

    def _discard_created_ledger_locked(
        self, directory_fd: int, descriptor: int
    ) -> None:
        """Best-effort removal of a ledger this append created but never committed."""
        try:
            opened = os.fstat(descriptor)
        except OSError:
            return
        info = self._stat_optional(directory_fd, _LEDGER_FILE)
        if info is None or not self._same_file(info, opened):
            return
        try:
            os.unlink(_LEDGER_FILE, dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError:
            # Preserve the original append error.  An empty or partial file
            # left here is handled explicitly by recover().
            pass

    def _remove_ledger_locked(
        self, directory_fd: int, *, require_empty: bool
    ) -> None:
        """Remove a ledger that contains no committed records."""
        before = self._ledger_info_locked(directory_fd)
        if before is None:
            return
        if require_empty and before.st_size != 0:
            raise WaitError("wait ledger is not empty")
        try:
            os.unlink(_LEDGER_FILE, dir_fd=directory_fd)
            os.fsync(directory_fd)
        except OSError as error:
            raise WaitCommitUncertain(
                "wait ledger recovery cleanup is uncertain"
            ) from error

    def _rollback_uncommitted_append_locked(
        self,
        directory_fd: int,
        descriptor: int,
        *,
        created_here: bool,
        previous_size: int,
    ) -> None:
        """Return to the last committed prefix when no head was published."""
        try:
            if created_here:
                self._discard_created_ledger_locked(directory_fd, descriptor)
            else:
                self._truncate_ledger_locked(directory_fd, previous_size)
        except WaitError:
            # recover() can still truncate to the stale head.  Never replace
            # the caller-visible commit-uncertain error with a cleanup error.
            pass

    def _append_locked(self, directory_fd: int, record: WaitRecord) -> WaitRecord:
        # Re-parse our generated record before it crosses the durable boundary.
        # This prevents a future internal caller from bypassing semantic checks.
        record = WaitRecord.from_dict(record.to_dict())
        line = _canonical_json(record.to_dict()) + b"\n"
        previous_raw, previous_records = self._load_history_locked(directory_fd)
        before = self._ledger_info_locked(directory_fd)
        previous_size = len(previous_raw) if previous_raw is not None else 0
        if len(previous_records) >= MAX_RECORDS:
            raise WaitError(
                f"wait ledger would exceed the {MAX_RECORDS}-record history budget"
            )
        if previous_size + len(line) > MAX_LEDGER_BYTES:
            raise WaitError(
                f"wait ledger would exceed the {MAX_LEDGER_BYTES}-byte history budget"
            )
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | os.O_NONBLOCK
            | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            descriptor = os.open(_LEDGER_FILE, flags, 0o600, dir_fd=directory_fd)
        except OSError as error:
            raise WaitError("wait ledger could not be appended safely") from error
        progress = 0
        ledger_created = before is None
        created_here = False
        head_attempted = False
        try:
            opened = os.fstat(descriptor)
            if before is None:
                if opened.st_size != 0:
                    raise WaitError("wait ledger appeared while being created")
                os.fchmod(descriptor, 0o600)
                opened = os.fstat(descriptor)
                created_here = True
            elif not self._same_file(before, opened) or opened.st_size != previous_size:
                raise WaitError("wait ledger changed before append")
            self._private_regular(opened, "wait ledger")
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            self._ensure_append(descriptor)
            progress = self._write_all(descriptor, line)
            os.fsync(descriptor)
            after = os.fstat(descriptor)
            if after.st_size != previous_size + len(line):
                raise WaitError("wait ledger changed during append")
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            # Flush the directory on every append.  Creation changes the
            # directory entry, while later fsync calls make the durability
            # boundary explicit and surface a host/filesystem that cannot
            # honor it.  Keep the file descriptor pinned until this check is
            # complete so a name replacement cannot turn a success into a
            # write to an unreachable inode.
            try:
                os.fsync(directory_fd)
            except OSError as error:
                raise WaitCommitUncertain("wait ledger directory sync is uncertain") from error
            self._assert_named_descriptor(
                directory_fd, _LEDGER_FILE, descriptor, "wait ledger"
            )
            # The head is the recovery commitment: it binds the complete
            # byte prefix and record count.  A valid JSONL prefix without this
            # exact head is never treated as a complete durable history.
            full_raw = (previous_raw or b"") + line
            try:
                head_attempted = True
                self._commit_head_locked(
                    directory_fd, full_raw, len(previous_records) + 1
                )
            except WaitCommitUncertain:
                raise
            except WaitError:
                # _commit_head_locked only raises a plain WaitError when it
                # published nothing: no temporary progress and no rename.
                # Roll back to the previous committed prefix instead of
                # leaving an unheaded suffix that would poison every reader.
                self._rollback_uncommitted_append_locked(
                    directory_fd,
                    descriptor,
                    created_here=created_here,
                    previous_size=previous_size,
                )
                raise WaitCommitUncertain("wait ledger append commit is uncertain")
            except Exception as error:
                raise WaitCommitUncertain("wait ledger append commit is uncertain") from error
        except WaitCommitUncertain:
            if not head_attempted and (created_here or not ledger_created):
                self._rollback_uncommitted_append_locked(
                    directory_fd,
                    descriptor,
                    created_here=created_here,
                    previous_size=previous_size,
                )
            raise
        except WaitError:
            if progress or ledger_created:
                if not head_attempted and (created_here or not ledger_created):
                    self._rollback_uncommitted_append_locked(
                        directory_fd,
                        descriptor,
                        created_here=created_here,
                        previous_size=previous_size,
                    )
                raise WaitCommitUncertain("wait ledger append commit is uncertain")
            raise
        except _PartialWriteError as error:
            if created_here or not ledger_created:
                self._rollback_uncommitted_append_locked(
                    directory_fd,
                    descriptor,
                    created_here=created_here,
                    previous_size=previous_size,
                )
            raise WaitCommitUncertain("wait ledger append commit is uncertain") from error
        except OSError as error:
            if progress or ledger_created:
                if not head_attempted and (created_here or not ledger_created):
                    self._rollback_uncommitted_append_locked(
                        directory_fd,
                        descriptor,
                        created_here=created_here,
                        previous_size=previous_size,
                    )
                raise WaitCommitUncertain("wait ledger append commit is uncertain") from error
            raise WaitError("wait ledger could not be appended") from error
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
        return record

    def _load_locked(self, directory_fd: int) -> list[WaitRecord]:
        _, records = self._load_history_locked(directory_fd)
        return records

    def _parse_history_raw(self, raw: bytes) -> list[WaitRecord]:
        """Parse a complete JSONL history and validate its state machine."""
        if not raw:
            raise WaitError("wait ledger is unexpectedly empty")
        if not raw.endswith(b"\n"):
            raise WaitError("wait ledger ends with an incomplete record")
        records: list[WaitRecord] = []
        for line_number, raw_line in enumerate(raw.splitlines(keepends=True), start=1):
            if not raw_line.endswith(b"\n"):
                raise WaitError(f"wait ledger line {line_number} is incomplete")
            content = raw_line[:-1]
            if not content.strip():
                raise WaitError(f"wait ledger line {line_number} is blank")
            try:
                value = _strict_json_loads(content.decode("utf-8"))
            except (UnicodeDecodeError, WaitError) as error:
                raise WaitError(f"wait ledger line {line_number} is not valid JSON") from error
            try:
                record = WaitRecord.from_dict(value)
            except WaitError as error:
                raise WaitError(f"wait ledger line {line_number} is invalid: {error}") from error
            records.append(record)
            if len(records) > MAX_RECORDS:
                raise WaitError("wait ledger has too many records")
        # Validate the state machine before the head.  This preserves precise
        # diagnostics for a malformed record while the head still catches a
        # syntactically valid truncated prefix.
        self._derive(records)
        return records

    def _load_history_locked(
        self, directory_fd: int
    ) -> tuple[bytes | None, list[WaitRecord]]:
        raw = self._read_bytes_locked(directory_fd)
        if raw is None:
            self._validate_history_head_locked(directory_fd, raw, [])
            return raw, []
        records = self._parse_history_raw(raw)
        self._validate_history_head_locked(directory_fd, raw, records)
        return raw, records

    def _load(self) -> list[WaitRecord]:
        """Read records for diagnostics/tests without exposing an unlocked path."""
        with self._locked() as directory_fd:
            return self._load_locked(directory_fd)

    # -- derivation ------------------------------------------------------

    @staticmethod
    def _derive(records: list[WaitRecord]) -> dict[str, WaitRecord]:
        state: dict[str, WaitRecord] = {}
        for record in records:
            current = state.get(record.wait_id)
            if current is None:
                if record.status != WAIT_WAITING:
                    raise WaitError("the first record for a wait must be waiting")
                state[record.wait_id] = record
                continue
            if (current.status, record.status) not in _ALLOWED_TRANSITIONS:
                raise WaitError("wait ledger contains an invalid status transition")
            if record.run_id != current.run_id or record.step_id != current.step_id:
                raise WaitError("wait ledger changed wait identity")
            if record.kind != current.kind or record.signal_name != current.signal_name:
                raise WaitError("wait ledger changed wait kind or signal")
            if (
                record.created_at != current.created_at
                or record.deadline_at != current.deadline_at
            ):
                raise WaitError("wait ledger changed wait timing")
            state[record.wait_id] = record
        return state

    def _state_locked(self, directory_fd: int) -> dict[str, WaitRecord]:
        return self._derive(self._load_locked(directory_fd))

    @staticmethod
    def _initial_for_wait(records: list[WaitRecord], wait_id: str) -> WaitRecord:
        for record in records:
            if record.wait_id == wait_id:
                return record
        raise WaitError("wait ledger lost an existing wait record")

    @staticmethod
    def _active_for_step(
        state: Mapping[str, WaitRecord],
        run_id: str,
        step_id: str,
        generation: int | None = 0,
    ) -> WaitRecord | None:
        active = [
            record
            for record in state.values()
            if record.run_id == run_id
            and record.step_id == step_id
            and record.status == WAIT_WAITING
            and (generation is None or record.generation == generation)
        ]
        if len(active) > 1:
            raise WaitError("wait ledger has multiple active waits for one step")
        return active[0] if active else None

    @staticmethod
    def _step_watermark(
        state: Mapping[str, WaitRecord], run_id: str, step_id: str
    ) -> int | None:
        values = [
            record.resolved_at if record.resolved_at is not None else record.created_at
            for record in state.values()
            if record.run_id == run_id and record.step_id == step_id
        ]
        return max(values) if values else None

    @staticmethod
    def _latest_for_step(
        state: Mapping[str, WaitRecord],
        run_id: str,
        step_id: str,
        generation: int | None = 0,
    ) -> WaitRecord | None:
        matches = [
            record
            for record in state.values()
            if record.run_id == run_id and record.step_id == step_id
            and (generation is None or record.generation == generation)
        ]
        if not matches:
            return None
        return max(
            matches,
            key=lambda item: (
                item.resolved_at if item.resolved_at is not None else item.created_at,
                item.created_at,
                item.wait_id,
            ),
        )

    # -- public API ------------------------------------------------------

    def create_wait(
        self,
        run_id: str,
        step_id: str,
        *,
        kind: str,
        signal_name: str | None = None,
        deadline_at: int | None = None,
        now: int,
        payload: Mapping[str, Any] | None = None,
        generation: int = 0,
    ) -> WaitDecision:
        """Record a wait and return its current decision.

        Repeating the identical create with the identical creation payload is
        idempotent.  A different wait for a step that already has an active
        wait is a conflict: two consumers must not both believe they own the
        same step's wake-up.  A new wait cannot move that step's clock behind
        an already persisted terminal record.
        """
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        now = _require_time(now, "now")
        generation = _require_generation(generation)
        if kind not in _KINDS:
            raise WaitError("kind must be 'signal' or 'timer'")
        if kind == "signal":
            signal_name = _require_signal(signal_name)
            deadline_at = _optional_time(deadline_at, "deadline_at")
            if deadline_at is not None and deadline_at <= now:
                raise WaitError("deadline_at must be later than now")
        else:
            if signal_name is not None:
                raise WaitError("a timer wait cannot carry signal_name")
            if deadline_at is None:
                raise WaitError("a timer wait requires deadline_at")
            deadline_at = _require_time(deadline_at, "deadline_at")
            if deadline_at <= now:
                raise WaitError("deadline_at must be later than now")
        body, digest = _payload(payload)
        wait_id = _wait_id(
            run_id, step_id, kind, signal_name, deadline_at, generation
        )
        with self._locked() as directory_fd:
            records = self._load_locked(directory_fd)
            state = self._derive(records)
            current = state.get(wait_id)
            if current is not None:
                initial = self._initial_for_wait(records, wait_id)
                if initial.payload_digest != digest:
                    raise WaitConflict("identical wait has a different creation payload")
                return _decision(current)
            for record in state.values():
                if (
                    record.run_id == run_id
                    and record.step_id == step_id
                    and record.kind == "signal"
                    and record.signal_name == signal_name
                    and record.generation == generation
                    and record.status == WAIT_SIGNALLED
                    and record.source == "signal_with_start"
                ):
                    # An early signal already resolved this step's wait.  A
                    # waiter with a different deadline must not silently
                    # create a second, unsignalled wait and lose the signal.
                    raise WaitMismatch(
                        "a signal-with-start wait exists with a different deadline"
                    )
            active = self._active_for_step(state, run_id, step_id, None)
            if active is not None:
                raise WaitConflict("step already has an active wait")
            watermark = self._step_watermark(state, run_id, step_id)
            if watermark is not None and now < watermark:
                raise WaitError("clock moved backwards while creating a wait")
            record = WaitRecord(
                wait_id=wait_id,
                run_id=run_id,
                step_id=step_id,
                kind=kind,
                signal_name=signal_name,
                created_at=now,
                deadline_at=deadline_at,
                status=WAIT_WAITING,
                resolved_at=None,
                payload=body,
                payload_digest=digest,
                reason="",
                generation=generation,
            )
            return _decision(self._append_locked(directory_fd, record))

    def wait_for_signal(
        self,
        run_id: str,
        step_id: str,
        signal_name: str,
        *,
        now: int,
        deadline_at: int | None = None,
        payload: Mapping[str, Any] | None = None,
        generation: int = 0,
    ) -> WaitDecision:
        """Convenience wrapper around :meth:`create_wait`."""
        return self.create_wait(
            run_id,
            step_id,
            kind="signal",
            signal_name=signal_name,
            deadline_at=deadline_at,
            now=now,
            payload=payload,
            generation=generation,
        )

    def sleep_until(
        self,
        run_id: str,
        step_id: str,
        deadline_at: int,
        *,
        now: int,
        payload: Mapping[str, Any] | None = None,
        generation: int = 0,
    ) -> WaitDecision:
        """Create a timer wait; the caller releases its worker until the deadline."""
        return self.create_wait(
            run_id,
            step_id,
            kind="timer",
            deadline_at=deadline_at,
            now=now,
            payload=payload,
            generation=generation,
        )

    def preview_wait(
        self,
        run_id: str,
        step_id: str,
        *,
        kind: str,
        turn: int,
        attempt: int,
        signal_name: str | None = None,
        deadline_at: int | None = None,
        generation: int = 0,
        now: int | None = None,
    ) -> WaitRef:
        """Derive a journal reference without writing to the ledger.

        This is the first half of the journal-marker-then-wait ordering: a
        host can persist ``step.waiting`` with a reference before calling
        :meth:`create_wait`.  The reference is not evidence that the wait
        exists; recovery must still reconcile it and fail closed when the
        ledger has no matching record.
        """
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        generation = _require_generation(generation)
        turn = _require_positive(turn, "turn")
        attempt = _require_positive(attempt, "attempt")
        if now is not None:
            now = _require_time(now, "now")
        if kind not in _KINDS:
            raise WaitError("kind must be 'signal' or 'timer'")
        if kind == "signal":
            signal_name = _require_signal(signal_name)
            deadline_at = _optional_time(deadline_at, "deadline_at")
        else:
            if signal_name is not None:
                raise WaitError("a timer wait cannot carry signal_name")
            if deadline_at is None:
                raise WaitError("a timer wait requires deadline_at")
            deadline_at = _require_time(deadline_at, "deadline_at")
        if deadline_at is not None and now is not None and deadline_at <= now:
            raise WaitError("deadline_at must be later than now")
        wait_id = _wait_id(
            run_id, step_id, kind, signal_name, deadline_at, generation
        )
        return WaitRef(
            run_id=run_id,
            step_id=step_id,
            wait_id=wait_id,
            generation=generation,
            kind=kind,
            signal_name=signal_name,
            deadline_at=deadline_at,
            deadline_digest=_deadline_digest(wait_id, generation, deadline_at),
            turn=turn,
            attempt=attempt,
        )

    def reference(
        self,
        run_id: str,
        step_id: str,
        *,
        turn: int,
        attempt: int,
        generation: int = 0,
    ) -> WaitRef:
        """Return a reference for the latest persisted wait, without mutation.

        This wraps :meth:`reconcile`; it never expires a timer or appends a
        transition.  A missing or corrupt wait raises :class:`WaitError`.
        """
        decision = self.reconcile(run_id, step_id, generation=generation)
        return WaitRef.from_decision(decision, turn=turn, attempt=attempt)

    def signal(
        self,
        run_id: str,
        step_id: str,
        signal_name: str,
        *,
        now: int,
        payload: Mapping[str, Any] | None = None,
        reason: str = "",
        deadline_at: int | None = None,
        create_if_missing: bool = False,
        generation: int = 0,
    ) -> WaitDecision:
        """Resolve a waiting step with a matching signal.

        Repeating a delivered signal is idempotent only when its canonical
        payload matches the first signal.  A deadline has strict precedence at
        its exact second: an arriving signal at or after the deadline records a
        timeout and is refused instead of silently winning a race.

        ``create_if_missing`` is the signal-with-start form: if no wait exists
        for the step, the ledger first records an empty-payload waiting wait
        with the same identity a later :meth:`wait_for_signal` would use, then
        resolves it with this signal.  A waiter that arrives later therefore
        observes ``signalled`` instead of losing an early approval webhook.
        ``deadline_at`` participates in the identity and must match the
        waiter's deadline.  The signal still does not authorize an action;
        only the caller's normal approval gate may do that.
        """
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        signal_name = _require_signal(signal_name)
        now = _require_time(now, "now")
        generation = _require_generation(generation)
        deadline_at = _optional_time(deadline_at, "deadline_at")
        if deadline_at is not None and not create_if_missing:
            raise WaitError("deadline_at requires create_if_missing=True")
        if create_if_missing and deadline_at is not None and deadline_at <= now:
            raise WaitError("deadline_at must be later than now")
        body, digest = _payload(payload)
        reason = _require_reason(reason)
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = self._active_for_step(state, run_id, step_id, generation)
            if active is None:
                other_active = self._active_for_step(state, run_id, step_id, None)
                if other_active is not None:
                    raise WaitMismatch(
                        "signal targets a generation with no active wait"
                    )
                if create_if_missing:
                    wait_id = _wait_id(
                        run_id,
                        step_id,
                        "signal",
                        signal_name,
                        deadline_at,
                        generation,
                    )
                    current = state.get(wait_id)
                    if current is not None:
                        if current.status == WAIT_SIGNALLED and current.payload_digest == digest:
                            return _decision(current)
                        raise WaitConflict("wait is already resolved")
                    if (
                        self._latest_for_step(state, run_id, step_id, generation)
                        is not None
                    ):
                        raise WaitConflict("step already has a resolved wait")
                    watermark = self._step_watermark(state, run_id, step_id)
                    if watermark is not None and now < watermark:
                        raise WaitError("clock moved backwards while creating a wait")
                    empty_body, empty_digest = _payload(None)
                    record = WaitRecord(
                        wait_id=wait_id,
                        run_id=run_id,
                        step_id=step_id,
                        kind="signal",
                        signal_name=signal_name,
                        created_at=now,
                        deadline_at=deadline_at,
                        status=WAIT_WAITING,
                        resolved_at=None,
                        payload=empty_body,
                        payload_digest=empty_digest,
                        reason="",
                        source="signal_with_start",
                        generation=generation,
                    )
                    created = self._append_locked(directory_fd, record)
                    resolved = self._transition(
                        created, WAIT_SIGNALLED, now, body, reason=reason
                    )
                    return _decision(self._append_locked(directory_fd, resolved))
                resolved = [
                    record
                    for record in state.values()
                    if record.run_id == run_id
                    and record.step_id == step_id
                    and record.kind == "signal"
                    and record.signal_name == signal_name
                    and record.generation == generation
                ]
                if not resolved:
                    raise WaitNotFound("no wait exists for this run/step")
                latest = max(
                    resolved,
                    key=lambda item: (
                        item.resolved_at if item.resolved_at is not None else item.created_at,
                        item.created_at,
                        item.wait_id,
                    ),
                )
                if latest.status == WAIT_SIGNALLED and latest.payload_digest == digest:
                    return _decision(latest)
                raise WaitConflict("wait is already resolved")
            if active.kind != "signal" or active.signal_name != signal_name:
                raise WaitMismatch("signal does not match the active wait")
            if create_if_missing and active.deadline_at != deadline_at:
                raise WaitMismatch("signal deadline does not match the active wait")
            if active.deadline_at is not None and now >= active.deadline_at:
                expired = self._transition(
                    active, WAIT_TIMED_OUT, now, {}, reason="deadline elapsed"
                )
                self._append_locked(directory_fd, expired)
                raise WaitConflict("wait deadline elapsed before the signal arrived")
            record = self._transition(active, WAIT_SIGNALLED, now, body, reason=reason)
            return _decision(self._append_locked(directory_fd, record))

    def cancel(
        self,
        run_id: str,
        step_id: str,
        *,
        now: int,
        reason: str = "",
        generation: int = 0,
    ) -> WaitDecision:
        """Resolve a waiting step without a signal (operator cancellation).

        Deadline precedence is identical to :meth:`signal`: a cancellation at
        or after a known deadline first persists the timeout.  This prevents a
        late operator action from rewriting the fact that the wait expired.
        """
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        now = _require_time(now, "now")
        generation = _require_generation(generation)
        reason = _require_reason(reason)
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = self._active_for_step(state, run_id, step_id, generation)
            if active is None:
                raise WaitNotFound("no active wait exists for this run/step")
            if active.deadline_at is not None and now >= active.deadline_at:
                expired = self._transition(
                    active, WAIT_TIMED_OUT, now, {}, reason="deadline elapsed"
                )
                self._append_locked(directory_fd, expired)
                raise WaitConflict("wait deadline elapsed before cancellation")
            record = self._transition(active, WAIT_CANCELLED, now, {}, reason=reason)
            return _decision(self._append_locked(directory_fd, record))

    def cancel_run(
        self, run_id: str, *, now: int, reason: str = ""
    ) -> list[WaitDecision]:
        """Cancel every active wait for one run in a single locked sweep.

        This is the run-lifecycle form of :meth:`cancel`: it does not require
        the caller to list active waits first and race another process between
        the list and each cancel.  Deadline precedence is unchanged; a wait
        whose deadline has elapsed is persisted as ``timed_out`` rather than
        rewritten as cancelled.  The method is idempotent for an already
        terminal run: a second sweep returns an empty list.
        """
        run_id = _require_id(run_id, "run_id")
        now = _require_time(now, "now")
        reason = _require_reason(reason)
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = sorted(
                (
                    record
                    for record in state.values()
                    if record.run_id == run_id and record.status == WAIT_WAITING
                ),
                key=lambda item: (item.deadline_at or 0, item.wait_id),
            )
            if any(record.created_at > now for record in active):
                raise WaitError("clock moved backwards while cancelling a run")
            decisions: list[WaitDecision] = []
            for record in active:
                if record.deadline_at is not None and now >= record.deadline_at:
                    updated = self._transition(
                        record, WAIT_TIMED_OUT, now, {}, reason="deadline elapsed"
                    )
                else:
                    updated = self._transition(
                        record, WAIT_CANCELLED, now, {}, reason=reason
                    )
                decisions.append(_decision(self._append_locked(directory_fd, updated)))
            return decisions

    def poll(
        self, run_id: str, step_id: str, *, now: int, generation: int = 0
    ) -> WaitDecision:
        """Return the latest wait state, expiring a due timer first."""
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        now = _require_time(now, "now")
        generation = _require_generation(generation)
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = self._active_for_step(state, run_id, step_id, generation)
            if active is None:
                latest = self._latest_for_step(state, run_id, step_id, generation)
                if latest is None:
                    raise WaitNotFound("no wait exists for this run/step")
                return _decision(latest)
            if active.deadline_at is not None and now >= active.deadline_at:
                record = self._transition(
                    active, WAIT_TIMED_OUT, now, {}, reason="deadline elapsed"
                )
                return _decision(self._append_locked(directory_fd, record))
            return _decision(active)

    def health(self) -> WaitLedgerHealth:
        """Inspect the committed boundary without repairing or appending.

        The result tells a supervisor whether :meth:`recover` has provable
        work to do.  A head that is corrupt, shorter than its committed
        bytes, or inconsistent with its prefix raises :class:`WaitError`;
        health never guesses that such a history is safe to discard.
        """
        with self._locked(allow_continued=True) as directory_fd:
            head = self._load_head_locked(directory_fd)
            raw = self._read_bytes_locked(directory_fd)
            if raw is None:
                if head is not None:
                    raise WaitError("wait ledger is missing its committed history")
                return WaitLedgerHealth("empty", 0, 0, 0, 0, 0, False, None)
            if not raw:
                if head is not None:
                    raise WaitError("wait ledger is missing its committed history")
                return WaitLedgerHealth("empty", 0, 0, 0, 0, 0, False, None)
            if head is None:
                # The first append may have reached the ledger without its
                # head.  Parsing those bytes would be a guess, so report only
                # their size and leave the reset decision to an explicit
                # recover(allow_uncommitted_reset=True) with external evidence.
                return WaitLedgerHealth(
                    "uncommitted_history",
                    len(raw),
                    0,
                    0,
                    0,
                    len(raw),
                    False,
                    None,
                )
            committed_bytes = head["ledger_bytes"]
            if committed_bytes > len(raw):
                raise WaitError("wait ledger is shorter than its committed head")
            prefix = raw[:committed_bytes]
            records = self._parse_history_raw(prefix)
            if self._head_payload(prefix, len(records)) != head:
                raise WaitError("wait ledger committed prefix does not match its head")
            state = self._derive(records)
            return WaitLedgerHealth(
                "ok" if len(raw) == committed_bytes else "uncommitted_tail",
                len(raw),
                committed_bytes,
                len(records),
                sum(1 for record in state.values() if record.status == WAIT_WAITING),
                len(raw) - committed_bytes,
                True,
                head["ledger_digest"],
            )

    def budget(self) -> WaitBudget:
        """Report committed history usage against the hard writer ceilings.

        This is a read-only planning hint, not a continuation operation.  A
        caller that sees ``continue_as_new_suggested`` must still drain or
        explicitly carry active waits, choose a destination, and perform the
        rollover as a separate protocol.  ``needs_recovery`` is never a
        reason to reset history; call :meth:`recover` only with independent
        evidence, as with :meth:`health`.
        """
        continued_to = self.continued_to()
        health = self.health()
        records = health.committed_records
        committed_bytes = health.committed_bytes
        record_utilization = (
            records / MAX_RECORDS if MAX_RECORDS else 1.0
        )
        byte_utilization = (
            committed_bytes / MAX_LEDGER_BYTES if MAX_LEDGER_BYTES else 1.0
        )
        return WaitBudget(
            state=health.state,
            committed_records=records,
            record_limit=MAX_RECORDS,
            records_remaining=max(0, MAX_RECORDS - records),
            record_utilization=record_utilization,
            committed_bytes=committed_bytes,
            byte_limit=MAX_LEDGER_BYTES,
            bytes_remaining=max(0, MAX_LEDGER_BYTES - committed_bytes),
            byte_utilization=byte_utilization,
            active_waits=health.active_waits,
            uncommitted_bytes=health.uncommitted_bytes,
            head_digest=health.ledger_digest,
            continued_to=(
                continued_to["destination"] if continued_to is not None else None
            ),
        )

    def continued_to(self) -> dict[str, Any] | None:
        """Return the committed continuation marker, if this ledger was closed."""
        with self._locked(allow_continued=True) as directory_fd:
            marker = self._load_continuation_marker_locked(directory_fd)
            if marker is None:
                return None
            head = self._load_head_locked(directory_fd)
            if head is None:
                raise WaitError(
                    "wait ledger continuation marker has no committed source head"
                )
            if (
                marker["source_head_digest"] != head["ledger_digest"]
                or marker["source_records"] != head["record_count"]
                or marker["source_bytes"] != head["ledger_bytes"]
            ):
                raise WaitError(
                    "wait ledger continuation marker does not match the source head"
                )
            carried = marker["carried_wait_ids"]
            if carried:
                raw = self._read_bytes_locked(directory_fd)
                if raw is None or len(raw) != head["ledger_bytes"]:
                    raise WaitError(
                        "wait ledger continuation source history is incomplete"
                    )
                state = self._derive(self._parse_history_raw(raw))
                by_id = {record.wait_id: record for record in state.values()}
                for wait_id in carried:
                    record = by_id.get(wait_id)
                    if record is None or record.status not in {
                        WAIT_WAITING,
                        WAIT_SIGNALLED,
                    }:
                        raise WaitError(
                            "wait ledger continuation carried wait is missing or terminal"
                        )
            return marker

    def continue_as_new(
        self,
        destination: str | Path,
        *,
        now: int,
        reason: str = "",
        carry_active: bool = False,
    ) -> WaitContinuation:
        """Close this ledger and hand its observable waits to a fresh ledger.

        The default mode requires every wait to be terminal, so the hand-off
        has no live wake-up state to lose.  ``carry_active=True`` additionally
        copies up to ``MAX_CARRIED_WAITS`` latest ``waiting`` and ``signalled``
        records into the destination, preserving wait id, generation, deadline
        and payload.  Timed-out and cancelled history is intentionally dropped;
        a signalled record is copied because it is still an observation that a
        later waiter may consume.  The source lock is held across the copy and
        marker commit, so a concurrent signal either completes before the
        snapshot or observes :class:`WaitLedgerContinued` with the destination
        and can retry there.

        Ordering is destination seed (if any), destination manifest, then
        source marker.  A crash before the source marker leaves the source
        authoritative and the destination an orphan.  A crash after the source
        marker leaves the destination authoritative.  These are separate
        fsync/rename commits, not one cross-directory transaction; callers must
        inspect ``continued_to()`` after an uncertain failure instead of blindly
        retrying into the same destination.
        """
        now = _require_time(now, "now")
        reason = _require_reason(reason)
        if type(carry_active) is not bool:
            raise WaitError("carry_active must be a boolean")
        destination_path = Path(
            os.path.abspath(
                os.path.expanduser(os.fsdecode(os.fspath(destination)))
            )
        )
        if destination_path == self.directory:
            raise WaitError("continuation destination must differ from the source")
        if destination_path.is_relative_to(self.directory):
            raise WaitError("continuation destination must not be inside the source")

        with self._locked() as directory_fd:
            raw = self._read_bytes_locked(directory_fd)
            if not raw:
                raise WaitError("cannot continue an empty wait ledger")
            head = self._load_head_locked(directory_fd)
            if head is None:
                raise WaitError("cannot continue a ledger without a committed head")
            if len(raw) != head["ledger_bytes"]:
                raise WaitError(
                    "cannot continue-as-new with uncommitted wait history"
                )
            records = self._parse_history_raw(raw)
            if self._head_payload(raw, len(records)) != head:
                raise WaitError("wait ledger committed prefix does not match its head")
            state = self._derive(records)
            waiting = [
                record for record in state.values() if record.status == WAIT_WAITING
            ]
            if waiting and not carry_active:
                raise WaitError(
                    "cannot continue-as-new while durable waits are active"
                )
            carried_records = (
                sorted(
                    (
                        record
                        for record in state.values()
                        if record.status in {WAIT_WAITING, WAIT_SIGNALLED}
                    ),
                    key=lambda record: record.wait_id,
                )
                if carry_active
                else []
            )
            if len(carried_records) > MAX_CARRIED_WAITS:
                raise WaitError(
                    f"cannot carry more than {MAX_CARRIED_WAITS} waits "
                    "across continue-as-new"
                )
            carried_wait_ids = tuple(
                record.wait_id for record in carried_records
            )
            seed_records: list[WaitRecord] = []
            for record in carried_records:
                if record.status == WAIT_SIGNALLED:
                    empty_body, empty_digest = _payload({})
                    seed_records.append(
                        WaitRecord(
                            wait_id=record.wait_id,
                            run_id=record.run_id,
                            step_id=record.step_id,
                            kind=record.kind,
                            signal_name=record.signal_name,
                            created_at=record.created_at,
                            deadline_at=record.deadline_at,
                            status=WAIT_WAITING,
                            resolved_at=None,
                            payload=empty_body,
                            payload_digest=empty_digest,
                            reason="",
                            source=record.source,
                            generation=record.generation,
                        )
                    )
                seed_records.append(record)

            destination_ledger = WaitLedger(destination_path)
            destination_fd = -1
            try:
                destination_fd = destination_ledger._open_directory()
                if os.listdir(destination_fd):
                    raise WaitError(
                        "continuation destination must be an empty directory"
                    )
                destination_head = (
                    destination_ledger._seed_history_locked(
                        destination_fd, seed_records
                    )
                    if seed_records
                    else None
                )
                manifest_body = {
                    "schema_version": CONTINUATION_SCHEMA_VERSION,
                    "source_head_digest": head["ledger_digest"],
                    "source_records": len(records),
                    "source_bytes": len(raw),
                    "created_at": now,
                    "reason": reason,
                    "carried_wait_ids": list(carried_wait_ids),
                    "destination_head_digest": (
                        destination_head["ledger_digest"]
                        if destination_head is not None
                        else None
                    ),
                }
                manifest_digest = "sha256:" + hashlib.sha256(
                    _canonical_json(manifest_body)
                ).hexdigest()
                manifest = {
                    **manifest_body,
                    "manifest_digest": manifest_digest,
                }
                self._write_private_file_locked(
                    destination_fd,
                    _CONTINUATION_FILE,
                    _canonical_json(manifest) + b"\n",
                    max_bytes=MAX_CONTINUATION_BYTES,
                    label="wait continuation manifest",
                )
            finally:
                if destination_fd >= 0:
                    os.close(destination_fd)

            marker = {
                "schema_version": CONTINUATION_SCHEMA_VERSION,
                "destination": str(destination_path),
                "source_head_digest": head["ledger_digest"],
                "source_records": len(records),
                "source_bytes": len(raw),
                "created_at": now,
                "reason": reason,
                "manifest_digest": manifest_digest,
                "carried_wait_ids": list(carried_wait_ids),
                "destination_head_digest": (
                    destination_head["ledger_digest"]
                    if destination_head is not None
                    else None
                ),
            }
            self._write_private_file_locked(
                directory_fd,
                _CONTINUED_FILE,
                _canonical_json(marker) + b"\n",
                max_bytes=MAX_CONTINUATION_BYTES,
                label="wait ledger continuation marker",
            )
            return WaitContinuation(
                destination=str(destination_path),
                source_head_digest=head["ledger_digest"],
                source_records=len(records),
                source_bytes=len(raw),
                created_at=now,
                reason=reason,
                manifest_digest=manifest_digest,
                carried_wait_ids=carried_wait_ids,
                destination_head_digest=(
                    destination_head["ledger_digest"]
                    if destination_head is not None
                    else None
                ),
            )

    def recover(self, *, allow_uncommitted_reset: bool = False) -> WaitRecovery:
        """Repair the provable crash window after an uncertain append.

        Recovery is explicit and narrow.  When a head exists and commits a
        prefix of the ledger, bytes after that prefix were never committed and
        are truncated; the committed prefix must still match the head exactly.
        An empty ledger file without a head is removed.  A non-empty ledger
        without a head is ambiguous (failed first append or deleted head), so
        it raises :class:`WaitUncommittedHistory` unless the caller explicitly
        passes ``allow_uncommitted_reset=True`` after confirming that the
        first append failed.

        A corrupt head, a head that does not match its prefix, or a ledger
        shorter than its head is never repaired.  Those cases require an
        independently retained copy.  This method is not called implicitly by
        reads: ``poll`` may append a normal timeout transition, but no
        read truncates bytes, removes a ledger, or publishes a head.
        """
        if not isinstance(allow_uncommitted_reset, bool):
            raise WaitError("allow_uncommitted_reset must be a boolean")
        with self._locked() as directory_fd:
            head = self._load_head_locked(directory_fd)
            raw = self._read_bytes_locked(directory_fd)
            if raw is None:
                if head is not None:
                    raise WaitError("wait ledger is missing its committed history")
                return WaitRecovery("empty", 0, 0, 0, None)
            if not raw:
                if head is not None:
                    raise WaitError("wait ledger is missing its committed history")
                self._remove_ledger_locked(directory_fd, require_empty=True)
                return WaitRecovery("removed_empty_ledger", 0, 0, 0, None)
            if head is None:
                if not allow_uncommitted_reset:
                    raise WaitUncommittedHistory(
                        "wait ledger has uncommitted history without a committed head"
                    )
                discarded = len(raw)
                self._remove_ledger_locked(directory_fd, require_empty=False)
                return WaitRecovery("reset_uncommitted", 0, 0, discarded, None)
            committed_bytes = head["ledger_bytes"]
            if committed_bytes > len(raw):
                raise WaitError("wait ledger is shorter than its committed head")
            prefix = raw[:committed_bytes]
            records = self._parse_history_raw(prefix)
            if self._head_payload(prefix, len(records)) != head:
                raise WaitError("wait ledger committed prefix does not match its head")
            if len(raw) == committed_bytes:
                return WaitRecovery(
                    "unchanged",
                    len(raw),
                    len(records),
                    0,
                    head["ledger_digest"],
                )
            discarded = len(raw) - committed_bytes
            self._truncate_ledger_locked(directory_fd, committed_bytes)
            _, committed = self._load_history_locked(directory_fd)
            return WaitRecovery(
                "truncated_uncommitted",
                committed_bytes,
                len(committed),
                discarded,
                head["ledger_digest"],
            )

    def reconcile(
        self, run_id: str, step_id: str, *, generation: int = 0
    ) -> WaitDecision:
        """Read persisted state without appending a timeout transition.

        This is the comparison operation after :class:`WaitCommitUncertain`,
        not a repair.  If the failed append may have left a stale head, call
        :meth:`recover` first; then this method opens and strictly validates
        the ledger and returns the latest record for the run/step without
        consulting a clock or changing it.  Callers compare the returned
        identity, payload, and status with the operation they intended before
        taking an external action.  A corrupt, incomplete, or head-mismatched
        history still raises :class:`WaitError`.
        """
        run_id = _require_id(run_id, "run_id")
        step_id = _require_id(step_id, "step_id")
        generation = _require_generation(generation)
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = self._active_for_step(state, run_id, step_id, generation)
            if active is not None:
                return _decision(active)
            latest = self._latest_for_step(state, run_id, step_id, generation)
            if latest is None:
                raise WaitNotFound("no wait exists for this run/step")
            return _decision(latest)

    def expire(self, *, now: int) -> list[WaitDecision]:
        """Expire every due wait; used by a supervisor's periodic sweep."""
        now = _require_time(now, "now")
        expired: list[WaitDecision] = []
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            for record in sorted(
                state.values(), key=lambda item: (item.deadline_at or 0, item.wait_id)
            ):
                if (
                    record.status != WAIT_WAITING
                    or record.deadline_at is None
                    or now < record.deadline_at
                ):
                    continue
                updated = self._transition(
                    record, WAIT_TIMED_OUT, now, {}, reason="deadline elapsed"
                )
                self._append_locked(directory_fd, updated)
                expired.append(_decision(updated))
        return expired

    def list_active(self) -> list[WaitDecision]:
        """Return active waits, ordered by deadline then wait id.

        This method deliberately does not consult a clock or create timeout
        records.  A supervisor must call :meth:`expire` with its durable clock
        observation before dispatching work.
        """
        with self._locked() as directory_fd:
            state = self._state_locked(directory_fd)
            active = [
                record for record in state.values() if record.status == WAIT_WAITING
            ]
            active.sort(key=lambda item: (item.deadline_at or 0, item.wait_id))
            return [_decision(record) for record in active]

    @staticmethod
    def _transition(
        current: WaitRecord,
        status: str,
        now: int,
        payload: Mapping[str, Any] | None,
        *,
        reason: str,
    ) -> WaitRecord:
        if (current.status, status) not in _ALLOWED_TRANSITIONS:
            raise WaitError("invalid wait status transition")
        if now < current.created_at:
            raise WaitError("clock moved backwards while resolving a wait")
        reason = _require_reason(reason)
        body, digest = _payload(payload)
        record = WaitRecord(
            wait_id=current.wait_id,
            run_id=current.run_id,
            step_id=current.step_id,
            kind=current.kind,
            signal_name=current.signal_name,
            created_at=current.created_at,
            deadline_at=current.deadline_at,
            status=status,
            resolved_at=now,
            payload=body,
            payload_digest=digest,
            reason=reason,
            source=current.source,
            generation=current.generation,
        )
        # Use schema parsing as the single source of truth for terminal rules.
        return WaitRecord.from_dict(record.to_dict())


__all__ = [
    "CONTINUATION_SCHEMA_VERSION",
    "DEFAULT_LOCK_TIMEOUT_SECONDS",
    "BUDGET_CONTINUE_AS_NEW_RATIO",
    "BUDGET_WARNING_RATIO",
    "HEAD_SCHEMA_VERSION",
    "MAX_LEDGER_BYTES",
    "MAX_CONTINUATION_BYTES",
    "MAX_CARRIED_WAITS",
    "MAX_GENERATION",
    "MAX_PAYLOAD_BYTES",
    "SCHEMA_VERSION",
    "TERMINAL_STATUSES",
    "WAIT_REF_SCHEMA",
    "WAIT_CANCELLED",
    "WAIT_SIGNALLED",
    "WAIT_TIMED_OUT",
    "WAIT_WAITING",
    "WaitConflict",
    "WaitBudget",
    "WaitCommitUncertain",
    "WaitContinuation",
    "WaitDecision",
    "WaitError",
    "WaitLedger",
    "WaitLedgerContinued",
    "WaitLedgerHealth",
    "WaitMismatch",
    "WaitNotFound",
    "WaitRef",
    "WaitRecovery",
    "WaitUncommittedHistory",
]
