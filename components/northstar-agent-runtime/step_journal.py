"""The runtime's step-journal boundary.

The loop owns turn/tool semantics; this module only defines the narrow
protocol the loop uses to record them.  A direct durable-run implementation
lives in the sibling ``northstar-durable-run`` component, but the runtime must
stay importable without that checkout, so nothing here imports it.

``NullStepJournal`` is the default.  It makes the durable feature opt-in: a
runtime with no journal configured behaves exactly as it did before this
module existed.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, runtime_checkable

JOURNAL_BINDING_SCHEMA = "northstar.runtime-journal-binding.v1"
STEP_PAYLOAD_SCHEMA = "northstar.runtime-step.v1"
TOOL_STEP_ID_MAX_CHARS = 128

_TOOL_CALL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


class StepJournalError(RuntimeError):
    """The step journal cannot be opened or updated safely."""


@dataclass(frozen=True)
class ToolStep:
    """Stable identity for one tool call inside a run.

    ``call_id`` is the normalized id used by the effect ledger; the original
    provider id never enters a durable key.  ``call_id_raw_digest`` is the
    audit link back to that original value.
    """

    turn: int
    ordinal: int
    call_id: str
    tool: str
    step_id: str
    call_id_raw_digest: str


def _short_digest(value: str) -> str:
    return "sha256_" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def make_tool_step(
    *, turn: int, ordinal: int, call_id: str, tool: str
) -> ToolStep:
    """Normalize a provider call id into a durable tool-step identity.

    The effect ledger accepts only ``[A-Za-z0-9_-]{1,128}``.  A provider id
    that violates that alphabet is replaced by a deterministic short digest;
    the original value is retained only as a digest in the event payload.
    The step id itself is capped at the EventContract's 128-character id
    limit, using the same digest fallback rather than truncation.
    """
    if not isinstance(turn, int) or isinstance(turn, bool) or turn < 1:
        raise StepJournalError("tool step turn must be a positive integer")
    if not isinstance(ordinal, int) or isinstance(ordinal, bool) or ordinal < 0:
        raise StepJournalError("tool step ordinal must be a non-negative integer")
    if not isinstance(tool, str) or not tool:
        raise StepJournalError("tool step tool must be a non-empty string")
    if not isinstance(call_id, str) or not call_id:
        raise StepJournalError("tool call id must be a non-empty string")

    raw_digest = "sha256:" + hashlib.sha256(call_id.encode("utf-8")).hexdigest()
    normalized = call_id if _TOOL_CALL_ID_RE.fullmatch(call_id) else _short_digest(call_id)
    step_id = f"tool:{turn}:{ordinal}:{normalized}"
    if len(step_id) > TOOL_STEP_ID_MAX_CHARS:
        normalized = _short_digest(normalized)
        step_id = f"tool:{turn}:{ordinal}:{normalized}"
    if len(step_id) > TOOL_STEP_ID_MAX_CHARS:  # pragma: no cover - turn/ordinal bound
        raise StepJournalError("tool step id exceeds the durable id limit")
    return ToolStep(
        turn=turn,
        ordinal=ordinal,
        call_id=normalized,
        tool=tool,
        step_id=step_id,
        call_id_raw_digest=raw_digest,
    )


@dataclass(frozen=True)
class JournalBinding:
    """What a checkpoint needs to point back at one journal head.

    ``sequence`` and ``head_digest`` identify a concrete event, not a time.
    ``lease_epoch`` is the fencing token that wrote it; ``resume_epoch`` is the
    number of times this run has been resumed (0 for a fresh run).
    """

    run_id: str
    sequence: int
    head_digest: str
    last_turn: int = 0
    completed_tools: tuple[str, ...] = ()
    ambiguous_tools: tuple[str, ...] = ()
    lease_epoch: int = 0
    resume_epoch: int = 0
    schema: str = JOURNAL_BINDING_SCHEMA

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "run_id": self.run_id,
            "sequence": self.sequence,
            "head_digest": self.head_digest,
            "last_turn": self.last_turn,
            "completed_tools": list(self.completed_tools),
            "ambiguous_tools": list(self.ambiguous_tools),
            "lease_epoch": self.lease_epoch,
            "resume_epoch": self.resume_epoch,
        }


@runtime_checkable
class StepJournal(Protocol):
    """The loop-facing journal API.  Implementations may be in-process or IPC."""

    @property
    def enabled(self) -> bool: ...

    def start_run(self, *, metadata: Mapping[str, Any]) -> JournalBinding: ...

    def run_started(self, *, payload: Mapping[str, Any]) -> JournalBinding: ...

    def turn_started(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None: ...

    def turn_waiting(
        self,
        *,
        turn: int,
        attempt: int,
        payload: Mapping[str, Any],
        wait_ref: Mapping[str, Any] | None = None,
    ) -> None: ...

    def turn_finished(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None: ...

    def turn_failed(
        self, *, turn: int, attempt: int, payload: Mapping[str, Any]
    ) -> None: ...

    def tool_planned(
        self, *, step: ToolStep, input_digest: str, payload: Mapping[str, Any]
    ) -> None: ...

    def tool_authorized(
        self, *, step: ToolStep, input_digest: str, payload: Mapping[str, Any]
    ) -> None: ...

    def tool_effect_started(
        self, *, step: ToolStep, payload: Mapping[str, Any]
    ) -> int: ...

    def tool_retry_started(
        self,
        *,
        step: ToolStep,
        previous_attempt: int,
        payload: Mapping[str, Any],
    ) -> int: ...

    def tool_cancelled(
        self, *, step: ToolStep, outcome: str, payload: Mapping[str, Any]
    ) -> None: ...

    def tool_completed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
    ) -> None: ...

    def tool_step_finished(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        outcome: str = "finished",
    ) -> None: ...

    def tool_step_failed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None: ...

    def tool_adopted(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        input_digest: str | None = None,
    ) -> None: ...

    def replay_tool_result(self, *, tool_call_id: str) -> tuple[bool, Any]: ...

    def tool_failed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None: ...

    def checkpoint_created(
        self,
        *,
        checkpoint_id: str,
        record_index: int,
        transcript_digest: str,
        sequence_before: int,
        payload: Mapping[str, Any],
    ) -> None: ...

    def finish_run(self, *, payload: Mapping[str, Any]) -> None: ...

    def fail_run(self, *, payload: Mapping[str, Any]) -> None: ...

    def cancel_run(self, *, payload: Mapping[str, Any]) -> None: ...

    def binding(self) -> Mapping[str, Any] | None: ...

    def close(self) -> None: ...


class NullStepJournal:
    """The no-durable implementation: every operation is a no-op."""

    enabled = False

    def start_run(self, *, metadata: Mapping[str, Any]) -> JournalBinding:
        raise StepJournalError("the null step journal does not create a run")

    def run_started(self, *, payload: Mapping[str, Any]) -> JournalBinding:
        raise StepJournalError("the null step journal does not start a run")

    def turn_started(self, *, turn: int, attempt: int, payload: Mapping[str, Any]) -> None:
        return None

    def turn_waiting(
        self,
        *,
        turn: int,
        attempt: int,
        payload: Mapping[str, Any],
        wait_ref: Mapping[str, Any] | None = None,
    ) -> None:
        return None

    def turn_finished(self, *, turn: int, attempt: int, payload: Mapping[str, Any]) -> None:
        return None

    def turn_failed(self, *, turn: int, attempt: int, payload: Mapping[str, Any]) -> None:
        return None

    def tool_planned(
        self, *, step: ToolStep, input_digest: str, payload: Mapping[str, Any]
    ) -> None:
        return None

    def tool_authorized(
        self, *, step: ToolStep, input_digest: str, payload: Mapping[str, Any]
    ) -> None:
        return None

    def tool_effect_started(
        self, *, step: ToolStep, payload: Mapping[str, Any]
    ) -> int:
        return 1

    def tool_retry_started(
        self,
        *,
        step: ToolStep,
        previous_attempt: int,
        payload: Mapping[str, Any],
    ) -> int:
        return max(1, previous_attempt + 1)

    def tool_cancelled(
        self, *, step: ToolStep, outcome: str, payload: Mapping[str, Any]
    ) -> None:
        return None

    def tool_completed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
    ) -> None:
        return None

    def tool_step_finished(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        outcome: str = "finished",
    ) -> None:
        return None

    def tool_step_failed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None:
        return None

    def tool_adopted(
        self,
        *,
        step: ToolStep,
        attempt: int,
        result: Mapping[str, Any],
        result_digest: str,
        result_is_error: bool,
        duration_ms: int,
        payload: Mapping[str, Any],
        input_digest: str | None = None,
    ) -> None:
        return None

    def replay_tool_result(self, *, tool_call_id: str) -> tuple[bool, Any]:
        return False, None

    def tool_failed(
        self,
        *,
        step: ToolStep,
        attempt: int,
        error_class: str,
        ambiguous: bool,
        payload: Mapping[str, Any],
    ) -> None:
        return None

    def checkpoint_created(
        self,
        *,
        checkpoint_id: str,
        record_index: int,
        transcript_digest: str,
        sequence_before: int,
        payload: Mapping[str, Any],
    ) -> None:
        return None

    def finish_run(self, *, payload: Mapping[str, Any]) -> None:
        return None

    def fail_run(self, *, payload: Mapping[str, Any]) -> None:
        return None

    def cancel_run(self, *, payload: Mapping[str, Any]) -> None:
        return None

    def binding(self) -> Mapping[str, Any] | None:
        return None

    def close(self) -> None:
        return None


__all__ = [
    "JOURNAL_BINDING_SCHEMA",
    "STEP_PAYLOAD_SCHEMA",
    "JournalBinding",
    "NullStepJournal",
    "StepJournal",
    "StepJournalError",
    "TOOL_STEP_ID_MAX_CHARS",
    "ToolStep",
    "make_tool_step",
]
