"""Plan a durable runtime resume from transcript and journal evidence.

The planner is deliberately pure: it reads the transcript and a payload-included
journal snapshot, classifies each tool call, and returns decisions.  It never
writes a session, a journal, or a tool effect.  The runtime applies the
handler-free repair subset (``skip``/``finish``/``adopt``/``replay``); retry and
authorization remain explicit decisions so a later slice can execute them
without guessing from the transcript.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from permissions import digest_arguments
from providers.base import AssistantMessage, ToolResultBlock, ToolUseBlock, UserMessage
from resume_approval import ResumeApproval
from step_journal import ToolStep, make_tool_step
from tool_effects import AT_MOST_ONCE, IDEMPOTENT, READ_ONLY, resolve_effect_semantics


class ResumeConflictError(ValueError):
    """The journal and transcript cannot be reconciled without guessing."""


@dataclass(frozen=True)
class JournalEvent:
    """The small, durable part of one journal event the planner needs."""

    sequence: int
    event_type: str
    step_id: str
    payload: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "JournalEvent":
        sequence = value.get("sequence")
        event_type = value.get("event_type")
        step_id = value.get("step_id")
        payload = value.get("payload", {})
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ResumeConflictError("journal event sequence is invalid")
        if not isinstance(event_type, str) or not event_type:
            raise ResumeConflictError("journal event type is invalid")
        if not isinstance(step_id, str) or not step_id:
            raise ResumeConflictError("journal event step id is invalid")
        if not isinstance(payload, Mapping):
            raise ResumeConflictError("journal event payload is invalid")
        return cls(
            sequence=sequence,
            event_type=event_type,
            step_id=step_id,
            payload=dict(payload),
        )


@dataclass(frozen=True)
class ToolCall:
    turn: int
    ordinal: int
    call_id: str
    name: str
    step: ToolStep
    input_digest: str = ""


@dataclass(frozen=True)
class ResumeDecision:
    step_id: str
    call_id: str
    tool: str
    kind: str
    reason: str
    attempt: int | None = None
    result_digest: str | None = None
    input_digest: str | None = None
    effect_semantics: str | None = None
    approval_id: str | None = None
    approver_id: str | None = None
    approval_expires_at: int | None = None
    allow_ambiguous_retry: bool = False
    journal_step_started: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "call_id": self.call_id,
            "tool": self.tool,
            "kind": self.kind,
            "reason": self.reason,
            "attempt": self.attempt,
            "result_digest": self.result_digest,
            "input_digest": self.input_digest,
            "effect_semantics": self.effect_semantics,
            "approval_id": self.approval_id,
            "approver_id": self.approver_id,
            "approval_expires_at": self.approval_expires_at,
            "allow_ambiguous_retry": self.allow_ambiguous_retry,
            "journal_step_started": self.journal_step_started,
        }


@dataclass(frozen=True)
class ResumePlan:
    run_id: str
    decisions: tuple[ResumeDecision, ...]
    conflicts: tuple[str, ...]
    completed_turns: int
    transcript_turns: int
    tool_calls: int
    journal_only: bool = True
    resume_epoch: int = 0
    fenced: bool = False
    #: The trailing assistant turn that was generated but never finished.
    #: Explicit authorize/retry execution belongs to this turn; the runtime
    #: must finish it before generating another assistant message.
    pending_turn: int | None = None
    pending_turn_attempt: int | None = None

    @property
    def safe_to_resume(self) -> bool:
        """True only when every call is already resolved by matching evidence.

        This is intentionally the conservative, no-repair boundary.  A plan
        that needs a handler-free repair is still resumable, but it is not
        "safe" in the sense that a caller may skip reconciliation entirely.
        """
        return not self.conflicts and all(
            decision.kind == "skip" for decision in self.decisions
        )

    @property
    def can_resume(self) -> bool:
        """True when every decision is reconcilable without guessing.

        ``finish``/``adopt``/``replay`` are handler-free repairs.
        ``authorize``/``retry`` are explicit execution decisions: the planner
        has already required signed approval for every mutating call and for
        every ambiguous retry, and the runtime re-verifies that approval after
        hooks immediately before the handler.  A ``fail``/``conflict``
        decision still refuses the whole resume.
        """
        return not self.conflicts and all(
            decision.kind
            in {"skip", "finish", "adopt", "replay", "authorize", "retry"}
            for decision in self.decisions
        )

    @property
    def requires_execution(self) -> bool:
        return any(
            decision.kind in {"authorize", "retry"} for decision in self.decisions
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": "northstar.resume-plan.v1",
            "run_id": self.run_id,
            "decisions": [decision.as_dict() for decision in self.decisions],
            "conflicts": list(self.conflicts),
            "completed_turns": self.completed_turns,
            "transcript_turns": self.transcript_turns,
            "tool_calls": self.tool_calls,
            "journal_only": self.journal_only,
            "resume_epoch": self.resume_epoch,
            "fenced": self.fenced,
            "safe_to_resume": self.safe_to_resume,
            "can_resume": self.can_resume,
            "requires_execution": self.requires_execution,
            "pending_turn": self.pending_turn,
            "pending_turn_attempt": self.pending_turn_attempt,
        }


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def tool_result_projection(block: ToolResultBlock) -> dict[str, Any]:
    """The provider-visible result projection used by the runtime journal."""
    return {
        "tool_use_id": block.tool_use_id,
        "content": block.content,
        "is_error": bool(block.is_error),
    }


def tool_result_digest(block: ToolResultBlock) -> str:
    return _digest(tool_result_projection(block))


def tool_calls(transcript: Sequence[Any]) -> list[ToolCall]:
    """Return the tool calls in assistant order, with durable step identities."""
    calls: list[ToolCall] = []
    turn = 0
    for message in transcript:
        if not isinstance(message, AssistantMessage):
            continue
        turn += 1
        ordinal = 0
        for block in message.content:
            if not isinstance(block, ToolUseBlock):
                continue
            if not block.id:
                raise ResumeConflictError("tool call has no id")
            step = make_tool_step(
                turn=turn,
                ordinal=ordinal,
                call_id=block.id,
                tool=block.name or "unknown",
            )
            calls.append(
                ToolCall(
                    turn=turn,
                    ordinal=ordinal,
                    call_id=block.id,
                    name=block.name or "unknown",
                    step=step,
                    input_digest=digest_arguments(block.input),
                )
            )
            ordinal += 1
    return calls


def tool_results(
    transcript: Sequence[Any],
) -> tuple[dict[str, ToolResultBlock], list[str]]:
    """Return transcript results by call id, plus duplicate/malformed conflicts."""
    results: dict[str, ToolResultBlock] = {}
    conflicts: list[str] = []
    for message in transcript:
        if not isinstance(message, UserMessage):
            continue
        for block in message.content:
            if not isinstance(block, ToolResultBlock):
                continue
            call_id = block.tool_use_id
            if not call_id:
                conflicts.append("tool result has no tool_use_id")
                continue
            if call_id in results:
                conflicts.append(f"tool result {call_id!r} appears more than once")
                continue
            results[call_id] = block
    return results, conflicts


def _events_by_step(
    events: Sequence[Mapping[str, Any] | JournalEvent],
) -> dict[str, list[JournalEvent]]:
    grouped: dict[str, list[JournalEvent]] = {}
    for raw in events:
        event = raw if isinstance(raw, JournalEvent) else JournalEvent.from_mapping(raw)
        grouped.setdefault(event.step_id, []).append(event)
    for items in grouped.values():
        items.sort(key=lambda event: event.sequence)
    return grouped


def _last(events: Sequence[JournalEvent], event_type: str) -> JournalEvent | None:
    found = [event for event in events if event.event_type == event_type]
    return found[-1] if found else None


def _attempt(event: JournalEvent | None) -> int | None:
    if event is None:
        return None
    value = event.payload.get("attempt")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return None


def _result_digest(event: JournalEvent | None) -> str | None:
    if event is None:
        return None
    value = event.payload.get("result_digest")
    return value if isinstance(value, str) else None


def _is_read_only(spec: Any) -> bool:
    # Effect semantics, not permission mutability: a trusted MCP readOnlyHint
    # tool stays mutating for --allow-tool but is safe to retry as a read.
    return resolve_effect_semantics(spec) == READ_ONLY


def _lookup_spec(tool_specs: Mapping[str, Any] | Any, name: str) -> Any:
    if tool_specs is None:
        return None
    if isinstance(tool_specs, Mapping):
        return tool_specs.get(name)
    getter = getattr(tool_specs, "get", None)
    return getter(name) if callable(getter) else None


def _tool_schema_digest(spec: Any) -> str | None:
    snapshot = getattr(spec, "schema_snapshot", None)
    if callable(snapshot):
        schema = snapshot()
    else:
        schema = getattr(spec, "input_schema", None)
    if schema is None:
        return None
    try:
        return digest_arguments(schema)
    except ValueError:
        return None


def _continuity_conflict(
    call: ToolCall,
    events: Sequence[JournalEvent],
    *,
    tool_specs: Mapping[str, Any] | Any,
) -> str | None:
    """Reject a resume whose transcript no longer matches durable evidence.

    A journal event is a promise about the exact call that was planned and
    authorized.  If the provider transcript has since changed the arguments,
    the tool name, the schema, or the mutability contract, replaying or
    adopting the old result would attach the wrong effect to the new call.
    Old journals that predate a field are accepted only when that field is
    absent; a present field must match exactly.
    """
    planned = _last(events, "step.planned")
    planned_payload = planned.payload if planned is not None else {}
    planned_digest = planned_payload.get("input_digest")
    if planned_digest is not None and planned_digest != call.input_digest:
        return "transcript input digest does not match the journal's planned input"

    spec = _lookup_spec(tool_specs, call.name)
    schema_digest = _tool_schema_digest(spec)
    kind = getattr(spec, "kind", None) if spec is not None else None
    is_mutating = (
        bool(getattr(spec, "is_mutating", True)) if spec is not None else None
    )
    current_effect = resolve_effect_semantics(spec)
    for event in events:
        payload = event.payload
        journal_tool = payload.get("tool")
        if journal_tool is not None and journal_tool != call.name:
            return (
                f"journal tool {journal_tool!r} does not match transcript "
                f"tool {call.name!r}"
            )
        if spec is None:
            continue
        journal_kind = payload.get("tool_kind")
        if journal_kind is not None and journal_kind != kind:
            return (
                f"journal tool kind {journal_kind!r} does not match current "
                f"kind {kind!r}"
            )
        journal_mutating = payload.get("tool_is_mutating")
        if journal_mutating is not None and (
            not isinstance(journal_mutating, bool)
            or journal_mutating != is_mutating
        ):
            return "journal tool mutability does not match the current tool contract"
        journal_effect = payload.get("tool_side_effect")
        if journal_effect is not None and journal_effect != current_effect:
            return (
                "journal tool effect semantics does not match the current "
                "tool contract"
            )
        journal_schema = payload.get("tool_schema_digest")
        if (
            journal_schema is not None
            and schema_digest is not None
            and journal_schema != schema_digest
        ):
            return "journal tool schema digest does not match the current tool schema"

    authorized = _last(events, "step.started")
    effect = _last(events, "tool.started")
    authorized_digest = (
        authorized.payload.get("input_digest") if authorized is not None else None
    )
    effect_digest = effect.payload.get("input_digest") if effect is not None else None
    if (
        authorized_digest is not None
        and effect_digest is not None
        and authorized_digest != effect_digest
    ):
        return "journal authorization and effect input digests disagree"
    return None


def _decision(
    call: ToolCall,
    kind: str,
    reason: str,
    *,
    attempt: int | None = None,
    result_digest: str | None = None,
    effect_semantics: str | None = None,
    approval: ResumeApproval | None = None,
    journal_step_started: bool = False,
) -> ResumeDecision:
    return ResumeDecision(
        step_id=call.step.step_id,
        call_id=call.call_id,
        tool=call.name,
        kind=kind,
        reason=reason,
        attempt=attempt,
        result_digest=result_digest,
        input_digest=call.input_digest,
        effect_semantics=effect_semantics,
        approval_id=approval.approval_id if approval is not None else None,
        approver_id=approval.approver_id if approval is not None else None,
        approval_expires_at=(
            approval.expires_at if approval is not None else None
        ),
        allow_ambiguous_retry=(
            approval.allow_ambiguous_retry if approval is not None else False
        ),
        journal_step_started=journal_step_started,
    )


def _approval_for_call(
    call: ToolCall,
    approvals: Mapping[str, ResumeApproval],
) -> ResumeApproval | None:
    approval = approvals.get(call.step.step_id)
    if approval is None:
        approval = approvals.get(call.call_id)
    if approval is None:
        return None
    if (
        approval.step_id != call.step.step_id
        or approval.call_id != call.call_id
        or approval.tool_name != call.name
    ):
        return None
    return approval


def _classify_call(
    call: ToolCall,
    events: Sequence[JournalEvent],
    result: ToolResultBlock | None,
    *,
    tool_specs: Mapping[str, Any] | Any,
    retry_ambiguous: bool,
    retry_tools: Sequence[str],
    approvals: Mapping[str, ResumeApproval],
) -> ResumeDecision:
    trusted = result is not None and not result.synthetic
    transcript_digest = tool_result_digest(result) if trusted else None
    # ``resume.tool_retry_started`` opens a new attempt without pretending
    # that the old effect succeeded.  It must participate in attempt matching;
    # otherwise a retry that completed at attempt 2 would look like a conflict
    # against the original attempt 1 on the next resume.
    tool_events = [
        event
        for event in events
        if event.event_type.startswith("tool.")
        or event.event_type == "resume.tool_retry_started"
    ]
    step_events = [
        event for event in events if event.event_type.startswith("step.")
    ]
    authorized = _last(step_events, "step.started")
    started = next(
        (
            event
            for event in reversed(tool_events)
            if event.event_type in {"tool.started", "resume.tool_retry_started"}
        ),
        None,
    )
    raw_completed = _last(tool_events, "tool.completed")
    if (
        raw_completed is not None
        and started is not None
        and raw_completed.sequence < started.sequence
    ):
        return _decision(
            call,
            "conflict",
            "tool.completed attempt does not match the last tool.started attempt",
            attempt=_attempt(started),
        )
    after_start = (
        [event for event in tool_events if event.sequence > started.sequence]
        if started is not None
        else tool_events
    )
    completed = _last(after_start, "tool.completed")
    failed = _last(after_start, "tool.failed")
    cancelled = _last(step_events, "step.cancelled")
    finished = _last(step_events, "step.finished")
    step_failed = _last(step_events, "step.failed")
    journal_effect = next(
        (
            event.payload.get("tool_side_effect")
            for event in reversed(events)
            if event.payload.get("tool_side_effect") is not None
        ),
        None,
    )

    continuity = _continuity_conflict(call, events, tool_specs=tool_specs)
    if continuity is not None:
        return _decision(call, "conflict", continuity)

    if cancelled is not None:
        if trusted:
            return _decision(
                call,
                "conflict",
                "journal cancelled the call but transcript has a real result",
            )
        if result is None:
            return _decision(
                call,
                "conflict",
                "journal cancelled the call but transcript has no result block",
            )
        return _decision(call, "skip", "call was cancelled and has no real result")

    if completed is not None and failed is not None:
        return _decision(
            call,
            "conflict",
            "journal has both tool.completed and tool.failed for the same step",
        )

    if completed is not None:
        if step_failed is not None:
            return _decision(
                call,
                "conflict",
                "journal has both tool.completed and step.failed",
            )
        if started is not None and _attempt(completed) != _attempt(started):
            return _decision(
                call,
                "conflict",
                "tool.completed attempt does not match the last tool.started attempt",
                attempt=_attempt(completed),
            )
        if not trusted:
            return _decision(
                call,
                "replay",
                "journal completed the effect but transcript has no real result",
                attempt=_attempt(completed),
                result_digest=_result_digest(completed),
            )
        if _result_digest(completed) != transcript_digest:
            return _decision(
                call,
                "conflict",
                "transcript result digest does not match journal result digest",
                attempt=_attempt(completed),
                result_digest=transcript_digest,
            )
        if finished is None:
            return _decision(
                call,
                "finish",
                "journal completed the tool but lacks step.finished",
                attempt=_attempt(completed),
                result_digest=transcript_digest,
            )
        return _decision(
            call,
            "skip",
            "journal and transcript agree the tool completed",
            attempt=_attempt(completed),
            result_digest=transcript_digest,
        )

    if failed is not None:
        ambiguous = bool(failed.payload.get("ambiguous"))
        if started is not None and _attempt(failed) != _attempt(started):
            return _decision(
                call,
                "conflict",
                "tool.failed attempt does not match the last tool.started attempt",
                attempt=_attempt(failed),
            )
        if not ambiguous:
            if trusted:
                return _decision(
                    call,
                    "conflict",
                    "journal failed the call but transcript has a real result",
                )
            if result is None:
                return _decision(
                    call,
                    "conflict",
                    "journal failed the call but transcript has no result block",
                )
            if step_failed is None:
                return _decision(
                    call,
                    "finish",
                    "journal failed the tool but lacks step.failed",
                    attempt=_attempt(failed),
                )
            return _decision(
                call,
                "skip",
                "call failed non-ambiguously and has no real result",
                attempt=_attempt(failed),
            )
        if trusted:
            if step_failed is not None:
                return _decision(
                    call,
                    "conflict",
                    "ambiguous failed step is already terminal but transcript has a result",
                )
            return _decision(
                call,
                "adopt",
                "transcript resolves an ambiguous journal failure",
                attempt=_attempt(failed),
                result_digest=transcript_digest,
            )
        if authorized is None:
            return _decision(
                call,
                "conflict",
                "tool failure exists without step.started",
                attempt=_attempt(failed),
            )
        return _retry_or_fail(
            call,
            failed,
            tool_specs=tool_specs,
            retry_ambiguous=retry_ambiguous,
            retry_tools=retry_tools,
            reason="journal has an ambiguous failed effect and no real result",
            journal_effect=journal_effect,
            approvals=approvals,
        )

    if started is not None:
        if trusted:
            if step_failed is not None:
                return _decision(
                    call,
                    "conflict",
                    "open tool effect has a terminal step.failed but transcript has a result",
                )
            return _decision(
                call,
                "adopt",
                "transcript has a result for an open journal effect",
                attempt=_attempt(started),
                result_digest=transcript_digest,
            )
        if authorized is None:
            return _decision(
                call,
                "conflict",
                "tool effect exists without step.started",
                attempt=_attempt(started),
            )
        return _retry_or_fail(
            call,
            started,
            tool_specs=tool_specs,
            retry_ambiguous=retry_ambiguous,
            retry_tools=retry_tools,
            reason="journal opened a tool effect but has no terminal result",
            journal_effect=journal_effect,
            approvals=approvals,
        )

    if step_failed is not None:
        if trusted:
            return _decision(
                call,
                "conflict",
                "journal has a failed step but transcript has a real result",
            )
        if result is None:
            return _decision(
                call,
                "conflict",
                "journal has a failed step but transcript has no result block",
            )
        return _decision(
            call,
            "skip",
            "step already failed and has no real result",
        )

    if finished is not None:
        return _decision(
            call,
            "conflict",
            "journal has step.finished without a terminal tool effect",
        )

    if trusted:
        return _decision(
            call,
            "conflict",
            "transcript has a real result but journal has no effect event",
        )

    approval = _approval_for_call(call, approvals)
    spec = _lookup_spec(tool_specs, call.name)
    if spec is None:
        return _decision(
            call,
            "fail",
            "tool is no longer registered; resume execution is unsafe",
            effect_semantics=AT_MOST_ONCE,
        )
    semantics = resolve_effect_semantics(spec)
    if not _is_read_only(spec) and approval is None:
        return _decision(
            call,
            "fail",
            "mutating authorize needs a signed resume approval",
            effect_semantics=semantics,
        )
    if authorized is None:
        return _decision(
            call,
            "authorize",
            "journal has no event for the call; re-authorize before executing",
            effect_semantics=semantics,
            approval=approval,
            journal_step_started=False,
        )
    return _decision(
        call,
        "authorize",
        "journal has authorization but no effect; re-authorize before executing",
        effect_semantics=semantics,
        approval=approval,
        journal_step_started=True,
    )


def _retry_or_fail(
    call: ToolCall,
    event: JournalEvent,
    *,
    tool_specs: Mapping[str, Any] | Any,
    retry_ambiguous: bool,
    retry_tools: Sequence[str],
    reason: str,
    journal_effect: str | None,
    approvals: Mapping[str, ResumeApproval],
) -> ResumeDecision:
    attempt = _attempt(event)
    if attempt is None:
        return _decision(
            call,
            "fail",
            reason + "; retry evidence has no valid attempt number",
        )
    spec = _lookup_spec(tool_specs, call.name)
    if spec is None:
        return _decision(
            call,
            "fail",
            reason + "; tool is no longer registered",
            attempt=attempt,
            effect_semantics=AT_MOST_ONCE,
        )
    semantics = resolve_effect_semantics(spec)
    if semantics == AT_MOST_ONCE:
        # Durable retry is at-least-once.  An at-most-once effect that may
        # already have happened cannot be re-issued: an approval cannot turn
        # an unknown external outcome into a safe repeat.  The operator must
        # reconcile the receiver and start a new run.
        return _decision(
            call,
            "fail",
            reason
            + "; at-most-once tool cannot be retried after an ambiguous effect",
            attempt=attempt,
            effect_semantics=semantics,
        )
    if semantics == IDEMPOTENT and journal_effect != IDEMPOTENT:
        # A declaration on the current registry is not evidence that the
        # interrupted attempt was safe to repeat.  Old journals predate the
        # field, and a tool may have been re-declared since; only a journal
        # that positively recorded ``idempotent`` may authorize a retry.
        return _decision(
            call,
            "fail",
            reason
            + "; journal does not record idempotent effect semantics",
            attempt=attempt,
            effect_semantics=semantics,
        )
    read_only = _is_read_only(spec)
    approval = _approval_for_call(call, approvals)
    allowed = retry_ambiguous and (
        read_only or call.name in set(retry_tools)
    )
    if not allowed:
        return _decision(
            call,
            "fail",
            reason
            + "; retry needs --resume-retry-ambiguous and a matching retry tool",
            attempt=attempt,
            effect_semantics=semantics,
        )
    if not read_only:
        if approval is None:
            return _decision(
                call,
                "fail",
                reason + "; mutating retry needs a signed resume approval",
                attempt=attempt,
                effect_semantics=semantics,
            )
        if not approval.allow_ambiguous_retry:
            return _decision(
                call,
                "fail",
                reason + "; the approval does not allow ambiguous retry",
                attempt=attempt,
                effect_semantics=semantics,
            )
    return _decision(
        call,
        "retry",
        reason + "; explicit retry is allowed",
        attempt=attempt,
        effect_semantics=semantics,
        approval=approval,
        journal_step_started=True,
    )


def build_resume_plan(
    *,
    run_id: str,
    transcript: Sequence[Any],
    events: Sequence[Mapping[str, Any] | JournalEvent],
    tool_specs: Mapping[str, Any] | Any = None,
    retry_ambiguous: bool = False,
    retry_tools: Sequence[str] = (),
    approvals: Mapping[str, ResumeApproval] | None = None,
    resume_epoch: int = 0,
    fenced: bool = False,
) -> ResumePlan:
    """Classify every transcript tool call against the journal.

    ``tool_specs`` may be a name -> ToolSpec mapping or a registry exposing
    ``get(name)``.  Missing metadata is treated as unsafe to retry.
    """
    approvals = dict(approvals or {})
    calls = tool_calls(transcript)
    results, conflicts = tool_results(transcript)
    grouped = _events_by_step(events)
    call_ids = {call.call_id for call in calls}
    call_step_ids = {call.step.step_id for call in calls}
    for call_id in results:
        if call_id not in call_ids:
            conflicts.append(
                f"transcript has a tool result for {call_id!r} without a tool call"
            )
    for step_id in grouped:
        if step_id.startswith("tool:") and step_id not in call_step_ids:
            conflicts.append(
                f"journal has tool step {step_id!r} without a transcript tool call"
            )
    decisions: list[ResumeDecision] = []
    seen: set[str] = set()
    for call in calls:
        if call.call_id in seen:
            conflicts.append(f"tool call id {call.call_id!r} is duplicated")
            continue
        seen.add(call.call_id)
        decisions.append(
            _classify_call(
                call,
                grouped.get(call.step.step_id, ()),
                results.get(call.call_id),
                tool_specs=tool_specs,
                retry_ambiguous=retry_ambiguous,
                retry_tools=retry_tools,
                approvals=approvals,
            )
        )
    completed_turns = 0
    pending_turn: int | None = None
    pending_turn_attempt: int | None = None
    transcript_turns = sum(
        1 for message in transcript if isinstance(message, AssistantMessage)
    )
    for step_id, items in grouped.items():
        if not step_id.startswith("turn:"):
            continue
        try:
            turn_number = int(step_id.split(":", 1)[1])
        except (IndexError, ValueError):
            conflicts.append(f"turn step id is malformed: {step_id!r}")
            continue
        if turn_number < 1:
            conflicts.append(f"turn step id is malformed: {step_id!r}")
            continue
        if turn_number > transcript_turns:
            conflicts.append(
                f"journal turn {step_id!r} has no matching assistant turn in the transcript"
            )
        finished = [
            event for event in items if event.event_type == "step.finished"
        ]
        if not finished:
            started = [
                event for event in items if event.event_type == "step.started"
            ]
            if (
                turn_number == transcript_turns
                and pending_turn is None
                and started
            ):
                pending_turn = turn_number
                pending_turn_attempt = _attempt(started[-1]) or 1
            else:
                conflicts.append(f"journal turn {step_id!r} is not finished")
        for event in finished:
            transcript_len = event.payload.get("transcript_len")
            if (
                isinstance(transcript_len, int)
                and not isinstance(transcript_len, bool)
                and transcript_len > len(transcript)
            ):
                conflicts.append(
                    f"journal turn {step_id!r} claims {transcript_len} transcript "
                    f"messages but the transcript has {len(transcript)}"
                )
        if finished:
            completed_turns = max(completed_turns, turn_number)
    if completed_turns > transcript_turns:
        conflicts.append(
            f"journal has {completed_turns} completed turns but the transcript "
            f"has {transcript_turns} assistant turns"
        )
    call_turns = {call.call_id: call.turn for call in calls}
    execution_decisions = [
        decision
        for decision in decisions
        if decision.kind in {"authorize", "retry"}
    ]
    if pending_turn is not None:
        if completed_turns + 1 != transcript_turns:
            conflicts.append(
                "the unfinished turn is not the single trailing assistant turn"
            )
        pending_decisions = [
            decision
            for decision in decisions
            if call_turns.get(decision.call_id) == pending_turn
        ]
        if not pending_decisions:
            conflicts.append("the unfinished turn has no transcript tool calls")
        if not any(
            decision.kind in {"authorize", "retry", "fail", "conflict"}
            for decision in pending_decisions
        ):
            conflicts.append(
                "the unfinished turn has no explicit authorize/retry decision"
            )
    elif execution_decisions:
        conflicts.append(
            "authorize/retry decisions exist outside an unfinished trailing turn"
        )
    return ResumePlan(
        run_id=run_id,
        decisions=tuple(decisions),
        conflicts=tuple(conflicts),
        completed_turns=completed_turns,
        transcript_turns=transcript_turns,
        tool_calls=len(calls),
        journal_only=True,
        resume_epoch=resume_epoch,
        fenced=fenced,
        pending_turn=pending_turn,
        pending_turn_attempt=pending_turn_attempt,
    )


__all__ = [
    "JournalEvent",
    "ResumeConflictError",
    "ResumeDecision",
    "ResumePlan",
    "ToolCall",
    "build_resume_plan",
    "tool_calls",
    "tool_results",
    "tool_result_digest",
    "tool_result_projection",
]
