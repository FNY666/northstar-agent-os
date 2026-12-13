"""Pure resume-plan classification tests (v1c)."""
from __future__ import annotations

import unittest

from permissions import digest_arguments
from providers.base import AssistantMessage, ToolResultBlock, ToolUseBlock, UserMessage
from resume_approval import ResumeApproval
from resume_planner import (
    ResumeConflictError,
    build_resume_plan,
    tool_result_digest,
)
from tools import ToolSpec


def _spec(
    name: str = "Read",
    *,
    kind: str = "read",
    mutating: bool = False,
    idempotent: bool = False,
    side_effect: str | None = None,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=name,
        input_schema={"type": "object", "properties": {}},
        handler=lambda _payload, _context: None,
        kind=kind,
        is_mutating=mutating,
        side_effect_semantics=(
            side_effect if side_effect is not None
            else "idempotent" if idempotent
            else "auto"
        ),
    )


def _transcript(
    *,
    call_id: str = "c1",
    tool: str = "Read",
    input: dict | None = None,
    result: ToolResultBlock | None = None,
) -> list:
    messages = [
        AssistantMessage(
            content=(
                ToolUseBlock(id=call_id, name=tool, input={} if input is None else input),
            )
        )
    ]
    if result is not None:
        messages.append(UserMessage(content=(result,)))
    return messages


def _events(
    *,
    call_id: str = "c1",
    attempt: int = 1,
    completed: bool = False,
    failed: bool = False,
    ambiguous: bool = False,
    started: bool = True,
    planned: bool = True,
    finished: bool = False,
    step_failed: bool = False,
    retry_started: int | None = None,
    result_digest: str | None = None,
    input_digest: str | None = None,
    tool: str | None = None,
    tool_kind: str | None = None,
    tool_is_mutating: bool | None = None,
    tool_side_effect: str | None = None,
    tool_schema_digest: str | None = None,
) -> list[dict]:
    step_id = f"tool:1:0:{call_id}"
    events: list[dict] = []
    sequence = 1
    input_digest = digest_arguments({}) if input_digest is None else input_digest

    def contract() -> dict:
        payload: dict = {"input_digest": input_digest}
        if tool is not None:
            payload["tool"] = tool
        if tool_kind is not None:
            payload["tool_kind"] = tool_kind
        if tool_is_mutating is not None:
            payload["tool_is_mutating"] = tool_is_mutating
        if tool_side_effect is not None:
            payload["tool_side_effect"] = tool_side_effect
        if tool_schema_digest is not None:
            payload["tool_schema_digest"] = tool_schema_digest
        return payload

    if planned:
        events.append(
            {
                "sequence": sequence,
                "event_type": "step.planned",
                "step_id": step_id,
                "payload": {"attempt": 1, **contract()},
            }
        )
        sequence += 1
    if started:
        events.append(
            {
                "sequence": sequence,
                "event_type": "step.started",
                "step_id": step_id,
                "payload": {"attempt": 1, **contract()},
            }
        )
        sequence += 1
        events.append(
            {
                "sequence": sequence,
                "event_type": "tool.started",
                "step_id": step_id,
                "payload": {"attempt": attempt, **contract()},
            }
        )
        sequence += 1
    if completed:
        events.append(
            {
                "sequence": sequence,
                "event_type": "tool.completed",
                "step_id": step_id,
                "payload": {"attempt": attempt, "result_digest": result_digest},
            }
        )
        sequence += 1
    if failed:
        events.append(
            {
                "sequence": sequence,
                "event_type": "tool.failed",
                "step_id": step_id,
                "payload": {"attempt": attempt, "ambiguous": ambiguous},
            }
        )
        sequence += 1
    if finished:
        events.append(
            {
                "sequence": sequence,
                "event_type": "step.finished",
                "step_id": step_id,
                "payload": {"attempt": attempt},
            }
        )
        sequence += 1
    if step_failed:
        events.append(
            {
                "sequence": sequence,
                "event_type": "step.failed",
                "step_id": step_id,
                "payload": {"attempt": attempt},
            }
        )
        sequence += 1
    if retry_started is not None:
        events.append(
            {
                "sequence": sequence,
                "event_type": "resume.tool_retry_started",
                "step_id": step_id,
                "payload": {
                    "attempt": retry_started,
                    "previous_attempt": attempt,
                    "input_digest": input_digest,
                },
            }
        )
    return events


def _pending_turn(*, turn: int = 1, attempt: int = 1) -> list[dict]:
    """The trailing assistant turn was authorized but never finished."""
    return [
        {
            "sequence": 90 + turn,
            "event_type": "step.started",
            "step_id": f"turn:{turn}",
            "payload": {"attempt": attempt, "transcript_len": 1},
        }
    ]


def _approval(
    *,
    call_id: str = "c1",
    tool: str = "Read",
    input_digest: str | None = None,
    allow_ambiguous_retry: bool = True,
    approver_id: str = "operator-1",
) -> ResumeApproval:
    return ResumeApproval(
        approval_id=f"approval-{call_id}",
        approver_id=approver_id,
        run_id="run-1",
        step_id=f"tool:1:0:{call_id}",
        call_id=call_id,
        tool_name=tool,
        input_digest=(
            digest_arguments({}) if input_digest is None else input_digest
        ),
        expires_at=4102444800,
        allow_ambiguous_retry=allow_ambiguous_retry,
    )


class ResumePlannerTests(unittest.TestCase):
    def _plan(
        self,
        transcript,
        events,
        *,
        tool_specs=None,
        retry_ambiguous=False,
        retry_tools=(),
        approvals=None,
    ):
        return build_resume_plan(
            run_id="run-1",
            transcript=transcript,
            events=events,
            tool_specs=tool_specs or {"Read": _spec()},
            retry_ambiguous=retry_ambiguous,
            retry_tools=retry_tools,
            approvals=approvals,
        )

    def test_matching_completed_evidence_is_safe_skip(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(result=result),
            _events(completed=True, finished=True, result_digest=tool_result_digest(result)),
        )
        self.assertTrue(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "skip")
        self.assertEqual(plan.completed_turns, 0)

    def test_completed_without_transcript_result_requires_replay(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(),
            _events(completed=True, finished=True, result_digest=tool_result_digest(result)),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "replay")

    def test_completed_digest_mismatch_is_a_conflict(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(result=result),
            _events(completed=True, finished=True, result_digest="sha256:" + "0" * 64),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")

    def test_completed_without_step_finished_requires_repair(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(result=result),
            _events(completed=True, result_digest=tool_result_digest(result)),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "finish")

    def test_open_effect_with_transcript_result_is_adoptable(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(_transcript(result=result), _events())
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "adopt")

    def test_open_effect_read_only_is_retryable_with_explicit_flag(self) -> None:
        plan = self._plan(
            _transcript(),
            _events() + _pending_turn(),
            retry_ambiguous=True,
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertTrue(plan.requires_execution)
        self.assertEqual(plan.decisions[0].kind, "retry")
        self.assertEqual(plan.pending_turn, 1)
        self.assertEqual(plan.pending_turn_attempt, 1)

    def test_trusted_mcp_read_only_retries_despite_mutating_permission(self) -> None:
        plan = self._plan(
            _transcript(),
            _events() + _pending_turn(),
            tool_specs={
                "Read": _spec(
                    "Read", kind="other", mutating=True, side_effect="read_only"
                )
            },
            retry_ambiguous=True,
        )
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "retry")
        self.assertEqual(plan.decisions[0].effect_semantics, "read_only")
        self.assertIsNone(plan.decisions[0].approval_id)

    def test_open_effect_mutating_is_denied_without_explicit_permission(self) -> None:
        plan = self._plan(
            _transcript(tool="Write"),
            _events(),
            tool_specs={"Write": _spec("Write", kind="write", mutating=True)},
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")

    def test_open_effect_without_step_started_is_a_conflict(self) -> None:
        events = [
            event
            for event in _events()
            if event["event_type"] != "step.started"
        ]
        plan = self._plan(
            _transcript(),
            events + _pending_turn(),
            retry_ambiguous=True,
        )
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("without step.started", plan.decisions[0].reason)

    def test_retry_evidence_without_attempt_is_a_fail(self) -> None:
        events = _events()
        for event in events:
            if event["event_type"] == "tool.started":
                event["payload"].pop("attempt", None)
        plan = self._plan(
            _transcript(),
            events + _pending_turn(),
            retry_ambiguous=True,
        )
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertIn("no valid attempt number", plan.decisions[0].reason)

    def test_retry_started_supersedes_the_old_attempt_and_failure(self) -> None:
        plan = self._plan(
            _transcript(),
            _events(failed=True, ambiguous=True, retry_started=2)
            + _pending_turn(),
            retry_ambiguous=True,
            retry_tools=("Read",),
        )
        self.assertFalse(plan.conflicts)
        self.assertEqual(len(plan.decisions), 1)
        self.assertEqual(plan.decisions[0].kind, "retry")
        self.assertEqual(plan.decisions[0].attempt, 2)

    def test_open_effect_mutating_is_retryable_with_signed_approval(self) -> None:
        approval = _approval(tool="Write")
        plan = self._plan(
            _transcript(tool="Write"),
            _events(tool_side_effect="idempotent") + _pending_turn(),
            tool_specs={
                "Write": _spec("Write", kind="write", mutating=True, idempotent=True)
            },
            retry_ambiguous=True,
            retry_tools=("Write",),
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "retry")
        self.assertEqual(plan.decisions[0].approval_id, "approval-c1")
        self.assertEqual(plan.decisions[0].approver_id, "operator-1")
        self.assertTrue(plan.decisions[0].allow_ambiguous_retry)
        self.assertEqual(plan.decisions[0].effect_semantics, "idempotent")

    def test_open_effect_mutating_retry_requires_ambiguous_approval(self) -> None:
        approval = _approval(tool="Write", allow_ambiguous_retry=False)
        plan = self._plan(
            _transcript(tool="Write"),
            _events(tool_side_effect="idempotent") + _pending_turn(),
            tool_specs={
                "Write": _spec("Write", kind="write", mutating=True, idempotent=True)
            },
            retry_ambiguous=True,
            retry_tools=("Write",),
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertIn("does not allow ambiguous retry", plan.decisions[0].reason)

    def test_open_effect_mutating_retry_rejects_approval_for_other_tool(self) -> None:
        approval = _approval(tool="Read")
        plan = self._plan(
            _transcript(tool="Write"),
            _events(tool_side_effect="idempotent") + _pending_turn(),
            tool_specs={
                "Write": _spec("Write", kind="write", mutating=True, idempotent=True)
            },
            retry_ambiguous=True,
            retry_tools=("Write",),
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertIn("signed resume approval", plan.decisions[0].reason)

    def test_open_effect_at_most_once_refuses_retry_even_with_approval(self) -> None:
        approval = _approval(tool="Write")
        plan = self._plan(
            _transcript(tool="Write"),
            _events() + _pending_turn(),
            tool_specs={"Write": _spec("Write", kind="write", mutating=True)},
            retry_ambiguous=True,
            retry_tools=("Write",),
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertEqual(plan.decisions[0].effect_semantics, "at_most_once")
        self.assertIn("at-most-once tool cannot be retried", plan.decisions[0].reason)

    def test_idempotent_declaration_without_journal_evidence_is_refused(self) -> None:
        approval = _approval(tool="Write")
        plan = self._plan(
            _transcript(tool="Write"),
            _events() + _pending_turn(),
            tool_specs={
                "Write": _spec("Write", kind="write", mutating=True, idempotent=True)
            },
            retry_ambiguous=True,
            retry_tools=("Write",),
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertIn(
            "journal does not record idempotent", plan.decisions[0].reason
        )

    def test_journal_effect_semantics_mismatch_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(tool="Write"),
            _events(tool_side_effect="idempotent") + _pending_turn(),
            tool_specs={"Write": _spec("Write", kind="write", mutating=True)},
            retry_ambiguous=True,
            retry_tools=("Write",),
        )
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn(
            "effect semantics does not match", plan.decisions[0].reason
        )

    def test_authorize_records_effective_effect_semantics(self) -> None:
        plan = self._plan(
            _transcript(),
            _events(started=False) + _pending_turn(),
        )
        self.assertEqual(plan.decisions[0].kind, "authorize")
        self.assertEqual(plan.decisions[0].effect_semantics, "read_only")

    def test_authorization_without_effect_is_reauthorized(self) -> None:
        plan = self._plan(_transcript(), _events(started=False) + _pending_turn())
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertTrue(plan.requires_execution)
        self.assertEqual(plan.decisions[0].kind, "authorize")
        self.assertFalse(plan.decisions[0].journal_step_started)
        self.assertEqual(plan.pending_turn, 1)

    def test_mutating_authorization_requires_signed_approval(self) -> None:
        plan = self._plan(
            _transcript(tool="Write"),
            _events(started=False) + _pending_turn(),
            tool_specs={"Write": _spec("Write", kind="write", mutating=True)},
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "fail")
        self.assertIn("signed resume approval", plan.decisions[0].reason)

    def test_mutating_authorization_with_signed_approval_is_executable(self) -> None:
        approval = _approval(tool="Write")
        plan = self._plan(
            _transcript(tool="Write"),
            _events(started=False) + _pending_turn(),
            tool_specs={"Write": _spec("Write", kind="write", mutating=True)},
            approvals={approval.step_id: approval},
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "authorize")
        self.assertEqual(plan.decisions[0].approval_id, approval.approval_id)
        self.assertFalse(plan.decisions[0].journal_step_started)

    def test_transcript_result_without_journal_effect_is_a_conflict(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(_transcript(result=result), [])
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")

    def test_cancelled_call_is_skipped_without_a_real_result(self) -> None:
        synthetic = ToolResultBlock(
            tool_use_id="c1",
            content="denied",
            is_error=True,
            synthetic=True,
        )
        events = _events(started=False) + [
            {
                "sequence": 3,
                "event_type": "step.cancelled",
                "step_id": "tool:1:0:c1",
                "payload": {"attempt": 1, "outcome": "denied"},
            }
        ]
        plan = self._plan(_transcript(result=synthetic), events)
        self.assertTrue(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "skip")

    def test_non_ambiguous_failure_is_skipped_without_a_real_result(self) -> None:
        synthetic = ToolResultBlock(
            tool_use_id="c1",
            content="failed",
            is_error=True,
            synthetic=True,
        )
        plan = self._plan(
            _transcript(result=synthetic),
            _events(failed=True, step_failed=True),
        )
        self.assertTrue(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "skip")

    def test_resolved_journal_call_without_a_result_block_is_a_conflict(self) -> None:
        for events in (
            _events(failed=True, step_failed=True),
            _events(started=False)
            + [
                {
                    "sequence": 3,
                    "event_type": "step.cancelled",
                    "step_id": "tool:1:0:c1",
                    "payload": {"attempt": 1, "outcome": "denied"},
                }
            ],
        ):
            plan = self._plan(_transcript(), events)
            self.assertFalse(plan.safe_to_resume)
            self.assertEqual(plan.decisions[0].kind, "conflict")

    def test_ambiguous_failure_is_resolved_by_transcript_result(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(result=result),
            _events(failed=True, ambiguous=True),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "adopt")

    def test_step_finished_without_tool_effect_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(),
            [
                {
                    "sequence": 1,
                    "event_type": "step.finished",
                    "step_id": "tool:1:0:c1",
                    "payload": {"attempt": 1},
                }
            ],
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")

    def test_duplicate_call_id_is_a_conflict(self) -> None:
        transcript = _transcript() + [
            AssistantMessage(content=(ToolUseBlock(id="c1", name="Read", input={}),))
        ]
        plan = self._plan(transcript, [])
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(any("duplicated" in conflict for conflict in plan.conflicts))

    def test_synthetic_result_is_not_trusted_evidence(self) -> None:
        result = ToolResultBlock(
            tool_use_id="c1",
            content="interrupted",
            is_error=True,
            synthetic=True,
        )
        plan = self._plan(
            _transcript(result=result),
            _events() + _pending_turn(),
            retry_ambiguous=True,
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "retry")

    def test_journal_event_with_bad_sequence_is_rejected(self) -> None:
        with self.assertRaises(ResumeConflictError):
            self._plan(
                _transcript(),
                [{"sequence": 0, "event_type": "tool.started", "step_id": "tool:1:0:c1"}],
            )

    def test_journal_only_tool_step_is_a_conflict(self) -> None:
        plan = self._plan(
            [],
            _events(completed=True, finished=True),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(
            any("without a transcript tool call" in conflict for conflict in plan.conflicts)
        )

    def test_orphan_transcript_tool_result_is_a_conflict(self) -> None:
        plan = self._plan(
            [
                UserMessage(
                    content=(ToolResultBlock(tool_use_id="missing", content="ok"),)
                )
            ],
            [],
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(
            any("without a tool call" in conflict for conflict in plan.conflicts)
        )

    def test_completed_turn_ahead_of_transcript_is_a_conflict(self) -> None:
        plan = self._plan(
            [],
            [
                {
                    "sequence": 1,
                    "event_type": "step.finished",
                    "step_id": "turn:1",
                    "payload": {"transcript_len": 2},
                }
            ],
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(
            any("completed turns" in conflict for conflict in plan.conflicts)
        )

    def test_turn_transcript_len_beyond_transcript_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(result=ToolResultBlock(tool_use_id="c1", content="ok")),
            _events(
                completed=True,
                finished=True,
                result_digest=tool_result_digest(
                    ToolResultBlock(tool_use_id="c1", content="ok")
                ),
            )
            + [
                {
                    "sequence": 99,
                    "event_type": "step.finished",
                    "step_id": "turn:1",
                    "payload": {"transcript_len": 10},
                }
            ],
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertTrue(
            any("transcript has" in conflict for conflict in plan.conflicts)
        )

    def test_completed_and_failed_events_for_one_step_are_a_conflict(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        plan = self._plan(
            _transcript(result=result),
            _events(
                completed=True,
                failed=True,
                step_failed=True,
                result_digest=tool_result_digest(result),
            ),
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("both tool.completed and tool.failed", plan.decisions[0].reason)

    def test_completed_attempt_must_match_the_last_started_attempt(self) -> None:
        result = ToolResultBlock(tool_use_id="c1", content="ok")
        events = _events(
            attempt=1,
            completed=True,
            finished=True,
            result_digest=tool_result_digest(result),
        )
        events.append(
            {
                "sequence": 99,
                "event_type": "tool.started",
                "step_id": "tool:1:0:c1",
                "payload": {"attempt": 2},
            }
        )
        plan = self._plan(_transcript(result=result), events)
        self.assertFalse(plan.safe_to_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("attempt does not match", plan.decisions[0].reason)

    def test_changed_transcript_input_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(input={"path": "different.txt"}),
            _events(),
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("input digest", plan.decisions[0].reason)
        self.assertEqual(
            plan.decisions[0].input_digest,
            digest_arguments({"path": "different.txt"}),
        )

    def test_changed_tool_name_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(tool="Write"),
            _events(tool="Read"),
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("journal tool", plan.decisions[0].reason)

    def test_changed_tool_schema_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(),
            _events(tool_schema_digest="sha256:" + "0" * 64),
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("schema digest", plan.decisions[0].reason)

    def test_changed_tool_kind_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(),
            _events(tool_kind="exec"),
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("tool kind", plan.decisions[0].reason)

    def test_changed_tool_mutability_is_a_conflict(self) -> None:
        plan = self._plan(
            _transcript(),
            _events(tool_is_mutating=True),
        )
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("mutability", plan.decisions[0].reason)

    def test_authorization_and_effect_input_digests_must_agree(self) -> None:
        events = _events()
        for event in events:
            if event["event_type"] == "tool.started":
                event["payload"]["input_digest"] = digest_arguments(
                    {"path": "rewritten.txt"}
                )
        plan = self._plan(_transcript(), events)
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.decisions[0].kind, "conflict")
        self.assertIn("digests disagree", plan.decisions[0].reason)

    def test_open_turn_is_not_a_safe_resume_boundary(self) -> None:
        plan = self._plan(
            [
                AssistantMessage(content=()),
            ],
            [
                {
                    "sequence": 1,
                    "event_type": "step.started",
                    "step_id": "turn:1",
                    "payload": {"attempt": 1},
                }
            ],
        )
        self.assertFalse(plan.safe_to_resume)
        self.assertFalse(plan.can_resume)
        self.assertEqual(plan.pending_turn, 1)
        self.assertTrue(
            any("no transcript tool calls" in conflict for conflict in plan.conflicts)
        )


if __name__ == "__main__":
    unittest.main()
