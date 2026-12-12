"""Runtime turn/tool lifecycle -> durable step journal integration (v1a/v1b)."""
from __future__ import annotations

import hashlib
import json
import time
import unittest
from pathlib import Path

from support import (
    RuntimeTestCase,
    ToolContext,
    ToolRegistry,
    ToolResult,
    load_durable,
    text_turn,
    tool_turn,
)
from checkpoints import DurableBinding, build as build_checkpoint, select as select_checkpoint
from hooks import HookRegistry, HookResult
from loop import AgentRuntime, RuntimeConfig, RuntimeConfigurationError
from provider_retry import RetryPolicy
from providers.base import (
    AssistantMessage,
    ProviderError,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    Usage,
    UserMessage,
)
from resume_planner import ResumeConflictError, tool_result_digest
from resume_approval import ResumeApproval, sign_resume_approval
from permissions import digest_arguments
from sessions import SessionStore
from step_journal import make_tool_step
from tools import ToolSpec


def _raw_digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _echo(payload: dict, _context: ToolContext) -> ToolResult:
    return ToolResult.ok(f"echo:{payload.get('value', '')}")


def _boom(_payload: dict, _context: ToolContext) -> ToolResult:
    raise RuntimeError("handler exploded")


def _soft_failure(_payload: dict, _context: ToolContext) -> ToolResult:
    return ToolResult.error("soft failure")


def _slow_read(payload: dict, _context: ToolContext) -> ToolResult:
    time.sleep(0.01)
    return ToolResult.ok(f"read:{payload.get('tag', '')}")


def _registry(*specs: ToolSpec) -> ToolRegistry:
    registry = ToolRegistry()
    for spec in specs:
        registry.register(spec)
    return registry


def _spec(
    name: str,
    handler,
    *,
    kind: str = "read",
    mutating: bool | None = None,
    semantics: str = "auto",
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=f"test tool {name}",
        input_schema={
            "type": "object",
            "properties": {
                "value": {"type": "string"},
                "tag": {"type": "string"},
            },
        },
        handler=handler,
        kind=kind,
        is_mutating=(kind != "read" if mutating is None else mutating),
        side_effect_semantics=semantics,
    )


class _FailingJournal:
    """A journal that fails while opening, to prove cleanup happens."""

    enabled = True

    def __init__(self) -> None:
        self.closed = False

    def start_run(self, *, metadata):
        raise RuntimeError("journal open failed")

    def close(self) -> None:
        self.closed = True


class _FailingToolEffectJournal:
    """Delegate to a real journal, but fail at the effect boundary."""

    enabled = True

    def __init__(self, inner, *, fail_after: int = 0) -> None:
        self.inner = inner
        self.fail_after = fail_after
        self.calls = 0

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def tool_effect_started(self, *, step, payload):
        self.calls += 1
        if self.calls > self.fail_after:
            raise RuntimeError("journal write failed at tool.started")
        return self.inner.tool_effect_started(step=step, payload=payload)


class RuntimeStepJournalTests(RuntimeTestCase):
    def _durable(self):
        module = load_durable("runtime_journal")
        return module.RuntimeJournal

    def _journal(
        self,
        root: Path,
        *,
        run_id: str,
        session_id: str,
        workspace: Path,
        parent_run_id: str | None = None,
    ):
        return self._durable().for_runtime(
            root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
            parent_run_id=parent_run_id,
            lease_ttl_seconds=30,
        )

    def _events(self, root: Path, run_id: str):
        store = load_durable("event_store").EventStore(root / run_id / "events.jsonl")
        return store.read_history(run_id)

    def _payload(self, root: Path, run_id: str, event) -> dict:
        store = load_durable("event_store").EventStore(root / run_id / "events.jsonl")
        return json.loads(store.read_blob(event))

    def _approval_token(
        self,
        *,
        run_id: str,
        tool: str,
        call_id: str = "call-1",
        input_value: str = "x",
        allow_ambiguous_retry: bool = True,
        expires_in: int = 3600,
        approver_id: str = "operator-1",
        secret: str = "test-resume-approval-secret-32-bytes",
    ) -> str:
        approval = ResumeApproval(
            approval_id=f"approval-{call_id}",
            approver_id=approver_id,
            run_id=run_id,
            step_id=f"tool:1:0:{call_id}",
            call_id=call_id,
            tool_name=tool,
            input_digest=digest_arguments({"value": input_value}),
            expires_at=int(time.time()) + expires_in,
            allow_ambiguous_retry=allow_ambiguous_retry,
        )
        return sign_resume_approval(approval, secret)

    def test_fresh_text_run_records_run_turn_and_checkpoint(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1a-text"
        sessions = SessionStore(self.workspace(), session_id=session_id)
        journal = self._journal(
            durable_root,
            run_id="run-v1a-text",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("done")],
            workspace=workspace,
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1a-text",
            checkpoint_turns=1,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "success")

        events = self._events(durable_root, "run-v1a-text")
        self.assertEqual(
            [event.event_type for event in events],
            [
                "run.created",
                "run.started",
                "step.started",
                "step.finished",
                "checkpoint.created",
                "run.finished",
            ],
        )
        self.assertEqual(events[2].step_id, "turn:1")
        self.assertEqual(events[3].step_id, "turn:1")

        records, _ = sessions.read()
        init = next(record for record in records if record.get("type") == "session_start")
        binding = init["data"]["durable_binding"]
        self.assertTrue(binding["step_journal"])
        self.assertEqual(binding["run_id"], "run-v1a-text")
        self.assertEqual(binding["lease_epoch"], 1)
        self.assertTrue(binding["journal_path"].endswith("run-v1a-text"))

        checkpoint = next(record for record in records if record.get("type") == "checkpoint")
        durable = checkpoint["durable"]
        self.assertEqual(durable["run_id"], "run-v1a-text")
        self.assertEqual(durable["sequence"], 4)
        self.assertEqual(durable["last_turn"], 1)
        self.assertEqual(durable["lease_epoch"], 1)
        # Round-trip through the runtime's strict checkpoint parser.
        self.assertEqual(DurableBinding.from_dict(durable).as_dict(), durable)

    def test_failed_generation_records_step_failed_and_run_failed(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1a-fail"
        journal = self._journal(
            durable_root,
            run_id="run-v1a-fail",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [],
            workspace=workspace,
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1a-fail",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "error_during_execution")

        events = self._events(durable_root, "run-v1a-fail")
        self.assertEqual(
            [event.event_type for event in events],
            [
                "run.created",
                "run.started",
                "step.started",
                "step.failed",
                "run.failed",
            ],
        )
        self.assertEqual(events[3].step_id, "turn:1")

    def test_tool_turn_records_planned_authorized_effect_and_result_before_checkpoint(self) -> None:
        workspace = self.workspace()
        workspace.joinpath("input.txt").write_text("hello", encoding="utf-8")
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-tool"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-tool",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [tool_turn("Read", {"path": "input.txt"}, id="call-1"), text_turn("done")],
            workspace=workspace,
            sessions=SessionStore(workspace, session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-tool",
            checkpoint_turns=1,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "success")

        events = self._events(durable_root, "run-v1b-tool")
        self.assertEqual(
            [event.event_type for event in events],
            [
                "run.created",
                "run.started",
                "step.started",
                "step.planned",
                "step.started",
                "tool.started",
                "tool.completed",
                "step.finished",
                "step.finished",
                "checkpoint.created",
                "step.started",
                "step.finished",
                "checkpoint.created",
                "run.finished",
            ],
        )
        self.assertEqual(events[2].step_id, "turn:1")
        self.assertEqual(events[3].step_id, "tool:1:0:call-1")
        self.assertEqual(events[4].step_id, "tool:1:0:call-1")
        self.assertEqual(events[5].step_id, "tool:1:0:call-1")
        self.assertEqual(events[5].idempotency_key, "tool:call-1:attempt-1:started")
        self.assertEqual(events[6].idempotency_key, "tool:call-1:attempt-1:completed")
        self.assertEqual(events[7].step_id, "tool:1:0:call-1")
        self.assertEqual(events[8].step_id, "turn:1")

        planned = self._payload(durable_root, "run-v1b-tool", events[3])
        self.assertEqual(planned["call_id"], "call-1")
        self.assertEqual(planned["call_id_raw_digest"], _raw_digest("call-1"))
        self.assertTrue(planned["input_digest"].startswith("sha256:"))
        self.assertEqual(planned["tool_kind"], "read")
        self.assertFalse(planned["tool_is_mutating"])
        self.assertTrue(planned["tool_schema_digest"].startswith("sha256:"))
        authorized = self._payload(durable_root, "run-v1b-tool", events[4])
        self.assertEqual(authorized["outcome"], "authorized")
        self.assertEqual(authorized["permission_source"], "mode")
        self.assertEqual(
            authorized["tool_schema_digest"], planned["tool_schema_digest"]
        )
        started = self._payload(durable_root, "run-v1b-tool", events[5])
        self.assertEqual(started["outcome"], "started")
        self.assertEqual(started["attempt"], 1)
        self.assertEqual(started["tool_kind"], planned["tool_kind"])
        self.assertEqual(started["tool_is_mutating"], planned["tool_is_mutating"])
        self.assertEqual(started["tool_schema_digest"], planned["tool_schema_digest"])
        digest = digest_arguments({"path": "input.txt"})
        expected_key = "tool:" + hashlib.sha256(
            f"run-v1b-tool\ntool:1:0:call-1\n{digest}".encode()
        ).hexdigest()
        self.assertEqual(started["idempotency_key"], expected_key)
        completed = self._payload(durable_root, "run-v1b-tool", events[6])
        self.assertTrue(completed["result_digest"].startswith("sha256:"))
        self.assertFalse(completed["adopted"])
        self.assertEqual(completed["attempt"], 1)
        finished = self._payload(durable_root, "run-v1b-tool", events[7])
        self.assertEqual(finished["outcome"], "finished")
        self.assertFalse(finished["result_is_error"])
        self.assertGreaterEqual(finished["duration_ms"], 0)

        records, _ = SessionStore(workspace, session_id=session_id).read()
        checkpoint = next(record for record in records if record.get("type") == "checkpoint")
        self.assertEqual(checkpoint["durable"]["completed_tools"], ["call-1"])
        self.assertEqual(checkpoint["durable"]["ambiguous_tools"], [])

    def test_handler_exception_records_tool_failed_and_step_failed(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-boom"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-boom",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [tool_turn("Boom", {}, id="call-boom"), text_turn("recovered")],
            workspace=workspace,
            tools=_registry(_spec("Boom", _boom)),
            sessions=SessionStore(workspace, session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-boom",
            checkpoint_turns=1,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")

        events = self._events(durable_root, "run-v1b-boom")
        types = [event.event_type for event in events]
        self.assertIn("tool.failed", types)
        failed = events[types.index("tool.failed")]
        self.assertEqual(failed.step_id, "tool:1:0:call-boom")
        payload = self._payload(durable_root, "run-v1b-boom", failed)
        self.assertEqual(payload["error_class"], "RuntimeError")
        self.assertFalse(payload["ambiguous"])
        self.assertEqual(payload["outcome"], "failed")
        tool_step_failed = [
            event
            for event in events
            if event.event_type == "step.failed" and event.step_id == "tool:1:0:call-boom"
        ]
        self.assertEqual(len(tool_step_failed), 1)
        self.assertNotIn("tool.completed", types)
        checkpoint = next(
            record
            for record in SessionStore(workspace, session_id=session_id).read()[0]
            if record.get("type") == "checkpoint"
        )
        self.assertEqual(checkpoint["durable"]["completed_tools"], [])
        self.assertEqual(checkpoint["durable"]["ambiguous_tools"], [])

    def test_tool_result_error_is_a_completed_effect_with_error_flag(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-soft"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-soft",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [tool_turn("SoftFail", {}, id="call-soft"), text_turn("done")],
            workspace=workspace,
            tools=_registry(_spec("SoftFail", _soft_failure)),
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-soft",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        events = self._events(durable_root, "run-v1b-soft")
        types = [event.event_type for event in events]
        self.assertIn("tool.completed", types)
        self.assertNotIn("tool.failed", types)
        completed = events[types.index("tool.completed")]
        payload = self._payload(durable_root, "run-v1b-soft", completed)
        self.assertTrue(payload["result_digest"].startswith("sha256:"))
        self.assertEqual(payload["attempt"], 1)
        tool_finished = [
            event
            for event in events
            if event.event_type == "step.finished"
            and event.step_id == "tool:1:0:call-soft"
        ]
        self.assertEqual(len(tool_finished), 1)
        finished = self._payload(durable_root, "run-v1b-soft", tool_finished[0])
        self.assertTrue(finished["result_is_error"])
        self.assertEqual(finished["outcome"], "finished")

    def test_permission_denial_records_cancelled_without_an_effect_event(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-denied"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-denied",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [
                tool_turn("Write", {"path": "note.txt", "content": "x"}, id="call-write"),
                text_turn("done"),
            ],
            workspace=workspace,
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-denied",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertFalse((workspace / "note.txt").exists())
        events = self._events(durable_root, "run-v1b-denied")
        types = [event.event_type for event in events]
        self.assertFalse(any(event_type.startswith("tool.") for event_type in types))
        self.assertIn("step.cancelled", types)
        cancelled = events[types.index("step.cancelled")]
        self.assertEqual(cancelled.step_id, "tool:1:0:call-write")
        payload = self._payload(durable_root, "run-v1b-denied", cancelled)
        self.assertEqual(payload["outcome"], "denied")
        self.assertEqual(payload["permission_source"], "mode")

    def test_parallel_batch_starts_and_finishes_tools_in_ordinal_order(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-parallel"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-parallel",
            session_id=session_id,
            workspace=workspace,
        )
        provider = self.provider(
            [
                {
                    "tools": [
                        {"id": "p1", "name": "SlowRead", "input": {"tag": "a"}},
                        {"id": "p2", "name": "SlowRead", "input": {"tag": "b"}},
                        {"id": "p3", "name": "SlowRead", "input": {"tag": "c"}},
                    ]
                },
                text_turn("done"),
            ]
        )
        runtime = self.runtime(
            provider=provider,
            workspace=workspace,
            tools=_registry(_spec("SlowRead", _slow_read)),
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-parallel",
            parallel_tools=3,
            max_turns=4,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        events = self._events(durable_root, "run-v1b-parallel")
        planned = [
            event.step_id for event in events if event.event_type == "step.planned"
        ]
        self.assertEqual(
            planned,
            ["tool:1:0:p1", "tool:1:1:p2", "tool:1:2:p3"],
        )
        tool_started = [
            event.step_id for event in events if event.event_type == "tool.started"
        ]
        self.assertEqual(tool_started, planned)
        tool_completed = [
            event.step_id for event in events if event.event_type == "tool.completed"
        ]
        self.assertEqual(tool_completed, planned)
        for event in events:
            if event.event_type == "step.finished" and event.step_id.startswith("tool:"):
                self.assertTrue(
                    self._payload(durable_root, "run-v1b-parallel", event)["parallel"]
                )

    def test_duplicate_normalized_call_id_is_refused_before_any_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-duplicate"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-duplicate",
            session_id=session_id,
            workspace=workspace,
        )
        provider = self.provider(
            [
                {
                    "tools": [
                        {"id": "same id", "name": "Echo", "input": {"value": "a"}},
                        {"id": "same id", "name": "Echo", "input": {"value": "b"}},
                    ]
                },
                text_turn("unused"),
            ]
        )
        runtime = self.runtime(
            provider=provider,
            workspace=workspace,
            tools=_registry(_spec("Echo", _echo)),
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-duplicate",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "error_during_execution")
        self.assertTrue(
            any("duplicate normalized tool call id" in error for error in report.errors)
        )
        events = self._events(durable_root, "run-v1b-duplicate")
        types = [event.event_type for event in events]
        self.assertEqual(types.count("step.planned"), 1)
        self.assertNotIn("tool.started", types)
        self.assertNotIn("tool.completed", types)
        self.assertEqual(types[-1], "run.failed")

    def test_illegal_call_id_is_normalized_and_audited_by_digest(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-normalize"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-normalize",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [tool_turn("Echo", {"value": "ok"}, id="bad id!"), text_turn("done")],
            workspace=workspace,
            tools=_registry(_spec("Echo", _echo)),
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1b-normalize",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        events = self._events(durable_root, "run-v1b-normalize")
        planned = next(event for event in events if event.event_type == "step.planned")
        normalized = "sha256_" + hashlib.sha256(b"bad id!").hexdigest()[:16]
        self.assertEqual(planned.step_id, f"tool:1:0:{normalized}")
        payload = self._payload(durable_root, "run-v1b-normalize", planned)
        self.assertEqual(payload["call_id"], normalized)
        self.assertEqual(payload["call_id_raw_digest"], _raw_digest("bad id!"))
        self.assertIn("tool.completed", [event.event_type for event in events])

    def test_provider_retry_records_waiting_and_a_new_attempt(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-retry"
        journal = self._journal(
            durable_root,
            run_id="run-v1b-retry",
            session_id=session_id,
            workspace=workspace,
        )
        policy = RetryPolicy(
            max_attempts=3,
            base_delay_ms=1,
            jitter="none",
            deadline_ms=60_000,
            sleeper=lambda _seconds: None,
        )
        runtime = self.runtime(
            [
                {"raises": ProviderError("too many requests", status_code=429)},
                text_turn("recovered"),
            ],
            workspace=workspace,
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            retry=policy,
            session_id=session_id,
            run_id="run-v1b-retry",
            checkpoint_turns=1,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        events = self._events(durable_root, "run-v1b-retry")
        self.assertEqual(
            [event.event_type for event in events],
            [
                "run.created",
                "run.started",
                "step.started",
                "step.waiting",
                "step.started",
                "step.finished",
                "checkpoint.created",
                "run.finished",
            ],
        )
        waiting = self._payload(durable_root, "run-v1b-retry", events[3])
        self.assertEqual(waiting["reason"], "provider_retry")
        self.assertEqual(waiting["attempt"], 1)
        self.assertEqual(waiting["next_attempt"], 2)
        self.assertEqual(events[2].step_id, "turn:1")
        self.assertEqual(events[4].step_id, "turn:1")
        self.assertEqual(events[5].step_id, "turn:1")
        self.assertIn("attempt-2", events[4].idempotency_key)
        self.assertIn("attempt-2", events[5].idempotency_key)

    def test_tool_run_without_journal_keeps_the_legacy_path(self) -> None:
        workspace = self.workspace()
        workspace.joinpath("input.txt").write_text("hello", encoding="utf-8")
        sessions = SessionStore(self.workspace(), session_id="sess-v1b-legacy-tool")
        runtime = self.runtime(
            [tool_turn("Read", {"path": "input.txt"}, id="call-legacy"), text_turn("done")],
            workspace=workspace,
            sessions=sessions,
            session_id="sess-v1b-legacy-tool",
            checkpoint_turns=1,
        )
        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        records, _ = sessions.read()
        init = next(record for record in records if record.get("type") == "session_start")
        self.assertEqual(init["data"]["durable_binding"], {"step_journal": False})

    def test_runtime_without_journal_keeps_session_start_legacy_flag(self) -> None:
        workspace = self.workspace()
        sessions = SessionStore(self.workspace(), session_id="sess-v1a-legacy")
        runtime = self.runtime(
            [text_turn("done")],
            workspace=workspace,
            sessions=sessions,
            session_id="sess-v1a-legacy",
        )
        report = self.drive(runtime)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        records, _ = sessions.read()
        init = next(record for record in records if record.get("type") == "session_start")
        self.assertEqual(init["data"]["durable_binding"], {"step_journal": False})

    def test_durable_resume_is_rejected_before_journal_starts(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1a-resume"
        journal = self._journal(
            durable_root,
            run_id="run-v1a-resume",
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("unused")],
            workspace=workspace,
            sessions=SessionStore(self.workspace(), session_id=session_id),
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id="run-v1a-resume",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        with self.assertRaises(RuntimeConfigurationError):
            list(runtime.run("go", resume=[{"role": "user", "content": "prior"}]))
        self.assertFalse(
            (durable_root / "run-v1a-resume" / "events.jsonl").exists()
        )

    def test_journal_open_failure_closes_the_writer(self) -> None:
        workspace = self.workspace()
        journal = _FailingJournal()
        runtime = self.runtime(
            [text_turn("unused")],
            workspace=workspace,
            config=None,
            session_id="sess-v1a-open-fail",
            run_id="run-v1a-open-fail",
            durable_dir=str(self.temp_dir() / "durable"),
            durable_lease_seconds=30,
            step_journal=journal,
        )

        with self.assertRaises(RuntimeConfigurationError):
            list(runtime.run("go"))
        self.assertTrue(journal.closed)

    def test_serial_journal_effect_failure_does_not_run_the_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-serial-journal-fail"
        inner = self._journal(
            durable_root,
            run_id="run-v1b-serial-journal-fail",
            session_id=session_id,
            workspace=workspace,
        )
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        runtime = self.runtime(
            [
                tool_turn("Echo", {"value": "x"}, id="call-journal-fail"),
                text_turn("unused"),
            ],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=SessionStore(workspace, session_id=session_id),
            step_journal=_FailingToolEffectJournal(inner),
            config=None,
            session_id=session_id,
            run_id="run-v1b-serial-journal-fail",
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(
            self.assertExactlyOneResult(report).subtype, "error_during_execution"
        )
        self.assertEqual(calls, [])
        events = self._events(durable_root, "run-v1b-serial-journal-fail")
        types = [event.event_type for event in events]
        self.assertNotIn("tool.started", types)
        self.assertNotIn("tool.completed", types)
        self.assertEqual(types[-1], "run.failed")

    def test_parallel_journal_effect_failure_aborts_every_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_id = "sess-v1b-parallel-journal-fail"
        inner = self._journal(
            durable_root,
            run_id="run-v1b-parallel-journal-fail",
            session_id=session_id,
            workspace=workspace,
        )
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("tag", "")))
            return ToolResult.ok("should not run")

        provider = self.provider(
            [
                {
                    "tools": [
                        {"id": "q1", "name": "SlowRead", "input": {"tag": "a"}},
                        {"id": "q2", "name": "SlowRead", "input": {"tag": "b"}},
                    ]
                },
                text_turn("unused"),
            ]
        )
        failing = _FailingToolEffectJournal(inner, fail_after=1)
        runtime = self.runtime(
            provider=provider,
            workspace=workspace,
            tools=_registry(_spec("SlowRead", counted)),
            sessions=SessionStore(workspace, session_id=session_id),
            step_journal=failing,
            config=None,
            session_id=session_id,
            run_id="run-v1b-parallel-journal-fail",
            parallel_tools=2,
            durable_dir=str(durable_root),
            durable_lease_seconds=30,
        )

        report = self.drive(runtime)
        self.assertEqual(
            self.assertExactlyOneResult(report).subtype, "error_during_execution"
        )
        self.assertEqual(calls, [])
        events = self._events(durable_root, "run-v1b-parallel-journal-fail")
        types = [event.event_type for event in events]
        self.assertEqual(types.count("tool.started"), 1)
        self.assertNotIn("tool.completed", types)
        self.assertEqual(failing.calls, 2)
        self.assertEqual(types[-1], "run.failed")

    def _crashed_session(
        self,
        *,
        workspace: Path,
        durable_root: Path,
        session_dir: Path,
        session_id: str,
        run_id: str,
        tool_call: bool = False,
        dangling_effect: bool = False,
        pending_authorize: bool = False,
        pending_retry: bool = False,
        completed_tool: bool = False,
        completed_effect_only: bool = False,
        session_result: bool | None = None,
        synthetic_result: bool = False,
        call_input: dict | None = None,
        tool_name: str = "Echo",
        journal_input_digest: str | None = None,
        tool_side_effect: str | None = None,
        second_completed_call: bool = False,
    ):
        call_input = {"value": "x"} if call_input is None else call_input
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        journal.start_run(metadata={"agent": "main"})
        journal.run_started(payload={"agent": "main"})
        journal.turn_started(turn=1, attempt=1, payload={"agent": "main"})
        if tool_call:
            step = make_tool_step(
                turn=1,
                ordinal=0,
                call_id="call-1",
                tool=tool_name,
            )
            digest = (
                digest_arguments({"value": "x"})
                if journal_input_digest is None
                else journal_input_digest
            )
            contract = {"agent": "main"}
            if tool_side_effect is not None:
                contract["tool_side_effect"] = tool_side_effect
            journal.tool_planned(
                step=step,
                input_digest=digest,
                payload=contract,
            )
            if not pending_authorize:
                journal.tool_authorized(
                    step=step,
                    input_digest=digest,
                    payload=contract,
                )
            if pending_retry:
                journal.tool_effect_started(
                    step=step,
                    payload={
                        **contract,
                        "input_digest": digest,
                        "transcript_len": 2,
                    },
                )
            if dangling_effect:
                journal.tool_effect_started(
                    step=step,
                    payload={
                        **contract,
                        "input_digest": digest,
                        "transcript_len": 2,
                    },
                )
            if completed_effect_only:
                attempt = journal.tool_effect_started(
                    step=step,
                    payload={"input_digest": digest, "transcript_len": 2},
                )
                result = {
                    "tool_use_id": "call-1",
                    "content": "echo:x",
                    "is_error": False,
                }
                journal.tool_ledger.complete_effect(
                    tool_call_id="call-1",
                    attempt=attempt,
                    result=result,
                    expected_result_digest=tool_result_digest(
                        ToolResultBlock(
                            tool_use_id="call-1",
                            content="echo:x",
                        )
                    ),
                )
            if completed_tool:
                journal.tool_effect_started(
                    step=step,
                    payload={"input_digest": digest, "transcript_len": 2},
                )
                result = {
                    "tool_use_id": "call-1",
                    "content": "echo:x",
                    "is_error": False,
                }
                journal.tool_completed(
                    step=step,
                    attempt=1,
                    result=result,
                    result_digest=tool_result_digest(
                        ToolResultBlock(
                            tool_use_id="call-1",
                            content="echo:x",
                        )
                    ),
                    result_is_error=False,
                    duration_ms=1,
                    payload={"agent": "main"},
                )
            if second_completed_call:
                second = make_tool_step(
                    turn=1,
                    ordinal=1,
                    call_id="call-2",
                    tool=tool_name,
                )
                second_digest = digest_arguments({"value": "y"})
                journal.tool_planned(
                    step=second,
                    input_digest=second_digest,
                    payload={"agent": "main"},
                )
                journal.tool_authorized(
                    step=second,
                    input_digest=second_digest,
                    payload={"agent": "main"},
                )
                journal.tool_effect_started(
                    step=second,
                    payload={"input_digest": second_digest, "transcript_len": 2},
                )
                second_result = {
                    "tool_use_id": "call-2",
                    "content": "echo:y",
                    "is_error": False,
                }
                journal.tool_completed(
                    step=second,
                    attempt=1,
                    result=second_result,
                    result_digest=tool_result_digest(
                        ToolResultBlock(
                            tool_use_id="call-2",
                            content="echo:y",
                        )
                    ),
                    result_is_error=False,
                    duration_ms=1,
                    payload={"agent": "main"},
                )
        if not (pending_authorize or pending_retry):
            journal.turn_finished(turn=1, attempt=1, payload={"agent": "main"})
        snapshot = journal.snapshot()
        journal.close()

        sessions = SessionStore(session_dir, session_id=session_id)
        sessions.append(
            "session_start",
            {
                "agent": "main",
                "subtype": "init",
                "content": "",
                "data": {
                    "durable_binding": {
                        **snapshot["binding"],
                        "step_journal": True,
                        "journal_path": str(durable_root / run_id),
                    }
                },
            },
        )
        sessions.record_user(UserMessage(content=(TextBlock(text="prior"),)))
        if tool_call:
            tool_uses = [
                ToolUseBlock(
                    id="call-1",
                    name=tool_name,
                    input=call_input,
                )
            ]
            if second_completed_call:
                tool_uses.append(
                    ToolUseBlock(
                        id="call-2",
                        name=tool_name,
                        input={"value": "y"},
                    )
                )
            sessions.record_assistant(
                AssistantMessage(
                    content=tuple(tool_uses),
                    model="claude-sonnet-4-5",
                    usage=Usage(),
                    stop_reason="tool_use",
                )
            )
            record_result = completed_tool if session_result is None else session_result
            if record_result:
                sessions.record_user(
                    UserMessage(
                        content=(
                            ToolResultBlock(
                                tool_use_id="call-1",
                                content="echo:x",
                            ),
                        )
                    )
                )
            elif synthetic_result:
                from shutdown_unwind import INTERRUPTED_RESULT_TEXT

                sessions.append(
                    "tool_result",
                    {
                        "agent": "main",
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "call-1",
                                "content": INTERRUPTED_RESULT_TEXT,
                                "is_error": True,
                                "tool_denial_kind": "interrupted",
                                "synthetic": True,
                            }
                        ],
                        "is_meta": True,
                    },
                )
            if second_completed_call:
                sessions.record_user(
                    UserMessage(
                        content=(
                            ToolResultBlock(
                                tool_use_id="call-2",
                                content="echo:y",
                            ),
                        )
                    )
                )
        else:
            sessions.record_assistant(
                AssistantMessage(
                    content=(TextBlock(text="done"),),
                    model="claude-sonnet-4-5",
                    usage=Usage(),
                    stop_reason="end_turn",
                )
            )
        return sessions, snapshot

    def test_clean_turn_boundary_resume_fences_and_continues(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-clean"
        run_id = "run-v1c-clean"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
        )
        # A real crash leaves the lease record behind (close() deletes it).
        # An expired record makes the next acquire advance the fencing epoch.
        (durable_root / run_id / "lease.json").write_text(
            json.dumps(
                {
                    "owner_id": "dead-owner",
                    "expires_at": 1,
                    "fencing_token": 1,
                }
            ),
            encoding="utf-8",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "success")

        events = self._events(durable_root, run_id)
        types = [event.event_type for event in events]
        self.assertIn("run.fenced", types)
        fence = events[types.index("run.fenced")]
        payload = self._payload(durable_root, run_id, fence)
        self.assertEqual(payload["resume_epoch"], 1)
        self.assertEqual(payload["lease_epoch"], 2)
        self.assertEqual(payload["previous_owner"], "dead-owner")
        self.assertEqual(payload["previous_lease_epoch"], 1)
        self.assertEqual(types[-1], "run.finished")
        resumed_turns = [event.step_id for event in events if event.event_type == "step.started"]
        self.assertEqual(resumed_turns[-1], "turn:2")

        records, _ = sessions.read()
        plan_record = next(record for record in records if record.get("type") == "resume_plan")
        plan = plan_record
        self.assertTrue(plan["safe_to_resume"])
        self.assertEqual(plan["completed_turns"], 1)
        self.assertEqual(plan["transcript_turns"], 1)
        self.assertEqual(plan["resume_epoch"], 1)
        self.assertTrue(plan["fenced"])

    def test_completed_tool_resume_skips_without_rerunning_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-completed-tool"
        run_id = "run-v1c-completed-tool"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            completed_tool=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, [])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertTrue(plan["safe_to_resume"])
        self.assertEqual(
            [decision["kind"] for decision in plan["decisions"]],
            ["skip"],
        )
        self.assertEqual(plan["completed_turns"], 1)
        self.assertEqual(plan["transcript_turns"], 1)
        events = self._events(durable_root, run_id)
        self.assertEqual(
            [event.event_type for event in events].count("tool.completed"),
            1,
        )
        self.assertEqual(events[-1].event_type, "run.finished")

    def test_resume_rejects_changed_tool_input_before_running_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-input-drift"
        run_id = "run-v1c-input-drift"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            completed_tool=True,
            session_result=True,
            call_input={"value": "changed"},
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            allowed_tools=("Write",),
        )

        with self.assertRaises(ResumeConflictError) as raised:
            runtime.run_collect("go", resume=transcript)
        self.assertIn("input digest", str(raised.exception))
        self.assertEqual(calls, [])
        events = self._events(durable_root, run_id)
        self.assertEqual(events[-1].event_type, "run.failed")
        self.assertEqual(
            self._payload(durable_root, run_id, events[-1])["reason"],
            "resume_conflict",
        )

    def test_finish_repair_writes_missing_tool_step_finished(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-finish"
        run_id = "run-v1c-finish"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            completed_effect_only=True,
            session_result=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, [])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertFalse(plan["safe_to_resume"])
        self.assertTrue(plan["can_resume"])
        self.assertEqual(plan["decisions"][0]["kind"], "finish")
        events = self._events(durable_root, run_id)
        tool_finished = [
            event
            for event in events
            if event.event_type == "step.finished"
            and event.step_id == "tool:1:0:call-1"
        ]
        self.assertEqual(len(tool_finished), 1)
        payload = self._payload(durable_root, run_id, tool_finished[0])
        self.assertFalse(payload["replayed"])
        self.assertEqual(payload["repaired"], "finish")
        self.assertEqual(
            [event.event_type for event in events].count("tool.completed"), 1
        )
        self.assertEqual(events[-1].event_type, "run.finished")

    def test_adopt_repair_closes_open_effect_without_rerunning_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-adopt"
        run_id = "run-v1c-adopt"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            dangling_effect=True,
            session_result=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, [])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertFalse(plan["safe_to_resume"])
        self.assertTrue(plan["can_resume"])
        self.assertEqual(plan["decisions"][0]["kind"], "adopt")
        events = self._events(durable_root, run_id)
        completed = [event for event in events if event.event_type == "tool.completed"]
        self.assertEqual(len(completed), 1)
        payload = self._payload(durable_root, run_id, completed[0])
        self.assertTrue(payload["adopted"])
        finished = [
            event
            for event in events
            if event.event_type == "step.finished"
            and event.step_id == "tool:1:0:call-1"
        ]
        self.assertEqual(len(finished), 1)
        finished_payload = self._payload(durable_root, run_id, finished[0])
        self.assertTrue(finished_payload["adopted"])
        self.assertEqual(events[-1].event_type, "run.finished")

    def test_replay_repair_restores_synthetic_result_from_ledger(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-replay"
        run_id = "run-v1c-replay"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            completed_effect_only=True,
            session_result=False,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, [])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertFalse(plan["safe_to_resume"])
        self.assertTrue(plan["can_resume"])
        self.assertEqual(plan["decisions"][0]["kind"], "replay")
        events = self._events(durable_root, run_id)
        tool_finished = [
            event
            for event in events
            if event.event_type == "step.finished"
            and event.step_id == "tool:1:0:call-1"
        ]
        self.assertEqual(len(tool_finished), 1)
        payload = self._payload(durable_root, run_id, tool_finished[0])
        self.assertTrue(payload["replayed"])
        replayed_results = [
            block
            for message in sessions.transcript(session_id, require_integrity=True)
            for block in getattr(message, "tool_results", ())
            if block.tool_use_id == "call-1"
        ]
        self.assertEqual(len(replayed_results), 1)
        self.assertEqual(replayed_results[0].content, "echo:x")
        self.assertFalse(replayed_results[0].synthetic)
        self.assertEqual(events[-1].event_type, "run.finished")

    def test_replay_repair_patches_an_existing_synthetic_record(self) -> None:
        from shutdown_unwind import INTERRUPTED_RESULT_TEXT

        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-replay-patch"
        run_id = "run-v1c-replay-patch"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            completed_tool=True,
            session_result=False,
        )
        sessions.append(
            "tool_result",
            {
                "agent": "main",
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "call-1",
                        "content": INTERRUPTED_RESULT_TEXT,
                        "is_error": True,
                        "synthetic": True,
                    }
                ],
                "is_meta": True,
            },
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", _echo)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        records, _ = sessions.read()
        patches = [record for record in records if record.get("type") == "tool_result_patch"]
        self.assertEqual(len(patches), 1)
        replayed_results = [
            block
            for message in sessions.transcript(session_id, require_integrity=True)
            for block in getattr(message, "tool_results", ())
            if block.tool_use_id == "call-1"
        ]
        self.assertEqual(len(replayed_results), 1)
        self.assertEqual(replayed_results[0].content, "echo:x")
        self.assertFalse(replayed_results[0].synthetic)

    def test_resume_rejects_a_checkpoint_transcript_digest_mismatch(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-checkpoint-mismatch"
        run_id = "run-v1c-checkpoint-mismatch"
        sessions, snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
        )
        records, _ = sessions.read()
        checkpoint = build_checkpoint(
            session_id=session_id,
            record_index=len(records),
            transcript=sessions.transcript(session_id, require_integrity=True),
            turns=1,
            tool_calls=0,
            cost_usd=0.0,
            usage={},
            model="claude-sonnet-4-5",
            provider="scripted",
            permission_mode="default",
            run_id=run_id,
            durable_binding=snapshot["binding"],
        )
        bad_checkpoint = dict(checkpoint)
        bad_checkpoint["record_index"] = len(records) + 1
        bad_checkpoint["transcript_digest"] = "0" * 64
        sessions.append("checkpoint", bad_checkpoint)
        transcript = sessions.transcript(session_id, require_integrity=True)
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("unused")],
            workspace=workspace,
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        with self.assertRaises(ResumeConflictError):
            runtime.run_collect("go", resume=transcript)
        events = self._events(durable_root, run_id)
        self.assertEqual(events[-1].event_type, "run.failed")
        self.assertEqual(
            self._payload(durable_root, run_id, events[-1])["reason"],
            "resume_conflict",
        )

    def test_pending_read_only_authorize_executes_and_patches_synthetic_result(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-pending-authorize"
        run_id = "run-v1c-pending-authorize"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("echo:x")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])

        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertEqual(plan["pending_turn"], 1)
        self.assertTrue(plan["requires_execution"])
        self.assertEqual(plan["decisions"][0]["kind"], "authorize")
        patches = [
            record for record in records if record.get("type") == "tool_result_patch"
        ]
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0]["tool_use_id"], "call-1")
        raw_results = [
            block
            for record in records
            if record.get("type") == "tool_result"
            for block in record.get("content") or ()
            if block.get("tool_use_id") == "call-1"
        ]
        self.assertEqual(len(raw_results), 1)
        self.assertTrue(raw_results[0].get("synthetic"))
        rebuilt = sessions.transcript(session_id, require_integrity=True)
        rebuilt_results = [
            block
            for message in rebuilt
            for block in getattr(message, "tool_results", ())
            if block.tool_use_id == "call-1"
        ]
        self.assertEqual(len(rebuilt_results), 1)
        self.assertFalse(rebuilt_results[0].synthetic)
        self.assertIn("echo:x", rebuilt_results[0].content)

        events = self._events(durable_root, run_id)
        types = [event.event_type for event in events]
        self.assertIn("tool.started", types)
        self.assertIn("tool.completed", types)
        self.assertEqual(types[-1], "run.finished")
        turn_finished = [
            event
            for event in events
            if event.event_type == "step.finished" and event.step_id == "turn:1"
        ]
        self.assertEqual(len(turn_finished), 1)
        self.assertIn("turn:2", [event.step_id for event in events])

    def test_pending_authorize_reuses_persisted_synthetic_result(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-pending-authorize-persisted"
        run_id = "run-v1c-pending-authorize-persisted"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            synthetic_result=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("echo:x")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])
        records, _ = sessions.read()
        raw_results = [
            block
            for record in records
            if record.get("type") == "tool_result"
            for block in record.get("content") or ()
            if block.get("tool_use_id") == "call-1"
        ]
        self.assertEqual(len(raw_results), 1)
        self.assertTrue(raw_results[0].get("synthetic"))
        patches = [
            record for record in records if record.get("type") == "tool_result_patch"
        ]
        self.assertEqual(len(patches), 1)
        rebuilt = sessions.transcript(session_id, require_integrity=True)
        rebuilt_results = [
            block
            for message in rebuilt
            for block in getattr(message, "tool_results", ())
            if block.tool_use_id == "call-1"
        ]
        self.assertEqual(len(rebuilt_results), 1)
        self.assertFalse(rebuilt_results[0].synthetic)
        self.assertIn("echo:x", rebuilt_results[0].content)

    def test_pending_mutating_authorize_without_approval_is_refused(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-pending-write"
        run_id = "run-v1c-pending-write"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            tool_name="Write",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            allowed_tools=("Write",),
        )

        with self.assertRaises(ResumeConflictError) as raised:
            runtime.run_collect("go", resume=transcript)
        self.assertIn("signed resume approval", str(raised.exception))
        self.assertEqual(calls, [])
        events = self._events(durable_root, run_id)
        self.assertEqual(events[-1].event_type, "run.failed")

    def test_pending_mutating_authorize_consumes_signed_approval(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-pending-write-ok"
        run_id = "run-v1c-pending-write-ok"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            tool_name="Write",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(
            run_id=run_id,
            tool="Write",
            secret=secret,
        )
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])
        records, _ = sessions.read()
        consumed = next(
            record
            for record in records
            if record.get("type") == "resume_approval_consumed"
        )
        self.assertEqual(consumed["approver_id"], "operator-1")
        self.assertEqual(consumed["input_digest"], digest_arguments({"value": "x"}))
        self.assertEqual(consumed["tool"], "Write")
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertEqual(plan["decisions"][0]["approval_id"], "approval-call-1")
        self.assertEqual(plan["decisions"][0]["approver_id"], "operator-1")
        events = self._events(durable_root, run_id)
        started = next(
            event
            for event in events
            if event.event_type == "tool.started"
            and event.step_id == "tool:1:0:call-1"
        )
        payload = self._payload(durable_root, run_id, started)
        self.assertEqual(payload["resume_approval_id"], "approval-call-1")
        self.assertEqual(payload["resume_approver_id"], "operator-1")
        self.assertEqual(payload["resume_approval_expires_at"], consumed["expires_at"])

    def test_pending_read_only_retry_requires_explicit_flag(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-pending-retry"
        run_id = "run-v1c-pending-retry"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_retry=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("echo:x")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_retry_ambiguous=True,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        self.assertEqual(plan["decisions"][0]["kind"], "retry")
        events = self._events(durable_root, run_id)
        types = [event.event_type for event in events]
        self.assertIn("resume.tool_retry_started", types)
        retry_started = next(
            event for event in events if event.event_type == "resume.tool_retry_started"
        )
        payload = self._payload(durable_root, run_id, retry_started)
        self.assertEqual(payload["previous_attempt"], 1)
        self.assertEqual(payload["attempt"], 2)

    def test_pending_authorize_preserves_completed_sibling_call(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-mixed-pending"
        run_id = "run-v1c-mixed-pending"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            second_completed_call=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("echo:x")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])
        records, _ = sessions.read()
        plan = next(record for record in records if record.get("type") == "resume_plan")
        kinds = {decision["call_id"]: decision["kind"] for decision in plan["decisions"]}
        self.assertEqual(kinds, {"call-1": "authorize", "call-2": "skip"})
        events = self._events(durable_root, run_id)
        cancelled = [
            event
            for event in events
            if event.event_type == "step.cancelled" and event.step_id == "tool:1:1:call-2"
        ]
        self.assertEqual(cancelled, [])
        finished = {
            event.step_id
            for event in events
            if event.event_type == "step.finished"
        }
        self.assertIn("tool:1:0:call-1", finished)
        self.assertIn("tool:1:1:call-2", finished)
        turn_finished = [
            event
            for event in events
            if event.event_type == "step.finished" and event.step_id == "turn:1"
        ]
        self.assertEqual(len(turn_finished), 1)

    def test_resume_approval_tokens_require_durable_resume_config(self) -> None:
        workspace = self.workspace()
        secret = "test-resume-approval-secret-32-bytes"
        with self.assertRaises(RuntimeConfigurationError) as raised:
            RuntimeConfig(
                workspace=str(workspace),
                resume_approval_secret=secret,
                resume_approval_tokens=("token",),
            )
        self.assertIn("durable_resume", str(raised.exception))

    def test_pending_authorize_rejects_expired_approval(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-expired"
        run_id = "run-v1c-expired"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            tool_name="Write",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        expired = ResumeApproval(
            approval_id="approval-expired",
            approver_id="operator-1",
            run_id=run_id,
            step_id="tool:1:0:call-1",
            call_id="call-1",
            tool_name="Write",
            input_digest=digest_arguments({"value": "x"}),
            expires_at=int(time.time()) - 60,
        )
        token = sign_resume_approval(expired, secret, now=expired.expires_at - 60)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        with self.assertRaises(ResumeConflictError) as raised:
            runtime.run_collect("go", resume=transcript)
        self.assertIn("expired", str(raised.exception))
        self.assertEqual(calls, [])
        events = self._events(durable_root, run_id)
        self.assertEqual(events[-1].event_type, "run.failed")

    def test_consumed_approval_cannot_be_replayed(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-replay"
        run_id = "run-v1c-replay"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            tool_name="Write",
        )
        sessions.append(
            "resume_approval_consumed",
            {
                "approval_id": "approval-call-1",
                "approver_id": "operator-1",
                "run_id": run_id,
                "step_id": "tool:1:0:call-1",
                "call_id": "call-1",
                "tool": "Write",
                "input_digest": digest_arguments({"value": "x"}),
                "expires_at": int(time.time()) + 3600,
            },
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(run_id=run_id, tool="Write", secret=secret)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        with self.assertRaises(ResumeConflictError) as raised:
            runtime.run_collect("go", resume=transcript)
        self.assertIn("already consumed", str(raised.exception))
        self.assertEqual(calls, [])

    def test_pending_authorize_rejects_post_hook_input_rewrite(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-rewrite"
        run_id = "run-v1c-rewrite"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_authorize=True,
            tool_name="Write",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(run_id=run_id, tool="Write", secret=secret)
        calls: list[str] = []
        hooks = HookRegistry()
        hooks.register(
            "PreToolUse",
            lambda _payload: HookResult.modify_input(
                {"value": "rewritten"}, reason="test rewrite"
            ),
            name="rewriter",
            tool="Write",
        )

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            hooks=hooks,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        report = runtime.run_collect("go", resume=transcript)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "error_during_execution")
        self.assertTrue(
            any("post-hook input" in error for error in result.errors),
            result.errors,
        )
        self.assertEqual(calls, [])
        records, _ = sessions.read()
        self.assertFalse(
            any(record.get("type") == "resume_approval_consumed" for record in records)
        )

    def test_pending_mutating_retry_consumes_signed_approval(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-mutating-retry"
        run_id = "run-v1c-mutating-retry"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_retry=True,
            tool_name="Write",
            tool_side_effect="idempotent",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(run_id=run_id, tool="Write", secret=secret)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(
                _spec("Write", counted, kind="write", semantics="idempotent")
            ),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_retry_ambiguous=True,
            resume_retry_tools=("Write",),
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        report = runtime.run_collect("go", resume=transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")
        self.assertEqual(calls, ["x"])
        events = self._events(durable_root, run_id)
        retry_started = next(
            event for event in events if event.event_type == "resume.tool_retry_started"
        )
        payload = self._payload(durable_root, run_id, retry_started)
        self.assertEqual(payload["resume_approval_id"], "approval-call-1")
        self.assertEqual(payload["resume_approver_id"], "operator-1")
        self.assertEqual(payload["previous_attempt"], 1)
        self.assertEqual(payload["attempt"], 2)
        self.assertEqual(payload["tool_side_effect"], "idempotent")
        self.assertTrue(payload["tool_idempotency_key"].startswith("tool:"))
        finished = [
            event
            for event in events
            if event.event_type == "step.finished"
            and event.step_id == "tool:1:0:call-1"
        ]
        self.assertEqual(len(finished), 1)

    def test_pending_at_most_once_retry_is_refused_before_the_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-at-most-once-retry"
        run_id = "run-v1c-at-most-once-retry"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_retry=True,
            tool_name="Write",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(run_id=run_id, tool="Write", secret=secret)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(_spec("Write", counted, kind="write")),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_retry_ambiguous=True,
            resume_retry_tools=("Write",),
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        with self.assertRaises(ResumeConflictError) as raised:
            runtime.run_collect("go", resume=transcript)
        self.assertIn("at-most-once", str(raised.exception))
        self.assertEqual(calls, [])
        events = self._events(durable_root, run_id)
        types = [event.event_type for event in events]
        self.assertNotIn("resume.tool_retry_started", types)
        records, _ = sessions.read()
        self.assertFalse(
            any(record.get("type") == "resume_approval_consumed" for record in records)
        )

    def test_idempotent_retry_reuses_the_content_bound_key(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-idempotent-key"
        run_id = "run-v1c-idempotent-key"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            pending_retry=True,
            tool_name="Write",
            tool_side_effect="idempotent",
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        secret = "test-resume-approval-secret-32-bytes"
        token = self._approval_token(run_id=run_id, tool="Write", secret=secret)
        seen: list[tuple[str, int, str]] = []

        def counted(_payload: dict, context: ToolContext) -> ToolResult:
            seen.append(
                (context.idempotency_key, context.attempt, context.effect_semantics)
            )
            return ToolResult.ok("written")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            tools=_registry(
                _spec("Write", counted, kind="write", semantics="idempotent")
            ),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
            resume_retry_ambiguous=True,
            resume_retry_tools=("Write",),
            resume_approval_secret=secret,
            resume_approval_tokens=(token,),
            allowed_tools=("Write",),
        )

        report = runtime.run_collect("go", resume=transcript)
        result = self.assertExactlyOneResult(report)
        self.assertEqual(result.subtype, "success", result.errors)
        events = self._events(durable_root, run_id)
        original = next(
            event
            for event in events
            if event.event_type == "tool.started"
            and event.step_id == "tool:1:0:call-1"
        )
        original_key = self._payload(durable_root, run_id, original)["idempotency_key"]
        retry = next(
            event for event in events if event.event_type == "resume.tool_retry_started"
        )
        retry_payload = self._payload(durable_root, run_id, retry)
        self.assertEqual(retry_payload["tool_idempotency_key"], original_key)
        self.assertEqual(seen, [(original_key, 2, "idempotent")])

    def test_dangling_tool_effect_refuses_resume_without_running_handler(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-dangling"
        run_id = "run-v1c-dangling"
        sessions, _snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=durable_root,
            session_dir=session_dir,
            session_id=session_id,
            run_id=run_id,
            tool_call=True,
            dangling_effect=True,
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        calls: list[str] = []

        def counted(payload: dict, _context: ToolContext) -> ToolResult:
            calls.append(str(payload.get("value", "")))
            return ToolResult.ok("should not run")

        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("unused")],
            workspace=workspace,
            tools=_registry(_spec("Echo", counted)),
            sessions=sessions,
            step_journal=journal,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        with self.assertRaises(ResumeConflictError):
            runtime.run_collect("go", resume=transcript)
        self.assertEqual(calls, [])
        events = self._events(durable_root, run_id)
        types = [event.event_type for event in events]
        self.assertIn("run.fenced", types)
        self.assertEqual(types[-1], "run.failed")
        failure = self._payload(durable_root, run_id, events[-1])
        self.assertEqual(failure["reason"], "resume_conflict")

    def test_terminal_run_refuses_resume(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-terminal"
        run_id = "run-v1c-terminal"
        journal = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        journal.start_run(metadata={"agent": "main"})
        journal.run_started(payload={"agent": "main"})
        snapshot = journal.snapshot()
        journal.fail_run(payload={"reason": "crashed"})
        journal.close()

        sessions = SessionStore(session_dir, session_id=session_id)
        sessions.append(
            "session_start",
            {
                "agent": "main",
                "subtype": "init",
                "content": "",
                "data": {
                    "durable_binding": {
                        **snapshot["binding"],
                        "step_journal": True,
                    }
                },
            },
        )
        sessions.record_user(UserMessage(content=(TextBlock(text="prior"),)))
        sessions.record_assistant(
            AssistantMessage(
                content=(TextBlock(text="done"),),
                model="claude-sonnet-4-5",
                usage=Usage(),
                stop_reason="end_turn",
            )
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        resumed = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            sessions=sessions,
            step_journal=resumed,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )

        with self.assertRaises(ResumeConflictError):
            runtime.run_collect("go", resume=transcript)
        events = self._events(durable_root, run_id)
        self.assertEqual(
            [event.event_type for event in events],
            ["run.created", "run.started", "run.failed"],
        )

    def test_active_journal_lease_refuses_resume(self) -> None:
        workspace = self.workspace()
        durable_root = self.temp_dir() / "durable"
        session_dir = self.temp_dir() / "sessions"
        session_id = "sess-v1c-active"
        run_id = "run-v1c-active"
        live = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        live.start_run(metadata={"agent": "main"})
        live.run_started(payload={"agent": "main"})
        snapshot = live.snapshot()
        sessions = SessionStore(session_dir, session_id=session_id)
        sessions.append(
            "session_start",
            {
                "agent": "main",
                "subtype": "init",
                "content": "",
                "data": {
                    "durable_binding": {
                        **snapshot["binding"],
                        "step_journal": True,
                    }
                },
            },
        )
        sessions.record_user(UserMessage(content=(TextBlock(text="prior"),)))
        sessions.record_assistant(
            AssistantMessage(
                content=(TextBlock(text="done"),),
                model="claude-sonnet-4-5",
                usage=Usage(),
                stop_reason="end_turn",
            )
        )
        transcript = sessions.transcript(session_id, require_integrity=True)
        contender = self._journal(
            durable_root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
        )
        runtime = self.runtime(
            [text_turn("next")],
            workspace=workspace,
            sessions=sessions,
            step_journal=contender,
            config=None,
            session_id=session_id,
            run_id=run_id,
            durable_dir=str(durable_root),
            durable_resume=True,
            durable_lease_seconds=30,
        )
        try:
            with self.assertRaises(ResumeConflictError):
                runtime.run_collect("go", resume=transcript)
        finally:
            live.close()
        events = self._events(durable_root, run_id)
        self.assertEqual(
            [event.event_type for event in events],
            ["run.created", "run.started"],
        )

    def test_durable_fork_creates_child_journal_with_parent_binding(self) -> None:
        workspace = self.workspace()
        parent_root = self.temp_dir() / "parent-durable"
        child_root = self.temp_dir() / "child-durable"
        parent_sessions_dir = self.temp_dir() / "parent-sessions"
        child_sessions_dir = self.temp_dir() / "child-sessions"
        parent_session = "sess-v1c-fork-parent"
        child_session = "sess-v1c-fork-child"
        parent_run = "run-v1c-fork-parent"
        child_run = "run-v1c-fork-child"
        parent_sessions, snapshot = self._crashed_session(
            workspace=workspace,
            durable_root=parent_root,
            session_dir=parent_sessions_dir,
            session_id=parent_session,
            run_id=parent_run,
        )
        parent_transcript = parent_sessions.transcript(
            parent_session, require_integrity=True
        )
        records, _ = parent_sessions.read()
        checkpoint_payload = build_checkpoint(
            session_id=parent_session,
            record_index=len(records),
            transcript=parent_transcript,
            turns=1,
            tool_calls=0,
            cost_usd=0.0,
            usage={},
            model="claude-sonnet-4-5",
            provider="scripted",
            permission_mode="default",
            run_id=parent_run,
            durable_binding=snapshot["binding"],
        )
        parent_sessions.append("checkpoint", checkpoint_payload)
        records, _ = parent_sessions.read()
        checkpoint = select_checkpoint(records)
        assert checkpoint is not None
        parent_events_before = [
            (event.event_type, event.step_id)
            for event in self._events(parent_root, parent_run)
        ]

        child_sessions = SessionStore(child_sessions_dir, session_id=child_session)
        child_journal = self._journal(
            child_root,
            run_id=child_run,
            session_id=child_session,
            workspace=workspace,
            parent_run_id=parent_run,
        )
        config = RuntimeConfig(
            workspace=str(workspace),
            run_id=child_run,
            session_id=child_session,
            durable_dir=str(child_root),
            durable_lease_seconds=30,
            resume_from=checkpoint,
            parent_session=parent_session,
            durable_parent={
                "parent_run_id": parent_run,
                "parent_checkpoint_id": checkpoint.record_index,
                "parent_sequence": snapshot["binding"]["sequence"],
                "parent_head_digest": snapshot["binding"]["head_digest"],
                "resume_from_session": parent_session,
            },
        )
        runtime = AgentRuntime(
            provider=self.provider([text_turn("forked")]),
            config=config,
            tools=ToolRegistry(),
            sessions=child_sessions,
            step_journal=child_journal,
            tracer=self.tracer,
        )
        report = runtime.run_collect("go", resume=parent_transcript)
        self.assertEqual(self.assertExactlyOneResult(report).subtype, "success")

        child_events = self._events(child_root, child_run)
        created = self._payload(child_root, child_run, child_events[0])
        self.assertEqual(created["parent_run_id"], parent_run)
        self.assertEqual(created["parent_checkpoint_id"], checkpoint.record_index)
        self.assertEqual(created["parent_sequence"], snapshot["binding"]["sequence"])
        self.assertEqual(created["parent_head_digest"], snapshot["binding"]["head_digest"])
        self.assertEqual(created["resume_from_session"], parent_session)
        self.assertEqual(
            [
                (event.event_type, event.step_id)
                for event in self._events(parent_root, parent_run)
            ],
            parent_events_before,
        )
        child_records, _ = child_sessions.read()
        start = next(
            record for record in child_records if record.get("type") == "session_start"
        )
        self.assertEqual(start["data"]["durable_binding"]["run_id"], child_run)


if __name__ == "__main__":
    unittest.main()
