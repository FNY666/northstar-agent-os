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
from checkpoints import DurableBinding
from loop import RuntimeConfigurationError
from provider_retry import RetryPolicy
from providers.base import ProviderError
from sessions import SessionStore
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


def _spec(name: str, handler, *, kind: str = "read") -> ToolSpec:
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

    def _journal(self, root: Path, *, run_id: str, session_id: str, workspace: Path):
        return self._durable().for_runtime(
            root,
            run_id=run_id,
            session_id=session_id,
            workspace=workspace,
            lease_ttl_seconds=30,
        )

    def _events(self, root: Path, run_id: str):
        store = load_durable("event_store").EventStore(root / run_id / "events.jsonl")
        return store.read_history(run_id)

    def _payload(self, root: Path, run_id: str, event) -> dict:
        store = load_durable("event_store").EventStore(root / run_id / "events.jsonl")
        return json.loads(store.read_blob(event))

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
        authorized = self._payload(durable_root, "run-v1b-tool", events[4])
        self.assertEqual(authorized["outcome"], "authorized")
        self.assertEqual(authorized["permission_source"], "mode")
        started = self._payload(durable_root, "run-v1b-tool", events[5])
        self.assertEqual(started["outcome"], "started")
        self.assertEqual(started["attempt"], 1)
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


if __name__ == "__main__":
    unittest.main()
