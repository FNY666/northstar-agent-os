"""Tests for the direct runtime -> durable-run journal writer (v1a/v1b)."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT_ROOT))

from event_store import EventStore  # noqa: E402
from runner import LeaseManager  # noqa: E402
from runtime_journal import RuntimeJournal, RuntimeJournalError  # noqa: E402


def canonical_digest(event) -> str:
    return "sha256:" + hashlib.sha256(event.canonical_json()).hexdigest()


def step(*, call_id: str = "c1", turn: int = 1, ordinal: int = 0):
    return types.SimpleNamespace(
        turn=turn,
        ordinal=ordinal,
        call_id=call_id,
        tool="Read",
        step_id=f"tool:{turn}:{ordinal}:{call_id}",
        call_id_raw_digest="sha256:" + "a" * 64,
    )


class RuntimeJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="runtime-journal-")
        self.root = Path(self._temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.durable = self.root / "durable"

    def tearDown(self) -> None:
        self._temp.cleanup()

    def journal(self, *, run_id: str = "run-1", session_id: str = "sess-1") -> RuntimeJournal:
        return RuntimeJournal.for_runtime(
            self.durable,
            run_id=run_id,
            session_id=session_id,
            workspace=self.workspace,
            lease_ttl_seconds=30,
        )

    def test_event_chain_and_binding_are_consistent(self) -> None:
        journal = self.journal()
        created = journal.start_run(metadata={"agent": "main"})
        started = journal.run_started(payload={"agent": "main"})
        self.assertEqual(created["sequence"], 1)
        self.assertEqual(started["sequence"], 2)

        journal.turn_started(turn=1, attempt=1, payload={"input_digest": "sha256:" + "0" * 64})
        journal.turn_finished(turn=1, attempt=1, payload={"outcome": "finished"})
        binding = journal.binding()
        assert binding is not None
        self.assertEqual(binding["sequence"], 4)
        self.assertEqual(binding["last_turn"], 1)

        store = EventStore(self.durable / "run-1" / "events.jsonl")
        events = store.read_history("run-1")
        self.assertEqual(
            [event.event_type for event in events],
            ["run.created", "run.started", "step.started", "step.finished"],
        )
        self.assertEqual(binding["head_digest"], canonical_digest(events[-1]))
        self.assertEqual(events[2].step_id, "turn:1")
        self.assertEqual(store.derive_state("run-1")["status"], "running")
        journal.close()

    def test_checkpoint_created_records_pre_event_head(self) -> None:
        journal = self.journal()
        journal.start_run(metadata={})
        journal.run_started(payload={})
        journal.turn_started(turn=1, attempt=1, payload={})
        journal.turn_finished(turn=1, attempt=1, payload={})
        before = journal.binding()
        assert before is not None
        journal.checkpoint_created(
            checkpoint_id="run-1:7",
            record_index=7,
            transcript_digest="a" * 64,
            sequence_before=before["sequence"],
            payload={"boundary": "after_text"},
        )
        after = journal.binding()
        assert after is not None
        self.assertEqual(after["sequence"], before["sequence"] + 1)
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
        checkpoint = events[-1]
        self.assertEqual(checkpoint.event_type, "checkpoint.created")
        self.assertEqual(checkpoint.step_id, "__run__")
        payload = json.loads(EventStore(self.durable / "run-1" / "events.jsonl").read_blob(checkpoint))
        self.assertEqual(payload["sequence_before"], before["sequence"])
        self.assertEqual(payload["checkpoint_id"], "run-1:7")
        journal.finish_run(payload={"subtype": "success"})
        journal.close()

    def test_duplicate_append_is_idempotent(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        journal.turn_finished(turn=1, attempt=1, payload={"outcome": "finished"})
        journal.turn_finished(turn=1, attempt=1, payload={"outcome": "finished"})
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
        self.assertEqual([event.event_type for event in events].count("step.finished"), 1)
        journal.finish_run(payload={})
        journal.close()

    def test_conflicting_idempotency_key_is_rejected(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        journal.turn_finished(turn=1, attempt=1, payload={"outcome": "finished"})
        with self.assertRaises(RuntimeJournalError):
            journal.turn_finished(
                turn=1, attempt=1, payload={"outcome": "finished", "changed": True}
            )
        journal.finish_run(payload={})
        journal.close()

    def test_terminal_event_is_last(self) -> None:
        journal = self.journal()
        journal.start_run(metadata={})
        journal.run_started(payload={})
        journal.finish_run(payload={"subtype": "success"})
        with self.assertRaises(RuntimeJournalError):
            journal.turn_started(turn=1, attempt=1, payload={})
        journal.close()

    def test_terminal_duplicate_after_close_is_idempotent(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.finish_run(payload={"subtype": "success"})
        journal.close()

        # A retry after the writer released its lease must observe the
        # recorded terminal, not append a second one or report a new failure.
        journal.finish_run(payload={"subtype": "success"})
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
        self.assertEqual(
            [event.event_type for event in events],
            ["run.created", "run.started", "run.finished"],
        )

    def test_tool_step_and_effect_events_are_ordered_and_summarized(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        item = step()
        journal.tool_planned(
            step=item,
            input_digest="sha256:" + "1" * 64,
            payload={"agent": "main"},
        )
        journal.tool_authorized(
            step=item,
            input_digest="sha256:" + "2" * 64,
            payload={"permission_source": "mode"},
        )
        attempt = journal.tool_effect_started(step=item, payload={})
        result = {"tool_use_id": "c1", "content": "ok", "is_error": False}
        result_digest = "sha256:" + hashlib.sha256(
            json.dumps(
                result,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        journal.tool_completed(
            step=item,
            attempt=attempt,
            result=result,
            result_digest=result_digest,
            result_is_error=False,
            duration_ms=3,
            payload={},
        )
        journal.turn_finished(turn=1, attempt=1, payload={})
        binding = journal.binding()
        assert binding is not None
        self.assertEqual(binding["completed_tools"], ["c1"])
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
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
            ],
        )
        self.assertEqual(
            [event.idempotency_key for event in events[3:8]],
            [
                "runtime:run-1:tool-step:1:0:c1:planned:attempt-1",
                "runtime:run-1:tool-step:1:0:c1:started:attempt-1",
                "tool:c1:attempt-1:started",
                "tool:c1:attempt-1:completed",
                "runtime:run-1:tool-step:1:0:c1:finished:attempt-1",
            ],
        )
        journal.finish_run(payload={})
        journal.close()

    def test_cancelled_tool_writes_no_effect_event(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        item = step()
        journal.tool_planned(step=item, input_digest="sha256:" + "1" * 64, payload={})
        journal.tool_cancelled(
            step=item,
            outcome="denied",
            payload={"permission_source": "deny"},
        )
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
        self.assertFalse(any(event.event_type.startswith("tool.") for event in events))
        self.assertEqual(events[-1].event_type, "step.cancelled")
        journal.finish_run(payload={})
        journal.close()

    def test_ambiguous_tool_failure_is_summarized_and_not_completed(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        item = step()
        journal.tool_planned(step=item, input_digest="sha256:" + "1" * 64, payload={})
        journal.tool_authorized(
            step=item, input_digest="sha256:" + "1" * 64, payload={}
        )
        attempt = journal.tool_effect_started(step=item, payload={})
        journal.tool_failed(
            step=item,
            attempt=attempt,
            error_class="RuntimeError",
            ambiguous=True,
            payload={},
        )
        binding = journal.binding()
        assert binding is not None
        self.assertEqual(binding["ambiguous_tools"], ["c1"])
        self.assertEqual(binding["completed_tools"], [])
        events = EventStore(self.durable / "run-1" / "events.jsonl").read_history("run-1")
        failed = [event for event in events if event.event_type == "tool.failed"][0]
        payload = json.loads(
            EventStore(self.durable / "run-1" / "events.jsonl").read_blob(failed)
        )
        self.assertTrue(payload["ambiguous"])
        self.assertEqual(payload["outcome"], "unknown")
        journal.finish_run(payload={})
        journal.close()

    def test_tool_event_after_terminal_is_rejected(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.finish_run(payload={})
        with self.assertRaises(RuntimeJournalError):
            journal.tool_planned(
                step=step(),
                input_digest="sha256:" + "1" * 64,
                payload={},
            )
        journal.close()

    def test_tool_step_identity_must_match_its_components(self) -> None:
        journal = self.journal()
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        mismatched = types.SimpleNamespace(
            turn=1,
            ordinal=0,
            call_id="c1",
            tool="Read",
            step_id="tool:1:0:other",
            call_id_raw_digest="sha256:" + "a" * 64,
        )
        with self.assertRaises(RuntimeJournalError):
            journal.tool_planned(
                step=mismatched,
                input_digest="sha256:" + "1" * 64,
                payload={},
            )
        bad_digest = types.SimpleNamespace(
            turn=1,
            ordinal=0,
            call_id="c1",
            tool="Read",
            step_id="tool:1:0:c1",
            call_id_raw_digest="sha256:not-a-digest",
        )
        with self.assertRaises(RuntimeJournalError):
            journal.tool_planned(
                step=bad_digest,
                input_digest="sha256:" + "1" * 64,
                payload={},
            )
        journal.finish_run(payload={})
        journal.close()

    def test_overlong_tool_key_is_shortened_not_truncated(self) -> None:
        run_id = "r" * 128
        call_id = "c" * 110
        journal = self.journal(run_id=run_id)
        journal.open_fresh(metadata={})
        journal.turn_started(turn=1, attempt=1, payload={})
        item = types.SimpleNamespace(
            turn=1,
            ordinal=0,
            call_id=call_id,
            tool="Read",
            step_id=f"tool:1:0:{call_id}",
            call_id_raw_digest="sha256:" + "a" * 64,
        )
        journal.tool_planned(
            step=item, input_digest="sha256:" + "1" * 64, payload={}
        )
        event = EventStore(
            self.durable / run_id / "events.jsonl"
        ).read_history(run_id)[-1]
        self.assertLessEqual(len(event.idempotency_key), 256)
        self.assertIn("runtime:sha256_", event.idempotency_key)
        journal.finish_run(payload={})
        journal.close()

    def test_paths_must_stay_outside_workspace_and_direct_child(self) -> None:
        with self.assertRaises(RuntimeJournalError):
            RuntimeJournal.for_runtime(
                self.workspace / "inside",
                run_id="run-1",
                session_id="sess-1",
                workspace=self.workspace,
            )
        with self.assertRaises(RuntimeJournalError):
            RuntimeJournal.for_runtime(
                self.durable,
                run_id="..",
                session_id="sess-1",
                workspace=self.workspace,
            )
        self.durable.mkdir(parents=True)
        outside = self.root / "outside"
        outside.mkdir()
        (self.durable / "run-link").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(RuntimeJournalError):
            RuntimeJournal.for_runtime(
                self.durable,
                run_id="run-link",
                session_id="sess-1",
                workspace=self.workspace,
            )

    def test_active_lease_blocks_a_second_writer(self) -> None:
        lease = LeaseManager(self.durable / "run-1" / "lease.json")
        lease.acquire("other", now=int(time.time()), ttl_seconds=60)
        journal = self.journal()
        with self.assertRaises(RuntimeJournalError):
            journal.start_run(metadata={})
        journal.close()


if __name__ == "__main__":
    unittest.main()
