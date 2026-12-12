"""Two-phase ToolEffectLedger contract for the runtime journal (v1b)."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_ROOT = COMPONENT_ROOT.parent / "northstar-run-contract"
for path in (COMPONENT_ROOT, CONTRACT_ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from durable_contract import EVENT_SCHEMA_VERSION, EventContract, RunContract  # noqa: E402
from event_store import EventStore  # noqa: E402
from tool_ledger import ToolEffectLedger  # noqa: E402


def _canonical(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _digest(value) -> str:
    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


class PhaseHarness:
    def __init__(self, test: unittest.TestCase) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        test.addCleanup(self.tempdir.cleanup)
        root = Path(self.tempdir.name)
        self.run_id = "run-phases"
        self.store = EventStore(root / "events.jsonl")
        self.run = RunContract.from_dict(
            {
                "schema_version": "northstar.durable-run.v1",
                "task_id": "task",
                "thread_id": "thread",
                "run_id": self.run_id,
                "parent_run_id": None,
                "status": "planned",
                "deadline_at": 2000,
                "scope_snapshot": ["runtime:main"],
                "trace_id": "trace",
            }
        )
        self.ledger = ToolEffectLedger(
            self.store,
            run_id=self.run_id,
            ledger_path=root / "tool-results.json",
            append=self._append,
        )

    def _append(self, *, event_type, status, step_id, idempotency_key, now, payload):
        body = dict(payload)
        raw = _canonical(body)
        history = self.store.read_history(self.run_id)
        event = EventContract.from_dict(
            {
                "schema_version": EVENT_SCHEMA_VERSION,
                "event_id": f"event-{len(history) + 1:06d}",
                "task_id": self.run.task_id,
                "thread_id": self.run.thread_id,
                "run_id": self.run_id,
                "step_id": step_id,
                "sequence": len(history) + 1,
                "event_type": event_type,
                "status": status,
                "occurred_at": now,
                "idempotency_key": idempotency_key,
                "trace_id": self.run.trace_id,
                "payload_digest": _digest(body),
                "blob_ref": self.store.blob_store.put(raw),
            }
        )
        self.store.append_event(event)

    def types(self):
        return [
            event.event_type
            for event in self.store.read_history(self.run_id)
            if event.event_type.startswith("tool.")
        ]

    def payloads(self):
        return [
            json.loads(self.store.read_blob(event).decode("utf-8"))
            for event in self.store.read_history(self.run_id)
            if event.event_type.startswith("tool.")
        ]


class TwoPhaseLedgerTests(unittest.TestCase):
    def test_begin_then_complete_writes_started_then_completed(self) -> None:
        h = PhaseHarness(self)
        attempt = h.ledger.begin_effect(
            step_id="tool:1:0:c1", tool_call_id="c1", now=10
        )
        self.assertEqual(attempt, 1)
        self.assertEqual(h.ledger.state_of("c1"), "started")
        result = {"tool_use_id": "c1", "content": "ok", "is_error": False}
        digest = h.ledger.complete_effect(
            tool_call_id="c1",
            attempt=attempt,
            result=result,
            expected_result_digest=_digest(result),
            now=11,
        )
        self.assertEqual(digest, _digest(result))
        self.assertEqual(h.types(), ["tool.started", "tool.completed"])
        completed = h.payloads()[1]
        self.assertEqual(completed["result_digest"], digest)
        self.assertFalse(completed["adopted"])
        found, replayed = h.ledger.replay_result("c1")
        self.assertTrue(found)
        self.assertEqual(replayed, result)

    def test_digest_mismatch_leaves_effect_open_and_uncached(self) -> None:
        h = PhaseHarness(self)
        attempt = h.ledger.begin_effect(
            step_id="tool:1:0:c1", tool_call_id="c1", now=10
        )
        with self.assertRaises(ValueError):
            h.ledger.complete_effect(
                tool_call_id="c1",
                attempt=attempt,
                result={"content": "actual"},
                expected_result_digest=_digest({"content": "claimed"}),
                now=11,
            )
        self.assertEqual(h.ledger.state_of("c1"), "started")
        self.assertEqual(h.types(), ["tool.started"])
        self.assertEqual(h.ledger.replay_result("c1"), (False, None))

    def test_complete_rejects_an_attempt_that_was_not_started(self) -> None:
        h = PhaseHarness(self)
        h.ledger.begin_effect(step_id="tool:1:0:c1", tool_call_id="c1", now=10)
        with self.assertRaises(ValueError):
            h.ledger.complete_effect(
                tool_call_id="c1",
                attempt=2,
                result={"content": "wrong"},
                now=11,
            )
        self.assertEqual(h.types(), ["tool.started"])

    def test_fail_effect_closes_the_attempt_without_a_cached_result(self) -> None:
        h = PhaseHarness(self)
        attempt = h.ledger.begin_effect(
            step_id="tool:1:0:c1", tool_call_id="c1", now=10
        )
        h.ledger.fail_effect(
            tool_call_id="c1",
            attempt=attempt,
            error_class="RuntimeError",
            ambiguous=True,
            now=11,
        )
        self.assertEqual(h.ledger.state_of("c1"), "failed")
        self.assertEqual(h.types(), ["tool.started", "tool.failed"])
        self.assertTrue(h.payloads()[1]["ambiguous"])
        self.assertEqual(h.ledger.replay_result("c1"), (False, None))

    def test_begin_rejects_an_open_effect(self) -> None:
        h = PhaseHarness(self)
        h.ledger.begin_effect(step_id="tool:1:0:c1", tool_call_id="c1", now=10)
        with self.assertRaises(ValueError):
            h.ledger.begin_effect(
                step_id="tool:1:0:c1", tool_call_id="c1", now=11
            )

    def test_public_adopt_completed_requires_the_same_attempt_and_digest(self) -> None:
        h = PhaseHarness(self)
        attempt = h.ledger.begin_effect(
            step_id="tool:1:0:c1", tool_call_id="c1", now=10
        )
        result = {"tool_use_id": "c1", "content": "from transcript", "is_error": False}
        with self.assertRaises(ValueError):
            h.ledger.adopt_completed(
                step_id="tool:1:0:c1",
                tool_call_id="c1",
                idempotency_key="tool:c1",
                attempt=attempt,
                now=11,
                result=result,
                expected_result_digest=_digest({"other": True}),
            )
        self.assertEqual(h.ledger.state_of("c1"), "started")
        h.ledger.adopt_completed(
            step_id="tool:1:0:c1",
            tool_call_id="c1",
            idempotency_key="tool:c1",
            attempt=attempt,
            now=12,
            result=result,
            expected_result_digest=_digest(result),
        )
        self.assertEqual(h.ledger.state_of("c1"), "completed")
        self.assertTrue(h.payloads()[1]["adopted"])


if __name__ == "__main__":
    unittest.main()
