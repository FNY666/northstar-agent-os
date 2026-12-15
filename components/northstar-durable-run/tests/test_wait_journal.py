"""Tests for binding a WaitLedger to the runtime journal (wait_ref slice)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(COMPONENT_ROOT.parent / "northstar-agent-runtime"))

from durable_wait import (  # noqa: E402
    WaitCommitUncertain,
    WaitError,
    WaitLedger,
    WaitNotFound,
    WaitRef,
)
from event_store import EventStore  # noqa: E402
from runtime_journal import (  # noqa: E402
    RuntimeJournal,
    RuntimeJournalError,
    verify_checkpoint_binding,
)
from wait_journal import (  # noqa: E402
    WaitJournalBridge,
    WaitJournalError,
)


class WaitJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="wait-journal-")
        self.root = Path(self._temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.ledger = WaitLedger(self.root / "waits")
        self.journal = RuntimeJournal.for_runtime(
            self.root / "journal",
            run_id="run-1",
            session_id="sess-1",
            workspace=self.workspace,
            lease_ttl_seconds=30,
        )
        self.journal.start_run(metadata={})
        self.journal.run_started(payload={})
        self.journal.turn_started(turn=1, attempt=1, payload={})

    def tearDown(self) -> None:
        self.journal.close()
        self._temp.cleanup()

    def ref(self, *, generation: int = 0, turn: int = 1, attempt: int = 1) -> WaitRef:
        decision = self.ledger.create_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            now=1_000,
            payload={"request": "approve"},
            generation=generation,
        )
        return WaitRef.from_decision(decision, turn=turn, attempt=attempt)

    def test_wait_ref_round_trip_and_tamper_rejection(self) -> None:
        decision = self.ledger.create_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            now=1_000,
        )
        ref = WaitRef.from_decision(decision, turn=1, attempt=1)
        encoded = ref.to_dict()
        self.assertEqual(WaitRef.from_dict(encoded), ref)
        self.assertTrue(ref.matches(decision))

        changed = dict(encoded)
        changed["deadline_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(WaitError):
            WaitRef.from_dict(changed)
        changed = dict(encoded)
        changed["ref_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(WaitError):
            WaitRef.from_dict(changed)
        changed = dict(encoded)
        changed["run_id"] = "run-2"
        with self.assertRaises(WaitError):
            WaitRef.from_dict(changed, expected_run_id="run-1")
        with self.assertRaises(WaitError):
            WaitRef.from_dict(encoded, expected_turn=2)
        with self.assertRaises(WaitError):
            WaitRef.from_dict(encoded, expected_attempt=2)

    def test_preview_is_read_only_and_reference_matches_created_wait(self) -> None:
        preview = self.ledger.preview_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            turn=1,
            attempt=1,
        )
        self.assertEqual(self.ledger.health().state, "empty")
        with self.assertRaises(WaitNotFound):
            self.ledger.reference("run-1", "step-1", turn=1, attempt=1)
        decision = self.ledger.create_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            now=1_000,
        )
        self.assertTrue(preview.matches(decision))
        self.assertEqual(
            self.ledger.reference("run-1", "step-1", turn=1, attempt=1), preview
        )

    def test_journal_records_and_returns_wait_ref(self) -> None:
        ref = self.ref()
        self.journal.turn_waiting(
            turn=1,
            attempt=1,
            payload={"reason": "approval"},
            wait_ref=ref.to_dict(),
        )
        self.assertEqual(self.journal.wait_ref(turn=1, attempt=1), ref.to_dict())

        events = EventStore(self.root / "journal" / "run-1" / "events.jsonl").read_history(
            "run-1"
        )
        waiting = [event for event in events if event.event_type == "step.waiting"]
        self.assertEqual(len(waiting), 1)
        payload = json.loads(
            EventStore(self.root / "journal" / "run-1" / "events.jsonl").read_blob(
                waiting[0]
            )
        )
        self.assertEqual(payload["wait_ref"], ref.to_dict())
        self.assertEqual(payload["reason"], "approval")

        with self.assertRaises(RuntimeJournalError):
            self.journal.turn_waiting(
                turn=1,
                attempt=2,
                payload={"reason": "wrong attempt"},
                wait_ref=ref.to_dict(),
            )
        with self.assertRaises(RuntimeJournalError):
            self.journal.turn_waiting(
                turn=2,
                attempt=1,
                payload={"reason": "wrong turn"},
                wait_ref=ref.to_dict(),
            )

    def test_checkpoint_binding_verifies_wait_ref(self) -> None:
        ref = self.ref()
        self.journal.turn_waiting(
            turn=1, attempt=1, payload={"reason": "approval"}, wait_ref=ref.to_dict()
        )
        before = self.journal.binding()
        assert before is not None
        self.journal.checkpoint_created(
            checkpoint_id="run-1:1",
            record_index=1,
            transcript_digest="a" * 64,
            sequence_before=before["sequence"],
            payload={"boundary": "approval"},
            wait_ref=ref.to_dict(),
        )
        binding = self.journal.binding()
        assert binding is not None
        verified = verify_checkpoint_binding(
            self.root / "journal",
            run_id="run-1",
            sequence=binding["sequence"],
            head_digest=binding["head_digest"],
            expected_wait_ref=ref.to_dict(),
        )
        self.assertEqual(verified["event_type"], "checkpoint.created")
        self.assertEqual(verified["wait_ref"], ref.to_dict())

        other = self.ledger.create_wait(
            "run-1",
            "step-2",
            kind="signal",
            signal_name="approval",
            deadline_at=3_000,
            now=1_000,
        )
        other_ref = WaitRef.from_decision(other, turn=1, attempt=2)
        with self.assertRaises(RuntimeJournalError):
            verify_checkpoint_binding(
                self.root / "journal",
                run_id="run-1",
                sequence=binding["sequence"],
                head_digest=binding["head_digest"],
                expected_wait_ref=other_ref.to_dict(),
            )

    def test_bridge_begin_and_resume(self) -> None:
        bridge = WaitJournalBridge(self.ledger, self.journal)
        binding = bridge.begin_approval(
            "run-1", "step-1", turn=1, attempt=1, now=1_000, deadline_at=2_000
        )
        self.assertEqual(binding.status, "waiting")
        self.assertEqual(
            bridge.resume_wait("run-1", "step-1", turn=1, attempt=1).status, "waiting"
        )

        self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=1_001,
            payload={"decision": "approve"},
        )
        decision = bridge.resume_wait("run-1", "step-1", turn=1, attempt=1)
        self.assertEqual(decision.status, "signalled")
        self.assertEqual(decision.payload, {"decision": "approve"})

        with self.assertRaises(WaitJournalError):
            bridge.resume_wait("run-1", "step-2", turn=1, attempt=1)
        with self.assertRaises(WaitJournalError):
            bridge.resume_wait("run-1", "step-1", turn=1, attempt=2)

    def test_journal_failure_does_not_create_wait(self) -> None:
        bridge = WaitJournalBridge(self.ledger, self.journal)
        with mock.patch.object(
            self.journal, "turn_waiting", side_effect=RuntimeJournalError("boom")
        ):
            with self.assertRaises(WaitJournalError):
                bridge.begin_approval(
                    "run-1", "step-1", turn=1, attempt=1, now=1_000
                )
        self.assertEqual(self.ledger.health().state, "empty")
        with self.assertRaises(WaitNotFound):
            self.ledger.reference("run-1", "step-1", turn=1, attempt=1)

    def test_invalid_deadline_does_not_write_marker(self) -> None:
        bridge = WaitJournalBridge(self.ledger, self.journal)
        with self.assertRaises(WaitJournalError):
            bridge.begin_approval(
                "run-1", "step-1", turn=1, attempt=1, now=1_000, deadline_at=1_000
            )
        self.assertIsNone(self.journal.wait_ref(turn=1, attempt=1))
        self.assertEqual(self.ledger.health().state, "empty")

    def test_marker_without_ledger_record_fails_closed(self) -> None:
        ref = self.ledger.preview_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            turn=1,
            attempt=1,
        )
        self.journal.turn_waiting(
            turn=1, attempt=1, payload={"reason": "approval"}, wait_ref=ref.to_dict()
        )
        bridge = WaitJournalBridge(self.ledger, self.journal)
        with self.assertRaises(WaitJournalError):
            bridge.resume_wait("run-1", "step-1", turn=1, attempt=1)

    def test_uncertain_commit_is_recovered_and_retried_once(self) -> None:
        bridge = WaitJournalBridge(self.ledger, self.journal)
        original = self.ledger.create_wait
        calls = 0

        def flaky(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise WaitCommitUncertain("simulated uncertain append")
            return original(*args, **kwargs)

        with mock.patch.object(self.ledger, "create_wait", side_effect=flaky):
            binding = bridge.begin_approval(
                "run-1", "step-1", turn=1, attempt=1, now=1_000, deadline_at=2_000
            )
        self.assertEqual(binding.status, "waiting")
        self.assertEqual(calls, 2)
        self.assertEqual(
            self.ledger.reconcile("run-1", "step-1").status, "waiting"
        )

    def test_checkpoint_requires_matching_wait(self) -> None:
        bridge = WaitJournalBridge(self.ledger, self.journal)
        ref = self.ledger.preview_wait(
            "run-1",
            "step-1",
            kind="signal",
            signal_name="approval",
            deadline_at=2_000,
            turn=1,
            attempt=1,
        )
        with self.assertRaises(WaitJournalError):
            bridge.record_checkpoint(
                ref,
                checkpoint_id="run-1:1",
                record_index=1,
                transcript_digest="a" * 64,
            )
        self.assertEqual(
            self.journal.binding()["last_turn"] if self.journal.binding() else 0, 0
        )


if __name__ == "__main__":
    unittest.main()
