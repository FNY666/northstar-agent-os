from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from tools.deterministic_kernel import EventIntegrityError, KernelError, KernelState, SandboxPolicy
from tools.kernel_replay import ReplayEngine
from tools.kernel_snapshot import SnapshotCorrupt, SnapshotStale, build_snapshot
from test_deterministic_kernel import evidence_for


class ReplayEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "events.ndjson"
        from tools.deterministic_kernel import DeterministicKernel

        self.kernel = DeterministicKernel(self.path)
        self.kernel.start_run("run-1", "sha256:input")
        self.plan = SandboxPolicy(workspace=Path(self.tmp.name)).plan(("true",))
        self.kernel.plan_step("run-1", "step-1", "effect-1", self.plan.digest)
        self.kernel.run_step(
            "run-1", "step-1", "effect-1", lambda: {"ok": True},
            plan=self.plan, evidence=evidence_for(self.plan),
        )
        self.kernel.plan_step("run-1", "step-2", "effect-2", self.plan.digest)

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_replay_is_read_only_and_deterministic(self):
        engine = ReplayEngine(str(self.path))
        before = self.path.read_bytes()
        first = engine.full_replay("run-1")
        second = engine.full_replay("run-1")
        self.assertEqual(first, second)
        self.assertEqual(first.state.steps, {"step-1": "completed", "step-2": "planned"})
        self.assertEqual(first.recovery_required_steps, ())
        self.assertEqual(self.path.read_bytes(), before)

    def test_snapshot_tail_replay_matches_full_replay(self):
        engine = ReplayEngine(str(self.path))
        full = engine.full_replay("run-1")
        anchor_state = KernelState(
            "run-1", "running", 4,
            {"step-1": "completed"},
            {"step-1": {"ok": True}},
            {"step-1": self.plan.digest},
        )
        lines = self.path.read_text(encoding="utf-8").splitlines()
        anchor_digest = json.loads(lines[3])["digest"]
        snapshot = build_snapshot("run-1", anchor_state, anchor_digest)
        tail = engine.replay_from_anchor("run-1", snapshot)
        self.assertEqual(tail.state, full.state)
        self.assertEqual(tail.state_digest, full.state_digest)
        self.assertEqual(tail.last_event_digest, full.last_event_digest)

    def test_validated_prefix_cache_reuses_only_verified_digest(self):
        engine = ReplayEngine(str(self.path))
        lines = self.path.read_text(encoding="utf-8").splitlines()
        anchor_digest = json.loads(lines[3])["digest"]
        valid = build_snapshot(
            "run-1",
            KernelState(
                "run-1", "running", 4,
                {"step-1": "completed"}, {"step-1": {"ok": True}},
                {"step-1": self.plan.digest},
            ),
            anchor_digest,
        )
        first = engine.replay_from_anchor("run-1", valid)
        second = engine.replay_from_anchor("run-1", valid)
        self.assertEqual(first, second)
        self.assertEqual(len(engine._validated_prefixes), 1)

        forged = build_snapshot(
            "run-1",
            KernelState("run-1", "running", 4, {"step-1": "planned"}, {}, {"step-1": self.plan.digest}),
            anchor_digest,
        )
        with self.assertRaises(SnapshotStale):
            engine.replay_from_anchor("run-1", forged)
        self.assertEqual(len(engine._validated_prefixes), 1)

    def test_byte_tampering_fails_closed_before_cache_can_be_used(self):
        engine = ReplayEngine(str(self.path))
        lines = self.path.read_text(encoding="utf-8").splitlines()
        anchor_digest = json.loads(lines[3])["digest"]
        snapshot = build_snapshot(
            "run-1",
            KernelState(
                "run-1", "running", 4,
                {"step-1": "completed"}, {"step-1": {"ok": True}},
                {"step-1": self.plan.digest},
            ),
            anchor_digest,
        )
        engine.replay_from_anchor("run-1", snapshot)
        self.assertEqual(len(engine._validated_prefixes), 1)

        event = json.loads(lines[1])
        event["payload"]["step_id"] = "tampered-step"
        lines[1] = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            engine.replay_from_anchor("run-1", snapshot)
        self.assertEqual(len(engine._validated_prefixes), 1)

    def test_rehashed_prefix_changes_anchor_and_forces_cache_miss(self):
        engine = ReplayEngine(str(self.path))
        lines = self.path.read_text(encoding="utf-8").splitlines()
        old_anchor_digest = json.loads(lines[3])["digest"]
        anchor_state = KernelState(
            "run-1", "running", 4,
            {"step-1": "completed"}, {"step-1": {"ok": True}},
            {"step-1": self.plan.digest},
        )
        valid = build_snapshot("run-1", anchor_state, old_anchor_digest)
        engine.replay_from_anchor("run-1", valid)
        self.assertEqual(len(engine._validated_prefixes), 1)

        from tools.deterministic_kernel import _digest

        events = [json.loads(line) for line in lines]
        events[1]["payload"]["plan_digest"] = "sha256:" + "f" * 64
        previous = ""
        for event in events:
            event["previous_digest"] = previous
            body = {key: value for key, value in event.items() if key != "digest"}
            event["digest"] = _digest(body)
            previous = event["digest"]
        self.path.write_text(
            "\n".join(json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")) for event in events) + "\n",
            encoding="utf-8",
        )
        new_anchor_digest = events[3]["digest"]
        forged_for_new_anchor = build_snapshot("run-1", anchor_state, new_anchor_digest)
        with self.assertRaises(EventIntegrityError):
            engine.replay_from_anchor("run-1", forged_for_new_anchor)
        self.assertEqual(len(engine._validated_prefixes), 1)

    def test_snapshot_with_wrong_anchor_is_refused(self):
        engine = ReplayEngine(str(self.path))
        anchor_state = KernelState(
            "run-1", "running", 4,
            {"step-1": "completed"},
            {"step-1": {"ok": True}},
            {"step-1": self.plan.digest},
        )
        snapshot = build_snapshot("run-1", anchor_state, "sha256:" + "f" * 64)
        with self.assertRaises(SnapshotStale):
            engine.replay_from_anchor("run-1", snapshot)

    def test_self_consistent_but_forged_snapshot_state_is_refused(self):
        engine = ReplayEngine(str(self.path))
        lines = self.path.read_text(encoding="utf-8").splitlines()
        forged_state = KernelState(
            "run-1", "running", 4,
            {"step-1": "planned"}, {}, {"step-1": self.plan.digest},
        )
        forged = build_snapshot(
            "run-1", forged_state, json.loads(lines[3])["digest"],
        )
        with self.assertRaises(SnapshotStale):
            engine.replay_from_anchor("run-1", forged)

    def test_tampered_snapshot_is_refused_before_tail_fold(self):
        engine = ReplayEngine(str(self.path))
        full = engine.full_replay("run-1")
        raw = build_snapshot(
            "run-1",
            KernelState("run-1", "running", 4, {"step-1": "completed"}, {"step-1": {"ok": True}}, {"step-1": self.plan.digest}),
            json.loads(self.path.read_text(encoding="utf-8").splitlines()[3])["digest"],
        ).as_dict()
        raw["state"]["status"] = "finished"
        with self.assertRaises(SnapshotCorrupt):
            engine.replay_from_anchor("run-1", raw)
        self.assertEqual(engine.full_replay("run-1"), full)

    def test_started_tail_is_reported_as_recovery_required(self):
        self.kernel._append("run-1", "step.started", {
            "step_id": "step-2", "action_key": "effect-2",
            "plan_digest": self.plan.digest, "evidence_digest": "sha256:evidence",
        })
        result = ReplayEngine(str(self.path)).full_replay("run-1")
        self.assertEqual(result.recovery_required_steps, ("step-2",))

    def test_mismatched_started_plan_is_integrity_error(self):
        self.kernel._append("run-1", "step.started", {
            "step_id": "step-2", "action_key": "effect-2",
            "plan_digest": "sha256:" + "f" * 64, "evidence_digest": "sha256:evidence",
        })
        with self.assertRaises(EventIntegrityError):
            ReplayEngine(str(self.path)).full_replay("run-1")

    def test_result_digest_tampering_is_refused(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        event = json.loads(lines[3])
        event["payload"]["result_digest"] = "sha256:" + "f" * 64
        lines[3] = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        # The event chain itself is now invalid; either chain or semantic
        # binding refusal is acceptable, but no unclassified exception may leak.
        with self.assertRaises(EventIntegrityError):
            ReplayEngine(str(self.path)).full_replay("run-1")

    def test_malformed_event_fields_are_classified_as_integrity_errors(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        event = json.loads(lines[1])
        event["payload"]["step_id"] = None
        body = {key: value for key, value in event.items() if key != "digest"}
        from tools.deterministic_kernel import _digest

        event["digest"] = _digest(body)
        lines[1] = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            ReplayEngine(str(self.path)).full_replay("run-1")

    def test_replay_does_not_create_a_missing_parent_directory(self):
        missing = Path(self.tmp.name) / "not-created" / "events.ndjson"
        self.assertFalse(missing.parent.exists())
        with self.assertRaises(KernelError):
            ReplayEngine(missing).full_replay("run-1")
        self.assertFalse(missing.parent.exists())


if __name__ == "__main__":
    unittest.main()
