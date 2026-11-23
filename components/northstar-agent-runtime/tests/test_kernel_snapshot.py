from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from tools.deterministic_kernel import KernelState
from tools.kernel_snapshot import (
    SNAPSHOT_SCHEMA,
    SnapshotCorrupt,
    SnapshotStale,
    build_snapshot,
    canonical_snapshot_bytes,
    canonical_state_bytes,
    snapshot_from_dict,
    state_digest,
    state_from_dict,
    state_to_dict,
)


class KernelSnapshotPureFunctionTests(unittest.TestCase):
    def setUp(self):
        self.state = KernelState(
            run_id="run-1",
            status="running",
            sequence=4,
            steps={"step-2": "planned", "step-1": "completed"},
            completed_results={"step-1": {"exit_code": 0, "ok": True}},
            plan_digests={"step-2": "sha256:" + "2" * 64, "step-1": "sha256:" + "1" * 64},
        )

    def test_state_serialization_is_stable_across_mapping_order(self):
        reordered = KernelState(
            run_id="run-1", status="running", sequence=4,
            steps={"step-1": "completed", "step-2": "planned"},
            completed_results={"step-1": {"ok": True, "exit_code": 0}},
            plan_digests={"step-1": "sha256:" + "1" * 64, "step-2": "sha256:" + "2" * 64},
        )
        self.assertEqual(canonical_state_bytes(self.state), canonical_state_bytes(reordered))
        self.assertEqual(state_digest(self.state), state_digest(reordered))

    def test_snapshot_has_stable_nested_digests(self):
        snapshot = build_snapshot("run-1", self.state, "sha256:" + "a" * 64)
        parsed = snapshot_from_dict(snapshot.as_dict())
        self.assertEqual(parsed, snapshot)
        self.assertEqual(canonical_snapshot_bytes(parsed), canonical_snapshot_bytes(snapshot))
        self.assertEqual(parsed.as_dict()["schema"], SNAPSHOT_SCHEMA)
        self.assertEqual(parsed.as_dict()["state_digest"], state_digest(self.state))

    def test_state_round_trip_is_strict(self):
        raw = state_to_dict(self.state)
        self.assertEqual(state_from_dict(raw), self.state)
        raw["unknown"] = True
        with self.assertRaises(SnapshotCorrupt):
            state_from_dict(raw)

    def test_state_result_must_be_json_and_known_step(self):
        unknown = state_to_dict(self.state)
        unknown["completed_results"]["step-unknown"] = {"ok": True}
        with self.assertRaises(SnapshotCorrupt):
            state_from_dict(unknown)

        bad = state_to_dict(self.state)
        bad["completed_results"]["step-1"] = float("nan")
        with self.assertRaises(SnapshotCorrupt):
            state_from_dict(bad)

    def test_snapshot_tampering_is_rejected(self):
        snapshot = build_snapshot("run-1", self.state, "sha256:" + "a" * 64)
        raw = snapshot.as_dict()
        raw["state"]["status"] = "finished"
        with self.assertRaises(SnapshotCorrupt):
            snapshot_from_dict(raw)

        raw = snapshot.as_dict()
        raw["last_event_digest"] = "sha256:" + "b" * 64
        with self.assertRaises(SnapshotCorrupt):
            snapshot_from_dict(raw)

    def test_snapshot_run_and_sequence_are_bound_to_state(self):
        with self.assertRaises(SnapshotStale):
            build_snapshot("other-run", self.state, "sha256:" + "a" * 64)
        with self.assertRaises(SnapshotStale):
            from tools.kernel_snapshot import snapshot_body
            snapshot_body("run-1", 3, "sha256:" + "a" * 64, self.state)

    def test_snapshot_rejects_nan_and_unknown_fields(self):
        snapshot = build_snapshot("run-1", self.state, "sha256:" + "a" * 64)
        raw = snapshot.as_dict()
        raw["extra"] = "no"
        with self.assertRaises(SnapshotCorrupt):
            snapshot_from_dict(raw)

        raw = snapshot.as_dict()
        raw["state"]["completed_results"]["step-1"] = {"value": float("nan")}
        with self.assertRaises(SnapshotCorrupt):
            snapshot_from_dict(raw)

    def test_canonical_bytes_are_json(self):
        snapshot = build_snapshot("run-1", self.state, "sha256:" + "a" * 64)
        decoded = json.loads(canonical_snapshot_bytes(snapshot))
        self.assertEqual(decoded["run_id"], "run-1")


if __name__ == "__main__":
    unittest.main()
