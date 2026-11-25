from __future__ import annotations

import json
import unittest

import support  # noqa: F401
from tools.deterministic_kernel import KernelState
from tools.kernel_replay import ReplayEngine
from tools.kernel_snapshot import SnapshotCorrupt, build_snapshot
from tools.streaming_replay_poc import (
    StreamingReplayError,
    streaming_full_replay,
    streaming_replay_from_snapshot,
)
from test_kernel_replay import ReplayEngineTests


class StreamingReplayPocTests(unittest.TestCase):
    def setUp(self):
        self.fixture = ReplayEngineTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.path = self.fixture.path
        self.plan = self.fixture.plan

    def _snapshot(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return build_snapshot(
            "run-1",
            KernelState(
                "run-1", "running", 4,
                {"step-1": "completed"}, {"step-1": {"ok": True}},
                {"step-1": self.plan.digest},
            ),
            json.loads(lines[3])["digest"],
        )

    def test_streaming_full_matches_list_replay(self):
        expected = ReplayEngine(self.path).full_replay("run-1")
        actual = streaming_full_replay(self.path, "run-1")
        self.assertEqual(actual, expected)

    def test_streaming_snapshot_tail_matches_list_replay(self):
        snapshot = self._snapshot()
        expected = ReplayEngine(self.path).replay_from_anchor("run-1", snapshot)
        actual = streaming_replay_from_snapshot(self.path, "run-1", snapshot)
        self.assertEqual(actual, expected)

    def test_streaming_rejects_invalid_utf8(self):
        with self.path.open("ab") as stream:
            stream.write(b"\xff\n")
        with self.assertRaises(StreamingReplayError) as context:
            streaming_full_replay(self.path, "run-1")
        self.assertEqual(context.exception.reason, "invalid_utf8")

    def test_streaming_rejects_duplicate_json_key(self):
        with self.path.open("ab") as stream:
            stream.write(b'{"schema":"northstar.kernel-event.v1","schema":"duplicate"}\n')
        with self.assertRaises(StreamingReplayError) as context:
            streaming_full_replay(self.path, "run-1")
        self.assertEqual(context.exception.reason, "duplicate_json_key")

    def test_streaming_rejects_json_syntax_with_reason(self):
        with self.path.open("ab") as stream:
            stream.write(b"{not-json}\n")
        with self.assertRaises(StreamingReplayError) as context:
            streaming_full_replay(self.path, "run-1")
        self.assertEqual(context.exception.reason, "json_syntax_error")

    def test_streaming_tail_rejects_stale_snapshot(self):
        snapshot = self._snapshot().as_dict()
        snapshot["state"]["status"] = "finished"
        with self.assertRaises(SnapshotCorrupt):
            streaming_replay_from_snapshot(self.path, "run-1", snapshot)


if __name__ == "__main__":
    unittest.main()
