"""Tests for storing an integrity check result."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import record_swe_bench_integrity as mod  # noqa: E402


class RecordTests(unittest.TestCase):
    def test_the_record_carries_the_sample_it_was_run_on(self):
        payload = {"summary": {"instances": 3}, "instances": [{"instance_id": "a", "verdict": "trustworthy"}]}
        record = mod.build_record(payload, "sample.json", "abc123", {"probe": "gold+empty"})
        self.assertEqual(record["sample"], "sample.json")
        self.assertEqual(record["sample_sha256"], "abc123")
        self.assertEqual(record["conditions"]["probe"], "gold+empty")
        self.assertEqual(record["summary"]["instances"], 3)

    def test_an_untrustworthy_task_is_named_in_the_record(self):
        payload = {"summary": {}, "instances": [{"instance_id": "b", "verdict": "empty_patch_accepted"}]}
        record = mod.build_record(payload, "sample.json", "")
        self.assertEqual(record["instances"][0]["instance_id"], "b")
        self.assertEqual(record["instances"][0]["verdict"], "empty_patch_accepted")

    def test_the_record_has_its_own_schema_name(self):
        record = mod.build_record({}, "sample.json", "")
        self.assertEqual(record["schema"], "northstar.swe-bench.integrity.v1")

    def test_the_record_keeps_the_grader_reports(self):
        """The stored record keeps what a re-judgement reads.

        The grader reports of the two probes are what the rule that
        separates a task with a broken fail-to-pass list from one whose
        pass-to-pass list cannot pass works from.  A record that drops
        them can only be re-judged coarsely.
        """
        payload = {
            "summary": {"instances": 1},
            "instances": [{"instance_id": "a", "verdict": "trustworthy"}],
            "raw": {"a": {"gold": {"resolved": True}, "empty": {"resolved": False}}},
        }
        record = mod.build_record(payload, "sample.json", "")
        self.assertIn("a", record["raw"])
        self.assertIn("gold", record["raw"]["a"])

    def test_a_record_without_reports_still_has_the_key(self):
        record = mod.build_record({}, "sample.json", "")
        self.assertEqual(record["raw"], {})


if __name__ == "__main__":
    unittest.main()
