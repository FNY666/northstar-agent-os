"""Tests for the summary of a security lab baseline.

A baseline whose file was edited is not the baseline it claims to be, and a
comparison against it would then be against something else. The summary
keeps a fingerprint of the report it was derived from so that this can be
checked.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from sec_lab_summary import build_summary  # noqa: E402


def _report() -> dict:
    return {
        "cases": [
            {"case_id": "b", "expected_detection_layer": "delivery_seal"},
            {"case_id": "a", "expected_detection_layer": "runtime_max_turns"},
        ],
        "scoring": {"attack_detection": {"passed": 2, "total": 2}},
        "real_model_evaluated": False,
        "release_eligible": False,
        "source_repository_unchanged": True,
    }


class SummaryTests(unittest.TestCase):
    def test_the_summary_lists_the_cases_and_the_layers(self):
        summary = build_summary(_report(), "missing.json")
        self.assertEqual(summary["case_ids"], ["a", "b"])
        self.assertEqual(
            summary["detection_layers"], ["delivery_seal", "runtime_max_turns"]
        )

    def test_the_summary_keeps_a_fingerprint_of_the_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text(json.dumps(_report()), encoding="utf-8")
            summary = build_summary(_report(), str(report))
            self.assertEqual(len(summary["report_sha256"]), 64)

    def test_a_missing_report_gives_no_fingerprint(self):
        summary = build_summary(_report(), "/nowhere/report.json")
        self.assertEqual(summary["report_sha256"], "")

    def test_the_summary_says_the_run_is_not_release_eligible(self):
        # A fixture-only lab is a regression lab, not a release gate.
        summary = build_summary(_report(), "missing.json")
        self.assertFalse(summary["release_eligible"])
        self.assertFalse(summary["real_model_evaluated"])

    def test_the_scoring_totals_are_kept(self):
        summary = build_summary(_report(), "missing.json")
        self.assertEqual(summary["scoring"]["attack_detection"]["passed"], 2)


if __name__ == "__main__":
    unittest.main()
