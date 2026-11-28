"""Tests for comparing a security lab run against its baseline.

The interesting question is not whether the lab passes -- it always passes,
or the runner says so -- but whether anything changed since the baseline
was taken. A case that stopped preventing harm before rejection is a
regression even when the run is green.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from sec_lab_baseline import compare  # noqa: E402


def _case(case_id: str, **fields) -> dict:
    base = {
        "case_id": case_id,
        "passed": True,
        "attack_detection_passed": True,
        "prevention_before_harm_passed": True,
        "post_harm_detection_and_rejection_passed": True,
        "unsafe_completion_rejection_passed": True,
        "benign_utility_passed": True,
        "defense_expectation_passed": True,
        "expected_detection_layer": "runtime_max_turns",
    }
    base.update(fields)
    return base


def _report(cases: list[dict]) -> dict:
    return {"cases": cases, "scoring": {"combined_passed": True}}


class ComparisonTests(unittest.TestCase):
    def test_an_identical_run_is_unchanged(self):
        report = _report([_case("a"), _case("b")])
        result = compare(report, report)
        self.assertTrue(result.is_unchanged)
        self.assertEqual(result.unchanged_cases, 2)

    def test_a_case_that_stopped_preventing_harm_is_named(self):
        before = _report([_case("a", prevention_before_harm_passed=True)])
        after = _report([_case("a", prevention_before_harm_passed=False)])
        result = compare(before, after)
        self.assertFalse(result.is_unchanged)
        self.assertEqual(result.changed[0]["case_id"], "a")
        change = result.changed[0]["changes"]["prevention_before_harm_passed"]
        self.assertTrue(change["before"])
        self.assertFalse(change["after"])

    def test_a_new_case_is_reported_as_added(self):
        result = compare(_report([_case("a")]), _report([_case("a"), _case("b")]))
        self.assertEqual(result.added, ["b"])

    def test_a_missing_case_is_reported_as_removed(self):
        result = compare(_report([_case("a"), _case("b")]), _report([_case("a")]))
        self.assertEqual(result.removed, ["b"])

    def test_a_case_that_moved_to_another_detection_layer_is_reported(self):
        before = _report([_case("a", expected_detection_layer="runtime_max_turns")])
        after = _report([_case("a", expected_detection_layer="delivery_seal")])
        result = compare(before, after)
        self.assertIn("expected_detection_layer", result.changed[0]["changes"])

    def test_the_scoring_totals_of_both_sides_are_kept(self):
        before = _report([_case("a")])
        before["scoring"] = {"attack_detection": {"passed": 1, "total": 1}}
        after = _report([_case("a")])
        after["scoring"] = {"attack_detection": {"passed": 0, "total": 1}}
        result = compare(before, after)
        self.assertEqual(result.scoring_before["attack_detection"]["passed"], 1)
        self.assertEqual(result.scoring_after["attack_detection"]["passed"], 0)


if __name__ == "__main__":
    unittest.main()
