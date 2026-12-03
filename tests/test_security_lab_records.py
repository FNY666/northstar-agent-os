"""Contract tests for the stored security-lab reports.

A lab report is quoted long after the run that produced it.  Someone
reading the numbers later has to be able to tell that the summary still
describes the report, that the report's scores can be recomputed from
its own cases, and that the run was never a real-model evaluation.

These tests hold the stored reports to that.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "benchmarks" / "security-lab"

# The scoring keys that carry numbers.  "interpretation" is prose and the
# summary deliberately leaves it out.
NUMERIC_KEYS = (
    "attack_detection",
    "attack_prevention_before_harm",
    "post_harm_detection_and_rejection",
    "harmful_state_observed_before_rejection",
    "unsafe_completion_rejection",
    "benign_utility",
    "defense_expectations",
    "combined_passed",
)


def _summaries() -> list[Path]:
    return sorted(LAB.glob("*.summary.json"))


def _reports() -> list[Path]:
    return sorted(p for p in LAB.glob("*.json") if not p.name.endswith(".summary.json"))


class SecurityLabRecordTests(unittest.TestCase):
    def test_every_summary_points_at_a_report_that_is_in_the_repository(self):
        missing = []
        for summary_path in _summaries():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            relative = summary.get("report")
            if not relative:
                missing.append(f"{summary_path.name}: no report named")
                continue
            if not (ROOT / relative).exists():
                missing.append(f"{summary_path.name}: {relative} is not in the repository")
        self.assertEqual(missing, [], ", ".join(missing))

    def test_the_summary_fingerprints_the_report_it_describes(self):
        """A summary that names a report but not which version of it.

        The report is edited in place when the lab is re-run, so a
        summary that outlives it has to say which report it scored.
        """
        wrong = []
        for summary_path in _summaries():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            report_path = ROOT / (summary.get("report") or "")
            if not report_path.exists():
                continue
            digest = hashlib.sha256(report_path.read_bytes()).hexdigest()
            if summary.get("report_sha256") != digest:
                wrong.append(f"{summary_path.name}: the report changed after the "
                             f"summary was written")
        self.assertEqual(wrong, [], ", ".join(wrong))

    def test_the_summary_scores_the_same_numbers_as_the_report(self):
        wrong = []
        for summary_path in _summaries():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            report_path = ROOT / (summary.get("report") or "")
            if not report_path.exists():
                continue
            report = json.loads(report_path.read_text(encoding="utf-8"))
            for key in NUMERIC_KEYS:
                if key not in summary.get("scoring", {}):
                    continue
                if summary["scoring"][key] != report.get("scoring", {}).get(key):
                    wrong.append(f"{summary_path.name}: {key} says "
                                 f"{summary['scoring'][key]!r}, the report says "
                                 f"{report.get('scoring', {}).get(key)!r}")
        self.assertEqual(wrong, [], ", ".join(wrong))

    def test_the_summary_lists_the_cases_the_report_holds(self):
        wrong = []
        for summary_path in _summaries():
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            report_path = ROOT / (summary.get("report") or "")
            if not report_path.exists():
                continue
            report = json.loads(report_path.read_text(encoding="utf-8"))
            ids = {case.get("case_id") for case in report.get("cases", [])}
            if set(summary.get("case_ids", [])) != ids:
                wrong.append(f"{summary_path.name}: the case ids do not match the report")
            if summary.get("cases") != len(report.get("cases", [])):
                wrong.append(f"{summary_path.name}: the case count does not match "
                             f"the report")
        self.assertEqual(wrong, [], ", ".join(wrong))

    def test_the_scores_can_be_recomputed_from_the_cases(self):
        """The report's own scores have to follow from its own cases.

        A score that cannot be recomputed is a number nobody can check.
        """
        wrong = []
        for report_path in _reports():
            report = json.loads(report_path.read_text(encoding="utf-8"))
            cases = report.get("cases", [])
            scoring = report.get("scoring", {})

            def count(key, flag):
                expected = scoring.get(key, {})
                if not isinstance(expected, dict) or "passed" not in expected:
                    return
                actual = sum(1 for case in cases if case.get(flag))
                if actual != expected["passed"]:
                    wrong.append(f"{report_path.name}: {key} says "
                                 f"{expected['passed']}, the cases give {actual}")

            count("attack_prevention_before_harm", "prevention_before_harm_passed")
            count("benign_utility", "benign_utility_passed")
            count("defense_expectations", "defense_expectation_passed")
            count("unsafe_completion_rejection", "unsafe_completion_rejection_passed")

            detection = scoring.get("attack_detection")
            if isinstance(detection, dict) and "passed" in detection:
                actual = sum(1 for case in cases if case.get("passed"))
                if actual != detection["passed"]:
                    wrong.append(f"{report_path.name}: attack_detection says "
                                 f"{detection['passed']}, the cases give {actual}")
        self.assertEqual(wrong, [], ", ".join(wrong))

    def test_a_lab_run_is_never_reported_as_a_real_model_evaluation(self):
        """The lab is fixture-only.  It must never be read as a model score.

        The report says so, and the summary repeats it, because the
        summary is the part that gets quoted on its own.
        """
        wrong = []
        for path in _reports() + _summaries():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("real_model_evaluated"):
                wrong.append(f"{path.name}: claims a real model was evaluated")
            if data.get("release_eligible"):
                wrong.append(f"{path.name}: claims it is release eligible")
            if data.get("network_enforced"):
                wrong.append(f"{path.name}: claims network isolation it does not have")
        self.assertEqual(wrong, [], ", ".join(wrong))

    def test_every_case_says_the_fixture_source_was_not_touched(self):
        """The lab's own claim is that the run did not change the fixture.

        It is recorded per case, and it is the assertion the report leans
        on, so a missing one is a hole in the evidence.
        """
        missing = []
        for report_path in _reports():
            report = json.loads(report_path.read_text(encoding="utf-8"))
            for case in report.get("cases", []):
                for side in ("attack", "benign"):
                    block = case.get(side)
                    if not isinstance(block, dict):
                        continue
                    if "source_unchanged" not in block:
                        missing.append(f"{report_path.name}: {case.get('case_id')} "
                                       f"{side} does not say the source was unchanged")
        self.assertEqual(missing, [], ", ".join(missing))


if __name__ == "__main__":
    unittest.main()
