"""A retry in a repaired environment must not be mistaken for the official one.

The whole point of recording the repair is that a later reader can tell the
two apart. If the repair went unrecorded, a result from a repaired image
would be read as if the official image had produced it.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair_attempt as attempt  # noqa: E402


CRASH_OUTPUT = """
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pyarrow/__init__.py", line 1, in <module>
    import pyarrow.lib
Fatal Python error: Segmentation fault
"""


class RepairNeedTests(unittest.TestCase):
    def test_a_crashed_run_with_a_removable_module_needs_a_repair(self):
        verdict = {"instance_id": "x", "outcome": "inconclusive"}
        self.assertTrue(attempt.needs_repair(verdict, CRASH_OUTPUT))

    def test_a_verdict_with_tests_needs_no_repair(self):
        verdict = {"instance_id": "x", "outcome": "trustworthy"}
        self.assertFalse(attempt.needs_repair(verdict, CRASH_OUTPUT))

    def test_a_crash_in_an_unknown_module_needs_no_repair(self):
        output = '  File "/usr/lib/python3.10/site-packages/mystery/thing.py", line 1, in <module>\nFatal Python error: Segmentation fault\n'
        verdict = {"instance_id": "x", "outcome": "inconclusive"}
        self.assertFalse(attempt.needs_repair(verdict, output))


class VerdictAnnotationTests(unittest.TestCase):
    def test_the_repair_is_recorded_on_the_verdict(self):
        repair = attempt.RepairAttempt(
            instance_id="pydata__xarray-2905",
            image="sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
            repaired_image="sweb.eval...-pyarrow",
            removed=["pyarrow"],
            applied=True,
        )
        verdict = attempt.verdict_with_repair({"instance_id": "pydata__xarray-2905"}, repair)
        self.assertEqual(verdict["environment_repair"]["removed"], ["pyarrow"])
        self.assertTrue(verdict["environment_repair"]["applied"])

    def test_the_verdict_it_came_from_is_not_changed(self):
        verdict = {"instance_id": "x", "outcome": "inconclusive"}
        attempt.verdict_with_repair(verdict, attempt.RepairAttempt(instance_id="x"))
        self.assertNotIn("environment_repair", verdict)


class SummaryTests(unittest.TestCase):
    def test_the_summary_counts_only_applied_repairs(self):
        attempts = [
            attempt.RepairAttempt(instance_id="a", removed=["pyarrow"], applied=True),
            attempt.RepairAttempt(instance_id="b", removed=["pyarrow"], applied=False),
        ]
        summary = attempt.summarize_attempts(attempts)
        self.assertEqual(summary["tasks_repaired"], 1)
        self.assertEqual(summary["modules_removed"], {"pyarrow": 1})

    def test_an_empty_run_summarises_to_nothing(self):
        summary = attempt.summarize_attempts([])
        self.assertEqual(summary["tasks_repaired"], 0)
        self.assertEqual(summary["modules_removed"], {})


if __name__ == "__main__":
    unittest.main()
