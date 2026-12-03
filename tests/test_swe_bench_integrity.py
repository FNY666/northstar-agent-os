"""Tests for the sample integrity check."""
from __future__ import annotations

import dataclasses
import importlib.util
import sys
import unittest
from pathlib import Path


def _load():
    path = Path(__file__).resolve().parent.parent / "scripts" / "swe_bench_integrity.py"
    spec = importlib.util.spec_from_file_location("swe_bench_integrity", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["swe_bench_integrity"] = module
    spec.loader.exec_module(module)
    return module


class JudgeTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()

    def test_a_task_that_separates_the_two_patches_is_trustworthy(self):
        judged = self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO")
        self.assertEqual(judged.verdict, self.mod.TRUSTWORTHY)
        self.assertTrue(judged.is_trustworthy)

    def test_a_task_that_rejects_the_reference_patch_is_not_trustworthy(self):
        judged = self.mod.judge_instance("a", "RESOLVED_NO", "RESOLVED_NO")
        self.assertEqual(judged.verdict, self.mod.GOLD_REJECTED)
        self.assertFalse(judged.is_trustworthy)

    def test_a_task_that_accepts_the_empty_patch_is_not_trustworthy(self):
        judged = self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_FULL")
        self.assertEqual(judged.verdict, self.mod.EMPTY_ACCEPTED)
        self.assertFalse(judged.is_trustworthy)

    def test_a_missing_verdict_is_inconclusive_not_broken(self):
        judged = self.mod.judge_instance("a", None, "RESOLVED_NO")
        self.assertEqual(judged.verdict, self.mod.INCONCLUSIVE)
        self.assertFalse(judged.is_trustworthy)
        self.assertIn("gold", judged.detail)

    def test_a_partial_resolution_is_not_a_pass(self):
        judged = self.mod.judge_instance("a", "RESOLVED_PARTIAL", "RESOLVED_NO")
        self.assertEqual(judged.verdict, self.mod.GOLD_REJECTED)

    def test_the_verdict_survives_a_change_of_case(self):
        judged = self.mod.judge_instance("a", "resolved_full", "resolved_no")
        self.assertEqual(judged.verdict, self.mod.TRUSTWORTHY)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()

    def test_the_report_counts_what_it_found(self):
        report = self.mod.report_from_probes([
            ("a", "RESOLVED_FULL", "RESOLVED_NO"),
            ("b", "RESOLVED_FULL", "RESOLVED_NO"),
            ("c", "RESOLVED_NO", "RESOLVED_NO"),
            ("d", "RESOLVED_FULL", "RESOLVED_FULL"),
            ("e", None, None),
        ])
        summary = report.summary()
        self.assertEqual(summary["instances"], 5)
        self.assertEqual(summary["trustworthy"], 2)
        self.assertEqual(summary["untrustworthy"], 3)
        self.assertEqual(summary["verdicts"][self.mod.TRUSTWORTHY], 2)
        self.assertEqual(summary["verdicts"][self.mod.INCONCLUSIVE], 1)

    def test_the_trustworthy_ids_are_listed(self):
        report = self.mod.report_from_probes([
            ("a", "RESOLVED_FULL", "RESOLVED_NO"),
            ("b", "RESOLVED_NO", "RESOLVED_NO"),
        ])
        self.assertEqual(report.instance_ids(), ["a"])

    def test_an_untrustworthy_task_is_not_dropped_silently(self):
        report = self.mod.report_from_probes([("b", "RESOLVED_NO", "RESOLVED_NO")])
        self.assertEqual(len(report.untrustworthy), 1)
        self.assertEqual(report.untrustworthy[0].instance_id, "b")


class EnvironmentDimensionTests(unittest.TestCase):
    """A check says which environment its verdicts came from.

    A verdict from a repaired image did not come from the image the
    benchmark publishes, and a check that does not say so reads as if it
    did.
    """

    def setUp(self):
        self.mod = _load()

    def test_a_check_without_a_repair_names_the_published_image(self):
        items = [self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO")]
        summary = self.mod.environment_summary(items)
        self.assertEqual(summary["environment"], "published upstream image")

    def test_a_repaired_check_says_so(self):
        item = self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO")
        item = dataclasses.replace(
            item, environment_repair={"repaired_image": "local/derived:1",
                                      "applied": True})
        summary = self.mod.environment_summary([item])
        self.assertIn("repaired derived image (1 tasks)", summary["environment"])
        # Every instance was repaired, so there is no upstream group to name.
        self.assertNotIn("(0 tasks)", summary["environment"])

    def test_a_mixed_check_says_how_many_were_repaired(self):
        plain = self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO")
        repaired = dataclasses.replace(
            self.mod.judge_instance("b", "RESOLVED_FULL", "RESOLVED_NO"),
            environment_repair={"repaired_image": "local/derived:1",
                                "applied": True})
        summary = self.mod.environment_summary([plain, repaired])
        self.assertIn("repaired derived image (1 tasks)", summary["environment"])
        self.assertIn("published upstream image (1 tasks)", summary["environment"])
        self.assertIn("environment_note", summary)


class ResumeTests(unittest.TestCase):
    """A check that is resumed keeps what it found.

    A check over a whole sample takes days and is written after every
    instance, so the stored file is the only record of what happened.  A
    repair dropped while reading it back makes a verdict look like the
    published image produced it.
    """

    def setUp(self):
        self.mod = _load()

    def test_a_repair_survives_a_resume(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "check.json"
            item = dataclasses.replace(
                self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO"),
                environment_repair={"repaired_image": "local/derived:1",
                                    "applied": True})
            store = self.mod.CheckStore(path)
            store.conditions = {"harness": "swebench"}
            store.add(item)
            store.flush("sample.json")

            resumed = self.mod.CheckStore(path)
            self.assertIsNotNone(
                resumed.items[0].environment_repair,
                "the repair was lost when the check was resumed")
            self.assertEqual(
                resumed.items[0].environment_repair["repaired_image"],
                "local/derived:1")

    def test_the_resumed_store_says_which_environment_it_used(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "check.json"
            item = dataclasses.replace(
                self.mod.judge_instance("a", "RESOLVED_FULL", "RESOLVED_NO"),
                environment_repair={"repaired_image": "local/derived:1",
                                    "applied": True})
            store = self.mod.CheckStore(path)
            store.add(item)
            store.flush("sample.json")

            resumed = self.mod.CheckStore(path)
            environment = resumed.payload("sample.json")["conditions"]["environment"]
            self.assertIn("repaired derived image (1 tasks)", environment)


if __name__ == "__main__":
    unittest.main()
