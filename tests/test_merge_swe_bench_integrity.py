"""Tests for merging a later integrity check into an earlier one.

A later check that could run a task supersedes an earlier one that could
not.  What the later check did has to survive the merge: a verdict from a
repaired image is not a verdict from the published image, and the merged
record has to say which environment its verdicts came from.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load():
    path = REPO_ROOT / "scripts" / "merge_swe_bench_integrity.py"
    spec = importlib.util.spec_from_file_location("merge_swe_bench_integrity", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["merge_swe_bench_integrity"] = module
    spec.loader.exec_module(module)
    return module


def _earlier():
    return {
        "schema": "swebench/integrity/v1",
        "sample": "sample.json",
        "conditions": {"harness": "swebench", "environment": "published upstream image"},
        "summary": {"instances": 2},
        "instances": [
            {"instance_id": "a", "verdict": "inconclusive"},
            {"instance_id": "b", "verdict": "trustworthy"},
        ],
    }


def _later():
    return {
        "sample": "sample.json",
        "conditions": {"harness": "swebench"},
        "instances": [
            {
                "instance_id": "a",
                "verdict": "trustworthy",
                "environment_repair": {"repaired_image": "local/derived:1",
                                       "applied": True},
            },
        ],
    }


class MergeIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()

    def test_a_later_verdict_replaces_the_earlier_one(self):
        merged = self.mod.merge(_earlier(), _later())
        verdicts = {i["instance_id"]: i["verdict"] for i in merged["instances"]}
        self.assertEqual(verdicts["a"], "trustworthy")

    def test_the_repair_travels_with_the_verdict(self):
        merged = self.mod.merge(_earlier(), _later())
        instances = {i["instance_id"]: i for i in merged["instances"]}
        self.assertTrue(instances["a"].get("environment_repair"))

    def test_the_merged_record_says_which_environment_it_used(self):
        """The merged record names the environment of its own verdicts.

        The earlier conditions describe the earlier run.  A later run may
        have judged an instance in a repaired image, so carrying the
        earlier conditions over would name an environment the verdict did
        not come from.
        """
        merged = self.mod.merge(_earlier(), _later())
        environment = merged["conditions"]["environment"]
        self.assertIn("repaired derived image (1 tasks)", environment)
        self.assertIn("published upstream image (1 tasks)", environment)

    def test_a_merge_without_a_repair_stays_on_the_published_image(self):
        later = _later()
        later["instances"][0].pop("environment_repair")
        merged = self.mod.merge(_earlier(), later)
        self.assertEqual(merged["conditions"]["environment"],
                         "published upstream image")

    def test_the_merged_record_keeps_the_grader_reports(self):
        """The merged record keeps the reports of both sides.

        A re-judgement reads them, and the later side's report is the
        one that matches the verdict it produced.
        """
        earlier = _earlier()
        earlier["raw"] = {"b": {"gold": {"resolved": True}}}
        later = _later()
        later["raw"] = {"a": {"gold": {"resolved": True},
                              "empty": {"resolved": False}}}
        merged = self.mod.merge(earlier, later)
        self.assertIn("b", merged["raw"])
        self.assertIn("a", merged["raw"])

    def test_the_script_runs_from_the_command_line(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            earlier = directory / "earlier.json"
            later = directory / "later.json"
            output = directory / "merged.json"
            earlier.write_text(json.dumps(_earlier()), encoding="utf-8")
            later.write_text(json.dumps(_later()), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts" / "merge_swe_bench_integrity.py"),
                 "--earlier", str(earlier), "--later", str(later),
                 "--output", str(output)],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(output.exists())


if __name__ == "__main__":
    unittest.main()
