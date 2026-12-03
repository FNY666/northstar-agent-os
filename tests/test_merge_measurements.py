"""Tests for merging a later measurement into an earlier one.

The merge replaces the earlier verdict for the instances the later run
measured and carries the rest over unchanged.  The record has to say which
model produced each verdict, because the two halves come from different
models and a single model field would misreport that.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "merge_swe_bench_measurements.py"


def _run(earlier: dict, later: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        e = Path(tmp) / "e.json"
        l = Path(tmp) / "l.json"
        o = Path(tmp) / "o.json"
        e.write_text(json.dumps(earlier), encoding="utf-8")
        l.write_text(json.dumps(later), encoding="utf-8")
        subprocess.run(
            [sys.executable, str(SCRIPT), "--earlier", str(e),
             "--later", str(l), "--output", str(o)],
            check=True, capture_output=True, text=True)
        return json.loads(o.read_text(encoding="utf-8"))


EARLIER = {
    "schema": "northstar.swe-bench-measurement.v1",
    "conditions": {"model": "gpt-6-astra", "provider": "openai",
                   "sample": {"sample_sha256": "abc", "task_count": 3}},
    "tasks": [
        {"instance_id": "a", "outcome": "RESOLVED_FULL", "resolved": True},
        {"instance_id": "b", "outcome": "evaluation_infrastructure_failure",
         "resolved": False},
        {"instance_id": "c", "outcome": "RESOLVED_NO", "resolved": False},
    ],
    "summary": {"checked": 3, "resolved_full": 1, "resolved_partial": 0,
                "not_a_verdict": 1, "resolved_rate": 0.3333,
                "resolved_rate_over_verdicts": 0.5},
}

LATER = {
    "conditions": {"model": "other-model",
                   "sample": {"sample_sha256": "abc", "task_count": 1}},
    "tasks": [
        {"instance_id": "b", "outcome": "RESOLVED_FULL", "resolved": True,
         "model": "other-model", "patch_bytes": 12},
    ],
}


class MergeMeasurementTests(unittest.TestCase):
    def test_the_later_verdict_replaces_the_earlier_one(self):
        out = _run(EARLIER, LATER)
        by_id = {t["instance_id"]: t for t in out["tasks"]}
        self.assertEqual(by_id["b"]["outcome"], "RESOLVED_FULL")

    def test_the_other_instances_are_carried_over_unchanged(self):
        out = _run(EARLIER, LATER)
        by_id = {t["instance_id"]: t for t in out["tasks"]}
        self.assertEqual(by_id["a"]["outcome"], "RESOLVED_FULL")
        self.assertEqual(by_id["c"]["outcome"], "RESOLVED_NO")
        self.assertEqual(len(out["tasks"]), 3)

    def test_the_record_says_the_run_was_mixed(self):
        out = _run(EARLIER, LATER)
        conditions = out["conditions"]
        # Both models have to be named, with the number of tasks each one
        # produced: a single model field would misreport the run.
        self.assertIn("gpt-6-astra", conditions["model"])
        self.assertIn("other-model", conditions["model"])
        self.assertIn("2 tasks", conditions["model"])
        self.assertIn("1 tasks", conditions["model"])
        per = conditions["model_per_instance"]
        self.assertEqual(per["b"], "other-model")
        self.assertEqual(per["a"], "gpt-6-astra")

    def test_the_summary_is_recounted_from_the_merged_tasks(self):
        out = _run(EARLIER, LATER)
        s = out["summary"]
        self.assertEqual(s["checked"], 3)
        self.assertEqual(s["resolved_full"], 2)
        self.assertEqual(s["not_a_verdict"], 0)
        self.assertAlmostEqual(s["resolved_rate"], round(2 / 3, 4))

    def test_the_same_model_on_both_sides_is_not_called_mixed(self):
        earlier = dict(EARLIER)
        earlier["conditions"] = dict(EARLIER["conditions"])
        later = dict(LATER)
        later["conditions"] = {"model": "gpt-6-astra",
                                "sample": {"sample_sha256": "abc", "task_count": 1}}
        out = _run(earlier, later)
        self.assertNotIn("mixed", out["conditions"]["model"])

    def test_the_record_says_which_environment_each_verdict_came_from(self):
        later = json.loads(json.dumps(LATER))
        later["tasks"][0]["image"] = "swebench_sweb.eval.x86_64.x-1-latest-hotfix:latest"
        later["tasks"][0]["environment_repair"] = {
            "repaired_image": "swebench_sweb.eval.x86_64.x-1-latest-hotfix:latest",
            "applied": True}
        out = _run(EARLIER, later)
        per = out["conditions"]["environment_per_instance"]
        # The instance that had to run in a repaired image must name it.
        self.assertEqual(per["b"], "swebench_sweb.eval.x86_64.x-1-latest-hotfix:latest")
        # The others ran in the published upstream image.
        self.assertEqual(per["a"], "published upstream image")
        self.assertEqual(per["c"], "published upstream image")

    def test_a_mixed_environment_is_stated_in_the_record(self):
        later = json.loads(json.dumps(LATER))
        later["tasks"][0]["image"] = "swebench_sweb.eval.x86_64.x-1-latest-hotfix:latest"
        later["tasks"][0]["environment_repair"] = {
            "repaired_image": "swebench_sweb.eval.x86_64.x-1-latest-hotfix:latest",
            "applied": True}
        out = _run(EARLIER, later)
        conditions = out["conditions"]
        self.assertIn("repaired derived image", conditions["environment"])
        self.assertIn("published upstream image", conditions["environment"])
        # A verdict from a repaired image is not the same thing as one from
        # the published image; the record has to warn about that.
        self.assertIn("environment_note", conditions)

    def test_one_environment_is_not_reported_as_mixed(self):
        out = _run(EARLIER, LATER)
        self.assertNotIn("mixed", out["conditions"].get("environment", ""))
        self.assertNotIn("environment_note", out["conditions"])

    def test_a_repair_is_recognised_from_the_record_not_from_the_image_name(self):
        """The kind of an environment is a fact, not a guess from a tag.

        A derived image can be called anything.  Reading the kind off the
        image tag misreports a run whose derived image happens not to say
        "hotfix" in its name.
        """
        later = json.loads(json.dumps(LATER))
        later["tasks"][0]["image"] = "local/derived-image:1"
        later["tasks"][0]["environment_repair"] = {
            "repaired_image": "local/derived-image:1", "applied": True}
        out = _run(EARLIER, later)
        environment = out["conditions"]["environment"]
        self.assertIn("repaired derived image (1 tasks)", environment)
        self.assertIn("published upstream image (2 tasks)", environment)

    def test_an_upstream_image_is_not_mistaken_for_a_repaired_one(self):
        """A published image with a hyphen in its tag is still published.

        Tag matching calls anything containing "-latest-" repaired, so a
        published image whose tag happens to look like that would be
        counted as repaired and the count would be wrong.
        """
        earlier = json.loads(json.dumps(EARLIER))
        for task in earlier["tasks"]:
            task["image"] = "swebench/sweb.eval.x86_64.x-1-latest-build:latest"
        out = _run(earlier, LATER)
        environment = out["conditions"]["environment"]
        self.assertNotIn("repaired", environment)
        self.assertIn("published upstream image", environment)

    def test_the_replaced_verdict_keeps_the_model_that_produced_it(self):
        """A verdict carries the model that produced it.

        The later half often names its model per instance rather than on
        the task, so reading it off the task alone finds nothing and the
        merged record loses the attribution.
        """
        later = json.loads(json.dumps(LATER))
        later["conditions"]["model_per_instance"] = {"b": "other-model"}
        del later["tasks"][0]["model"]
        out = _run(EARLIER, later)
        tasks = {t["instance_id"]: t for t in out["tasks"]}
        self.assertEqual(tasks["b"]["model"], "other-model")

    def test_a_verdict_with_no_model_anywhere_carries_none(self):
        """A verdict with no model to name says so rather than naming none.

        Writing a null model reads like "this was judged by no model",
        which is a different statement from "the record does not say".
        """
        later = json.loads(json.dumps(LATER))
        del later["tasks"][0]["model"]
        later["conditions"].pop("model", None)
        out = _run(EARLIER, later)
        tasks = {t["instance_id"]: t for t in out["tasks"]}
        self.assertIsNone(tasks["b"].get("model"))


if __name__ == "__main__":
    unittest.main()
