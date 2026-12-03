"""Tests for the SWE-bench measurement record."""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECORDER = ROOT / "scripts" / "record_swe_bench_measurement.py"

SPEC = importlib.util.spec_from_file_location("record_swe_bench_measurement", RECORDER)
if SPEC is None or SPEC.loader is None:  # pragma: no cover
    raise RuntimeError(f"cannot load {RECORDER}")
RECORDER_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECORDER_MODULE)


def _solve(rows: list[dict]) -> dict:
    return {
        "real_model_evaluated": True,
        "conditions": {"provider": "openai", "model": "gpt-6-astra", "temperature": 0.0},
        "tasks": rows,
    }


def _eval(rows: list[dict]) -> dict:
    return {"conditions": {"harness": "upstream swebench 5.0.2"}, "tasks": rows}


class MeasurementRecordTests(unittest.TestCase):
    def test_the_rate_carries_the_uncertainty_that_belongs_to_it(self):
        """A point estimate alone invites reading noise as a difference."""
        record = RECORDER_MODULE.build_record(
            _solve([
                {"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10},
                {"instance_id": "a__b-2", "repo": "a/b", "patch_bytes": 10},
                {"instance_id": "a__b-3", "repo": "a/b", "patch_bytes": 10},
            ]),
            _eval([
                {"instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True},
                {"instance_id": "a__b-2", "outcome": "RESOLVED_FULL", "resolved": True},
                {"instance_id": "a__b-3", "outcome": "RESOLVED_NO", "resolved": False},
            ]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        interval = record["summary"]["resolved_rate_ci95"]
        self.assertEqual(interval["trials"], 3)
        self.assertEqual(interval["successes"], 2)
        self.assertEqual(interval["interval_method"], "wilson")
        self.assertLess(interval["ci95_low"], interval["rate"])
        self.assertGreater(interval["ci95_high"], interval["rate"])
        self.assertEqual(
            record["summary"]["resolved_rate_over_verdicts_ci95"]["trials"], 3
        )

    def test_a_resolved_instance_is_counted_as_a_pass(self):
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["summary"]["resolved_full"], 1)
        self.assertEqual(record["summary"]["resolved_rate"], 1.0)

    def test_the_tests_left_out_of_the_verdict_are_recorded(self):
        """A narrowed verdict must say so, never hide it."""
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{
                "instance_id": "a__b-1",
                "outcome": "RESOLVED_FULL",
                "resolved": True,
                "excluded_p2p": ["t::needs_network"],
            }]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        row = record["tasks"][0]
        self.assertEqual(row["excluded_p2p"], ["t::needs_network"])
        self.assertEqual(record["summary"]["excluded_p2p"], ["t::needs_network"])
        self.assertEqual(record["summary"]["instances_with_exclusions"], 1)

    def test_an_instance_without_exclusions_records_none(self):
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertNotIn("excluded_p2p", record["tasks"][0])
        self.assertEqual(record["summary"]["instances_with_exclusions"], 0)

    def test_a_partial_resolution_is_not_a_pass(self):
        # RESOLVED_PARTIAL means the failing tests pass but something else
        # broke.  Counting it as a pass would overstate the result.
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_PARTIAL", "resolved": False}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["summary"]["resolved_full"], 0)
        self.assertEqual(record["summary"]["resolved_partial"], 1)
        self.assertEqual(record["summary"]["failed"], 0)
        self.assertEqual(record["summary"]["resolved_rate"], 0.0)

    def test_a_timeout_is_not_a_verdict_and_not_a_pass(self):
        # The run did not finish, so there is no verdict on the model.  It is
        # reported apart from the failures: counting it as one would blame
        # the model for the harness taking too long.
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "evaluation_timeout", "resolved": False}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["summary"]["resolved_full"], 0)
        self.assertEqual(record["summary"]["failed"], 0)
        self.assertEqual(record["summary"]["not_a_verdict"], 1)
        self.assertEqual(record["summary"]["resolved_rate_over_verdicts"], 0.0)

    def test_an_inconclusive_run_is_reported_apart_from_the_failures(self):
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "evaluation_inconclusive", "resolved": False}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["summary"]["failed"], 0)
        self.assertEqual(record["summary"]["not_a_verdict"], 1)

    def test_every_outcome_the_evaluator_can_produce_is_known(self):
        # A new outcome that the record does not know about would silently
        # be counted as a model failure.  The two halves have to agree.
        outcomes = {
            "RESOLVED_FULL", "RESOLVED_PARTIAL", "RESOLVED_NO",
            "patch_not_applied", "no_patch_delivered",
            "evaluation_inconclusive", "evaluation_infrastructure_failure",
            "evaluation_timeout", "ERROR",
        }
        known = {
            RECORDER_MODULE.RESOLVED_FULL,
            RECORDER_MODULE.RESOLVED_PARTIAL,
            "RESOLVED_NO",
        } | set(RECORDER_MODULE.NOT_A_VERDICT)
        self.assertEqual(outcomes - known, set())
        # RESOLVED_NO is a verdict on the model, so it has to count as a
        # failure rather than as a run that produced no verdict.
        self.assertNotIn("RESOLVED_NO", RECORDER_MODULE.NOT_A_VERDICT)

    def test_a_real_failure_is_still_a_failure(self):
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_NO", "resolved": False}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["summary"]["failed"], 1)
        self.assertEqual(record["summary"]["not_a_verdict"], 0)

    def test_the_conditions_of_both_halves_are_recorded(self):
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["conditions"]["model"], "gpt-6-astra")
        self.assertEqual(record["conditions"]["temperature"], 0.0)
        self.assertEqual(record["conditions"]["harness"], "upstream swebench 5.0.2")
        self.assertIn("sample_sha256", record["conditions"])

    def test_a_verdict_names_the_model_that_produced_it(self):
        """A verdict quoted on its own must name its own model.

        A batch can be solved by more than one model.  The record says so
        in conditions, but a single verdict read later looks like it came
        from the batch's model unless the row names its own.
        """
        record = RECORDER_MODULE.build_record(
            _solve([{"instance_id": "a__b-1", "repo": "a/b", "patch_bytes": 10}]),
            _eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
                    "resolved": True, "model": "agnes-3.0-flash"}]),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )
        self.assertEqual(record["tasks"][0]["model"], "agnes-3.0-flash")

    def test_disagreeing_halves_are_refused(self):
        with self.assertRaises(ValueError):
            RECORDER_MODULE.build_record(
                _solve([{"instance_id": "a__b-1", "repo": "a/b"}]),
                _eval([{"instance_id": "c__d-2", "outcome": "RESOLVED_FULL"}]),
                ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
            )

    def test_the_output_directory_is_created(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "nested" / "record.json"
            solve = Path(temporary) / "solve.json"
            evaluate = Path(temporary) / "eval.json"
            sample = Path(temporary) / "sample.json"
            solve.write_text(json.dumps(_solve([{"instance_id": "a__b-1", "repo": "a/b"}])))
            evaluate.write_text(json.dumps(_eval([{"instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True}])))
            sample.write_text("{}")
            code = RECORDER_MODULE.main([
                "--solve", str(solve), "--eval", str(evaluate),
                "--sample", str(sample), "--output", str(output),
            ])
            self.assertEqual(code, 0)
            self.assertTrue(output.is_file())


class EnvironmentDimensionTests(unittest.TestCase):
    """A record says which environment each verdict came from.

    The record is written once and quoted for months.  If it does not say
    which image a verdict came from, a run in a repaired image reads like
    a run in the published one, and the two are not comparable.
    """

    def _record(self, eval_rows: list[dict]) -> dict:
        solve_rows = [{"instance_id": r["instance_id"], "repo": "a/b"}
                      for r in eval_rows]
        return RECORDER_MODULE.build_record(
            _solve(solve_rows), _eval(eval_rows),
            ROOT / "benchmarks" / "swe-bench" / "verified-50.json",
        )

    def test_each_instance_records_the_image_it_was_judged_in(self):
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
            "resolved": True, "image": "swebench/sweb.eval.a:1",
        }])
        self.assertEqual(record["tasks"][0]["image"], "swebench/sweb.eval.a:1")

    def test_the_record_says_which_environment_it_used(self):
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
            "resolved": True, "image": "swebench/sweb.eval.a:1",
        }])
        self.assertEqual(record["conditions"]["environment"],
                         "published upstream image")

    def test_a_repaired_instance_is_recorded_as_repaired(self):
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
            "resolved": True, "image": "derived:1",
            "environment_repair": {"repaired_image": "derived:1",
                                   "applied": True},
        }])
        self.assertIn("repaired derived image", record["conditions"]["environment"])
        self.assertEqual(
            record["conditions"]["environment_per_instance"]["a__b-1"], "derived:1")
        self.assertEqual(record["tasks"][0]["environment_repair"]["repaired_image"],
                         "derived:1")

    def test_a_mixed_environment_says_how_many_were_repaired(self):
        record = self._record([
            {"instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
             "resolved": True, "image": "upstream:1"},
            {"instance_id": "c__d-2", "outcome": "RESOLVED_FULL",
             "resolved": True, "image": "derived:1",
             "environment_repair": {"repaired_image": "derived:1",
                                    "applied": True}},
        ])
        self.assertIn("repaired derived image (1 tasks)", record["conditions"]["environment"])
        self.assertIn("published upstream image (1 tasks)", record["conditions"]["environment"])

    def test_a_run_where_everything_was_repaired_does_not_mention_zero(self):
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
            "resolved": True, "image": "derived:1",
            "environment_repair": {"repaired_image": "derived:1",
                                   "applied": True},
        }])
        environment = record["conditions"]["environment"]
        self.assertEqual(environment, "repaired derived image (1 tasks)")
        self.assertNotIn("(0 tasks)", environment)

    def test_a_run_with_no_image_says_so_rather_than_staying_silent(self):
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL", "resolved": True,
        }])
        self.assertTrue(record["conditions"]["environment"])
        self.assertIn("unknown", record["conditions"]["environment"])

    def test_the_environment_is_taken_from_the_evaluator(self):
        # The solver never sees the image; only the evaluator ran it.
        record = self._record([{
            "instance_id": "a__b-1", "outcome": "RESOLVED_FULL",
            "resolved": True, "image": "upstream:1",
        }])
        self.assertEqual(record["conditions"]["environment_per_instance"],
                         {"a__b-1": "upstream:1"})


if __name__ == "__main__":
    unittest.main()
