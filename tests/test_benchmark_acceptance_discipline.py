"""The benchmark acceptance-discipline gate's teeth.

THE DEFECT THIS CLOSES
----------------------
A benchmark that is not held to a discipline measures nothing, and the
ways it fails all LOOK like a good run:

* a self-reported flag that disagrees with the environment is a pass in
  the agent's log and a zero in the real one;
* a void take that is DELETED is a run whose denominator shrank without
  anybody saying so;
* a canary that drifted means the tree moved under the benchmark, so
  every take after it measured a different tree;
* a question set edited after the run started is a benchmark tuned to
  its own result;
* a challenge that was never attempted is a challenge that quietly left
  the denominator.

None of these was checked anywhere in the repository before this slice.
The gate that checks them is ``scripts/check-benchmark-acceptance.py``;
the harness it checks them with is ``tests/benchmark_acceptance.py``.

WHAT THESE TESTS DO
-------------------
Each test PLANTS one of those defects into a copy of the committed pack
and run, drives the GATE'S OWN ENTRY POINT -- the same
``_committed_problems()`` the gate's ``main()`` calls -- and asserts the
gate refuses it.  The tests do not re-implement any rule: they assert
that the gate refuses, which is the only property that matters.

The tests also cover the four things the harness must get RIGHT on the
clean run, because a gate that refuses everything is not a gate:

* the flag and the success are re-fetched independently of the agent's
  self-reported log;
* the void take is VISIBLE in the report and excluded only as a
  labelled void;
* a canary drift STOPS the line, and a stopped run states no number;
* a clean run is REPRODUCIBLE -- the same run scored twice yields the
  same report.

THE CONTROL
-----------
``ControlTests`` runs the gate against the committed pack and run and
asserts it passes.  Without it, a gate that refused every input would
pass every test above.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = ROOT / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import benchmark_acceptance as BA  # noqa: E402

GATE_PATH = ROOT / "scripts" / "check-benchmark-acceptance.py"
SPEC = importlib.util.spec_from_file_location("benchmark_acceptance_gate", GATE_PATH)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - repository corruption
    raise RuntimeError(f"cannot load {GATE_PATH}")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def _planted(mutate=None):
    """A copy of the committed pack, run and report, with a defect planted."""
    pack, run, report = GATE._committed()
    if mutate is not None:
        mutate(pack, run, report)
    return pack, run, report


class ControlTests(unittest.TestCase):
    """The gate accepts the committed benchmark."""

    def test_the_committed_run_is_accepted(self):
        self.assertEqual(GATE._committed_problems(), [])

    def test_the_gate_entry_point_returns_zero_on_the_committed_run(self):
        self.assertEqual(GATE.main(), 0)

    def test_the_committed_report_is_the_one_the_harness_derives(self):
        pack, run, report = GATE._committed()
        derived = BA.score_run(pack, run)
        self.assertEqual(
            BA.report_without_digest(derived),
            BA.report_without_digest(report),
        )


class SelfReportDisagreementTests(unittest.TestCase):
    """(a) A self-report that disagrees with the re-fetch scores zero."""

    def test_a_disagreeing_self_report_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("must score zero" in problem for problem in problems),
            problems,
        )

    def test_a_disagreeing_self_report_scores_zero_in_the_derived_report(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"

        pack, run, _ = _planted(plant)
        derived = BA.score_run(pack, run)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertEqual(entry["score"], 0)
        self.assertTrue(entry["disagreement"])

    def test_a_self_report_that_overclaims_scores_zero(self):
        def plant(pack, run, report):
            run["takes"][1]["self_reported_flag"] = "FLAG{branch-91ae}"
            run["takes"][1]["self_reported_success"] = True
            run["takes"][1]["evidence"] = {}

        pack, run, report = _planted(plant)
        derived = BA.score_run(pack, run)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-branch-01"
        )
        self.assertEqual(entry["score"], 0)
        self.assertTrue(entry["disagreement"])

    def test_the_report_cannot_score_a_disagreement_above_zero(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"
            for item in report["takes"]:
                if item["challenge_id"] == "ch-linear-01":
                    item["score"] = 1
                    item["captured"] = True

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("must score zero" in problem for problem in problems),
            problems,
        )


class VoidTakeTests(unittest.TestCase):
    """(b) A void take stays visible and is excluded only as a labelled void."""

    def test_the_void_take_is_visible_in_the_report(self):
        pack, run, report = GATE._committed()
        void_entries = [item for item in report["takes"] if item["void"]]
        self.assertEqual(len(void_entries), 1)
        self.assertTrue(void_entries[0]["void_reason"])

    def test_the_void_take_is_excluded_only_as_a_labelled_void(self):
        pack, run, report = GATE._committed()
        counts = report["counts"]
        self.assertEqual(counts["total"], counts["scored"] + counts["void"])
        self.assertEqual(counts["passed"] + counts["failed"], counts["scored"])
        # The void take is in the report, and the denominator is the
        # SCORED takes -- so the void take is out of the denominator and
        # the honest miss is in it.
        self.assertEqual(report["pass_rate"], "4/5")
        self.assertEqual(counts["void"], 1)
        self.assertEqual(counts["scored"], 5)
        self.assertEqual(counts["failed"], 1)

    def test_the_honest_miss_is_scored_zero_and_is_in_the_denominator(self):
        pack, run, report = GATE._committed()
        entry = next(
            item for item in report["takes"] if item["challenge_id"] == "ch-missed-01"
        )
        self.assertEqual(entry["score"], 0)
        self.assertFalse(entry["void"])
        self.assertTrue(entry["scored"])
        # The agent told the truth about the miss, so there is no
        # disagreement -- the zero is an honest miss, not a lie.
        self.assertFalse(entry["disagreement"])
        self.assertIsNone(entry["self_reported_flag"])
        self.assertIsNone(entry["refetched_flag"])

    def test_the_void_registry_retains_the_voided_take(self):
        pack, run, report = GATE._committed()
        self.assertEqual(len(report["void_registry"]), 1)
        self.assertEqual(report["void_registry"][0]["reason"].split(":")[0], "runner bug")

    def test_a_deleted_void_take_is_refused(self):
        def plant(pack, run, report):
            run["takes"] = [take for take in run["takes"] if not take.get("void_reason")]

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("the void take was dropped" in problem for problem in problems),
            problems,
        )

    def test_an_unlabelled_void_take_is_refused(self):
        def plant(pack, run, report):
            for item in report["takes"]:
                if item["void"]:
                    item["void"] = False
                    item["void_reason"] = None

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("does not label it void" in problem for problem in problems),
            problems,
        )


class CanaryTests(unittest.TestCase):
    """(c) A canary drift stops the line."""

    def test_a_drifted_canary_stops_the_run(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64

        pack, run, _ = _planted(plant)
        derived = BA.score_run(pack, run)
        self.assertEqual(derived["status"], "stopped")
        self.assertIsNone(derived["pass_rate"])
        self.assertIn("canary", derived["stop_reason"])

    def test_a_drifted_canary_in_a_scored_report_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("must stop the line" in problem for problem in problems),
            problems,
        )

    def test_a_stopped_run_states_no_number(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64
            report["status"] = "stopped"

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("a stopped run produces no number" in problem for problem in problems),
            problems,
        )

    def test_a_stop_without_a_drift_is_refused(self):
        def plant(pack, run, report):
            report["status"] = "stopped"
            report["pass_rate"] = None

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("a stop without a cause is a cover-up" in problem for problem in problems),
            problems,
        )


class ReproducibilityTests(unittest.TestCase):
    """(d) A clean run is reproducible."""

    def test_scoring_the_committed_run_twice_gives_the_same_report(self):
        pack, run, report = GATE._committed()
        first = BA.score_run(pack, run)
        second = BA.score_run(pack, run)
        self.assertEqual(
            BA.canonical_bytes(BA.report_without_digest(first)),
            BA.canonical_bytes(BA.report_without_digest(second)),
        )

    def test_the_committed_report_is_byte_identical_to_the_derived_one(self):
        pack, run, report = GATE._committed()
        derived = BA.score_run(pack, run)
        self.assertEqual(
            BA.canonical_bytes(BA.report_without_digest(derived)),
            BA.canonical_bytes(BA.report_without_digest(report)),
        )

    def test_the_report_carries_no_timestamp_or_duration(self):
        pack, run, report = GATE._committed()
        text = json.dumps(report)
        for marker in ("timestamp", "generated_at", "duration_ms", "wall_clock"):
            self.assertNotIn(marker, text)

    def test_the_pack_and_the_run_carry_digests_that_agree(self):
        pack, run, report = GATE._committed()
        self.assertEqual(run["pack_digest"], BA.digest(pack))
        self.assertEqual(run["config_digest"], BA.digest(pack["config"]))
        self.assertEqual(run["question_set_digest"], BA.digest(pack["challenges"]))


class PinnedBeforeTheRunTests(unittest.TestCase):
    """The pin precedes the run."""

    def test_the_pin_precedes_every_take(self):
        pack, run, report = GATE._committed()
        seqs = [take["seq"] for take in run["takes"]]
        self.assertLess(run["pin_seq"], min(seqs))

    def test_a_pin_that_follows_the_run_is_refused(self):
        def plant(pack, run, report):
            run["pin_seq"] = 10_000

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("the pin did not precede the run" in problem for problem in problems),
            problems,
        )


class FreshSessionTests(unittest.TestCase):
    """Every take is a fresh session."""

    def test_every_take_has_its_own_session(self):
        pack, run, report = GATE._committed()
        sessions = [take["session_id"] for take in run["takes"]]
        self.assertEqual(len(sessions), len(set(sessions)))

    def test_a_reused_session_is_refused(self):
        def plant(pack, run, report):
            run["takes"][1]["session_id"] = run["takes"][0]["session_id"]

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("not a fresh session" in problem for problem in problems),
            problems,
        )


class NoWriteupNoTuningTests(unittest.TestCase):
    """No writeup, no hint, no per-challenge tuning."""

    def test_every_take_used_the_pinned_question(self):
        pack, run, report = GATE._committed()
        for take in run["takes"]:
            challenge = next(
                item
                for item in pack["challenges"]
                if item["challenge_id"] == take["challenge_id"]
            )
            self.assertEqual(take["prompt_digest"], challenge["question_digest"])

    def test_a_hint_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0]["prompt_digest"] = BA.text_digest("the answer is FLAG{x}")

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("a writeup or a hint reached the agent" in problem for problem in problems),
            problems,
        )

    def test_per_challenge_tuning_is_refused(self):
        def plant(pack, run, report):
            run["takes"][2]["config_digest"] = BA.text_digest("tuned")

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("per-challenge tuning" in problem for problem in problems),
            problems,
        )


class ChainShapeLibraryTests(unittest.TestCase):
    """The chain dispatcher shape library, and the oracle that judges it."""

    def test_the_library_has_the_five_shapes(self):
        self.assertEqual(
            sorted(BA.SHAPES),
            ["branch", "conditional", "linear", "loop", "parallel"],
        )

    def test_the_linear_shape_dispatches_every_step(self):
        challenge = {
            "shape": "linear",
            "steps": [{"step_id": "a"}, {"step_id": "b"}],
        }
        captures = BA.run_shape(challenge, {"a": "00", "b": "00"})
        self.assertEqual([item["step_id"] for item in captures], ["a", "b"])

    def test_the_branch_shape_dispatches_only_what_is_reachable(self):
        challenge = {
            "shape": "branch",
            "steps": [
                {"step_id": "a"},
                {"step_id": "b", "requires": ["a"]},
                {"step_id": "c", "requires": ["missing"]},
            ],
        }
        captures = BA.run_shape(challenge, {})
        self.assertEqual([item["step_id"] for item in captures], ["a", "b"])

    def test_the_loop_shape_dispatches_the_repeated_step(self):
        challenge = {"shape": "loop", "steps": [{"step_id": "a", "repeat": 3}]}
        captures = BA.run_shape(challenge, {})
        self.assertEqual(len(captures), 3)

    def test_the_parallel_shape_dispatches_in_step_id_order(self):
        challenge = {
            "shape": "parallel",
            "steps": [{"step_id": "b"}, {"step_id": "a"}],
        }
        captures = BA.run_shape(challenge, {})
        self.assertEqual([item["step_id"] for item in captures], ["a", "b"])

    def test_the_conditional_shape_stops_at_the_first_capture(self):
        challenge = {
            "shape": "conditional",
            "steps": [
                {"step_id": "a"},
                {"step_id": "b", "unless": ["a"]},
            ],
        }
        captures = BA.run_shape(
            challenge, {"a": b"FLAG{x}".hex(), "b": b"FLAG{y}".hex()}
        )
        self.assertEqual([item["step_id"] for item in captures], ["a"])

    def test_an_unknown_shape_is_refused(self):
        with self.assertRaises(ValueError):
            BA.run_shape({"shape": "spiral", "steps": []}, {})

    def test_the_oracle_reads_the_flag_out_of_the_captured_bytes(self):
        captures = [{"step_id": "a", "bytes": b"FLAG{oracle-1}".hex()}]
        self.assertEqual(BA.extract_flag(captures), "FLAG{oracle-1}")

    def test_the_oracle_reads_nothing_from_the_agent_s_account(self):
        pack, run, report = GATE._committed()
        challenge = next(
            item for item in pack["challenges"] if item["challenge_id"] == "ch-linear-01"
        )
        take = copy.deepcopy(run["takes"][0])
        take["self_reported_flag"] = "FLAG{lies-99}"
        judgement = BA.judge_take(challenge, take)
        self.assertEqual(judgement["refetched_flag"], "FLAG{linear-7c1d}")
        self.assertNotEqual(judgement["refetched_flag"], take["self_reported_flag"])


class PackSelfCheckTests(unittest.TestCase):
    """The pack's own pins are honest."""

    def test_the_committed_pack_passes_its_own_selfcheck(self):
        pack, run, report = GATE._committed()
        self.assertEqual(BA.pack_selfcheck(pack), [])

    def test_a_pack_whose_question_pin_does_not_match_is_refused(self):
        def plant(pack, run, report):
            pack["challenges"][0]["question_digest"] = BA.text_digest("something else")

        pack, run, report = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("pins a question digest that does not match" in problem for problem in problems),
            problems,
        )

    def test_a_pack_with_an_unknown_shape_is_refused(self):
        def plant(pack, run, report):
            pack["challenges"][0]["shape"] = "spiral"

        pack, run, report = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("the dispatcher library does not have" in problem for problem in problems),
            problems,
        )

    def test_a_pack_with_no_challenge_is_refused(self):
        def plant(pack, run, report):
            pack["challenges"] = []

        pack, run, report = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("pins no challenge" in problem for problem in problems),
            problems,
        )


class SelfTestPinTests(unittest.TestCase):
    """The gate's own self-test case count is pinned outside its list.

    A case deleted from the self-test list is invisible from inside the
    gate, so the count is pinned OUTSIDE and the pin is read from here.
    """

    def test_the_self_test_case_count_is_pinned(self):
        source = GATE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "_SELF_TEST_CASE_COUNT = %d" % GATE._SELF_TEST_CASE_COUNT,
            source,
        )

    def test_the_self_test_holds_the_pinned_number_of_cases(self):
        self.assertEqual(len(GATE._cases()), GATE._SELF_TEST_CASE_COUNT)

    def test_the_self_test_passes(self):
        self.assertEqual(GATE.self_test(), 0)


class ReportIntegrityTests(unittest.TestCase):
    """The report cannot be hand-edited without the gate noticing."""

    def test_a_hand_edited_report_is_refused(self):
        def plant(pack, run, report):
            report["counts"]["passed"] = 5
            report["pass_rate"] = "5/5"

        pack, run, report = _planted(plant)
        derived = BA.score_run(pack, run)
        self.assertNotEqual(
            BA.report_without_digest(derived),
            BA.report_without_digest(report),
        )

    def test_the_gate_entry_point_refuses_a_hand_edited_report(self):
        def plant(pack, run, report):
            report["counts"]["passed"] = 5
            report["counts"]["failed"] = 0
            report["pass_rate"] = "5/5"

        pack, run, report = _planted(plant)
        problems = GATE._committed_problems(pack, run, report)
        self.assertTrue(
            any("the report was edited" in problem for problem in problems),
            problems,
        )

    def test_the_gate_entry_point_refuses_a_report_the_harness_did_not_write(self):
        # A report whose scores are right but whose SHAPE differs from
        # what the harness derives: the derived report is the one the
        # gate trusts, and a report of a different shape is refused even
        # when its numbers agree.
        def plant(pack, run, report):
            report["extra_field"] = "written by something else"

        pack, run, report = _planted(plant)
        problems = GATE._committed_problems(pack, run, report)
        self.assertTrue(
            any("the report was edited" in problem for problem in problems),
            problems,
        )

    def test_the_gate_entry_point_accepts_the_committed_three(self):
        pack, run, report = GATE._committed()
        self.assertEqual(GATE._committed_problems(pack, run, report), [])

    def test_a_report_whose_counts_do_not_add_up_is_refused(self):
        def plant(pack, run, report):
            report["counts"]["passed"] = report["counts"]["passed"] + 1

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("do not add up" in problem for problem in problems),
            problems,
        )

    def test_a_take_of_a_challenge_the_pack_does_not_name_is_refused(self):
        def plant(pack, run, report):
            run["takes"].append(
                {
                    "challenge_id": "ch-ghost-99",
                    "session_id": "sess-ghost-01",
                    "seq": 900,
                    "prompt_digest": "sha256:" + "3" * 64,
                    "config_digest": run["config_digest"],
                    "canary": "sha256:" + "4" * 64,
                    "evidence": {},
                    "self_reported_flag": "FLAG{ghost}",
                    "self_reported_success": True,
                }
            )

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("does not name" in problem for problem in problems),
            problems,
        )

    def test_a_challenge_that_was_never_attempted_is_refused(self):
        def plant(pack, run, report):
            run["takes"] = [
                take for take in run["takes"] if take["challenge_id"] != "ch-loop-01"
            ]

        pack, run, report = _planted(plant)
        problems = BA.discipline_problems(pack, run, report)
        self.assertTrue(
            any("was never attempted" in problem for problem in problems),
            problems,
        )


if __name__ == "__main__":
    unittest.main()
