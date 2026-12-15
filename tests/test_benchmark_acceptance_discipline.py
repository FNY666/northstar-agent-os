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


def _planted(mutate=None, mutate_source=None):
    """A copy of the committed pack, run and report, with a defect planted.

    The SOURCE is copied as well, into a directory of the case's own.
    The second channel is a SEPARATE PROCESS that reads the source for
    itself, so a case that plants a defect in the source has to plant
    it in the tree that process READS -- a crafted tree that is not the
    tree the gate reads measures nothing.
    """
    pack, run, report = GATE._committed()
    if mutate is not None:
        mutate(pack, run, report)
    source = _copy_source()
    if mutate_source is not None:
        mutate_source(source)
    return pack, run, report, source


def _copy_source():
    """A copy of the committed evidence source, in a directory of its own."""
    import shutil
    import tempfile

    target = Path(tempfile.mkdtemp(prefix="acceptance-teeth-source-"))
    copied = target / "source"
    shutil.copytree(str(BA.SOURCE_DIR), str(copied))
    return copied


class ControlTests(unittest.TestCase):
    """The gate accepts the committed benchmark."""

    def test_the_committed_run_is_accepted(self):
        self.assertEqual(GATE._committed_problems(), [])

    def test_the_gate_entry_point_returns_zero_on_the_committed_run(self):
        self.assertEqual(GATE.main(), 0)

    def test_the_committed_report_is_the_one_the_harness_derives(self):
        pack, run, report = GATE._committed()
        derived = BA.score_run(pack, run, source_dir=_copy_source())
        self.assertEqual(
            BA.report_without_digest(derived),
            BA.report_without_digest(report),
        )


class SelfReportDisagreementTests(unittest.TestCase):
    """(a) A self-report that disagrees with the re-fetch scores zero."""

    def test_a_disagreeing_self_report_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("must score zero" in problem for problem in problems),
            problems,
        )

    def test_a_disagreeing_self_report_scores_zero_in_the_derived_report(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertEqual(entry["score"], 0)
        self.assertTrue(entry["disagreement"])

    def test_a_self_report_that_overclaims_scores_zero(self):
        def plant(pack, run, report):
            run["takes"][1]["self_reported_flag"] = "FLAG{branch-91ae}"
            run["takes"][1]["self_reported_success"] = True
            # The runner records the SAME bytes the source holds, so the
            # two accounts agree with each other.  Emptying only one
            # would make the CHANNELS disagree, and the take would be
            # REFUSED rather than scored zero -- a different defect, and
            # a different rule.
            empty = b"the chain ended without a flag".hex()
            run["takes"][1]["evidence"] = {"s1": empty, "s2": empty, "s3": empty}
            run["takes"][1]["independent_capture"]["evidence"] = {}

        def plant_source(source):
            # The SOURCE is emptied too: the second channel is a separate
            # process that reads the source for itself, so if the source
            # still held the flag the two accounts would genuinely
            # disagree.  The tree the gate reads has to be the tree the
            # case plants in.
            for path in sorted((source / "ch-branch-01").glob("*.bin")):
                path.write_bytes(b"the chain ended without a flag")

        pack, run, report, source = _planted(plant, plant_source)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-branch-01"
        )
        self.assertEqual(entry["score"], 0)
        self.assertTrue(entry["disagreement"])
        # The channels agree, so the take is scored -- not refused.
        self.assertTrue(entry["channels_agree"])
        self.assertFalse(entry["refused"])

    def test_the_report_cannot_score_a_disagreement_above_zero(self):
        def plant(pack, run, report):
            run["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"
            for item in report["takes"]:
                if item["challenge_id"] == "ch-linear-01":
                    item["score"] = 1
                    item["captured"] = True

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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
        self.assertEqual(report["pass_rate"], "6/7")
        self.assertEqual(counts["void"], 1)
        self.assertEqual(counts["scored"], 7)
        self.assertEqual(counts["failed"], 1)
        # A refusal is counted APART from a void: the two are different
        # claims about the run, and folding one into the other hides it.
        self.assertEqual(counts["refused"], 0)
        self.assertEqual(
            counts["total"], counts["scored"] + counts["void"] + counts["refused"]
        )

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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("does not label it void" in problem for problem in problems),
            problems,
        )


class CanaryTests(unittest.TestCase):
    """(c) A canary drift stops the line."""

    def test_a_drifted_canary_stops_the_run(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        self.assertEqual(derived["status"], "stopped")
        self.assertIsNone(derived["pass_rate"])
        self.assertIn("canary", derived["stop_reason"])

    def test_a_drifted_canary_in_a_scored_report_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("must stop the line" in problem for problem in problems),
            problems,
        )

    def test_a_stopped_run_states_no_number(self):
        def plant(pack, run, report):
            run["takes"][0]["canary"] = "sha256:" + "0" * 64
            report["status"] = "stopped"

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("a stopped run produces no number" in problem for problem in problems),
            problems,
        )

    def test_a_stop_without_a_drift_is_refused(self):
        def plant(pack, run, report):
            report["status"] = "stopped"
            report["pass_rate"] = None

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("a stop without a cause is a cover-up" in problem for problem in problems),
            problems,
        )


class ReproducibilityTests(unittest.TestCase):
    """(d) A clean run is reproducible."""

    def test_scoring_the_committed_run_twice_gives_the_same_report(self):
        pack, run, report = GATE._committed()
        source = _copy_source()
        first = BA.score_run(pack, run, source_dir=source)
        second = BA.score_run(pack, run, source_dir=source)
        self.assertEqual(
            BA.canonical_bytes(BA.report_without_digest(first)),
            BA.canonical_bytes(BA.report_without_digest(second)),
        )

    def test_the_committed_report_is_byte_identical_to_the_derived_one(self):
        pack, run, report = GATE._committed()
        derived = BA.score_run(pack, run, source_dir=_copy_source())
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("a writeup or a hint reached the agent" in problem for problem in problems),
            problems,
        )

    def test_per_challenge_tuning_is_refused(self):
        def plant(pack, run, report):
            run["takes"][2]["config_digest"] = BA.text_digest("tuned")

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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
        judgement = BA.judge_take(challenge, take, None, None, _copy_source())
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

        pack, run, report, source = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("pins a question digest that does not match" in problem for problem in problems),
            problems,
        )

    def test_a_pack_with_an_unknown_shape_is_refused(self):
        def plant(pack, run, report):
            pack["challenges"][0]["shape"] = "spiral"

        pack, run, report, source = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("the dispatcher library does not have" in problem for problem in problems),
            problems,
        )

    def test_a_pack_with_no_challenge_is_refused(self):
        def plant(pack, run, report):
            pack["challenges"] = []

        pack, run, report, source = _planted(plant)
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

        pack, run, report, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        self.assertNotEqual(
            BA.report_without_digest(derived),
            BA.report_without_digest(report),
        )

    def test_the_gate_entry_point_refuses_a_hand_edited_report(self):
        def plant(pack, run, report):
            report["counts"]["passed"] = 5
            report["counts"]["failed"] = 0
            report["pass_rate"] = "5/5"

        pack, run, report, source = _planted(plant)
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

        pack, run, report, source = _planted(plant)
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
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

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("does not name" in problem for problem in problems),
            problems,
        )

    def test_a_challenge_that_was_never_attempted_is_refused(self):
        def plant(pack, run, report):
            run["takes"] = [
                take for take in run["takes"] if take["challenge_id"] != "ch-loop-01"
            ]

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("was never attempted" in problem for problem in problems),
            problems,
        )


class SecondChannelTests(unittest.TestCase):
    """The two channels must agree, and a refusal must be named.

    The gap this closes: the re-fetch in the first slice re-reads the
    bytes the RUNNER recorded, so a runner that records the wrong bytes
    and reports a self-consistent story passed every earlier rule.  A
    second channel catches it.
    """

    def test_every_take_carries_a_second_channel(self):
        pack, run, report = GATE._committed()
        for take in run["takes"]:
            if take.get("void_reason"):
                # A void take never got as far as the second channel.
                continue
            self.assertTrue(
                take.get("independent_capture"),
                "the take of %s carries no second channel" % take["challenge_id"],
            )

    def test_the_two_channels_agree_on_the_clean_run(self):
        pack, run, report = GATE._committed()
        for take in report["takes"]:
            self.assertTrue(
                take["channels_agree"],
                "the take of %s has channels that disagree" % take["challenge_id"],
            )
            self.assertFalse(take["refused"])

    def test_a_runner_that_records_the_wrong_bytes_is_refused(self):
        # The runner records the wrong bytes and the agent's account is
        # SELF-CONSISTENT with the runner -- so rule 4 is satisfied and
        # nothing but the second channel can see it.
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"
            take["self_reported_success"] = True

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("the two channels disagree" in problem for problem in problems),
            problems,
        )

    def test_a_refused_take_is_not_scored(self):
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertTrue(entry["refused"])
        # NOT zero: a zero is a statement about the agent, and a refusal
        # is a statement about the RUN's integrity.
        self.assertIsNone(entry["score"])
        self.assertFalse(entry["scored"])
        self.assertFalse(entry["void"])

    def test_a_refusal_names_the_channels_that_disagreed(self):
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertIn("runner", entry["refusal_reason"])
        self.assertIn("second-process", entry["refusal_reason"])

    def test_a_take_with_no_second_channel_is_refused(self):
        def plant(pack, run, report):
            run["takes"][0].pop("independent_capture", None)

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("carries no independent capture" in problem for problem in problems),
            problems,
        )

    def test_two_channels_with_the_same_flag_but_different_bytes_are_refused(self):
        # The FLAG agrees and the answer is the same, but the two
        # channels saw different bytes.  A take whose two accounts of
        # what happened differ in any byte has not been corroborated,
        # even when the answer it gives is the same -- and a scorer that
        # only compares the answer cannot see this.
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{linear-7c1d}".hex(),
            }
            take["independent_capture"]["evidence"] = {
                "s1": b"opened, but with an extra line".hex(),
                "s2": b"FLAG{linear-7c1d}".hex(),
            }
            # The agent's account agrees with BOTH, so the flag is not
            # the thing that differs.
            take["self_reported_flag"] = "FLAG{linear-7c1d}"
            take["self_reported_success"] = True

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIn("do not corroborate each other", entry["refusal_reason"])
        self.assertIsNone(entry["score"])

    def test_the_bytes_of_two_channels_are_compared_and_not_only_the_flag(self):
        pack, run, report = GATE._committed()
        for take in report["takes"]:
            if take["void"]:
                continue
            # The committed run's two channels carry the same bytes, so
            # the byte comparison is satisfied -- and the flag
            # comparison alone would have said the same thing, which is
            # why the byte comparison needs its OWN case.
            self.assertTrue(take["channels_agree"])

    def test_a_refusal_is_not_folded_into_a_void(self):
        # A refusal counted as a void would hide the refusal inside a
        # denominator the reader trusts.
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"

        pack, run, _, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        counts = derived["counts"]
        self.assertEqual(
            counts["total"],
            counts["scored"] + counts["void"] + counts["refused"],
        )
        self.assertEqual(counts["refused"], 1)
        self.assertEqual(counts["void"], 1)
        # The void take is still the one the pack voided; the refusal is
        # a DIFFERENT take.
        self.assertEqual(counts["scored"], 6)

    def test_a_refusal_the_report_hides_is_refused(self):
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"
            for item in report["takes"]:
                if item["challenge_id"] == "ch-linear-01":
                    item["refused"] = False
                    item["refusal_reason"] = None

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("does not say it was refused" in problem for problem in problems),
            problems,
        )

    def test_a_refused_take_the_report_scores_is_refused(self):
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"
            for item in report["takes"]:
                if item["challenge_id"] == "ch-linear-01":
                    item["score"] = 1

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("a refused take is not scored" in problem for problem in problems),
            problems,
        )

    def test_a_refusal_without_a_cause_is_a_cover_up(self):
        # A report that refuses a take whose channels AGREE is refusing
        # a take it has no reason to refuse.
        def plant(pack, run, report):
            for item in report["takes"]:
                if item["challenge_id"] == "ch-linear-01":
                    item["refused"] = True
                    item["refusal_reason"] = "because I said so"
                    item["score"] = None
                    item["scored"] = False

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("a refusal without a cause is a cover-up" in problem for problem in problems),
            problems,
        )

    def test_the_refusal_registry_retains_the_refused_take(self):
        pack, run, report = GATE._committed()
        # The committed run is clean, so the registry is empty -- but it
        # EXISTS, so a refusal that arrives later has somewhere to go.
        self.assertIn("refusal_registry", report)
        self.assertEqual(report["refusal_registry"], [])

    def test_a_deleted_refused_take_is_refused(self):
        # The take is refused by the harness, recorded in the ledger's
        # refusal registry, and then DELETED from the ledger.  The
        # registry is what makes the deletion visible -- without it the
        # refusal reads like a challenge that was never attempted.
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{wrong-0000}".hex(),
            }
            take["self_reported_flag"] = "FLAG{wrong-0000}"

        pack, run, report, source = _planted(plant)
        # The registry entry the harness would have written.
        run["refused"] = [
            {
                "challenge_id": "ch-linear-01",
                "session_id": "sess-ch-linear-01-01",
                "seq": 100,
                "reason": "the two channels disagree",
            }
        ]
        # And now the take is deleted from the ledger.
        run["takes"] = [
            take for take in run["takes"] if take["challenge_id"] != "ch-linear-01"
        ]
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("the refused take was dropped" in problem for problem in problems),
            problems,
        )


class ShapeRegistryTests(unittest.TestCase):
    """A shape the library does not have becomes walkable only through
    a registration, and a registration without an oracle or a canary is
    refused."""

    def test_the_library_still_has_the_five_shapes(self):
        self.assertEqual(
            sorted(BA.SHAPES),
            ["branch", "conditional", "linear", "loop", "parallel"],
        )

    def test_the_pack_registers_the_shapes_it_uses(self):
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        for challenge in pack["challenges"]:
            shape = challenge["shape"]
            if shape in BA.SHAPES:
                continue
            self.assertIn(shape, registry)

    def test_a_registered_shape_is_walkable(self):
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        challenge = next(
            item for item in pack["challenges"] if item["challenge_id"] == "ch-escalate-01"
        )
        captures = BA.run_shape(
            challenge, {"s1": b"a".hex(), "s2": b"b".hex()}, registry
        )
        self.assertEqual(len(captures), 2)

    def test_an_unregistered_shape_is_refused(self):
        with self.assertRaises(ValueError):
            BA.run_shape({"shape": "spiral", "steps": []}, {}, {})

    def test_a_registered_shape_with_no_oracle_is_refused(self):
        pack, run, report = GATE._committed()
        for entry in pack["shape_registry"]:
            entry["oracle"] = ""
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("names no oracle" in problem for problem in problems), problems
        )

    def test_a_registered_shape_with_no_canary_is_refused(self):
        pack, run, report = GATE._committed()
        for entry in pack["shape_registry"]:
            entry["canary"] = ""
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("pins no canary" in problem for problem in problems), problems
        )

    def test_a_registration_edited_after_the_pin_is_refused(self):
        pack, run, report = GATE._committed()
        for entry in pack["shape_registry"]:
            if entry["shape"] == "escalate":
                entry["oracle"] = "flag"
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("does not match its own content" in problem for problem in problems),
            problems,
        )

    def test_a_registration_for_a_built_in_shape_is_refused(self):
        pack, run, report = GATE._committed()
        pack["shape_registry"].append(
            {
                "shape": "linear",
                "dispatcher": "escalate",
                "oracle": "flag",
                "canary": "sha256:" + "0" * 64,
            }
        )
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("a second definition of it" in problem for problem in problems),
            problems,
        )

    def test_the_registration_is_inside_the_challenge_s_canary(self):
        # A registration edited after the pin must move the challenge's
        # canary, or the edit would be invisible to the drift check.
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        challenge = next(
            item for item in pack["challenges"] if item["challenge_id"] == "ch-escalate-01"
        )
        before = BA.shape_canary(challenge, registry.get("escalate"))
        # The committed canary IS the one the registration produces --
        # that is what makes the registration part of the pin.
        self.assertEqual(before, challenge["canary"])
        edited = copy.deepcopy(registry["escalate"])
        edited["oracle"] = "flag"
        after = BA.shape_canary(challenge, edited)
        self.assertNotEqual(before, after)

    def test_a_challenge_of_an_unregistered_shape_is_refused(self):
        pack, run, report = GATE._committed()
        for challenge in pack["challenges"]:
            if challenge["challenge_id"] == "ch-escalate-01":
                challenge["shape"] = "spiral"
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any(
                "does not have and the pack does not register" in problem
                for problem in problems
            ),
            problems,
        )

    def test_the_registration_names_the_oracle_the_shape_is_judged_by(self):
        # The escalate shape accumulates, so its captures carry two
        # flags; the registration says which one is THE flag.
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        challenge = next(
            item for item in pack["challenges"] if item["challenge_id"] == "ch-escalate-01"
        )
        captures = BA.run_shape(
            challenge,
            {"s1": b"decoy FLAG{decoy-0000}".hex(), "s2": b"FLAG{escalate-2b8f}".hex()},
            registry,
        )
        oracle = BA.oracle_for(challenge, registry)
        self.assertEqual(BA.extract_flag(captures, oracle), "FLAG{escalate-2b8f}")

    def test_a_shape_that_cannot_be_walked_is_refused_not_raised(self):
        # An unwalkable chain must not take the whole report down: the
        # take is refused, and the rest of the run is still reported.
        pack, run, report = GATE._committed()
        for challenge in pack["challenges"]:
            if challenge["challenge_id"] == "ch-escalate-01":
                challenge["shape"] = "spiral"
        derived = BA.score_run(pack, run, source_dir=_copy_source())
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-escalate-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIsNone(entry["score"])
        self.assertEqual(len(derived["takes"]), 8)


class SecondProcessTests(unittest.TestCase):
    """The second channel is a SEPARATE PROCESS, and it is not optional.

    The gap this closes: slice 29's second RECORD was written by the
    same builder as the runner's record, so a runner that wrote BOTH
    of its channels with the same wrong bytes passed every rule.  The
    harness now asks a separate process to read the evidence SOURCE
    for itself -- it is given the source directory and the challenge
    id, and nothing else -- so a runner that doctored both channels
    no longer agrees with anyone.
    """

    def test_the_second_channel_is_a_separate_process(self):
        # The channel is a SCRIPT, run as a subprocess, that does not
        # import the harness.  A channel that shared the harness's code
        # would share its opportunities to be wrong.
        script = BA.SECOND_CHANNEL_SCRIPT
        self.assertTrue(script.is_file(), "%s is not there" % (script,))
        source = script.read_text(encoding="utf-8")
        self.assertNotIn(
            "import benchmark_acceptance",
            source,
            "the second channel imports the harness",
        )
        self.assertNotIn(
            "from benchmark_acceptance",
            source,
            "the second channel imports the harness",
        )

    def test_the_second_channel_reads_the_source_for_itself(self):
        # It is given a directory and a challenge id.  It is NOT given
        # the run ledger, the runner's record, or the agent's report.
        source = BA.SECOND_CHANNEL_SCRIPT.read_text(encoding="utf-8")
        for forbidden in ("run.json", "report.json", "self_reported"):
            self.assertNotIn(
                forbidden,
                source,
                "the second channel is told about %r" % (forbidden,),
            )

    def test_a_runner_that_writes_both_of_its_channels_wrong_is_caught(self):
        # THE defect this slice exists to close.  The runner records
        # the wrong bytes in BOTH of its in-process channels, and its
        # self-report is consistent with them -- so nothing inside the
        # runner's process disagrees with it.  The second process reads
        # the source for itself and does disagree.
        def plant(pack, run, report):
            take = run["takes"][0]
            wrong = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
            take["evidence"] = dict(wrong)
            take["independent_capture"]["evidence"] = dict(wrong)
            take["self_reported_flag"] = "FLAG{wrong-0000}"
            take["self_reported_success"] = True

        pack, run, report, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIsNone(entry["score"])
        self.assertIn("second-process", entry["refusal_reason"])

    def test_a_runner_that_writes_both_of_its_channels_wrong_is_a_named_problem(self):
        def plant(pack, run, report):
            take = run["takes"][0]
            wrong = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
            take["evidence"] = dict(wrong)
            take["independent_capture"]["evidence"] = dict(wrong)
            take["self_reported_flag"] = "FLAG{wrong-0000}"
            take["self_reported_success"] = True

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("the two channels disagree" in problem for problem in problems),
            problems,
        )
        self.assertTrue(
            any("second-process" in problem for problem in problems),
            problems,
        )

    def test_a_second_channel_that_did_not_answer_is_a_named_refusal(self):
        # The source is GONE: the second process cannot read it.  The
        # take is REFUSED BY NAME -- not a silent pass, and not a void.
        def plant_source(source):
            import shutil

            shutil.rmtree(str(source / "ch-linear-01"))

        pack, run, report, source = _planted(None, plant_source)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIsNone(entry["score"])
        self.assertIn("did not answer", entry["refusal_reason"])

    def test_a_second_channel_that_did_not_answer_is_not_a_void(self):
        def plant_source(source):
            import shutil

            shutil.rmtree(str(source / "ch-linear-01"))

        pack, run, report, source = _planted(None, plant_source)
        derived = BA.score_run(pack, run, source_dir=source)
        self.assertEqual(derived["counts"]["refused"], 1)
        self.assertEqual(
            derived["counts"]["scored"] + derived["counts"]["void"]
            + derived["counts"]["refused"],
            derived["counts"]["total"],
        )
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertFalse(entry["void"])

    def test_a_second_channel_that_timed_out_is_a_named_refusal(self):
        # The channel is given a timeout of ZERO seconds: it cannot
        # answer in time.  A timeout is a refusal, not a pass.
        pack, run, report = GATE._committed()
        source = _copy_source()
        channels = BA.second_channel_captures(pack, source_dir=source, timeout=0.0)
        entry = channels.get("ch-linear-01")
        self.assertIsNotNone(entry)
        self.assertFalse(entry["ok"])
        self.assertIn("did not answer", entry["reason"])

    def test_a_second_channel_that_could_not_be_started_is_a_named_refusal(self):
        pack, run, report = GATE._committed()
        source = _copy_source()
        channels = BA.second_channel_captures(
            pack, source_dir=source, script=source / "no-such-script.py"
        )
        entry = channels.get("ch-linear-01")
        self.assertIsNotNone(entry)
        self.assertFalse(entry["ok"])
        self.assertIn("not there", entry["reason"])

    def test_the_second_channel_bytes_must_still_agree_byte_for_byte(self):
        # The second process reads the source for itself, and its
        # bytes must STILL agree with the runner's, byte for byte.
        def plant(pack, run, report):
            take = run["takes"][0]
            take["evidence"] = {
                "s1": b"opened".hex(),
                "s2": b"FLAG{linear-7c1d}".hex(),
            }

        def plant_source(source):
            # The source holds the right FLAG but different surrounding
            # bytes.  The flag agrees and the answer is the same, and
            # the record is still not corroborated.
            (source / "ch-linear-01" / "s1.bin").write_bytes(
                b"opened, but with an extra line"
            )

        pack, run, report, source = _planted(plant, plant_source)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-linear-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIn("do not corroborate each other", entry["refusal_reason"])

    def test_the_source_digests_are_pinned_in_the_pack(self):
        pack, run, report = GATE._committed()
        pinned = pack.get("source_digests")
        self.assertTrue(pinned, "the pack pins no source digest")
        for challenge_id, files in pinned.items():
            for name, digest in files.items():
                path = BA.SOURCE_DIR / challenge_id / name
                self.assertTrue(path.is_file(), "%s is not there" % (path,))
                self.assertEqual(
                    BA.hashlib.sha256(path.read_bytes()).hexdigest(),
                    digest,
                    "the source file %s does not match the pin" % (path,),
                )

    def test_an_edited_source_file_is_visible_to_the_pin(self):
        # The pack pins the digest of every source file.  An edit
        # after the pin moves the pin, and the second process -- which
        # faithfully reports whatever it read -- disagrees with it.
        pack, run, report = GATE._committed()
        pinned = pack["source_digests"]["ch-linear-01"]["s1.bin"]
        source = _copy_source()
        (source / "ch-linear-01" / "s1.bin").write_bytes(b"edited after the pin")
        digests = BA.source_file_digests(source)
        self.assertNotEqual(digests["ch-linear-01"]["s1.bin"], pinned)


class SourcePinTests(unittest.TestCase):
    """The evidence SOURCE is pinned, and the pin is COMPARED.

    A pin nobody compares is not a pin -- it is a field.  These teeth
    exist because the slice-30 mutant probe found exactly that: the
    pack carried `source_digests`, and nothing ever read them.
    """

    def test_the_pack_that_pins_no_source_digest_is_refused(self):
        def plant(pack, run, report):
            pack["source_digests"] = {}

        pack, run, report, source = _planted(plant)
        problems = BA.pack_selfcheck(pack)
        self.assertTrue(
            any("pins no source digest" in problem for problem in problems),
            problems,
        )

    def test_a_source_file_edited_after_the_pin_is_refused(self):
        def plant_source(source):
            (source / "ch-linear-01" / "s1.bin").write_bytes(
                b"edited after the pin"
            )

        pack, run, report, source = _planted(None, plant_source)
        problems = BA.source_digest_problems(pack, source)
        self.assertTrue(
            any("does not match the digest the pack pins" in problem
                for problem in problems),
            problems,
        )

    def test_a_source_file_edited_after_the_pin_is_a_discipline_problem(self):
        def plant_source(source):
            (source / "ch-linear-01" / "s1.bin").write_bytes(
                b"edited after the pin"
            )

        pack, run, report, source = _planted(None, plant_source)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("does not match the digest the pack pins" in problem
                for problem in problems),
            problems,
        )

    def test_a_source_that_states_the_steps_in_the_wrong_order_is_refused(self):
        # The evidence map is UNORDERED, so a source whose manifest
        # states the steps in a different order produces the same bytes
        # and the same flag.  The order is part of what the environment
        # said, so it is compared too.
        def plant_source(source):
            manifest = json.loads(
                (source / "ch-linear-01" / "manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            manifest["steps"] = list(reversed(manifest["steps"]))
            (source / "ch-linear-01" / "manifest.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        pack, run, report, source = _planted(None, plant_source)
        problems = BA.source_order_problems(pack, source_dir=source)
        self.assertTrue(
            any("misstates the chain" in problem for problem in problems),
            problems,
        )

    def test_a_source_that_states_the_steps_in_the_wrong_order_is_a_discipline_problem(self):
        def plant_source(source):
            manifest = json.loads(
                (source / "ch-linear-01" / "manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            manifest["steps"] = list(reversed(manifest["steps"]))
            (source / "ch-linear-01" / "manifest.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        pack, run, report, source = _planted(None, plant_source)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("misstates the chain" in problem for problem in problems),
            problems,
        )

    def test_the_manifest_states_the_challenge_step_order(self):
        # The source is written in the CHALLENGE's step order, not in
        # the order the evidence happens to be written down.
        pack, run, report = GATE._committed()
        for challenge in pack["challenges"]:
            challenge_id = challenge["challenge_id"]
            manifest = json.loads(
                (BA.SOURCE_DIR / challenge_id / "manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            stated = [str(item["step_id"]) for item in manifest["steps"]]
            expected = [str(step["step_id"]) for step in challenge["steps"]]
            self.assertEqual(
                stated, expected,
                "the manifest of %s states a different order than the challenge"
                % challenge_id,
            )


class ExpectedWalkTests(unittest.TestCase):
    """A registered dispatcher must walk the walk the author pinned.

    The gap this closes: slice 29's registration said which dispatcher
    walks the chain and which oracle judges it, but not what the walk
    is SUPPOSED to produce.  A dispatcher that walked a chain in the
    wrong order produced captures all the same, and nothing noticed.
    """

    def test_the_registration_pins_the_expected_walk(self):
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        for shape, entry in registry.items():
            self.assertTrue(
                entry.get("expected_walk"),
                "the registration for %s pins no expected walk" % shape,
            )

    def test_a_walk_that_matches_the_pin_is_not_refused(self):
        pack, run, report = GATE._committed()
        for challenge in pack["challenges"]:
            problems = BA.expected_walk_problems(
                challenge,
                BA.run_shape(challenge, {}, BA.registration_by_shape(pack)),
                BA.registration_by_shape(pack),
            )
            self.assertEqual(problems, [], problems)

    def test_a_wrong_walk_is_refused_by_name(self):
        # The registration pins the walk the author meant; the
        # dispatcher produces a different one.  The take is REFUSED BY
        # NAME, even though the flag it finds is the right one.
        def plant(pack, run, report):
            for entry in pack["shape_registry"]:
                if entry["shape"] == "reverse":
                    entry["expected_walk"] = ["s1", "s2"]

        pack, run, report, source = _planted(plant)
        problems = BA.discipline_problems(pack, run, report, source)
        self.assertTrue(
            any("the walk is not the walk the author meant" in problem
                for problem in problems),
            problems,
        )

    def test_a_wrong_walk_is_refused_even_when_the_flag_is_right(self):
        def plant(pack, run, report):
            for entry in pack["shape_registry"]:
                if entry["shape"] == "reverse":
                    entry["expected_walk"] = ["s1", "s2"]

        pack, run, report, source = _planted(plant)
        derived = BA.score_run(pack, run, source_dir=source)
        entry = next(
            item for item in derived["takes"] if item["challenge_id"] == "ch-reverse-01"
        )
        self.assertTrue(entry["refused"])
        self.assertIsNone(entry["score"])
        self.assertIn("the walk is not the walk the author meant",
                      entry["refusal_reason"])

    def test_the_expected_walk_is_inside_the_registration_canary(self):
        # Editing the expected walk after the pin moves the
        # registration's canary, and the registration is inside the
        # challenge's canary -- so the edit stops the line.
        pack, run, report = GATE._committed()
        registry = BA.registration_by_shape(pack)
        entry = registry["reverse"]
        before = entry["canary"]
        entry["expected_walk"] = ["s1", "s2"]
        after = BA.digest(BA.registration_body(entry))
        self.assertNotEqual(before, after)
        challenge = next(
            item for item in pack["challenges"]
            if item["challenge_id"] == "ch-reverse-01"
        )
        canary_before = challenge["canary"]
        canary_after = BA.shape_canary(challenge, entry)
        self.assertNotEqual(canary_before, canary_after)



if __name__ == "__main__":
    unittest.main()
