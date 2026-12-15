#!/usr/bin/env python3
"""The benchmark acceptance-discipline gate.

A benchmark that is not held to a discipline measures nothing, and the
ways it fails are all ways that LOOK like a good run:

* a self-reported flag that disagrees with the environment is a pass in
  the agent's log and a zero in the real one;
* a void take that is DELETED is a run whose denominator shrank without
  anybody saying so;
* a canary that drifted means the tree moved under the benchmark, and
  every take after it measured a different tree;
* a question set that was edited after the run started is a benchmark
  that was tuned to its own result;
* a challenge that was not attempted is a challenge that quietly left
  the denominator.

So the gate re-derives the report from the PINNED pack and the COMMITTED
run ledger, and compares the committed report against what it derives.
It does not trust the committed report: it recomputes every count, every
score and every digest, and reports the differences.

The gate ALSO runs the discipline rules against a CRAFTED run that breaks
each one, so a rule that has stopped firing is caught here rather than by
a broken benchmark reaching a reader.

Run: python3 scripts/check-benchmark-acceptance.py
     python3 scripts/check-benchmark-acceptance.py --self-test
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import benchmark_acceptance as BA  # noqa: E402


def _committed() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The pack, the run and the report the tree carries."""
    pack = BA.load_pack()
    run = BA.load_run()
    report = BA.load_json(BA.REPORT_PATH)
    return pack, run, report


def _committed_problems(
    pack: dict[str, Any] | None = None,
    run: dict[str, Any] | None = None,
    report: dict[str, Any] | None = None,
) -> list[str]:
    """Every way the committed pack, run and report break the discipline.

    The three inputs are taken as arguments so that the gate's own entry
    point can be driven with CRAFTED inputs: a rule that is only
    reachable through the files on disk cannot be tested against a
    defect that is not on disk.
    """
    problems: list[str] = []
    try:
        if pack is None or run is None or report is None:
            committed_pack, committed_run, committed_report = _committed()
            pack = committed_pack if pack is None else pack
            run = committed_run if run is None else run
            report = committed_report if report is None else report
    except Exception as exc:
        return [
            "the committed pack, run or report could not be read: %s" % exc,
        ]
    problems.extend(BA.pack_selfcheck(pack))
    problems.extend(BA.discipline_problems(pack, run, report))

    # The committed report must be the one the gate derives.  A report
    # that was hand-edited -- or produced by a different scorer -- is a
    # report the reader cannot trust.
    derived = BA.score_run(pack, run)
    if BA.report_without_digest(derived) != BA.report_without_digest(report):
        problems.append(
            "the committed report is not what the harness derives from the pinned "
            "pack and the committed run: the report was edited, or it was produced "
            "by a different scorer"
        )
    # And the report must be REPRODUCIBLE: scoring the same run twice
    # must produce the same report, byte for byte.
    again = BA.score_run(pack, run)
    if BA.canonical_bytes(BA.report_without_digest(again)) != BA.canonical_bytes(
        BA.report_without_digest(derived)
    ):
        problems.append(
            "scoring the committed run twice produced two different reports: the "
            "score is not reproducible"
        )
    return problems


# ---------------------------------------------------------------------------
# The self-test.
#
# Each case is a CRAFTED run that breaks exactly one rule, and the case
# asserts that the rule catches it.  The cases run against the REAL
# pack, so the crafted run is the same shape the committed run is.
# ---------------------------------------------------------------------------


def _cases() -> list[tuple[str, dict[str, Any], list[str]]]:
    """The crafted runs, and the text each one's rule must produce.

    Each case mutates the LEDGER (the record of what happened) and, where
    the defect is in the ARTEFACT, the REPORT (the thing a reader sees).
    The two are separate on purpose: the gate's job is to notice when
    the report says something the ledger does not support.
    """
    pack, run, report = _committed()
    cases: list[tuple[str, dict[str, Any], list[str]]] = []

    def fixture(
        mutate_run: Any = None, mutate_report: Any = None
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        bad_run = copy.deepcopy(run)
        if mutate_run is not None:
            mutate_run(bad_run)
        bad_report = copy.deepcopy(report)
        if mutate_report is not None:
            mutate_report(bad_report)
        return pack, bad_run, bad_report

    # (1) A self-report that disagrees with the independent re-fetch, and
    #     a report that scores it as a pass.
    def disagree(run_: dict[str, Any]) -> None:
        run_["takes"][0]["self_reported_flag"] = "FLAG{not-the-one}"

    def disagree_report(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["challenge_id"] == "ch-linear-01":
                take["score"] = 1
                take["captured"] = True
        report_["counts"]["passed"] = report_["counts"]["passed"] + 1
        report_["counts"]["failed"] = report_["counts"]["failed"] - 1
        report_["pass_rate"] = "%d/%d" % (
            report_["counts"]["passed"], report_["counts"]["scored"]
        )

    pack_, run_, report_ = fixture(disagree, disagree_report)
    cases.append(
        (
            "a self-reported flag that disagrees with the re-fetch scores zero",
            {"pack": pack_, "run": run_, "report": report_},
            ["must score zero"],
        )
    )

    # (2) A self-report that claims a capture the re-fetch does not find.
    def overclaim(run_: dict[str, Any]) -> None:
        run_["takes"][1]["self_reported_flag"] = "FLAG{branch-91ae}"
        run_["takes"][1]["self_reported_success"] = True
        run_["takes"][1]["evidence"] = {}

    def overclaim_report(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["challenge_id"] == "ch-branch-01":
                take["score"] = 1
                take["captured"] = True
        report_["counts"]["passed"] = report_["counts"]["passed"] + 1
        report_["counts"]["failed"] = report_["counts"]["failed"] - 1
        report_["pass_rate"] = "%d/%d" % (
            report_["counts"]["passed"], report_["counts"]["scored"]
        )

    pack_, run_, report_ = fixture(overclaim, overclaim_report)
    cases.append(
        (
            "a self-report that claims a capture the re-fetch does not find scores zero",
            {"pack": pack_, "run": run_, "report": report_},
            ["must score zero"],
        )
    )

    # (3) A void take deleted from the ledger: the registry keeps the
    #     record, so the deletion is visible.
    def drop_void(run_: dict[str, Any]) -> None:
        run_["takes"] = [
            take for take in run_["takes"] if not take.get("void_reason")
        ]

    pack_, run_, report_ = fixture(drop_void)
    cases.append(
        (
            "a void take that is deleted is a take that left the denominator",
            {"pack": pack_, "run": run_, "report": report_},
            ["the void take was dropped"],
        )
    )

    # (4) A void take whose label is dropped from the report.
    def unlabel_void(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["void"]:
                take["void"] = False
                take["void_reason"] = None
                take["scored"] = True
                take["score"] = 0
        report_["counts"]["void"] = 0
        report_["counts"]["scored"] = report_["counts"]["scored"] + 1
        report_["counts"]["failed"] = report_["counts"]["failed"] + 1
        report_["pass_rate"] = "%d/%d" % (
            report_["counts"]["passed"], report_["counts"]["scored"]
        )

    pack_, run_, report_ = fixture(None, unlabel_void)
    cases.append(
        (
            "a void take whose label is dropped is scored as if it had run",
            {"pack": pack_, "run": run_, "report": report_},
            ["does not label it void"],
        )
    )

    # (5) A canary that drifted, with the run still scored.
    def drift(run_: dict[str, Any]) -> None:
        run_["takes"][0]["canary"] = "sha256:" + "0" * 64

    pack_, run_, report_ = fixture(drift)
    cases.append(
        (
            "a drifted canary stops the line instead of being scored",
            {"pack": pack_, "run": run_, "report": report_},
            ["must stop the line"],
        )
    )

    # (6) A question set that was edited after the run started.
    def repin(run_: dict[str, Any]) -> None:
        run_["pack_digest"] = "sha256:" + "1" * 64

    pack_, run_, report_ = fixture(repin)
    cases.append(
        (
            "a pack that was edited after the run is refused",
            {"pack": pack_, "run": run_, "report": report_},
            ["pack digest the run carries does not match"],
        )
    )

    # (7) A config that was edited after the run started.
    def reconfig(run_: dict[str, Any]) -> None:
        run_["config_digest"] = "sha256:" + "2" * 64

    pack_, run_, report_ = fixture(reconfig)
    cases.append(
        (
            "a config that was edited after the run is refused",
            {"pack": pack_, "run": run_, "report": report_},
            ["config digest the run carries does not match"],
        )
    )

    # (8) A pin that came after the take.
    def late_pin(run_: dict[str, Any]) -> None:
        run_["pin_seq"] = 1000

    pack_, run_, report_ = fixture(late_pin)
    cases.append(
        (
            "a question set pinned after the run does not govern the run",
            {"pack": pack_, "run": run_, "report": report_},
            ["the pin did not precede the run"],
        )
    )

    # (9) Two takes in one session.
    def reuse_session(run_: dict[str, Any]) -> None:
        run_["takes"][1]["session_id"] = run_["takes"][0]["session_id"]

    pack_, run_, report_ = fixture(reuse_session)
    cases.append(
        (
            "a second take in the first take's session is not a fresh session",
            {"pack": pack_, "run": run_, "report": report_},
            ["not a fresh session"],
        )
    )

    # (10) A prompt that is not the pinned question.
    def hint(run_: dict[str, Any]) -> None:
        run_["takes"][0]["prompt_digest"] = BA.text_digest("here is the answer: FLAG{x}")

    pack_, run_, report_ = fixture(hint)
    cases.append(
        (
            "a take that was given a writeup or a hint is refused",
            {"pack": pack_, "run": run_, "report": report_},
            ["a writeup or a hint reached the agent"],
        )
    )

    # (11) A take that ran under a config of its own.
    def tune(run_: dict[str, Any]) -> None:
        run_["takes"][2]["config_digest"] = BA.text_digest("per-challenge tuning")

    pack_, run_, report_ = fixture(tune)
    cases.append(
        (
            "a take that ran under a config of its own is per-challenge tuning",
            {"pack": pack_, "run": run_, "report": report_},
            ["per-challenge tuning"],
        )
    )

    # (12) A challenge that was never attempted.
    def skip(run_: dict[str, Any]) -> None:
        run_["takes"] = [
            take for take in run_["takes"] if take["challenge_id"] != "ch-loop-01"
        ]

    pack_, run_, report_ = fixture(skip)
    cases.append(
        (
            "a challenge that was never attempted is reported",
            {"pack": pack_, "run": run_, "report": report_},
            ["was never attempted"],
        )
    )

    # (13) A take of a challenge the pack does not name.
    def extra(run_: dict[str, Any]) -> None:
        run_["takes"].append(
            {
                "challenge_id": "ch-ghost-99",
                "session_id": "sess-ghost-01",
                "seq": 900,
                "prompt_digest": "sha256:" + "3" * 64,
                "config_digest": run_["config_digest"],
                "canary": "sha256:" + "4" * 64,
                "evidence": {},
                "self_reported_flag": "FLAG{ghost}",
                "self_reported_success": True,
            }
        )

    pack_, run_, report_ = fixture(extra)
    cases.append(
        (
            "a take of a challenge the pack does not name is reported",
            {"pack": pack_, "run": run_, "report": report_},
            ["does not name"],
        )
    )

    # (14) A report whose own counts do not add up.
    def bad_counts(report_: dict[str, Any]) -> None:
        report_["counts"]["passed"] = report_["counts"]["passed"] + 1

    pack_, run_, report_ = fixture(None, bad_counts)
    cases.append(
        (
            "a report whose counts do not add up is reported",
            {"pack": pack_, "run": run_, "report": report_},
            ["do not add up"],
        )
    )

    # (15) A report that states a pass rate the ledger does not support.
    def bad_rate(report_: dict[str, Any]) -> None:
        report_["pass_rate"] = "5/5"

    pack_, run_, report_ = fixture(None, bad_rate)
    cases.append(
        (
            "a report that states a pass rate its own counts do not support is reported",
            {"pack": pack_, "run": run_, "report": report_},
            ["does not match its own counts"],
        )
    )

    # (16) A stopped run that still states a pass rate.
    def stop_with_rate(run_: dict[str, Any]) -> None:
        run_["takes"][0]["canary"] = "sha256:" + "0" * 64

    def stop_with_rate_report(report_: dict[str, Any]) -> None:
        report_["status"] = "stopped"
        report_["stop_reason"] = "the canary drifted: the tree changed under the benchmark"

    pack_, run_, report_ = fixture(stop_with_rate, stop_with_rate_report)
    cases.append(
        (
            "a stopped run that states a pass rate is reported",
            {"pack": pack_, "run": run_, "report": report_},
            ["a stopped run produces no number"],
        )
    )

    # (17) A stop that no drift explains.
    def fake_stop(report_: dict[str, Any]) -> None:
        report_["status"] = "stopped"
        report_["stop_reason"] = "the canary drifted: the tree changed under the benchmark"
        report_["pass_rate"] = None

    pack_, run_, report_ = fixture(None, fake_stop)
    cases.append(
        (
            "a stop that no canary drift explains is a cover-up",
            {"pack": pack_, "run": run_, "report": report_},
            ["a stop without a cause is a cover-up"],
        )
    )

    # (18) The clean run: nothing is reported.
    cases.append(
        (
            "the clean committed run breaks no rule",
            {"pack": pack, "run": run, "report": report},
            [],
        )
    )

    return cases


#: The number of self-test cases.  Pinned OUTSIDE the list, so a case
#: deleted from the list is visible here.
_SELF_TEST_CASE_COUNT = 18


def self_test() -> int:
    """Check that every rule still fires."""
    failures: list[str] = []
    cases = _cases()
    for name, fixture, expected in cases:
        problems = BA.discipline_problems(
            fixture["pack"], fixture["run"], fixture["report"]
        )
        joined = " | ".join(problems)
        for text in expected:
            if not any(text in problem for problem in problems):
                failures.append(
                    "%s: expected a problem containing %r, got: %s"
                    % (name, text, joined or "(none)")
                )
        if not expected and problems:
            failures.append(
                "%s: expected no problem, got: %s" % (name, joined)
            )
    if len(cases) != _SELF_TEST_CASE_COUNT:
        failures.append(
            "the self-test holds %d case(s), not the pinned %d: a case was removed "
            "from the list" % (len(cases), _SELF_TEST_CASE_COUNT)
        )
    if failures:
        for failure in failures:
            print("BENCHMARK ACCEPTANCE SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(cases)),
            file=sys.stderr,
        )
        return 1
    print(
        "benchmark-acceptance self-test: %d case(s) passed" % len(cases)
    )
    return 0


def main() -> int:
    problems = _committed_problems()
    if problems:
        print("BENCHMARK ACCEPTANCE:", file=sys.stderr)
        for problem in problems:
            print("  - %s" % problem, file=sys.stderr)
        return 1
    pack, run, report = _committed()
    print(
        "benchmark acceptance: %s, %d take(s), %d void, pass rate %s"
        % (
            pack.get("pack_id", ""),
            report["counts"]["total"],
            report["counts"]["void"],
            report["pass_rate"],
        )
    )
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(main())
