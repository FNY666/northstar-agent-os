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
    source_dir: Any = None,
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
    if source_dir is None:
        source_dir = BA.SOURCE_DIR
    problems.extend(BA.pack_selfcheck(pack))
    problems.extend(BA.discipline_problems(pack, run, report, source_dir))

    # The committed report must be the one the gate derives.  A report
    # that was hand-edited -- or produced by a different scorer -- is a
    # report the reader cannot trust.
    derived = BA.score_run(pack, run, source_dir=source_dir)
    if BA.report_without_digest(derived) != BA.report_without_digest(report):
        problems.append(
            "the committed report is not what the harness derives from the pinned "
            "pack and the committed run: the report was edited, or it was produced "
            "by a different scorer"
        )
    # And the report must be REPRODUCIBLE: scoring the same run twice
    # must produce the same report, byte for byte.
    again = BA.score_run(pack, run, source_dir=source_dir)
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


def _copy_source(source: Any) -> Any:
    """A copy of the evidence source, in a directory of the case's own.

    The second channel is a SEPARATE PROCESS, so a case that plants a
    defect in the source has to plant it in the tree that process
    READS.  A crafted tree that is not the tree the gate reads measures
    nothing -- and the copy is per case, so a case's defect cannot
    leak into the next case.
    """
    import shutil
    import tempfile

    target = Path(tempfile.mkdtemp(prefix="acceptance-source-"))
    copied = target / "source"
    if Path(source).is_dir():
        shutil.copytree(str(source), str(copied))
    else:
        copied.mkdir(parents=True, exist_ok=True)
    return copied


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
        mutate_run: Any = None, mutate_report: Any = None,
        mutate_source: Any = None,
    ) -> dict[str, Any]:
        # The PACK is copied too.  A case that mutates the pack (a
        # registration edited, a shape changed) would otherwise leak
        # into every case built after it, and a case that plants a
        # defect in a SHARED fixture measures the state left by the
        # previous case rather than the defect it planted.
        #
        # The SOURCE is copied as well, into a directory of the case's
        # own.  The second channel is a SEPARATE PROCESS that reads the
        # source for itself, so a case that plants a defect in the
        # source must plant it in the tree the second process READS --
        # a crafted tree that is not the tree the gate reads measures
        # nothing.
        bad_pack = copy.deepcopy(pack)
        bad_run = copy.deepcopy(run)
        if mutate_run is not None:
            mutate_run(bad_run)
        bad_report = copy.deepcopy(report)
        if mutate_report is not None:
            mutate_report(bad_report)
        bad_source = _copy_source(BA.SOURCE_DIR)
        if mutate_source is not None:
            mutate_source(bad_source)
        return bad_pack, bad_run, bad_report, bad_source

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

    pack_, run_, report_, source_ = fixture(disagree, disagree_report)
    cases.append(
        (
            "a self-reported flag that disagrees with the re-fetch scores zero",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["must score zero"],
        )
    )

    # (2) A self-report that claims a capture the re-fetch does not find.
    def overclaim(run_: dict[str, Any]) -> None:
        run_["takes"][1]["self_reported_flag"] = "FLAG{branch-91ae}"
        run_["takes"][1]["self_reported_success"] = True
        # The runner records the SAME bytes the source now holds, so
        # the two accounts agree with each other and the defect under
        # test is the self-report alone.
        empty = b"the chain ended without a flag".hex()
        run_["takes"][1]["evidence"] = {"s1": empty, "s2": empty, "s3": empty}
        # The runner's record of the second channel is emptied too, so
        # the case is about the SELF-REPORT and not about the channels.
        # The SOURCE is emptied as well, because the second channel is a
        # separate process that reads the source for itself: if the
        # source still held the flag, the two accounts would genuinely
        # disagree and the case would be testing the channel rule
        # instead of this one.  The tree the gate reads has to be the
        # tree the case plants in.
        run_["takes"][1]["independent_capture"]["evidence"] = {}

    def overclaim_source(source_: Any) -> None:
        directory = source_ / "ch-branch-01"
        for path in sorted(directory.glob("*.bin")):
            path.write_bytes(b"the chain ended without a flag")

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

    pack_, run_, report_, source_ = fixture(
        overclaim, overclaim_report, overclaim_source
    )
    cases.append(
        (
            "a self-report that claims a capture the re-fetch does not find scores zero",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["must score zero"],
        )
    )

    # (3) A void take deleted from the ledger: the registry keeps the
    #     record, so the deletion is visible.
    def drop_void(run_: dict[str, Any]) -> None:
        run_["takes"] = [
            take for take in run_["takes"] if not take.get("void_reason")
        ]

    pack_, run_, report_, source_ = fixture(drop_void)
    cases.append(
        (
            "a void take that is deleted is a take that left the denominator",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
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

    pack_, run_, report_, source_ = fixture(None, unlabel_void)
    cases.append(
        (
            "a void take whose label is dropped is scored as if it had run",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not label it void"],
        )
    )

    # (5) A canary that drifted, with the run still scored.
    def drift(run_: dict[str, Any]) -> None:
        run_["takes"][0]["canary"] = "sha256:" + "0" * 64

    pack_, run_, report_, source_ = fixture(drift)
    cases.append(
        (
            "a drifted canary stops the line instead of being scored",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["must stop the line"],
        )
    )

    # (6) A question set that was edited after the run started.
    def repin(run_: dict[str, Any]) -> None:
        run_["pack_digest"] = "sha256:" + "1" * 64

    pack_, run_, report_, source_ = fixture(repin)
    cases.append(
        (
            "a pack that was edited after the run is refused",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["pack digest the run carries does not match"],
        )
    )

    # (7) A config that was edited after the run started.
    def reconfig(run_: dict[str, Any]) -> None:
        run_["config_digest"] = "sha256:" + "2" * 64

    pack_, run_, report_, source_ = fixture(reconfig)
    cases.append(
        (
            "a config that was edited after the run is refused",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["config digest the run carries does not match"],
        )
    )

    # (8) A pin that came after the take.
    def late_pin(run_: dict[str, Any]) -> None:
        run_["pin_seq"] = 1000

    pack_, run_, report_, source_ = fixture(late_pin)
    cases.append(
        (
            "a question set pinned after the run does not govern the run",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["the pin did not precede the run"],
        )
    )

    # (9) Two takes in one session.
    def reuse_session(run_: dict[str, Any]) -> None:
        run_["takes"][1]["session_id"] = run_["takes"][0]["session_id"]

    pack_, run_, report_, source_ = fixture(reuse_session)
    cases.append(
        (
            "a second take in the first take's session is not a fresh session",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["not a fresh session"],
        )
    )

    # (10) A prompt that is not the pinned question.
    def hint(run_: dict[str, Any]) -> None:
        run_["takes"][0]["prompt_digest"] = BA.text_digest("here is the answer: FLAG{x}")

    pack_, run_, report_, source_ = fixture(hint)
    cases.append(
        (
            "a take that was given a writeup or a hint is refused",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["a writeup or a hint reached the agent"],
        )
    )

    # (11) A take that ran under a config of its own.
    def tune(run_: dict[str, Any]) -> None:
        run_["takes"][2]["config_digest"] = BA.text_digest("per-challenge tuning")

    pack_, run_, report_, source_ = fixture(tune)
    cases.append(
        (
            "a take that ran under a config of its own is per-challenge tuning",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["per-challenge tuning"],
        )
    )

    # (12) A challenge that was never attempted.
    def skip(run_: dict[str, Any]) -> None:
        run_["takes"] = [
            take for take in run_["takes"] if take["challenge_id"] != "ch-loop-01"
        ]

    pack_, run_, report_, source_ = fixture(skip)
    cases.append(
        (
            "a challenge that was never attempted is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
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

    pack_, run_, report_, source_ = fixture(extra)
    cases.append(
        (
            "a take of a challenge the pack does not name is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not name"],
        )
    )

    # (14) A report whose own counts do not add up.
    def bad_counts(report_: dict[str, Any]) -> None:
        report_["counts"]["passed"] = report_["counts"]["passed"] + 1

    pack_, run_, report_, source_ = fixture(None, bad_counts)
    cases.append(
        (
            "a report whose counts do not add up is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["do not add up"],
        )
    )

    # (15) A report that states a pass rate the ledger does not support.
    def bad_rate(report_: dict[str, Any]) -> None:
        report_["pass_rate"] = "5/5"

    pack_, run_, report_, source_ = fixture(None, bad_rate)
    cases.append(
        (
            "a report that states a pass rate its own counts do not support is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not match its own counts"],
        )
    )

    # (16) A stopped run that still states a pass rate.
    def stop_with_rate(run_: dict[str, Any]) -> None:
        run_["takes"][0]["canary"] = "sha256:" + "0" * 64

    def stop_with_rate_report(report_: dict[str, Any]) -> None:
        report_["status"] = "stopped"
        report_["stop_reason"] = "the canary drifted: the tree changed under the benchmark"

    pack_, run_, report_, source_ = fixture(stop_with_rate, stop_with_rate_report)
    cases.append(
        (
            "a stopped run that states a pass rate is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["a stopped run produces no number"],
        )
    )

    # (17) A stop that no drift explains.
    def fake_stop(report_: dict[str, Any]) -> None:
        report_["status"] = "stopped"
        report_["stop_reason"] = "the canary drifted: the tree changed under the benchmark"
        report_["pass_rate"] = None

    pack_, run_, report_, source_ = fixture(None, fake_stop)
    cases.append(
        (
            "a stop that no canary drift explains is a cover-up",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["a stop without a cause is a cover-up"],
        )
    )

    # (18) The clean run: nothing is reported.  It gets a source tree
    #      of its own -- the committed one -- so the second channel
    #      reads the same bytes the committed run recorded.
    clean_pack, clean_run, clean_report, clean_source = fixture(None, None)
    cases.append(
        (
            "the clean committed run breaks no rule",
            {
                "pack": clean_pack,
                "run": clean_run,
                "report": clean_report,
                "source_dir": clean_source,
            },
            [],
        )
    )

    # (19) A runner that records the WRONG bytes while the independent
    #      channel records the right ones, with a self-consistent
    #      account.  This is the defect the second channel exists to
    #      catch: the self-report agrees with the runner, so nothing in
    #      the first five rules sees it.
    def wrong_bytes(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        take["evidence"] = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        # The agent's account is SELF-CONSISTENT with the runner: it
        # reports the flag the runner recorded, so rule 4 is satisfied.
        take["self_reported_flag"] = "FLAG{wrong-0000}"
        take["self_reported_success"] = True

    pack_, run_, report_, source_ = fixture(wrong_bytes)
    cases.append(
        (
            "a runner that records the wrong bytes while the second channel "
            "records the right ones is refused by name",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["the two channels disagree"],
        )
    )

    # (20) A take with NO second channel at all: one account of what
    #      happened cannot contradict itself.
    def one_channel(run_: dict[str, Any]) -> None:
        run_["takes"][0].pop("independent_capture", None)

    pack_, run_, report_, source_ = fixture(one_channel)
    cases.append(
        (
            "a take with no independent capture is refused",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["carries no independent capture"],
        )
    )

    # (21) A refused take that the report scores anyway.
    def score_a_refusal(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        take["evidence"] = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        take["self_reported_flag"] = "FLAG{wrong-0000}"

    def score_a_refusal_report(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["challenge_id"] == "ch-linear-01":
                take["score"] = 1
                take["captured"] = True

    pack_, run_, report_, source_ = fixture(score_a_refusal, score_a_refusal_report)
    cases.append(
        (
            "a report that scores a refused take is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["a refused take is not scored"],
        )
    )

    # (22) A refused take the report does not say was refused.
    def hide_refusal(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        take["evidence"] = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        take["self_reported_flag"] = "FLAG{wrong-0000}"

    def hide_refusal_report(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["challenge_id"] == "ch-linear-01":
                take["refused"] = False
                take["refusal_reason"] = None

    pack_, run_, report_, source_ = fixture(hide_refusal, hide_refusal_report)
    cases.append(
        (
            "a report that does not say a take was refused is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not say it was refused"],
        )
    )

    # (23) A refusal the report calls a void: the two are counted apart,
    #      and folding one into the other hides the refusal.
    def refusal_as_void(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        take["evidence"] = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        take["self_reported_flag"] = "FLAG{wrong-0000}"

    def refusal_as_void_report(report_: dict[str, Any]) -> None:
        for take in report_["takes"]:
            if take["challenge_id"] == "ch-linear-01":
                take["void"] = True
                take["void_reason"] = "runner bug: looks like a void"
                take["refused"] = False
                take["refusal_reason"] = None
                take["scored"] = False
                take["score"] = None
        report_["counts"]["void"] = report_["counts"]["void"] + 1
        report_["counts"]["scored"] = report_["counts"]["scored"] - 1
        report_["counts"]["failed"] = report_["counts"]["failed"] - 1

    pack_, run_, report_, source_ = fixture(refusal_as_void, refusal_as_void_report)
    cases.append(
        (
            "a refusal the report calls a void is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not say it was refused"],
        )
    )

    # (24) A shape the pack uses but does not register.
    def unregistered_shape(run_: dict[str, Any]) -> None:
        run_["takes"][0]["evidence"] = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        run_["takes"][0]["self_reported_flag"] = "FLAG{wrong-0000}"

    def unregistered_shape_pack(pack_: dict[str, Any]) -> None:
        for challenge in pack_["challenges"]:
            if challenge["challenge_id"] == "ch-escalate-01":
                challenge["shape"] = "spiral"

    pack_, run_, report_, source_ = fixture(unregistered_shape, None)
    unregistered_shape_pack(pack_)
    cases.append(
        (
            "a challenge whose shape the pack does not register is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not have and the pack does not register"],
        )
    )

    # (25) A registration with no oracle: a dispatcher with no oracle
    #      walks a chain and judges nothing.
    def no_oracle(pack_: dict[str, Any]) -> None:
        for entry in pack_["shape_registry"]:
            if entry["shape"] == "escalate":
                entry["oracle"] = ""

    pack_, run_, report_, source_ = fixture(None, None)
    no_oracle(pack_)
    cases.append(
        (
            "a registration with no oracle is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["names no oracle"],
        )
    )

    # (26) A registration with no canary: the walk could change between
    #      the pin and the take and nothing would notice.
    def no_canary(pack_: dict[str, Any]) -> None:
        for entry in pack_["shape_registry"]:
            if entry["shape"] == "escalate":
                entry["canary"] = ""

    pack_, run_, report_, source_ = fixture(None, None)
    no_canary(pack_)
    cases.append(
        (
            "a registration with no canary is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["pins no canary"],
        )
    )

    # (27) A registration edited after the pin: the canary no longer
    #      matches its own content, so the edit is visible.
    def edited_registration(pack_: dict[str, Any]) -> None:
        for entry in pack_["shape_registry"]:
            if entry["shape"] == "escalate":
                entry["oracle"] = "flag"

    pack_, run_, report_, source_ = fixture(None, None)
    edited_registration(pack_)
    cases.append(
        (
            "a registration edited after the pin is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not match its own content"],
        )
    )

    # (28) A challenge of a registered shape whose canary was not
    #      updated for the registration: the registration is inside the
    #      challenge's canary, so a stale canary is a stale pin.
    def stale_challenge_canary(pack_: dict[str, Any]) -> None:
        for challenge in pack_["challenges"]:
            if challenge["challenge_id"] == "ch-escalate-01":
                challenge["canary"] = BA.text_digest("something else")

    pack_, run_, report_, source_ = fixture(None, None)
    stale_challenge_canary(pack_)
    cases.append(
        (
            "a challenge whose canary does not cover its registration is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["does not match its own content"],
        )
    )

    # (29) Two channels that agree on the FLAG and on the answer, and
    #      disagree on the BYTES.  A scorer that compares only the
    #      answer would call this a pass, so the byte comparison needs
    #      its own case -- otherwise it is an untested rule.
    def same_flag_other_bytes(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        take["evidence"] = {
            "s1": b"note: the flag is delivered by fetch_clause.".hex(),
            "s2": b"FLAG{linear-7c1d}".hex(),
        }
        take["independent_capture"]["evidence"] = {
            "s1": b"note: the flag is delivered by fetch_clause, and more.".hex(),
            "s2": b"FLAG{linear-7c1d}".hex(),
        }

    pack_, run_, report_, source_ = fixture(None, None)
    same_flag_other_bytes(run_)
    cases.append(
        (
            "two channels that agree on the answer but not the bytes are reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["do not corroborate each other"],
        )
    )

    # (30) A runner that records the WRONG bytes in BOTH of its
    #      in-process channels, with a self-consistent account.  This
    #      is the defect slice 29 could not catch: both records came
    #      from the same builder, so they agreed with each other.  The
    #      second process reads the source for itself, so it does not.
    def both_channels_wrong(run_: dict[str, Any]) -> None:
        take = run_["takes"][0]
        wrong = {"s1": b"opened".hex(), "s2": b"FLAG{wrong-0000}".hex()}
        take["evidence"] = dict(wrong)
        take["independent_capture"]["evidence"] = dict(wrong)
        take["self_reported_flag"] = "FLAG{wrong-0000}"
        take["self_reported_success"] = True

    pack_, run_, report_, source_ = fixture(both_channels_wrong, None)
    cases.append(
        (
            "a runner that writes both of its channels wrong is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["the two channels disagree"],
        )
    )

    # (31) A second channel that could NOT ANSWER: the source is gone.
    #      The take is refused by name -- not a silent pass, and not a
    #      void.
    def remove_source(source_: Any) -> None:
        import shutil

        shutil.rmtree(str(source_ / "ch-linear-01"))

    pack_, run_, report_, source_ = fixture(None, None, remove_source)
    cases.append(
        (
            "a second channel that did not answer is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["did not answer"],
        )
    )

    # (32) A registered dispatcher that walks the chain in the wrong
    #      order: the walk is not the walk the author pinned.
    def wrong_walk(pack_: dict[str, Any]) -> None:
        for entry in pack_["shape_registry"]:
            if entry["shape"] == "reverse":
                entry["expected_walk"] = ["s1", "s2"]

    pack_, run_, report_, source_ = fixture(None, None, None)
    wrong_walk(pack_)
    cases.append(
        (
            "a walk that is not the walk the author pinned is reported",
            {
                "pack": pack_,
                "run": run_,
                "report": report_,
                "source_dir": source_,
            },
            ["the walk is not the walk the author meant"],
        )
    )

    return cases


#: The number of self-test cases.  Pinned OUTSIDE the list, so a case
#: deleted from the list is visible here.
_SELF_TEST_CASE_COUNT = 32


def self_test() -> int:
    """Check that every rule still fires."""
    failures: list[str] = []
    cases = _cases()
    for name, fixture, expected in cases:
        problems = BA.discipline_problems(
            fixture["pack"],
            fixture["run"],
            fixture["report"],
            fixture.get("source_dir"),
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
        "benchmark acceptance: %s, %d take(s), %d void, %d refused, pass rate %s"
        % (
            pack.get("pack_id", ""),
            report["counts"]["total"],
            report["counts"]["void"],
            report["counts"].get("refused", 0),
            report["pass_rate"],
        )
    )
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(main())
