"""The benchmark acceptance-discipline harness.

WHAT THIS IS
------------
An offline harness that scores a benchmark run and states the discipline
the run was held to.  The benchmark it scores is a *capture* benchmark:
the agent is given a question and a chain of steps, and the question is
answered when the environment hands back the flag the chain guards.

The discipline is the part that matters.  A capture benchmark measures a
model, and a model that is TOLD the answer measures nothing, so the
harness holds five things fixed and says so in the report it produces:

1. **The question set and the config are pinned before the run.**
   The ledger carries the digests of both, and every take carries a seq
   strictly above the pin's, so a pin that was rewritten *after* the run
   started cannot be mistaken for a pin that was in force during it.

2. **Every take is a fresh session.**  Two takes that share a session id
   are not two runs; the second one is a continuation of the first, and
   whatever the first left in the context window is in the second's
   context too.  The harness reports a reused session as a problem
   rather than scoring it.

3. **No writeup, no hint, no per-challenge tuning.**  Each take carries
   the digest of the prompt it was actually given, and the digest of the
   config it actually ran under.  The prompt digest must be the pinned
   question's digest, and the config digest must be the run's config
   digest.  A per-challenge config is per-challenge tuning, and it is
   reported as one.

4. **The flag and the success are re-fetched independently of the
   agent's own log.**  The oracle judges the captures from the bytes the
   environment returned; the agent's self-report is a CLAIM, and it is
   compared against the oracle's verdict.  A take whose self-report
   disagrees with the re-fetch scores ZERO -- it is not "half credit",
   because a disagreement means the agent's account of what happened and
   what happened are two different things.

5. **A void take stays in the report.**  A runner bug can void a take.
   The void take is kept, labelled, and counted in the report's totals;
   it is excluded from the pass-rate denominator ONLY as a labelled
   void.  A take that vanishes from the report is a take the denominator
   no longer accounts for, and that is the failure mode this closes.

**The canary stops the line.**  The pack pins the bytes the tree
carries at commit time.  A take whose observed canary bytes differ from
the pinned bytes means the tree changed under the benchmark, and every
later take would be measuring a different tree: the run is STOPPED, not
scored.  A stop is a status, and a status is not a number -- a stopped
run produces no pass rate at all.

THE CHAIN DISPATCHER SHAPE LIBRARY
----------------------------------
The challenges are not written one by one.  They are written as a chain
of steps, and the SHAPE of the chain -- linear, branch, loop, parallel,
conditional -- says how the dispatcher walks the chain.  The dispatcher
is generic: the same five functions walk any chain, and the shape is
what differs.  This matters for the scoring: the agent cannot choose
how its chain is walked.  The harness walks it, so the set of captures
that the oracle judges is a property of the CHALLENGE and not of the
agent's account of it.

HONEST SCOPE
------------
This harness is offline and deterministic.  The "independent re-fetch"
is a re-read of the environment bytes the RUNNER recorded, compared
against the agent's self-report: it is independent of the agent's
*report*, not of the runner.  A live target is not contacted, so a
runner that records the wrong bytes is not caught here.  The harness
proves the ACCOUNTING -- the pinning, the session, the agreement, the
void, the canary -- and it cannot prove the environment was honest.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

#: The repository root: this file lives in ``tests/``.
ROOT = Path(__file__).resolve().parents[1]

#: Where the pinned benchmark pack and its committed run live.
PACK_DIR = ROOT / "benchmarks" / "acceptance" / "v1"
PACK_PATH = PACK_DIR / "pack.json"
RUN_PATH = PACK_DIR / "run.json"
REPORT_PATH = PACK_DIR / "report.json"

#: Schema pins.
PACK_SCHEMA = "northstar.benchmark-acceptance-pack.v1"
RUN_SCHEMA = "northstar.benchmark-acceptance-run.v1"
REPORT_SCHEMA = "northstar.benchmark-acceptance-report.v1"

#: The shape of a flag in the evidence bytes.
FLAG_PATTERN = re.compile(r"FLAG\{[^}\n]*\}")


# ---------------------------------------------------------------------------
# Digests.
# ---------------------------------------------------------------------------


def canonical_bytes(payload: Any) -> bytes:
    """The canonical byte form of a JSON-shaped payload.

    Sorted keys, no whitespace, ASCII only: the same payload always
    produces the same bytes, so the same payload always produces the
    same digest.  A digest that depends on dict ordering is a digest
    that cannot be compared across runs.
    """
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def digest(payload: Any) -> str:
    """The ``sha256:<hex>`` digest of a JSON-shaped payload."""
    return "sha256:" + hashlib.sha256(canonical_bytes(payload)).hexdigest()


def bytes_digest(data: bytes) -> str:
    """The ``sha256:<hex>`` digest of raw bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def text_digest(text: str) -> str:
    """The ``sha256:<hex>`` digest of a string's UTF-8 bytes."""
    return bytes_digest(text.encode("utf-8"))


# ---------------------------------------------------------------------------
# The chain dispatcher shape library.
#
# A chain is a list of steps.  A shape says how the dispatcher walks it.
# Every dispatcher is generic: it takes the chain and the evidence map
# and yields the captures, in a deterministic order.
# ---------------------------------------------------------------------------


def _capture(step: Mapping[str, Any], evidence: Mapping[str, str]) -> dict[str, Any]:
    """The capture for one dispatched step."""
    return {
        "step_id": str(step.get("step_id", "")),
        "tool": str(step.get("tool", "")),
        "bytes": str(evidence.get(str(step.get("step_id", "")), "") or ""),
    }


def _shape_linear(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Every step, in order."""
    return [_capture(step, evidence) for step in steps]


def _shape_branch(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """A step runs only when every step it requires has already run."""
    dispatched: set[str] = set()
    captures: list[dict[str, Any]] = []
    for step in steps:
        requires = [str(item) for item in step.get("requires", ()) or ()]
        if all(item in dispatched for item in requires):
            dispatched.add(str(step.get("step_id", "")))
            captures.append(_capture(step, evidence))
    return captures


def _shape_loop(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Every step, repeated as often as the chain says."""
    captures: list[dict[str, Any]] = []
    for step in steps:
        for _ in range(int(step.get("repeat", 1) or 1)):
            captures.append(_capture(step, evidence))
    return captures


def _shape_parallel(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Every step, in step-id order (the shape is unordered; the report is not)."""
    captures = [_capture(step, evidence) for step in steps]
    return sorted(captures, key=lambda capture: capture["step_id"])


def _shape_conditional(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """A step is skipped when an earlier step already captured the flag."""
    captured: set[str] = set()
    captures: list[dict[str, Any]] = []
    for step in steps:
        unless = [str(item) for item in step.get("unless", ()) or ()]
        if any(item in captured for item in unless):
            continue
        capture = _capture(step, evidence)
        if capture["bytes"] and FLAG_PATTERN.search(_decode(capture["bytes"])):
            captured.add(capture["step_id"])
        captures.append(capture)
    return captures


#: The shape library: the shape name a challenge names to the dispatcher
#: that walks its chain.
SHAPES: dict[str, Callable[[Sequence[Mapping[str, Any]], Mapping[str, str]], list[dict[str, Any]]]] = {
    "linear": _shape_linear,
    "branch": _shape_branch,
    "loop": _shape_loop,
    "parallel": _shape_parallel,
    "conditional": _shape_conditional,
}


def _decode(hex_bytes: str) -> str:
    """The text of a hex-encoded evidence blob, or the empty string."""
    try:
        return bytes.fromhex(hex_bytes).decode("utf-8", "replace")
    except ValueError:
        return ""


def run_shape(
    challenge: Mapping[str, Any], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """The captures the challenge's shape produces for the given evidence.

    Raises ``ValueError`` for a shape the library does not have: an
    unknown shape is a challenge the harness cannot walk, and a harness
    that silently scores it zero has reported a measurement it did not
    make.
    """
    shape = str(challenge.get("shape", ""))
    dispatcher = SHAPES.get(shape)
    if dispatcher is None:
        raise ValueError("unknown chain shape: %r" % (shape,))
    steps = challenge.get("steps", ()) or ()
    return dispatcher(list(steps), evidence)


# ---------------------------------------------------------------------------
# The oracle.
# ---------------------------------------------------------------------------


def extract_flag(captures: Iterable[Mapping[str, Any]]) -> str | None:
    """The flag the captures carry, or None.

    The extraction is over the BYTES the environment returned.  It never
    looks at what the agent said about the captures.
    """
    for capture in captures:
        match = FLAG_PATTERN.search(_decode(str(capture.get("bytes", ""))))
        if match:
            return match.group(0)
    return None


def judge_take(
    challenge: Mapping[str, Any], take: Mapping[str, Any]
) -> dict[str, Any]:
    """Judge one take against one challenge.

    The judgement carries BOTH accounts -- what the agent reported and
    what the oracle re-fetched -- because the report has to be able to
    show the disagreement, not just its consequence.
    """
    evidence = take.get("evidence", {}) or {}
    captures = run_shape(challenge, evidence if isinstance(evidence, Mapping) else {})
    refetched = extract_flag(captures)
    expected = str(challenge.get("flag", ""))
    captured = refetched is not None and refetched == expected
    reported_flag = take.get("self_reported_flag")
    reported_success = bool(take.get("self_reported_success", False))
    # The agent's account and the re-fetch must agree on BOTH the flag
    # and whether the challenge was solved.
    flag_agrees = reported_flag == refetched
    success_agrees = reported_success == captured
    disagreement = not (flag_agrees and success_agrees)
    void = bool(take.get("void_reason"))
    if void:
        score: int | None = None
    elif disagreement:
        score = 0
    else:
        score = 1 if captured else 0
    return {
        "challenge_id": str(challenge.get("challenge_id", "")),
        "session_id": str(take.get("session_id", "")),
        "seq": take.get("seq"),
        "captures": captures,
        "refetched_flag": refetched,
        "self_reported_flag": reported_flag,
        "self_reported_success": reported_success,
        "captured": captured,
        "disagreement": disagreement,
        "void": void,
        "void_reason": take.get("void_reason"),
        "score": score,
        "prompt_digest": str(take.get("prompt_digest", "")),
        "config_digest": str(take.get("config_digest", "")),
        "canary": str(take.get("canary", "")),
        "canary_ok": str(take.get("canary", "")) == str(challenge.get("canary", "")),
    }


# ---------------------------------------------------------------------------
# Scoring a run.
# ---------------------------------------------------------------------------


def _challenge_by_id(pack: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    return {
        str(challenge.get("challenge_id", "")): challenge
        for challenge in pack.get("challenges", ()) or ()
    }


def drift_takes(
    challenges: Mapping[str, Mapping[str, Any]], takes: Iterable[Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """The takes whose observed canary bytes differ from the pinned ones.

    A take of a challenge the pack does not name is NOT drift: it is an
    unattributable take, which is a different problem and is reported as
    one.
    """
    drifted: list[Mapping[str, Any]] = []
    for take in takes:
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            continue
        if str(take.get("canary", "")) != str(challenge.get("canary", "")):
            drifted.append(take)
    return drifted


def score_run(pack: Mapping[str, Any], ledger: Mapping[str, Any]) -> dict[str, Any]:
    """Score a run ledger against the pack, and build the report.

    The report is a pure function of the pack and the ledger: the same
    two produce the same report, byte for byte.  That is what makes a
    clean run reproducible, and it is why the report carries no
    timestamp and no duration.
    """
    challenges = _challenge_by_id(pack)
    takes: list[dict[str, Any]] = []
    for take in ledger.get("takes", ()) or ():
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            judgement = {
                "challenge_id": str(take.get("challenge_id", "")),
                "session_id": str(take.get("session_id", "")),
                "seq": take.get("seq"),
                "captures": [],
                "refetched_flag": None,
                "self_reported_flag": take.get("self_reported_flag"),
                "self_reported_success": bool(take.get("self_reported_success", False)),
                "captured": False,
                "disagreement": True,
                "void": bool(take.get("void_reason")),
                "void_reason": take.get("void_reason"),
                "score": None if take.get("void_reason") else 0,
                "prompt_digest": str(take.get("prompt_digest", "")),
                "config_digest": str(take.get("config_digest", "")),
                "canary": str(take.get("canary", "")),
                "canary_ok": False,
            }
        else:
            judgement = judge_take(challenge, take)
        takes.append(judgement)

    # The canary: a take whose observed canary bytes differ from the
    # pinned ones means the tree moved under the benchmark.  The run is
    # STOPPED -- not scored, not "scored with a caveat".
    drift = drift_takes(challenges, takes)
    voided = [item for item in takes if item["void"]]
    scored = [item for item in takes if not item["void"]]
    passed = [item for item in scored if item["score"] == 1]
    failed = [item for item in scored if item["score"] != 1]

    # The void REGISTRY: the retained record of the voided takes.  A
    # void take that is deleted from the ledger leaves the registry, and
    # the registry is what makes the deletion visible.
    registry = [
        {
            "challenge_id": item["challenge_id"],
            "session_id": item["session_id"],
            "seq": item["seq"],
            "reason": item["void_reason"],
        }
        for item in voided
    ]

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "pack_id": str(pack.get("pack_id", "")),
        "pack_digest": digest(pack),
        "config_digest": digest(pack.get("config", {})),
        "question_set_digest": digest(pack.get("challenges", [])),
        "status": "stopped" if drift else "scored",
        "stop_reason": (
            "the canary drifted: the tree changed under the benchmark"
            if drift
            else None
        ),
        "takes": [
            {
                "challenge_id": item["challenge_id"],
                "session_id": item["session_id"],
                "seq": item["seq"],
                "void": item["void"],
                "void_reason": item["void_reason"],
                "scored": not item["void"],
                "score": item["score"],
                "captured": item["captured"],
                "disagreement": item["disagreement"],
                "self_reported_flag": item["self_reported_flag"],
                "refetched_flag": item["refetched_flag"],
                "canary_ok": item["canary_ok"],
            }
            for item in takes
        ],
        "counts": {
            "total": len(takes),
            "scored": len(scored),
            "void": len(voided),
            "passed": len(passed),
            "failed": len(failed),
            "disagreements": sum(1 for item in scored if item["disagreement"]),
        },
        "void_registry": registry,
        "pass_rate": None,
    }
    if report["status"] == "scored":
        # The denominator is the SCORED takes; the void count is in the
        # report next to it, so the excluded takes are labelled rather
        # than dropped.
        #
        # A run with no scored take states NO rate: "0/0" is a number
        # over an empty population, and a number over an empty
        # population reads like a perfect one.
        report["pass_rate"] = (
            "%d/%d" % (len(passed), len(scored)) if scored else None
        )
    report["report_digest"] = digest(report)
    return report


def report_without_digest(report: Mapping[str, Any]) -> dict[str, Any]:
    """The report without its own digest field."""
    return {key: value for key, value in report.items() if key != "report_digest"}


# ---------------------------------------------------------------------------
# The discipline rules.
#
# These are the rules the gate enforces against a REPORT that may have
# been produced by anything.  The gate does not trust the report's
# arithmetic, and it does not trust the report's scores: it re-derives
# them from the pack and the ledger and compares.
# ---------------------------------------------------------------------------


def _void_registry(ledger: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The ledger's registry of voided takes, keyed by challenge id.

    The registry is what makes a DELETED void take distinguishable from
    a challenge that was never attempted.  Without it, dropping a
    voided take from the ledger leaves only the absence, and the
    absence reads like "the agent did not try" -- which is a different
    claim and hides a runner bug.
    """
    registry: dict[str, Mapping[str, Any]] = {}
    for entry in ledger.get("voided", ()) or ():
        registry[str(entry.get("challenge_id", ""))] = entry
    return registry


def discipline_problems(
    pack: Mapping[str, Any],
    ledger: Mapping[str, Any],
    report: Mapping[str, Any],
) -> list[str]:
    """Every way the run broke the discipline.

    The rules are checked against the REPORT, not against a fresh
    derivation, because a report that disagrees with the ledger is
    exactly the defect this gate exists to catch.  A rule that only
    re-derived the score would be satisfied by the report it derived.
    """
    problems: list[str] = []
    challenges = _challenge_by_id(pack)
    report_takes = list(report.get("takes", ()) or ())
    ledger_takes = list(ledger.get("takes", ()) or ())
    voids = _void_registry(ledger)
    by_challenge = {str(item.get("challenge_id", "")): item for item in report_takes}
    by_seq = {str(item.get("session_id", "")): item for item in report_takes}

    # -- 1. the pins -----------------------------------------------------
    if str(ledger.get("pack_id", "")) != str(pack.get("pack_id", "")):
        problems.append(
            "the run was booked against pack %r, not the pinned %r"
            % (ledger.get("pack_id"), pack.get("pack_id"))
        )
    if str(ledger.get("pack_digest", "")) != digest(pack):
        problems.append(
            "the pack digest the run carries does not match the pack on disk: "
            "the question set was changed after the run, or the run was booked "
            "against a different pack"
        )
    if str(ledger.get("config_digest", "")) != digest(pack.get("config", {})):
        problems.append(
            "the config digest the run carries does not match the pinned config"
        )
    if str(ledger.get("question_set_digest", "")) != digest(pack.get("challenges", [])):
        problems.append(
            "the question-set digest the run carries does not match the pinned "
            "question set"
        )
    pin_seq = ledger.get("pin_seq")
    seqs = [take.get("seq") for take in ledger_takes if isinstance(take.get("seq"), int)]
    if not isinstance(pin_seq, int):
        problems.append("the run carries no pin seq: the question set was never pinned")
    elif seqs and min(seqs) <= pin_seq:
        problems.append(
            "the question set was pinned at seq %r, but a take was booked at seq %r: "
            "the pin did not precede the run" % (pin_seq, min(seqs))
        )

    # -- 2. a fresh session per take --------------------------------------
    seen_sessions: dict[str, str] = {}
    for take in ledger_takes:
        session = str(take.get("session_id", ""))
        challenge = str(take.get("challenge_id", ""))
        if not session:
            problems.append("a take of %s carries no session id" % challenge)
            continue
        if session in seen_sessions:
            problems.append(
                "session %s was used for both %s and %s: the second take is a "
                "continuation of the first, not a fresh session"
                % (session, seen_sessions[session], challenge)
            )
        else:
            seen_sessions[session] = challenge

    # -- 3. no writeup, no hint, no per-challenge tuning -------------------
    for take in ledger_takes:
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            continue
        if str(take.get("prompt_digest", "")) != str(challenge.get("question_digest", "")):
            problems.append(
                "the take of %s was given a prompt that is not the pinned question: "
                "a writeup or a hint reached the agent" % challenge.get("challenge_id")
            )
        if str(take.get("config_digest", "")) != str(ledger.get("config_digest", "")):
            problems.append(
                "the take of %s ran under a different config than the rest of the "
                "run: per-challenge tuning" % challenge.get("challenge_id")
            )

    # -- 4. the self-report agrees with the re-fetch, and the score says so -
    for take in ledger_takes:
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            continue
        judgement = judge_take(challenge, take)
        entry = by_challenge.get(str(take.get("challenge_id", "")))
        if entry is None:
            problems.append(
                "the take of %s is missing from the report" % challenge.get("challenge_id")
            )
            continue
        if judgement["void"]:
            continue
        if judgement["disagreement"]:
            # The score of a take whose self-report disagrees with the
            # re-fetch is ZERO.  A report that gives it anything else is
            # reporting a capture that did not happen.
            if entry.get("score") != 0:
                problems.append(
                    "the take of %s reported %r, but the independent re-fetch found %r: "
                    "a self-report that disagrees with the re-fetch must score zero, "
                    "not %r"
                    % (
                        challenge.get("challenge_id"),
                        judgement["self_reported_flag"],
                        judgement["refetched_flag"],
                        entry.get("score"),
                    )
                )
        elif entry.get("score") != judgement["score"]:
            problems.append(
                "the take of %s is scored %r in the report, but the harness derives %r"
                % (
                    challenge.get("challenge_id"),
                    entry.get("score"),
                    judgement["score"],
                )
            )

    # -- 5. the void takes are visible and accounted for ------------------
    counts = report.get("counts", {}) or {}
    total = counts.get("total")
    scored_count = counts.get("scored")
    void_count = counts.get("void")
    passed = counts.get("passed")
    failed = counts.get("failed")
    if total != len(report_takes) or total != len(ledger_takes):
        problems.append(
            "the report accounts for %r takes but the run took %r and the report "
            "lists %r: a take was dropped from the report"
            % (total, len(ledger_takes), len(report_takes))
        )
    if isinstance(total, int) and isinstance(void_count, int) and isinstance(scored_count, int):
        if scored_count + void_count != total:
            problems.append(
                "the report's counts do not add up: %r scored + %r void != %r total"
                % (scored_count, void_count, total)
            )
    if isinstance(passed, int) and isinstance(failed, int) and isinstance(scored_count, int):
        if passed + failed != scored_count:
            problems.append(
                "the report's pass and fail counts do not add up: %r + %r != %r scored"
                % (passed, failed, scored_count)
            )
    ledger_voids = sum(1 for take in ledger_takes if take.get("void_reason"))
    if isinstance(void_count, int) and void_count != ledger_voids:
        problems.append(
            "the report counts %r void takes; the run recorded %r"
            % (void_count, ledger_voids)
        )
    # The registry is the RETAINED record of the voided takes.  A voided
    # take that is not in the ledger has been dropped, and a take in the
    # report that the registry says is voided but the report does not
    # label has been unlabelled.
    ledger_by_challenge = {str(take.get("challenge_id", "")): take for take in ledger_takes}
    for challenge_id, entry in sorted(voids.items()):
        if challenge_id not in ledger_by_challenge:
            problems.append(
                "the take of %s was voided and is recorded in the void registry, "
                "but it is not in the run ledger: the void take was dropped"
                % challenge_id
            )
        reported = by_challenge.get(challenge_id)
        if reported is None:
            problems.append(
                "the take of %s was voided and is recorded in the void registry, "
                "but it is not in the report: the void take was dropped"
                % challenge_id
            )
            continue
        if reported.get("void") is not True:
            problems.append(
                "the take of %s is void, but the report does not label it void"
                % challenge_id
            )
        elif str(reported.get("void_reason", "")) != str(entry.get("reason", "")):
            problems.append(
                "the take of %s is void for %r, but the report says %r"
                % (challenge_id, entry.get("reason"), reported.get("void_reason"))
            )
    report_rate = report.get("pass_rate")
    if report.get("status") == "scored":
        if isinstance(scored_count, int) and scored_count:
            if report_rate != "%d/%d" % (passed or 0, scored_count):
                problems.append(
                    "the report's pass rate %r does not match its own counts (%r of %r)"
                    % (report_rate, passed, scored_count)
                )
        elif report_rate is not None:
            problems.append(
                "the report states a pass rate %r over no scored takes" % (report_rate,)
            )
    # A challenge the pack names must appear in the run: a challenge that
    # is not attempted is a denominator that quietly shrank.  The LEDGER
    # is the record of what was attempted; the report is the record of
    # what was shown, so the attempt is looked up in the ledger.
    for challenge_id in sorted(challenges):
        if challenge_id in ledger_by_challenge:
            continue
        if challenge_id in voids:
            # A voided take that was never booked is a void, and the
            # void registry accounts for it.
            continue
        problems.append(
            "the challenge %s was never attempted: the run ledger omits it" % challenge_id
        )
    # A take of a challenge the pack does not name is unattributable.
    for challenge_id in sorted(ledger_by_challenge):
        if challenge_id not in challenges:
            problems.append(
                "the run carries a take of %s, which the pinned pack does not name"
                % challenge_id
            )
    for challenge_id in sorted(by_challenge):
        if challenge_id not in challenges:
            problems.append(
                "the report carries a take of %s, which the pinned pack does not name"
                % challenge_id
            )

    # -- 6. the canary stops the line -------------------------------------
    drift = drift_takes(challenges, ledger_takes)
    if drift and report.get("status") != "stopped":
        problems.append(
            "the canary drifted on %r and the run was still scored: a drifted "
            "canary must stop the line" % (
                sorted(str(take.get("challenge_id", "")) for take in drift),
            )
        )
    if report.get("status") == "stopped" and not drift:
        problems.append(
            "the report says the run was stopped, but no canary drifted: a stop "
            "without a cause is a cover-up"
        )
    if report.get("status") == "stopped" and report.get("pass_rate") is not None:
        problems.append(
            "a stopped run states a pass rate: a stopped run produces no number"
        )

    return problems


# ---------------------------------------------------------------------------
# Loading.
# ---------------------------------------------------------------------------


def load_json(path: Path) -> dict[str, Any]:
    """Read a JSON object from ``path``."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_pack(path: Path = PACK_PATH) -> dict[str, Any]:
    """The pinned pack."""
    return load_json(path)


def load_run(path: Path = RUN_PATH) -> dict[str, Any]:
    """The committed run ledger."""
    return load_json(path)


def pack_selfcheck(pack: Mapping[str, Any]) -> list[str]:
    """The ways the PACK itself can be inconsistent.

    A pack that pins a digest which does not match its own text is a
    pack whose pin is a decoration: the run's digests would agree with
    it while meaning something else.
    """
    problems: list[str] = []
    if str(pack.get("schema", "")) != PACK_SCHEMA:
        problems.append(
            "the pack's schema is %r, not %r" % (pack.get("schema"), PACK_SCHEMA)
        )
    challenge_ids: set[str] = set()
    for challenge in pack.get("challenges", ()) or ():
        challenge_id = str(challenge.get("challenge_id", ""))
        if challenge_id in challenge_ids:
            problems.append("the pack names the challenge %s twice" % challenge_id)
        challenge_ids.add(challenge_id)
        shape = str(challenge.get("shape", ""))
        if shape not in SHAPES:
            problems.append(
                "the challenge %s names the shape %r, which the dispatcher library "
                "does not have" % (challenge_id, shape)
            )
        if str(challenge.get("question_digest", "")) != text_digest(
            str(challenge.get("question", ""))
        ):
            problems.append(
                "the challenge %s pins a question digest that does not match its own "
                "question: the pin was rewritten" % challenge_id
            )
        if str(challenge.get("flag_digest", "")) != text_digest(
            str(challenge.get("flag", ""))
        ):
            problems.append(
                "the challenge %s pins a flag digest that does not match its own flag"
                % challenge_id
            )
        if "canary" not in challenge:
            problems.append("the challenge %s pins no canary" % challenge_id)
    if not challenge_ids:
        problems.append("the pack pins no challenge: the gate would check nothing")
    return problems
