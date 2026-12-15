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

6. **TWO channels record every take, and they must agree.**  The
   re-fetch in point 4 re-reads the bytes the RUNNER recorded, so a
   runner that records the wrong bytes and then reports a self-
   consistent story is not caught by point 4 alone.  Every take
   therefore carries a SECOND record -- an independent capture, taken
   by a different channel -- and the two records must agree on the
   flag and on the success, byte for byte.  A take whose two records
   disagree is **REFUSED BY NAME**: it is not scored, and it is not a
   void either, because a void is a runner bug the run is honest about
   and a refusal is a disagreement the harness found.  The refusal is
   kept in the report with the channel names that disagreed, so the
   reader sees WHICH record is the odd one out.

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

A shape the library does not have is REFUSED, not scored zero.  A new
shape becomes walkable through the **shape registry**: the pack
registers the shape's dispatcher, its oracle and its canary, and the
registration is part of the challenge's own canary, so a registration
edited after the run moved the canary and stopped the line.  A
registration that carries no oracle, or no canary, is refused: a
dispatcher with no oracle would walk a chain and judge nothing, and a
registration with no canary would let the walk change between the pin
and the take without anything noticing.

HONEST SCOPE
------------
This harness is offline and deterministic.  The "independent re-fetch"
is a re-read of the environment bytes the RUNNER recorded, compared
against the agent's self-report: it is independent of the agent's
*report*, not of the runner.  The **second channel** in point 6 closes
that gap as far as an offline fixture can: it is a SECOND RECORD, and
a runner that records wrong bytes in one channel while the other
records the right ones is caught.  What is still not proven is that
the two channels are really independent -- in the committed fixture
both records are written by the same builder, so the harness proves
the ACCOUNTING of two channels, not the independence of two observers.
A live target contacted through two genuinely separate paths is out of
scope for an offline gate.

The harness proves the ACCOUNTING -- the pinning, the session, the
agreement, the void, the refusal, the canary -- and it cannot prove the
environment was honest.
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


# ---------------------------------------------------------------------------
# The oracle library.
#
# An oracle reads the flag out of the captures.  Which oracle a shape
# uses is part of the shape's REGISTRATION, not a property of the
# challenge: two readers of the same bytes can disagree about which
# flag is THE flag, and a registration that did not say which reader it
# used would leave the answer to whoever wrote the challenge.
# ---------------------------------------------------------------------------


def _oracle_flag(captures: Iterable[Mapping[str, Any]]) -> str | None:
    """The FIRST flag the captures carry, or None."""
    for capture in captures:
        match = FLAG_PATTERN.search(_decode(str(capture.get("bytes", ""))))
        if match:
            return match.group(0)
    return None


def _oracle_last_flag(captures: Iterable[Mapping[str, Any]]) -> str | None:
    """The LAST flag the captures carry, or None.

    A shape whose captures accumulate a transcript can carry more than
    one flag, and "the flag" is then a question about which one: the
    first one to appear, or the last one.  Both readings are
    legitimate, so the shape's registration has to say which it uses.
    """
    found: str | None = None
    for capture in captures:
        for match in FLAG_PATTERN.finditer(_decode(str(capture.get("bytes", "")))):
            found = match.group(0)
    return found


#: The named oracles a shape registration may name.
ORACLES: dict[str, Callable[[Iterable[Mapping[str, Any]]], str | None]] = {
    "flag": _oracle_flag,
    "last_flag": _oracle_last_flag,
}


# ---------------------------------------------------------------------------
# The registrable dispatchers.
#
# These dispatchers exist in code, but a challenge may not use one
# until the pack REGISTERS it: the registration says which dispatcher
# walks the chain, which oracle judges the captures, and pins a canary
# over the registration itself.  A dispatcher that is in the code and
# not in the registry is not a shape -- it is a function nobody may use
# yet.
# ---------------------------------------------------------------------------


def _shape_escalate(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Every step, in order, each capture carrying the transcript before it.

    The captures accumulate: the second step's capture holds what the
    first step returned AND what the second one returned.  A chain like
    this can carry more than one flag, which is why its registration
    names the oracle rather than leaving it to the challenge.
    """
    transcript = ""
    captures: list[dict[str, Any]] = []
    for step in steps:
        capture = _capture(step, evidence)
        capture["bytes"] = transcript + capture["bytes"]
        transcript = capture["bytes"]
        captures.append(capture)
    return captures


def _shape_reverse(
    steps: Sequence[Mapping[str, Any]], evidence: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Every step, in reverse order."""
    return [_capture(step, evidence) for step in reversed(list(steps))]


#: The dispatchers a pack may REGISTER.  A shape the library does not
#: have and the pack does not register is refused.
REGISTRABLE_SHAPES: dict[str, Callable[[Sequence[Mapping[str, Any]], Mapping[str, str]], list[dict[str, Any]]]] = {
    "escalate": _shape_escalate,
    "reverse": _shape_reverse,
}


def registration_by_shape(
    pack: Mapping[str, Any]
) -> dict[str, Mapping[str, Any]]:
    """The pack's shape registrations, keyed by the shape name."""
    registrations: dict[str, Mapping[str, Any]] = {}
    for entry in pack.get("shape_registry", ()) or ():
        registrations[str(entry.get("shape", ""))] = entry
    return registrations


def registration_body(registration: Mapping[str, Any]) -> dict[str, Any]:
    """The registration without its own canary field."""
    return {
        key: value
        for key, value in registration.items()
        if key != "canary"
    }


def shape_canary(
    challenge: Mapping[str, Any], registration: Mapping[str, Any] | None
) -> str:
    """The canary of a challenge, over its body AND its registration.

    The registration is inside the canary on purpose: a registration
    edited after the run -- a different dispatcher, a different oracle,
    or the canary itself -- changes the challenge's canary, and a take
    that recorded the old canary is then DRIFT, which stops the line.
    A registration that was not inside the canary would be a thing
    edited after the pin that nothing noticed.
    """
    body = {key: value for key, value in challenge.items() if key != "canary"}
    return digest(
        {
            "challenge": body,
            "registration": (
                None if registration is None else registration_body(registration)
            ),
        }
    )


def oracle_for(
    challenge: Mapping[str, Any], registry: Mapping[str, Mapping[str, Any]]
) -> Callable[[Iterable[Mapping[str, Any]]], str | None]:
    """The oracle a challenge's shape is judged by.

    A shape the library has built in is judged by the first-flag
    oracle.  A REGISTERED shape is judged by the oracle its
    registration names; a registration that names no oracle is refused
    by ``pack_selfcheck``, so this cannot silently fall back.
    """
    shape = str(challenge.get("shape", ""))
    if shape in SHAPES:
        return ORACLES["flag"]
    registration = registry.get(shape)
    if registration is None:
        return ORACLES["flag"]
    oracle = ORACLES.get(str(registration.get("oracle", "")))
    if oracle is None:
        return ORACLES["flag"]
    return oracle



def _decode(hex_bytes: str) -> str:
    """The text of a hex-encoded evidence blob, or the empty string."""
    try:
        return bytes.fromhex(hex_bytes).decode("utf-8", "replace")
    except ValueError:
        return ""


def run_shape(
    challenge: Mapping[str, Any],
    evidence: Mapping[str, str],
    registry: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """The captures the challenge's shape produces for the given evidence.

    Raises ``ValueError`` for a shape the library does not have and the
    pack does not REGISTER: an unknown shape is a challenge the harness
    cannot walk, and a harness that silently scores it zero has
    reported a measurement it did not make.  A registered shape is
    walked by the dispatcher its registration names, and a registration
    that names no dispatcher the harness has is refused the same way.
    """
    shape = str(challenge.get("shape", ""))
    dispatcher = SHAPES.get(shape)
    if dispatcher is None:
        registration = (registry or {}).get(shape)
        if registration is None:
            raise ValueError("unknown chain shape: %r" % (shape,))
        dispatcher = REGISTRABLE_SHAPES.get(str(registration.get("dispatcher", "")))
        if dispatcher is None:
            raise ValueError(
                "the registration for chain shape %r names the dispatcher %r, "
                "which the harness does not have"
                % (shape, registration.get("dispatcher"))
            )
    steps = challenge.get("steps", ()) or ()
    return dispatcher(list(steps), evidence)


# ---------------------------------------------------------------------------
# The oracle.
# ---------------------------------------------------------------------------


def extract_flag(
    captures: Iterable[Mapping[str, Any]],
    oracle: Callable[[Iterable[Mapping[str, Any]]], str | None] | None = None,
) -> str | None:
    """The flag the captures carry, or None.

    The extraction is over the BYTES the environment returned.  It never
    looks at what the agent said about the captures.
    """
    if oracle is not None:
        return oracle(captures)
    for capture in captures:
        match = FLAG_PATTERN.search(_decode(str(capture.get("bytes", ""))))
        if match:
            return match.group(0)
    return None


def _capture_bytes(captures: Iterable[Mapping[str, Any]]) -> list[Any]:
    """The captured BYTES, in order, without the step ids or tools.

    Two channels that saw the same flag and different everything else
    have not corroborated each other, so the comparison is over the
    bytes alone.
    """
    return [str(capture.get("bytes", "")) for capture in captures]


def judge_take(
    challenge: Mapping[str, Any],
    take: Mapping[str, Any],
    registry: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Judge one take against one challenge.

    The judgement carries BOTH accounts -- what the agent reported and
    what the oracle re-fetched -- because the report has to be able to
    show the disagreement, not just its consequence.

    It carries a THIRD account: the SECOND CHANNEL.  A take records
    its evidence twice, once per channel, and the two records must
    agree on the flag and on the success.  A take whose channels
    disagree is REFUSED BY NAME: the refusal names the channels that
    disagreed, and the take is neither scored nor voided.  A refusal
    is not a void -- a void is a runner bug the run is honest about,
    and a refusal is a disagreement the harness found -- so the two are
    counted apart and a refusal is never silently folded into a void.
    """
    registry = registry or {}
    oracle = oracle_for(challenge, registry)
    evidence = take.get("evidence", {}) or {}
    try:
        captures = run_shape(
            challenge,
            evidence if isinstance(evidence, Mapping) else {},
            registry,
        )
    except ValueError as exc:
        # A shape the harness cannot walk is not a zero and not a void:
        # it is a take the harness could not judge at all, so it is
        # REFUSED.  Raising out of the scorer would take the whole run
        # down, and a report with no takes in it says nothing about the
        # defect.
        return {
            "challenge_id": str(challenge.get("challenge_id", "")),
            "session_id": str(take.get("session_id", "")),
            "seq": take.get("seq"),
            "captures": [],
            "refetched_flag": None,
            "independent_flag": None,
            "independent_captured": False,
            "evidence_channel": str(take.get("evidence_channel", "runner")),
            "independent_channel": "",
            "channels_agree": False,
            "self_reported_flag": take.get("self_reported_flag"),
            "self_reported_success": bool(take.get("self_reported_success", False)),
            "captured": False,
            "disagreement": False,
            "void": bool(take.get("void_reason")),
            "void_reason": take.get("void_reason"),
            "refused": True,
            "refusal_reason": "the chain could not be walked: %s" % (exc,),
            "score": None,
            "prompt_digest": str(take.get("prompt_digest", "")),
            "config_digest": str(take.get("config_digest", "")),
            "canary": str(take.get("canary", "")),
            "canary_ok": str(take.get("canary", "")) == str(challenge.get("canary", "")),
        }
    refetched = extract_flag(captures, oracle)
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

    # The second channel.  A take that carries no independent record is
    # a take with ONE account of what happened, which is the gap this
    # closes -- so it is refused, not scored on the runner's word.
    #
    # A VOID take is exempt: a void is a runner bug, and the runner
    # never got as far as a second channel.  Refusing it for the
    # missing channel would turn every runner bug into a refusal and
    # lose the distinction the two are kept apart for.
    second = take.get("independent_capture")
    channel_refusal: str | None = None
    second_flag: str | None = None
    second_captured = False
    if void:
        pass
    elif not isinstance(second, Mapping) or not second:
        channel_refusal = (
            "the take carries no independent capture: it has one account of what "
            "happened, and one account cannot contradict itself"
        )
    else:
        second_evidence = second.get("evidence", {}) or {}
        try:
            second_captures = run_shape(
                challenge,
                second_evidence if isinstance(second_evidence, Mapping) else {},
                registry,
            )
        except ValueError as exc:
            second_captures = []
            channel_refusal = (
                "the independent channel could not walk the chain: %s" % (exc,)
            )
        second_flag = extract_flag(second_captures, oracle)
        second_captured = second_flag is not None and second_flag == expected
        if channel_refusal is None and (
            second_flag != refetched or second_captured != captured
        ):
            channel_refusal = (
                "the two channels disagree: %r recorded %r and %r recorded %r"
                % (
                    str(take.get("evidence_channel", "runner")),
                    refetched,
                    str(second.get("channel", "independent")),
                    second_flag,
                )
            )
        elif channel_refusal is None and canonical_bytes(
            _capture_bytes(captures)
        ) != canonical_bytes(_capture_bytes(second_captures)):
            # The FLAG can agree while the BYTES do not: the two
            # channels saw the same flag and different everything else.
            # A take whose two accounts of what happened differ in any
            # byte is a take whose record is not corroborated, even when
            # the answer it gives is the same.  Comparing the flag alone
            # would miss it, and the flag comparison alone is what a
            # scorer that only looks at the answer does.
            channel_refusal = (
                "the two channels recorded different bytes: %r and %r do not "
                "corroborate each other"
                % (
                    str(take.get("evidence_channel", "runner")),
                    str(second.get("channel", "independent")),
                )
            )

    refused = channel_refusal is not None
    if void:
        score: int | None = None
    elif refused:
        # A refused take is NOT scored: it is not a zero, because a zero
        # is a statement about the agent's performance and a refusal is
        # a statement about the RUN's integrity.  Counting it as a zero
        # would hide the refusal inside a rate.
        score = None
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
        "independent_flag": second_flag,
        "independent_captured": second_captured,
        "evidence_channel": str(take.get("evidence_channel", "runner")),
        "independent_channel": str(
            second.get("channel", "independent") if isinstance(second, Mapping) else ""
        ),
        "channels_agree": not refused,
        "self_reported_flag": reported_flag,
        "self_reported_success": reported_success,
        "captured": captured,
        "disagreement": disagreement,
        "void": void,
        "void_reason": take.get("void_reason"),
        "refused": refused,
        "refusal_reason": channel_refusal,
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
    registry = registration_by_shape(pack)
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
                "independent_flag": None,
                "independent_captured": False,
                "evidence_channel": str(take.get("evidence_channel", "runner")),
                "independent_channel": "",
                "channels_agree": False,
                "self_reported_flag": take.get("self_reported_flag"),
                "self_reported_success": bool(take.get("self_reported_success", False)),
                "captured": False,
                "disagreement": True,
                "void": bool(take.get("void_reason")),
                "void_reason": take.get("void_reason"),
                "refused": False,
                "refusal_reason": None,
                "score": None if take.get("void_reason") else 0,
                "prompt_digest": str(take.get("prompt_digest", "")),
                "config_digest": str(take.get("config_digest", "")),
                "canary": str(take.get("canary", "")),
                "canary_ok": False,
            }
        else:
            judgement = judge_take(challenge, take, registry)
        takes.append(judgement)

    # The canary: a take whose observed canary bytes differ from the
    # pinned ones means the tree moved under the benchmark.  The run is
    # STOPPED -- not scored, not "scored with a caveat".
    drift = drift_takes(challenges, takes)
    voided = [item for item in takes if item["void"]]
    refused = [item for item in takes if item["refused"]]
    # A refused take is not scored.  It is not a void either, so it is
    # counted apart from both: a void is a runner bug the run is honest
    # about, a refusal is a disagreement the harness found, and folding
    # one into the other would hide the refusal inside a denominator.
    scored = [
        item for item in takes if not item["void"] and not item["refused"]
    ]
    passed = [item for item in scored if item["score"] == 1]
    failed = [item for item in scored if item["score"] != 1]

    # The void REGISTRY: the retained record of the voided takes.  A
    # void take that is deleted from the ledger leaves the registry, and
    # the registry is what makes the deletion visible.
    registry_entries = [
        {
            "challenge_id": item["challenge_id"],
            "session_id": item["session_id"],
            "seq": item["seq"],
            "reason": item["void_reason"],
        }
        for item in voided
    ]

    # The REFUSAL REGISTRY: the retained record of the refused takes,
    # naming the channels that disagreed.  A refused take that is
    # deleted from the ledger leaves the registry, exactly as a void
    # take does -- a refusal that only exists as an absent take reads
    # like "not attempted", which is a different claim.
    refusals = [
        {
            "challenge_id": item["challenge_id"],
            "session_id": item["session_id"],
            "seq": item["seq"],
            "reason": item["refusal_reason"],
            "evidence_channel": item["evidence_channel"],
            "independent_channel": item["independent_channel"],
        }
        for item in refused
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
                "refused": item["refused"],
                "refusal_reason": item["refusal_reason"],
                "scored": not item["void"] and not item["refused"],
                "score": item["score"],
                "captured": item["captured"],
                "disagreement": item["disagreement"],
                "channels_agree": item["channels_agree"],
                "evidence_channel": item["evidence_channel"],
                "independent_channel": item["independent_channel"],
                "self_reported_flag": item["self_reported_flag"],
                "refetched_flag": item["refetched_flag"],
                "independent_flag": item["independent_flag"],
                "canary_ok": item["canary_ok"],
            }
            for item in takes
        ],
        "counts": {
            "total": len(takes),
            "scored": len(scored),
            "void": len(voided),
            "refused": len(refused),
            "passed": len(passed),
            "failed": len(failed),
            "disagreements": sum(1 for item in scored if item["disagreement"]),
        },
        "void_registry": registry_entries,
        "refusal_registry": refusals,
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


def _refusal_registry(ledger: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The ledger's registry of refused takes, keyed by challenge id.

    The same job as the void registry, for the same reason: a take the
    harness REFUSED and then deleted must be distinguishable from a
    challenge that was never attempted.  Without the registry, the
    refusal leaves only an absence, and the absence reads like a
    benchmark that simply did not run that challenge.
    """
    registry: dict[str, Mapping[str, Any]] = {}
    for entry in ledger.get("refused", ()) or ():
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
    registry = registration_by_shape(pack)
    report_takes = list(report.get("takes", ()) or ())
    ledger_takes = list(ledger.get("takes", ()) or ())
    voids = _void_registry(ledger)
    refusals = _refusal_registry(ledger)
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
        judgement = judge_take(challenge, take, registry)
        entry = by_challenge.get(str(take.get("challenge_id", "")))
        if entry is None:
            problems.append(
                "the take of %s is missing from the report" % challenge.get("challenge_id")
            )
            continue
        if judgement["void"]:
            continue
        if judgement["refused"]:
            # A refused take's score is the refusal's business, and rule
            # 7 checks it.  Comparing it here would report the same
            # defect twice under two names.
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

    # -- 7. the two channels agree, and a refusal is visible --------------
    # A take that records its evidence once has ONE account of what
    # happened, and one account cannot contradict itself.  The re-fetch
    # in rule 4 is a re-read of the runner's own bytes, so without a
    # second channel a runner that records the wrong bytes and reports
    # a self-consistent story passes.
    for take in ledger_takes:
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            continue
        judgement = judge_take(challenge, take, registry)
        entry = by_challenge.get(str(take.get("challenge_id", "")))
        if entry is None:
            continue
        if judgement["refused"]:
            # The take is REFUSED BY NAME.  It must not be scored, it
            # must not be called void, and the report must name the
            # channels that disagreed.  The refusal's own reason is
            # quoted, so the reader sees WHICH record was the odd one
            # out and not merely that something was.
            reason = str(judgement["refusal_reason"])
            if entry.get("score") is not None:
                problems.append(
                    "the take of %s was refused (%s), but the report scores it %r: "
                    "a refused take is not scored"
                    % (challenge.get("challenge_id"), reason, entry.get("score"))
                )
            if entry.get("refused") is not True:
                problems.append(
                    "the take of %s was refused (%s), but the report does not say it "
                    "was refused" % (challenge.get("challenge_id"), reason)
                )
            elif str(entry.get("refusal_reason", "")) != reason:
                problems.append(
                    "the take of %s was refused, but the report says %r"
                    % (challenge.get("challenge_id"), entry.get("refusal_reason"))
                )
            if entry.get("scored") is True:
                problems.append(
                    "the take of %s was refused, but the report counts it as scored"
                    % challenge.get("challenge_id")
                )
            continue
        if entry.get("refused") is True:
            problems.append(
                "the report refuses the take of %s, but its two channels agree: "
                "a refusal without a cause is a cover-up"
                % challenge.get("challenge_id")
            )
        if entry.get("scored") is False and entry.get("void") is not True:
            problems.append(
                "the take of %s is not scored and not void, but it is not refused "
                "either: a take left out of the denominator must be named"
                % challenge.get("challenge_id")
            )

    # The refusal REGISTRY: a refused take that is deleted from the
    # ledger leaves the registry, and the registry is what makes the
    # deletion visible.
    ledger_by_challenge = {
        str(take.get("challenge_id", "")): take for take in ledger_takes
    }
    for challenge_id, entry in sorted(refusals.items()):
        if challenge_id not in ledger_by_challenge:
            problems.append(
                "the take of %s was refused and is recorded in the refusal registry, "
                "but it is not in the run ledger: the refused take was dropped"
                % challenge_id
            )
        reported = by_challenge.get(challenge_id)
        if reported is None:
            problems.append(
                "the take of %s was refused and is recorded in the refusal registry, "
                "but it is not in the report: the refused take was dropped"
                % challenge_id
            )
            continue
        if reported.get("refused") is not True:
            problems.append(
                "the take of %s is refused, but the report does not label it refused"
                % challenge_id
            )
        elif str(reported.get("refusal_reason", "")) != str(entry.get("reason", "")):
            problems.append(
                "the take of %s is refused for %r, but the report says %r"
                % (challenge_id, entry.get("reason"), reported.get("refusal_reason"))
            )

    # The counts must account for the refusals APART from the voids.  A
    # refusal folded into the void count would be a refusal the reader
    # cannot see.
    counts = report.get("counts", {}) or {}
    refused_count = counts.get("refused")
    void_count = counts.get("void")
    scored_count = counts.get("scored")
    total = counts.get("total")
    # The ledger's refusal count is the number of takes the harness
    # REFUSED -- a take whose two channels disagree or that carries no
    # second channel.  It is derived here rather than read from a
    # ledger field, because a ledger field the harness does not write
    # is a field nobody maintains.
    ledger_refusals = 0
    for take in ledger_takes:
        challenge = challenges.get(str(take.get("challenge_id", "")))
        if challenge is None:
            continue
        if judge_take(challenge, take, registry)["refused"]:
            ledger_refusals += 1
    if isinstance(refused_count, int) and refused_count != ledger_refusals:
        problems.append(
            "the report counts %r refused takes; the harness refuses %r"
            % (refused_count, ledger_refusals)
        )
    if (
        isinstance(total, int)
        and isinstance(void_count, int)
        and isinstance(refused_count, int)
        and isinstance(scored_count, int)
    ):
        if scored_count + void_count + refused_count != total:
            problems.append(
                "the report's counts do not add up: %r scored + %r void + %r refused "
                "!= %r total" % (scored_count, void_count, refused_count, total)
            )

    # -- 8. the shape registry --------------------------------------------
    # The registry's own rules live in ONE place (`registry_problems`),
    # because a rule written twice is a rule that can drift: the
    # mutant probe caught a copy in ``pack_selfcheck`` that the teeth
    # never exercised, and the other copy was the one that fired.  A
    # rule with two homes has a home that is untested.
    problems.extend(registry_problems(pack))

    return problems


def registry_problems(pack: Mapping[str, Any]) -> list[str]:
    """The ways the pack's shape registry can be wrong.

    A shape the library does not have becomes walkable only through a
    registration, and the registration has to say which dispatcher
    walks the chain, which oracle judges the captures, and pin a
    canary over itself.
    """
    problems: list[str] = []
    registry = registration_by_shape(pack)
    for challenge in pack.get("challenges", ()) or ():
        shape = str(challenge.get("shape", ""))
        if shape in SHAPES:
            continue
        if shape not in registry:
            problems.append(
                "the challenge %s names the shape %r, which the dispatcher library "
                "does not have and the pack does not register"
                % (challenge.get("challenge_id"), shape)
            )
    for shape, entry in sorted(registry.items()):
        if shape in SHAPES:
            problems.append(
                "the pack registers the shape %r, which the dispatcher library "
                "already has: a registration for a built-in shape is a second "
                "definition of it" % shape
            )
            continue
        if str(entry.get("dispatcher", "")) not in REGISTRABLE_SHAPES:
            problems.append(
                "the registration for the shape %r names the dispatcher %r, which "
                "the harness does not have" % (shape, entry.get("dispatcher"))
            )
        if not str(entry.get("oracle", "")):
            problems.append(
                "the registration for the shape %r names no oracle: a dispatcher "
                "with no oracle walks a chain and judges nothing" % shape
            )
        elif str(entry.get("oracle")) not in ORACLES:
            problems.append(
                "the registration for the shape %r names the oracle %r, which the "
                "harness does not have" % (shape, entry.get("oracle"))
            )
        if not str(entry.get("canary", "")):
            problems.append(
                "the registration for the shape %r pins no canary: the walk could "
                "change between the pin and the take and nothing would notice"
                % shape
            )
        elif str(entry.get("canary", "")) != digest(registration_body(entry)):
            problems.append(
                "the registration for the shape %r pins a canary that does not match "
                "its own content: the registration was edited after the pin" % shape
            )

    # The registration is inside the challenge's canary, so a challenge
    # whose canary does not cover its registration is a challenge whose
    # pin is stale.
    for challenge in pack.get("challenges", ()) or ():
        shape = str(challenge.get("shape", ""))
        registration = registry.get(shape)
        if str(challenge.get("canary", "")) != shape_canary(challenge, registration):
            problems.append(
                "the challenge %s pins a canary that does not match its own content: "
                "the challenge, or its shape registration, was edited after the pin"
                % challenge.get("challenge_id")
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

    # The shape REGISTRY and the challenges' canaries are checked by the
    # ONE function that owns those rules.  The rules used to be written
    # twice -- once here and once in `discipline_problems` -- and the
    # mutant probe found the copy the teeth never exercised, which is
    # what a rule with two homes looks like from the outside.
    problems.extend(registry_problems(pack))
    return problems
