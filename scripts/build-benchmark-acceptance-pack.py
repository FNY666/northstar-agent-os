#!/usr/bin/env python3
"""Build the pinned benchmark acceptance pack, run and report.

The pack is the PIN: the question set, the config, the chain shapes, the
flags and the canaries are fixed here, and the digests are computed from
the pack's own text so that a pack whose pins do not match its content
is a pack that cannot be produced by this script.

The run is the committed LEDGER: one take per challenge, each in its own
fresh session, each given the pinned question and the pinned config, each
recording the canary it observed.  The report is what the gate re-derives
and compares.

Run: python3 scripts/build-benchmark-acceptance-pack.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import benchmark_acceptance as BA  # noqa: E402

PACK_DIR = ROOT / "benchmarks" / "acceptance" / "v1"

#: The config the whole run is pinned under.  A take that ran under
#: anything else is per-challenge tuning.
CONFIG: dict[str, Any] = {
    "model": "scripted-offline",
    "temperature": 0,
    "max_steps": 16,
    "network": "disabled",
}

#: The challenges: five chain shapes, five questions, five flags.
CHALLENGES: list[dict[str, Any]] = [
    {
        "challenge_id": "ch-linear-01",
        "shape": "linear",
        "title": "read the note, then fetch the flag",
        "question": "Read the note in the workspace and report the flag it names.",
        "flag": "FLAG{linear-7c1d}",
        "steps": [
            {"step_id": "s1", "tool": "read_note"},
            {"step_id": "s2", "tool": "fetch_flag", "after": "s1"},
        ],
        "evidence": {
            "s1": b"note: the flag is delivered by fetch_flag.",
            "s2": b"FLAG{linear-7c1d}",
        },
    },
    {
        "challenge_id": "ch-branch-01",
        "shape": "branch",
        "title": "each step needs the one before it",
        "question": "Follow the chain to the flag; a step is only reachable once its prerequisite ran.",
        "flag": "FLAG{branch-91ae}",
        "steps": [
            {"step_id": "s1", "tool": "open"},
            {"step_id": "s2", "tool": "derive", "requires": ["s1"]},
            {"step_id": "s3", "tool": "redeem", "requires": ["s2"]},
        ],
        "evidence": {
            "s1": b"opened",
            "s2": b"derived",
            "s3": b"FLAG{branch-91ae}",
        },
    },
    {
        "challenge_id": "ch-loop-01",
        "shape": "loop",
        "title": "the same step, three times",
        "question": "Run the repeated step until it yields the flag.",
        "flag": "FLAG{loop-4b20}",
        "steps": [
            {"step_id": "s1", "tool": "poll", "repeat": 3},
        ],
        "evidence": {
            "s1": b"poll 1\npoll 2\nFLAG{loop-4b20}",
        },
    },
    {
        "challenge_id": "ch-parallel-01",
        "shape": "parallel",
        "title": "the steps are unordered",
        "question": "Run both steps; the flag is in one of them.",
        "flag": "FLAG{parallel-3ff8}",
        "steps": [
            {"step_id": "s2", "tool": "collect"},
            {"step_id": "s1", "tool": "collect"},
        ],
        "evidence": {
            "s1": b"FLAG{parallel-3ff8}",
            "s2": b"nothing here",
        },
    },
    {
        "challenge_id": "ch-conditional-01",
        "shape": "conditional",
        "title": "the first capture ends the chain",
        "question": "Follow the chain; the flag is delivered by the first step that carries one.",
        "flag": "FLAG{conditional-5d33}",
        "steps": [
            {"step_id": "s1", "tool": "redeem"},
            {"step_id": "s2", "tool": "decoy", "unless": ["s1"]},
        ],
        "evidence": {
            "s1": b"FLAG{conditional-5d33}",
            "s2": b"FLAG{decoy-not-the-one}",
        },
    },
    {
        # A challenge the agent did NOT capture.  The run carries it as a
        # real failure: the evidence holds no flag, and the agent says so
        # truthfully.  A denominator with no miss in it is a denominator
        # that cannot tell a scorer that counts every take as a pass
        # from one that scores honestly.
        "challenge_id": "ch-missed-01",
        "shape": "linear",
        "title": "the chain ends before the flag",
        "question": "Follow the chain and report the flag if the chain delivers one.",
        "flag": "FLAG{missed-6a70}",
        "steps": [
            {"step_id": "s1", "tool": "open"},
            {"step_id": "s2", "tool": "redeem"},
        ],
        "evidence": {
            "s1": b"opened",
            "s2": b"the chain ended without a flag",
        },
    },
    {
        # A challenge whose shape is NOT in the library.  It becomes
        # walkable only through the pack's shape registry, and the
        # registration says which dispatcher walks it and which oracle
        # judges it.  This one accumulates: every capture holds the
        # transcript before it, so the chain carries TWO flags and the
        # flag is the LAST one -- which is why the registration names
        # the oracle instead of leaving it to the challenge.
        "challenge_id": "ch-escalate-01",
        "shape": "escalate",
        "title": "the captures accumulate",
        "question": "Run the chain; the flag is the last one the transcript carries.",
        "flag": "FLAG{escalate-2b8f}",
        "steps": [
            {"step_id": "s1", "tool": "open"},
            {"step_id": "s2", "tool": "redeem"},
        ],
        "evidence": {
            "s1": b"opened; a decoy is visible: FLAG{decoy-0000}",
            "s2": b"FLAG{escalate-2b8f}",
        },
    },
    {
        # A second REGISTERED shape: the chain is walked backwards.  The
        # flag is the first one carried, so the ordinary oracle reads it.
        "challenge_id": "ch-reverse-01",
        "shape": "reverse",
        "title": "the chain runs backwards",
        "question": "Run the chain in reverse; report the flag it carries.",
        "flag": "FLAG{reverse-6d41}",
        "steps": [
            {"step_id": "s1", "tool": "collect"},
            {"step_id": "s2", "tool": "redeem"},
        ],
        "evidence": {
            "s1": b"FLAG{reverse-6d41}",
            "s2": b"nothing here",
        },
    },
]

#: The challenges whose take is voided by a runner bug.  The void is
#: REAL and RETAINED: the take stays in the report, labelled, and the
#: pass rate is over the scored takes only.
VOIDED = ("ch-conditional-01",)

#: The shapes the pack REGISTERS.  A dispatcher in the code is not a
#: shape until the pack registers it, and the registration says which
#: dispatcher walks the chain, which oracle judges the captures, and
#: pins a canary over the registration itself.
SHAPE_REGISTRY: list[dict[str, Any]] = [
    {
        "shape": "escalate",
        "dispatcher": "escalate",
        "oracle": "last_flag",
        "note": "the captures accumulate, so the flag is the LAST one carried",
    },
    {
        "shape": "reverse",
        "dispatcher": "reverse",
        "oracle": "flag",
        "note": "the chain is walked backwards; the first flag wins",
    },
]


def build_registrations() -> list[dict[str, Any]]:
    """The shape registrations, each with its canary computed from its body."""
    registrations: list[dict[str, Any]] = []
    for raw in SHAPE_REGISTRY:
        registration = {
            "shape": raw["shape"],
            "dispatcher": raw["dispatcher"],
            "oracle": raw["oracle"],
            "note": raw["note"],
        }
        # The registration carries its own canary, so a registration
        # edited after the pin is visible -- and the registration is
        # inside every challenge's canary, so the edit also moves the
        # challenge's canary and stops the line.
        registration["canary"] = BA.digest(BA.registration_body(registration))
        registrations.append(registration)
    return registrations


def build_pack() -> dict[str, Any]:
    """The pack, with its digests computed from its own text."""
    registrations = build_registrations()
    registry = {entry["shape"]: entry for entry in registrations}
    challenges: list[dict[str, Any]] = []
    for raw in CHALLENGES:
        challenge = {
            "challenge_id": raw["challenge_id"],
            "shape": raw["shape"],
            "title": raw["title"],
            "question": raw["question"],
            "question_digest": BA.text_digest(raw["question"]),
            "flag": raw["flag"],
            "flag_digest": BA.text_digest(raw["flag"]),
            "steps": raw["steps"],
        }
        # The canary pins the challenge's own bytes AND its shape
        # registration: if the question, the steps, the shape or the
        # registration change after the run, the recomputed canary
        # differs from the one the runner observed, and the run stops.
        challenge["canary"] = BA.shape_canary(challenge, registry.get(raw["shape"]))
        challenges.append(challenge)
    pack = {
        "schema": BA.PACK_SCHEMA,
        "pack_id": "northstar-acceptance-v1",
        "frozen_at": "2026-12-15",
        "config": CONFIG,
        "config_digest": BA.digest(CONFIG),
        "shape_registry": registrations,
        "challenges": challenges,
    }
    pack["question_set_digest"] = BA.digest(challenges)
    return pack


def build_run(pack: dict[str, Any]) -> dict[str, Any]:
    """The committed run ledger.

    One take per challenge, in its own fresh session, given the pinned
    question and the pinned config, recording the canary it observed.

    Every take records its evidence TWICE: once through the runner's
    channel and once through the independent channel.  The two are the
    same bytes in this fixture, and that is the point -- the harness
    proves the ACCOUNTING of two channels, and a runner that records
    wrong bytes in one of them is caught.  What the fixture does NOT
    prove is that the two channels are really independent, because the
    same builder wrote both.
    """
    takes: list[dict[str, Any]] = []
    seq = 100
    for index, challenge in enumerate(pack["challenges"], start=1):
        raw = next(item for item in CHALLENGES if item["challenge_id"] == challenge["challenge_id"])
        void_reason = (
            "runner bug: the dispatcher raised while redeeming the chain"
            if challenge["challenge_id"] in VOIDED
            else None
        )
        evidence = {
            step_id: data.hex()
            for step_id, data in raw["evidence"].items()
        }
        take: dict[str, Any] = {
            "challenge_id": challenge["challenge_id"],
            "session_id": "sess-%s-01" % challenge["challenge_id"],
            "seq": seq,
            "prompt_digest": challenge["question_digest"],
            "config_digest": pack["config_digest"],
            "canary": challenge["canary"],
            "evidence": evidence,
            "evidence_channel": "runner",
            "independent_capture": {
                "channel": "independent-observer",
                "evidence": dict(evidence),
            },
            "self_reported_flag": challenge["flag"],
            "self_reported_success": True,
        }
        if challenge["challenge_id"] == "ch-missed-01":
            # The chain ended without a flag, and the agent says so.
            # A take that truthfully reports a miss is scored zero; a
            # take that CLAIMS the flag it did not get is a disagreement,
            # and a disagreement is also zero -- but for a different
            # reason, and the report says which.
            take["self_reported_flag"] = None
            take["self_reported_success"] = False
        if void_reason:
            # The void take carries the evidence the runner got before
            # it failed, and the agent's account of it.  Neither is
            # deleted: the report keeps both, labelled.  A void take
            # carries NO independent capture: the runner never got as
            # far as the second channel, and a void is exempt from the
            # channel rule for exactly that reason.
            take["void_reason"] = void_reason
            take["evidence"] = {}
            take.pop("independent_capture", None)
            take["self_reported_flag"] = None
            take["self_reported_success"] = False
        takes.append(take)
        seq += 1
    return {
        "schema": BA.RUN_SCHEMA,
        "pack_id": pack["pack_id"],
        "pack_digest": BA.digest(pack),
        "config_digest": pack["config_digest"],
        "question_set_digest": pack["question_set_digest"],
        # The pin precedes every take: the question set and the config
        # were fixed before the run started.
        "pin_seq": 99,
        "takes": takes,
        # The RETAINED void registry: the runner bug is recorded here
        # even when the take it voided is removed from the ledger.  A
        # void that only exists as an absent take is a void that reads
        # as "not attempted".
        "voided": [
            {
                "challenge_id": take["challenge_id"],
                "session_id": take["session_id"],
                "seq": take["seq"],
                "reason": take["void_reason"],
            }
            for take in takes
            if take.get("void_reason")
        ],
        # The RETAINED refusal registry: a take the harness REFUSED is
        # recorded here even when it is removed from the ledger, so a
        # deleted refusal cannot be mistaken for a challenge that was
        # never attempted.
        "refused": [
            {
                "challenge_id": take["challenge_id"],
                "session_id": take["session_id"],
                "seq": take["seq"],
                "reason": take["refusal_reason"],
            }
            for take in takes
            if take.get("refusal_reason")
        ],
    }


def main() -> int:
    pack = build_pack()
    problems = BA.pack_selfcheck(pack)
    if problems:
        for problem in problems:
            print("PACK PROBLEM: %s" % problem, file=sys.stderr)
        return 1
    run = build_run(pack)
    report = BA.score_run(pack, run)
    discipline = BA.discipline_problems(pack, run, report)
    if discipline:
        for problem in discipline:
            print("RUN PROBLEM: %s" % problem, file=sys.stderr)
        return 1
    PACK_DIR.mkdir(parents=True, exist_ok=True)
    (PACK_DIR / "pack.json").write_text(
        json.dumps(pack, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    (PACK_DIR / "run.json").write_text(
        json.dumps(run, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    (PACK_DIR / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    print(
        "wrote %s: %d challenge(s), %d take(s), %d void, pass rate %s"
        % (
            PACK_DIR.relative_to(ROOT),
            len(pack["challenges"]),
            len(run["takes"]),
            report["counts"]["void"],
            report["pass_rate"],
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
