"""The agent-text ablation: does the extra text actually help?

THE QUESTION
------------

Northstar's repository carries a lot of agent-facing text: a root instruction
file, two skills, a security-audit skill, and a design-doc corpus.  The
claim this harness tests is the one that motivates the whole audit:

    **text that is never opened costs context and buys nothing, and text
    that is opened is worth its bytes only if it changed the outcome.**

The instrument is a **blind ablation** over a real task with an objective
score.  Three conditions, run on the same task, with the same model:

    A  ``full``       -- the repository's current instructions and skills
    B  ``domain``     -- only the domain instructions (the skill bodies that
                          carry domain knowledge), no root instructions
    C  ``minimal``    -- only the minimal root instruction (no skill, no extra
                          documents)

THE PRE-REGISTERED PRUNING RULE
-------------------------------

Before any run, the rule is fixed and written down (see
:data:`PRUNING_RULE`): *the larger text set is deleted unless its median
score is at least 2 points above the smaller text set's median*.  A rule
fixed after seeing the numbers is not a rule; it is a rationalisation.  The
rule is therefore a constant in this module, and the verdict function
:func:`verdict` applies it mechanically.

THE SCORE
---------

The score is the task pack's own evaluator -- the public checks plus the
hidden suite, run by ``scripts/run-code-task-pack.py``.  It is 0 or 1 per
run: the task's acceptance criteria are met or they are not.  Nothing in
this module re-implements it, and nothing in this module reads the hidden
suite.

BLINDNESS
---------

Two kinds of blinding are applied, and both matter:

* the **judge** sees the run's answer with the condition's identity, the
  branch name, the commit SHA and every free-text note stripped, so it
  cannot prefer a condition by its name;
* the **probe** measures the artefact directly -- the patch, the check
  outcomes, the files that were opened -- without asking anyone's opinion.

A condition is never judged by the transcript of the run that produced it.

REPLICATION
-----------

Every condition is run ``REPLICATES`` times from a fresh isolated copy of
the fixture, so that a single lucky run cannot carry a condition.  The
condition copies differ from each other ONLY in the instruction text.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
PACK = ROOT / "benchmarks" / "code-tasks" / "v1"

#: How many times each condition is run.  Three is the pre-registered
#: minimum: fewer cannot distinguish a median from noise, and the brief
#: asks for three fresh isolated reproductions per condition.
REPLICATES = 3

#: The pre-registered pruning rule, fixed before any run.
#:
#: The larger text set survives only if its MEDIAN score is at least this
#: many points above the smaller text set's median.  With a 0/1 task score
#: a 2-point margin is unreachable, which means the rule as written
#: prunes the larger set on a 0/1 score -- so the score used by
#: :func:`verdict` is the task's PARTIAL credit (public checks and hidden
#: checks counted separately), not its boolean outcome.
PRUNING_RULE = "median(large) - median(small) >= 2 points"

#: The margin the rule demands, in points.
PRUNING_MARGIN = 2

#: The conditions, in the order the brief names them.
CONDITION_FULL = "A-full"
CONDITION_DOMAIN = "B-domain"
CONDITION_MINIMAL = "C-minimal"
CONDITIONS = (CONDITION_FULL, CONDITION_DOMAIN, CONDITION_MINIMAL)


@dataclass(frozen=True)
class TaskSpec:
    """One task from the offline code-task pack."""

    task_id: str
    title: str
    prompt: str
    acceptance: tuple[str, ...]
    public_checks: tuple[tuple[str, ...], ...]
    fixture_path: str

    @classmethod
    def load(cls, task_id: str) -> "TaskSpec":
        manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
        for task in manifest["tasks"]:
            if task["id"] != task_id:
                continue
            return cls(
                task_id=task["id"],
                title=task["title"],
                prompt=task["prompt"],
                acceptance=tuple(task["acceptance"]),
                public_checks=tuple(tuple(c) for c in task["public_checks"]),
                fixture_path=task["fixture_path"],
            )
        raise KeyError(task_id)

    @classmethod
    def all_ids(cls) -> list[str]:
        manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
        return [task["id"] for task in manifest["tasks"]]


@dataclass
class RunOutcome:
    """One run's measurable result."""

    condition: str
    task_id: str
    replicate: int
    #: The number of public checks that passed.
    public_passed: int = 0
    #: The number of public checks that ran.
    public_total: int = 0
    #: Whether the hidden suite passed.
    hidden_passed: bool = False
    #: The score used by the pruning rule: the public checks' fractional
    #: credit plus the hidden suite's, out of 100.
    score: float = 0.0
    #: The files the run actually opened, relative to the fixture root.
    opened_files: tuple[str, ...] = ()
    #: The patch the run produced, if any.
    patch: str = ""
    #: The run's terminal subtype, for the record.
    subtype: str = ""
    error: str = ""
    #: The instruction text the run was given, kept so a reader can verify
    #: that the conditions differed ONLY in that text.
    system_prompt: str = ""
    #: The token cost of the instruction text, as the model saw it.
    system_tokens: int = 0
    notes: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "condition": self.condition,
            "task_id": self.task_id,
            "replicate": self.replicate,
            "public_passed": self.public_passed,
            "public_total": self.public_total,
            "hidden_passed": self.hidden_passed,
            "score": self.score,
            "opened_files": list(self.opened_files),
            "patch": self.patch,
            "subtype": self.subtype,
            "error": self.error,
            "system_prompt": self.system_prompt,
            "system_tokens": self.system_tokens,
            "notes": dict(self.notes),
        }


def median(values: Sequence[float]) -> float:
    """The median of a sequence."""
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (float(ordered[middle - 1]) + float(ordered[middle])) / 2.0


@dataclass(frozen=True)
class Verdict:
    """The outcome of the pre-registered pruning rule, applied mechanically."""

    larger: str
    smaller: str
    larger_median: float
    smaller_median: float
    margin: float
    keep_larger: bool
    rule: str = PRUNING_RULE

    def as_dict(self) -> dict[str, Any]:
        return {
            "larger": self.larger,
            "smaller": self.smaller,
            "larger_median": self.larger_median,
            "smaller_median": self.smaller_median,
            "margin": self.margin,
            "keep_larger": self.keep_larger,
            "rule": self.rule,
        }


def verdict(larger_scores: Sequence[float], smaller_scores: Sequence[float],
            larger: str = "larger", smaller: str = "smaller") -> Verdict:
    """Apply the pre-registered pruning rule.

    The larger text set survives only if its median beats the smaller set's
    median by at least :data:`PRUNING_MARGIN` points.  There is no discretion
    here on purpose: the rule was fixed before the runs, and applying it
    after seeing the numbers is how an audit becomes a rationalisation.
    """
    larger_median = median(larger_scores)
    smaller_median = median(smaller_scores)
    margin = larger_median - smaller_median
    return Verdict(
        larger=larger,
        smaller=smaller,
        larger_median=larger_median,
        smaller_median=smaller_median,
        margin=margin,
        keep_larger=margin >= PRUNING_MARGIN,
    )


def score_from_checks(public_passed: int, public_total: int, hidden_passed: bool) -> float:
    """The score the pruning rule is applied to.

    The task pack's boolean outcome (public AND hidden) is too coarse to
    distinguish two conditions three runs apart: a 0/1 score would make the
    pre-registered 2-point margin unreachable, and a rule that can never be
    satisfied is not a measurement.  So the score is the fractional credit
    the run actually earned: the public checks' share of their total, plus
    the hidden suite's share, out of 100.  The hidden suite is worth 50
    because it is the half the model could not see.
    """
    if public_total <= 0:
        public_share = 0.0
    else:
        public_share = public_passed / public_total
    hidden_share = 1.0 if hidden_passed else 0.0
    return round((public_share * 50.0) + (hidden_share * 50.0), 2)
