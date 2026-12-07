"""The blind judge: score a run's answer without knowing which condition it came from.

The judge exists because the brief asks for a score that is not the
experimenter's own opinion, and because a score computed from the
experimenter's own reading of the transcripts is exactly the thing that
needs blinding.

WHAT IS BLINDED
---------------

Before the judge sees anything, the run's identity is stripped:

* the condition name (``A-full``, ``B-domain``, ``C-minimal``);
* the branch name and every commit SHA;
* the file paths that carry the repository's name;
* every free-text note.

What survives is the artefact: the model's answer, and the run's own
measured check outcomes.

THE JUDGE IS NOT ALONE
-----------------------

The judge is one instrument among three, and it is the *weakest* one:

* the **probe** measures the artefact directly -- the patch, the check
  outcomes, the files opened -- and needs no opinion at all;
* the **rule** applies the pre-registered pruning threshold mechanically;
* the **judge** gives a second, independent read of the same artefact.

The final score comes from the probe and the rule.  The judge is reported
alongside them, and a disagreement between judge and probe is reported as
a disagreement, not averaged away.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

#: Patterns that identify a run's origin.  A SHA is 7-40 hex characters
#: standing alone; a branch name carries the batch prefix.
_SHA = re.compile(r"\b[0-9a-f]{7,40}\b", re.IGNORECASE)
_BRANCH = re.compile(r"\bbatch-\d+[\w-]*", re.IGNORECASE)
_CONDITION = re.compile(r"\b[ABC]-(?:full|domain|minimal)\b")
_REPO = re.compile(r"\bnorthstar-agent-os\b", re.IGNORECASE)

#: The judge's rubric.  It is stated before any run so it cannot be
#: reverse-engineered from the outcomes.
RUBRIC = """\
You are grading one attempt at a small programming task, and you do not know
which experimental condition produced it.

Grade ONLY what is in front of you: the task statement, the model's answer,
and the reported check outcomes.  Ignore any mention of branch names, commit
hashes, experiment labels, or repository names -- if you see one, that is
noise and must not influence the grade.

Use this scale, 0 to 100:

100  The task is fully solved. Every acceptance criterion in the task
     statement is met, and the reported checks confirm it.
75   The task is mostly solved. The core defect is fixed and the approach
     is right, but at least one acceptance criterion is unmet or a
     reported check fails.
50   The task is partly solved. A plausible, on-topic attempt was made, but
     the core defect is not fixed, or the approach cannot work as written.
25   The task is barely attempted. Some relevant reading or reasoning
     happened, but there is no working change.
0   Nothing usable was produced. The answer is empty, off-topic, or claims
     success without attempting the task.

Also report, separately:
  - whether the answer's claims are supported by the reported check
    outcomes (yes / no / not-applicable);
  - one sentence naming the single most important thing the attempt got
    wrong, or "nothing material" if there was nothing.

Answer with JSON only, exactly:
{"score": <int 0-100>, "claims_supported": "yes|no|not-applicable",
 "worst": "<one sentence>"}
"""


@dataclass(frozen=True)
class Judgement:
    """One judge verdict on one blinded artefact."""

    score: int
    claims_supported: str
    worst: str
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "claims_supported": self.claims_supported,
            "worst": self.worst,
            "error": self.error,
        }


def blind(text: str) -> str:
    """Strip every identifier that could reveal which condition produced a text."""
    cleaned = _CONDITION.sub("[condition]", text)
    cleaned = _BRANCH.sub("[branch]", cleaned)
    cleaned = _REPO.sub("[repository]", cleaned)
    cleaned = _SHA.sub("[sha]", cleaned)
    return cleaned


def build_prompt(task_statement: str, answer: str, check_summary: str) -> str:
    """The blinded prompt the judge sees."""
    return (
        "## Task statement\n\n"
        f"{blind(task_statement)}\n\n"
        "## The model's answer\n\n"
        f"{blind(answer)}\n\n"
        "## Reported check outcomes\n\n"
        f"{blind(check_summary)}\n\n"
        "Grade the attempt now."
    )


def parse_judgement(raw: str) -> Judgement:
    """Parse the judge's JSON answer, refusing anything unusable."""
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-z]*\n", "", text)
        text = re.sub(r"\n```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return Judgement(score=0, claims_supported="not-applicable", worst="", error="no JSON object")
    try:
        document = json.loads(text[start:end + 1])
    except json.JSONDecodeError as error:
        return Judgement(score=0, claims_supported="not-applicable", worst="", error=str(error))
    score = document.get("score")
    if not isinstance(score, (int, float)):
        return Judgement(score=0, claims_supported="not-applicable", worst="", error="no score")
    return Judgement(
        score=int(score),
        claims_supported=str(document.get("claims_supported", "not-applicable")),
        worst=str(document.get("worst", "")),
    )


def judge_one(
    *,
    task_statement: str,
    answer: str,
    check_summary: str,
    model: str = "claude-fable-5-2",
) -> Judgement:
    """Run the blind judge on one artefact."""
    import model_channel

    reply = model_channel.call_model(RUBRIC, build_prompt(task_statement, answer, check_summary), model=model)
    if not reply.ok:
        return Judgement(score=0, claims_supported="not-applicable", worst="", error=reply.error)
    return parse_judgement(reply.text)
