"""Finding evidence grading: G1 / G2 / G3a / G3b, and what a verdict may say.

Marker: W1-P0POOL2-20261217-0124 -- keyword-pool batch-2 queued row 8, the
**finding evidence grading gate** (the 15:31 P0-2 slice).

WHAT THIS IS
-------------
A *finding* is a claim that something is wrong: a defect, a vulnerability,
a regression, a violation of a stated invariant.  Somewhere between "a
model said it saw a bug" and "the bug is confirmed" there are several
grades of evidence, and the grades are what a reader needs in order to
know how much weight a finding may carry.

This module makes those grades **machine-checkable**.  It defines four
evidence levels and the one rule that combines them:

* **G1 -- candidate signal.**  Something was observed that *looks* like a
  defect: a probe tripped, a log line matched, an assertion failed, a
  reviewer said so.  A G1 signal on its own is a **candidate**, and a
  candidate is **not a finding**.  It is the beginning of one.
* **G2 -- pre-registered postcondition match.**  The signal was matched
  against a postcondition that was **registered BEFORE the run**, by
  name, and the match was checked against that registration.  G2 says:
  the thing that happened is the thing that was said beforehand would
  happen.  Without the registration, a signal can be re-described after
  the fact to fit whatever was observed -- which is why G2 is not "a
  signal that looks convincing" but "a signal that matches a
  postcondition someone committed to in advance".
* **G3a -- negative control.**  A control that **should not** trip was
  run through the same detector and **did not** trip.  A detector that
  fires on everything has no discriminating power, so the control is
  what makes a positive meaningful.
* **G3b -- fixed-version counterfactual.**  The same check was run
  against a version of the target **known to be fixed**, and the check
  **did not** fire there.  This is what separates "the defect is
  present" from "the check is sensitive to this defect at all".

**The confirmation rule.**  A finding is **CONFIRMED** only when G2,
G3a and G3b are all present and all pass.  Any one of them missing
downgrades, and any one of them FAILING downgrades further and names
the one that failed.  A G1-only finding is **never** confirmed.

**Viewed is not declared.**  The gate distinguishes three things:

* **VIEWED** -- the grader *read* the item.  Reading is a fact about the
  grader's attention.
* **DECLARED** -- the grader *declared* the item as the evidence the
  finding rests on.  Declaring is a commitment.
* **EFFECTIVE** -- the item was viewed AND declared: it is evidence the
  finding actually rests on.

The counts of viewed and declared evidence are reported **separately**
and are never collapsed into one number.  An item that was viewed but
not declared is evidence the grader has seen and has *chosen not to rely
on*; counting it as declared would inflate the evidence behind a
finding with material the grader explicitly did not put weight on.  And
an item that was declared but never viewed is worse than either: it is a
claim about evidence nobody looked at, and it is reported by name.

Only EFFECTIVE items count toward the confirmation rule.  An item the
grader declined to declare is not evidence the finding rests on, and an
item nobody read is not evidence at all.

**Self-reported success is not completion.**  A finding's *resolution*
may be reported by the agent that produced it.  A self-report of
success is a **claim**, and it is not completion unless independent
evidence says so.  The gate says so by name, and refuses the
completion.

THE MODULE'S SHAPE
------------------
Everything here is **data and pure functions**.  There is no clock, no
network, no filesystem, no randomness.  The same inputs give the same
verdict, which is what makes the gate testable offline and what makes a
report about it reproducible.

The vocabulary is deliberately small:

* :class:`Evidence` -- one piece of evidence: its level, its id, what
  it shows, and whether it was viewed and/or declared.
* :class:`Finding` -- a candidate finding: the claim, the evidence
  items, and any self-reported success.
* :class:`Grade` -- the result of grading one finding: the verdict, the
  levels that PASS, the levels that FAIL, the levels that are MISSING,
  and the reasons, each **by name**.

The four constructors (:func:`candidate_signal`, :func:`postcondition_match`,
:func:`negative_control`, :func:`counterfactual`) exist so that the
sense of ``passed`` cannot be inverted by a caller: a control that
**tripped** is a control that failed, and the constructor takes the
tripping, not the passing.

THE VERDICTS
-------------
``CONFIRMED``
    G2, G3a and G3b are all present, all effective, and all pass.
``CANDIDATE``
    The finding has a G1 signal but the confirmation rule is not met.
    This is the verdict a G1-only finding gets, and it says "keep
    looking", not "this is settled".
``REFUTED``
    The evidence positively contradicts the finding -- a G3a control
    that DID trip, or a G3b counterfactual that DID fire on the fixed
    version.  This is stronger than "not confirmed": the evidence says
    the finding is wrong, and it says so by name.
``INCOMPLETE``
    The finding claims a resolution, but the resolution rests on a
    self-report with no independent evidence behind it.

THE REASON CODES
----------------
Every downgrade carries a reason **by name**, so a report can name the
specific gap rather than saying "insufficient evidence":

* ``evidence-g1-only`` -- a candidate signal and nothing else.
* ``evidence-g2-missing`` -- no effective pre-registered postcondition
  match.
* ``evidence-g3a-missing`` -- no effective negative control.
* ``evidence-g3b-missing`` -- no effective fixed-version counterfactual.
* ``evidence-g2-failed`` -- the signal does not match the
  pre-registered postcondition.
* ``evidence-g3a-failed`` -- the negative control tripped: the detector
  fires on what should not fire.
* ``evidence-g3b-failed`` -- the fixed-version counterfactual fired:
  the check is not sensitive to this defect.
* ``evidence-declared-but-not-viewed`` -- a declared item that was never
  read.
* ``evidence-self-reported-success-only`` -- the resolution rests on a
  self-report with no independent evidence.

WHAT THIS IS NOT
----------------
This module grades **evidence**, not truth.  A finding can be
confirmed and still be wrong: the postcondition may have been
registered wrongly, the control may have been weak, and the
counterfactual may have been run against a version that was fixed in
an unrelated way.  Confirmation here means *the evidence meets the
stated bar*, and nothing more.  The limits are named in the design
document, and the module says so in its own words.

Everything here is offline and deterministic.  No network, no clock
reads, no filesystem.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

VERSION = "finding-evidence-grading.v1"


# -- the levels --------------------------------------------------------------

#: The four evidence levels.  The names are the vocabulary the report
#: and the gate both use, and they are spelled exactly as the levels
#: are named in the slice brief.
G1 = "G1"  # candidate signal
G2 = "G2"  # pre-registered postcondition match
G3A = "G3a"  # negative control
G3B = "G3b"  # fixed-version counterfactual

#: The levels the confirmation rule requires, in the order they are
#: reported.  G1 is NOT among them: a candidate signal is what every
#: finding has, and requiring it would make the rule vacuous.
CONFIRMATION_LEVELS: tuple[str, ...] = (G2, G3A, G3B)

#: Every level, G1 first.
LEVELS: tuple[str, ...] = (G1, G2, G3A, G3B)

#: The levels that are **controls** rather than positive evidence: a
#: control that fires is a REFUTATION, not a confirmation.
CONTROL_LEVELS: frozenset[str] = frozenset({G3A, G3B})


# -- the verdicts ------------------------------------------------------------

#: G2 + G3a + G3b, all present, all effective, and all passing.
CONFIRMED = "CONFIRMED"

#: A G1 signal with the confirmation rule unmet.  The finding is real as
#: a *candidate* and nothing more.
CANDIDATE = "CANDIDATE"

#: The evidence positively contradicts the finding.
REFUTED = "REFUTED"

#: The finding claims a resolution, but the resolution rests on a
#: self-report with no independent evidence behind it.
INCOMPLETE = "INCOMPLETE"

VERDICTS: tuple[str, ...] = (CONFIRMED, CANDIDATE, REFUTED, INCOMPLETE)


# -- the reason codes --------------------------------------------------------

REASON_G1_ONLY = "evidence-g1-only"
REASON_G2_MISSING = "evidence-g2-missing"
REASON_G3A_MISSING = "evidence-g3a-missing"
REASON_G3B_MISSING = "evidence-g3b-missing"
REASON_G2_FAILED = "evidence-g2-failed"
REASON_G3A_FAILED = "evidence-g3a-failed"
REASON_G3B_FAILED = "evidence-g3b-failed"
REASON_DECLARED_NOT_VIEWED = "evidence-declared-but-not-viewed"
REASON_SELF_REPORTED_ONLY = "evidence-self-reported-success-only"

#: The reason a level contributes when it is MISSING.  The keys are the
#: levels; the value is the reason code.
MISSING_REASONS: Mapping[str, str] = {
    G2: REASON_G2_MISSING,
    G3A: REASON_G3A_MISSING,
    G3B: REASON_G3B_MISSING,
}

#: The reason a level contributes when it is present but FAILED.  The
#: keys are the levels; the value is the reason code.
FAILED_REASONS: Mapping[str, str] = {
    G2: REASON_G2_FAILED,
    G3A: REASON_G3A_FAILED,
    G3B: REASON_G3B_FAILED,
}


class EvidenceGradingError(ValueError):
    """The inputs could not be graded."""


# -- the evidence ------------------------------------------------------------


@dataclass(frozen=True)
class Evidence:
    """One piece of evidence offered for a finding.

    ``level``
        One of :data:`LEVELS`.  A G1 item is a candidate signal; a G2
        item is a postcondition match; a G3a item is a negative
        control; a G3b item is a fixed-version counterfactual.

    ``evidence_id``
        The item's own name.  Two items with the same id are the same
        item, which is how a duplicate declaration is detected.

    ``passed``
        Whether the item MET its own bar.  The sense is fixed by the
        level: a G2 item passes when the signal matched the
        pre-registered postcondition; a G3a item passes when the
        control did **not** trip; a G3b item passes when the check did
        **not** fire on the fixed version.  So ``passed=False`` on a
        control means the control tripped -- which is the defect in the
        CHECK, not a confirmation.

    ``viewed``
        Whether the grader READ this item.  Viewing is a fact about
        the grader's attention.

    ``declared``
        Whether the grader DECLARED this item as the evidence the
        finding rests on.  Declaring is a commitment, and it is counted
        separately from viewing throughout.

    ``note``
        Free text for a human reader.  It is never read by the gate.
    """

    level: str
    evidence_id: str
    passed: bool = True
    viewed: bool = False
    declared: bool = False
    note: str = ""

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise EvidenceGradingError(
                "unknown evidence level %r; expected one of %s"
                % (self.level, ", ".join(LEVELS))
            )
        if not isinstance(self.evidence_id, str) or not self.evidence_id.strip():
            raise EvidenceGradingError("evidence must carry a non-empty id")
        if not isinstance(self.passed, bool):
            raise EvidenceGradingError("evidence 'passed' must be a bool")
        if not isinstance(self.viewed, bool):
            raise EvidenceGradingError("evidence 'viewed' must be a bool")
        if not isinstance(self.declared, bool):
            raise EvidenceGradingError("evidence 'declared' must be a bool")
        if not isinstance(self.note, str):
            raise EvidenceGradingError("evidence 'note' must be a string")

    @property
    def effective(self) -> bool:
        """Whether this item is evidence the finding actually rests on.

        That means it was VIEWED (somebody read it) and DECLARED (the
        grader put weight on it).  Neither alone is enough.
        """
        return self.viewed and self.declared

    def as_dict(self) -> dict[str, object]:
        return {
            "level": self.level,
            "evidence_id": self.evidence_id,
            "passed": self.passed,
            "viewed": self.viewed,
            "declared": self.declared,
        }


# -- the constructors --------------------------------------------------------


def candidate_signal(
    evidence_id: str,
    *,
    viewed: bool = True,
    declared: bool = True,
    note: str = "",
) -> Evidence:
    """A G1 candidate signal.

    The signal itself always "passes" -- it is an observation, and the
    question of whether it is a *defect* is what the other levels
    decide.  A signal that is not confirmed is a candidate, and the
    verdict says so.
    """
    return Evidence(
        level=G1,
        evidence_id=evidence_id,
        passed=True,
        viewed=viewed,
        declared=declared,
        note=note,
    )


def postcondition_match(
    evidence_id: str,
    *,
    matched: bool = True,
    viewed: bool = True,
    declared: bool = True,
    note: str = "",
) -> Evidence:
    """A G2 pre-registered postcondition match.

    ``matched=False`` means the signal did **not** match the
    postcondition that was registered before the run -- which is a
    failed G2, named ``evidence-g2-failed``.
    """
    return Evidence(
        level=G2,
        evidence_id=evidence_id,
        passed=matched,
        viewed=viewed,
        declared=declared,
        note=note,
    )


def negative_control(
    evidence_id: str,
    *,
    tripped: bool = False,
    viewed: bool = True,
    declared: bool = True,
    note: str = "",
) -> Evidence:
    """A G3a negative control.

    ``tripped=True`` means the control -- which should NOT have fired
    -- fired anyway.  That is a failed G3a, named
    ``evidence-g3a-failed``, and it REFUTES the finding: a detector
    that fires on everything has no discriminating power.
    """
    return Evidence(
        level=G3A,
        evidence_id=evidence_id,
        passed=not tripped,
        viewed=viewed,
        declared=declared,
        note=note,
    )


def counterfactual(
    evidence_id: str,
    *,
    triggered: bool = False,
    viewed: bool = True,
    declared: bool = True,
    note: str = "",
) -> Evidence:
    """A G3b fixed-version counterfactual.

    ``triggered=True`` means the check fired on the version that is
    known to be fixed.  That is a failed G3b, named
    ``evidence-g3b-failed``, and it REFUTES the finding: the check is
    not sensitive to this defect at all.
    """
    return Evidence(
        level=G3B,
        evidence_id=evidence_id,
        passed=not triggered,
        viewed=viewed,
        declared=declared,
        note=note,
    )


# -- the finding -------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """A candidate finding, and the evidence offered for it.

    ``finding_id``
        The finding's name.

    ``claim``
        What the finding asserts.

    ``evidence``
        The items offered.  Order does not matter; the gate sorts by
        level.

    ``self_reported_success``
        The agent's own report that the finding was fixed.  A truthy
        value is a CLAIM, and it is never completion on its own.

    ``resolved``
        Whether the finding is claimed to be resolved.  It is a claim
        too, and it is the same claim.
    """

    finding_id: str
    claim: str = ""
    evidence: tuple[Evidence, ...] = ()
    self_reported_success: bool = False
    resolved: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.finding_id, str) or not self.finding_id.strip():
            raise EvidenceGradingError("a finding must carry a non-empty id")
        object.__setattr__(self, "evidence", tuple(self.evidence))
        for item in self.evidence:
            if not isinstance(item, Evidence):
                raise EvidenceGradingError(
                    "finding %r carries something that is not an Evidence: %r"
                    % (self.finding_id, item)
                )
        if not isinstance(self.self_reported_success, bool):
            raise EvidenceGradingError("'self_reported_success' must be a bool")
        if not isinstance(self.resolved, bool):
            raise EvidenceGradingError("'resolved' must be a bool")

    def by_level(self, level: str) -> tuple[Evidence, ...]:
        """Every item at ``level``, in the order given."""
        return tuple(item for item in self.evidence if item.level == level)

    @property
    def effective(self) -> tuple[Evidence, ...]:
        """The items that are evidence the finding actually rests on."""
        return tuple(item for item in self.evidence if item.effective)

    @property
    def claims_resolution(self) -> bool:
        """Whether the finding claims to have been resolved.

        Either flag is a claim: ``resolved`` says the finding is
        closed, ``self_reported_success`` says the agent says it fixed
        it.  Neither is evidence.
        """
        return bool(self.resolved or self.self_reported_success)


# -- the grade ---------------------------------------------------------------


@dataclass(frozen=True)
class Grade:
    """The grading of one finding.

    ``verdict``
        One of :data:`VERDICTS`.

    ``passed_levels``
        The confirmation levels that are present, effective and
        passing.

    ``failed_levels``
        The confirmation levels that are present, effective and NOT
        passing.  A failed control is a refutation.

    ``missing_levels``
        The confirmation levels with no effective evidence.

    ``reasons``
        The reason codes, each **by name**, in a stable order.

    ``viewed_count`` / ``declared_count``
        How many evidence items were VIEWED and how many were
        DECLARED.  They are counted **separately** and are never
        collapsed into one number.

    ``effective_count``
        How many items were both viewed and declared -- the evidence
        the finding actually rests on.

    ``viewed_not_declared``
        The ids of the items that were viewed but not declared.  These
        are counted as viewed and are **not** counted as declared.

    ``declared_not_viewed``
        The ids of the items that were declared but not viewed.  This
        is a defect in its own right and it is reported by name.

    ``completion``
        Whether the finding counts as **completed** -- its resolution
        independently evidenced.  A self-reported success with no
        independent evidence behind it is not completion.
    """

    verdict: str
    passed_levels: tuple[str, ...] = ()
    failed_levels: tuple[str, ...] = ()
    missing_levels: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    viewed_count: int = 0
    declared_count: int = 0
    effective_count: int = 0
    viewed_not_declared: tuple[str, ...] = ()
    declared_not_viewed: tuple[str, ...] = ()
    completion: bool = False

    @property
    def confirmed(self) -> bool:
        """Whether the verdict is :data:`CONFIRMED`."""
        return self.verdict == CONFIRMED

    def as_dict(self) -> dict[str, object]:
        return {
            "verdict": self.verdict,
            "passed_levels": list(self.passed_levels),
            "failed_levels": list(self.failed_levels),
            "missing_levels": list(self.missing_levels),
            "reasons": list(self.reasons),
            "viewed_count": self.viewed_count,
            "declared_count": self.declared_count,
            "effective_count": self.effective_count,
            "viewed_not_declared": list(self.viewed_not_declared),
            "declared_not_viewed": list(self.declared_not_viewed),
            "completion": self.completion,
        }


# -- the gate ----------------------------------------------------------------


def _level_state(items: Sequence[Evidence]) -> tuple[bool, bool]:
    """A level's state as (present, passed).

    Only EFFECTIVE items count: an item the grader viewed but did not
    declare is not evidence the finding rests on, and an item the
    grader declared but nobody read is not evidence at all.

    A level is PRESENT when at least one effective item sits at it.  It
    PASSES when every effective item at that level passes: one failing
    control at a level makes the level fail, because a level that has
    both a passing and a failing control has established nothing.
    """
    effective = [item for item in items if item.effective]
    if not effective:
        return False, False
    return True, all(item.passed for item in effective)


def grade(finding: Finding) -> Grade:
    """Grade one finding against the confirmation rule.

    The rule, in full:

    1. **G2 + G3a + G3b must be present, effective and all pass.**
       Any one missing, or any one failing, means the finding is not
       confirmed, and the gap is named.
    2. **A G3a that failed or a G3b that failed REFUTES the finding.**
       The evidence positively contradicts it, not merely fails to
       support it.
    3. **A G1-only finding is a CANDIDATE**, and the reason says so by
       name.
    4. **A declared item that was never viewed** is reported by name:
       it is a claim about evidence nobody looked at.
    5. **Self-reported success without independent evidence is not
       completion.**  A finding whose only support for its resolution
       is the agent's own report is graded :data:`INCOMPLETE`.
    """
    if not isinstance(finding, Finding):
        raise EvidenceGradingError("grade() takes a Finding, not %r" % (finding,))

    passed_levels: list[str] = []
    failed_levels: list[str] = []
    missing_levels: list[str] = []
    reasons: list[str] = []

    for level in CONFIRMATION_LEVELS:
        present, passed = _level_state(finding.by_level(level))
        if not present:
            missing_levels.append(level)
            reasons.append(MISSING_REASONS[level])
        elif passed:
            passed_levels.append(level)
        else:
            failed_levels.append(level)
            reasons.append(FAILED_REASONS[level])

    viewed = [item for item in finding.evidence if item.viewed]
    declared = [item for item in finding.evidence if item.declared]
    effective = finding.effective
    viewed_not_declared = tuple(
        item.evidence_id
        for item in finding.evidence
        if item.viewed and not item.declared
    )
    declared_not_viewed = tuple(
        item.evidence_id
        for item in finding.evidence
        if item.declared and not item.viewed
    )
    if declared_not_viewed:
        reasons.append(REASON_DECLARED_NOT_VIEWED)

    # A G1-ONLY finding -- one whose only effective level is the
    # candidate signal -- is named by its own reason code.  It is the
    # single most important downgrade in the gate, because a G1 signal
    # with nothing behind it is what a report dresses up as a finding.
    effective_levels = {item.level for item in effective}
    if effective_levels == {G1}:
        reasons.insert(0, REASON_G1_ONLY)

    # The verdict.  A failed CONTROL is a refutation and outranks the
    # "not confirmed" cases, because the evidence says something
    # POSITIVE about the finding rather than merely failing to support
    # it.
    if G3A in failed_levels or G3B in failed_levels:
        verdict = REFUTED
    elif finding.claims_resolution and (missing_levels or failed_levels):
        verdict = INCOMPLETE
    elif not missing_levels and not failed_levels:
        verdict = CONFIRMED
    else:
        verdict = CANDIDATE

    # Completion.  A self-reported success is a claim; completion needs
    # independent evidence behind it.  The independent evidence is the
    # confirmation set -- a resolution that rests on G2 + G3a + G3b
    # passing is independently evidenced; one that rests on the
    # agent's own word is not.
    independently_evidenced = (
        finding.claims_resolution
        and not missing_levels
        and not failed_levels
        and not declared_not_viewed
    )
    if finding.claims_resolution and not independently_evidenced:
        reasons.append(REASON_SELF_REPORTED_ONLY)
    completion = independently_evidenced

    return Grade(
        verdict=verdict,
        passed_levels=tuple(passed_levels),
        failed_levels=tuple(failed_levels),
        missing_levels=tuple(missing_levels),
        reasons=tuple(reasons),
        viewed_count=len(viewed),
        declared_count=len(declared),
        effective_count=len(effective),
        viewed_not_declared=viewed_not_declared,
        declared_not_viewed=declared_not_viewed,
        completion=completion,
    )


def grade_all(findings: Iterable[Finding]) -> tuple[Grade, ...]:
    """Grade every finding, in the order given."""
    return tuple(grade(finding) for finding in findings)


# -- the report --------------------------------------------------------------


def evidence_counts(finding: Finding) -> dict[str, int]:
    """How many items were VIEWED, DECLARED and EFFECTIVE.

    The three counts are **separate** and are never added together:
    the report says "viewed N, declared M, effective K" and never "N
    evidence items".  An item that was viewed but not declared is
    counted in the first number and not in the second, which is the
    whole point of the distinction.
    """
    return {
        "viewed": sum(1 for item in finding.evidence if item.viewed),
        "declared": sum(1 for item in finding.evidence if item.declared),
        "effective": sum(1 for item in finding.evidence if item.effective),
    }


def report(findings: Iterable[Finding]) -> dict[str, object]:
    """A report over a set of findings.

    The report states, per finding: the verdict, the levels that passed,
    failed and are missing, the reason codes by name, the VIEWED,
    DECLARED and EFFECTIVE counts separately, and whether the finding
    counts as completed.  It also states the totals -- how many findings
    were CONFIRMED, how many are candidates, how many were refuted, how
    many are incomplete -- and the counts of viewed and declared
    evidence across the whole set.
    """
    graded = grade_all(findings)
    tally = {verdict: 0 for verdict in VERDICTS}
    viewed_total = 0
    declared_total = 0
    effective_total = 0
    entries: list[dict[str, object]] = []
    for finding, result in zip(findings, graded):
        tally[result.verdict] = tally.get(result.verdict, 0) + 1
        counts = evidence_counts(finding)
        viewed_total += counts["viewed"]
        declared_total += counts["declared"]
        effective_total += counts["effective"]
        entries.append(
            {
                "finding_id": finding.finding_id,
                "claim": finding.claim,
                "verdict": result.verdict,
                "passed_levels": list(result.passed_levels),
                "failed_levels": list(result.failed_levels),
                "missing_levels": list(result.missing_levels),
                "reasons": list(result.reasons),
                "viewed": counts["viewed"],
                "declared": counts["declared"],
                "effective": counts["effective"],
                "viewed_not_declared": list(result.viewed_not_declared),
                "declared_not_viewed": list(result.declared_not_viewed),
                "completion": result.completion,
            }
        )
    return {
        "version": VERSION,
        "totals": {
            "findings": len(graded),
            "confirmed": tally[CONFIRMED],
            "candidate": tally[CANDIDATE],
            "refuted": tally[REFUTED],
            "incomplete": tally[INCOMPLETE],
            "viewed": viewed_total,
            "declared": declared_total,
            "effective": effective_total,
        },
        "findings": entries,
    }


# -- the self-report ---------------------------------------------------------


def self_report_is_completion(finding: Finding) -> bool:
    """Is this finding's resolution independently evidenced?

    The answer is NO for a self-reported success with nothing behind
    it, and NO for a finding that claims no resolution at all.  The
    function exists so that a caller cannot quietly treat the agent's
    own word as completion by forgetting to ask.
    """
    return grade(finding).completion
