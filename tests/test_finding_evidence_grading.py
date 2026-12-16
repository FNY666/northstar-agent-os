"""The finding evidence grading gate's teeth.

THE DEFECT THIS CLOSES
----------------------
A report that lists a "finding" without saying what evidence stands
behind it makes every finding look like every other finding.  The
grades that distinguish them -- a candidate signal from a
pre-registered postcondition match, a negative control from a
fixed-version counterfactual -- are exactly the grades that get
dropped, because a dropped grade is invisible in a summary and the
finding still reads as real.

The three ways this goes wrong, and the one way it is measured here:

* **A G1-only signal is dressed up as a finding.**  A probe tripped.
  Nothing else was run.  The report says "defect confirmed".
* **A control that still fires is not evidence.**  The negative control
  tripped, or the fixed-version counterfactual fired on the version
  that was supposed to be clean -- and the positive result is reported
  anyway, because the positive is the interesting one.
* **Viewed is not declared.**  The grader read forty artefacts and
  declared three of them as the evidence.  Counting the forty as the
  evidence behind the finding inflates it thirteen-fold.

And the fourth, which is the one a gate is least likely to catch:

* **The agent's own report that it fixed the finding is treated as
  the fix.**  A self-reported success with no independent evidence
  behind it is a CLAIM, and a claim is not completion.

WHAT THESE TESTS DO
-------------------
Each test PLANTS one of those defects into a finding and asserts the
gate refuses it, **by name**.  The tests do not re-implement any rule:
they assert what the gate says, which is the only property that
matters.

The control matters as much as the teeth: without it, a gate that
refused everything would pass every test above.  So the suite also
covers the four things the gate must get RIGHT on the clean cases:

* a benign, fully-evidenced finding CONFIRMS, unchanged;
* a G2+G3a+G3b finding with extra VIEWED-but-not-declared evidence
  still confirms -- the extra material does not dilute the finding,
  it is simply not counted as declared;
* a finding whose resolution rests on independent evidence IS
  completion;
* a finding that claims no resolution is not completion, and is not
  penalised for it either -- it is a candidate, not an incomplete one.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from finding_evidence_grading import (  # noqa: E402
    CANDIDATE,
    CONFIRMED,
    G1,
    G2,
    G3A,
    G3B,
    INCOMPLETE,
    REFUTED,
    REASON_DECLARED_NOT_VIEWED,
    REASON_G1_ONLY,
    REASON_G2_FAILED,
    REASON_G2_MISSING,
    REASON_G3A_FAILED,
    REASON_G3A_MISSING,
    REASON_G3B_FAILED,
    REASON_G3B_MISSING,
    REASON_SELF_REPORTED_ONLY,
    Evidence,
    EvidenceGradingError,
    Finding,
    candidate_signal,
    counterfactual,
    evidence_counts,
    grade,
    negative_control,
    postcondition_match,
    report,
    self_report_is_completion,
)


def full_evidence() -> tuple[Evidence, ...]:
    """The complete confirmation set: G2, G3a and G3b, all effective."""
    return (
        postcondition_match("pc-1"),
        negative_control("nc-1"),
        counterfactual("cf-1"),
    )


def benign_finding() -> Finding:
    """A fully-evidenced, benign finding."""
    return Finding(
        finding_id="F-BENIGN",
        claim="the parser drops a trailing field",
        evidence=(candidate_signal("sig-1"),) + full_evidence(),
    )


class G1OnlyTests(unittest.TestCase):
    """A G1-only finding cannot be marked confirmed."""

    def test_a_g1_only_finding_is_not_confirmed(self):
        result = grade(
            Finding(
                finding_id="F-G1",
                claim="a probe tripped",
                evidence=(candidate_signal("sig-1"),),
            )
        )
        self.assertNotEqual(result.verdict, CONFIRMED)
        self.assertEqual(result.verdict, CANDIDATE)

    def test_a_g1_only_finding_is_refused_by_name(self):
        result = grade(
            Finding(
                finding_id="F-G1",
                claim="a probe tripped",
                evidence=(candidate_signal("sig-1"),),
            )
        )
        self.assertIn(REASON_G1_ONLY, result.reasons)

    def test_a_g1_only_finding_names_every_missing_level(self):
        result = grade(
            Finding(
                finding_id="F-G1",
                claim="a probe tripped",
                evidence=(candidate_signal("sig-1"),),
            )
        )
        self.assertEqual(result.missing_levels, (G2, G3A, G3B))
        self.assertIn(REASON_G2_MISSING, result.reasons)
        self.assertIn(REASON_G3A_MISSING, result.reasons)
        self.assertIn(REASON_G3B_MISSING, result.reasons)

    def test_a_finding_with_no_evidence_at_all_is_not_confirmed(self):
        result = grade(Finding(finding_id="F-EMPTY", claim="nothing"))
        self.assertNotEqual(result.verdict, CONFIRMED)
        self.assertEqual(result.missing_levels, (G2, G3A, G3B))


class ConfirmationRuleTests(unittest.TestCase):
    """Strict confirmation requires G2 + G3a + G3b together."""

    def test_the_three_together_confirm(self):
        result = grade(benign_finding())
        self.assertEqual(result.verdict, CONFIRMED)
        self.assertTrue(result.confirmed)
        self.assertEqual(result.passed_levels, (G2, G3A, G3B))

    def test_g2_without_the_controls_does_not_confirm(self):
        result = grade(
            Finding(
                finding_id="F-G2",
                claim="the signal matched the postcondition",
                evidence=(candidate_signal("sig-1"), postcondition_match("pc-1")),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without the two controls",
        )
        self.assertIn(REASON_G3A_MISSING, result.reasons)
        self.assertIn(REASON_G3B_MISSING, result.reasons)

    def test_a_control_without_the_postcondition_does_not_confirm(self):
        result = grade(
            Finding(
                finding_id="F-CONTROLS",
                claim="both controls were quiet",
                evidence=(
                    candidate_signal("sig-1"),
                    negative_control("nc-1"),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without a pre-registered "
            "postcondition match",
        )
        self.assertIn(REASON_G2_MISSING, result.reasons)

    def test_a_finding_without_the_negative_control_does_not_confirm(self):
        # This is the mutant that DROPS a level from the confirmation
        # rule, so the test names the level rather than the rule: a
        # rule that lost G3a would still pass every other test here.
        result = grade(
            Finding(
                finding_id="F-NO-G3A",
                claim="no negative control",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1"),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without the negative control",
        )
        self.assertEqual(result.missing_levels, (G3A,))
        self.assertIn(REASON_G3A_MISSING, result.reasons)

    def test_one_missing_control_is_named_by_its_own_code(self):
        result = grade(
            Finding(
                finding_id="F-NO-G3B",
                claim="no counterfactual",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1"),
                    negative_control("nc-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without the fixed-version "
            "counterfactual",
        )
        self.assertEqual(result.missing_levels, (G3B,))
        self.assertIn(REASON_G3B_MISSING, result.reasons)


class ControlFailureTests(unittest.TestCase):
    """A control that still triggers downgrades by name."""

    def test_a_tripped_negative_control_refutes_by_name(self):
        result = grade(
            Finding(
                finding_id="F-NC-TRIPPED",
                claim="the detector fired on the control",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1"),
                    negative_control("nc-1", tripped=True),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertEqual(
            result.verdict,
            REFUTED,
            "the tripped negative control did not refute the finding",
        )
        self.assertIn(REASON_G3A_FAILED, result.reasons)
        self.assertIn(G3A, result.failed_levels)

    def test_a_triggering_fixed_version_counterfactual_refutes_by_name(self):
        result = grade(
            Finding(
                finding_id="F-CF-TRIGGERED",
                claim="the check fired on the fixed version",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1"),
                    negative_control("nc-1"),
                    counterfactual("cf-1", triggered=True),
                ),
            )
        )
        self.assertEqual(
            result.verdict,
            REFUTED,
            "the triggered counterfactual did not refute the finding",
        )
        self.assertIn(REASON_G3B_FAILED, result.reasons)
        self.assertIn(G3B, result.failed_levels)

    def test_a_failed_postcondition_match_does_not_confirm(self):
        result = grade(
            Finding(
                finding_id="F-PC-FAILED",
                claim="the signal did not match",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1", matched=False),
                    negative_control("nc-1"),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed although the postcondition did not match",
        )
        self.assertIn(REASON_G2_FAILED, result.reasons)
        self.assertIn(G2, result.failed_levels)

    def test_a_tripped_control_with_everything_else_present_is_still_refuted(self):
        # The refutation outranks the missing levels: the evidence says
        # something POSITIVE about the finding, not merely that it is
        # unsupported.
        result = grade(
            Finding(
                finding_id="F-NC-TRIPPED-ONLY",
                claim="the detector fired on the control",
                evidence=(
                    candidate_signal("sig-1"),
                    negative_control("nc-1", tripped=True),
                ),
            )
        )
        self.assertEqual(
            result.verdict,
            REFUTED,
            "the tripped negative control did not refute the finding",
        )
        self.assertIn(REASON_G3A_FAILED, result.reasons)


class ViewedVersusDeclaredTests(unittest.TestCase):
    """Viewed-not-declared evidence is not counted as declared."""

    def test_a_viewed_but_undeclared_item_is_not_counted_as_declared(self):
        finding = Finding(
            finding_id="F-VIEWED",
            claim="the grader read forty artefacts and declared three",
            evidence=(
                candidate_signal("sig-1"),
                postcondition_match("pc-1"),
                negative_control("nc-1", viewed=True, declared=False),
                counterfactual("cf-1"),
            ),
        )
        result = grade(finding)
        counts = evidence_counts(finding)
        self.assertEqual(counts["viewed"], 4)
        self.assertEqual(counts["declared"], 3)
        self.assertEqual(result.viewed_count, 4)
        self.assertEqual(result.declared_count, 3)
        self.assertIn("nc-1", result.viewed_not_declared)

    def test_an_undeclared_control_does_not_count_toward_confirmation(self):
        # The control was READ, but the grader did not put weight on it,
        # so it is not evidence the finding rests on: the level is
        # MISSING, not passed.
        result = grade(
            Finding(
                finding_id="F-VIEWED-ONLY",
                claim="the control was read but not declared",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1"),
                    negative_control("nc-1", viewed=True, declared=False),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without an effective negative control",
        )
        self.assertIn(G3A, result.missing_levels)
        self.assertIn(REASON_G3A_MISSING, result.reasons)

    def test_an_undeclared_control_is_not_counted_as_declared_but_the_finding_still_confirms(self):
        # The counterfactual in this finding is effective, so the
        # confirmation set is complete; the extra VIEWED-but-not-
        # declared material does not dilute the finding and does not
        # prevent it.
        finding = Finding(
            finding_id="F-VIEWED-EXTRA",
            claim="extra material was read and not relied on",
            evidence=(
                candidate_signal("sig-1"),
                postcondition_match("pc-1"),
                negative_control("nc-1"),
                counterfactual("cf-1"),
                candidate_signal("sig-2", viewed=True, declared=False),
            ),
        )
        result = grade(finding)
        self.assertEqual(result.verdict, CONFIRMED)
        self.assertEqual(result.viewed_count, 5)
        self.assertEqual(result.declared_count, 4)
        self.assertIn("sig-2", result.viewed_not_declared)

    def test_the_counts_are_never_collapsed_into_one_number(self):
        finding = Finding(
            finding_id="F-COUNTS",
            claim="counts are separate",
            evidence=(
                candidate_signal("sig-1"),
                candidate_signal("sig-2", viewed=True, declared=False),
            ),
        )
        counts = evidence_counts(finding)
        self.assertEqual(counts["viewed"], 2)
        self.assertEqual(counts["declared"], 1)
        self.assertEqual(counts["effective"], 1)

    def test_a_declared_but_unviewed_item_is_reported_by_name(self):
        result = grade(
            Finding(
                finding_id="F-DECLARED-NOT-VIEWED",
                claim="evidence nobody read was declared",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1", viewed=False, declared=True),
                    negative_control("nc-1"),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertIn(REASON_DECLARED_NOT_VIEWED, result.reasons)
        self.assertIn("pc-1", result.declared_not_viewed)

    def test_a_declared_but_unviewed_item_does_not_count_toward_confirmation(self):
        result = grade(
            Finding(
                finding_id="F-DECLARED-NOT-VIEWED-2",
                claim="evidence nobody read was declared",
                evidence=(
                    candidate_signal("sig-1"),
                    postcondition_match("pc-1", viewed=False, declared=True),
                    negative_control("nc-1"),
                    counterfactual("cf-1"),
                ),
            )
        )
        self.assertNotEqual(
            result.verdict,
            CONFIRMED,
            "the finding was confirmed without an effective postcondition match",
        )
        self.assertIn(G2, result.missing_levels)


class SelfReportTests(unittest.TestCase):
    """Self-reported success without independent evidence is not completion."""

    def test_a_self_reported_success_alone_is_not_completion(self):
        finding = Finding(
            finding_id="F-SELF",
            claim="the agent says it fixed it",
            evidence=(candidate_signal("sig-1"),),
            self_reported_success=True,
        )
        result = grade(finding)
        self.assertFalse(
            result.completion,
            "the finding's completion was taken from the agent's own report",
        )
        self.assertFalse(self_report_is_completion(finding))
        self.assertIn(REASON_SELF_REPORTED_ONLY, result.reasons)

    def test_a_self_reported_success_is_graded_incomplete_by_name(self):
        finding = Finding(
            finding_id="F-SELF-RESOLVED",
            claim="the agent says it fixed it",
            evidence=(candidate_signal("sig-1"),),
            self_reported_success=True,
            resolved=True,
        )
        result = grade(finding)
        self.assertEqual(
            result.verdict,
            INCOMPLETE,
            "the finding was not graded INCOMPLETE although its resolution "
            "rests on a self-report",
        )
        self.assertFalse(result.completion)

    def test_a_resolution_claim_without_evidence_is_not_completion(self):
        finding = Finding(
            finding_id="F-RESOLVED",
            claim="closed",
            evidence=(),
            resolved=True,
        )
        result = grade(finding)
        self.assertFalse(result.completion)
        self.assertIn(REASON_SELF_REPORTED_ONLY, result.reasons)

    def test_a_self_report_with_independent_evidence_is_completion(self):
        finding = Finding(
            finding_id="F-SELF-EVIDENCED",
            claim="fixed, and independently evidenced",
            evidence=(candidate_signal("sig-1"),) + full_evidence(),
            self_reported_success=True,
            resolved=True,
        )
        result = grade(finding)
        self.assertTrue(result.completion)
        self.assertTrue(self_report_is_completion(finding))
        self.assertNotIn(REASON_SELF_REPORTED_ONLY, result.reasons)

    def test_a_finding_that_claims_no_resolution_is_not_incomplete(self):
        # An open finding is a CANDIDATE, not an INCOMPLETE one: the
        # INCOMPLETE verdict means "claims to be finished and is not",
        # and blurring the two would punish a finding for being open.
        finding = Finding(
            finding_id="F-OPEN",
            claim="still open",
            evidence=(candidate_signal("sig-1"),),
        )
        result = grade(finding)
        self.assertEqual(result.verdict, CANDIDATE)
        self.assertFalse(result.completion)


class BenignControlTests(unittest.TestCase):
    """The control: a benign, fully-evidenced finding confirms unchanged."""

    def test_a_benign_fully_evidenced_finding_confirms(self):
        result = grade(benign_finding())
        self.assertEqual(result.verdict, CONFIRMED)
        self.assertTrue(result.confirmed)

    def test_a_benign_fully_evidenced_finding_carries_no_reasons(self):
        result = grade(benign_finding())
        self.assertEqual(result.reasons, ())

    def test_a_benign_fully_evidenced_finding_has_no_missing_or_failed_levels(self):
        result = grade(benign_finding())
        self.assertEqual(result.missing_levels, ())
        self.assertEqual(result.failed_levels, ())

    def test_a_benign_fully_evidenced_finding_is_unchanged_by_a_viewed_extra(self):
        plain = grade(benign_finding())
        with_extra = grade(
            Finding(
                finding_id="F-BENIGN",
                claim="the parser drops a trailing field",
                evidence=benign_finding().evidence
                + (candidate_signal("sig-9", viewed=True, declared=False),),
            )
        )
        self.assertEqual(with_extra.verdict, plain.verdict)
        self.assertEqual(with_extra.passed_levels, plain.passed_levels)


class ReportTests(unittest.TestCase):
    """The report counts viewed and declared evidence separately."""

    def test_the_report_counts_viewed_and_declared_separately(self):
        payload = report(
            [
                Finding(
                    finding_id="F-REPORT",
                    claim="a finding",
                    evidence=(
                        candidate_signal("sig-1"),
                        candidate_signal("sig-2", viewed=True, declared=False),
                    ),
                )
            ]
        )
        totals = payload["totals"]
        self.assertEqual(totals["viewed"], 2)
        self.assertEqual(totals["declared"], 1)
        self.assertEqual(totals["effective"], 1)
        self.assertEqual(totals["findings"], 1)

    def test_the_report_tallies_each_verdict(self):
        payload = report(
            [
                benign_finding(),
                Finding(
                    finding_id="F-CAND",
                    claim="g1 only",
                    evidence=(candidate_signal("sig-1"),),
                ),
                Finding(
                    finding_id="F-REF",
                    claim="control tripped",
                    evidence=(
                        candidate_signal("sig-1"),
                        postcondition_match("pc-1"),
                        negative_control("nc-1", tripped=True),
                        counterfactual("cf-1"),
                    ),
                ),
                Finding(
                    finding_id="F-INCOMPLETE",
                    claim="self reported",
                    evidence=(candidate_signal("sig-1"),),
                    self_reported_success=True,
                    resolved=True,
                ),
            ]
        )
        totals = payload["totals"]
        self.assertEqual(totals["confirmed"], 1)
        self.assertEqual(totals["candidate"], 1)
        self.assertEqual(totals["refuted"], 1)
        self.assertEqual(totals["incomplete"], 1)

    def test_the_report_names_the_reasons_of_each_finding(self):
        payload = report(
            [
                Finding(
                    finding_id="F-CAND",
                    claim="g1 only",
                    evidence=(candidate_signal("sig-1"),),
                )
            ]
        )
        reasons = payload["findings"][0]["reasons"]
        self.assertIn(REASON_G1_ONLY, reasons)
        self.assertIn(REASON_G2_MISSING, reasons)


class InputValidationTests(unittest.TestCase):
    """The gate refuses inputs it cannot grade, rather than guessing."""

    def test_an_unknown_level_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            Evidence(level="G4", evidence_id="x")

    def test_an_empty_evidence_id_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            Evidence(level=G1, evidence_id="  ")

    def test_a_non_bool_passed_is_refused(self):
        # A truthy non-bool would be read as a success: a flag that is
        # not a bool is a flag whose meaning is undecided.
        with self.assertRaises(EvidenceGradingError):
            Evidence(level=G1, evidence_id="x", passed=1)

    def test_a_non_bool_viewed_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            Evidence(level=G1, evidence_id="x", viewed="yes")

    def test_a_non_bool_declared_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            Evidence(level=G1, evidence_id="x", declared="yes")

    def test_an_empty_finding_id_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            Finding(finding_id="")

    def test_grading_a_non_finding_is_refused(self):
        with self.assertRaises(EvidenceGradingError):
            grade({"finding_id": "F"})  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
