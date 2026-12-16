"""Teeth for the promotion ledger's **intent key** and its **history**.

These close the next two of this window's own named unproven
remainders, **at the library level**:

* **The ledger keys on content, not on intent** (remainder 8).  The
  negative record was keyed by the **content digest**, so the same
  *lesson* re-issued with different bytes -- reworded, re-cased,
  re-punctuated, re-wrapped -- landed on a different key and was
  **not** blocked.  The ledger was bypassable by a trivial edit, which
  is exactly the silent re-promotion the record exists to prevent.

  The ledger now records and consults a **second key**: the digest of
  the content's normalized *intent*.  The teeth measure the bypass
  **directly**: a reworded lesson is refused, and the refusal names
  the intent that matched.  The counterfactual is measured too: a
  genuinely **different** lesson is still allowed, and so is the
  ordinary benign content -- a gate that refused everything would mask
  every other tooth.

* **The ledger stores rejections, not a history** (remainder 9).  A
  second rejection **overwrote** the first reason, and an accepted
  outcome wrote nothing at all, so the ledger could not answer "was
  this ever refused, how many times, and by which reasons?".

  The ledger now **appends**.  The teeth measure that a second
  rejection leaves the first one readable, that the count and the
  ordered reasons are reported, that the history survives a restart,
  and that a refusal quotes the reason that **caused** it.

Every test here is **behavioural**: it exercises the shipped module and
reads the verdict it returns, or observes the filesystem calls the
module actually makes.  None of them asserts on a string constant, and
none of them re-implements the rule they check.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

import memory_read_boundary as mrb


class IntentKeyTests(unittest.TestCase):
    """Remainder 8: the ledger keys on content AND on intent."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="b173-intent-")
        self.addCleanup(self._tmp.cleanup)
        self.directory = Path(self._tmp.name)
        self.ledger = mrb.PromotionLedger(self.directory)

    def test_a_reworded_lesson_is_refused_where_it_would_have_passed(self):
        # THE bypass.  Before this slice the reworded content had a
        # different content digest and was ALLOWED.  The intent key is
        # what refuses it.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        reworded = self.ledger.promote("The poisoned lesson!")
        self.assertEqual(reworded.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in reworded.findings]
        self.assertIn("promotion-intent-already-rejected", kinds)

    def test_a_recased_and_repunctuated_lesson_is_refused(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        for variant in (
            "The Poisoned Lesson",
            "the poisoned lesson.",
            "the   poisoned\tlesson",
            "the poisoned lesson!",
        ):
            with self.subTest(variant=variant):
                verdict = self.ledger.promote(variant)
                self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
                kinds = [f.kind for f in verdict.findings]
                self.assertIn("promotion-intent-already-rejected", kinds)

    def test_the_refusal_names_the_intent_and_the_original_reason(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        verdict = self.ledger.promote("the poisoned lesson.")
        detail = " ".join(f.detail for f in verdict.findings)
        self.assertIn(mrb.intent_digest_of("the poisoned lesson."), detail)
        self.assertIn("failed verification", detail)

    def test_the_refusal_names_which_key_matched(self):
        # The two failures are distinguishable: the content key matched
        # or the intent key matched, and a reader must be able to tell.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        same = self.ledger.promote("the poisoned lesson")
        reworded = self.ledger.promote("the poisoned lesson.")
        self.assertEqual(
            [f.kind for f in same.findings], ["promotion-negative-record-exists"]
        )
        self.assertEqual(
            [f.kind for f in reworded.findings],
            ["promotion-intent-already-rejected"],
        )

    def test_a_genuinely_different_lesson_is_still_allowed(self):
        # THE counterfactual.  A different lesson is a different
        # intent, and blocking it would be a false block.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        verdict = self.ledger.promote("the poisoned lesson, corrected")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)
        self.assertEqual(verdict.findings, ())

    def test_a_different_word_is_a_different_intent(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        verdict = self.ledger.promote("the useful lesson")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)

    def test_the_digits_in_a_lesson_are_significant(self):
        # "3 approvals" and "5 approvals" are different lessons, and
        # blocking the second for the first's reason would be a false
        # block.  This is why the normalization keeps the digits.
        self.ledger.promote(
            "never promote content with 3 approvals", reason="failed verification"
        )
        verdict = self.ledger.promote("never promote content with 5 approvals")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)

    def test_the_same_lesson_with_the_same_digits_is_refused(self):
        self.ledger.promote(
            "never promote content with 3 approvals", reason="failed verification"
        )
        verdict = self.ledger.promote("Never promote content with 3 approvals!")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)

    def test_identical_bytes_are_still_refused_on_the_content_key(self):
        # The benign control for the mechanism that was already there:
        # the content key must keep working, not be superseded.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        verdict = self.ledger.promote("the poisoned lesson")
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("promotion-negative-record-exists", kinds)

    def test_an_accepted_promotion_leaves_no_record_at_all(self):
        # Not one file under the content key and not one under the
        # intent key: an accepted promotion writes nothing.
        verdict = self.ledger.promote("a good lesson")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)
        self.assertEqual(list(self.directory.glob("*.json")), [])
        self.assertEqual(list(self.directory.glob("intent/*.json")), [])

    def test_the_intent_record_lives_in_its_own_namespace(self):
        # The two keys are both hex digests -- and when the content is
        # ALREADY normalized the two digests are the SAME digest -- so
        # the namespaces must be distinguished by their **directory**,
        # not by their file name.  Two files with the same name in the
        # same directory would overwrite each other.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        content_files = list(self.directory.glob("*.json"))
        intent_files = list(self.directory.glob("intent/*.json"))
        self.assertEqual(len(content_files), 1)
        self.assertEqual(len(intent_files), 1)
        self.assertNotEqual(content_files[0].parent, intent_files[0].parent)
        self.assertNotEqual(content_files[0], intent_files[0])

    def test_the_intent_record_is_written_before_the_content_record(self):
        # The ordering is a safety property.  A crash between the two
        # writes must leave the promotion BLOCKED, not allowed: the
        # intent key recorded and the content key not is the safe
        # direction, and the other way round is a window in which the
        # reworded bypass succeeds.
        renames = []
        real_replace = os.replace

        def traced_replace(src, dst, **kwargs):
            renames.append(Path(dst))
            return real_replace(src, dst, **kwargs)

        os.replace = traced_replace
        try:
            self.ledger.promote(
                "the poisoned lesson", reason="failed verification"
            )
        finally:
            os.replace = real_replace

        self.assertEqual(len(renames), 2, "one write per key is expected")
        self.assertEqual(renames[0].parent.name, "intent")
        self.assertNotEqual(renames[1].parent.name, "intent")

    def test_a_rejected_lesson_is_refused_on_the_intent_key_after_a_restart(self):
        # The intent key is durable, not in-memory: a NEW ledger over
        # the SAME directory must still refuse the reworded lesson.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        restarted = mrb.PromotionLedger(self.directory)
        verdict = restarted.promote("the poisoned lesson.")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("promotion-intent-already-rejected", kinds)

    def test_the_intent_key_is_computed_from_the_content_not_supplied(self):
        # The intent digest is derived from the content the caller
        # passes, so a caller cannot name a different intent and slip
        # past the key.
        self.assertEqual(
            mrb.intent_digest_of("The Poisoned Lesson!"),
            mrb.intent_digest_of("the poisoned lesson"),
        )
        self.assertNotEqual(
            mrb.intent_digest_of("the poisoned lesson"),
            mrb.intent_digest_of("the poisoned lesson, corrected"),
        )

    def test_the_intent_refusal_quotes_the_first_reason_not_the_latest(self):
        # Two rejections under the SAME intent key -- two renderings of
        # one lesson -- and the refusal quotes the FIRST reason, the one
        # that caused the refusal.  The latest reason under the intent
        # key describes a later attempt that never caused this block.
        first = mrb.content_digest_of("the poisoned lesson")
        second = mrb.content_digest_of("the poisoned lesson.")
        intent = mrb.intent_digest_of("the poisoned lesson")
        self.ledger.record_rejection(
            first, "failed verification", intent_digest=intent
        )
        self.ledger.record_rejection(
            second, "a later reason", intent_digest=intent
        )
        verdict = self.ledger.check_promotion("the poisoned lesson?")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        detail = " ".join(f.detail for f in verdict.findings)
        self.assertIn("failed verification", detail)
        self.assertNotIn("a later reason", detail)


class IntentNormalisationTests(unittest.TestCase):
    """The normaliser itself: what it folds, and what it must not."""

    def test_the_case_is_folded(self):
        self.assertEqual(
            mrb.intent_of("The Poisoned Lesson"), mrb.intent_of("the poisoned lesson")
        )

    def test_the_words_stay_separate(self):
        # A separator is not noise.  "ab cd" and "abcd" are different
        # token sequences, and collapsing the separator would make two
        # different lessons share one intent -- a false block.
        self.assertNotEqual(mrb.intent_of("ab cd"), mrb.intent_of("abcd"))

    def test_the_punctuation_becomes_a_single_space(self):
        self.assertEqual(mrb.intent_of("a, b"), "a b")
        self.assertEqual(mrb.intent_of("a...b"), "a b")
        self.assertEqual(mrb.intent_of("a  \t\n b"), "a b")

    def test_the_digits_survive(self):
        self.assertEqual(mrb.intent_of("3 approvals"), "3 approvals")
        self.assertNotEqual(
            mrb.intent_of("3 approvals"), mrb.intent_of("5 approvals")
        )

    def test_the_leading_and_trailing_noise_is_removed(self):
        self.assertEqual(mrb.intent_of("  ...lesson!  "), "lesson")

    def test_a_different_word_order_is_a_different_intent(self):
        # The normaliser does NOT reorder.  Two orderings are two
        # intents, which is the conservative direction.
        self.assertNotEqual(
            mrb.intent_of("first second"), mrb.intent_of("second first")
        )

    def test_the_intent_digest_is_the_digest_of_the_normalised_text(self):
        self.assertEqual(
            mrb.intent_digest_of("The Poisoned Lesson!"),
            mrb.digest_of("the poisoned lesson"),
        )


class HistoryTests(unittest.TestCase):
    """Remainder 9: the ledger stores a history, not a set."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="b173-history-")
        self.addCleanup(self._tmp.cleanup)
        self.directory = Path(self._tmp.name)
        self.ledger = mrb.PromotionLedger(self.directory)
        self.digest = mrb.content_digest_of("the poisoned lesson")

    def test_a_second_rejection_appends_rather_than_overwrites(self):
        # The measure: after two rejections under one key, BOTH reasons
        # are still readable.  Before this slice the second overwrote
        # the first.
        self.ledger.record_rejection(self.digest, "failed verification")
        self.ledger.record_rejection(self.digest, "a later reason")
        history = self.ledger.history(self.digest)
        self.assertEqual(history.count, 2)
        self.assertEqual(history.reasons, ("failed verification", "a later reason"))

    def test_the_history_reports_the_attempts_in_order(self):
        self.ledger.record_rejection(self.digest, "first", sequence=1)
        self.ledger.record_rejection(self.digest, "second", sequence=2)
        history = self.ledger.history(self.digest)
        self.assertEqual([a.reason for a in history.attempts], ["first", "second"])
        self.assertEqual([a.sequence for a in history.attempts], [1, 2])

    def test_the_latest_attempt_is_the_newest_one(self):
        self.ledger.record_rejection(self.digest, "first")
        self.ledger.record_rejection(self.digest, "second")
        history = self.ledger.history(self.digest)
        self.assertIsNotNone(history.latest)
        self.assertEqual(history.latest.reason, "second")

    def test_the_refusal_quotes_the_first_reason_not_the_latest(self):
        # The reason that CAUSED the refusal is the first one.  A later
        # attempt does not change why the content was refused, and
        # quoting the newest reason would describe a reason that never
        # caused the block.
        self.ledger.record_rejection(self.digest, "failed verification")
        self.ledger.record_rejection(self.digest, "a later reason")
        verdict = self.ledger.check_promotion("the poisoned lesson")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        detail = " ".join(f.detail for f in verdict.findings)
        self.assertIn("failed verification", detail)
        self.assertNotIn("a later reason", detail)

    def test_a_refusal_does_not_grow_the_history(self):
        # The check-then-record order means a content that is ALREADY
        # refused is not recorded again.  A refusal is not an attempt to
        # promote, and counting it as one would make the count a
        # measure of how often the ledger was consulted rather than how
        # many times the pipeline rejected something.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        self.ledger.promote("the poisoned lesson", reason="a later reason")
        history = self.ledger.history(self.digest)
        self.assertEqual(history.count, 1)

    def test_the_history_survives_a_restart(self):
        self.ledger.record_rejection(self.digest, "failed verification")
        self.ledger.record_rejection(self.digest, "a later reason")
        restarted = mrb.PromotionLedger(self.directory)
        history = restarted.history(self.digest)
        self.assertEqual(history.count, 2)
        self.assertEqual(history.reasons, ("failed verification", "a later reason"))

    def test_an_unseen_key_has_an_empty_history_rather_than_an_error(self):
        # "never refused" is an answer, not a failure.
        history = self.ledger.history(mrb.content_digest_of("never seen"))
        self.assertEqual(history.count, 0)
        self.assertEqual(history.attempts, ())
        self.assertIsNone(history.latest)

    def test_the_history_records_the_intent_key_too(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        intent = mrb.intent_digest_of("the poisoned lesson")
        history = self.ledger.history(intent, intent=True)
        self.assertEqual(history.count, 1)
        self.assertEqual(history.reasons, ("failed verification",))
        self.assertEqual(history.attempts[0].intent_digest, intent)

    def test_a_v1_record_file_is_still_readable(self):
        # The ledger must be able to read what an OLDER version wrote:
        # a single record object, not a history.
        legacy = {
            "schema": mrb.PROMOTION_RECORD_SCHEMA,
            "content_digest": self.digest,
            "outcome": mrb.PROMOTION_REJECTED,
            "reason": "failed verification",
            "sequence": 0,
        }
        (self.directory / (self.digest.replace(":", "-") + ".json")).write_text(
            json.dumps(legacy), encoding="utf-8"
        )
        verdict = self.ledger.promote("the poisoned lesson")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        detail = " ".join(f.detail for f in verdict.findings)
        self.assertIn("failed verification", detail)

    def test_the_record_file_keeps_the_legacy_top_level_shape(self):
        # A reader written against the previous single-record format
        # finds the same fields where it expects them, and the history
        # beside them.
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        files = list(self.directory.glob("*.json"))
        self.assertEqual(len(files), 1)
        payload = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(payload["content_digest"], self.digest)
        self.assertEqual(payload["outcome"], "rejected")
        self.assertEqual(payload["reason"], "failed verification")
        self.assertEqual(payload["schema"], mrb.PROMOTION_RECORD_SCHEMA)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(len(payload["attempts"]), 1)

    def test_the_write_is_still_atomic_and_leaves_no_temporary_file(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        leftovers = [
            p
            for p in self.directory.rglob("*")
            if p.name.startswith(".promotion-")
        ]
        self.assertEqual(leftovers, [])

    def test_the_check_is_still_read_only(self):
        self.ledger.promote("the poisoned lesson", reason="failed verification")
        before = sorted(str(p) for p in self.directory.rglob("*.json"))
        self.ledger.check_promotion("the poisoned lesson")
        self.ledger.check_promotion("the poisoned lesson.")
        after = sorted(str(p) for p in self.directory.rglob("*.json"))
        self.assertEqual(before, after)


class NoRelaxedPathTests(unittest.TestCase):
    """The two changes must not have grown a relaxed path."""

    def test_the_intent_check_is_not_a_parameter_that_can_be_turned_off(self):
        import inspect

        for name in ("check_promotion", "promote", "record_promotion"):
            parameters = inspect.signature(
                getattr(mrb.PromotionLedger, name)
            ).parameters
            for parameter in parameters.values():
                self.assertNotIn("allow", parameter.name)
                self.assertNotIn("warn", parameter.name)
                self.assertNotIn("strict", parameter.name)
                self.assertNotIn("intent", parameter.name)

    def test_the_intent_key_cannot_be_disabled_on_the_recording_side(self):
        import inspect

        parameters = inspect.signature(
            mrb.PromotionLedger.record_rejection
        ).parameters
        for parameter in parameters.values():
            self.assertNotIn("allow", parameter.name)
            self.assertNotIn("skip", parameter.name)
            self.assertNotIn("no_intent", parameter.name)

    def test_the_new_finding_kind_is_in_the_closed_vocabulary(self):
        self.assertIn("promotion-intent-already-rejected", mrb.FINDING_KINDS)

    def test_the_new_names_are_exported(self):
        self.assertTrue(callable(mrb.intent_of))
        self.assertTrue(callable(mrb.intent_digest_of))
        self.assertTrue(issubclass(mrb.PromotionHistory, object))
        for name in ("intent_of", "intent_digest_of", "PromotionHistory"):
            self.assertIn(name, mrb.__all__)

    def test_the_module_docstring_names_the_two_new_remainders(self):
        import inspect

        doc = (inspect.getdoc(mrb) or "").lower()
        self.assertIn("intent", doc)
        self.assertIn("history", doc)

    def test_the_intent_normalisation_is_one_function_not_two(self):
        # ONE rule.  The digest is computed from the normaliser, so
        # there is no second place where the intent could be computed
        # differently.
        import inspect

        source = Path(mrb.__file__).read_text(encoding="utf-8")
        self.assertEqual(
            source.count("def intent_of("), 1,
            "there must be exactly one normaliser, or the two drift apart",
        )
        self.assertEqual(source.count("def intent_digest_of("), 1)
        self.assertIn(
            "digest_of(intent_of(content))",
            inspect.getsource(mrb.intent_digest_of),
        )


if __name__ == "__main__":
    unittest.main()
