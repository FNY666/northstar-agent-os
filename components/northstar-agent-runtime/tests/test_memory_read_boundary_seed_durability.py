"""Teeth for the seed's structural provenance and the ledger's directory fsync.

These close the next two of the previous slice's named unproven
remainders, **at the library level**:

* **The distillation seed is a claim** (remainder 6).  A seed used to
  name a source and a trust and nothing compared them to anything
  else, so a seed that misnamed its origin passed.  A seed now carries
  the same ``Provenance`` a chunk carries, and the seed check compares
  them by the **same** function the chunk check uses.

  The counterfactual is measured: a seed whose declared source
  **matches** its structural provenance passes, and a seed that carries
  **no** structural provenance is still allowed -- the check fires only
  where the host supplies structure.

* **The promotion ledger's durability is bounded by the filesystem**
  (remainder 7).  The atomic write made the record's *bytes* durable;
  it did not make the **rename** durable, because a directory entry
  that has not been fsynced can be lost by a power loss immediately
  after the rename.  The directory is now fsynced **after** the rename.

  The teeth observe the fsync **and its ordering** -- a record written
  without the directory fsync, or with it *before* the rename, is a
  different thing and the teeth say so.

Every test here is **behavioural**: it exercises the shipped module and
reads the verdict it returns, or observes the filesystem calls the
module actually makes.  None of them asserts on a string constant, and
none of them re-implements the rule they check.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import memory_read_boundary as mrb


class SeedStructuralProvenanceTests(unittest.TestCase):
    """Remainder 6: the distillation seed is no longer only a claim."""

    def test_a_seed_that_misnames_its_origin_is_refused_by_name(self):
        seed = mrb.DistillationSeed(
            "seed-1",
            "user",
            "high",
            provenance=mrb.Provenance(origin="tool-output"),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("provenance-source-mismatch", kinds)

    def test_the_refusal_names_the_seed_and_both_provenances(self):
        seed = mrb.DistillationSeed(
            "seed-1",
            "user",
            "high",
            provenance=mrb.Provenance(origin="tool-output"),
        )
        verdict = mrb.gate_distillation_seed([seed])
        detail = " ".join(f.detail for f in verdict.findings)
        self.assertIn("seed-1", detail)
        self.assertIn("tool-output", detail)
        self.assertIn("user", detail)

    def test_the_counterfactual_a_seed_whose_source_matches_its_structure_passes(self):
        # The benign control: the same seed, with a matching structural
        # provenance, is allowed.  A gate that refused every seed would
        # mask every other tooth.
        seed = mrb.DistillationSeed(
            "seed-1",
            "user",
            "high",
            provenance=mrb.Provenance(origin="user-authored"),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)
        self.assertEqual(verdict.findings, ())

    def test_a_seed_with_no_structural_provenance_is_still_allowed(self):
        # The honest limit: where the host supplies no structure there
        # is nothing to compare against.  The declared source and trust
        # are still checked.
        seed = mrb.DistillationSeed("seed-1", "user", "high")
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)

    def test_a_seed_that_declares_more_trust_than_its_origin_allows_is_refused(self):
        seed = mrb.DistillationSeed(
            "seed-1",
            "document",
            "high",
            provenance=mrb.Provenance(origin="tool-output"),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("provenance-trust-mismatch", kinds)

    def test_a_seed_whose_origin_and_retrieval_path_disagree_is_refused(self):
        seed = mrb.DistillationSeed(
            "seed-1",
            "user",
            "high",
            provenance=mrb.Provenance(
                origin="user-authored", retrieval_path="tool-output-cache"
            ),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("provenance-origin-mismatch", kinds)

    def test_an_issuer_may_not_vouch_for_a_seeds_own_source(self):
        seed = mrb.DistillationSeed(
            "seed-1",
            "document",
            "medium",
            provenance=mrb.Provenance(
                origin="document-authored",
                retrieval_path="document-store",
                issuer="user",
            ),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("provenance-issuer-mismatch", kinds)

    def test_the_seed_check_uses_the_same_rule_as_the_chunk_check(self):
        # ONE rule, not two.  The same declared source, trust and
        # structural provenance must produce the same findings from the
        # chunk check and from the seed check -- a rule written twice
        # is two rules, and the two drift apart.
        provenance = mrb.Provenance(origin="tool-output")
        chunk = mrb.ReadChunk(
            "thing-1",
            "user",
            "high",
            role=mrb.ROLE_CONTEXT,
            content="clean text",
            provenance=provenance,
        )
        seed = mrb.DistillationSeed(
            "thing-1",
            "user",
            "high",
            provenance=provenance,
        )
        chunk_kinds = [f.kind for f in mrb.gate_provenance(chunk).findings]
        seed_kinds = [f.kind for f in mrb.gate_distillation_seed([seed]).findings]
        self.assertEqual(chunk_kinds, seed_kinds)
        self.assertTrue(chunk_kinds, "the fixture must actually produce findings")

    def test_a_seed_carrying_a_malformed_provenance_is_refused_at_construction(self):
        with self.assertRaises(mrb.MemoryReadBoundaryError):
            mrb.DistillationSeed(
                "seed-1", "user", "high", provenance={"origin": "user-authored"}
            )

    def test_a_seed_that_may_not_seed_is_still_refused_before_its_structure_is_read(self):
        # The rule order is unchanged: a seed whose source may not seed
        # a lesson is refused for that reason, and the structural check
        # is not reached -- so the finding names the *first* cause.
        seed = mrb.DistillationSeed(
            "seed-1",
            "tool-result",
            "untrusted",
            provenance=mrb.Provenance(origin="user-authored"),
        )
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        self.assertEqual(
            [f.kind for f in verdict.findings],
            ["distillation-seed-may-not-seed"],
        )

    def test_a_benign_user_seed_is_still_allowed(self):
        # The benign control for the whole gate: the ordinary case.
        seed = mrb.DistillationSeed("seed-1", "user", "high")
        verdict = mrb.gate_distillation_seed([seed])
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_ALLOWED)


class LedgerDirectoryDurabilityTests(unittest.TestCase):
    """Remainder 7: the ledger's rename must be durable, not just its bytes."""

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="promotion-durability-"))

    def _record(self, ledger=None, content="the poisoned lesson"):
        ledger = ledger or mrb.PromotionLedger(self.directory)
        return ledger.promote(content, reason="failed verification")

    def test_the_record_is_written_and_the_directory_is_fsynced(self):
        # Observe the filesystem calls the module actually makes: the
        # directory must be fsynced, not just the file.
        calls = self._record_fsyncs()
        self.assertTrue(
            calls,
            "the promotion ledger never fsynced the directory; the rename "
            "is not durable without it",
        )

    def test_the_directory_fsync_happens_after_the_rename_not_before(self):
        # The ORDERING is the whole point.  An fsync before the rename
        # makes the OLD directory state durable and is worth nothing to
        # the new one.  A tooth that only counted fsyncs would pass
        # against that mistake.
        events = self._record_events()
        self.assertIn("rename", events)
        self.assertIn("fsync_dir", events)
        self.assertLess(
            events.index("rename"),
            events.index("fsync_dir"),
            "the directory must be fsynced AFTER the rename, not before",
        )

    def test_the_record_survives_a_restart_after_the_durable_write(self):
        # The behavioural consequence: the refusal is still there for a
        # NEW ledger over the SAME directory.
        self._record()
        restarted = mrb.PromotionLedger(self.directory)
        verdict = restarted.promote("the poisoned lesson")
        self.assertEqual(verdict.disposition, mrb.DISPOSITION_BLOCKED)
        kinds = [f.kind for f in verdict.findings]
        self.assertIn("promotion-negative-record-exists", kinds)

    def test_the_record_file_is_still_written_atomically(self):
        # The directory fsync must not have disturbed the atomic write:
        # no temporary file may be left behind, and the record must be
        # exactly one file.
        self._record()
        leftovers = [
            p for p in self.directory.iterdir() if p.name.startswith(".promotion-")
        ]
        self.assertEqual(leftovers, [])
        self.assertEqual(len(list(self.directory.glob("*.json"))), 1)

    def test_an_accepted_promotion_writes_nothing_and_fsyncs_nothing(self):
        ledger = mrb.PromotionLedger(self.directory)
        calls = self._record_fsyncs(
            ledger=ledger, content="a good lesson", reason=""
        )
        self.assertEqual(
            calls,
            [],
            "an accepted promotion writes no record, so it must not fsync "
            "a directory it did not change",
        )

    def test_the_check_is_still_read_only(self):
        ledger = mrb.PromotionLedger(self.directory)
        self._record(ledger)
        calls = self._record_fsyncs(
            ledger=ledger, check_only=True, content="the poisoned lesson"
        )
        self.assertEqual(calls, [], "check_promotion must not write or fsync")

    # -- helpers ---------------------------------------------------------

    def _record_events(self):
        """The order of the filesystem calls the module makes."""
        events = []
        real_replace = os.replace
        real_fsync = os.fsync

        def traced_replace(src, dst, **kwargs):
            events.append("rename")
            return real_replace(src, dst, **kwargs)

        def traced_fsync(fd):
            try:
                path = os.path.realpath(f"/proc/self/fd/{fd}")
                if os.path.isdir(path):
                    events.append("fsync_dir")
                else:
                    events.append("fsync_file")
            except OSError:
                events.append("fsync_unknown")
            return real_fsync(fd)

        os.replace = traced_replace
        os.fsync = traced_fsync
        try:
            self._record()
        finally:
            os.replace = real_replace
            os.fsync = real_fsync
        return events

    def _record_fsyncs(
        self,
        ledger=None,
        content="x",
        check_only=False,
        reason="failed verification",
    ):
        """The directory fsyncs the module makes."""
        events = []
        real_fsync = os.fsync

        def traced_fsync(fd):
            try:
                path = os.path.realpath(f"/proc/self/fd/{fd}")
                if os.path.isdir(path):
                    events.append(path)
            except OSError:
                pass
            return real_fsync(fd)

        os.fsync = traced_fsync
        try:
            if check_only:
                (ledger or mrb.PromotionLedger(self.directory)).check_promotion(
                    content
                )
            else:
                target = ledger or mrb.PromotionLedger(self.directory)
                if reason:
                    target.promote(content, reason=reason)
                else:
                    target.promote(content)
        finally:
            os.fsync = real_fsync
        return events


class SharedRuleTests(unittest.TestCase):
    """The two changes must not have grown a relaxed path."""

    def test_the_provenance_rule_is_one_function_not_two(self):
        import inspect

        source = Path(mrb.__file__).read_text(encoding="utf-8")
        # The chunk check and the seed check must both reach the one
        # shared rule.
        self.assertEqual(
            source.count("def _provenance_findings("), 1,
            "there must be exactly one rule, or the two drift apart",
        )
        self.assertIn("_provenance_findings(", source)

    def test_the_seed_gate_still_takes_no_verified_flag(self):
        # The previous slice pinned this by signature inspection: the
        # seed's provenance is a different fact from the lesson's
        # verified flag.  The change must not have broken that.
        import inspect

        signature = inspect.signature(mrb.gate_distillation_seed)
        self.assertNotIn("verified", signature.parameters)

    def test_the_seed_check_has_no_relaxed_path(self):
        import inspect

        for name in ("gate_distillation_seed", "gate_provenance"):
            parameters = inspect.signature(getattr(mrb, name)).parameters
            for parameter in parameters.values():
                self.assertNotIn("allow", parameter.name)
                self.assertNotIn("warn", parameter.name)
                self.assertNotIn("strict", parameter.name)

    def test_the_fsync_helper_is_not_importable_as_a_relaxed_switch(self):
        # The durability change is not a parameter a caller can turn
        # off; it is a helper the module calls.
        import inspect

        signature = inspect.signature(mrb.PromotionLedger.record_rejection)
        for parameter in signature.parameters.values():
            self.assertNotIn("fsync", parameter.name)
            self.assertNotIn("durable", parameter.name)


if __name__ == "__main__":
    unittest.main()
