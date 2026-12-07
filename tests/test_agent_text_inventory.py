"""The agent-text inventory must measure the tree it claims to measure.

The inventory is the instrument the audit's step 1 runs on, and step 2
prunes with.  A measurement that quietly misses a file -- or that classifies
everything as irreducible, or that reports a check that is not in the tree
-- is worse than no measurement, because the pruning decision is made on
top of it.

These tests pin the properties the decision depends on:

* every agent-facing text file in the tree is INVENTORIED;
* the load classification is right -- a root instruction file is always in
  the context window, a skill body is not;
* the claim classification is derived from the tree, not asserted: a file
  that names a module that exists is ``restates-code``; a file whose
  subjects a repository check already governs is ``mechanically-checkable``;
  a file that is neither is ``irreducible``, and the irreducible set is
  SMALL, because a large irreducible set means the classifier is not
  discriminating;
* every check the classifier names actually exists in the tree.

They read the live repository, not a copy of its state, so they fail if the
defect returns.
"""
from __future__ import annotations

import unittest
from pathlib import Path

import agent_text_inventory as inventory

ROOT = inventory.ROOT


class InventoryCoverageTests(unittest.TestCase):
    """The inventory must not miss a file."""

    def test_the_root_instruction_file_is_inventoried(self):
        paths = {entry.path for entry in inventory.inventory()}
        self.assertIn(
            inventory.ROOT_INSTRUCTIONS,
            paths,
            "the root instruction file is not in the inventory",
        )

    def test_every_skill_body_in_the_tree_is_inventoried(self):
        paths = {entry.path for entry in inventory.inventory()}
        for path in sorted(ROOT.rglob(inventory.SKILL_FILE_NAME)):
            if not inventory._is_agent_text_path(path):
                continue
            relative = path.relative_to(ROOT).as_posix()
            self.assertIn(
                relative,
                paths,
                f"{relative} is a skill body but is not in the inventory",
            )

    def test_every_project_context_file_in_the_tree_is_inventoried(self):
        paths = {entry.path for entry in inventory.inventory()}
        for path in sorted(ROOT.rglob(inventory.PROJECT_CONTEXT_NAME)):
            if not inventory._is_agent_text_path(path):
                continue
            relative = path.relative_to(ROOT).as_posix()
            self.assertIn(
                relative,
                paths,
                f"{relative} is a project context file but is not in the inventory",
            )

    def test_the_inventory_has_no_duplicate_paths(self):
        paths = [entry.path for entry in inventory.inventory()]
        self.assertEqual(
            sorted(paths),
            sorted(set(paths)),
            "the inventory lists a file twice",
        )


class LoadClassTests(unittest.TestCase):
    """The load class decides whether a file costs context on EVERY run."""

    def test_the_root_instructions_are_always_load(self):
        for entry in inventory.inventory():
            if entry.path == inventory.ROOT_INSTRUCTIONS:
                self.assertEqual(
                    entry.load,
                    inventory.LOAD_ALWAYS,
                    "the root instruction file is appended to the system prompt "
                    "on every run; classifying it otherwise understates its cost",
                )

    def test_a_skill_body_is_on_read(self):
        for entry in inventory.inventory():
            if entry.kind == "skill-body":
                self.assertEqual(
                    entry.load,
                    inventory.LOAD_ON_READ,
                    f"{entry.path}: a skill body enters the context only when "
                    "the model opens it",
                )

    def test_every_entry_has_a_known_load_class(self):
        for entry in inventory.inventory():
            self.assertIn(entry.load, inventory.LOAD_CLASSES)


class ClaimClassTests(unittest.TestCase):
    """The claim classification is what the pruning decision rests on."""

    def test_every_entry_has_at_least_one_claim_class(self):
        for entry in inventory.inventory():
            self.assertTrue(
                entry.claims,
                f"{entry.path}: no claim class",
            )
            for claim in entry.claims:
                self.assertIn(claim, inventory.CLAIM_CLASSES)

    def test_a_file_naming_a_real_module_restates_code(self):
        # The classification must be DERIVED: a document that names a module
        # that exists in the tree is restating code, whatever it says.
        # The security-audit skill names `audit_cli.py`, which lives in
        # the runtime component.
        source = ROOT / "skills" / "security-audit" / "SKILL.md"
        self.assertTrue(source.is_file())
        text = source.read_text(encoding="utf-8")
        symbols = inventory.named_symbols(text)
        self.assertTrue(
            any(inventory._is_importable_symbol(symbol) for symbol in symbols),
            "the skill names no importable symbol, so the "
            "restates-code classification cannot fire on it",
        )

    def test_a_document_naming_nothing_importable_is_not_restating_code(self):
        # The root instructions after pruning name only commands and
        # paths -- no module.  They therefore cannot be classified as
        # restating code, which is the point of the pruning.
        source = ROOT / "CLAUDE.md"
        text = source.read_text(encoding="utf-8")
        symbols = inventory.named_symbols(text)
        self.assertFalse(
            any(inventory._is_importable_symbol(symbol) for symbol in symbols),
            "the root instructions still name a module, so the pruning "
            "did not remove the restated code",
        )

    def test_the_irreducible_set_is_small(self):
        # A large irreducible set means the classifier is not
        # discriminating -- and the pruning decision would then prune
        # nothing, which is not a finding.
        irreducible = [
            entry.path
            for entry in inventory.inventory()
            if inventory.IRREDUCIBLE in entry.claims
        ]
        self.assertLessEqual(
            len(irreducible),
            len(inventory.inventory()) // 2,
            f"too much text is classed irreducible: {irreducible}",
        )

    def test_every_check_the_classifier_names_exists(self):
        for entry in inventory.inventory():
            for check in entry.checked_by:
                self.assertTrue(
                    (ROOT / check).is_file(),
                    f"{entry.path}: the classifier names {check}, which is not in the tree",
                )

    def test_a_check_that_is_not_in_the_tree_is_never_named(self):
        # The classifier must not cite a check that does not exist: a cited
        # but absent check would make a rule look mechanical when nothing
        # enforces it.
        for _pattern, check in inventory.KNOWN_CHECKS:
            self.assertTrue(
                (ROOT / check).is_file(),
                f"KNOWN_CHECKS names {check}, which is not in the tree",
            )


class MeasurementTests(unittest.TestCase):
    """The measurements must be measurements."""

    def test_the_byte_count_matches_the_file(self):
        for entry in inventory.inventory():
            actual = (ROOT / entry.path).stat().st_size
            self.assertEqual(
                entry.bytes,
                actual,
                f"{entry.path}: the inventory's byte count is wrong",
            )

    def test_the_token_estimate_grows_with_the_bytes(self):
        for entry in inventory.inventory():
            self.assertGreater(entry.tokens, 0)
            self.assertLessEqual(entry.tokens, entry.bytes)

    def test_the_summary_totals_the_entries(self):
        entries = inventory.inventory()
        summary = inventory.summary(entries)
        self.assertEqual(summary["files"], len(entries))
        self.assertEqual(
            summary["total_bytes"],
            sum(entry.bytes for entry in entries),
        )


if __name__ == "__main__":
    unittest.main()


class AssertionClassificationTests(unittest.TestCase):
    """Every asserting LINE is classified, not just every document.

    The brief asks for every assertion classified.  A document-level class
    cannot say WHICH PARAGRAPH to delete; a line-level class can, and it
    is what makes the pruning decision actionable.
    """

    def test_every_asserting_line_is_classified(self):
        for entry in inventory.inventory():
            self.assertTrue(
                entry.assertions,
                f"{entry.path}: no asserting line was extracted",
            )
            for assertion in entry.assertions:
                self.assertIn(
                    assertion.claim,
                    inventory.CLAIM_CLASSES,
                    f"{entry.path}:{assertion.line}: unknown claim class",
                )
                self.assertTrue(
                    assertion.text.strip(),
                    f"{entry.path}:{assertion.line}: empty assertion text",
                )

    def test_the_assertion_count_matches_the_claim_lines(self):
        # The extraction must not lose or invent lines.
        for entry in inventory.inventory():
            path = inventory.ROOT / entry.path
            text = path.read_text(encoding="utf-8")
            self.assertEqual(
                len(entry.assertions),
                len(inventory.claim_lines(text)),
                f"{entry.path}: the assertion list and the claim lines disagree",
            )

    def test_a_line_naming_a_real_module_is_restating_code(self):
        line = "See `audit_cli.py` for the audit chain."
        symbols = inventory.named_symbols(line)
        self.assertTrue(
            any(inventory._is_importable_symbol(symbol) for symbol in symbols),
            "the fixture line names no importable symbol",
        )
        self.assertEqual(
            inventory.classify_assertion(line, symbols, ()),
            inventory.RESTATES_CODE,
        )

    def test_a_line_with_no_code_and_no_check_is_irreducible(self):
        line = "Ask one focused question before creating files."
        self.assertEqual(
            inventory.classify_assertion(line, (), ()),
            inventory.IRREDUCIBLE,
        )

    def test_the_bytes_by_class_sum_to_the_asserting_text(self):
        for entry in inventory.inventory():
            totals = entry.bytes_by_class
            self.assertEqual(
                sum(totals.values()),
                sum(assertion.bytes for assertion in entry.assertions),
                f"{entry.path}: the per-class byte totals do not add up",
            )

    def test_the_root_instructions_hold_both_classes(self):
        # The point of the line-level view: a document can carry an
        # irreducible core and a checkable rule side by side.
        entry = next(
            item for item in inventory.inventory() if item.path == "CLAUDE.md"
        )
        classes = {assertion.claim for assertion in entry.assertions}
        self.assertIn(inventory.IRREDUCIBLE, classes)
        self.assertIn(inventory.MECHANICALLY_CHECKABLE, classes)
