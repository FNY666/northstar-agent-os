"""The agent-text vocabulary check must fail when the vocabulary drifts.

``tests/agent_text_vocabulary.py`` holds the logic -- the canonical
subsystem list, the boundaries, the attack classes, and the drift
detectors.  This file holds the tests that say the logic works and that
the tree is currently clean.

The split is deliberate.  The repository's mutant probe mutates MODULES
and skips files whose name says "test", so a guard whose logic lives only
inside a test file cannot be mutation-probed.  The logic therefore lives
in the module; the tests here exercise it.

What is pinned:

* the check is CLEAN on the tree as it stands -- the drift it reports is
  real drift, not a permanent complaint;
* every subsystem resolves to a module that exists;
* the drift detectors actually detect drift, on a synthetic tree, so a
  future change that weakens them is caught;
* the prose and the canonical list stay in step in both directions.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_text_vocabulary as vocabulary

ROOT = vocabulary.ROOT


class CleanTreeTests(unittest.TestCase):
    """The tree must pass the check it carries."""

    def test_the_vocabulary_check_is_clean_on_this_tree(self):
        problems = vocabulary.all_problems(ROOT)
        self.assertEqual(
            problems,
            [],
            "the agent-text vocabulary has drifted:\n  "
            + "\n  ".join(problems),
        )

    def test_every_subsystem_resolves_to_a_module_that_exists(self):
        missing = vocabulary.subsystem_drift(ROOT)
        self.assertEqual(
            missing,
            [],
            "subsystems naming a module that is not in the tree: "
            + ", ".join(missing),
        )

    def test_the_canonical_lists_are_not_empty(self):
        self.assertGreaterEqual(len(vocabulary.SUBSYSTEMS), 10)
        self.assertEqual(len(vocabulary.BOUNDARIES), 9)
        self.assertGreaterEqual(len(vocabulary.ATTACK_CLASSES), 10)


class DriftDetectionTests(unittest.TestCase):
    """The detectors must detect drift, not merely run."""

    def test_a_missing_module_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing = vocabulary.subsystem_drift(root)
            self.assertEqual(
                len(missing),
                len(vocabulary.SUBSYSTEMS),
                "every subsystem should be reported missing in an empty tree",
            )

    def test_a_subsection_absent_from_the_prose_is_reported(self):
        # Take the real skill and remove one subsystem name from its
        # paragraph.  The prose/canonical drift must notice.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "skills" / "security-audit"
            target.mkdir(parents=True)
            text = vocabulary.skill_text()
            victim = sorted(vocabulary.SUBSYSTEMS)[0]
            text = text.replace(victim, "removed-subsystem")
            (target / "SKILL.md").write_text(text, encoding="utf-8")
            original = vocabulary.SKILL
            vocabulary.SKILL = target / "SKILL.md"
            try:
                problems = vocabulary.vocabulary_drift(root)
            finally:
                vocabulary.SKILL = original
            self.assertTrue(
                any(victim in problem for problem in problems),
                "the drift detector did not notice the missing subsystem: "
                + "; ".join(problems),
            )

    def test_an_attack_class_absent_from_the_prose_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "skills" / "security-audit"
            target.mkdir(parents=True)
            text = vocabulary.skill_text()
            victim = vocabulary.ATTACK_CLASSES[0]
            text = text.replace("- `" + victim + "`", "- `removed-class`")
            (target / "SKILL.md").write_text(text, encoding="utf-8")
            original = vocabulary.SKILL
            vocabulary.SKILL = target / "SKILL.md"
            try:
                problems = vocabulary.attack_class_drift(root)
            finally:
                vocabulary.SKILL = original
            self.assertTrue(
                any(victim in problem for problem in problems),
                "the attack-class drift detector did not notice the removal: "
                + "; ".join(problems),
            )

    def test_a_boundary_spelling_drift_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "skills" / "security-audit"
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text(vocabulary.skill_text(), encoding="utf-8")
            document = {
                "units": [
                    {"canonical_refs": {"boundary": "agent-to-gate"}},
                ]
            }
            # The check governs the LIVE artefacts, so the drift has to be
            # in one of those.
            (target / "coverage-ledger.template.json").write_text(
                __import__("json").dumps(document), encoding="utf-8"
            )
            original = vocabulary.SKILL
            vocabulary.SKILL = target / "SKILL.md"
            try:
                problems = vocabulary.schema_drift(root)
            finally:
                vocabulary.SKILL = original
            self.assertTrue(
                any("agent-to-gate" in problem for problem in problems),
                "the boundary spelling drift was not reported: "
                + "; ".join(problems),
            )

    def test_the_slugify_form_normalises_both_spellings(self):
        self.assertEqual(
            vocabulary._slugify("gate→host-callback"),
            vocabulary._slugify("gate-to-host-callback"),
        )
        self.assertEqual(
            vocabulary._slugify("gate → host-callback"),
            vocabulary._slugify("gate->host-callback"),
        )


if __name__ == "__main__":
    unittest.main()
