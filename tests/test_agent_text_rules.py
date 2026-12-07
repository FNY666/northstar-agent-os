"""The root instructions' executable rules must be enforced, not stated.

``tests/agent_text_rules.py`` holds the logic.  This file holds the tests
that say the logic works and that the tree is currently clean.

The split is deliberate: the repository's mutant probe mutates MODULES
and skips files whose name says "test", so a guard whose logic lives only
inside a test file cannot be mutation-probed.

What is pinned:

* the checks are CLEAN on the tree as it stands;
* each check actually detects the defect it is for, on a synthetic
  repository, so a future weakening of a detector is caught;
* the version rule settles the VERSION, not the file -- a packaging fix
  that edits ``pyproject.toml`` without touching the version is not a
  version bump, and the rule must not flag it.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_text_rules as rules

ROOT = rules.ROOT


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )


class CleanTreeTests(unittest.TestCase):
    """The tree must pass the checks it carries."""

    def test_the_root_rule_checks_are_clean_on_this_tree(self):
        problems = rules.all_problems(ROOT)
        self.assertEqual(
            problems,
            [],
            "the root instructions' executable rules are violated:\n  "
            + "\n  ".join(problems),
        )

    def test_no_version_value_changed_in_the_batch(self):
        self.assertEqual(rules.version_changes(ROOT), [])

    def test_the_branch_carries_no_tag(self):
        self.assertEqual(rules.tags_on_the_branch(ROOT), [])

    def test_the_tree_carries_no_bundle(self):
        self.assertEqual(rules.bundle_files(ROOT), [])

    def test_every_batch_commit_names_its_slice(self):
        self.assertEqual(rules.subject_problems(ROOT), [])

    def test_no_batch_commit_reached_origin_main(self):
        # The "never push main yourself" rule, checked after the fact.
        # Nothing of this batch's should be an ancestor of origin/main.
        self.assertEqual(rules.pushed_to_main(ROOT), [])

    def test_the_batch_is_not_empty(self):
        # If the batch range were empty, every check above would pass
        # vacuously -- which is how a guard silently stops guarding.
        self.assertTrue(rules.batch_commits(ROOT), "the batch range is empty")


class DetectorTests(unittest.TestCase):
    """The detectors must detect, not merely run."""

    def test_a_version_bump_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "t@example.com")
            _git(root, "config", "user.name", "T")
            version = root / "components" / "northstar-agent-runtime" / "_version.py"
            version.parent.mkdir(parents=True)
            version.write_text('__version__ = "0.1.0"\n', encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 base: the starting point")
            version.write_text('__version__ = "0.2.0"\n', encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 bump: the version")
            problems = rules.version_changes(root)
            self.assertTrue(
                any("0.1.0" in problem and "0.2.0" in problem for problem in problems),
                "the version bump was not reported: " + "; ".join(problems),
            )

    def test_a_packaging_change_is_not_a_version_change(self):
        # The real case: a commit adds a module to py-modules and edits
        # pyproject.toml without touching the version.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "t@example.com")
            _git(root, "config", "user.name", "T")
            manifest = root / "components" / "northstar-agent-runtime" / "pyproject.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '[project]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8"
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 base: the starting point")
            manifest.write_text(
                '[project]\nname = "x"\nversion = "0.1.0"\n'
                '[tool.setuptools]\npy-modules = ["new_module"]\n',
                encoding="utf-8",
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 packaging: add the module")
            self.assertEqual(
                rules.version_changes(root),
                [],
                "a packaging change was reported as a version change",
            )

    def test_a_commit_that_names_no_slice_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "t@example.com")
            _git(root, "config", "user.name", "T")
            (root / "a.txt").write_text("a\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 base: the starting point")
            (root / "b.txt").write_text("b\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "c1")
            problems = rules.subject_problems(root)
            self.assertTrue(
                any("does not name the slice" in problem for problem in problems),
                "a malformed subject was not reported: " + "; ".join(problems),
            )

    def test_a_scratch_file_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "t@example.com")
            _git(root, "config", "user.name", "T")
            (root / "a.txt").write_text("a\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 base: the starting point")
            (root / "t.txt").write_text("scratch\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 scratch: left a marker")
            found = rules.scratch_files(root)
            self.assertIn("t.txt", found)

    def test_a_product_module_with_a_scrappy_name_is_not_reported(self):
        # The real case: the repository ships debugger.py and probe_flywheel.py.
        # A name-based rule would flag them, and a rule that flags the
        # product gets deleted.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _git(root, "init", "-q", "-b", "main")
            _git(root, "config", "user.email", "t@example.com")
            _git(root, "config", "user.name", "T")
            (root / "debugger.py").write_text('"""A debugger."""\n', encoding="utf-8")
            (root / "probe_flywheel.py").write_text('"""A probe."""\n', encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-q", "-m", "B173 base: the starting point")
            self.assertEqual(
                rules.scratch_files(root),
                [],
                "a product module was reported as scratch",
            )


if __name__ == "__main__":
    unittest.main()
