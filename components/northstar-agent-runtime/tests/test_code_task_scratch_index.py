"""Reading a worktree's pending changes must not rewrite the worktree's index.

Git's index is shared state.  Marking untracked files intent-to-add makes them
visible to ``diff HEAD``, but it writes the index, so two readers race for
``index.lock`` and the loser fails outright.  These tests pin the behaviour
that the readers work against a scratch index instead.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from code_task import (
    CodeTask,
    CodeTaskError,
    IsolatedCodeWorkspace,
    _changed_paths,
    _current_patch,
    _temporary_index,
    audit_delivery_patch,
)


def git(root: Path, *args: str) -> str:
    process = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return process.stdout.strip()


def index_state(root: Path) -> str:
    """The index as Git would record it: staged entries and their flags."""
    return git(root, "ls-files", "--stage")


class ScratchIndexTests(unittest.TestCase):
    def make_repository(self, parent: Path) -> Path:
        root = parent / "repo"
        root.mkdir()
        git(root, "init")
        git(root, "config", "user.email", "northstar-tests@example.invalid")
        git(root, "config", "user.name", "Northstar Tests")
        (root / "app.py").write_text("value = 1\n", encoding="utf-8")
        git(root, "add", "app.py")
        git(root, "commit", "-m", "initial")
        return root

    def test_reading_the_patch_leaves_the_index_untouched(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "app.py").write_text("value = 2\n", encoding="utf-8")
            (root / "new.py").write_text("created = True\n", encoding="utf-8")

            before = index_state(root)
            with _temporary_index(root) as index:
                patch = _current_patch(root, index=index)
            after = index_state(root)

            self.assertEqual(before, after)
            self.assertIn(b"value = 2", patch)
            self.assertIn(b"new.py", patch)

    def test_the_patch_still_contains_untracked_files(self):
        """The scratch index must not lose what the old index recorded."""
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "app.py").write_text("value = 2\n", encoding="utf-8")
            (root / "new.py").write_text("created = True\n", encoding="utf-8")

            with _temporary_index(root) as index:
                patch = _current_patch(root, index=index)
                paths = _changed_paths(root, index=index)

            self.assertIn(b"new.py", patch)
            self.assertEqual(set(paths), {"app.py", "new.py"})

    def test_a_stale_index_lock_does_not_stop_the_read(self):
        """A lock left by another process must not decide our result."""
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "app.py").write_text("value = 2\n", encoding="utf-8")
            (root / "new.py").write_text("created = True\n", encoding="utf-8")

            lock = root / ".git" / "index.lock"
            lock.write_bytes(b"")

            with _temporary_index(root) as index:
                patch = _current_patch(root, index=index)
                paths = _changed_paths(root, index=index)

            self.assertIn(b"value = 2", patch)
            self.assertIn(b"new.py", patch)
            self.assertEqual(set(paths), {"app.py", "new.py"})

    def test_the_scratch_index_is_removed_afterwards(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            with _temporary_index(root) as index:
                scratch = Path(index)
                self.assertTrue(scratch.exists() or scratch.parent.exists())
            self.assertFalse(scratch.exists())

    def test_reading_a_repository_without_a_commit_fails_loudly(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = parent / "empty"
            root.mkdir()
            git(root, "init")
            with self.assertRaises(CodeTaskError):
                with _temporary_index(root):
                    pass

    def test_two_readers_do_not_race_each_other(self):
        """Two scratch indexes in the same repository must not collide."""
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "app.py").write_text("value = 2\n", encoding="utf-8")
            (root / "new.py").write_text("created = True\n", encoding="utf-8")

            with _temporary_index(root) as first:
                with _temporary_index(root) as second:
                    self.assertNotEqual(first, second)
                    one = _current_patch(root, index=first)
                    two = _current_patch(root, index=second)

            self.assertEqual(one, two)


class DeliveryAuditReadsUntrackedTests(unittest.TestCase):
    """The audit must still see new files after the index stopped being written."""

    def make_repository(self, parent: Path) -> Path:
        root = parent / "repo"
        root.mkdir()
        git(root, "init")
        git(root, "config", "user.email", "northstar-tests@example.invalid")
        git(root, "config", "user.name", "Northstar Tests")
        (root / "app.py").write_text("value = 1\n", encoding="utf-8")
        git(root, "add", "app.py")
        git(root, "commit", "-m", "initial")
        return root

    def test_an_untracked_secret_is_still_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "leaked.txt").write_text(
                "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
                encoding="utf-8",
            )
            receipt = audit_delivery_patch(root, evidence_dir=parent / "evidence")
            codes = {str(item.get("code")) for item in receipt["findings"]}
            self.assertIn("aws_access_key", codes)
            self.assertIn("leaked.txt", receipt["changed_paths"])

    def test_an_untracked_symlink_is_still_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = self.make_repository(parent)
            (root / "link.py").symlink_to("app.py")
            receipt = audit_delivery_patch(root, evidence_dir=parent / "evidence")
            codes = {str(item.get("code")) for item in receipt["findings"]}
            self.assertIn("special_file", codes)
            self.assertIn("link.py", receipt["changed_paths"])


class IsolatedWorkspaceIndexTests(unittest.TestCase):
    """The end-to-end path: capturing a delivery must not write the index."""

    def make_repository(self, parent: Path) -> Path:
        root = parent / "repo"
        root.mkdir()
        git(root, "init")
        git(root, "config", "user.email", "northstar-tests@example.invalid")
        git(root, "config", "user.name", "Northstar Tests")
        (root / "app.py").write_text("value = 1\n", encoding="utf-8")
        git(root, "add", "app.py")
        git(root, "commit", "-m", "initial")
        return root

    def test_capturing_a_delivery_leaves_the_worktree_index_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            source = self.make_repository(parent)
            isolated = IsolatedCodeWorkspace(source, evidence_root=parent / "evidence").prepare()
            assert isolated.worktree is not None
            isolated.record_task(
                CodeTask(goal="change the value", workspace=str(source), checks=())
            )
            (isolated.worktree / "app.py").write_text("value = 2\n", encoding="utf-8")
            (isolated.worktree / "new.py").write_text("created = True\n", encoding="utf-8")

            before = index_state(isolated.worktree)
            patch_path = isolated.capture(exit_code=0, terminal="success")
            after = index_state(isolated.worktree)

            self.assertEqual(before, after)
            patch_text = patch_path.read_text(encoding="utf-8")
            self.assertIn("value = 2", patch_text)
            self.assertIn("new.py", patch_text)
            # The recorded status describes the worktree, not the residue of
            # an intent-to-add marker: a new file is untracked, not staged.
            status_text = (isolated.evidence_dir / "git-status.txt").read_text(
                encoding="utf-8"
            )
            self.assertIn("?? new.py", status_text)
            isolated.cleanup()


if __name__ == "__main__":
    unittest.main()
