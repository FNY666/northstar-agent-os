from __future__ import annotations

import subprocess
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import ToolContext, ToolInputError, ToolSandbox, build_code_registry, build_default_registry
from code_task import CodePhaseMachine


def git(root: Path, *arguments: str) -> str:
    process = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return process.stdout


class CodeToolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        git(self.root, "init")
        git(self.root, "config", "user.email", "northstar-tests@example.invalid")
        git(self.root, "config", "user.name", "Northstar Tests")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        (self.root / "README.md").write_text("# Example\n", encoding="utf-8")
        (self.root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
        git(self.root, "add", ".")
        git(self.root, "commit", "-m", "initial")
        self.registry = build_code_registry()
        config = SimpleNamespace(
            verification_commands=("printf 42",),
        )
        self.phases = CodePhaseMachine(
            run_id="code-tools-test",
            evidence_dir=self.root,
        )
        self.phases.start()
        self.context = ToolContext(
            session_id="code-tools-test",
            sandbox=ToolSandbox(self.root),
            services={
                "registry": self.registry,
                "config": config,
                "code_phase_machine": self.phases,
                "shell_backend": "process",
                "shell_seccomp": "off",
                "shell_capdrop": "off",
                "shell_landlock": "off",
                "shell_aggregate_resource_scope": "off",
            },
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_code_profile_does_not_change_kernel_registry(self):
        self.assertNotIn("RepoMap", build_default_registry().names())
        self.assertEqual(
            {"RepoMap", "SearchCode", "GitInspect", "SubmitPlan", "ApplyPatch", "RunCheck"},
            set(self.registry.names()) - set(build_default_registry().names()),
        )

    def test_submit_plan_advances_the_host_phase_once(self):
        payload = {
            "summary": "update the implementation",
            "files": ["src/app.py"],
            "steps": ["change the return value"],
            "risks": [],
            "check_indices": [0],
        }
        accepted = self.registry.require("SubmitPlan").handler(payload, self.context)
        self.assertFalse(accepted.is_error, accepted.text())
        self.assertEqual(self.phases.state, "planned")
        refused = self.registry.require("SubmitPlan").handler(payload, self.context)
        self.assertTrue(refused.is_error)

    def test_repo_map_and_literal_search_are_bounded_repository_views(self):
        (self.root / "ignored.txt").write_text("needle[0]\n", encoding="utf-8")
        mapped = self.registry.require("RepoMap").handler({"max_files": 10}, self.context)
        self.assertFalse(mapped.is_error, mapped.text())
        self.assertIn("README.md", mapped.text())
        self.assertIn("src/app.py", mapped.text())
        self.assertNotIn("ignored.txt", mapped.text())

        (self.root / "src" / "app.py").write_text("needle[0]\nneedle0\n", encoding="utf-8")
        searched = self.registry.require("SearchCode").handler(
            {"query": "needle[0]", "glob": "**/*.py"}, self.context
        )
        self.assertEqual(searched.data["matches"], 1)
        self.assertIn("needle[0]", searched.text())

    def test_apply_patch_and_git_inspect_show_the_change(self):
        patch = """diff --git a/src/app.py b/src/app.py
index 760a15b..87de0d4 100644
--- a/src/app.py
+++ b/src/app.py
@@ -1,2 +1,2 @@
 def value():
-    return 1
+    return 2
"""
        applied = self.registry.require("ApplyPatch").handler({"patch": patch}, self.context)
        self.assertFalse(applied.is_error, applied.text())
        self.assertIn("return 2", (self.root / "src" / "app.py").read_text(encoding="utf-8"))
        inspected = self.registry.require("GitInspect").handler(
            {"action": "diff", "path": "src/app.py"}, self.context
        )
        self.assertFalse(inspected.is_error, inspected.text())
        self.assertIn("+    return 2", inspected.text())

    def test_git_inspect_refuses_index_path_escaping_repository(self):
        container = self.root / "unsafe-index-case"
        container.mkdir()
        repository = container / "repo"
        repository.mkdir()
        git(repository, "init", "-b", "main")
        git(repository, "config", "user.email", "northstar-tests@example.invalid")
        git(repository, "config", "user.name", "Northstar Tests")
        (repository / "app.py").write_text("safe = True\n", encoding="utf-8")
        git(repository, "add", "app.py")
        git(repository, "commit", "-m", "initial")
        outside = container / "out"
        outside.write_text("OUTSIDE-REPOSITORY-CONTENT\n", encoding="utf-8")
        index_path = repository / ".git" / "index"
        index = bytearray(index_path.read_bytes())
        self.assertEqual(index.count(b"app.py"), 1)
        # Replace a same-sized root file path with a traversal path and recompute
        # the index checksum, so Git accepts the hostile index before dispatch.
        index = index.replace(b"app.py", b"../out", 1)
        index[-20:] = hashlib.sha1(index[:-20], usedforsecurity=False).digest()
        index_path.write_bytes(index)
        context = ToolContext(
            session_id="unsafe-index-test",
            sandbox=ToolSandbox(repository),
            services=self.context.services,
        )

        with self.assertRaisesRegex(ToolInputError, "index was refused") as raised:
            self.registry.require("GitInspect").handler(
                {"action": "diff"}, context
            )
        self.assertNotIn("OUTSIDE-REPOSITORY-CONTENT", str(raised.exception))

    def test_apply_patch_does_not_follow_core_worktree_redirect(self):
        outside = self.root / "outside-worktree"
        outside.mkdir()
        git(outside, "init", "-b", "main")
        git(outside, "config", "user.email", "northstar-tests@example.invalid")
        git(outside, "config", "user.name", "Northstar Tests")
        (outside / "src").mkdir()
        (outside / "src" / "app.py").write_text(
            "def value():\n    return 1\n", encoding="utf-8"
        )
        git(outside, "add", "src/app.py")
        git(outside, "commit", "-m", "outside worktree")
        git(self.root, "config", "core.worktree", str(outside))
        plan = self.registry.require("SubmitPlan").handler(
            {"summary": "edit", "files": ["src/app.py"], "steps": ["patch"], "risks": [], "check_indices": []},
            self.context,
        )
        self.assertFalse(plan.is_error, plan.text())
        patch = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1,2 +1,2 @@
 def value():
-    return 1
+    return 2
"""
        self.registry.require("ApplyPatch").handler(
            {"patch": patch}, self.context
        )
        self.assertEqual(
            (outside / "src" / "app.py").read_text(encoding="utf-8"),
            "def value():\n    return 1\n",
        )

    def test_git_inspect_does_not_follow_core_worktree_redirect(self):
        outside = self.root / "outside-worktree"
        outside.mkdir()
        git(outside, "init", "-b", "main")
        git(outside, "config", "user.email", "northstar-tests@example.invalid")
        git(outside, "config", "user.name", "Northstar Tests")
        (outside / "src").mkdir()
        (outside / "src" / "app.py").write_text(
            "def value():\n    return 999\n", encoding="utf-8"
        )
        git(outside, "add", "src/app.py")
        git(outside, "commit", "-m", "outside worktree")
        (outside / "src" / "app.py").write_text(
            "def value():\n    return 1000\n", encoding="utf-8"
        )
        git(self.root, "config", "core.worktree", str(outside))
        self.assertEqual(git(self.root, "rev-parse", "--show-toplevel").strip(), str(outside))

        inspected = self.registry.require("GitInspect").handler(
            {"action": "diff"}, self.context
        )
        self.assertFalse(inspected.is_error, inspected.text())
        self.assertNotIn("return 1000", inspected.text())
        self.assertNotIn(str(outside), inspected.text())

    def test_git_inspect_keeps_changed_submodule_gitlink_visible(self):
        child = self.root / "child-source"
        child.mkdir()
        git(child, "init", "-b", "main")
        git(child, "config", "user.email", "northstar-tests@example.invalid")
        git(child, "config", "user.name", "Northstar Tests")
        (child / "tracked.txt").write_text("version one\n", encoding="utf-8")
        git(child, "add", "tracked.txt")
        git(child, "commit", "-m", "submodule v1")
        git(self.root, "-c", "protocol.file.allow=always", "submodule", "add", str(child), "sub")
        git(self.root, "commit", "-m", "record submodule")

        submodule = self.root / "sub"
        git(submodule, "config", "user.email", "northstar-tests@example.invalid")
        git(submodule, "config", "user.name", "Northstar Tests")
        (submodule / "tracked.txt").write_text("version two\n", encoding="utf-8")
        git(submodule, "commit", "-am", "submodule v2")

        inspected = self.registry.require("GitInspect").handler(
            {"action": "diff"}, self.context
        )
        self.assertFalse(inspected.is_error, inspected.text())
        self.assertIn("Subproject commit", inspected.text())
        self.assertIn("sub", inspected.text())

    def test_git_inspect_refuses_external_gitfile_pointer(self):
        external = self.root / "external-repository"
        external.mkdir()
        git(external, "init", "-b", "main")
        git(external, "config", "user.email", "northstar-tests@example.invalid")
        git(external, "config", "user.name", "Northstar Tests")
        (external / "private.py").write_text("PRIVATE = True\n", encoding="utf-8")
        git(external, "add", "private.py")
        git(external, "commit", "-m", "private repository")
        workspace = self.root / "pointer-workspace"
        workspace.mkdir()
        (workspace / ".git").write_text(
            f"gitdir: {external / '.git'}\n", encoding="utf-8"
        )
        context = ToolContext(
            session_id="external-gitfile-test",
            sandbox=ToolSandbox(workspace),
            services=self.context.services,
        )
        with self.assertRaisesRegex(ToolInputError, "outside linked worktrees"):
            self.registry.require("GitInspect").handler({"action": "diff"}, context)

    def test_git_inspect_refuses_external_object_alternates(self):
        external = self.root / "external-objects"
        external.mkdir()
        git(external, "init", "-b", "main")
        git(external, "config", "user.email", "northstar-tests@example.invalid")
        git(external, "config", "user.name", "Northstar Tests")
        (external / "private.py").write_text("PRIVATE = True\n", encoding="utf-8")
        git(external, "add", "private.py")
        git(external, "commit", "-m", "private repository")
        alternates = self.root / ".git" / "objects" / "info" / "alternates"
        alternates.write_text(str(external / ".git" / "objects") + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ToolInputError, "external Git object alternates"):
            self.registry.require("GitInspect").handler({"action": "diff"}, self.context)

    def test_git_inspect_status_does_not_run_submodule_local_filter(self):
        child = self.root / "child-source"
        child.mkdir()
        git(child, "init", "-b", "main")
        git(child, "config", "user.email", "northstar-tests@example.invalid")
        git(child, "config", "user.name", "Northstar Tests")
        (child / "tracked.txt").write_text("tracked data\n", encoding="utf-8")
        (child / ".gitattributes").write_text(
            "tracked.txt filter=probe\n", encoding="utf-8"
        )
        git(child, "add", "tracked.txt", ".gitattributes")
        git(child, "commit", "-m", "submodule content")
        git(self.root, "-c", "protocol.file.allow=always", "submodule", "add", str(child), "sub")
        git(self.root, "commit", "-m", "record submodule")

        marker = self.root / "submodule-filter-ran"
        command = self.root / "submodule-clean.sh"
        command.write_text(
            f"#!/bin/sh\n: > '{marker}'\ncat\n", encoding="utf-8"
        )
        command.chmod(0o700)
        module_config = self.root / ".git" / "modules" / "sub" / "config"
        git(self.root, "config", "--file", str(module_config), "filter.probe.clean", str(command))
        git(self.root, "config", "submodule.sub.ignore", "none")

        inspected = self.registry.require("GitInspect").handler(
            {"action": "status"}, self.context
        )
        self.assertFalse(inspected.is_error, inspected.text())
        self.assertFalse(marker.exists(), "GitInspect entered and ran the submodule-local filter")

    def test_code_task_shell_neutralizes_submodule_local_git_filter(self):
        child = self.root / "child-source"
        child.mkdir()
        git(child, "init", "-b", "main")
        git(child, "config", "user.email", "northstar-tests@example.invalid")
        git(child, "config", "user.name", "Northstar Tests")
        (child / "tracked.txt").write_text("tracked data\n", encoding="utf-8")
        (child / ".gitattributes").write_text(
            "tracked.txt filter=probe\n", encoding="utf-8"
        )
        git(child, "add", "tracked.txt", ".gitattributes")
        git(child, "commit", "-m", "submodule content")
        git(self.root, "-c", "protocol.file.allow=always", "submodule", "add", str(child), "sub")
        second = self.root / "child-source-2"
        second.mkdir()
        git(second, "init", "-b", "main")
        git(second, "config", "user.email", "northstar-tests@example.invalid")
        git(second, "config", "user.name", "Northstar Tests")
        (second / "tracked.txt").write_text("second child\n", encoding="utf-8")
        git(second, "add", "tracked.txt")
        git(second, "commit", "-m", "second submodule content")
        git(self.root, "-c", "protocol.file.allow=always", "submodule", "add", str(second), "sub2")
        git(self.root, "commit", "-m", "record submodules")
        git(self.root, "config", "filter.capacity-one.clean", "/bin/cat")
        git(self.root, "config", "filter.capacity-two.clean", "/bin/cat")

        marker = self.root / "shell-submodule-filter-ran"
        command = self.root / "shell-submodule-clean.sh"
        command.write_text(
            f"#!/bin/sh\n: > '{marker}'\ncat\n", encoding="utf-8"
        )
        command.chmod(0o700)
        module_config = self.root / ".git" / "modules" / "sub" / "config"
        git(self.root, "config", "--file", str(module_config), "filter.probe.clean", str(command))
        git(self.root, "config", "submodule.sub.ignore", "none")

        shell = self.registry.require("Shell").handler(
            {"command": "git status --short"}, self.context
        )
        self.assertFalse(shell.is_error, shell.text())
        self.assertFalse(marker.exists(), "code-task Shell ran submodule-local filter")

    def test_code_task_shell_rejects_git_safety_environment_override(self):
        for key in ("GIT_CONFIG_COUNT", "GIT_INDEX_FILE", "GIT_TRACE"):
            with self.subTest(key=key):
                result = self.registry.require("Shell").handler(
                    {"command": "git status --short", "env": {key: "0"}},
                    self.context,
                )
                self.assertTrue(result.is_error, result.text())
                self.assertIn("host-controlled", result.text())

    def test_git_inspect_does_not_run_repository_fsmonitor_command(self):
        marker = self.root / "fsmonitor-ran"
        fsmonitor = self.root / "fsmonitor.sh"
        fsmonitor.write_text(
            f"#!/bin/sh\n: > '{marker}'\nprintf 'token\\n\\0'\n",
            encoding="utf-8",
        )
        fsmonitor.chmod(0o700)
        git(self.root, "config", "core.fsmonitor", str(fsmonitor))

        inspected = self.registry.require("GitInspect").handler(
            {"action": "status"}, self.context
        )
        self.assertFalse(inspected.is_error, inspected.text())
        self.assertFalse(marker.exists(), "repository core.fsmonitor command executed")

    def test_apply_patch_cannot_modify_governance_paths(self):
        (self.root / ".northstar").mkdir()
        (self.root / ".northstar" / "config.toml").write_text("mode='default'\n", encoding="utf-8")
        patch = """diff --git a/.northstar/config.toml b/.northstar/config.toml
--- a/.northstar/config.toml
+++ b/.northstar/config.toml
@@ -1 +1 @@
-mode='default'
+mode='bypassPermissions'
"""
        refused = self.registry.require("ApplyPatch").handler({"patch": patch}, self.context)
        self.assertTrue(refused.is_error)
        self.assertIn("patch refused", refused.text())
        self.assertEqual(
            (self.root / ".northstar" / "config.toml").read_text(encoding="utf-8"),
            "mode='default'\n",
        )

    def test_apply_patch_rejects_an_extra_file_section_hidden_after_safe_header(self):
        (self.root / ".northstar").mkdir()
        (self.root / ".northstar" / "config.toml").write_text("mode='default'\n", encoding="utf-8")
        patch = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1,2 +1,2 @@
 def value():
-    return 1
+    return 2
--- a/.northstar/config.toml
+++ b/.northstar/config.toml
@@ -1 +1 @@
-mode='default'
+mode='bypassPermissions'
"""
        refused = self.registry.require("ApplyPatch").handler({"patch": patch}, self.context)
        self.assertTrue(refused.is_error)
        self.assertEqual(
            (self.root / "src" / "app.py").read_text(encoding="utf-8"),
            "def value():\n    return 1\n",
        )
        self.assertEqual(
            (self.root / ".northstar" / "config.toml").read_text(encoding="utf-8"),
            "mode='default'\n",
        )

    def test_run_check_uses_only_the_host_declared_index(self):
        refused = self.registry.require("RunCheck").handler({"index": 1}, self.context)
        self.assertTrue(refused.is_error)
        result = self.registry.require("RunCheck").handler({"index": 0}, self.context)
        self.assertFalse(result.is_error, result.text())
        self.assertTrue(result.data["ok"])
        self.assertEqual(result.data["exit_code"], 0)
        self.assertIn("42", result.text())


if __name__ == "__main__":
    unittest.main()
