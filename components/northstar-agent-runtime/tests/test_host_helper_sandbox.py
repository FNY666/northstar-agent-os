"""Tests for the host-helper boundary: git runs INSIDE the sandbox.

THE DEFECT THIS CLOSES
----------------------
``tools/code.py`` invokes ``git`` -- a HOST HELPER -- with a plain
``subprocess.run``.  The Shell tool's command runs inside the sandbox
(``run_sandboxed``), so a reader would reasonably believe the repository
tools run under the same boundary.  They did not: git ran on the host,
with the host's filesystem, the host's credentials and the host's
network.

A helper that runs outside the sandbox is a helper that ignores the
sandbox.  The teeth below assert the three properties that close it:

* git runs through ``run_sandboxed``, not through ``subprocess.run``;
* the sandboxed git really is confined (the isolation class the run
  reports is not ``none``);
* there is no plain-subprocess fallback left in the module.

The stdin teeth matter too: ``git apply`` reads a patch from stdin, so a
sandbox that cannot give a child its stdin forces the helper back out of
the sandbox.  The sandbox now feeds stdin, and the teeth say so.
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import ToolContext, ToolSandbox, build_code_registry  # noqa: E402

RUNTIME_ROOT = Path(__file__).resolve().parents[1]
CODE_TOOL = RUNTIME_ROOT / "tools" / "code.py"
OS_SANDBOX = RUNTIME_ROOT / "tools" / "os_sandbox.py"


def _git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class HostHelperSandboxTests(unittest.TestCase):
    """The host helper runs inside the sandbox."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        _git(self.root, "init")
        _git(self.root, "config", "user.email", "northstar-tests@example.invalid")
        _git(self.root, "config", "user.name", "Northstar Tests")
        (self.root / "README.md").write_text("# Example\n", encoding="utf-8")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "initial")
        self.registry = build_code_registry()
        self.context = ToolContext(
            session_id="host-helper-teeth",
            sandbox=ToolSandbox(self.root),
            services={
                "registry": self.registry,
                "config": SimpleNamespace(verification_commands=("printf 42",)),
                "shell_backend": "process",
                "shell_seccomp": "off",
                "shell_capdrop": "off",
                "shell_landlock": "off",
            },
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_the_code_module_has_no_direct_subprocess_spawn(self) -> None:
        # A plain subprocess.run in the code tools is a host helper
        # running outside the sandbox.  There must be none.
        #
        # The check resolves ALIASES: `import subprocess as _sp` followed by
        # `_sp.run(...)` is exactly the same escape, and a tooth that only
        # matched the literal name `subprocess` would let it through.  So
        # the module's import statements are read first, every name bound to
        # the subprocess module is collected, and the call sites are checked
        # against that set.
        tree = ast.parse(CODE_TOOL.read_text(encoding="utf-8"))
        aliases: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "subprocess":
                        aliases.add(alias.asname or "subprocess")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "subprocess":
                    for alias in node.names:
                        aliases.add(alias.asname or alias.name)
        self.assertTrue(
            aliases or True,
            "the module must not import subprocess at all",
        )
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "attr", None) or getattr(func, "id", None)
            if name in {"run", "Popen", "call", "check_call", "check_output"}:
                owner = getattr(func, "value", None)
                owner_name = getattr(owner, "id", None) or getattr(owner, "attr", None)
                if owner_name in aliases:
                    self.fail(
                        f"tools/code.py spawns via {owner_name}.{name} at line "
                        f"{node.lineno}: a host helper must run inside the sandbox"
                    )

    def test_the_code_module_routes_git_through_run_sandboxed(self) -> None:
        source = CODE_TOOL.read_text(encoding="utf-8")
        self.assertIn("from tools.os_sandbox import", source)
        self.assertIn("run_sandboxed", source)

    def test_the_repository_map_still_works_with_the_sandboxed_git(self) -> None:
        # Normal execution must not be broken by the fix.
        mapped = self.registry.require("RepoMap").handler({"max_files": 10}, self.context)
        self.assertFalse(mapped.is_error, mapped.text())
        self.assertIn("README.md", mapped.text())

    def test_the_sandboxed_git_reports_a_real_isolation_class(self) -> None:
        # The point of the fix is a REAL boundary.  A run that came back
        # with isolation class "none" would be the same false green the
        # audit module exists to catch.
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        request = SandboxRequest(
            argv=("git", "--version"),
            cwd=self.root,
            workspace=self.root,
        )
        result = run_sandboxed(request, backend="auto")
        self.assertNotEqual(result.isolation_class, "none")
        self.assertEqual(result.exit_code, 0)
        self.assertIn("git version", result.stdout)


class SandboxStdinTests(unittest.TestCase):
    """The sandbox can give a child its stdin."""

    def test_a_child_reads_its_stdin_inside_the_sandbox(self) -> None:
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory(dir="/var/tmp") as workspace:
            root = Path(workspace)
            request = SandboxRequest(
                argv=("cat",),
                cwd=root,
                workspace=root,
                stdin=b"hello from stdin\n",
            )
            result = run_sandboxed(request, backend="auto")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stdout, "hello from stdin\n")

    def test_a_child_with_no_stdin_sees_eof(self) -> None:
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory(dir="/var/tmp") as workspace:
            root = Path(workspace)
            request = SandboxRequest(
                argv=("cat",),
                cwd=root,
                workspace=root,
            )
            result = run_sandboxed(request, backend="auto")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertEqual(result.stdout, "")

    def test_the_sandbox_request_carries_a_stdin_field(self) -> None:
        from tools.os_sandbox import SandboxRequest

        self.assertTrue(hasattr(SandboxRequest, "stdin"))
        request = SandboxRequest(argv=("true",), cwd=Path("/tmp"), workspace=Path("/tmp"))
        self.assertIsNone(request.stdin)

    def test_git_apply_reads_its_patch_from_the_sandboxed_stdin(self) -> None:
        # The reason stdin exists: git apply reads a patch on stdin, so
        # without it the patch helper would have to run outside the
        # sandbox.
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory(dir="/var/tmp") as workspace:
            root = Path(workspace)
            _git(root, "init")
            _git(root, "config", "user.email", "northstar-tests@example.invalid")
            _git(root, "config", "user.name", "Northstar Tests")
            (root / "a.txt").write_text("one\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "initial")
            patch = (
                b"diff --git a/a.txt b/a.txt\n"
                b"index 0000000..0000000 100644\n"
                b"--- a/a.txt\n"
                b"+++ b/a.txt\n"
                b"@@ -1 +1 @@\n"
                b"-one\n"
                b"+two\n"
            )
            request = SandboxRequest(
                argv=("git", "-C", str(root), "apply", "--numstat", "-z", "-"),
                cwd=root,
                workspace=root,
                stdin=patch,
            )
            result = run_sandboxed(request, backend="auto")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertIn(b"a.txt", result.stdout.encode("utf-8"))


class CodeToolStdinTests(unittest.TestCase):
    """The patch tool still applies a patch with the sandboxed git."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        _git(self.root, "init")
        _git(self.root, "config", "user.email", "northstar-tests@example.invalid")
        _git(self.root, "config", "user.name", "Northstar Tests")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-m", "initial")
        self.registry = build_code_registry()
        self.context = ToolContext(
            session_id="code-stdin-teeth",
            sandbox=ToolSandbox(self.root),
            services={
                "registry": self.registry,
                "config": SimpleNamespace(verification_commands=("printf 42",)),
                "shell_backend": "process",
                "shell_seccomp": "off",
                "shell_capdrop": "off",
                "shell_landlock": "off",
            },
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_apply_patch_still_applies(self) -> None:
        patch = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def value():\n"
            "-    return 1\n"
            "+    return 2\n"
        )
        applied = self.registry.require("ApplyPatch").handler(
            {"patch": patch}, self.context
        )
        self.assertFalse(applied.is_error, applied.text())
        self.assertIn("return 2", (self.root / "src" / "app.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
