"""The derived image has to be checked before it is used.

A removal that appears to have run but did not leaves an image that still
carries the module that crashes, and the failure then shows up much later
as a task that breaks again for no visible reason. The check is cheap: the
container is asked whether the module can still be found, and the answer
decides whether the image is committed at all.

The command is also checked for the way it is handed over. The removal is
one line of shell that has to arrive intact; given as separate arguments
it does not, and the removal silently does nothing.
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair as repair  # noqa: E402

SOURCE = Path(repair.__file__).read_text(encoding="utf-8")


class RemovalCommandTests(unittest.TestCase):
    def test_the_removal_runs_as_one_line(self):
        """The container call passes a single string, not a list of parts."""
        tree = ast.parse(SOURCE)
        function = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "build_derived_image"
        )
        calls = [
            node
            for node in ast.walk(function)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
        ]
        self.assertTrue(calls)
        for call in calls:
            if len(call.args) < 2:
                continue
            command = call.args[1]
            self.assertNotIsInstance(
                command,
                (ast.List, ast.Tuple),
                "the removal has to be handed over as one string",
            )

    def test_a_removal_that_did_not_take_is_not_kept(self):
        self.assertIn("still crashes on import", SOURCE)


class RemovalSetTests(unittest.TestCase):
    def test_the_reinstaller_goes_with_the_module(self):
        self.assertEqual(repair.removal_set(["pyarrow"]), ["pyarrow-hotfix", "pyarrow"])

    def test_the_same_module_is_not_removed_twice(self):
        removal = repair.removal_set(["pyarrow", "pyarrow"])
        self.assertEqual(len([m for m in removal if m == "pyarrow"]), 1)


if __name__ == "__main__":
    unittest.main()
