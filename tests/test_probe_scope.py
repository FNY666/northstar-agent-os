"""The probe helpers have to reach the upstream runner.

The probe loop was lifted into a module level function so that a repaired
run could take the same path as the first attempt. The upstream imports
stayed inside ``main``, where the helper could not see them, and every
probe failed with a name error instead of running. Nothing in the unit
tests noticed, because they never call the upstream runner.

So the helper is checked here: the names it uses must be resolvable where
the helper lives.
"""

from __future__ import annotations

import ast
import builtins
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

PROBE_SCRIPT = ROOT / "scripts" / "run_integrity_check.py"


def _imported_names(nodes) -> set:
    names: set = set()
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _bound_names(tree: ast.Module) -> set:
    """The names bound at module level."""
    names: set = set()
    for node in tree.body:
        names |= _imported_names([node])
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, ast.Try):
            names |= _imported_names(ast.walk(node))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
    return names


def _local_names(node: ast.AST) -> set:
    """The names bound inside a function."""
    names: set = set()
    for child in ast.walk(node):
        if isinstance(child, ast.arg):
            names.add(child.arg)
        elif isinstance(child, ast.Assign):
            for target in child.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
                else:
                    for inner in ast.walk(target):
                        if isinstance(inner, ast.Name):
                            names.add(inner.id)
        elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name):
            names.add(child.target.id)
        elif isinstance(child, (ast.For, ast.AsyncFor)):
            for target in ast.walk(child.target):
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(child, ast.comprehension):
            for target in ast.walk(child.target):
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(child, ast.ExceptHandler) and child.name:
            names.add(child.name)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(child.name)
        elif isinstance(child, ast.withitem) and isinstance(child.optional_vars, ast.Name):
            names.add(child.optional_vars.id)
    # An import inside the function binds there too.
    names |= _imported_names(ast.walk(node))
    return names


class ProbeHelperScopeTests(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse(PROBE_SCRIPT.read_text(encoding="utf-8"))

    def test_the_upstream_runner_is_reachable_from_the_module(self):
        names = _bound_names(self.tree)
        self.assertIn("run_instance", names)
        self.assertIn("make_test_spec", names)

    def test_the_helpers_are_module_level_functions(self):
        functions = {
            node.name for node in self.tree.body if isinstance(node, ast.FunctionDef)
        }
        self.assertIn("_run_probes", functions)
        self.assertIn("_repair_and_retry", functions)

    def test_the_helpers_do_not_rely_on_names_of_the_caller(self):
        """Every name a helper uses has to be bound where the helper lives."""
        module_names = _bound_names(self.tree)
        module_names |= set(dir(builtins))
        helpers = {
            node.name: node
            for node in self.tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in ("_run_probes", "_repair_and_retry")
        }
        self.assertTrue(helpers)
        for name, node in helpers.items():
            used = {
                child.id
                for child in ast.walk(node)
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load)
            }
            unresolved = used - module_names - _local_names(node)
            self.assertEqual(unresolved, set(), f"{name} uses {sorted(unresolved)}")


if __name__ == "__main__":
    unittest.main()
