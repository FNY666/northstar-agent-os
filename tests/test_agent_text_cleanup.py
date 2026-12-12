"""RED: the branch's own files must carry no dead import and no stale path.

THE DEFECT
----------
Two kinds of dead weight crept into this slice:

1.  ``tests/test_duplicate_definitions.py`` walks ``SOURCE_DIRS`` to find
    the repository's Python files.  One of those entries -- ``"tools"`` --
    names a directory that has NEVER existed at the repository root:
    ``git log --all --diff-filter=A -- 'tools/*.py'`` is empty, and the
    directory is absent from the base tree too.  A stale entry in a
    coverage list is not harmless: the list is what the coverage
    assertion compares ``git ls-files`` against, so a name that resolves
    to nothing makes the comparison depend on a directory that is not
    there.  It is dead weight in a guard whose whole job is to state
    what it covers.

2.  Nine modules in the ablation harness import a name they never use
    (``shutil``, ``subprocess``, ``sys``, ``tempfile``, ``Iterable`` in
    ``ablation.py``; ``json`` in ``fill_scorecard.py`` and
    ``scorecard.py``; ``ablation`` in ``merge_workers.py``;
    ``blind_judge`` in ``rejudge.py``; ``os`` in ``run_condition.py``;
    ``Path`` in ``scorecard.py``).  An unused import is a claim that the
    module needs the dependency, and the module does not.

WHY A TEST
----------
A cleanup with no guard is a cleanup that comes back: the next person
adds an import, uses it once, deletes the use, and the import stays.
So the check is planted: the control below feeds the checker a module
with a deliberately dead import and requires it to be caught.

WHAT THIS TEST DOES NOT DO
--------------------------
It does not police the whole repository -- the runtime component and
the other components have their own conventions and their own owners.
It covers THIS SLICE's files: the guard the slice widened, and the
ablation harness the slice shipped.  A check that covers part of the
tree and says it covers all of it is worse than one that says which
part it covers.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: The directories the duplicate-definition guard claims to scan.  Every
#: name must resolve to a directory that EXISTS -- a name that resolves
#: to nothing is a claim about a surface that is not there.
DUPLICATE_GUARD = ROOT / "tests/test_duplicate_definitions.py"

#: The ablation harness the slice shipped.
HARNESS = ROOT / "research/agent-text-ablation-2026-12"


def _source_dirs() -> tuple[str, ...]:
    """The ``SOURCE_DIRS`` tuple, read from the guard's SOURCE."""
    tree = ast.parse(DUPLICATE_GUARD.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SOURCE_DIRS":
                    return tuple(
                        element.value
                        for element in node.value.elts
                        if isinstance(element, ast.Constant)
                        and isinstance(element.value, str)
                    )
    raise AssertionError("the guard no longer defines SOURCE_DIRS")


def _imported_names(source: str) -> dict[str, int]:
    """Every name the module imports, mapped to its line."""
    out: dict[str, int] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out[(alias.asname or alias.name).split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    out[alias.asname or alias.name] = node.lineno
    return out


def _used_names(tree: ast.AST) -> set[str]:
    """Every name the module reads."""
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            current = node
            while isinstance(current, ast.Attribute):
                current = current.value
            if isinstance(current, ast.Name):
                used.add(current.id)
    return used


def _dead_imports(source: str) -> list[tuple[str, int]]:
    """The imports the module never reads.

    ``from __future__ import annotations`` is not an import the module
    "uses" in the ordinary sense -- it is a compiler directive -- so it
    is excluded here.
    """
    tree = ast.parse(source)
    imported = _imported_names(source)
    used = _used_names(tree)
    dead: list[tuple[str, int]] = []
    for name, line in imported.items():
        if name == "annotations":
            continue
        if name in used:
            continue
        dead.append((name, line))
    return dead


def _dead_functions(sources: dict[str, str]) -> list[tuple[str, str, int]]:
    """The module-level functions no module in the package ever calls.

    The reachability check is AST-based, not a substring search: a
    ``def run()`` must not be called dead just because some other
    function is named ``run_condition``.  A ``def`` node does not
    introduce an ``ast.Name``, so every ``ast.Name`` and every
    ``ast.Attribute`` in the package is a real reference, and a
    function whose name never appears among them is unreachable.

    A cross-module call (``ablation.score_from_checks(...)``) shows up
    as an ``ast.Attribute``, and a same-module call shows up as an
    ``ast.Name``, so both count as reachable.
    """
    referenced: set[str] = set()
    for source in sources.values():
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Name):
                referenced.add(node.id)
            elif isinstance(node, ast.Attribute):
                referenced.add(node.attr)
    dead: list[tuple[str, str, int]] = []
    for name, source in sources.items():
        for node in ast.parse(source).body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name.startswith("__"):
                continue
            if node.name not in referenced:
                dead.append((name, node.name, node.lineno))
    return dead


class SourceDirsResolveTests(unittest.TestCase):
    """A coverage list must name directories that exist."""

    def test_every_source_dir_exists(self):
        """Every name in SOURCE_DIRS resolves to a directory in the tree.

        A name that resolves to nothing is dead weight in the guard
        whose whole job is to state what it covers.
        """
        missing = [
            name for name in _source_dirs() if not (ROOT / name).is_dir()
        ]
        self.assertEqual(
            [],
            missing,
            "the duplicate-definition guard claims to scan %s, which does "
            "not exist in the tree; a coverage list that names a surface "
            "that is not there cannot be compared against git ls-files "
            "honestly" % ", ".join(missing),
        )


class NoDeadImportsTests(unittest.TestCase):
    """An import the module never reads is a claim the module does not need."""

    def test_the_harness_modules_have_no_dead_import(self):
        """No module in the ablation harness imports a name it never uses."""
        modules = sorted(HARNESS.glob("*.py"))
        self.assertGreater(len(modules), 5, "the harness is missing")
        dead: list[str] = []
        for module in modules:
            for name, line in _dead_imports(module.read_text(encoding="utf-8")):
                dead.append("%s:%d imports %s and never uses it" % (module.name, line, name))
        self.assertEqual(
            [],
            dead,
            "these imports are dead -- the module never reads the name:\n  "
            + "\n  ".join(dead),
        )

    def test_the_checker_notices_a_dead_import(self):
        """The control: the check above is shown able to fail.

        A checker that reports nothing because it looks at the wrong
        thing would make the test above pass for the wrong reason, so
        the same routine is fed a module with a deliberately dead import.
        """
        planted = (
            "from __future__ import annotations\n"
            "import json\n"
            "import os\n"
            "\n"
            "def f():\n"
            "    return 1\n"
        )
        dead = dict(_dead_imports(planted))
        self.assertIn("json", dead, "the checker missed a dead import")
        self.assertIn("os", dead, "the checker missed a dead import")

        used_plant = (
            "from __future__ import annotations\n"
            "import json\n"
            "\n"
            "def f():\n"
            "    return json.dumps({})\n"
        )
        self.assertNotIn(
            "json",
            dict(_dead_imports(used_plant)),
            "the checker called a USED import dead",
        )


class NoDeadFunctionsTests(unittest.TestCase):
    """A function the package ships and nobody calls is dead weight."""

    def test_the_harness_modules_have_no_dead_function(self):
        """No module-level function in the harness is unreachable."""
        modules = sorted(HARNESS.glob("*.py"))
        self.assertGreater(len(modules), 5, "the harness is missing")
        sources = {
            module.name: module.read_text(encoding="utf-8") for module in modules
        }
        dead = _dead_functions(sources)
        self.assertEqual(
            [],
            dead,
            "these functions are never called anywhere in the harness "
            "package:\n  "
            + "\n  ".join(
                "%s:%d %s()" % (module, line, name)
                for module, name, line in dead
            ),
        )

    def test_the_checker_notices_a_dead_function(self):
        """The control: the check above is shown able to fail.

        The same routine is fed a package with a deliberately unreachable
        function, and one whose function IS called, so the check cannot
        pass for the wrong reason.
        """
        dead_plant = {
            "a.py": "def used():\n    return 1\n",
            "b.py": "import a\n\ndef go():\n    return a.used()\n",
            "c.py": "def never_called():\n    return 2\n",
        }
        dead = dict((name, line) for _mod, name, line in _dead_functions(dead_plant))
        self.assertIn("never_called", dead, "the checker missed a dead function")
        self.assertNotIn("used", dead, "the checker called a CROSS-MODULE call dead")

        same_module_plant = {
            "a.py": "def helper():\n    return 1\n\ndef go():\n    return helper()\n",
        }
        dead = dict(
            (name, line) for _mod, name, line in _dead_functions(same_module_plant)
        )
        self.assertNotIn(
            "helper", dead, "the checker called a SAME-MODULE call dead"
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
