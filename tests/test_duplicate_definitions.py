"""A module must not define the same top-level name twice.

THE DEFECT, MEASURED (2026-11-16)
---------------------------------
Fifty of the runtime's shipped modules -- the whole ``ba_01``..``ba_50``
family -- carry a duplicated block of source.  Each defines ``_tests``
twice, and the ``if __name__ == "__main__":`` block twice, with the second
copy byte-identical to the first::

    $ cat -n components/northstar-agent-runtime/ba_01.py
         1  '''ba_01: add_two utility.'''
         2
         3  def add_two(x):
         4      return x + 2
         5
         6  def _tests():
         7      assert add_two(1) == 3
         8      assert add_two(0) == 2
         9
    10  if __name__ == '__main__':
    11      _tests(); print('ok')
    12
    13  def _tests():          <-- the SECOND copy
    14      assert add_two(1) == 3
    15      assert add_two(0) == 2
    16
    17  if __name__ == '__main__':
    18      _tests(); print('ok')

The observable effect is not cosmetic.  Python's module namespace holds
ONE entry per name, so the second definition replaces the first: the
first is dead code that can never be called, and the module's own
self-test runs TWICE on every invocation::

    $ python3 components/northstar-agent-runtime/ba_01.py
    ok
    ok

THE SCOPE IS EXACT
------------------
Measured over every ``.py`` file in the repository:

* 50 files have a duplicated top-level definition;
* all 50 are the ``ba_*`` family in the runtime component;
* all 50 have byte-identical duplicate bodies;
* **zero** files anywhere have a duplicate whose bodies DIFFER.

That last measurement is the reason the guard must catch BOTH cases.  A
duplicate whose bodies differ is not untidy -- it is a live definition
silently shadowed by a different one, which is the failure a reader
cannot see.  The repository happens to contain no such case today; the
guard has to be able to see one anyway, because "we have not been bitten
yet" is not a property a guard can rely on.

WHAT THIS GUARD IS NOT
----------------------
It does not remove the ``ba_*`` modules, rename them, or change their
public behaviour.  ``docs/design/exclusion-reasons.md`` records that they
are deliberate ("scratch utility modules from the mock batches").  The
defect is the DUPLICATED SOURCE inside them, not their existence.

THE RULE THIS SLICE PINS
-------------------------
> **No module in the repository defines the same top-level name twice.**

Checked over the WHOLE repository, not one component: a duplicate in a
component's ``tests/`` directory is just as invisible as one in a
shipped module, and a guard that only looked at the shipped modules
would miss half the surface.

AND THE SCOPE IS NOW MEASURED, NOT ASSUMED
-------------------------------------------
The sentence above was true of the RULE and false of the CODE for two
rounds.  The directory list the scan walked was five names long, and it
covered 3,327 of the repository's 3,626 tracked Python files -- the 299
it missed were ``research/`` (261), ``benchmarks/`` (37) and ``docs/``
(1).  Nobody noticed, because the check PASSED: the rule holds on the
part the scan looked at, so the uncovered part was never in question.

Re-measured over the whole surface, including the directories this
slice added, the result is unchanged and now MEASURED rather than
assumed:

* 3,626 tracked Python files, all of them parse;
* **zero** of them define a top-level name twice.

So the widened scope finds no new defect.  That is a result, and it is
worth having: the previous "zero duplicates" was a statement about
3,327 files wearing the label of a statement about 3,626.

Three files rebind a top-level *assignment* -- ``MOD`` twice in two
runtime test files, and ``x`` five times in
``research/nextgen-continuity-2026-09/.../independent_probes.py``.
That is ordinary Python: rebinding a variable is not shadowing a
definition, and the first value is not dead code.  The rule this guard
pins is about DEFINITIONS, and it says so.
"""
from __future__ import annotations

import ast
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: The directories whose ``.py`` files are part of the repository's source.
#: ``tests`` is INCLUDED: a duplicated definition in a test file is just
#: as dead a piece of code as one in a shipped module.
#:
#: ``research`` and ``benchmarks`` are included too, and they were NOT
#: before this slice.  The scan's own docstring claimed "Checked over the
#: WHOLE repository, not one component", and the rule it states is
#: "No module in the repository defines the same top-level name twice"
#: -- but the list of directories it walked was five names long and
#: covered 3,327 of the repository's 3,626 tracked Python files.  The
#: 299 it missed were `research/` (261), `benchmarks/` (37) and `docs/`
#: (1).  The gap was invisible for two reasons: the uncovered
#: directories are not where the eye goes when reading a test file, and
#: the check PASSED, so nothing pointed at it.  A guard that covers
#: part of the surface and says it covers all of it is worse than one
#: that says which part it covers.
#:
#: ``docs`` is included for the same reason: ``cli_golden.py`` is a
#: verification tool that lives in a plan directory, and a duplicate
#: definition in it is exactly as dead as one in a component.
#:
#: ``tools`` was in this list and is GONE, because there has never been a
#: ``tools/`` directory at the repository root -- ``git log --all
#: --diff-filter=A -- 'tools/*.py'`` is empty, and the base tree does
#: not have it either.  The runtime's own ``tools/`` lives under
#: ``components/northstar-agent-runtime/``, which ``components`` already
#: covers.  A name that resolves to nothing is dead weight in a list
#: whose whole job is to state what the scan covers, and
#: ``tests/test_agent_text_cleanup.py`` now holds the list to that.
SOURCE_DIRS = (
    "components",
    "tests",
    "scripts",
    "examples",
    "research",
    "benchmarks",
    "docs",
    "hex",
    "fuzz",
)

#: Directories that hold generated or vendored code, not the repository's
#: own source.  A duplicate there is somebody else's problem.
EXCLUDED_DIR_NAMES = frozenset(
    {
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "sdk-ts",
        ".git",
        ".pytest_cache",
    }
)


def _source_files_in(root: Path) -> list[Path]:
    """Every ``.py`` file under ``root`` that is part of the source.

    The list of directories is the one above, and the walk is a plain
    ``rglob``.  Both facts are checked by the tests below: a scan whose
    coverage is narrower than its rule claims is the defect this slice
    exists to close, so the coverage itself has to be an assertion
    rather than a comment.
    """
    found: list[Path] = []
    for name in SOURCE_DIRS:
        base = root / name
        if not base.is_dir():
            continue
        for path in base.rglob("*.py"):
            relative = path.relative_to(root)
            if EXCLUDED_DIR_NAMES.intersection(relative.parts):
                continue
            found.append(path)
    return sorted(found)


def _source_files() -> list[Path]:
    """Every ``.py`` file that is part of the repository's own source."""
    return _source_files_in(ROOT)


def duplicate_top_level_definitions(source: str) -> list[tuple[str, bool]]:
    """The top-level names a module defines more than once.

    Returns ``(name, bodies_differ)`` pairs, sorted by name.

    ``bodies_differ`` is True when the duplicate definitions are NOT
    byte-for-byte equivalent -- the case in which the first definition is
    silently dead code carrying different behaviour.  The identical case is
    merely untidy; the differing case is a defect.
    """
    tree = ast.parse(source)
    by_name: dict[str, list[ast.AST]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            by_name.setdefault(node.name, []).append(node)

    duplicates: list[tuple[str, bool]] = []
    for name, nodes in by_name.items():
        if len(nodes) < 2:
            continue
        bodies = {
            ast.dump(ast.Module(body=node.body, type_ignores=[])) for node in nodes
        }
        duplicates.append((name, len(bodies) > 1))
    return sorted(duplicates)


#: The runtime component, whose ``ba_*`` family this slice repaired.
RUNTIME = ROOT / "components" / "northstar-agent-runtime"


def _ba_modules() -> list[Path]:
    """The runtime's ``ba_01``..``ba_50`` family, in order."""
    return [RUNTIME / ("ba_%02d.py" % index) for index in range(1, 51)]


def _load(path: Path, name: str):
    """Import a module from its file, by path."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module



def _assert_scan_covers_tracked(root: Path = ROOT) -> None:
    """Every tracked Python file must be inside the scan.

    The scan's coverage is the thing this file pins, and git's index
    is the ground truth for what the repository tracks.  A tracked file
    under a directory the scan does not walk is a hole, and a hole that
    opens because somebody added a directory is how this guard was
    blind for two rounds.

    The comparison needs git, and git is not always there: a checkout
    of a single file, an unpacked source tree, a CI step that runs the
    tests outside a repository.  In that case ``git ls-files`` exits
    128, and the old code let the ``CalledProcessError`` escape -- an
    ERROR under the runner CI uses, with a subprocess traceback where
    a sentence should be.

    So the git call is made explicit, and its failure becomes an
    assertion with a message that says what is missing.  The control
    now FAILS where it used to ERROR, and says why.
    """
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "*.py"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(
            "the coverage control needs git's index, but `git ls-files` "
            "failed in %s (exit %d): %s\n"
            "This control compares the scan against the files the "
            "repository tracks, so it cannot run outside a git "
            "repository."
            % (
                root,
                result.returncode,
                (result.stderr or "").strip().splitlines()[:1],
            )
        )
    tracked = result.stdout.split()
    scanned = {str(path.relative_to(root)) for path in _source_files_in(root)}
    # A tracked file under a directory the scan does not walk is a
    # hole.  `examples/demo/workspace/.northstar/` is inside
    # `examples/`, which IS walked, so it is not a hole.
    uncovered = sorted(set(tracked) - scanned)
    if uncovered:
        raise AssertionError(
            "these tracked Python files are not scanned, so a duplicate "
            "definition in them is invisible: %s" % uncovered[:20]
        )


class DuplicateDefinitionTests(unittest.TestCase):
    """The repository must not define the same top-level name twice."""

    def test_no_module_defines_the_same_top_level_name_twice(self):
        offenders: list[str] = []
        for path in _source_files():
            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for name, differ in duplicate_top_level_definitions(source):
                kind = "differing bodies" if differ else "identical bodies"
                offenders.append(
                    "%s: defines %r %d times (%s)"
                    % (path.relative_to(ROOT), name, 2, kind)
                )
        self.assertEqual(
            offenders,
            [],
            "module(s) defining a top-level name more than once:\n  "
            + "\n  ".join(offenders),
        )

    def test_the_scan_actually_covers_the_repository(self):
        # A scan that finds nothing would pass the assertion above
        # vacuously.  The repository has well over a thousand Python
        # files; the scan must find them, and it must find the `ba_*`
        # family it is meant to police.
        files = _source_files()
        self.assertGreater(
            len(files),
            1000,
            "the scan found only %d files -- it is not scanning the "
            "repository" % len(files),
        )
        names = {path.name for path in files}
        self.assertIn("ba_01.py", names, "the scan does not reach the runtime")
        self.assertIn(
            "test_duplicate_definitions.py",
            names,
            "the scan does not reach the repository's own tests",
        )


class ScanCoverageTests(unittest.TestCase):
    """The scan's COVERAGE is an assertion, not a comment.

    The rule this file states is repository-wide: "No module in the
    repository defines the same top-level name twice."  For two rounds
    the scan walked five directories and the docstring said "the WHOLE
    repository", and nothing caught the difference, because the rule
    was TRUE on the part it scanned.  A guard's coverage has to be
    pinned the same way its verdict is, or "the check passes" keeps
    meaning "the check passes on the part it looked at".

    These tests therefore assert two things: that the directories the
    rule names are REACHED, and that the scan sees every Python file
    the repository tracks -- so a directory added later cannot fall out
    of the scan silently, which is how this gap opened in the first
    place.
    """

    def test_the_scan_reaches_every_directory_the_rule_names(self):
        files = _source_files()
        reached = {
            path.relative_to(ROOT).parts[0] for path in files
        }
        for name in SOURCE_DIRS:
            if not (ROOT / name).is_dir():
                # `tools` does not exist in this tree; the scan skips a
                # directory that is not there rather than failing.
                continue
            self.assertIn(
                name,
                reached,
                "the scan does not reach %s, so a duplicate definition "
                "there is invisible" % name,
            )

    def test_the_scan_reaches_the_directories_this_slice_added(self):
        """The specific gap: `research/` and `benchmarks/` were uncovered."""
        reached = {
            path.relative_to(ROOT).parts[0] for path in _source_files()
        }
        for name in ("research", "benchmarks"):
            self.assertIn(
                name,
                reached,
                "the scan does not reach %s" % name,
            )

    def test_the_scan_sees_every_python_file_the_repository_tracks(self):
        """A directory added later cannot fall out of the scan silently.

        This is the failure mode that produced the gap: `research/` and
        `benchmarks/` were added to the tree, the scan's directory list
        was not changed, and the check kept passing.  Comparing the
        scan's file list against git's own index closes that door for
        every future directory.
        """
        # The comparison and its diagnostic live in one place, so the
        # control and the tests that exercise the diagnostic are the
        # same code path rather than two copies that can drift.
        _assert_scan_covers_tracked(ROOT)

    def test_the_scan_reaches_the_guard_module_itself(self):
        """The instrument must be inside the instrument's own scan.

        The audit's guard module lives in `tests/`, and `tests/` was
        already walked, so a duplicate definition in the guard module
        WAS caught by this scan.  That was luck of placement, not
        design: the OTHER duplicate guard -- the one inside the audit's
        own check script -- only looked under the ablation harness
        directory, and so could not see the guard module at all.
        That blindness is fixed in the check script; this test pins
        that the repository-wide scan still covers the guard module.
        """
        names = {path.name for path in _source_files()}
        self.assertIn(
            "agent_text_measurements.py",
            names,
            "the repository-wide scan does not reach the audit's guard "
            "module, so a duplicate definition in it is invisible",
        )


class OutOfRepositoryDiagnosticTests(unittest.TestCase):
    """Outside a git repository the coverage control must FAIL, not ERROR.

    The verification window found this (§13.10, item 5).  The coverage
    control compares the scan's file list against git's own index, and
    it did so with ``check=True``.  ``git ls-files`` exits 128 outside a
    repository, so the call raised ``CalledProcessError``, and under
    the runner CI uses for this file (``python -m unittest``) that is
    reported as an ERROR, not a FAILURE.

    The difference is not cosmetic.  An error in a test file aborts
    the run's accounting in a way a failure does not, and the message
    the reader sees is a subprocess traceback rather than a sentence
    about what the control was trying to establish.  The ASSERTION is
    sound -- git's index is the right thing to compare against; only
    the DIAGNOSTIC is weaker than it needs to be.

    So the control is given a helper that turns "this is not a git
    repository" into a clear FAILURE, and these tests prove it: they
    run the control's own code path against a directory that is
    deliberately NOT a repository, and require an ``AssertionError``
    naming the problem.  An error here would be the bug this class
    exists to close, so the test distinguishes the two explicitly.
    """

    def _not_a_repository(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="b173-not-a-repo-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        # A directory with no ``.git`` anywhere above it.  ``/tmp`` is
        # not inside a repository, so the temporary directory is not
        # either -- but the control reads git's own answer rather than
        # assuming it, so this is confirmed rather than assumed.
        result = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "--git-dir"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.assertNotEqual(
            result.returncode,
            0,
            "the control directory is inside a git repository, so this "
            "test would prove nothing",
        )
        return directory

    def test_the_control_fails_with_a_clear_message_outside_a_repository(self):
        """The defect the window found, reproduced and fixed."""
        directory = self._not_a_repository()
        with self.assertRaises(AssertionError) as caught:
            _assert_scan_covers_tracked(directory)
        message = str(caught.exception)
        self.assertIn("git", message.lower())
        self.assertIn("repository", message.lower())
        self.assertIn(str(directory), message)

    def test_the_control_does_not_raise_a_subprocess_error(self):
        """The control must not ERROR where it used to.

        ``CalledProcessError`` is an ERROR under unittest; the fix has
        to turn it into a FAILURE.  Asserting the exact exception type
        is what pins that: a plain ``assertRaises(Exception)`` would
        pass for the buggy behaviour too.
        """
        directory = self._not_a_repository()
        try:
            _assert_scan_covers_tracked(directory)
        except AssertionError:
            pass
        except subprocess.CalledProcessError as error:  # pragma: no cover
            self.fail(
                "the control still raises a subprocess error rather than "
                "failing: %r" % (error,)
            )
        else:  # pragma: no cover
            self.fail("the control did not complain at all")

    def test_the_control_is_quiet_inside_a_real_repository(self):
        """The fix must not make the control complain where it should not.

        A diagnostic that always fires is as useless as one that never
        does, so the control is run against the repository itself and
        required to pass.

        When this file is run OUTSIDE a repository -- a single-file
        checkout, an unpacked tarball -- the premise does not hold and
        the test says so rather than failing: the control is *supposed*
        to complain there, and the test above is what pins that.
        """
        result = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--git-dir"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode != 0:
            self.skipTest("this checkout is not a git repository")
        _assert_scan_covers_tracked(ROOT)


class RepairedFamilyTests(unittest.TestCase):
    """The repaired family must still work, and must work ONCE.

    The fix removed a DUPLICATE, not a test.  These tests pin that the
    ``ba_*`` modules still expose their public function, still pass
    their own self-test, and now run it exactly once.

    They IMPORT the modules rather than reading them as text, because a
    test that only reads the source cannot tell a working module from a
    broken one.
    """

    def test_every_ba_module_still_exposes_its_public_function(self):
        for path in _ba_modules():
            with self.subTest(module=path.name):
                module = _load(path, "b173_ba_" + path.stem)
                public = [
                    name
                    for name in vars(module)
                    if not name.startswith("_") and callable(vars(module)[name])
                ]
                self.assertEqual(
                    len(public),
                    1,
                    "%s should expose exactly one public callable, found %s"
                    % (path.name, public),
                )

    def test_every_ba_module_still_passes_its_own_self_test(self):
        for path in _ba_modules():
            with self.subTest(module=path.name):
                module = _load(path, "b173_ba_self_" + path.stem)
                self.assertTrue(
                    hasattr(module, "_tests"),
                    "%s lost its _tests() self-test" % path.name,
                )
                module._tests()  # raises on failure

    def test_running_a_ba_module_as_a_script_does_the_work_once(self):
        # THE OBSERVABLE DEFECT.  Before the fix every one of these
        # modules printed "ok" TWICE, because the self-test block was
        # duplicated in the file.  After the fix it prints once.
        import subprocess
        import sys

        for path in _ba_modules():
            with self.subTest(module=path.name):
                result = subprocess.run(
                    [sys.executable, str(path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(
                    result.returncode,
                    0,
                    "%s exited %d: %s" % (path.name, result.returncode, result.stdout),
                )
                self.assertEqual(
                    result.stdout.splitlines(),
                    ["ok"],
                    "%s did the work exactly once; it printed %r"
                    % (path.name, result.stdout),
                )


class GuardHonestyTests(unittest.TestCase):
    """The guard must be able to fail -- on both kinds of duplicate."""

    def test_a_duplicate_in_a_newly_covered_directory_is_caught(self):
        """Non-vacuity control for the widened scan.

        The widened scan covers `research/` and `benchmarks/`.  A check
        that reaches more of the tree must be shown able to FAIL there,
        or "the scan is wider" is an untested claim.  The plant is a
        throwaway copy of the tree, so the repository is not mutated.
        """
        import shutil
        import tempfile

        directory = Path(tempfile.mkdtemp(prefix="b173-dup-coverage-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        for name in ("research", "benchmarks"):
            source = ROOT / name
            if not source.is_dir():
                continue
            shutil.copytree(source, directory / name)
        # Plant the defect in each newly-covered directory.
        planted = []
        for name in ("research", "benchmarks"):
            target = directory / name / "_b173_planted.py"
            if not target.parent.is_dir():
                continue
            target.write_text(
                "def helper():\n    return 1\n\n\ndef helper():\n    return 2\n",
                encoding="utf-8",
            )
            planted.append(target)
        self.assertTrue(planted, "nothing was planted")

        # The scan's own function, pointed at the planted tree.
        offenders = []
        for path in sorted(directory.rglob("*.py")):
            source = path.read_text(encoding="utf-8")
            for name, differ in duplicate_top_level_definitions(source):
                offenders.append((path, name, differ))
        self.assertTrue(
            offenders,
            "the widened scan did not catch a duplicate planted in a "
            "newly-covered directory",
        )
        self.assertTrue(
            any(path.name == "_b173_planted.py" for path, _n, _d in offenders),
            "the offender was not the planted file: %s"
            % [(str(p), n) for p, n, _d in offenders],
        )

    def test_an_identical_duplicate_is_reported(self):
        source = (
            "def helper():\n"
            "    return 1\n"
            "\n"
            "def helper():\n"
            "    return 1\n"
        )
        self.assertEqual(
            duplicate_top_level_definitions(source),
            [("helper", False)],
            "an identical duplicate must be reported",
        )

    def test_a_duplicate_whose_bodies_differ_is_reported_as_differing(self):
        # The harmful case: the first definition is silently dead code.
        source = (
            "def helper():\n"
            "    return 1\n"
            "\n"
            "def helper():\n"
            "    return 2\n"
        )
        self.assertEqual(
            duplicate_top_level_definitions(source),
            [("helper", True)],
            "a duplicate with different bodies must be reported as differing",
        )

    def test_a_module_without_duplicates_reports_nothing(self):
        source = (
            "def one():\n"
            "    return 1\n"
            "\n"
            "\n"
            "def two():\n"
            "    return 2\n"
            "\n"
            "\n"
            "class Three:\n"
            "    pass\n"
        )
        self.assertEqual(duplicate_top_level_definitions(source), [])

    def test_a_duplicate_name_in_different_scopes_is_not_a_duplicate(self):
        # Two methods with the same name in two different classes are
        # perfectly normal.  Only TOP-LEVEL definitions are the rule.
        source = (
            "class A:\n"
            "    def run(self):\n"
            "        return 1\n"
            "\n"
            "\n"
            "class B:\n"
            "    def run(self):\n"
            "        return 2\n"
        )
        self.assertEqual(duplicate_top_level_definitions(source), [])

    def test_a_redefinition_that_is_an_intentional_override_is_still_reported(self):
        # There is no legitimate reason to define the same top-level name
        # twice in this repository, and the guard must not make an
        # exception: an exception is a hole the next slice walks through.
        source = (
            "import os\n"
            "\n"
            "\n"
            "def helper():\n"
            "    return 1\n"
            "\n"
            "\n"
            "def helper():\n"
            "    return 1\n"
        )
        self.assertEqual(duplicate_top_level_definitions(source), [("helper", False)])


if __name__ == "__main__":
    unittest.main()
