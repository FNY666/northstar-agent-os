"""The guard harness has one job: a mutation must be judged against a *green* baseline.

That is only true if the throwaway copy contains what the runtime's suite imports, which is not
just the runtime: the bridge tests validate against the real sibling components on purpose. This
test runs the copy step for real - it is fast, offline, and writes only into a temp dir - because
"the harness copies the components" is a claim about code, not a claim about a comment.

The harness has a second job, and it is the one that was broken: a mutation must be judged by a
test that RAN. A suite that could not be imported produces a non-zero exit and an ``ERROR:`` line,
so "non-zero exit" reads as "the test caught it" -- a suite that never ran counted as proof that
the guard was covered. And a guard names a MARKER, the test that is supposed to notice; one of the
markers named a test in a file the guard's own pattern never collects, and the mismatch was a
NOTE. The tests below pin all three: the baseline runs first, an unusable run is not a catch, and
a marker the pattern cannot reach is a failure rather than a note.
"""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

COMPONENT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT))

from tools import verify_invariants as tool  # noqa: E402


class VerdictClassificationTests(unittest.TestCase):
    """A run is only evidence when a test actually RAN and objected."""

    def test_a_collected_suite_that_failed_is_a_catch(self):
        output = (
            "FAIL: test_a_real_guard (test_x.GuardTests.test_a_real_guard)\n"
            "Ran 1 test in 0.001s\n"
            "FAILED (failures=1)\n"
        )
        verdict, caught, unusable = tool.classify_run(1, output)
        self.assertEqual(verdict, tool.RED)
        self.assertEqual(len(caught), 1)
        self.assertEqual(unusable, [])

    def test_a_test_that_ran_and_raised_is_a_catch(self):
        # A test that RAN and raised is evidence: the guard was reached
        # and the test noticed. Only a module that could not be IMPORTED
        # is not.
        output = (
            "ERROR: test_raises (test_err.T.test_raises)\n"
            "Ran 1 test in 0.001s\n"
            "FAILED (errors=1)\n"
        )
        verdict, caught, unusable = tool.classify_run(1, output)
        self.assertEqual(verdict, tool.RED)
        self.assertEqual(len(caught), 1)
        self.assertEqual(unusable, [])

    def test_a_suite_that_could_not_be_imported_is_not_a_catch(self):
        # The defect: a module that raises on import becomes a synthetic
        # _FailedTest, unittest exits non-zero, and the old harness read
        # "non-zero exit" as "the test caught it".
        output = (
            "ERROR: test_tools (unittest.loader._FailedTest.test_tools)\n"
            "Ran 1 test in 0.000s\n"
            "FAILED (errors=1)\n"
        )
        verdict, caught, unusable = tool.classify_run(1, output)
        self.assertEqual(verdict, tool.BROKEN, "a suite that never ran is not a catch")
        self.assertEqual(caught, [])
        self.assertEqual(len(unusable), 1)

    def test_a_green_run_is_green(self):
        verdict, caught, unusable = tool.classify_run(0, "Ran 1 test in 0.001s\n\nOK\n")
        self.assertEqual(verdict, tool.GREEN)
        self.assertEqual(caught, [])
        self.assertEqual(unusable, [])

    def test_a_non_zero_exit_with_no_named_failure_is_broken(self):
        # The runner itself failed (a bad pattern, an interpreter error).
        # Reading that as a pass would report a green guard over a run
        # that measured nothing.
        verdict, caught, unusable = tool.classify_run(2, "SyntaxError: invalid syntax\n")
        self.assertEqual(verdict, tool.BROKEN)
        self.assertEqual(caught, [])

    def test_a_real_failure_beside_an_unimportable_module_is_still_a_catch(self):
        output = (
            "ERROR: test_broken (unittest.loader._FailedTest.test_broken)\n"
            "FAIL: test_a_real_guard (test_x.GuardTests.test_a_real_guard)\n"
            "FAILED (failures=1, errors=1)\n"
        )
        verdict, caught, unusable = tool.classify_run(1, output)
        self.assertEqual(verdict, tool.RED)
        self.assertEqual(len(caught), 1)
        self.assertEqual(len(unusable), 1)


class RegistryWitnessTests(unittest.TestCase):
    """A guard names a witness; the witness must be reachable."""

    def test_every_guard_names_a_witness_its_pattern_collects(self):
        problems = tool.registry_problems()
        self.assertEqual(problems, [], "a guard names a witness the harness can never see")

    def test_a_witness_outside_the_pattern_is_reported(self):
        # The plugin-digest guard's marker used to name a test in
        # `test_plugin_install.py` while its pattern was
        # `test_plugin_manifest*`, so the pattern never collected it.
        import fnmatch

        title = "plugin digest verification rejects drift"
        pattern = "test_plugin_manifest*"
        marker = "test_a_tampered_bundle_is_refused_until_it_is_reviewed_again"
        reachable = any(
            fnmatch.fnmatch(path.name, pattern)
            and marker in path.read_text(encoding="utf-8")
            for path in (COMPONENT / "tests").glob("test_*.py")
        )
        self.assertFalse(
            reachable,
            "the control must be a marker the pattern really cannot reach, "
            "or the check above proves nothing",
        )
        # And the live registry must not have that defect.
        for entry in tool.GUARDS:
            if entry[0] == title:
                self.assertNotEqual(entry[3], pattern)
                self.assertEqual(entry[4], marker)
                break
        else:
            self.fail(f"the guard {title!r} is not in the registry")

    def test_a_registry_without_a_witness_is_reported(self):
        with patch.object(tool, "GUARDS", [("a guard with no witness", "x.py", [], "test_x*", "")]):
            problems = tool.registry_problems()
        self.assertTrue(any("names no witness" in problem for problem in problems))


class VerdictIsJudgedAgainstAGreenBaselineTests(unittest.TestCase):
    """The baseline runs FIRST: a mutation is evidence only over a green suite."""

    def test_a_broken_baseline_prevents_every_mutation_from_being_judged(self):
        failure = (
            "FAIL: baseline_sentinel\n"
            "AssertionError: synthetic guard baseline failure\n"
            "Ran 1 test\n"
            "FAILED (failures=1)\n"
        )
        guard = ("a synthetic guard", "x.py", [("old", "new")], "test_x*", "test_sentinel")
        with tempfile.TemporaryDirectory() as td:
            output = io.StringIO()
            with patch.object(tool, "GUARDS", [guard]), \
                 patch.object(tool, "registry_problems", return_value=[]), \
                 patch.object(tool, "prepare", return_value=Path(td)), \
                 patch.object(tool, "run", return_value=(1, failure)), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        text = output.getvalue()
        self.assertNotEqual(code, 0)
        self.assertIn("NOT JUDGED", text)
        self.assertIn("baseline", text)
        self.assertNotIn("[        RED]", text)

    def test_the_baseline_is_consulted_before_the_first_mutation(self):
        # The order is the property: the baseline copy is made and run
        # before the first mutation copy is made. The order is observable
        # through the sequence of `prepare` calls.
        order: list[str] = []
        real_prepare = tool.prepare

        def recording_prepare(root: Path) -> Path:
            order.append("prepare")
            return real_prepare(root)

        green = "Ran 1 test in 0.001s\n\nOK\n"
        with tempfile.TemporaryDirectory() as td:
            output = io.StringIO()
            with patch.object(tool, "GUARDS", []), \
                 patch.object(tool, "prepare", side_effect=recording_prepare), \
                 patch.object(tool, "run", return_value=(0, green)), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        self.assertEqual(code, 0, output.getvalue())
        self.assertEqual(len(order), 1, "the baseline must be the only copy made when there are no guards")

    def test_a_green_baseline_lets_the_mutation_be_judged(self):
        green = "Ran 1 test in 0.001s\n\nOK\n"
        red = (
            "FAIL: test_sentinel (test_x.T.test_sentinel)\n"
            "Ran 1 test in 0.001s\n"
            "FAILED (failures=1)\n"
        )
        guard = ("a synthetic guard", "x.py", [("old", "new")], "test_x*", "test_sentinel")

        calls: list[tuple[str, str]] = []

        def fake_run(component: Path, pattern: str):
            calls.append((str(component), pattern))
            if len(calls) == 1:
                return 0, green  # the baseline
            return 1, red

        with tempfile.TemporaryDirectory() as td:
            component = Path(td)
            (component / "x.py").write_text("old\n", encoding="utf-8")
            output = io.StringIO()
            with patch.object(tool, "GUARDS", [guard]), \
                 patch.object(tool, "registry_problems", return_value=[]), \
                 patch.object(tool, "prepare", return_value=component), \
                 patch.object(tool, "run", side_effect=fake_run), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        text = output.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("[        RED]", text)
        self.assertEqual(calls[0][1], "test_x*", "the baseline runs first, over the guard's own pattern")

    def test_a_mutation_that_went_red_through_another_test_is_a_failure(self):
        # The marker is the guard's named witness. A run that went red
        # through some OTHER test is a red run, but the registry claimed a
        # witness, and the claim was not what happened.
        green = "Ran 1 test in 0.001s\n\nOK\n"
        red = (
            "FAIL: test_somebody_else (test_x.T.test_somebody_else)\n"
            "Ran 1 test in 0.001s\n"
            "FAILED (failures=1)\n"
        )
        guard = ("a synthetic guard", "x.py", [("old", "new")], "test_x*", "test_the_named_witness")

        state = {"calls": 0}

        def fake_run(component: Path, pattern: str):
            state["calls"] += 1
            if state["calls"] == 1:
                return 0, green  # the baseline
            return 1, red

        with tempfile.TemporaryDirectory() as td:
            component = Path(td)
            (component / "x.py").write_text("old\n", encoding="utf-8")
            output = io.StringIO()
            with patch.object(tool, "GUARDS", [guard]), \
                 patch.object(tool, "registry_problems", return_value=[]), \
                 patch.object(tool, "prepare", return_value=component), \
                 patch.object(tool, "run", side_effect=fake_run), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        text = output.getvalue()
        self.assertNotEqual(code, 0, "a red run through the wrong witness is not a proof")
        self.assertIn("test_the_named_witness", text)

    def test_an_errored_run_is_not_reported_as_a_catch(self):
        green = "Ran 1 test in 0.001s\n\nOK\n"
        errored = (
            "ERROR: test_x (unittest.loader._FailedTest.test_x)\n"
            "Ran 1 test in 0.000s\n"
            "FAILED (errors=1)\n"
        )
        guard = ("a synthetic guard", "x.py", [("old", "new")], "test_x*", "test_x")

        state = {"calls": 0}

        def fake_run(component: Path, pattern: str):
            state["calls"] += 1
            if state["calls"] == 1:
                return 0, green  # the baseline
            return 1, errored

        with tempfile.TemporaryDirectory() as td:
            component = Path(td)
            (component / "x.py").write_text("old\n", encoding="utf-8")
            output = io.StringIO()
            with patch.object(tool, "GUARDS", [guard]), \
                 patch.object(tool, "registry_problems", return_value=[]), \
                 patch.object(tool, "prepare", return_value=component), \
                 patch.object(tool, "run", side_effect=fake_run), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        text = output.getvalue()
        self.assertNotEqual(code, 0, "a suite that never ran is not a catch")
        self.assertIn("[    ERRORED]", text)
        self.assertNotIn("[        RED]", text)


class PrepareCopiesTheWholeComponentsTree(unittest.TestCase):
    def test_broken_baseline_reports_failure_details_and_never_passes(self):
        failure = 'FAIL: baseline_sentinel\nAssertionError: synthetic guard baseline failure\nRan 1 test\nFAILED (failures=1)\n'
        with tempfile.TemporaryDirectory() as td:
            output = io.StringIO()
            with patch.object(tool, 'GUARDS', []), \
                 patch.object(tool, 'prepare', return_value=Path(td)), \
                 patch.object(tool, 'run', return_value=(1, failure)), \
                 contextlib.redirect_stdout(output):
                code = tool.main()
        self.assertNotEqual(code, 0)
        self.assertIn('baseline_sentinel', output.getvalue())
        self.assertIn('synthetic guard baseline failure', output.getvalue())
        self.assertNotIn('all 0 guards verified', output.getvalue())

    def test_guard_registry_covers_supply_chain_boundaries(self) -> None:
        titles = {item[0] for item in tool.GUARDS}
        self.assertIn("plugin digest verification rejects drift", titles)
        self.assertIn("skills audit refuses symlink escapes", titles)
        self.assertIn("untrusted tool input is bounded before deep copy", titles)
        self.assertIn("oversized structured tool output is capped before serialization", titles)
        self.assertIn("delegated tool calls retain the host approval callback", titles)

    def test_guard_registry_has_named_extensible_entries(self) -> None:
        self.assertGreaterEqual(len(tool.GUARDS), 6)
        self.assertEqual(len({item[0] for item in tool.GUARDS}), len(tool.GUARDS))
        for title, filename, edits, pattern, marker in tool.GUARDS:
            self.assertTrue(title and filename and edits and pattern and marker)

    def test_run_timeout_is_reported_as_unknown_not_raised(self) -> None:
        class TimeoutProcess:
            returncode = 0
            stdout = ""
            stderr = ""

        original = tool.subprocess.run
        try:
            tool.subprocess.run = lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError("timed out"))
            code, output = tool.run(Path("/tmp"), "test_timeout*")
        finally:
            tool.subprocess.run = original
        self.assertNotEqual(code, 0)
        self.assertIn("UNKNOWN", output)

    def test_every_sibling_component_the_suite_imports_travels_to_the_copy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-prepare-") as tmp:
            runtime = tool.prepare(Path(tmp))
            self.assertTrue((runtime / "cli.py").exists())
            for name in ("northstar-run-contract", "northstar-host", "northstar-durable-run", "northstar-codex-sidecar"):
                self.assertTrue((Path(tmp) / "components" / name).is_dir(), f"{name} missing from the guard copy")
            # The layout is the contract: the tests bootstrap sibling components from
            # `<repo>/components/...`, so a copy that flattened or renamed them would import the
            # *checked-out* tree instead of the mutated one - and a mutation would look harmless.
            self.assertTrue((tool.REPO / "components" / "northstar-agent-runtime").is_dir())
            self.assertEqual((runtime / "components").exists(), False, "the copy must not nest a second tree")

    def test_the_copy_carries_the_real_component_and_not_a_pycache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-prepare-") as tmp:
            runtime = tool.prepare(Path(tmp))
            self.assertTrue((runtime / "tests" / "test_durable_bridge.py").exists())
            self.assertEqual(list(runtime.rglob("__pycache__")), [], "stale bytecode in the copy would mask a mutation")

    def test_a_copy_of_only_the_component_would_not_be_a_green_baseline(self) -> None:
        """The failure this harness used to have, pinned so it cannot come back quietly."""
        with tempfile.TemporaryDirectory(prefix="nsar-prepare-") as tmp:
            lonely = Path(tmp) / "components/northstar-agent-runtime"
            lonely.parent.mkdir(parents=True, exist_ok=True)
            import shutil

            shutil.copytree(COMPONENT, lonely, ignore=shutil.ignore_patterns("__pycache__"))
            import subprocess
            isolated = subprocess.run(
                [sys.executable, '-I', '-S', '-c',
                 "import sys,unittest; sys.path.insert(0, %r); "
                 "sys.path.insert(0, %r); "
                 "import durable_bridge; durable_bridge._durable_root=lambda:None; "
                 "suite=unittest.defaultTestLoader.discover('tests', pattern='test_durable_bridge.py'); "
                 "result=unittest.TextTestRunner().run(suite); sys.exit(not result.wasSuccessful())"
                 % (str(lonely), str(lonely / 'tests'))],
                cwd=str(lonely), capture_output=True, text=True, timeout=300,
            )
            code, output = isolated.returncode, isolated.stdout + isolated.stderr
            self.assertNotEqual(code, 0, "a runtime-only copy must not look like a usable baseline")
            self.assertIn("test_durable_bridge", output)

    def test_one_mutation_end_to_end_turns_its_test_red(self) -> None:
        # The whole point of the harness, run once for real: an anchor that no longer matches would
        # otherwise be reported only in CI, and only after four other mutations had already run.
        title, filename, edits, pattern, _marker = tool.GUARDS[0]
        with tempfile.TemporaryDirectory(prefix="nsar-prepare-") as tmp:
            runtime = tool.prepare(Path(tmp))
            source = runtime / filename
            text = source.read_text(encoding="utf-8")
            for old, new in edits:
                self.assertEqual(text.count(old), 1, f"{title}: anchor not unique in the copy")
                text = text.replace(old, new)
            source.write_text(text, encoding="utf-8")
            code, output = tool.run(runtime, pattern)
            self.assertNotEqual(code, 0, f"{title}: the guard is not covered by {pattern}")
            failing = [line for line in output.splitlines() if line.startswith(("FAIL:", "ERROR:"))]
            self.assertTrue(failing, f"{title}: no named test failure in the output")
            self.assertIn("test_compaction", "\n".join(failing))


if __name__ == "__main__":
    unittest.main()
