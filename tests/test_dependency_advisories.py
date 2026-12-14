"""The advisory gate's teeth: the table covers the lock, and the names match.

``scripts/check-dependency-advisories.py`` had two holes, both measured
on a crafted tree, and both of them left the gate printing its
clearance line and exiting 0:

* the advisory table named only the packages the repository DECLARES,
  while the lock pins the packages it INSTALLS -- and the second set is
  the larger one.  ``httpx2``, ``idna``, ``anyio`` and ``h11`` were
  pinned by the lock CI installs from, carried advisories, and were in
  no table at all;
* a package name was compared as it was WRITTEN on one side and
  normalised on the other.  pip normalises a distribution name (PEP
  503 folds every run of ``-``, ``_`` and ``.`` into one ``-``), so
  ``opentelemetry_api`` is ``opentelemetry-api``: a lock that pins the
  first pins the second, and a comparison that does not fold both
  sides reads the pin as a DIFFERENT package -- one no table names.

These tests are the teeth.  A gate that reports nothing on a tree that
has drifted measures nothing, so the gate is run against CRAFTED
trees -- a lock that pins a vulnerable package, a lock that pins it
under an alias, a lock that pins a package no table names -- and it
must report each one.

They are EXTERNAL to the gate on purpose.  The gate's own self-test
cannot cover the coverage checks: a self-test that exercises a
function while the caller keeps passing the wrong thing is how the
coverage went missing in the first place, and a coverage check that
lives inside the gate's own self-test cannot see the caller stop
calling it.  So the checks that must hold the gate's own structure
live here, where they read the gate's source.
"""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "check-dependency-advisories.py"
REFRESH = ROOT / "scripts" / "refresh-advisory-table.py"


def _load_gate():
    """The gate module, loaded from its path.

    The gate's filename carries a hyphen, so it cannot be imported by
    name; it is loaded the way a script is.
    """
    spec = importlib.util.spec_from_file_location("dependency_advisories", GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AdvisoryTableCoverageTests(unittest.TestCase):
    """The table covers every package the lock pins."""

    def test_the_table_names_every_package_the_runtime_lock_pins(self):
        # THE TOOTH.  The hole this closes: the table named the
        # packages the repository DECLARES, and the lock pins the
        # packages it INSTALLS.
        gate = _load_gate()
        locked = gate._locked_versions(gate.LOCK)
        self.assertTrue(
            locked,
            "the runtime's lock pins nothing, so the table's coverage of "
            "it cannot be checked",
        )
        missing = sorted(
            name for name in locked
            if gate._normalise(name) not in gate._advisory_index(gate.ADVISORIES)
        )
        self.assertEqual(
            missing,
            [],
            "the runtime's lock pins %d package(s) the advisory table does "
            "not name: %s. A package that is not in the table is a package "
            "nobody checked, and the lock installs it on every CI host."
            % (len(missing), missing),
        )

    def test_the_table_names_every_package_the_build_lock_pins(self):
        gate = _load_gate()
        locked = gate._locked_versions(gate.BUILD_LOCK)
        self.assertTrue(
            locked,
            "the build lock pins nothing, so the table's coverage of it "
            "cannot be checked",
        )
        missing = sorted(
            name for name in locked
            if gate._normalise(name) not in gate._advisory_index(gate.BUILD_ADVISORIES)
        )
        self.assertEqual(
            missing,
            [],
            "the build lock pins %d package(s) the advisory table does "
            "not name: %s" % (len(missing), missing),
        )

    def test_an_empty_entry_is_a_claim_and_not_a_gap(self):
        # An empty entry says the package was looked up and no advisory
        # affects it.  The claim has to be TRUE, so at least one of the
        # packages the lock pins must carry an advisory -- otherwise the
        # table might be empty everywhere and the claim would be
        # vacuous.
        gate = _load_gate()
        index = gate._advisory_index(gate.ADVISORIES)
        with_advisories = [name for name, adv in index.items() if adv]
        self.assertTrue(
            with_advisories,
            "no package in the advisory table carries an advisory, so the "
            "table's empty entries cannot be distinguished from a table "
            "that was never filled in",
        )


class AdvisoryAliasTests(unittest.TestCase):
    """A name is compared in the form pip indexes it by."""

    def test_the_table_and_the_pin_are_normalised_on_both_sides(self):
        # A lock that pins `opentelemetry_api` pins `opentelemetry-api`.
        # The comparison folds BOTH sides, and each side is folded by
        # its OWN helper -- so a normalisation dropped on one side is
        # visible here.
        gate = _load_gate()
        index = gate._advisory_index({"opentelemetry_api": [("GHSA-x", "1.0")]})
        self.assertIn(
            "opentelemetry-api",
            index,
            "the advisory index does not normalise the name it is given",
        )
        pins = gate._normalised_pins({"opentelemetry_api": "1.0"})
        self.assertIn(
            "opentelemetry-api",
            pins,
            "the pins helper does not normalise the name it is given",
        )

    def test_an_alias_pin_is_checked_against_the_table(self):
        # THE TOOTH, on the LOCK side.
        gate = _load_gate()
        found = gate._locked_problems_for("opentelemetry_api==1.45.0\n")
        self.assertTrue(
            found,
            "a lock that pins opentelemetry_api==1.45.0 was reported as "
            "clean, but that pin is opentelemetry-api, and it is below "
            "two of the recorded advisories",
        )

    def test_an_alias_table_entry_is_checked_against_the_pin(self):
        # THE TOOTH, on the TABLE side.
        gate = _load_gate()
        table = {
            "opentelemetry_api": [
                ("GHSA-mf5v-w3w3-f6cg", "1.45.2"),
                ("GHSA-xcq7-p3pf-p88h", "1.45.1"),
            ],
        }
        found = gate._locked_problems_for("opentelemetry-api==1.45.0\n", table)
        self.assertEqual(
            len(found),
            2,
            "a lock that pins opentelemetry-api==1.45.0 was checked against "
            "a table that writes the same package as opentelemetry_api, "
            "and the two advisories were not found: %r" % (found,),
        )


class AdvisorySiblingVersionTests(unittest.TestCase):
    """A version constraint on a sibling must admit this tree's version."""

    def test_a_sibling_constraint_that_excludes_the_tree_version_is_reported(self):
        # THE TOOTH.  The hole: `northstar-host` declaring
        # `northstar-run-contract>=0.1.0` passed EVERY gate and CI
        # FAILED, because the sibling is installed by local path at the
        # tree's version `0.1.0.dev0`.
        gate = _load_gate()
        internal = {"northstar-run-contract": "0.1.0.dev0"}
        found = gate._sibling_version_problems(
            "northstar-run-contract",
            "northstar-run-contract>=0.1.0",
            "northstar-host/pyproject.toml",
            internal,
        )
        self.assertTrue(
            found,
            "a sibling constraint of >=0.1.0 was accepted against the "
            "tree's own version 0.1.0.dev0, which does not satisfy it",
        )
        self.assertIn("does not satisfy the constraint", found[0])

    def test_a_sibling_constraint_that_admits_the_tree_version_is_accepted(self):
        gate = _load_gate()
        internal = {"northstar-run-contract": "0.1.0.dev0"}
        for spec in (
            "northstar-run-contract",
            "northstar-run-contract>=0.1.0.dev0",
            "northstar-run-contract>=0.1.0.dev0,<2",
        ):
            with self.subTest(spec=spec):
                found = gate._sibling_version_problems(
                    "northstar-run-contract",
                    spec,
                    "northstar-host/pyproject.toml",
                    internal,
                )
                self.assertEqual(
                    found,
                    [],
                    "a sibling constraint of %r was rejected against the "
                    "tree's own version 0.1.0.dev0, which it admits" % spec,
                )


class AdvisoryGateStructureTests(unittest.TestCase):
    """The checks that hold the gate's own structure.

    These are the ones that cannot live inside the gate's self-test: a
    self-test that exercises a function while the caller keeps passing
    the wrong thing is how the coverage went missing the first time.
    """

    def test_the_coverage_checks_are_present(self):
        # A coverage check that is DELETED is invisible to the gate's
        # own self-test, because the self-test calls the coverage
        # function and the coverage function is what was edited.  So
        # the checks are read from the SOURCE, here.
        source = GATE.read_text(encoding="utf-8")
        for expected in (
            "requirements.lock pins left-pad",
            "which does not satisfy the constraint",
        ):
            with self.subTest(expected=expected):
                self.assertIn(
                    expected,
                    source,
                    "the gate's source carries no coverage check for %r, so "
                    "the rule it covers is not reached by the gate's own "
                    "entry point" % expected,
                )

    def test_the_self_test_case_lists_are_pinned_in_length(self):
        # A case DELETED from a self-test list is invisible to every
        # other test: the self-test iterates whatever is there, so
        # removing the case that pins a rule leaves the self-test green
        # and the rule untested.  Measured: a mutation that renamed the
        # extras-marker case left the self-test at 52 cases passed and
        # the rule untested.
        #
        # So each list's length is pinned in the gate's source, and the
        # gate's self-test checks it -- but the gate's own self-test
        # cannot see its OWN list shrink if the pin is deleted with it,
        # so the pin is checked from HERE.
        gate = _load_gate()
        counts = gate._SELF_TEST_LIST_COUNTS
        self.assertTrue(
            counts,
            "the gate does not pin the lengths of its self-test case "
            "lists, so a case deleted from one of them is invisible",
        )
        for list_name, cases, expected in counts:
            with self.subTest(list=list_name):
                self.assertEqual(
                    len(cases),
                    expected,
                    "the gate's %s holds %d case(s) and %d are pinned -- a "
                    "case deleted from the list is invisible to every "
                    "other test"
                    % (list_name, len(cases), expected),
                )
        source = GATE.read_text(encoding="utf-8")
        self.assertIn(
            "for list_name, cases, expected_count in _SELF_TEST_LIST_COUNTS:",
            source,
            "the gate's self-test does not check the pinned list lengths, "
            "so the pin is a constant nobody reads",
        )

    def test_the_extras_marker_case_is_in_the_gate_self_test(self):
        # The marker rule's case must be IN the gate's self-test list,
        # not only in this file.  A case that lives only outside the
        # gate is a case the gate's own self-test does not run -- and
        # the gate's self-test is the thing CI runs.
        gate = _load_gate()
        names = [case[0] for case in gate._LOCK_SELF_TEST_CASES]
        self.assertTrue(
            any("EXTRAS MARKER" in name for name in names),
            "the gate's own self-test has no case for a lock pin that "
            "carries an extras marker, so the rule is untested by the "
            "self-test CI runs",
        )

    def test_the_coverage_case_list_is_pinned_in_length(self):
        # A case DELETED from the list leaves a shorter list and every
        # remaining case green -- which is exactly what removing a
        # coverage check does.  So the list's length is pinned, and the
        # pin is in the source where the list is.
        source = GATE.read_text(encoding="utf-8")
        match = re.search(
            r"^_COVERAGE_CASE_COUNT = (\d+)$", source, re.MULTILINE
        )
        self.assertIsNotNone(
            match,
            "the gate pins no length for its coverage case list, so a "
            "case deleted from the list is invisible",
        )
        gate = _load_gate()
        self.assertEqual(
            len(gate._COVERAGE_CASES),
            int(match.group(1)),
            "the gate's coverage case list holds %d case(s) and the pin "
            "says %s" % (len(gate._COVERAGE_CASES), match.group(1)),
        )

    def test_the_coverage_on_coverage_checks_are_present(self):
        # The counts are pinned inside the gate, and the check that
        # reads them is INSIDE the gate -- so a mutation that removes
        # the check leaves the gate's own self-test green.  That check
        # is therefore read from the SOURCE, here.
        #
        # A count in the source that nothing reads is a claim, not a
        # pin: so the source must carry both the PIN and the CHECK
        # that reads it.
        source = GATE.read_text(encoding="utf-8")
        for pin, check in (
            (
                "_COVERAGE_CASE_COUNT = ",
                "if len(_COVERAGE_CASES) != _COVERAGE_CASE_COUNT:",
            ),
            (
                "_COVERAGE_CHECK_COUNTS",
                "if count != 1:",
            ),
        ):
            with self.subTest(pin=pin):
                self.assertIn(
                    pin,
                    source,
                    "the gate carries no pin for %r, so the count it "
                    "checks is not checked" % pin,
                )
                self.assertIn(
                    check,
                    source,
                    "the gate carries the pin for %r but nothing reads it, "
                    "so a count that drifts is invisible" % pin,
                )

    def test_the_advisory_index_and_the_pins_helper_are_separate(self):
        # Each side of every comparison is normalised by its OWN
        # helper.  If they were one helper, dropping the normalisation
        # would be an EQUIVALENT mutant of itself -- invisible to a
        # mutation probe, and a rule with one untested half.
        source = GATE.read_text(encoding="utf-8")
        self.assertIn("def _advisory_index(", source)
        self.assertIn("def _normalised_pins(", source)


class AdvisoryRefreshTests(unittest.TestCase):
    """The refresh command is a claim about a file -- so it is checked."""

    def test_the_refresh_script_exists(self):
        # The gate's docstring names `scripts/refresh-advisory-table.py`
        # as the command that keeps the table current.  A docstring that
        # names a file that is not there is a false claim about a
        # command that does not exist.
        self.assertTrue(
            REFRESH.is_file(),
            "the advisory gate's table names scripts/refresh-advisory-table.py "
            "as the command that keeps it current, and that file is not "
            "there",
        )

    def test_the_refresh_script_reads_the_osv_api(self):
        source = REFRESH.read_text(encoding="utf-8")
        self.assertIn(
            "api.osv.dev",
            source,
            "the refresh script does not read the OSV API, so the table it "
            "refreshes is not the table's stated provenance",
        )

    def test_the_refresh_script_writes_both_tables(self):
        source = REFRESH.read_text(encoding="utf-8")
        for name in ("ADVISORIES", "BUILD_ADVISORIES"):
            with self.subTest(table=name):
                self.assertRegex(
                    source,
                    r'replace_table\(\w+, "%s"' % re.escape(name),
                    "the refresh script does not rewrite the %s table, so "
                    "that table is maintained by hand" % name,
                )


class AdvisoryRefreshRuleTests(unittest.TestCase):
    """The refresh script's rules, without the network.

    The refresh script reads the OSV API, so its rules are exercised
    here on CRAFTED inputs -- the same shape as every other rule in
    this repository: a rule that can only be exercised against the live
    service is a rule whose coverage is a claim.
    """

    def _load_refresh(self):
        spec = importlib.util.spec_from_file_location("refresh_advisory", REFRESH)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_recorded_fix_is_the_highest_of_the_advisory_fixes(self):
        # THE TOOTH.  `pydantic`'s GHSA-5jqp-qgf6-3pvh carries three
        # ranges -- fixed at 1.6.2, 1.7.4 and 1.8.2 -- and it affects
        # 1.8.1.  Recording the LOWEST fix would let a floor of 1.6.2
        # through, and that floor admits a version the advisory
        # affects.
        refresh = self._load_refresh()
        self.assertEqual(
            refresh.fix_version(["1.6.2", "1.7.4", "1.8.2"]),
            "1.8.2",
            "the refresh script records the lowest fix version, so a "
            "floor below it admits a version the advisory affects",
        )

    def test_a_single_fix_version_is_recorded_as_it_is(self):
        refresh = self._load_refresh()
        self.assertEqual(refresh.fix_version(["0.16.0"]), "0.16.0")

    def test_an_r_line_is_not_a_package(self):
        # A `-r` line names ANOTHER requirement file.  Read as a
        # package it would be looked up on the OSV API, which answers
        # "no advisory" for it -- and a lookup for a package that does
        # not exist looks exactly like a lookup that found nothing, so
        # the mistake is invisible in the table.
        refresh = self._load_refresh()
        with tempfile.TemporaryDirectory(prefix="refresh-declared-") as raw:
            path = Path(raw) / "requirements.txt"
            path.write_text(
                "-r requirements-extra.txt\n"
                "opentelemetry-api>=1.45.2\n",
                encoding="utf-8",
            )
            found = refresh.declared_packages(path)
        self.assertEqual(
            found,
            ["opentelemetry-api"],
            "the refresh script read a `-r` line as a package",
        )

    def test_a_lock_pin_is_read_under_the_name_pip_indexes_it_by(self):
        refresh = self._load_refresh()
        with tempfile.TemporaryDirectory(prefix="refresh-lock-") as raw:
            path = Path(raw) / "requirements.lock"
            path.write_text(
                "opentelemetry_api==1.45.0 \\\n"
                "    --hash=sha256:abc\n",
                encoding="utf-8",
            )
            found = refresh.lock_pins(path)
        self.assertEqual(
            found,
            {"opentelemetry-api": "1.45.0"},
            "the refresh script did not normalise the lock's package name",
        )


class AdvisoryGateSelfTestTests(unittest.TestCase):
    """The gate's own self-test is a CI step, so it must pass."""

    def test_the_self_test_passes(self):
        result = subprocess.run(
            [sys.executable, str(GATE), "--self-test"],
            capture_output=True,
            text=True,
            timeout=600,
            cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode,
            0,
            "the advisory gate's self-test failed:\n%s"
            % (result.stdout + result.stderr),
        )

    def test_the_gate_passes_on_the_real_tree(self):
        result = subprocess.run(
            [sys.executable, str(GATE)],
            capture_output=True,
            text=True,
            timeout=600,
            cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode,
            0,
            "the advisory gate reported problems on the real tree:\n%s"
            % (result.stdout + result.stderr),
        )


if __name__ == "__main__":
    unittest.main()
