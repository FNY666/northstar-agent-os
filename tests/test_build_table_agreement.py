"""CI-43: two records of one fact, and the drift between them was invisible.

`scripts/check-build-constraints.py` (the build gate) and
`scripts/check-dependency-advisories.py` (the advisory gate) both hold
the advisories that affect the BUILD surface, and they held them in
**two tables**:

* the advisory gate's `BUILD_ADVISORIES`, which
  `scripts/refresh-advisory-table.py` writes -- a COMMAND keeps it
  current;
* the build gate's own `ADVISORIES`, maintained by hand.

Two records of one fact. A drift between them was invisible to BOTH
gates, and it was measured:

* the advisory gate's table was changed to say setuptools' newest fix
  is `84.2.0`, while the build gate's table still said `84.1.0`;
* every component declares `setuptools>=84.1.0`, so the range admits
  `84.1.0` -- a version the fresh record calls vulnerable;
* the build gate's floor rule cleared it against its stale table, and
  the advisory gate does not read a component's `build-system.requires`
  at all -- it reads `build-constraints.in`;
* **both gates exited 0.**

So the build gate now compares its table with the record of record and
reports every disagreement. These tests are EXTERNAL on purpose: the
build gate's own self-test calls the comparison function, so a
comparison edited inside the gate is invisible to the gate's own
self-test. And they are OFFLINE -- no network, and the tree is never
mutated: the rule takes both tables as parameters.
"""
from __future__ import annotations

import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_GATE = ROOT / "scripts" / "check-build-constraints.py"
ADVISORY_GATE = ROOT / "scripts" / "check-dependency-advisories.py"


def _load(path: Path, name: str):
    """A gate module, loaded from its path.

    The filename carries a hyphen, so it cannot be imported by name.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BuildTableAgreementTests(unittest.TestCase):
    """The two records must agree, and the rule must fire on a drift."""

    def setUp(self):
        self.build = _load(BUILD_GATE, "build_constraints")
        self.advisory = _load(ADVISORY_GATE, "dependency_advisories")

    def test_the_real_tables_agree(self):
        # The CONTROL.  The real tables must agree, so the rule is not
        # reporting a disagreement that is not there -- a rule that
        # reports everything is a rule that reports nothing.
        found = self.build._table_agreement_problems_for()
        self.assertEqual(
            found,
            [],
            "the build gate's advisory table and the advisory gate's "
            "BUILD_ADVISORIES disagree on the real tree: %s" % found,
        )

    def test_a_disagreement_about_a_fix_version_is_reported(self):
        # THE TOOTH.  The exact drift that was measured: the record of
        # record moved setuptools' newest fix, and this copy did not.
        found = self.build._table_agreement_problems_for(
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.2.0")]},
        )
        self.assertEqual(
            len(found),
            1,
            "a disagreement about a fix version was not reported: %s" % found,
        )
        self.assertIn(
            "84.1.0",
            found[0],
            "the report does not say which fix version this copy records: %s"
            % found,
        )
        self.assertIn(
            "84.2.0",
            found[0],
            "the report does not say which fix version the record records: %s"
            % found,
        )

    def test_a_package_in_one_record_and_not_the_other_is_reported(self):
        found = self.build._table_agreement_problems_for(
            {"setuptools": [], "packaging": []},
            {"setuptools": []},
        )
        self.assertEqual(
            len(found),
            1,
            "a package in one record and not the other was not reported: %s"
            % found,
        )
        self.assertIn(
            "packaging",
            found[0],
            "the report does not name the package the records disagree "
            "about: %s" % found,
        )
        self.assertIn(
            "but this gate's advisory table does",
            found[0],
            "the report does not say WHICH copy names the package: %s"
            % found,
        )

    def test_a_package_the_record_names_and_this_one_does_not_is_reported(self):
        # The OTHER direction of the same disagreement, and a SEPARATE
        # branch in the rule.  Measured: a mutation that disabled the
        # "this copy does not name the package" branch SURVIVED, because
        # the only case that covered the disagreement tested the other
        # direction -- and the other direction's branch happened to
        # catch it.  Two branches, two cases, or one branch is
        # untested.
        found = self.build._table_agreement_problems_for(
            {"setuptools": []},
            {"setuptools": [], "packaging": []},
        )
        self.assertEqual(
            len(found),
            1,
            "a package the record of record names and this copy does not "
            "was not reported: %s" % found,
        )
        self.assertIn(
            "packaging",
            found[0],
            "the report does not name the package the records disagree "
            "about: %s" % found,
        )
        self.assertIn(
            "does not name",
            found[0],
            "the report does not say WHICH copy lacks the package: %s"
            % found,
        )

    def test_an_advisory_this_one_knows_and_the_record_does_not_is_reported(self):
        # The other direction of the advisory-level disagreement, and
        # again a separate branch in the rule.
        found = self.build._table_agreement_problems_for(
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
            {"setuptools": []},
        )
        self.assertEqual(
            len(found),
            1,
            "an advisory this copy knows and the record of record does "
            "not was not reported: %s" % found,
        )
        self.assertIn(
            "GHSA-xmj3-9gf7-h52w",
            found[0],
            "the report does not name the advisory the records disagree "
            "about: %s" % found,
        )
        self.assertIn(
            "but the record of record",
            found[0],
            "the report does not say WHICH copy lacks the advisory: %s"
            % found,
        )

    def test_a_record_that_cannot_be_read_is_reported(self):
        # `None` means the record could not be read -- NOT "no
        # advisories".  A record that cannot be read is not a clearance.
        found = self.build._table_agreement_problems_for(
            {"setuptools": []}, None
        )
        self.assertEqual(
            len(found),
            1,
            "a record that could not be read was not reported: %s" % found,
        )
        self.assertIn(
            "could not be read",
            found[0],
            "the report does not say the record could not be read: %s" % found,
        )

    def test_the_same_advisory_under_a_pysec_id_is_not_a_disagreement(self):
        # A PYSEC entry is the SAME advisory under its other identifier.
        # The build gate's table records both; the advisory gate's
        # records one.  Comparing them as two advisories would call a
        # correct table wrong -- and the rule would then be ignored.
        found = self.build._table_agreement_problems_for(
            {
                "setuptools": [
                    ("GHSA-xmj3-9gf7-h52w", "84.1.0"),
                    ("PYSEC-2026-3447", "83.0.0"),
                ]
            },
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(
            found,
            [],
            "the same advisory under its PYSEC identifier was called a "
            "disagreement: %s" % found,
        )

    def test_the_build_gate_compares_the_tables_in_its_problem_assembly(self):
        # The rule exists -- and the gate CALLS it.  A rule that is
        # defined and never called is a rule that is not enforced, and
        # the definition is the part a reviewer reads.
        source = BUILD_GATE.read_text(encoding="utf-8")
        self.assertIn(
            "problems.extend(_table_agreement_problems_for())",
            source,
            "the build gate does not compare its advisory table with the "
            "record of record, so a drift between them is not reported",
        )

    def test_the_record_of_record_is_the_table_a_command_writes(self):
        # The record of record is the one `refresh-advisory-table.py`
        # writes.  If the build gate compared against some OTHER table,
        # the comparison would be against another hand-maintained copy.
        source = BUILD_GATE.read_text(encoding="utf-8")
        self.assertIn(
            "BUILD_ADVISORIES",
            source,
            "the build gate does not read the advisory gate's "
            "BUILD_ADVISORIES, so it compares against something other "
            "than the record of record",
        )
        self.assertIn(
            "check-dependency-advisories.py",
            source,
            "the build gate does not name the advisory gate it compares "
            "against",
        )

    def test_the_refresh_writes_the_record_of_record(self):
        # The refresh command writes `BUILD_ADVISORIES` in the ADVISORY
        # gate.  If it stopped, the "record of record" would be a record
        # nothing keeps current.
        refresh = (ROOT / "scripts" / "refresh-advisory-table.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            'GATE = REPO / "scripts" / "check-dependency-advisories.py"',
            refresh,
            "the refresh command no longer writes the advisory gate, so "
            "the record of record is a record nothing keeps current",
        )
        self.assertIn(
            '"BUILD_ADVISORIES"',
            refresh,
            "the refresh command no longer writes the BUILD_ADVISORIES "
            "table, so the build surface's record is not kept current",
        )

    def test_the_self_test_case_lists_are_pinned_in_length(self):
        # A case DELETED from a self-test list is invisible to every
        # other test.  Measured in the advisory gate (CI-42): a
        # mutation that renamed a case left the self-test at "52 case(s)
        # passed" and the rule untested.
        build = self.build
        counts = build._SELF_TEST_LIST_COUNTS
        self.assertTrue(
            counts,
            "the build gate does not pin the lengths of its self-test "
            "case lists, so a case deleted from one of them is invisible",
        )
        for list_name, cases, expected in counts:
            with self.subTest(list=list_name):
                self.assertEqual(
                    len(cases),
                    expected,
                    "the build gate's %s holds %d case(s) and %d are "
                    "pinned" % (list_name, len(cases), expected),
                )
        source = BUILD_GATE.read_text(encoding="utf-8")
        self.assertIn(
            "for list_name, cases, expected_count in _SELF_TEST_LIST_COUNTS:",
            source,
            "the build gate's self-test does not check the pinned list "
            "lengths, so the pin is a constant nobody reads",
        )

    def test_the_agreement_rule_is_in_the_gate_self_test(self):
        # The build gate's own self-test must run the agreement rule,
        # because the build gate's self-test is the thing CI runs.
        build = self.build
        names = [case[0] for case in build._TABLE_AGREEMENT_SELF_TEST_CASES]
        self.assertTrue(
            any("agree" in name for name in names),
            "the build gate's own self-test has no case for two records "
            "that agree, so the rule's CONTROL is untested",
        )
        self.assertTrue(
            any("FIX VERSION" in name for name in names),
            "the build gate's own self-test has no case for a "
            "disagreement about a fix version, so the drift that was "
            "measured is untested",
        )


class BuildGateSelfTestTests(unittest.TestCase):
    """The build gate's own self-test is a CI step, so it must pass."""

    def test_the_self_test_passes(self):
        build = _load(BUILD_GATE, "build_constraints")
        self.assertEqual(
            build.self_test(),
            0,
            "the build gate's self-test fails, so the rules it claims to "
            "enforce are not the rules it checks",
        )

    def test_the_gate_passes_on_the_real_tree(self):
        import subprocess
        import sys

        result = subprocess.run(
            [sys.executable, str(BUILD_GATE)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=300,
        )
        self.assertEqual(
            result.returncode,
            0,
            "the build gate does not pass on the real tree:\n%s"
            % result.stderr[-2000:],
        )


if __name__ == "__main__":
    unittest.main()
