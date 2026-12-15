"""The build gate's DECLARATION SET rule, held from outside the gate.

Several components declare the SAME build package.  When they declare
it at DIFFERENT floors, the lock satisfies some of those declarations
and not others -- and the build gate must say so.

Measured, before this rule (2026-12-15):

* six components declared ``setuptools>=84.1.0`` and one declared
  ``setuptools>=90.0.0``; the lock pinned ``84.2.1``.  The rule
  checked only the FIRST declaration -- the alphabetically first
  component's -- so the stricter floor was invisible and the gate
  exited 0, saying every component's build environment was locked to
  a hashed version.
* the mirror: make the alphabetically FIRST component the strict one,
  and the gate exits 1 with a report that names **all six** components
  while quoting **one** component's specifier -- so it told a reader
  the host declared ``>=90.0.0`` when it did not.

These tests are **external** (they do not call the gate's own
self-test) and **offline** (the declaration set is a **parameter**, so
a case can drive the rule over a set the repository does not have).
"""

import importlib.util
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(name: str, relative: str):
    path = REPO / relative
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("no loader for %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeclarationSetRuleTests(unittest.TestCase):
    """The rule itself, driven over crafted declaration sets."""

    @classmethod
    def setUpClass(cls):
        cls.build = _load("build_constraints_declset", "scripts/check-build-constraints.py")

    def _grouped(self, declarations):
        grouped = {}
        for spec, component in declarations:
            grouped.setdefault(
                self.build._normalise(self.build._package_name(spec)), []
            ).append((spec, component))
        return grouped

    def _lock_problems(self, declarations, lock_text):
        found = self.build.lock_problems(lock_text, self._grouped(declarations))
        return [
            problem
            for problem in found
            if "does NOT satisfy" in problem or "no version of" in problem
        ]

    def test_every_declaration_is_checked(self):
        # The CONTROL for the bug: the FIRST declaration is satisfied
        # by the lock, the second is not.
        found = self._lock_problems(
            [("setuptools>=84.1.0", "alpha"), ("setuptools>=90.0.0", "zulu")],
            "setuptools==84.2.1\n",
        )
        self.assertEqual(
            len(found),
            1,
            "a declaration the lock does not satisfy was not reported: %s" % found,
        )

    def test_the_failing_declaration_is_the_one_named(self):
        found = self._lock_problems(
            [("setuptools>=84.1.0", "alpha"), ("setuptools>=90.0.0", "zulu")],
            "setuptools==84.2.1\n",
        )
        self.assertIn(
            "zulu",
            found[0],
            "the report does not name the component whose declaration "
            "fails: %s" % found,
        )
        self.assertIn(
            "setuptools>=90.0.0",
            found[0],
            "the report does not quote the failing declaration: %s" % found,
        )

    def test_a_satisfied_component_is_not_named(self):
        # The FALSE ATTRIBUTION: the old report listed every component
        # of the package and quoted one component's specifier.
        found = self._lock_problems(
            [("setuptools>=84.1.0", "alpha"), ("setuptools>=90.0.0", "zulu")],
            "setuptools==84.2.1\n",
        )
        self.assertNotIn(
            "alpha",
            found[0],
            "the report names a component whose own declaration the lock "
            "DOES satisfy, so a reader is pointed at the wrong "
            "manifest: %s" % found,
        )

    def test_all_declarations_satisfied_is_clean(self):
        found = self._lock_problems(
            [("setuptools>=84.1.0", "alpha"), ("setuptools>=84.1.0", "zulu")],
            "setuptools==84.2.1\n",
        )
        self.assertEqual(found, [], "a satisfied declaration set was reported: %s" % found)

    def test_a_package_the_lock_does_not_pin_is_reported_once(self):
        found = self._lock_problems(
            [("setuptools>=84.1.0", "alpha"), ("setuptools>=84.1.0", "zulu")],
            "pip==26.3.1\n",
        )
        self.assertEqual(len(found), 1, "expected one report: %s" % found)
        self.assertIn("no version of setuptools is pinned", found[0], found[0])
        # Every component that declares it is named, each with the
        # requirement IT declares.
        self.assertIn("alpha", found[0], "the report does not name alpha: %s" % found)
        self.assertIn("zulu", found[0], "the report does not name zulu: %s" % found)

    def test_the_real_declaration_set_is_clean(self):
        found = self.build.lock_problems(
            self.build.LOCK.read_text(encoding="utf-8")
        )
        unsatisfied = [
            problem
            for problem in found
            if "does NOT satisfy" in problem or "no version of" in problem
        ]
        self.assertEqual(unsatisfied, [], "the real tree was reported: %s" % unsatisfied)


class DeclarationSetStructureTests(unittest.TestCase):
    """The rule's STRUCTURE, which the gate's own self-test cannot see."""

    @classmethod
    def setUpClass(cls):
        cls.source = (REPO / "scripts" / "check-build-constraints.py").read_text(
            encoding="utf-8"
        )
        cls.build = _load("build_constraints_declset2", "scripts/check-build-constraints.py")

    def test_the_rule_does_not_take_only_the_first_declaration(self):
        # The bug in one line: `declarations[0]`.
        self.assertNotIn(
            "declarations[0]",
            self.source,
            "the rule still reads only the FIRST declaration of a "
            "package, so a stricter floor declared by another component "
            "is invisible.",
        )

    def test_every_declaration_is_iterated(self):
        self.assertIn(
            "for spec, component in declarations",
            self.source,
            "the rule does not iterate every declaration of a package.",
        )

    def test_the_unsatisfied_declarations_are_listed_by_name(self):
        self.assertIn(
            "unsatisfied",
            self.source,
            "the rule does not collect the declarations the lock does "
            "not satisfy, so it cannot name them.",
        )

    def test_the_declaration_set_cases_are_in_the_gates_own_self_test(self):
        self.assertIn("_DECLARATION_SET_SELF_TEST_CASES", self.source)
        names = " ".join(
            case[0] for case in self.build._DECLARATION_SET_SELF_TEST_CASES
        )
        self.assertIn("every declaration of a package is checked", names)
        self.assertIn("names only the component whose declaration fails", names)

    def test_the_self_test_case_lists_are_pinned_in_length(self):
        counts = dict(
            (name, expected) for name, _, expected in self.build._SELF_TEST_LIST_COUNTS
        )
        self.assertEqual(
            len(self.build._DECLARATION_SET_SELF_TEST_CASES),
            counts["_DECLARATION_SET_SELF_TEST_CASES"],
            "the declaration-set case list's length is not pinned, so a "
            "deleted case is invisible.",
        )
        for name, cases, expected in self.build._SELF_TEST_LIST_COUNTS:
            self.assertEqual(
                len(cases), expected, "%s holds %d case(s), %d pinned"
                % (name, len(cases), expected)
            )

    def test_a_deleted_case_is_visible_to_the_gate(self):
        # The pin has to be ENFORCED BY THE GATE.  The list is
        # shortened IN PLACE, because `_SELF_TEST_LIST_COUNTS` holds
        # the list OBJECT -- rebinding the module attribute would
        # leave the original list in the table.
        cases = self.build._DECLARATION_SET_SELF_TEST_CASES
        removed = cases.pop()
        try:
            self.assertNotEqual(
                self.build.self_test(),
                0,
                "the gate's own self-test passed with a case DELETED from "
                "a self-test list, so a deleted case is invisible to the "
                "gate that is supposed to notice it.",
            )
        finally:
            cases.append(removed)

    def test_the_gate_self_test_passes(self):
        self.assertEqual(self.build.self_test(), 0)

    def test_the_gate_passes_on_the_real_tree(self):
        self.assertEqual(self.build.main([]), 0)


if __name__ == "__main__":
    unittest.main()
