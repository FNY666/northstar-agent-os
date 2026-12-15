"""The build gate's COMPONENT-SURFACE rule, held from outside the gate.

The component surface is a THIRD declaration surface, and it is the
one pip itself resolves: every ``pip install <component>`` builds the
component in an isolated environment whose own requirements -- the
build backend -- come from the component's ``build-system.requires``.

Measured, before this rule (2026-12-15):

* removing a component's ``[build-system]`` section left **BOTH**
  gates exiting 0.  pip's PEP 517 default for a project with no
  ``[build-system]`` section is ``setuptools>=40.8.0`` (read from
  pip's own ``pip._internal.pyproject`` source), and that floor is
  below every published setuptools advisory -- so "this component
  declares nothing" was read as an answer, and the answer admitted
  every published advisory.
* a component declaring a build requirement on a package no advisory
  table names was read green by the build gate's floor rule, because
  a package with no advisories looks exactly like a package nobody
  checked.

These tests are **external** (they do not call the gate's own
self-test) and **offline** (the surfaces and the record of record are
**parameters**, so a case can drive the rule over a surface the
repository does not have).  The gate's self-test calls the rule
function; these tests hold the gate's STRUCTURE, which a self-test
cannot see.
"""

import importlib.util
import inspect
import re
import shutil
import tempfile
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


class ComponentSurfaceRuleTests(unittest.TestCase):
    """The rule itself, driven over crafted surfaces."""

    @classmethod
    def setUpClass(cls):
        cls.build = _load("build_constraints", "scripts/check-build-constraints.py")

    def test_a_requirement_the_record_names_is_clean(self):
        # The CONTROL: a surface the rule has nothing to say about.
        found = self.build._component_surface_problems_for(
            [("northstar-host", "setuptools>=84.1.0", "components/host/pyproject.toml")],
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(found, [], "a covered requirement was reported: %s" % found)

    def test_a_requirement_the_record_does_not_name_is_reported(self):
        found = self.build._component_surface_problems_for(
            [("northstar-host", "left-pad>=1.0.0", "components/host/pyproject.toml")],
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(len(found), 1, "an uncovered requirement was not reported: %s" % found)
        self.assertIn("left-pad", found[0], "the report does not name the package: %s" % found)
        self.assertIn(
            "not named by the record of record",
            found[0],
            "the report does not say what is missing: %s" % found,
        )

    def test_a_component_with_no_build_system_is_reported(self):
        # pip's default, not a declaration of the component's own.
        found = self.build._component_surface_problems_for(
            [("northstar-host", "setuptools>=40.8.0", None)],
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(len(found), 1, "a component with no build system was not reported: %s" % found)
        self.assertIn(
            "declares no build system",
            found[0],
            "the report does not say what is wrong: %s" % found,
        )
        self.assertIn(
            "84.1.0",
            found[0],
            "the report does not name the version that fixes it: %s" % found,
        )

    def test_a_component_with_no_build_system_and_a_safe_default_is_clean(self):
        # The rule is not "no build system is always a problem": it is
        # "no build system means pip's default, and pip's default's
        # FLOOR is what has to clear the record".
        found = self.build._component_surface_problems_for(
            [("northstar-host", "setuptools>=84.1.0", None)],
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(found, [], "a safe default was reported: %s" % found)

    def test_a_manifest_that_could_not_be_read_is_reported(self):
        found = self.build._component_surface_problems_for(
            [("northstar-host", "", "components/host/pyproject.toml (which could not be read: bad toml)")],
            {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        )
        self.assertEqual(len(found), 1, "an unreadable manifest was not reported: %s" % found)
        self.assertIn("could not be read", found[0], "the report does not say so: %s" % found)

    def test_a_record_that_could_not_be_read_is_reported(self):
        # `None` means "the record could not be read", NOT "no
        # advisories".  A record that cannot be read is not a clearance.
        found = self.build._component_surface_problems_for(
            [("northstar-host", "setuptools>=84.1.0", "components/host/pyproject.toml")],
            None,
        )
        self.assertEqual(len(found), 1, "an unreadable record was not reported: %s" % found)
        self.assertIn("could not be read", found[0], "the report does not say so: %s" % found)

    def test_the_real_surface_is_clean(self):
        found = self.build._component_surface_problems_for()
        self.assertEqual(found, [], "the real component surface was reported: %s" % found)

    def test_the_real_surface_names_every_component_with_a_manifest(self):
        # The CONTROL on the enumeration: the surface the rule reads
        # must actually be the components in the tree, not a
        # hand-written list that stops naming what is there.
        surfaces = self.build._component_build_surfaces()
        components = {name for name, _, _ in surfaces}
        self.assertIn("northstar-host", components)
        self.assertIn("northstar-agent-runtime", components)
        self.assertEqual(
            len(components),
            len(self.build._components()),
            "the surface names %r but the tree holds %r"
            % (sorted(components), sorted(self.build._components())),
        )


class ComponentSurfaceScratchTreeTests(unittest.TestCase):
    """The rule driven over a SCRATCH tree.

    The rule reads the TREE: which components exist, and what each
    one's manifest says.  A test that only passes the surface in as a
    parameter never exercises either of those -- so a rule that
    enumerated a hand-written list, or that stopped reading pip's
    default, would pass every parameter-driven case.

    Measured: two mutants SURVIVED the parameter-driven teeth --
    "the surface does not read pip's default" and "the surface
    enumerates only the components it already knows" -- because no
    case ever made the rule read the tree.
    """

    @classmethod
    def setUpClass(cls):
        cls.build = _load("build_constraints_scratch", "scripts/check-build-constraints.py")

    def setUp(self):
        self.saved = self.build.COMPONENT_DIR

    def tearDown(self):
        self.build.COMPONENT_DIR = self.saved

    def _scratch(self, name: str, manifest: str):
        base = Path(tempfile.mkdtemp(prefix="w7-s24-"))
        self.addCleanup(shutil.rmtree, str(base), ignore_errors=True)
        component = base / name
        component.mkdir()
        (component / "pyproject.toml").write_text(manifest, encoding="utf-8")
        self.build.COMPONENT_DIR = base
        return base

    def test_a_component_outside_the_hand_written_list_is_checked(self):
        # The name is NOT in the gate's hand-written COMPONENTS tuple,
        # so a rule that enumerated that tuple would skip it.
        self.assertNotIn("northstar-scratch-added", self.build.COMPONENTS)
        self._scratch(
            "northstar-scratch-added",
            "[project]\n"
            'name = "northstar-scratch-added"\n'
            'version = "0.0.0"\n'
            "\n"
            "[build-system]\n"
            'requires = ["left-pad>=1.0.0"]\n',
        )
        found = self.build._component_surface_problems_for(
            None, {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]}
        )
        self.assertEqual(
            len(found),
            1,
            "a component in the tree but not in the hand-written list was "
            "not checked: %s" % found,
        )
        self.assertIn("left-pad", found[0], "the report does not name it: %s" % found)

    def test_a_component_with_no_build_system_is_read_from_the_tree(self):
        # The manifest declares NO build system, so the surface must
        # supply PIP'S DEFAULT -- read from the constant the rule
        # uses, not from a value spelled out in the test.  If the rule
        # stopped reading the default and used a safe floor instead,
        # this case would report nothing.
        self._scratch(
            "northstar-scratch-added",
            "[project]\n"
            'name = "northstar-scratch-added"\n'
            'version = "0.0.0"\n',
        )
        surfaces = self.build._component_build_surfaces()
        self.assertEqual(len(surfaces), 1, "the scratch component was not read: %s" % surfaces)
        component, spec, source = surfaces[0]
        self.assertIsNone(source, "the scratch component's surface claims a source: %r" % source)
        self.assertEqual(
            spec,
            self.build._PIP_DEFAULT_BUILD_REQUIRES[0],
            "the surface did not supply pip's default build requirement: %r"
            % spec,
        )
        found = self.build._component_surface_problems_for(
            surfaces, {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]}
        )
        self.assertEqual(
            len(found),
            1,
            "a component with no build system was not reported: %s" % found,
        )
        self.assertIn("declares no build system", found[0], "the report does not say so: %s" % found)

    def test_a_manifest_that_could_not_be_read_is_reported_from_the_tree(self):
        self._scratch("northstar-scratch-added", "this is not toml [[[\n")
        found = self.build._component_surface_problems_for(
            None, {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]}
        )
        self.assertEqual(len(found), 1, "an unreadable manifest was not reported: %s" % found)
        self.assertIn("could not be read", found[0], "the report does not say so: %s" % found)


class ComponentSurfaceStructureTests(unittest.TestCase):
    """The rule's STRUCTURE, which the gate's own self-test cannot see."""

    @classmethod
    def setUpClass(cls):
        cls.source = (REPO / "scripts" / "check-build-constraints.py").read_text(
            encoding="utf-8"
        )
        cls.build = _load("build_constraints", "scripts/check-build-constraints.py")

    def test_the_rule_is_in_the_gates_problem_assembly(self):
        self.assertIn(
            "problems.extend(_component_surface_problems_for())",
            self.source,
            "the component-surface rule is not wired into the gate's own "
            "problem assembly, so it is a rule nobody runs.",
        )

    def test_the_rule_reads_the_record_of_record(self):
        self.assertIn(
            "table = _record_table()",
            self.source,
            "the component-surface rule does not read the record of "
            "record, so it cannot drift from the table the refresh "
            "command writes.",
        )

    def test_the_record_of_record_is_the_advisory_gates_table(self):
        self.assertIn(
            'ADVISORY_GATE = REPO / "scripts" / "check-dependency-advisories.py"',
            self.source,
            "the record of record is not the advisory gate's table.",
        )
        self.assertIn('"BUILD_ADVISORIES"', self.source)

    def test_the_default_build_requirement_is_pips_own(self):
        # The rule's second branch rests on pip's DEFAULT.  If pip's
        # default changes and this constant does not, the rule would
        # report a floor that pip does not use -- so the constant is
        # checked against PIP ITSELF, not against a second copy in this
        # file.  A second copy would be a fact that can drift.
        try:
            from pip._internal import pyproject as pip_pyproject
        except Exception:  # pragma: no cover - pip is not importable
            self.skipTest("pip's internals are not importable here")
        source = inspect.getsource(pip_pyproject)
        self.assertIn(
            "setuptools>=40.8.0",
            source,
            "pip's own default build requirement is no longer the one "
            "this gate records; the gate's constant is stale.",
        )
        self.assertEqual(
            self.build._PIP_DEFAULT_BUILD_REQUIRES,
            ("setuptools>=40.8.0",),
            "the gate's default build requirement is not pip's.",
        )
        # The constant is written down ONCE as a DEFINITION.  A
        # definition is a line that assigns it; prose that mentions
        # it is not a second copy of the fact.
        definitions = re.findall(
            r"^\s*_PIP_DEFAULT_BUILD_REQUIRES\s*=", self.source, re.MULTILINE
        )
        self.assertEqual(
            len(definitions),
            1,
            "pip's default build requirement is DEFINED %d time(s); a "
            "fact defined more than once is a fact that can drift."
            % len(definitions),
        )

    def test_the_component_surface_cases_are_in_the_gates_own_self_test(self):
        self.assertIn("_COMPONENT_SURFACE_SELF_TEST_CASES", self.source)
        cases = self.build._COMPONENT_SURFACE_SELF_TEST_CASES
        names = " ".join(case[0] for case in cases)
        self.assertIn("declares NO build system", names)
        self.assertIn("could not be READ", names)
        self.assertIn("the record does NOT name", names)

    def test_the_self_test_case_lists_are_pinned_in_length(self):
        # A case DELETED from a self-test list is invisible to every
        # other test: the self-test iterates whatever is there.
        counts = dict(
            (name, expected)
            for name, _, expected in self.build._SELF_TEST_LIST_COUNTS
        )
        self.assertEqual(
            len(self.build._COMPONENT_SURFACE_SELF_TEST_CASES),
            counts["_COMPONENT_SURFACE_SELF_TEST_CASES"],
            "the component-surface case list's length is not pinned, so a "
            "deleted case is invisible.",
        )
        for name, cases, expected in self.build._SELF_TEST_LIST_COUNTS:
            self.assertEqual(
                len(cases), expected, "%s holds %d case(s), %d pinned"
                % (name, len(cases), expected)
            )

    def test_a_deleted_case_is_visible_to_the_gate(self):
        # The pin has to be ENFORCED BY THE GATE, not merely observed
        # by this file.  Measured: a mutation that switched the gate's
        # own length check off SURVIVED the teeth, because this file
        # compared the lengths itself and so never noticed that the
        # gate had stopped comparing them.
        #
        # So the gate's own self-test is driven with a SHORT list, and
        # it must refuse.
        # The list is shortened IN PLACE, because that is what a deleted
        # case does: `_SELF_TEST_LIST_COUNTS` holds the list OBJECT, so
        # rebinding the module attribute would leave the pinned table
        # holding the ORIGINAL list -- and the gate would compare the
        # original length against the original count and pass.
        cases = self.build._COMPONENT_SURFACE_SELF_TEST_CASES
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
        self.assertEqual(
            self.build.self_test(),
            0,
            "the gate's own self-test did not pass once the case list "
            "was restored.",
        )

    def test_the_gate_self_test_passes(self):
        self.assertEqual(self.build.self_test(), 0)

    def test_the_gate_passes_on_the_real_tree(self):
        self.assertEqual(self.build.main([]), 0)


if __name__ == "__main__":
    unittest.main()
