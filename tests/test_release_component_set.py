"""The released set: one definition, and every publishing site agreeing with it.

The released set was enumerated by hand in five places, and one of those
enumerations was already wrong: ``tests/release_check.py`` named **five**
components while the release workflow published **six**.
``northstar-run-evidence`` was built, wheel-installed and published, and
no version check covered it.

Two hand-written lists of the same set is one list too many, so the set
is derived once -- from the tree -- and every site reads it or is
checked against it.  The gate that does the checking is
``scripts/check-release-component-set.py``; these tests are its teeth.

The teeth here are a MUTATION: the gate is run against a crafted tree
whose site omits a component, and the gate must report it.  A gate that
reports nothing on a tree that has drifted measures nothing, and a test
that only runs the gate on the real tree cannot see that -- the real
tree does not drift.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import release_components  # noqa: E402

GATE = ROOT / "scripts" / "check-release-component-set.py"


def _load_gate():
    """The gate module, loaded from its path.

    The gate's filename carries a hyphen, so it cannot be imported by
    name; it is loaded the way a script is, and the loader is told
    where the repository root is so that its own `sys.path` setup
    finds `tests/release_components.py`.
    """
    spec = importlib.util.spec_from_file_location("release_component_set", GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReleaseComponentSetTests(unittest.TestCase):
    """The rule, against the REAL repository."""

    def test_the_derived_set_is_the_components_that_ship_a_wheel(self):
        components = release_components.components()
        self.assertTrue(
            components,
            "no component ships a wheel, so the released set cannot be "
            "derived",
        )
        for name in components:
            with self.subTest(component=name):
                self.assertTrue(
                    (ROOT / "components" / name / "pyproject.toml").is_file(),
                    "%s is in the derived set but ships no pyproject.toml" % name,
                )

    def test_the_sidecars_are_not_in_the_released_set(self):
        # The two sidecars are scripts, not distributions: they carry no
        # pyproject.toml, they are never built into a wheel and they are
        # never published.  A set that named them would ask for a wheel
        # that does not exist.
        for name in ("northstar-codex-sidecar", "northstar-egress-sidecar"):
            with self.subTest(component=name):
                self.assertNotIn(name, release_components.component_names())

    def test_every_publishing_site_agrees_with_the_derived_set(self):
        gate = _load_gate()
        problems = gate.problems_for(ROOT)
        self.assertEqual(
            problems,
            [],
            "these sites disagree with the set derived from the tree, so "
            "they publish different sets of wheels:\n  " + "\n  ".join(problems),
        )

    def test_the_gate_finds_the_drift_it_was_written_for(self):
        # THE TOOTH.  A gate that reports nothing on a tree that has
        # drifted measures nothing -- so the gate is run against a
        # crafted tree in which ONE site omits a component, and it must
        # report exactly that site.
        gate = _load_gate()
        with tempfile.TemporaryDirectory(prefix="release-set-tooth-") as raw:
            base = gate._craft_tree(
                Path(raw),
                gate._CRAFT_COMPONENTS,
                ("northstar-alpha", "northstar-beta"),
            )
            problems = gate.problems_for(base)
        self.assertTrue(
            problems,
            "the gate found no problem with a tree whose site omits a "
            "component, so a drifted site would read as clean",
        )
        for problem in problems:
            self.assertIn("northstar-gamma", problem)

    def test_the_release_check_covers_every_component_that_ships_a_wheel(self):
        # The defect this slice closes, stated as a property of the
        # release check itself: it must hold EVERY component that ships
        # a wheel, not a hand-written subset.
        import release_check

        self.assertEqual(
            set(release_check.PACKAGED),
            release_components.component_names(),
            "the release check does not cover every component that ships "
            "a wheel",
        )

    def test_the_release_check_reads_the_derived_set(self):
        # The check must not hold its own hand-written list: a list is
        # what fell behind.  This is the property that keeps it from
        # falling behind again.
        #
        # It is checked by reading the SOURCE, not by comparing the
        # values: two equal tuples are two objects, so a value
        # comparison cannot tell a derived set from a hand-written copy
        # of the same set -- and a hand-written copy is exactly what
        # fell behind in the first place.
        import release_check

        source = (TESTS / "release_check.py").read_text(encoding="utf-8")
        self.assertIn(
            "release_components.components()",
            source,
            "the release check's set is written out rather than derived, "
            "so a component added later is not covered by it",
        )
        self.assertEqual(
            set(release_check.PACKAGED),
            release_components.component_names(),
            "the release check's set does not match the derived set",
        )

    def test_the_release_check_reads_the_root_it_is_given(self):
        # The check takes a `--root`, and the component set must come
        # from THAT root -- not from the tree this script lives in.  A
        # check that reads the versions from one tree and the set from
        # another checks two trees at once, and the version it reports
        # is not the version it validated.
        import release_check

        with tempfile.TemporaryDirectory(prefix="release-root-") as raw:
            root = Path(raw)
            for name, version in (
                ("northstar-agent-runtime", "0.1.0.dev0"),
                ("northstar-only-here", "9.9.9"),
            ):
                directory = root / "components" / name
                directory.mkdir(parents=True)
                (directory / "pyproject.toml").write_text(
                    '[project]\nname = "%s"\nversion = "%s"\n' % (name, version),
                    encoding="utf-8",
                )
            (root / "components" / "northstar-agent-runtime" / "_version.py").write_text(
                '__version__ = "0.1.0.dev0"\n', encoding="utf-8"
            )
            packaged = release_check.packaged_for(root)
            self.assertEqual(
                set(packaged),
                {"northstar-agent-runtime", "northstar-only-here"},
                "the release check did not derive its set from the root it "
                "was given",
            )
            versions, runtime_version = release_check.versions_for(root)
            self.assertEqual(
                set(versions),
                {"northstar-agent-runtime", "northstar-only-here"},
                "the release check did not read the versions of the root it "
                "was given",
            )
            self.assertEqual(runtime_version, "0.1.0.dev0")

    def test_the_gate_has_a_self_test(self):
        # The gate's own self-test is a CI step, so a rule that stops
        # firing is caught in CI.  It must PASS on the real tree.
        import subprocess

        result = subprocess.run(
            [sys.executable, str(GATE), "--self-test"],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode,
            0,
            "the gate's self-test failed:\n%s\n%s"
            % (result.stdout, result.stderr),
        )


class SingleRuleTests(unittest.TestCase):
    """The release readiness rule has ONE implementation.

    The release workflow used to carry its own copy of the rule -- a
    heredoc Python inside its readiness-gate step -- and that copy was a
    second, SEPARATELY WRITTEN implementation of the rule
    ``tests/release_check.py`` already implements and CI runs on every
    push.  The copy enumerated the six components BY HAND instead of
    deriving them, and it never checked the runtime's ``_version.py``
    against the components' ``pyproject.toml`` versions.

    So the copy that actually guarded a release was WEAKER than the
    module the CI ran on every push, and the two could agree with each
    other while both were wrong.  One rule, one implementation, two call
    sites.
    """

    def test_both_call_sites_call_the_one_implementation(self):
        # The requirement is that the step's COMMAND runs the shared
        # module.  A workflow that re-implements the rule names no
        # module, so it fails this -- which is the point.
        gate = _load_gate()
        problems = gate.call_site_problems(ROOT)
        self.assertEqual(
            problems,
            [],
            "the release readiness rule is not enforced by one "
            "implementation:\n  " + "\n  ".join(problems),
        )

    def test_the_release_workflow_calls_the_shared_rule_with_the_tag(self):
        # A release gate that cannot tell the tag from any other string
        # checks the version alignment and refuses nothing about the
        # tag.  The CI call site must NOT pass a tag -- it runs on every
        # push, where there is no tag and the tree carries a `.dev`
        # version -- so the requirement is split by call site, not
        # applied to both.
        gate = _load_gate()
        calls = {}
        for relative, description, requires_tag in gate.CALL_SITES:
            steps = gate._steps_of(ROOT, relative)
            self.assertIsNotNone(steps, "%s cannot be read" % relative)
            found = [
                command for _name, command in steps
                if gate._CALL.search(command)
            ]
            self.assertTrue(
                found,
                "%s does not call %s" % (relative, gate.SHARED_RULE),
            )
            calls[relative] = found
        release_calls = calls[".github/workflows/release.yml"]
        self.assertTrue(
            any("--tag" in command for command in release_calls),
            "the release workflow's readiness gate calls %s without a tag"
            % gate.SHARED_RULE,
        )
        ci_calls = calls[".github/workflows/test.yml"]
        self.assertFalse(
            any("--tag" in command for command in ci_calls),
            "the CI release step passes a tag, so it would refuse every "
            "push: the working tree carries a .dev version and there is "
            "no tag",
        )

    def test_neither_workflow_carries_its_own_copy_of_the_rule(self):
        # The copy is the defect, so it is checked on its own: a
        # workflow that calls the shared module AND carries a copy is
        # the worst case, because the copy can be edited to disagree
        # with the module while the call still passes.
        gate = _load_gate()
        for relative, description, _requires_tag in gate.CALL_SITES:
            problems = gate._copy_problems(
                gate._commands_of(ROOT, relative),
                relative,
                description,
            )
            self.assertEqual(
                problems,
                [],
                "%s carries its own implementation of the release "
                "readiness rule:\n  " % relative + "\n  ".join(problems),
            )

    def test_a_workflow_that_carries_a_copy_is_reported(self):
        # THE TOOTH for the copy rule.  The gate must report a workflow
        # that carries the rule's own vocabulary -- it has to read the
        # component manifests, and it has to compare versions.
        gate = _load_gate()
        copy = (
            "jobs:\n"
            "  release:\n"
            "    steps:\n"
            "      - name: Readiness gate\n"
            "        run: |\n"
            "          python3 - <<'PY'\n"
            "          import tomllib\n"
            "          for component in (\"northstar-alpha\",):\n"
            "              pyproject = tomllib.loads(component)\n"
            "          PY\n"
        )
        problems = gate._copy_problems(
            [copy], ".github/workflows/release.yml", "the release workflow"
        )
        self.assertTrue(
            problems,
            "the gate found no problem with a workflow that carries its "
            "own copy of the release readiness rule",
        )
        self.assertIn("carries its own implementation", problems[0])

    def test_a_re_worded_copy_is_still_a_copy(self):
        # The copy is detected by the VOCABULARY an implementation of
        # the rule has to mention, not by a fixed block of text -- so a
        # copy that is written differently is still a copy.
        gate = _load_gate()
        copy = (
            "jobs:\n"
            "  release:\n"
            "    steps:\n"
            "      - name: Gate\n"
            "        run: |\n"
            "          python3 -c \"import tomllib; "
            "print(tomllib.loads(open('components/northstar-agent-runtime/"
            "pyproject.toml').read()))\"\n"
        )
        problems = gate._copy_problems(
            [copy], ".github/workflows/release.yml", "the release workflow"
        )
        self.assertTrue(
            problems,
            "a re-worded copy of the rule was not detected, so a copy "
            "only has to look like the one that was removed",
        )

    def test_a_workflow_that_only_calls_the_shared_rule_is_not_a_copy(self):
        # The CONTROL: the gate must not report the real workflows,
        # which explain in their comments that they once held a copy.
        # The explanation is in a comment, and a comment is not a copy.
        gate = _load_gate()
        for relative, description, _requires_tag in gate.CALL_SITES:
            problems = gate._copy_problems(
                gate._commands_of(ROOT, relative),
                relative,
                description,
            )
            self.assertEqual(problems, [])

    def test_an_unrelated_step_that_mentions_a_manifest_is_not_a_copy(self):
        # The copy rule is SCOPED to a step's command: a workflow that
        # mentions `pyproject.toml` in an unrelated step -- a step that
        # builds a wheel, say -- is not carrying a copy of the readiness
        # rule.  A rule that reported it would fire on the wrong
        # surface, and a gate that fires on the wrong surface is a gate
        # that gets switched off.
        gate = _load_gate()
        commands = [
            "python3 tests/release_check.py --tag \"$GITHUB_REF_NAME\"",
            "for component in %s; do\n"
            "  python -m pip wheel --no-deps \"components/$component\"\n"
            "done" % " ".join(sorted(gate.release_components.component_names())),
        ]
        problems = gate._copy_problems(
            commands, ".github/workflows/release.yml", "the release workflow"
        )
        self.assertEqual(
            problems,
            [],
            "a step that mentions a component manifest was reported as a "
            "copy of the release readiness rule: %s" % problems,
        )

    def test_the_shared_rule_refuses_a_dev_suffixed_tag_release(self):
        # The SEMANTICS the workflow's copy enforced, now enforced by
        # the one implementation.  A tag release of a dev-suffixed
        # version must be refused -- this is the "no premature
        # releases" bar, and it is the whole point of the gate.
        import release_check

        errors = release_check.validate_versions(
            {"northstar-agent-runtime": "0.1.0.dev0"},
            "0.1.0.dev0",
            tag="v0.1.0.dev0",
        )
        self.assertTrue(
            any("development version" in error for error in errors),
            "the shared rule accepted a dev-suffixed tag release: %s"
            % errors,
        )

    def test_the_shared_rule_refuses_a_tag_that_does_not_match(self):
        import release_check

        errors = release_check.validate_versions(
            {"northstar-agent-runtime": "0.1.0"},
            "0.1.0",
            tag="v0.2.0",
        )
        self.assertTrue(
            any("does not match aligned version" in error for error in errors),
            "the shared rule accepted a tag that does not match the "
            "aligned version: %s" % errors,
        )

    def test_the_shared_rule_refuses_drifted_component_versions(self):
        import release_check

        errors = release_check.validate_versions(
            {
                "northstar-agent-runtime": "0.1.0",
                "northstar-host": "0.2.0",
            },
            "0.1.0",
        )
        self.assertTrue(
            any("drifted" in error for error in errors),
            "the shared rule accepted drifted component versions: %s"
            % errors,
        )

    def test_the_shared_rule_refuses_a_runtime_version_that_does_not_match(self):
        # The check the workflow's copy NEVER made.  Its copy read the
        # components' pyproject versions and compared them with each
        # other; it never compared the runtime's `_version.py` with
        # them.  So a tree whose `_version.py` disagreed -- the version
        # the CLI prints and the MCP handshake advertises -- passed the
        # gate that guarded the release.
        import release_check

        errors = release_check.validate_versions(
            {"northstar-agent-runtime": "0.1.0"},
            "0.1.0.dev0",
        )
        self.assertTrue(
            any("_version.py does not match" in error for error in errors),
            "the shared rule accepted a runtime _version.py that does not "
            "match the components: %s" % errors,
        )


if __name__ == "__main__":
    unittest.main()
