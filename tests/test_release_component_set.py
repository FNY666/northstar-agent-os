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


if __name__ == "__main__":
    unittest.main()
