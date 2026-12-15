"""The release gate must FIND the publishing sites, not name them.

``scripts/check-release-component-set.py`` used to carry a hand-written
list of the three sites that publish a wheel -- the release workflow's
wheel build, the install-smoke script and the Makefile's install
target -- and each site had a hand-written PATTERN that found its
component list.

Both halves of that arrangement were broken in the tree as it stood:

* the two shell patterns never matched their own sites.  The
  component lists in ``release.yml`` and ``install_smoke.sh`` are
  written across two lines with a backslash between them, and the
  patterns could not cross a line boundary.  A pattern that never
  matches falls back to "every component name the file mentions
  anywhere" -- and a file that mentions a component in a COMMENT still
  matches, so the fallback could not see an omission either.  Measured:
  a release workflow whose wheel build omitted
  ``northstar-agent-runtime`` while a comment named it was GREEN in
  this gate;
* a site that was not on the list was checked by nothing at all.
  Measured: a new ``examples/new_smoke.sh`` that published five of the
  six components was GREEN in this gate.

So the sites are now DERIVED from the tree, and each site's set is read
from the ``for`` header that feeds the ``pip`` command rather than
from the whole file.  These tests are the teeth.

The teeth are PLANTS: the gate is run against crafted trees in which
one site omits a component, one site is new, and one site's set
cannot be read -- and the gate must report each of them.  A gate that
reports nothing on a tree that has drifted measures nothing.

The pin on the gate's own self-test case lists is checked from HERE,
because the gate's self-test cannot see its own list shrink: the
self-test iterates whatever is in the list, so removing the case that
pins a rule leaves the self-test green and the rule untested.  That is
the CI-42 defect, and the same pin already exists in
``check-build-constraints.py`` and ``check-dependency-advisories.py``.
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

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


def _git_init(base: Path) -> None:
    """Make the tree a git repository, the way the real tree is.

    The gate discovers its sites by reading the tree's files THROUGH
    git, so a crafted tree that is not a repository would exercise a
    different path than the one CI runs.
    """
    for command in (
        ["git", "init", "--quiet", str(base)],
        ["git", "-C", str(base), "add", "-A"],
    ):
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode != 0:
            raise AssertionError(
                "the crafted tree could not be made a git repository: %s"
                % (result.stderr.strip() or result.stdout.strip())
            )


class SiteDiscoveryTests(unittest.TestCase):
    """The gate FINDS the publishing sites; it does not name them."""

    def test_the_gate_has_no_hand_written_site_list(self):
        # A list of the sites is a list that stops naming what is
        # there.  The gate must derive the sites from the tree, so the
        # module must not carry a table of them.
        gate = _load_gate()
        self.assertFalse(
            hasattr(gate, "SITES"),
            "the gate carries a hand-written table of the publishing "
            "sites (SITES), so a site added later is checked by nothing",
        )

    def test_the_gate_finds_the_real_publishing_sites(self):
        # The three sites the real tree has.  This is a MEASUREMENT of
        # what the derivation finds, not a table: a fourth site in the
        # tree would be found too, and this test would not notice.
        gate = _load_gate()
        sites = gate.publishing_sites(ROOT)
        self.assertIsNotNone(sites, "the gate could not list the tree's files")
        found = {relative for relative, _names, _unreadable in sites}
        self.assertEqual(
            found,
            {
                ".github/workflows/release.yml",
                "Makefile",
                "examples/install_smoke.sh",
            },
            "the gate found %r" % (sorted(found),),
        )

    def test_every_real_site_reads_the_whole_released_set(self):
        # The set each site publishes must be the derived released set.
        # This is the check the gate performs, driven through the gate's
        # own discovery, so a site the derivation finds but the gate
        # does not compare would show up here.
        gate = _load_gate()
        import release_components

        derived = release_components.component_names(ROOT)
        for relative, names, unreadable in gate.publishing_sites(ROOT):
            with self.subTest(site=relative):
                self.assertFalse(
                    unreadable,
                    "%s publishes a set the gate cannot read" % relative,
                )
                self.assertEqual(
                    set(names),
                    derived,
                    "%s publishes %r, not the released set %r"
                    % (relative, sorted(names), sorted(derived)),
                )

    def test_a_site_that_is_not_in_the_tree_is_not_checked(self):
        # The control for the derivation: the gate must not report a
        # site that does not exist, or a rule that fires on everything
        # would pass this test.
        gate = _load_gate()
        sites = gate.publishing_sites(ROOT)
        self.assertTrue(sites)
        for relative, _names, _unreadable in sites:
            self.assertTrue(
                (ROOT / relative).is_file(),
                "the gate reports the site %r, which is not in the tree"
                % relative,
            )


class SiteSetReadingTests(unittest.TestCase):
    """Each site's set is read from the loop that feeds the command."""

    def test_the_set_is_read_from_the_loop_header(self):
        # The command names only the VARIABLE (`components/$c`), so the
        # set is in the header.  A reader that took the whole file
        # would see a component named elsewhere and add it.
        gate = _load_gate()
        text = (
            "for c in northstar-alpha northstar-beta; do\n"
            "  python3 -m pip wheel --no-deps --wheel-dir dist "
            "\"$ROOT/components/$c\"\n"
            "done\n"
            "# northstar-gamma is built by something else\n"
        )
        names, unreadable = gate._published_names(text)
        self.assertFalse(unreadable)
        self.assertEqual(
            names,
            {"northstar-alpha", "northstar-beta"},
            "the set was read as %r" % (sorted(names),),
        )

    def test_a_comment_is_not_a_command(self):
        # A commented pip command publishes nothing.  A reader that
        # took the comment for a command would add the commented
        # component to the published set.
        gate = _load_gate()
        text = (
            "for c in northstar-alpha; do\n"
            "  # python3 -m pip wheel --no-deps --wheel-dir dist "
            "\"$ROOT/components/northstar-delta\"\n"
            "  python3 -m pip wheel --no-deps --wheel-dir dist "
            "\"$ROOT/components/$c\"\n"
            "done\n"
        )
        names, unreadable = gate._published_names(text)
        self.assertFalse(unreadable)
        self.assertEqual(
            names,
            {"northstar-alpha"},
            "the set was read as %r" % (sorted(names),),
        )

    def test_the_inner_most_loop_is_the_one_that_publishes(self):
        gate = _load_gate()
        text = (
            "for c in northstar-alpha northstar-beta northstar-gamma; do\n"
            "  for c in northstar-alpha northstar-beta; do\n"
            "    python3 -m pip wheel --no-deps --wheel-dir dist "
            "\"$ROOT/components/$c\"\n"
            "  done\n"
            "done\n"
        )
        names, unreadable = gate._published_names(text)
        self.assertFalse(unreadable)
        self.assertEqual(
            names,
            {"northstar-alpha", "northstar-beta"},
            "the set was read as %r" % (sorted(names),),
        )

    def test_a_set_that_cannot_be_read_is_not_an_empty_set(self):
        # A site whose component is a variable with no loop naming it
        # publishes an UNKNOWN set.  An unknown set is not an empty
        # one: they must not look alike, or a gate that cannot read a
        # site reads it as a clean one.
        gate = _load_gate()
        names, unreadable = gate._published_names(
            "for c in $COMPONENTS; do\n"
            "  python3 -m pip wheel --no-deps --wheel-dir dist "
            "\"$ROOT/components/$c\"\n"
            "done\n"
        )
        self.assertTrue(
            unreadable,
            "a site whose set cannot be read was read as %r"
            % (sorted(names),),
        )


class PlantTests(unittest.TestCase):
    """THE TEETH: the gate must report each planted defect.

    The trees are built with the gate's own ``_craft_tree`` and then
    EDITED, rather than built with the new keyword arguments -- so the
    same plant runs against the OLD gate and the NEW one.  A tooth that
    only the new API can run is a tooth that measures the new API, not
    the defect.
    """

    def _run_gate_on(self, tree: Path) -> list[str]:
        gate = _load_gate()
        return gate.problems_for(tree)

    def _plant(self, raw: str) -> Path:
        gate = _load_gate()
        return gate._craft_tree(Path(raw), gate._CRAFT_COMPONENTS)

    def test_an_omission_in_a_site_is_reported(self):
        # The defect the stale patterns could not see: the wheel build
        # omits a component, and a comment names it, so the "any name
        # in the file" fallback still finds the whole set.
        with tempfile.TemporaryDirectory(prefix="ci47-omit-") as raw:
            base = self._plant(raw)
            release = base / ".github" / "workflows" / "release.yml"
            text = release.read_text(encoding="utf-8")
            text = text.replace(
                "for component in northstar-alpha northstar-beta "
                "northstar-gamma; do",
                "for component in northstar-alpha northstar-beta; do",
            )
            text = text.replace(
                "      - name: Build wheels",
                "      # also builds northstar-gamma\n      - name: Build wheels",
            )
            release.write_text(text, encoding="utf-8")
            _git_init(base)
            problems = self._run_gate_on(base)
        self.assertTrue(
            problems,
            "the gate found no problem with a site that omits a "
            "component, so an incomplete release reads as clean",
        )
        joined = "; ".join(problems)
        self.assertIn("northstar-gamma", joined)
        self.assertIn(".github/workflows/release.yml", joined)

    def test_a_site_that_is_not_on_any_list_is_checked(self):
        # The second half of the defect: a NEW publishing site.  The
        # gate used to carry a hand-written list of the three sites, so
        # a fourth was checked by nothing.
        with tempfile.TemporaryDirectory(prefix="ci47-new-") as raw:
            base = self._plant(raw)
            (base / "examples" / "new_smoke.sh").write_text(
                "for c in northstar-alpha northstar-beta; do\n"
                "  python3 -m pip wheel --no-deps --wheel-dir dist "
                "\"$ROOT/components/$c\"\n"
                "done\n",
                encoding="utf-8",
            )
            _git_init(base)
            problems = self._run_gate_on(base)
        self.assertTrue(
            problems,
            "the gate found no problem with a publishing site that is "
            "not on any list, so a new site is checked by nothing",
        )
        joined = "; ".join(problems)
        self.assertIn("examples/new_smoke.sh", joined)
        self.assertIn("northstar-gamma", joined)

    def test_a_site_whose_set_cannot_be_read_is_reported(self):
        with tempfile.TemporaryDirectory(prefix="ci47-unread-") as raw:
            base = self._plant(raw)
            (base / "examples" / "opaque.sh").write_text(
                "for c in $COMPONENTS; do\n"
                "  python3 -m pip wheel --no-deps --wheel-dir dist "
                "\"$ROOT/components/$c\"\n"
                "done\n",
                encoding="utf-8",
            )
            _git_init(base)
            problems = self._run_gate_on(base)
        self.assertTrue(
            problems,
            "the gate found no problem with a site whose published set "
            "cannot be read, so an unknown set reads as a clean one",
        )
        self.assertIn("cannot be READ", "; ".join(problems))

    def test_a_tree_whose_files_cannot_be_listed_is_reported(self):
        # A tree the gate cannot read is a tree whose publishing sites
        # are UNKNOWN.  An unknown set of sites is not an empty one.
        with tempfile.TemporaryDirectory(prefix="ci47-unlist-") as raw:
            base = self._plant(raw)
            # Take the repository away: the tree's files can no longer
            # be listed, so the publishing sites are UNKNOWN.  A gate
            # that reads an unreadable tree as a tree with nothing to
            # check is a gate that PASSES.
            shutil.rmtree(base / ".git")
            problems = self._run_gate_on(base)
        self.assertTrue(
            problems,
            "the gate found no problem with a tree it could not read, so "
            "a gate that cannot see the tree is a gate that PASSES",
        )
        self.assertIn("could not be listed", "; ".join(problems))

    def test_the_control_the_unmodified_tree_is_clean(self):
        # The control: the gate must NOT report a tree that has not
        # drifted.  Without this, a gate that reports everything would
        # pass every plant above.
        gate = _load_gate()
        problems = gate.problems_for(ROOT)
        self.assertEqual(
            problems,
            [],
            "the gate reports the unmodified tree:\n  " + "\n  ".join(problems),
        )


class SelfTestPinTests(unittest.TestCase):
    """The gate's own self-test case lists are pinned IN LENGTH.

    A case DELETED from a self-test list is invisible to every other
    test: the self-test iterates whatever is there, so removing the
    case that pins a rule leaves the self-test green and the rule
    untested.  That is the CI-42 defect, and the pin has to be read
    from OUTSIDE the gate -- the gate's own self-test cannot see its
    own list shrink when the pin is deleted with it.
    """

    def test_the_gate_pins_its_self_test_case_lists(self):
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
                    "other test" % (list_name, len(cases), expected),
                )

    def test_the_gate_checks_the_pins_it_carries(self):
        # A pin in the source that nothing reads is a claim, not a pin.
        source = GATE.read_text(encoding="utf-8")
        self.assertIn(
            "for list_name, cases, expected_count in _SELF_TEST_LIST_COUNTS:",
            source,
            "the gate's self-test does not check the pinned list lengths, "
            "so the pin is a constant nobody reads",
        )

    def test_every_pinned_count_is_a_literal_in_the_source(self):
        # The pin must be IN the source, next to the list it pins, so
        # that editing the list without editing the pin fails.
        source = GATE.read_text(encoding="utf-8")
        gate = _load_gate()
        for list_name, _cases, expected in gate._SELF_TEST_LIST_COUNTS:
            with self.subTest(list=list_name):
                pin = list_name[:-len("_CASES")] + "_CASE_COUNT"
                self.assertIsNotNone(
                    re.search(
                        r"^%s = %d$" % (re.escape(pin), expected),
                        source,
                        re.MULTILINE,
                    ),
                    "the gate does not pin %s's length at %d in the source"
                    % (list_name, expected),
                )


if __name__ == "__main__":
    unittest.main()
