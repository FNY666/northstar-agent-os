"""Every site that publishes a wheel must publish the SAME set of wheels.

The released set was enumerated by hand in five places: the release
workflow's readiness gate, its wheel build, the install-smoke script,
``tests/release_check.py`` and ``tests/test_release.py``.  Hand-written
lists drift, and they had already drifted: ``tests/release_check.py``
listed **five** components while ``release.yml`` published **six** --
``northstar-run-evidence`` was built, wheel-installed and published, and
no version check covered it.

So the set is derived once (``tests/release_components.py``) and this
gate says that every site agrees with it.  The gate reads the sites as
TEXT -- the same way a reader reads them -- because the sites are a
workflow, a shell script, a Makefile and two Python modules, and they
name their components in five different ways.

The gate has three rules:

1. A site that names a component the derived set does not contain is a
   problem: it publishes a wheel the release does not version-align, or
   builds a component that was removed from the tree.
2. A site that names NO component at all is a problem: the site was
   emptied, or it names them in a way this gate cannot read, and
   either way the site publishes an unknown set.
3. A site that names a SUBSET of the derived set is a problem: this is
   the shape the drift took -- one component missing from one list
   while the others carry it.

Rule 2 is the one that makes the other two honest.  Without it, a site
the gate cannot read is a site the gate passes: the same
"an absent surface reads as a clean one" defect CI-35 closed for the
CI gates.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tests"))

import release_components  # noqa: E402

#: The sites that publish or check a wheel, and the pattern that finds
#: a component name in each.
#:
#: The pattern is deliberately loose about the SURROUNDING syntax and
#: strict about the NAME.  A component is named the same way in every
#: site -- ``northstar-run-evidence`` -- so the name is what the gate
#: keys on, and the syntax around it is what makes each site different.
#:
#: The SHAPE of a component name.
#:
#: The gate matches names by their shape, not by a list of the names
#: that are known: a site that names a component the tree does not
#: have -- `northstar-delta` -- must be reported, and a pattern built
#: from the known names would not match it at all.  A pattern that only
#: knows the right answers cannot report a wrong one.
_NAME_SHAPE = re.compile(r"\bnorthstar-[a-z0-9]+(?:-[a-z0-9]+)*\b")

#: The sites that publish a wheel, and the pattern that finds the
#: component list in each.
#:
#: ``release.yml`` is read TWICE -- the readiness gate and the wheel
#: build each carry their own list, and they are separate steps, so a
#: component could be version-aligned and not built.  Naming the two
#: steps separately is what lets the gate say WHICH one drifted.
SITES: tuple[tuple[str, str, str], ...] = (
    (
        ".github/workflows/release.yml",
        "the release workflow's readiness gate",
        r"for component in \(([^)]*)\):",
    ),
    (
        ".github/workflows/release.yml",
        "the release workflow's wheel build",
        r"for component in ([^\n]*?); do",
    ),
    (
        "examples/install_smoke.sh",
        "the install-smoke script",
        r"for c in ([^\n]*?); do",
    ),
    (
        "Makefile",
        "the Makefile's install target",
        r"^(?:\t\./\.venv/bin/pip install \./components/\S+\n)+",
    ),
)

#: The Python sites that hold the released set in a module-level name.
#:
#: These are checked by IMPORTING them and reading the value, not by
#: reading their source.  A site that DERIVES the set -- computes it
#: from the tree rather than writing it out -- cannot be checked by
#: reading its text: the text says `tuple(release_components.components())`
#: and the names are not in it at all.  Importing the module and
#: comparing the VALUE is what makes a derived site checkable.
#:
#: The import is done in a child process, because importing a module
#: that runs code at import time must not run it in the gate.
PYTHON_SITES: tuple[tuple[str, str, str], ...] = (
    (
        "tests/release_check.py",
        "the release check's component list",
        "PACKAGED",
    ),
    (
        "tests/test_release.py",
        "the release test's component list",
        "PACKAGED",
    ),
)


def names_in(text: str, root: Path) -> set[str]:
    """Every component-shaped name the text mentions.

    The shape, not the known names: a site that names a component the
    tree does not have must be REPORTED, and a pattern built from the
    known names would not match it.
    """
    return {match.group(0) for match in _NAME_SHAPE.finditer(text)}


def site_components(path: Path, pattern: str, root: Path) -> set[str] | None:
    """The components one site names, or None when it names none.

    None is distinct from the empty set: a site that names none is a
    site the gate could not read, and the two must not look alike.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(pattern, text, flags=re.MULTILINE)
    if match is None:
        # The site's own syntax has changed.  Fall back to every name
        # the site mentions anywhere, so a re-worded list is still
        # checked; a site that mentions none is None.
        found = names_in(text, root)
        return found or None
    found = names_in(match.group(1) if match.groups() else match.group(0), root)
    return found or None


def python_site_components(root: Path, relative: str, attribute: str) -> set[str] | None:
    """The components a Python site holds, read by IMPORTING it.

    The value is read in a child process so that importing a module
    cannot run anything in the gate's own process, and so that a module
    that fails to import is a value of None rather than an exception
    that takes the gate down.
    """
    script = (
        "import importlib.util, json, sys\n"
        "path = sys.argv[1]\n"
        "name = sys.argv[2]\n"
        "attribute = sys.argv[3]\n"
        "spec = importlib.util.spec_from_file_location('_release_site', path)\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(module)\n"
        "value = getattr(module, attribute)\n"
        "print(json.dumps(sorted(str(v) for v in value)))\n"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-c", script, str(root / relative), relative, attribute],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(root),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    try:
        return set(json.loads(result.stdout.strip().splitlines()[-1]))
    except (ValueError, IndexError, json.JSONDecodeError):
        return None


def _compare(
    derived: set[str],
    found: set[str] | None,
    relative: str,
    description: str,
) -> list[str]:
    """The ways one site's set differs from the derived set.

    ONE comparison for every site, in every family.  The families
    differ in HOW a site's set is READ -- by importing the module or by
    reading the names in the text -- and not in what counts as a
    difference, so the comparison is written once.  Two copies of the
    comparison would be two rules that agree only until one of them is
    edited, which is the defect the audit has recorded for the
    duplicate-definition guards.

    A site whose set cannot be READ is `None`, and it is reported as
    such here rather than being handled at the call site.  Handling it
    at the call site means two copies of the handling -- and it means a
    site that cannot be read crashes the gate instead of reporting a
    problem, which is the difference between an error and a failure.
    """
    problems: list[str] = []
    if found is None:
        problems.append(
            "%s: %s names no component, so the set it publishes cannot be "
            "checked -- it may have been emptied, or it may name them in a "
            "way this gate cannot read, and both are the same defect: an "
            "unknown published set" % (relative, description)
        )
        return problems
    extra = sorted(found - derived)
    if extra:
        problems.append(
            "%s: %s names %s, which ship no wheel -- they are not in the "
            "released set" % (relative, description, ", ".join(extra))
        )
    missing = sorted(derived - found)
    if missing:
        problems.append(
            "%s: %s names %d of the %d components that ship a wheel; "
            "it omits %s" % (
                relative, description, len(found), len(derived),
                ", ".join(missing),
            )
        )
    return problems


def problems_for(root: Path = ROOT) -> list[str]:
    """Every site that disagrees with the derived released set."""
    derived = release_components.component_names(root)
    problems: list[str] = []
    if not derived:
        problems.append(
            "no component ships a wheel: the components directory holds no "
            "pyproject.toml, so the released set cannot be derived and "
            "every site below would agree with an empty set"
        )
        return problems
    for relative, description, attribute in PYTHON_SITES:
        path = root / relative
        if not path.is_file():
            problems.append(
                "%s: %s is gone, so the set of components it checks cannot "
                "be read" % (relative, description)
            )
            continue
        found = python_site_components(root, relative, attribute)
        problems.extend(_compare(derived, found, relative, description))
    for relative, description, pattern in SITES:
        path = root / relative
        if not path.is_file():
            problems.append(
                "%s: %s is gone, so the set of components it publishes "
                "cannot be checked" % (relative, description)
            )
            continue
        found = site_components(path, pattern, root)
        problems.extend(_compare(derived, found, relative, description))
    return problems


# --------------------------------------------------------------------------
# The self-test.
#
# Every rule is driven against a CRAFTED TREE, and the tree is a real
# one: a directory with a `components/` that holds the components, and
# the six sites that publish a wheel.  The self-test does not exercise
# the rule FUNCTIONS on strings -- it points the gate's own globals at
# a crafted tree and calls the gate's own entry point, because a
# self-test that exercises the function cannot see the CALLER stop
# calling it, which is the defect this gate exists to close.
# --------------------------------------------------------------------------

#: The components the crafted tree holds.
_CRAFT_COMPONENTS = (
    "northstar-alpha",
    "northstar-beta",
    "northstar-gamma",
)


def _craft_tree(
    base: Path,
    components: tuple[str, ...],
    site: tuple[str, ...] | None = None,
    python_site: tuple[str, ...] | None = None,
) -> Path:
    """A tree with the components and the six publishing sites.

    ``site`` is the set the TEXT sites name (the release workflow's two
    steps, the install-smoke script and the Makefile) and
    ``python_site`` is the set the PYTHON sites name (the release check
    and the release test).  They are separate parameters because they
    are separate FAMILIES, and the self-test has to be able to plant a
    defect in one family without the other family reporting it -- or a
    rule in one family could stop firing and the other would cover for
    it, which is the "two guards on one failure mask each other"
    defect.

    It is a parameter rather than text surgery, so the crafted tree is
    written the way a real tree is written -- and a case cannot be
    broken by a replacement that does not land.
    """
    if site is None:
        site = components
    if python_site is None:
        python_site = components
    for name in components:
        directory = base / "components" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "pyproject.toml").write_text(
            '[project]\nname = "%s"\nversion = "0.1.0"\n' % name,
            encoding="utf-8",
        )
    (base / "tests").mkdir(parents=True, exist_ok=True)
    (base / "examples").mkdir(parents=True, exist_ok=True)
    (base / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    listed = " ".join(components)
    site_listed = " ".join(site)
    (base / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n"
        "  release:\n"
        "    steps:\n"
        "      - name: Readiness gate\n"
        "        run: |\n"
        "          python3 - <<'PY'\n"
        "          for component in (%s):\n"
        "              pass\n"
        "          PY\n"
        "      - name: Build wheels\n"
        "        run: |\n"
        "          for component in %s; do\n"
        "            echo \"$component\"\n"
        "          done\n" % (listed, listed),
        encoding="utf-8",
    )
    # The two release.yml sites are SEPARATE steps with SEPARATE lists,
    # so the site under test replaces one of them and the other keeps
    # the tree's own set.
    (base / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n"
        "  release:\n"
        "    steps:\n"
        "      - name: Readiness gate\n"
        "        run: |\n"
        "          python3 - <<'PY'\n"
        "          for component in (%s):\n"
        "              pass\n"
        "          PY\n"
        "      - name: Build wheels\n"
        "        run: |\n"
        "          for component in %s; do\n"
        "            echo \"$component\"\n"
        "          done\n" % (site_listed, site_listed),
        encoding="utf-8",
    )
    (base / "examples" / "install_smoke.sh").write_text(
        "for c in %s; do\n  echo \"$c\"\ndone\n" % site_listed,
        encoding="utf-8",
    )
    # The Makefile's install lines, in the REAL Makefile's syntax --
    # tab-indented, `./.venv/bin/pip install`.  A crafted tree written
    # in a different syntax would not be exercising the pattern the
    # real tree is read by.
    (base / "Makefile").write_text(
        "".join(
            "\t./.venv/bin/pip install ./components/%s\n" % name
            for name in site
        ),
        encoding="utf-8",
    )
    for name in ("release_check.py", "test_release.py"):
        (base / "tests" / name).write_text(
            "PACKAGED = (%s)\n" % "".join('"%s",\n' % c for c in python_site),
            encoding="utf-8",
        )
    return base


#: The self-test cases.
#:
#: Each case names the components the crafted tree holds, the set the
#: TEXT sites name, the set the PYTHON sites name, and whether the gate
#: must report a problem.  The two site sets are separate so that a
#: defect can be planted in ONE family -- otherwise a rule in one
#: family could stop firing and the other family would cover for it.
_SELF_TEST_CASES: tuple[
    tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], bool], ...
] = (
    (
        "every site names the same set as the tree",
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS,
        False,
    ),
    (
        "a TEXT site that omits a component is a problem",
        _CRAFT_COMPONENTS,
        ("northstar-alpha", "northstar-beta"),
        _CRAFT_COMPONENTS,
        True,
    ),
    (
        "a PYTHON site that omits a component is a problem",
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS,
        ("northstar-alpha", "northstar-beta"),
        True,
    ),
    (
        "a TEXT site that names a component the tree does not have is a "
        "problem",
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS + ("northstar-delta",),
        _CRAFT_COMPONENTS,
        True,
    ),
    (
        "a PYTHON site that names a component the tree does not have is a "
        "problem",
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS + ("northstar-delta",),
        True,
    ),
    (
        "a TEXT site that names nothing is a problem",
        _CRAFT_COMPONENTS,
        (),
        _CRAFT_COMPONENTS,
        True,
    ),
    (
        "a PYTHON site that names nothing is a problem",
        _CRAFT_COMPONENTS,
        _CRAFT_COMPONENTS,
        (),
        True,
    ),
)


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch."""
    failures: list[str] = []
    for (
        name,
        tree_components,
        site_components_,
        python_site_components,
        expected,
    ) in _SELF_TEST_CASES:
        with tempfile.TemporaryDirectory(prefix="release-set-selftest-") as raw:
            base = _craft_tree(
                Path(raw),
                tree_components,
                site_components_,
                python_site_components,
            )
            problems = problems_for(base)
            if bool(problems) != expected:
                failures.append(
                    "%s: expected %s, the gate said %s: %s"
                    % (
                        name,
                        "no problem" if expected else "a problem",
                        "no problem" if not problems else "a problem",
                        "; ".join(problems) or "(none)",
                    )
                )
    if failures:
        for failure in failures:
            print("RELEASE COMPONENT SET SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "release-component-set self-test: %d case(s) passed"
        % len(_SELF_TEST_CASES)
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="check that every site publishing a wheel publishes the same set"
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    problems = problems_for(args.root.resolve())
    if problems:
        for problem in problems:
            print("RELEASE COMPONENT SET: %s" % problem, file=sys.stderr)
        print(
            "\n%d release component set problem(s). Every site that "
            "publishes a wheel must publish the SAME set: the one derived "
            "from the tree." % len(problems),
            file=sys.stderr,
        )
        return 1
    derived = release_components.components(args.root.resolve())
    print(
        "every site that publishes a wheel publishes the same %d components: %s"
        % (len(derived), ", ".join(derived))
    )
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        raise SystemExit(self_test())
    raise SystemExit(main())
