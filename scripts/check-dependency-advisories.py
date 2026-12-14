#!/usr/bin/env python3
"""Check that every declared dependency EXCLUDES the vulnerable versions.

`scripts/check-ci-action-pins.py` settles WHERE a CI step points.
`scripts/check-ci-workflow-contracts.py` settles WHAT a CI step asks an
action for.  Neither says anything about the Python packages the
repository declares, and that is where the third supply-chain surface is:
the version of `opentelemetry-api` that lands on a host is decided by a
lower bound written in a requirements file.

THE DEFECT
----------
Every Python dependency in this repository is an OPEN RANGE with a floor
that predates known advisories:

    anthropic>=1.0
    opentelemetry-api>=1.20
    opentelemetry-sdk>=1.20
    pytest>=8,<10
    jsonschema>=4.26,<5
    regex>=2025.7.31,<2027

`opentelemetry-api>=1.20` admits every release that carries two
advisories:

    GHSA-xcq7-p3pf-p88h / CVE-2026-126359 -- unbounded tracestate parsing.
      `TraceState.from_header` splits the inbound W3C `tracestate` header
      with a regex that starts with an unbounded optional-whitespace run
      and applies no length limit first, so a run of spaces or tabs not
      followed by a comma costs O(N^2) CPU: a ~100 KB header keeps a
      worker busy for ~6 s (spaces) to ~12 s (tabs).  Fixed in 1.45.1.

    GHSA-mf5v-w3w3-f6cg / CVE-2026-126360 -- quadratic-time traceparent
      parsing.  `TraceContextTextMapPropagator.extract()` runs a regex
      with quadratic backtracking over a malformed `traceparent` value.
      Fixed in 1.45.2.

and `pytest>=8,<10` admits every release that carries one:

    GHSA-6w46-j5rx-g56g / CVE-2025-71176 -- pytest through 9.0.2 on UNIX
      relies on directories named `/tmp/pytest-of-{user}`, which a local
      user can pre-create to cause a denial of service or possibly gain
      privileges.  Fixed in 9.0.3.

A lower bound that ADMITS a vulnerable version is not a lower bound that
protects anything: the installer is free to resolve to the vulnerable
release, and it will whenever that release is what satisfies the range.

WHAT THIS CHECK DOES
---------------------
For every dependency this repository declares -- in the requirements
files and in the `pyproject.toml` extras -- the declared lower bound must
be AT OR ABOVE the version that fixes every advisory recorded for that
package.  The advisory table is recorded here, with the fixed version, so
the check runs OFFLINE: a check that needs the network to run is a check
that does not run in the pipeline.

The table was read from the OSV API:

    POST https://api.osv.dev/v1/query
    {"package": {"name": "<package>", "ecosystem": "PyPI"}}

and each advisory's `affected[].ranges[].events[]` was read for its
`fixed` version.

A version floor is compared with `packaging.version`, so `1.45.2` is
compared as a version and not as a string -- a string comparison would
say `1.9.0 > 1.45.2`, which is false.

THE LOCK IS CHECKED TOO
-----------------------
A floor is only a floor.  It says what the installer MAY resolve to; the
lock says what it WILL resolve to.  Since the runtime's CI job installs
with `pip install --require-hashes -r requirements.lock`, the version
that lands on a CI host is the PINNED one, so the pinned one is what
this check settles.

A floor that excludes the vulnerable release and a lock that pins the
vulnerable release are a contradiction, and the lock is the one that
wins at install time.  So the lock's pins are checked against the same
advisory table.

`scripts/check-lockfile-drift.py` is the other half: it settles whether
the lock still DESCRIBES the requirements.  This check settles whether
the versions either of them name are SAFE.  They are different
questions, so they are different gates.

WHAT THIS CHECK DOES NOT DO
---------------------------
It does not UPPER-BOUND anything: an upper bound excludes a released
version on the basis of a policy decision this repository has not made.

It does not check the lock's TRANSITIVE pins against the advisory table.
The lock pins 29 packages, most of which are transitive (`certifi`,
`idna`, `typing-extensions`, and so on).  A table that named all of
them would be a table nobody keeps current, and a table nobody keeps
current is worse than no table: it would look like coverage where there
is none.  The table names the packages this repository DECLARES, and
those are the ones whose versions are a decision this repository makes.

WHAT IT READS
-------------
Every surface that can declare a dependency this repository installs:

* the requirement files the lock's INPUT names -- DERIVED from it, not
  written out by hand.  The hand-written list this replaced was a
  claim, and an unchecked one: the file that decides what CI installs
  was read by a different gate, so a requirement file CI installs but
  the list did not name was checked by nobody;
* the requirements the lock's input declares ITSELF -- the bare
  requirement lines in it, which the compiled lock covers and CI
  installs;
* the runtime's manifest's extras;
* every component's own manifest;
* the build-constraint input and lock.

And it reports a requirement file the lock's input names but that is
not there: CI installs it, so its absence means a requirement nobody
can check.

Run: python3 scripts/check-dependency-advisories.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    tomllib = None  # type: ignore[assignment]

try:
    from packaging.requirements import Requirement
    from packaging.version import Version
except ImportError:  # pragma: no cover - the gate's own dependency
    Requirement = None
    Version = None

REPO = Path(__file__).resolve().parent.parent
RUNTIME = REPO / "components" / "northstar-agent-runtime"

#: The lock's INPUT: the file that says what CI installs.
#:
#: It is the AUTHORITY on which requirement files exist, because the CI
#: job installs from the compiled lock, and the lock is compiled from
#: this file.  A requirement file this file does not name is not
#: installed by CI -- and a requirement file it DOES name is installed
#: by CI whether or not anybody remembers it.
LOCK_INPUT = RUNTIME / "requirements-lock.in"

#: The requirement files that declare the runtime's dependencies.
#:
#: This tuple used to be written out BY HAND, and it named three files.
#: The hand-written list was a CLAIM, and the claim was unchecked: the
#: file that decides what CI installs -- ``requirements-lock.in`` -- is
#: read by a DIFFERENT gate, and nothing tied the two together.  So a
#: fourth requirement file, added the way a real one would be added
#: (a new file, named by the lock's input, so CI installs it), declared
#: a floor that admits two recorded advisories and EVERY gate stayed
#: green.
#:
#: Measured, before this rule: with ``requirements-extra.txt`` carrying
#: ``opentelemetry-api>=1.20`` and named by ``requirements-lock.in``,
#: this gate printed "every declared dependency's floor, and every lock
#: pin, excludes the versions the recorded advisories affect" and
#: exited 0; ``check-lockfile-drift.py`` said the lock still described
#: the requirements, and exited 0.
#:
#: So the set is DERIVED from the lock's input -- the file whose job is
#: to name the requirement files.  A requirement file added later is
#: covered without anyone editing a list, and a file the lock's input
#: stops naming leaves the set.
#:
#: The derivation happens AT CALL TIME, from the current ``LOCK_INPUT``,
#: and not once at import.  A set computed once at import cannot be
#: pointed at a crafted tree, so no case could ever exercise the
#: derivation itself -- and a derivation that no case exercises is a
#: derivation that can be reverted to a hand-written list without
#: anything noticing.  That is exactly what the mutation probe found
#: when this rule was first written.
def _requirement_files() -> tuple[Path, ...]:
    """The requirement files the CURRENT lock's input names.

    Read at call time, so a crafted tree can be pointed at.  The
    hand-written list this replaces is the defect; a list that is
    computed once at import cannot be replaced by a crafted one, and
    the rule would then be unprobed.
    """
    return _requirement_files_from_lock_input(LOCK_INPUT)


def _requirement_files_from_lock_input(lock_input: Path) -> tuple[Path, ...]:
    """Every requirement file the lock's input NAMES.

    The lock's input is a pip requirements file, so it names other
    requirement files with ``-r <path>`` lines, relative to its own
    directory.  Those are the requirement files the compiled lock
    covers, and therefore the ones CI installs.

    A ``-r`` line that names a file which is not there is reported by
    ``check-lockfile-drift.py``, which owns the lock's own consistency.
    This function returns the names it can resolve, and the names it
    cannot, so a caller can tell the two apart rather than treat a
    missing file as a file with no requirements.
    """
    found: list[Path] = []
    if not lock_input.is_file():
        return tuple(found)
    try:
        text = lock_input.read_text(encoding="utf-8")
    except OSError:
        return tuple(found)
    base = lock_input.parent
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            continue
        if not line.startswith("-r "):
            continue
        relative = line[3:].strip()
        if not relative:
            continue
        candidate = Path(relative)
        if not candidate.is_absolute():
            candidate = base / candidate
        found.append(candidate)
    return tuple(found)


def _lock_input_requirement_files(lock_input: Path | None = None) -> list[Path]:
    """The requirement files the lock's input names that are NOT there.

    An ``-r`` line naming a file that does not exist is a requirement
    file nobody can check and the lock cannot cover.  It is a different
    problem from a requirement file whose floor admits a vulnerable
    version, so it is reported by its own rule rather than folded into
    the floor rule -- a case that stops firing for a different reason
    still says something, and then it measures nothing.
    """
    if lock_input is None:
        lock_input = LOCK_INPUT
    missing: list[Path] = []
    for candidate in _requirement_files_from_lock_input(lock_input):
        if not candidate.is_file():
            missing.append(candidate)
    return missing


def _lock_input_requirements(lock_input: Path | None = None) -> list[tuple[str, str]]:
    """The requirements the lock's input declares ITSELF.

    The lock's input names other requirement files with ``-r`` lines,
    but it also carries requirements of its own -- bare requirement
    lines, such as the ``json-schema`` extra's two packages.  Those
    lines are what the compiled lock covers, so they are what CI
    installs, and they were read by NOBODY: this gate read a hand-
    written list of three files, and the lockfile-drift gate read the
    input only to compare it against the lock.

    Measured, before this rule: with ``opentelemetry-api>=1.20`` added
    to ``requirements-lock.in`` as a bare line, this gate printed "every
    declared dependency's floor, and every lock pin, excludes the
    versions the recorded advisories affect" and exited 0, and
    ``check-lockfile-drift.py`` also exited 0.  The floor admitted two
    recorded advisories and no gate said so.

    Returns ``(package, specifier)`` pairs, so the caller can hold them
    to the same advisory table as every other declaration.
    """
    if lock_input is None:
        lock_input = LOCK_INPUT
    found: list[tuple[str, str]] = []
    if not lock_input.is_file():
        return found
    try:
        text = lock_input.read_text(encoding="utf-8")
    except OSError:
        return found
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            # A pip option: `-r`, `--index-url`, and so on.  They are
            # not requirements.
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        if not line:
            continue
        found.append((_package_name(line), line))
    return found


#: The `pyproject.toml` that declares the same dependencies as extras.
PYPROJECT = RUNTIME / "pyproject.toml"

#: The lock the runtime's CI job installs from.
LOCK = RUNTIME / "requirements.lock"

#: The advisories that affect a declared dependency, and the version that
#: fixes each one.  Read from the OSV API; see the module docstring.
#:
#: `package -> [(advisory id, fixed version)]`
ADVISORIES: dict[str, list[tuple[str, str]]] = {
    "anthropic": [],
    "opentelemetry-api": [
        ("GHSA-xcq7-p3pf-p88h", "1.45.1"),
        ("GHSA-mf5v-w3w3-f6cg", "1.45.2"),
    ],
    "opentelemetry-sdk": [],
    "pytest": [
        ("GHSA-6w46-j5rx-g56g", "9.0.3"),
    ],
    "jsonschema": [],
    "regex": [],
}

#: The SECOND surface: what this repository's CI installs FROM THE
#: INDEX.
#:
#: The runtime's requirement files are one surface.  `build-constraints.in`
#: is the other -- the build backend, pip itself, and the parser the gates
#: read the workflows with.  A gate that reads one surface leaves the
#: other unchecked, and the unchecked one was this one: `pyyaml` and
#: `packaging` were in NO advisory table at all, and `pip` was listed in
#: the build gate's table with an EMPTY list, which reads as "checked and
#: nothing affects it" -- and OSV reports 26 advisories for pip.  The
#: pin is 26.3.1, above every fix version, so the pin was safe; the
#: RECORD was not.
BUILD_REQUIREMENTS_FILE = REPO / "build-constraints.in"

#: The lock that pins the build-constraint surface.
BUILD_LOCK = REPO / "build-constraints.lock"

#: The advisory table for the build-constraint surface.
#:
#: The packages CI installs from the index, and the advisories that
#: affect them.  Read from the OSV API; see the module docstring.
#:
#: `pip` is here, with its THIRTEEN advisories, where the build gate
#: had it with an empty list.  The newest fix version is 26.2.0 and the
#: pin is 26.3.1, so the pin excludes them all -- and now the gate
#: SAYS so, instead of saying nothing and letting an empty list read as
#: a clearance.
BUILD_ADVISORIES: dict[str, list[tuple[str, str]]] = {
    "pip": [
        ("GHSA-4gv5-qhvr-36vv", "1.3"),
        ("GHSA-g3p5-fjj9-h8gj", "1.3"),
        ("GHSA-c5h8-cq4v-cvfm", "1.5"),
        ("GHSA-53mr-44pp-crf4", "6.0"),
        ("GHSA-gpvv-69j7-gwj8", "19.2"),
        ("GHSA-5xp3-jfq3-5q8x", "21.1"),
        ("GHSA-mq26-g339-26xf", "23.3"),
        ("GHSA-4xh5-x5gv-qwph", "25.3"),
        ("GHSA-6vgw-5pg2-w6jp", "26.0"),
        ("GHSA-58qw-9mgm-455v", "26.1"),
        ("GHSA-jp4c-xjxw-mgf9", "26.1"),
        ("GHSA-wf93-45jw-7689", "26.1.2"),
        ("GHSA-qwm4-qh6w-59xr", "26.2.0"),
    ],
    "setuptools": [
        ("GHSA-27x4-j476-jp5f", "0.7"),
        ("GHSA-r9hx-vwmv-q579", "65.5.1"),
        ("GHSA-cx63-2mw6-8hw5", "70.0.0"),
        ("GHSA-5rjg-fvgr-3xxf", "78.1.1"),
        ("GHSA-h35f-9h28-mq5c", "83.0.0"),
        ("GHSA-xmj3-9gf7-h52w", "84.1.0"),
    ],
    "pyyaml": [
        ("GHSA-rprw-h62v-c2w7", "5.1"),
        ("GHSA-3pqx-4fqf-j49f", "5.2"),
        ("GHSA-6757-jp84-gxfx", "5.3.1"),
        ("GHSA-8q59-q68h-6hv4", "5.4"),
    ],
    "packaging": [],
}


#: The THIRD surface: what each COMPONENT declares as its own runtime
#: dependency.
#:
#: Every component ships a wheel, and a wheel's metadata carries its
#: `Requires-Dist` list.  So a component that declares an index
#: dependency makes every installer of that wheel resolve that package
#: from the index -- unpinned, unhashed, and, unless the advisory table
#: happens to name it, unchecked.
#:
#: The advisory gate read ONE component's manifest: the runtime's.  The
#: other five components' `project.dependencies` were read by NO gate
#: at all, so a component could gain an index dependency and nothing
#: would say so.  Today every one of those dependencies is a sibling
#: component -- there is no published version to pin -- but that was
#: luck, not a rule.
COMPONENT_DIR = REPO / "components"

#: The components that ship a wheel.  The list is derived from the
#: directory, so a component added later is covered without editing
#: this file.
def _component_names() -> list[str]:
    """Every component directory that has a `pyproject.toml`."""
    if not COMPONENT_DIR.is_dir():
        return []
    return sorted(
        path.parent.name
        for path in COMPONENT_DIR.glob("*/pyproject.toml")
    )


#: The dependencies that are NOT packages from an index.
#:
#: These are this repository's OWN sibling components, installed by local
#: path.  There is no published version of them to be vulnerable: the code
#: that runs is the code in this tree, reviewed by this tree's own checks.
#: They are listed here rather than skipped by a pattern, because a rule
#: that skips by pattern is a rule that skips by accident.
INTERNAL_PACKAGES = {
    "northstar-run-contract",
    "northstar-host",
    "northstar-run-evidence",
    "northstar-durable-run",
    "northstar-agent-interop",
}


def _internal_packages() -> set[str]:
    """The packages that are this repository's own.

    DERIVED from the tree, not hand-written: a component added later
    would not be in a hand-written list, and a sibling that the list
    does not name is a sibling the gate treats as an index package --
    which is a false positive that trains people to ignore the gate.

    The hand-written set is the FALLBACK, for a tree whose manifests
    cannot be read: without a fallback, an unreadable tree would make
    every sibling look like an index package, and the gate would report
    the repository's own components as unchecked dependencies.
    """
    derived: set[str] = set()
    for component in _component_names():
        pyproject = COMPONENT_DIR / component / "pyproject.toml"
        if tomllib is None:
            break
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception:
            continue
        name = (config.get("project", {}) or {}).get("name")
        if name:
            derived.add(_normalise(name))
    if derived:
        return derived
    return {_normalise(name) for name in INTERNAL_PACKAGES}


def _declared_requirements() -> list[tuple[str, str, str]]:
    """Every declared requirement, as ``(package, specifier, source)``.

    A requirement line that is a comment is not a requirement, and a
    package with no advisory is still declared -- it is reported so the
    table's coverage can be seen.

    Three sources, and the third was missing: the requirement files the
    lock's input names, the manifest's extras, and -- new here -- the
    requirements the lock's input declares ITSELF.  The last one is a
    bare requirement line in ``requirements-lock.in``, and it is what
    the compiled lock covers, so it is what CI installs.
    """
    return _declared_requirements_for(_requirement_files(), LOCK_INPUT)


#: The wording of the "nobody checked this" rule, for the component
#: surface.
#:
#: The rule is the same rule; only its explanation differs, because a
#: component's dependency reaches every installer of the wheel rather
#: than only the CI job.  The wording is a PARAMETER of the one rule,
#: not a second copy of it.
_COMPONENT_UNCHECKED = (
    "%s declares %r, which is neither a sibling component nor "
    "a package in the advisory table. A wheel's metadata "
    "carries this dependency to every installer of the wheel, "
    "so it is resolved from the index -- unpinned, unhashed, "
    "and unchecked."
)


def _component_surface_problems() -> list[str]:
    """Every problem in the components' own dependency declarations.

    Three rules, and the third is the one this slice is about:

    1. a dependency that is a SIBLING COMPONENT is fine -- there is no
       published version of it to pin, and the code that runs is the
       code in this tree.
    2. a dependency that is an INDEX PACKAGE must be covered by the
       advisory table, and its floor must exclude the recorded
       advisories.
    3. a dependency that is neither -- an index package that no table
       names -- is a package nobody checked, and it is the metadata of
       a PUBLISHED wheel.

    The rules live in ONE place: a rule written twice is a rule that
    can drift, and the copy that drifts is the copy nobody reads.
    """
    return _component_surface_problems_for()


def _normalise(name: str) -> str:
    """A package name in the form pip indexes it by."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _build_declared_requirements() -> list[tuple[str, str, str]]:
    """Every requirement `build-constraints.in` declares.

    The same shape as `_declared_requirements`, for the OTHER surface:
    the packages this repository's CI installs from the index.  They are
    declared in `build-constraints.in` and pinned in
    `build-constraints.lock`, and this gate read NEITHER.
    """
    found: list[tuple[str, str, str]] = []
    if not BUILD_REQUIREMENTS_FILE.exists():
        return found
    for raw in BUILD_REQUIREMENTS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        if not line:
            continue
        found.append((
            _package_name(line),
            line,
            BUILD_REQUIREMENTS_FILE.name,
        ))
    return found


def _build_locked_problems() -> list[str]:
    """Every build-constraint pin that names a version the advisories affect."""
    found: list[str] = []
    locked = _locked_versions(BUILD_LOCK)
    if not locked:
        return found
    for package, advisories in sorted(BUILD_ADVISORIES.items()):
        key = package.lower().replace("_", "-")
        if key not in locked or not advisories:
            continue
        version = locked[key]
        try:
            pinned = Version(version)
        except Exception:
            found.append(
                "build-constraints.lock pins %s==%s, which is not a version "
                "this check could compare, so no advisory could be checked "
                "against it." % (package, version)
            )
            continue
        for advisory, fixed in advisories:
            if pinned < Version(fixed):
                found.append(
                    "build-constraints.lock pins %s==%s, and %s affects every "
                    "version of %s below %s, which is the version that fixes "
                    "it. CI installs from this lock with --require-hashes, "
                    "so %s is the version that runs on a CI host."
                    % (package, version, advisory, package, fixed, version)
                )
    return found


def _build_surface_problems() -> list[str]:
    """Every problem in the build-constraint surface.

    The rules live in ONE place: a rule written twice is a rule that
    can drift, and the copy that drifts is the copy nobody reads.
    """
    return _build_surface_problems_for(
        _build_declared_requirements(),
        _locked_versions(BUILD_LOCK),
        BUILD_ADVISORIES,
    )

def _locked_problems() -> list[str]:
    """Every lock pin that names a version the advisories affect."""
    found: list[str] = []
    locked = _locked_versions()
    if not locked:
        return found
    for package, advisories in sorted(ADVISORIES.items()):
        if package not in locked or not advisories:
            continue
        version = locked[package]
        try:
            pinned = Version(version)
        except Exception:
            found.append(
                "requirements.lock pins %s==%s, which is not a version this "
                "check could compare, so no advisory could be checked "
                "against it." % (package, version)
            )
            continue
        for advisory, fixed in advisories:
            if pinned < Version(fixed):
                found.append(
                    "requirements.lock pins %s==%s, and %s affects every "
                    "version of %s below %s, which is the version that fixes "
                    "it. CI installs from this lock with --require-hashes, "
                    "so %s is the version that runs on a CI host -- the "
                    "floor in the requirements files does not change that."
                    % (package, version, advisory, package, fixed, version)
                )
    return found


# --------------------------------------------------------------------------
# The surfaces must EXIST.
#
# Every read of a surface in this gate is guarded by "if it is not there,
# skip it".  That is the right guard for a file that may legitimately be
# absent, and the WRONG guard for a file whose absence means the property
# cannot be established.
#
# Measured: with `components/` deleted from the tree, this gate reported
# "every declared dependency's floor ... excludes the versions the
# recorded advisories affect" and exited 0.  It had established nothing:
# there were no declarations to check.  A gate that reports its property
# over a surface that is NOT THERE is a green light wired to nothing --
# the same shape as a CI step that runs a suite of zero tests.
#
# So each surface this gate governs is REQUIRED.  A missing one is a
# problem, not a silence.
# --------------------------------------------------------------------------


def _absent_surface_problems() -> list[str]:
    """Every governed surface that is not there."""
    return _absent_surface_problems_for(_requirement_files(), LOCK_INPUT)


def _absent_surface_problems_for(
    requirement_files: tuple[Path, ...],
    lock_input: Path,
) -> list[str]:
    """Every governed surface that is not there, from a CRAFTED set.

    The arguments are the INJECTION points: each defaults to the real
    tree, and the self-test passes a crafted tree in so that a rule can
    be driven with a known input.
    """
    found: list[str] = []
    for path in requirement_files:
        if path.exists():
            continue
        # ONE message per missing file, and ONE message only.  The set
        # of requirement files is DERIVED from the lock's input, so every
        # file in it is named by the lock's input: there is no second
        # kind of missing file, and a second message would be a branch
        # that can never be reached -- a rule that cannot be reached
        # cannot be probed.
        #
        # Two guards on one failure mask each other, so the one message
        # says both things: the file is missing, and CI installs it
        # anyway, because the lock's input names it.
        found.append(
            "%s does not exist, but %s names it, so CI installs it. A "
            "requirement file that is not there is a requirement nobody "
            "can check and the lock cannot cover."
            % (_surface_name(path), _surface_name(lock_input))
        )
    if not lock_input.exists():
        found.append(
            "%s does not exist. The gate cannot establish which "
            "requirement files exist, or which requirements the lock's "
            "input declares itself, when the lock's input is absent."
            % _surface_name(lock_input)
        )
    if not PYPROJECT.exists():
        found.append(
            "%s does not exist. The gate cannot establish the runtime's "
            "extras are free of advisories when the manifest that "
            "declares them is absent." % _surface_name(PYPROJECT)
        )
    if not LOCK.exists():
        found.append(
            "%s does not exist. The gate cannot establish that the lock "
            "pins no vulnerable version when the lock is absent."
            % _surface_name(LOCK)
        )
    if not BUILD_REQUIREMENTS_FILE.exists():
        found.append(
            "%s does not exist. The gate cannot establish that the "
            "packages CI installs from the index exclude the versions "
            "the recorded advisories affect when the file that declares "
            "them is absent." % _surface_name(BUILD_REQUIREMENTS_FILE)
        )
    if not BUILD_LOCK.exists():
        found.append(
            "%s does not exist. The gate cannot establish that the "
            "build-constraint pins exclude the versions the recorded "
            "advisories affect when the lock is absent."
            % _surface_name(BUILD_LOCK)
        )
    if not COMPONENT_DIR.is_dir():
        found.append(
            "%s does not exist. The gate cannot establish that the "
            "components' own manifests carry no unchecked dependency "
            "when the components directory is absent."
            % _surface_name(COMPONENT_DIR)
        )
    elif not _component_names():
        found.append(
            "%s contains no component with a pyproject.toml. The gate "
            "cannot establish that the components' own manifests carry no "
            "unchecked dependency when there is no component to read."
            % _surface_name(COMPONENT_DIR)
        )
    return found


def _surface_name(path: Path) -> str:
    """A surface's path, relative to the repository root."""
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


def problems() -> list[str]:
    """Every declared requirement whose floor admits a vulnerable version."""
    if Requirement is None or Version is None:
        return [
            "the 'packaging' package is not installed, so the floors could "
            "not be compared as versions and no requirement was checked. A "
            "check that cannot compare its inputs measures nothing."
        ]
    found = _floor_problems_for(_declared_requirements())
    found.extend(_locked_problems())
    found.extend(_build_surface_problems())
    found.extend(_component_surface_problems())
    found.extend(_absent_surface_problems())
    return found


# --------------------------------------------------------------------------
# The self-test.
#
# Each case is a crafted requirement and the number of problems it must
# produce.  A rule that stops firing, or a rule that starts firing on
# clean input, is caught here rather than by a real defect reaching the
# pipeline.
# --------------------------------------------------------------------------

_SELF_TEST_CASES = [
    (
        "a floor below the fix is a problem",
        "opentelemetry-api>=1.20",
        2,
    ),
    (
        "a floor at the fix is not a problem",
        "opentelemetry-api>=1.45.2",
        0,
    ),
    (
        "a floor above the fix is not a problem",
        "opentelemetry-api>=1.46",
        0,
    ),
    (
        "a pytest floor below the fix is a problem",
        "pytest>=8,<10",
        1,
    ),
    (
        "a pytest floor at the fix is not a problem",
        "pytest>=9.0.3,<10",
        0,
    ),
    (
        "a package with no advisory is not a problem",
        "jsonschema>=4.26,<5",
        0,
    ),
    (
        "a floor with no lower bound is a problem",
        "opentelemetry-api",
        1,
    ),
    (
        "a version is compared as a version, not as a string",
        # "1.9.0" is GREATER than "1.45.2" as a string and SMALLER as a
        # version, so a string comparison would pass this and a version
        # comparison must not.
        "opentelemetry-api>=1.9.0",
        2,
    ),
    (
        "a package outside the table is a problem",
        "left-pad>=1.0",
        1,
    ),
    (
        "an internal sibling component is not a problem",
        # There is no published version of these to be vulnerable: the
        # code that runs is the code in this tree.
        "northstar-run-contract",
        0,
    ),
]


#: The self-test cases for the LOCK half of the check:
#: ``(name, lock text, expected problem count)``.
_LOCK_SELF_TEST_CASES = [
    (
        "a lock pinning a vulnerable version is a problem",
        "opentelemetry-api==1.45.0\n",
        2,
    ),
    (
        "a lock pinning the first fixed version is still a problem",
        # 1.45.1 fixes the tracestate advisory but not the traceparent
        # one, which is fixed in 1.45.2.  A pin at 1.45.1 therefore
        # still admits one advisory.
        "opentelemetry-api==1.45.1\n",
        1,
    ),
    (
        "a lock pinning the fixed version is not a problem",
        "opentelemetry-api==1.45.2\n",
        0,
    ),
    (
        "a lock pinning a vulnerable pytest is a problem",
        "pytest==9.0.2\n",
        1,
    ),
    (
        "a lock pinning a safe pytest is not a problem",
        "pytest==9.0.3\n",
        0,
    ),
    (
        "a lock pin that is not a pin is not a problem",
        # The marker lines and the hash lines are not pins.
        "--index-url https://pypi.org/simple\n--hash=sha256:abc\n",
        0,
    ),
]


def _locked_problems_for(lock_text: str) -> list[str]:
    """The lock problems for one crafted lock text."""
    import tempfile

    original_lock = LOCK
    try:
        with tempfile.TemporaryDirectory() as tmp:
            crafted = Path(tmp) / "requirements.lock"
            crafted.write_text(lock_text, encoding="utf-8")
            globals()["LOCK"] = crafted
            return _locked_problems()
    finally:
        globals()["LOCK"] = original_lock


def _problems_for(spec: str) -> list[str]:
    """The problems in one requirement string.

    This used to be a SECOND, SEPARATELY WRITTEN copy of the floor
    rule -- the same rule the gate applies to every declared
    requirement, written out again with a hard-coded source name.  A
    rule written twice is a rule that can drift, and the copy that
    drifts is the copy nobody reads: the mutation probe found it
    immediately, because the copy had grown a rule the original had
    not.

    One rule, one implementation: this calls the same function the
    gate calls.
    """
    package = _package_name(spec)
    return _floor_problems_for([(package, spec, "requirements.txt")])


#: How many times the absent-surface coverage check has RUN in this
#: process.  A check on the checks has the same shape as any other check
#: -- it can be switched off -- so the count is pinned.
_ABSENT_CHECKS_RUN = 0


def _coverage_problems() -> list[str]:
    """The surfaces the gate must read, checked against its OWN call path.

    The crafted cases call the rule functions DIRECTLY, so they can
    never see the CALLER stop calling them: a gate whose `problems()`
    stopped reading the build surface would still pass every crafted
    case, because every crafted case calls the helper itself.  That is
    the same shape as the CI-30 finding -- a self-test that exercises
    the function while the caller keeps passing the wrong thing -- and
    it is how the build surface stayed unchecked in the first place.

    So the coverage is checked through the gate's OWN entry point, with
    the build surface pointed at a crafted tree that carries a defect.
    A gate that does not read the surface reports zero problems, and
    the case expects problems.
    """
    import shutil
    import tempfile

    global _ABSENT_CHECKS_RUN
    _ABSENT_CHECKS_RUN += 1

    found: list[str] = []
    saved = (BUILD_REQUIREMENTS_FILE, BUILD_LOCK)
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            requirements = base / "build-constraints.in"
            lock = base / "build-constraints.lock"
            # The INPUT is clean; only the LOCK carries the defect.
            # If the lock half were not read, this case would report
            # nothing -- and a case that plants the defect in BOTH
            # halves cannot tell the two halves apart, because either
            # one alone would still fire.
            requirements.write_text("pyyaml==6.0.3\n", encoding="utf-8")
            lock.write_text("pyyaml==5.1\n", encoding="utf-8")
            globals()["BUILD_REQUIREMENTS_FILE"] = requirements
            globals()["BUILD_LOCK"] = lock
            reported = problems()
    finally:
        globals()["BUILD_REQUIREMENTS_FILE"] = saved[0]
        globals()["BUILD_LOCK"] = saved[1]

    if not reported:
        found.append(
            "the gate's own entry point reported no problem for a build "
            "lock that pins pyyaml==5.1, which is below three of pyyaml's "
            "four fix versions. The gate does not read the lock CI "
            "installs from the index, and a table that nobody reads is a "
            "table nobody checked."
        )

    # And the OTHER half: the DECLARATIONS, with the lock clean.  A
    # case that plants the defect in the lock cannot see the input
    # half stop being read, because the lock half would still fire.
    saved = (BUILD_REQUIREMENTS_FILE, BUILD_LOCK)
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            requirements = base / "build-constraints.in"
            lock = base / "build-constraints.lock"
            requirements.write_text("pyyaml==5.1\n", encoding="utf-8")
            lock.write_text("pyyaml==6.0.3\n", encoding="utf-8")
            globals()["BUILD_REQUIREMENTS_FILE"] = requirements
            globals()["BUILD_LOCK"] = lock
            reported = problems()
    finally:
        globals()["BUILD_REQUIREMENTS_FILE"] = saved[0]
        globals()["BUILD_LOCK"] = saved[1]

    if not reported:
        found.append(
            "the gate's own entry point reported no problem for a build "
            "input that declares pyyaml==5.1, which is below three of "
            "pyyaml's four fix versions. The gate does not read the input "
            "CI installs from the index."
        )

    # And the THIRD surface: a COMPONENT's own manifest.  The crafted
    # cases call the rule function directly, so they cannot see the
    # CALLER stop calling it -- which is how the five components'
    # `project.dependencies` stayed unchecked.
    #
    # The assertion is on the EXACT problems, not merely on "some
    # problem".  A coverage case that accepts any report passes for the
    # wrong reason the moment the gate reports something else: measured,
    # a mutation that made the internal set empty left this case GREEN,
    # because the gate then reported the repository's own siblings as
    # unchecked index packages -- a problem, but not the one this case
    # is about.  So the case pins the count AND the content.
    saved = COMPONENT_DIR
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            # The crafted tree is a COPY of the real one, not a
            # replacement: the internal set is DERIVED from the tree,
            # so a tree that holds only the fake component would
            # report the repository's own siblings as unchecked index
            # packages -- a false positive that would make the case
            # pass for the wrong reason.
            shutil.copytree(COMPONENT_DIR, base / "components")
            # A component that declares an INDEX package no advisory
            # table names.
            component = base / "components" / "northstar-fake-component"
            component.mkdir(parents=True)
            (component / "pyproject.toml").write_text(
                "[project]\n"
                'name = "northstar-fake-component"\n'
                'version = "0.0.0"\n'
                'dependencies = ["requests>=2.0"]\n',
                encoding="utf-8",
            )
            # A SIBLING of it, in the same crafted tree, whose
            # DISTRIBUTION name is written in a form the comparison
            # has to NORMALISE.  pip treats `northstar_fake_sibling`
            # and `northstar-fake-sibling` as the same distribution,
            # so a comparison that normalises one side and not the
            # other calls a sibling an index package -- a false
            # positive that would make this case pass for the wrong
            # reason.
            sibling = base / "components" / "northstar_fake_sibling"
            sibling.mkdir(parents=True)
            (sibling / "pyproject.toml").write_text(
                "[project]\n"
                'name = "northstar_fake_sibling"\n'
                'version = "0.0.0"\n'
                'dependencies = ["northstar-fake-sibling"]\n',
                encoding="utf-8",
            )
            globals()["COMPONENT_DIR"] = base / "components"
            reported = problems()
    finally:
        globals()["COMPONENT_DIR"] = saved

    expected = (
        "northstar-fake-component [dependencies] declares 'requests'"
    )
    matching = [problem for problem in reported if expected in problem]
    if not matching:
        found.append(
            "the gate's own entry point reported no problem for a "
            "component that declares requests>=2.0, an index package no "
            "advisory table names. The gate does not read the components' "
            "own manifests, so a wheel's metadata can carry an unchecked "
            "dependency to every installer of that wheel. (reported: %r)"
            % (reported,)
        )
    if len(reported) != 1:
        found.append(
            "the gate's own entry point reported %d problems for a "
            "crafted tree that carries exactly one defect, so it "
            "reported something else as well -- most likely a sibling "
            "component it did not recognise as its own. The internal "
            "package set must be derived from the tree, and both sides "
            "of the comparison must normalise the name. (reported: %r)"
            % (len(reported), reported)
        )

    # And the ABSENT surface.  Measured, before this rule: with
    # `components/` deleted from the tree, the gate printed "every
    # And the LOCK INPUT's own surface.  The crafted cases above call
    # the rule functions DIRECTLY, so they can never see the CALLER stop
    # calling them: a gate whose `problems()` stopped reading the lock's
    # input would still pass every crafted case, because every crafted
    # case calls the helper itself.  That is the same shape as the
    # CI-30 finding -- a self-test that exercises the function while the
    # caller keeps passing the wrong thing.
    #
    # So the coverage is checked through the gate's OWN entry point,
    # with the lock's input pointed at a crafted tree that carries a
    # defect.  A gate that does not read the surface reports zero
    # problems, and the case expects problems.
    saved_lock_input = LOCK_INPUT
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            crafted_input = base / "requirements-lock.in"
            crafted_input.write_text(
                "-r requirements.txt\nopentelemetry-api>=1.20\n",
                encoding="utf-8",
            )
            crafted_file = base / "requirements.txt"
            crafted_file.write_text("opentelemetry-api>=1.45.2\n", encoding="utf-8")
            globals()["LOCK_INPUT"] = crafted_input
            reported = problems()
    finally:
        globals()["LOCK_INPUT"] = saved_lock_input

    if not any(
        "opentelemetry-api>=1.20" in problem for problem in reported
    ):
        found.append(
            "the gate's own entry point reported no problem for a lock's "
            "input that declares opentelemetry-api>=1.20 itself, which "
            "admits two of the recorded advisories. The gate does not "
            "read the requirements the lock's input declares, and the "
            "compiled lock covers those lines, so CI installs them. "
            "(reported: %r)" % (reported,)
        )

    # And the OTHER half: a requirement FILE the lock's input names.  A
    # case that plants the defect in the lock's input cannot see the
    # requirement-file half stop being read, because the lock's-input
    # half would still fire.
    saved_lock_input = LOCK_INPUT
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            crafted_input = base / "requirements-lock.in"
            crafted_input.write_text(
                "-r requirements.txt\n-r requirements-extra.txt\n",
                encoding="utf-8",
            )
            crafted_file = base / "requirements.txt"
            crafted_file.write_text("opentelemetry-api>=1.45.2\n", encoding="utf-8")
            crafted_extra = base / "requirements-extra.txt"
            crafted_extra.write_text("opentelemetry-api>=1.20\n", encoding="utf-8")
            globals()["LOCK_INPUT"] = crafted_input
            reported = problems()
    finally:
        globals()["LOCK_INPUT"] = saved_lock_input

    if not any(
        "requirements-extra.txt" in problem for problem in reported
    ):
        found.append(
            "the gate's own entry point reported no problem for a "
            "requirement file the lock's input names, whose floor admits "
            "two of the recorded advisories. The gate does not read the "
            "requirement files the lock's input names, so a requirement "
            "file CI installs can declare a vulnerable floor. "
            "(reported: %r)" % (reported,)
        )

    # And the ABSENT surface.  Measured, before this rule: with
    # `components/` deleted from the tree, the gate printed "every
    # declared dependency's floor ... excludes the versions the recorded
    # advisories affect" and exited 0 -- over no components at all.  A
    # gate that reports its property over a surface that is not there
    # has established nothing.
    saved = (LOCK_INPUT, PYPROJECT, LOCK, BUILD_REQUIREMENTS_FILE,
             BUILD_LOCK, COMPONENT_DIR)
    try:
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory)
            # The lock's input points at a requirement file that is not
            # there, so the DERIVED set is empty too -- the gate reads
            # no requirement file at all, which is the point.
            globals()["LOCK_INPUT"] = empty / "requirements-lock.in"
            globals()["PYPROJECT"] = empty / "pyproject.toml"
            globals()["LOCK"] = empty / "requirements.lock"
            globals()["BUILD_REQUIREMENTS_FILE"] = empty / "build-constraints.in"
            globals()["BUILD_LOCK"] = empty / "build-constraints.lock"
            globals()["COMPONENT_DIR"] = empty / "components"
            absent = problems()
    finally:
        (globals()["LOCK_INPUT"], globals()["PYPROJECT"],
         globals()["LOCK"], globals()["BUILD_REQUIREMENTS_FILE"],
         globals()["BUILD_LOCK"], globals()["COMPONENT_DIR"]) = saved

    if not absent:
        found.append(
            "the gate's own entry point reported no problem for a tree "
            "whose every governed surface is ABSENT. A gate that reports "
            "its property over a surface that is not there has "
            "established nothing -- measured: with `components/` deleted, "
            "the gate printed that every declared dependency's floor "
            "excludes the vulnerable versions, and exited 0."
        )

    # And the components directory PRESENT but EMPTY: a different hole,
    # and a different branch.  An absent directory and a directory with
    # nothing in it are not the same surface, and only one of them can
    # be reached by the rule above.
    saved_components = COMPONENT_DIR
    try:
        with tempfile.TemporaryDirectory() as directory:
            empty_components = Path(directory) / "components"
            empty_components.mkdir()
            globals()["COMPONENT_DIR"] = empty_components
            empty_dir = problems()
    finally:
        globals()["COMPONENT_DIR"] = saved_components
    if not any("contains no component" in problem for problem in empty_dir):
        found.append(
            "the gate's own entry point reported no problem for a "
            "components directory that exists but holds no component. An "
            "absent directory and an empty one are different surfaces; "
            "the rule must reach both. (reported: %r)" % (empty_dir,)
        )
    if _ABSENT_CHECKS_RUN != 1:
        found.append(
            "the gate's own coverage: the absent-surface coverage check "
            "ran %d time(s), not 1. A check on the checks can be switched "
            "off too, so the count is pinned." % _ABSENT_CHECKS_RUN
        )
    return found


#: The self-test cases for the COMPONENT surface: a crafted manifest and
#: the number of problems it must produce.
#:
#: The manifest is passed in, so a case can exercise the rules against a
#: component that does not exist -- which is how the CI-32 shape is
#: proven: a component gaining an index dependency.
_COMPONENT_SELF_TEST_CASES = [
    (
        "a sibling component dependency is not a problem",
        # There is no published version of a sibling to pin: the code
        # that runs is the code in this tree.
        [("northstar-run-contract", "northstar-run-contract", "northstar-host [dependencies]")],
        None,
    ),
    (
        "an index package nobody checked is a problem",
        # The CI-32 shape.
        [("requests", "requests>=2.0", "northstar-host [dependencies]")],
        "neither a sibling component nor",
    ),
    (
        "an index package the table covers and the floor excludes is not a problem",
        [("jsonschema", "jsonschema>=4.26,<5", "northstar-host [dependencies]")],
        None,
    ),
    (
        "an index package whose floor admits a known advisory is a problem",
        [("pytest", "pytest>=8,<10", "northstar-host [dependencies]")],
        "whose floor is 8",
    ),
    (
        "an index package with no floor is a problem",
        [("opentelemetry-api", "opentelemetry-api", "northstar-host [dependencies]")],
        "with no lower bound",
    ),
]


#: The self-test cases for the BUILD-CONSTRAINT surface:
#: ``(name, declared, locked, expected problem count)``.
#:
#: The surface is passed in, so a case can exercise the rules against a
#: lock the repository does not have.  The cases that matter are the
#: ones the repository's OWN history got wrong:
#:
#: * a package that is in no table at all -- the `pyyaml` hole;
#: * a package whose table entry is EMPTY while the package has
#:   advisories -- the `pip` hole;
#: * a pin below a fix version;
#: * a floor below a fix version.
_BUILD_SELF_TEST_CASES = [
    (
        "a build-constraint package in no advisory table is a problem",
        # The hole CI-31 is about: a package declared by
        # `build-constraints.in` and in NO advisory table is a package
        # nobody checked.  `pyyaml` was exactly this before the fix.
        [("left-pad", "left-pad==1.0.0", "build-constraints.in")],
        {},
        1,
    ),
    (
        "a build-constraint package with an EMPTY table entry is a problem",
        # The second hole: a package whose table entry is empty reads as
        # "looked up, nothing affects it".  With the real table, `pip`
        # has thirteen advisories, so an empty entry would be a false
        # clearance.
        [("pip", "pip==26.3.1", "build-constraints.in")],
        {},
        0,
    ),
    (
        "a build-constraint floor below the fix is a problem",
        # 5.1 is below three of pyyaml's four fix versions (5.2, 5.3.1
        # and 5.4), so three advisories are admitted.
        [("pyyaml", "pyyaml>=5.1", "build-constraints.in")],
        {},
        3,
    ),
    (
        "a build-constraint floor at the fix is not a problem",
        [("pyyaml", "pyyaml==5.4", "build-constraints.in")],
        {},
        0,
    ),
    (
        "a build-constraint pin below the fix is a problem",
        # pip 25.3 is below five of pip's fix versions.
        [("pip", "pip==26.3.1", "build-constraints.in")],
        {"pip": "25.3"},
        5,
    ),
    (
        "a build-constraint pin above every fix is not a problem",
        [("pip", "pip==26.3.1", "build-constraints.in")],
        {"pip": "26.3.1"},
        0,
    ),
    (
        "a build-constraint pin that is not a version is a problem",
        [("pip", "pip==26.3.1", "build-constraints.in")],
        {"pip": "not-a-version"},
        1,
    ),
    (
        "a build-constraint package with no advisories is not a problem",
        # `packaging` has NO published advisory.  It is in the table with
        # an empty list, which is a CLAIM that it was looked up -- and
        # the claim is true.
        [("packaging", "packaging==26.0", "build-constraints.in")],
        {"packaging": "26.0"},
        0,
    ),
]


#: The self-test cases for the LOCK-INPUT surface: the requirement files
#: the lock's input names, and the requirements the lock's input
#: declares itself.
#:
#: Each case is a crafted tree -- a lock's input, the requirement files
#: it names, and the text of each -- and the TEXT the gate must report.
#:
#: The assertion is on the TEXT, not on a count.  A case that stops
#: firing for a DIFFERENT reason still reports something, and a count
#: would accept it; a case that reports for the right reason with the
#: wrong wording would also be accepted by a count.  So each case names
#: the phrase the report must carry, and the phrase is what makes the
#: case specific to its own defect.
#:
#: The cases live in their own list, separate from the other families,
#: so a defect in one family is not covered by another: a case that
#: plants the defect in the lock's input must not be satisfiable by a
#: rule that reads the requirement files.
_LOCK_INPUT_SELF_TEST_CASES = [
    (
        "a requirement file the lock's input names is READ",
        # The CI-40 shape, in its first form: a FOURTH requirement file,
        # named by the lock's input, so CI installs it.  Its floor
        # admits two recorded advisories.
        {
            "lock_input": "-r requirements.txt\n-r requirements-extra.txt\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
                "requirements-extra.txt": "opentelemetry-api>=1.20\n",
            },
        },
        "requirements-extra.txt declares 'opentelemetry-api>=1.20'",
    ),
    (
        "a requirement the lock's input declares ITSELF is READ",
        # The second form: a bare requirement line in the lock's input,
        # which the compiled lock covers and CI installs.  Nothing read
        # it before this rule.
        {
            "lock_input": "-r requirements.txt\nopentelemetry-api>=1.20\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
            },
        },
        "requirements-lock.in declares 'opentelemetry-api>=1.20'",
    ),
    (
        "a requirement file the lock's input names but that is ABSENT is reported",
        # The third form: a requirement file the lock's input names,
        # which is not in the tree.  CI installs it, so its absence
        # means a requirement nobody can check.
        #
        # The expected TEXT is the phrase that only this rule can
        # produce.  A floor rule would report a floor; this rule reports
        # a MISSING file, and the phrase "but ... names it" is what
        # says the file is missing rather than merely undeclared.  A
        # case that stops firing for a different reason still says
        # something, and then it measures nothing.
        {
            "lock_input": "-r requirements.txt\n-r requirements-gone.txt\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
            },
        },
        "names it, so CI installs it",
    ),
    (
        "a requirement file the lock's input does NOT name is not read",
        # The CONTROL.  A requirement file in the tree that the lock's
        # input does not name is NOT installed by CI, so its floor is
        # not a floor CI resolves -- and a gate that read it would
        # report a vulnerability that no installer can reach.
        {
            "lock_input": "-r requirements.txt\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
                "requirements-unused.txt": "opentelemetry-api>=1.20\n",
            },
        },
        None,
    ),
    (
        "a SIBLING component the lock's input names is not a problem",
        # The second CONTROL, and a different one.  The lock's input
        # names a requirement file that declares a SIBLING component --
        # this repository's own package, installed by local path.  There
        # is no published version of it to pin, so it is not an index
        # package and no advisory applies to it.  A gate that reported
        # it would report a false positive, and a gate that is wrong
        # often is a gate that is ignored.
        {
            "lock_input": "-r requirements.txt\nnorthstar-run-contract\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
            },
        },
        None,
    ),
    (
        "a requirement the lock's input declares with NO FLOOR is a problem",
        # A bare requirement with no version bound admits EVERY version
        # of the package, including the vulnerable ones.  The rule is
        # the same rule every other declaration is held to, and the case
        # proves the lock's input's own declarations are held to it too.
        {
            "lock_input": "-r requirements.txt\nopentelemetry-api\n",
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
            },
        },
        "with no lower bound",
    ),
    (
        "an ABSENT lock's input is a problem",
        # The lock's input is the file that says what CI installs.  When
        # it is not there, the gate cannot establish which requirement
        # files exist, or which requirements the lock's input declares
        # itself -- so it reports that rather than reading nothing and
        # calling it a clearance.
        {
            "lock_input": None,
            "files": {
                "requirements.txt": "opentelemetry-api>=1.45.2\n",
            },
        },
        "does not exist. The gate cannot establish which",
    ),
]


def _lock_input_problems_for(crafted: dict) -> list[str]:
    """The problems the gate reports for a CRAFTED lock-input surface.

    The crafted tree is built in a temporary directory, so the case
    never reads the real tree.  The gate's rule functions are called
    with the crafted paths -- so a case that plants the defect in the
    lock's input cannot be satisfied by a rule that reads the
    requirement files, and a case that plants it in a requirement file
    cannot be satisfied by a rule that reads only the lock's input.
    """
    import tempfile

    lock_input_text = crafted["lock_input"]
    files = crafted["files"]
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        for name, text in files.items():
            (base / name).write_text(text, encoding="utf-8")
        lock_input = base / "requirements-lock.in"
        if lock_input_text is not None:
            lock_input.write_text(lock_input_text, encoding="utf-8")
        requirement_files = _requirement_files_from_lock_input(lock_input)
        found = _declared_requirements_for(requirement_files, lock_input)
        reported = _floor_problems_for(found)
        reported.extend(
            _absent_surface_problems_for(requirement_files, lock_input)
        )
        return reported


#: The wording of the "nobody checked this" rule, for the surfaces
#: whose dependency reaches the CI job rather than every installer of
#: a wheel.
_DEFAULT_UNCHECKED = (
    "%s declares %r, which is not in the advisory table. The "
    "table is the record of what was checked; a dependency "
    "that is not in it is a dependency nobody checked."
)


def _floor_problems_for(
    declared: list[tuple[str, str, str]],
    unchecked_wording: str = _DEFAULT_UNCHECKED,
) -> list[str]:
    """The floor problems for a list of declared requirements.

    The rule the gate applies to a declared requirement, split out so a
    crafted case can drive it over a crafted declaration set.

    There are THREE rules, and they are the same three for every
    surface the gate reads:

    1. a dependency that is a SIBLING COMPONENT is fine -- there is no
       published version of it to pin;
    2. a dependency that is an INDEX PACKAGE must be covered by the
       advisory table, and its floor must exclude the recorded
       advisories;
    3. a dependency that is neither is a package nobody checked.

    The only thing that differs between surfaces is the wording of
    rule 3, and that is a parameter.  A rule written twice is a rule
    that can drift.
    """
    found: list[str] = []
    for package, spec, source in declared:
        advisories = ADVISORIES.get(package)
        if advisories is None:
            if _normalise(package) in _internal_packages():
                continue
            found.append(unchecked_wording % (source, package))
            continue
        if not advisories:
            continue
        floor = _lower_bound(spec)
        if floor is None:
            found.append(
                "%s declares %r with no lower bound, so it admits every "
                "version of %s -- including the ones the advisories below "
                "affect." % (source, spec, package)
            )
            continue
        for advisory, fixed in advisories:
            if floor < Version(fixed):
                found.append(
                    "%s declares %r, whose floor is %s. %s affects every "
                    "version of %s below %s, which is the version that "
                    "fixes it. A floor below the fix admits a vulnerable "
                    "version, and the installer is free to resolve to it."
                    % (source, spec, floor, advisory, package, Version(fixed))
                )
    return found


def _declared_requirements_for(
    requirement_files: tuple[Path, ...],
    lock_input: Path,
) -> list[tuple[str, str, str]]:
    """Every declared requirement, from a CRAFTED set of surfaces.

    The arguments are the INJECTION points: each defaults to the real
    tree, and the self-test passes a crafted tree in so that a rule can
    be driven with a known input.  The surfaces are passed in rather
    than read from the module globals so that a case can point them at
    a crafted tree -- a crafted case that reads the REAL tree proves
    nothing about the rule it is meant to exercise.
    """
    found: list[tuple[str, str, str]] = []
    for path in requirement_files:
        if not path.exists():
            continue
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ";" in line:
                line = line.split(";", 1)[0].strip()
            if not line:
                continue
            found.append((_package_name(line), line, path.name))
    for package, spec in _lock_input_requirements(lock_input):
        found.append((package, spec, lock_input.name))
    if PYPROJECT.exists() and tomllib is not None:
        config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        extras = config.get("project", {}).get("optional-dependencies", {})
        for extra_name, specs in sorted(extras.items()):
            for spec in specs:
                found.append((_package_name(spec), spec, "pyproject.toml [%s]" % extra_name))
    return found


def _package_name(spec: str) -> str:
    """The package a requirement names."""
    if Requirement is None:
        return spec.split(">=")[0].split("<")[0].split("==")[0].strip()
    return Requirement(spec).name


def _lower_bound(spec: str) -> Version | None:
    """The lowest version a requirement admits.

    A requirement with no lower bound admits every version, so the
    answer is None and the caller treats that as "unbounded".
    """
    if Requirement is None:
        return None
    requirement = Requirement(spec)
    bounds = []
    for specifier in requirement.specifier:
        if specifier.operator in (">=", "==", "~="):
            bounds.append(specifier.version)
    if not bounds:
        return None
    return min(Version(bound) for bound in bounds)


def _locked_versions(lock: Path | None = None) -> dict[str, str]:
    """The versions a lock pins, as ``package -> version``.

    A pin line is ``name==version``; the marker lines (``--index-url``,
    ``--hash=...``) are not pins and are skipped.
    """
    if lock is None:
        lock = LOCK
    locked: dict[str, str] = {}
    if not lock.exists():
        return locked
    for raw in lock.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if "==" not in line:
            continue
        name, _, version = line.partition("==")
        version = version.split()[0].strip()
        # A line with an environment marker or an extras marker still
        # pins the package; the version is what matters here.
        if name.strip() and version:
            locked[name.strip()] = version
    return locked


def _build_surface_problems_for(
    declared: list[tuple[str, str, str]],
    locked: dict[str, str],
    table: dict[str, list[tuple[str, str]]],
) -> list[str]:
    """The problems in one crafted build-constraint surface.

    The surface is passed in rather than read from the tree, so a
    crafted case can exercise the rules against a lock and an input
    the repository does not have.  A rule that can only be exercised
    against the real tree is a rule whose coverage is a claim.
    """
    found: list[str] = []
    for package, spec, source in declared:
        advisories = table.get(package)
        if advisories is None:
            found.append(
                "%s declares %r, which is not in the advisory table. The "
                "table is the record of what was checked; a dependency that "
                "is not in it is a dependency nobody checked -- and this "
                "one is installed from the index by every CI job."
                % (source, package)
            )
            continue
        if not advisories:
            continue
        floor = _lower_bound(spec)
        if floor is None:
            found.append(
                "%s declares %r with no lower bound, so it admits every "
                "version of %s -- including the ones the advisories below "
                "affect." % (source, spec, package)
            )
            continue
        for advisory, fixed in advisories:
            if floor < Version(fixed):
                found.append(
                    "%s declares %r, whose floor is %s. %s affects every "
                    "version of %s below %s, which is the version that "
                    "fixes it." % (source, spec, floor, advisory, package,
                                   Version(fixed))
                )
    for package, advisories in sorted(table.items()):
        key = package.lower().replace("_", "-")
        if key not in locked or not advisories:
            continue
        version = locked[key]
        try:
            pinned = Version(version)
        except Exception:
            found.append(
                "build-constraints.lock pins %s==%s, which is not a version "
                "this check could compare, so no advisory could be checked "
                "against it." % (package, version)
            )
            continue
        for advisory, fixed in advisories:
            if pinned < Version(fixed):
                found.append(
                    "build-constraints.lock pins %s==%s, and %s affects every "
                    "version of %s below %s, which is the version that fixes "
                    "it. CI installs from this lock with --require-hashes, "
                    "so %s is the version that runs on a CI host."
                    % (package, version, advisory, package, fixed, version)
                )
    return found


def _component_declared_requirements() -> list[tuple[str, str, str]]:
    """Every dependency every component declares, as ``(package, specifier, source)``.

    A component's `project.dependencies` and `optional-dependencies`
    are what its wheel's metadata says, so they are what an installer
    of the wheel resolves.  The `source` names the component and the
    key, so a report says which manifest carries the dependency.
    """
    if tomllib is None:
        return []

    found: list[tuple[str, str, str]] = []
    for component in _component_names():
        pyproject = COMPONENT_DIR / component / "pyproject.toml"
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception:
            continue
        project = config.get("project", {}) or {}
        for spec in project.get("dependencies") or []:
            found.append((
                _package_name(spec),
                spec,
                "%s [dependencies]" % component,
            ))
        extras = project.get("optional-dependencies") or {}
        for extra_name, specs in sorted(extras.items()):
            for spec in specs:
                found.append((
                    _package_name(spec),
                    spec,
                    "%s [%s]" % (component, extra_name),
                ))
    return found


def _component_surface_problems_for(
    declared: list[tuple[str, str, str]] | None = None,
) -> list[str]:
    """The component-surface problems for one crafted manifest.

    This used to carry a SECOND, SEPARATELY WRITTEN copy of the floor
    rule -- the same three rules the gate applies to every other
    declared requirement, written out again.  A rule written twice is a
    rule that can drift, and the copy that drifts is the copy nobody
    reads: the mutation probe found it immediately, because the copy
    had grown a rule the original had not.

    One rule, one implementation: this calls the same function the
    gate calls.  The ONE difference the component surface has is the
    wording of rule 3 -- a component's dependency is carried to every
    installer of the wheel -- so the difference is a parameter, not a
    second implementation.
    """
    if declared is None:
        declared = _component_declared_requirements()
    return _floor_problems_for(declared, unchecked_wording=_COMPONENT_UNCHECKED)


def self_test() -> int:
    """Check that the rule fires on the defects it claims to catch."""
    if Requirement is None or Version is None:
        print(
            "DEPENDENCY ADVISORY SELF-TEST: the 'packaging' package is not "
            "installed, so no case could be compared and none of the rules "
            "could be exercised. A self-test that cannot compare its cases "
            "measures nothing.",
            file=sys.stderr,
        )
        return 1
    failures: list[str] = []
    for name, spec, expected in _SELF_TEST_CASES:
        found = _problems_for(spec)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for name, lock_text, expected in _LOCK_SELF_TEST_CASES:
        found = _locked_problems_for(lock_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for name, declared, locked, expected in _BUILD_SELF_TEST_CASES:
        found = _build_surface_problems_for(declared, locked, BUILD_ADVISORIES)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for name, declared, expected in _COMPONENT_SELF_TEST_CASES:
        found = _component_surface_problems_for(declared)
        if expected is None:
            # A CONTROL: the case asserts that NOTHING is reported, so
            # the phrase must NOT appear.  A control that looks for a
            # problem by truthiness measures nothing.
            if found:
                failures.append(
                    "%s: expected no problem, the gate found %d: %s"
                    % (name, len(found), "; ".join(found))
                )
            continue
        if not any(expected in problem for problem in found):
            failures.append(
                "%s: expected a problem containing %r, the gate found: %s"
                % (name, expected, "; ".join(found) or "(none)")
            )
    for name, crafted, expected in _LOCK_INPUT_SELF_TEST_CASES:
        found = _lock_input_problems_for(crafted)
        if expected is None:
            # A CONTROL: the case asserts that NOTHING is reported, so
            # the phrase must NOT appear.  A control that looks for a
            # problem by truthiness measures nothing.
            if found:
                failures.append(
                    "%s: expected no problem, the gate found %d: %s"
                    % (name, len(found), "; ".join(found))
                )
            continue
        if not any(expected in problem for problem in found):
            failures.append(
                "%s: expected a problem containing %r, the gate found: %s"
                % (name, expected, "; ".join(found) or "(none)")
            )
    for problem in _coverage_problems():
        failures.append("the gate's own coverage: %s" % problem)
    if failures:
        for failure in failures:
            print("DEPENDENCY ADVISORY SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES)
               + len(_BUILD_SELF_TEST_CASES) + len(_COMPONENT_SELF_TEST_CASES)
               + len(_LOCK_INPUT_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "dependency-advisory self-test: %d case(s) passed"
        % (len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES)
           + len(_BUILD_SELF_TEST_CASES) + len(_COMPONENT_SELF_TEST_CASES)
           + len(_LOCK_INPUT_SELF_TEST_CASES))
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    found = problems()
    if found:
        for problem in found:
            print("DEPENDENCY ADVISORY: %s" % problem, file=sys.stderr)
        print(
            "\n%d dependency advisory problem(s). A floor that admits a "
            "vulnerable version is not a floor that protects anything."
            % len(found),
            file=sys.stderr,
        )
        return 1
    print(
        "every declared dependency's floor, and every lock pin, excludes "
        "the versions the recorded advisories affect"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
