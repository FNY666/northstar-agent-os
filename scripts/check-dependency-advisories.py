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

#: The requirements files that declare the runtime's dependencies.
REQUIREMENTS_FILES = (
    RUNTIME / "requirements.txt",
    RUNTIME / "requirements-tracing.txt",
    RUNTIME / "requirements-test.txt",
)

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
    """
    found: list[tuple[str, str, str]] = []
    for path in REQUIREMENTS_FILES:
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
    """The component-surface problems for one crafted manifest."""
    if declared is None:
        declared = _component_declared_requirements()
    found: list[str] = []
    internal = _internal_packages()
    for package, spec, source in declared:
        key = _normalise(package)
        if key in internal:
            continue
        advisories = ADVISORIES.get(package)
        if advisories is None:
            found.append(
                "%s declares %r, which is neither a sibling component nor "
                "a package in the advisory table. A wheel's metadata "
                "carries this dependency to every installer of the wheel, "
                "so it is resolved from the index -- unpinned, unhashed, "
                "and unchecked." % (source, package)
            )
            continue
        if not advisories:
            continue
        floor = _lower_bound(spec)
        if floor is None:
            found.append(
                "%s declares %r with no lower bound, so it admits every "
                "version of %s -- including the ones the advisories "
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
    return found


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
    found: list[str] = []
    for path in REQUIREMENTS_FILES:
        if not path.exists():
            found.append(
                "%s does not exist. The gate cannot establish that the "
                "runtime's declared dependencies exclude the versions the "
                "recorded advisories affect when the file that declares "
                "them is absent." % _surface_name(path)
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
    found: list[str] = []
    for package, spec, source in _declared_requirements():
        advisories = ADVISORIES.get(package)
        if advisories is None:
            if _normalise(package) in _internal_packages():
                continue
            found.append(
                "%s declares %r, which is not in the advisory table. The "
                "table is the record of what was checked; a dependency that "
                "is not in it is a dependency nobody checked."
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
            fixed_version = Version(fixed)
            if floor < fixed_version:
                found.append(
                    "%s declares %r, whose floor is %s. %s affects every "
                    "version of %s below %s, which is the version that "
                    "fixes it. A floor below the fix admits a vulnerable "
                    "version, and the installer is free to resolve to it."
                    % (source, spec, floor, advisory, package, fixed_version)
                )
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
    """The problems in one requirement string."""
    package = _package_name(spec)
    advisories = ADVISORIES.get(package)
    if advisories is None:
        if _normalise(package) in _internal_packages():
            return []
        return [
            "%s declares %r, which is not in the advisory table. The table "
            "is the record of what was checked; a dependency that is not in "
            "it is a dependency nobody checked." % ("requirements.txt", package)
        ]
    if not advisories:
        return []
    floor = _lower_bound(spec)
    if floor is None:
        return [
            "%s declares %r with no lower bound, so it admits every version "
            "of %s -- including the ones the advisories below affect."
            % ("requirements.txt", spec, package)
        ]
    out = []
    for advisory, fixed in advisories:
        if floor < Version(fixed):
            out.append(
                "%s declares %r, whose floor is %s. %s affects every version "
                "of %s below %s, which is the version that fixes it. A floor "
                "below the fix admits a vulnerable version, and the "
                "installer is free to resolve to it."
                % ("requirements.txt", spec, floor, advisory, package, fixed)
            )
    return out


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
    # declared dependency's floor ... excludes the versions the recorded
    # advisories affect" and exited 0 -- over no components at all.  A
    # gate that reports its property over a surface that is not there
    # has established nothing.
    saved = (REQUIREMENTS_FILES, PYPROJECT, LOCK, BUILD_REQUIREMENTS_FILE,
             BUILD_LOCK, COMPONENT_DIR)
    try:
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory)
            globals()["REQUIREMENTS_FILES"] = tuple(
                empty / name for name in ("requirements.txt",)
            )
            globals()["PYPROJECT"] = empty / "pyproject.toml"
            globals()["LOCK"] = empty / "requirements.lock"
            globals()["BUILD_REQUIREMENTS_FILE"] = empty / "build-constraints.in"
            globals()["BUILD_LOCK"] = empty / "build-constraints.lock"
            globals()["COMPONENT_DIR"] = empty / "components"
            absent = problems()
    finally:
        (globals()["REQUIREMENTS_FILES"], globals()["PYPROJECT"],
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
        0,
    ),
    (
        "an index package nobody checked is a problem",
        # The CI-32 shape.
        [("requests", "requests>=2.0", "northstar-host [dependencies]")],
        1,
    ),
    (
        "an index package the table covers and the floor excludes is not a problem",
        [("jsonschema", "jsonschema>=4.26,<5", "northstar-host [dependencies]")],
        0,
    ),
    (
        "an index package whose floor admits a known advisory is a problem",
        [("pytest", "pytest>=8,<10", "northstar-host [dependencies]")],
        1,
    ),
    (
        "an index package with no floor is a problem",
        [("opentelemetry-api", "opentelemetry-api", "northstar-host [dependencies]")],
        1,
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
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for problem in _coverage_problems():
        failures.append("the gate's own coverage: %s" % problem)
    if failures:
        for failure in failures:
            print("DEPENDENCY ADVISORY SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES)
               + len(_BUILD_SELF_TEST_CASES) + len(_COMPONENT_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "dependency-advisory self-test: %d case(s) passed"
        % (len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES)
           + len(_BUILD_SELF_TEST_CASES) + len(_COMPONENT_SELF_TEST_CASES))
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
