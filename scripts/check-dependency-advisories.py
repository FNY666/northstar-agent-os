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

import sys
from pathlib import Path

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
}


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
    if PYPROJECT.exists():
        import tomllib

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


def _locked_versions() -> dict[str, str]:
    """The versions the lock pins, as ``package -> version``.

    A pin line is ``name==version``; the marker lines (``--index-url``,
    ``--hash=...``) are not pins and are skipped.
    """
    locked: dict[str, str] = {}
    if not LOCK.exists():
        return locked
    for raw in LOCK.read_text(encoding="utf-8").splitlines():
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
            if package in INTERNAL_PACKAGES:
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
        if package in INTERNAL_PACKAGES:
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
    if failures:
        for failure in failures:
            print("DEPENDENCY ADVISORY SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "dependency-advisory self-test: %d case(s) passed"
        % (len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES))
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
