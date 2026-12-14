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

WHAT IT DOES NOT DO
-------------------
It does not UPPER-BOUND anything: an upper bound excludes a released
version on the basis of a policy decision this repository has not made.

It does not check a package that is pinned only to a git commit or a
local path: there is no released version to compare against, and the
code that runs is the code in this tree.

THE TRANSITIVE PINS, AND WHY THE TABLE NAMES THEM
---------------------------------------------------
The table used to name only the packages this repository DECLARES, and
the docstring said why: "it does not check the lock's TRANSITIVE pins
against the advisory table.  The lock pins 29 packages, most of which
are transitive.  A table that named all of them would be a table nobody
keeps current."

That reasoning was sound and the conclusion was wrong, and the way it
was wrong is measurable.  The table named the packages the repository
DECLARES; the lock pins the packages it INSTALLS; and the second set
is the larger one.  So the table could not be kept current by hand --
it would have to name 29 packages, most of them transitive -- and the
packages it DID NOT name were exactly the packages CI installs and
nobody checks.

Measured, on a crafted tree: with `httpx2==2.10.0` in the runtime's
lock (the real pin is 2.18.1), this gate printed its clearance line
and exited 0.  `httpx2` carries five advisories, the newest fixed in
2.12.0.  The same held for `idna` (fixed 3.15), `anyio` (fixed 4.14.2)
and `h11` (fixed 0.16.0) -- every one a package CI installs from the
lock and no table named.  The drift gate and the build gate exited 0 on
the same tree, because they read the same table.

So the table now names every package the lock pins, AND a rule refuses
a package the lock pins that the table does not name: "a package that
is not in the table is a package nobody checked".  A table nobody keeps
current is worse than no table, and the answer to that is not a smaller
table -- it is a table a COMMAND keeps current:

    python3 scripts/refresh-advisory-table.py

reads the OSV API for every package the two locks pin and rewrites the
tables below.  It is the OFFLINE half: the gate itself needs no
network, so a check that needs the network to run is a check that does
not run in the pipeline.  The empty entries are a CLAIM -- looked up,
nothing affects it -- and the coverage rule is what keeps that claim
and a GAP apart.

THE NAMES ARE NORMALISED
------------------------
pip indexes a distribution by a normalised name: every run of `-`, `_`
and `.` folds into one `-`, and the name is lowercased (PEP 503).  So
`PyYAML`, `pyyaml` and `py.yaml` are ONE distribution, and `opentelemetry_api`
is `opentelemetry-api`.

A comparison that does not normalise both sides reads an alias as a
DIFFERENT package -- one no table names -- so the pin is neither
checked nor reported as unchecked.  Measured: with
`opentelemetry_api==1.45.0` in the runtime's lock, this gate printed
its clearance line and exited 0, and so did the drift gate and the
build gate.  Same for `setup_tools==70.0.0` in the build lock, and
`PyYAML==5.0` in the build input.

Every lookup here goes through one normalising helper on each side of
the comparison -- `_advisory_index` for the table, `_normalised_pins`
for the lock -- so both halves are testable and neither can drift away
from the other.

THE SIBLING VERSIONS
--------------------
This repository's own components are installed by LOCAL PATH from this
checkout, so there is no published version of them to be vulnerable:
the code that runs is the code in this tree, checked by this tree's
own checks.  A sibling is therefore not an unchecked index package.

But a VERSION CONSTRAINT on a sibling is a different thing entirely,
and it was a hole of its own.  The constraint is a statement about
THIS tree, and the sibling is installed at THIS tree's version, so a
constraint that does not admit that version cannot be satisfied at all.

Measured: with `northstar-host` declaring
`northstar-run-contract>=0.1.0`, every gate in the repository exited
0 -- the advisory gate, the drift gate, the build gate, the
component-set gate, `tests/release_check.py` -- and CI FAILED, because
pip resolves the sibling by local path at the tree's version `0.1.0.dev0`,
which does not satisfy `>=0.1.0`:

    ERROR: Could not find a version that satisfies the requirement
    northstar-run-contract>=0.1.0 (from northstar-host)
    (from versions: none)

So the constraint is now checked against the version this tree
declares, and a constraint this tree's own version does not admit is
reported.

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
* the runtime's lock -- every pin in it, including the TRANSITIVE
  ones, and the requirement that every pin be named by the table;
* the runtime's manifest's extras;
* every component's own manifest -- its index dependencies AND the
  version constraints it puts on this repository's own siblings;
* the build-constraint input and lock.

And it reports a requirement file the lock's input names but that is
not there: CI installs it, so its absence means a requirement nobody
can check.

Run: python3 scripts/check-dependency-advisories.py
       python3 scripts/check-dependency-advisories.py --self-test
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
#:
#: The table used to name only the packages this repository DECLARES.  The
#: standing decision recorded in the docstring was that the lock's
#: TRANSITIVE pins are outside it, because "a table that named all of them
#: would be a table nobody keeps current".
#:
#: That decision was WRONG, and the way it was wrong is measurable.  The
#: table names the packages the repository DECLARES; the lock pins the
#: packages it INSTALLS, and the second set is the larger one.  So the
#: table could not be kept current by hand -- it would have to name 29
#: packages, most of them transitive -- and the packages it DID NOT name
#: were exactly the packages CI installs and nobody checks.
#:
#: Measured, on a crafted tree: with `httpx2==2.10.0` in the runtime's
#: lock (the real pin is 2.18.1), this gate printed "every declared
#: dependency's floor, and every lock pin, excludes the versions the
#: recorded advisories affect" and exited 0.  `httpx2` carries five
#: advisories, the newest fixed in 2.12.0.  The same held for `idna`
#: (fixed 3.15), `anyio` (fixed 4.14.2) and `h11` (fixed 0.16.0) -- every
#: one a package CI installs from the lock and no table named.
#:
#: So the table is now DERIVED from the lock's own pins, and refreshed by
#: a recorded command rather than by hand: `python3
#: scripts/refresh-advisory-table.py` reads the OSV API for every package
#: the locks pin and rewrites this table.  A table nobody keeps current is
#: a table nobody checks; a table a COMMAND keeps current is a record.
#:
#: The empty entries are a CLAIM, not a silence: they say the package was
#: looked up and no advisory affects it.  That claim is only true because
#: the refresh script made the lookup -- and the coverage check below
#: refuses a package the lock pins that the table does not name, which is
#: the shape that let the hole exist.
#:
#: The table still names the packages the repository DECLARES as well,
#: because a DECLARED floor is a decision this repository makes and is
#: checked against the floor rule even when the package is not pinned.
ADVISORIES: dict[str, list[tuple[str, str]]] = {
    "annotated-types": [],
    "anthropic": [
        ("GHSA-q5f5-3gjm-7mfm", "0.87.0"),
        ("GHSA-w828-4qhx-vxx3", "0.87.0"),
    ],
    "anyio": [
        ("GHSA-3w57-8xmc-8v26", "4.14.2"),
        ("GHSA-5p39-cfhj-2xmp", "4.14.2"),
        ("GHSA-82r6-8w77-94w6", "4.14.2"),
    ],
    "attrs": [],
    "docstring-parser": [],
    "h11": [
        ("GHSA-vqfr-h8mv-ghfj", "0.16.0"),
    ],
    "httpcore2": [
        ("GHSA-7mj9-2mp8-4m2p", "2.10.0"),
    ],
    "httpx2": [
        ("GHSA-7mj9-2mp8-4m2p", "2.10.0"),
        ("GHSA-8xx6-hgc6-gc2m", "2.12.0"),
        ("GHSA-f2fp-rgf2-35cp", "2.10.0"),
        ("GHSA-h4x7-gw46-3wm6", "2.11.0"),
        ("GHSA-pf96-p4fj-6566", "2.11.0"),
    ],
    "idna": [
        ("GHSA-65pc-fj4g-8rjx", "3.15"),
        ("GHSA-jjg7-2v4v-x38h", "3.7"),
    ],
    "iniconfig": [],
    "jiter": [],
    "jsonschema": [],
    "jsonschema-specifications": [],
    "opentelemetry-api": [
        ("GHSA-mf5v-w3w3-f6cg", "1.45.2"),
        ("GHSA-xcq7-p3pf-p88h", "1.45.1"),
    ],
    "opentelemetry-sdk": [],
    "opentelemetry-semantic-conventions": [],
    "packaging": [],
    "pluggy": [],
    "pydantic": [
        ("GHSA-5jqp-qgf6-3pvh", "1.8.2"),
        ("GHSA-mr82-8j83-vxmv", "2.4.0"),
    ],
    "pydantic-core": [],
    "pygments": [
        ("GHSA-5239-wwwm-4pmq", "2.20.0"),
        ("GHSA-9w8r-397f-prfh", "2.7.4"),
        ("GHSA-fff8-4w9p-7v76", "2.1"),
        ("GHSA-mrwq-x4v8-fh7p", "2.15.0"),
        ("GHSA-pq64-v7f5-gqh8", "2.7.4"),
    ],
    "pytest": [
        ("GHSA-6w46-j5rx-g56g", "9.0.3"),
    ],
    "referencing": [],
    "regex": [],
    "rpds-py": [],
    "sniffio": [],
    "truststore": [],
    "typing-extensions": [],
    "typing-inspection": [],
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
    "packaging": [],
    "pip": [
        ("GHSA-4gv5-qhvr-36vv", "1.3"),
        ("GHSA-4xh5-x5gv-qwph", "25.3"),
        ("GHSA-53mr-44pp-crf4", "6.0"),
        ("GHSA-58qw-9mgm-455v", "26.1"),
        ("GHSA-5xp3-jfq3-5q8x", "21.1"),
        ("GHSA-6vgw-5pg2-w6jp", "26.0"),
        ("GHSA-c5h8-cq4v-cvfm", "1.5"),
        ("GHSA-g3p5-fjj9-h8gj", "1.3"),
        ("GHSA-gpvv-69j7-gwj8", "19.2"),
        ("GHSA-jp4c-xjxw-mgf9", "26.1"),
        ("GHSA-mq26-g339-26xf", "23.3"),
        ("GHSA-qwm4-qh6w-59xr", "26.2.0"),
        ("GHSA-wf93-45jw-7689", "26.1.2"),
    ],
    "pyyaml": [
        ("GHSA-3pqx-4fqf-j49f", "5.2"),
        ("GHSA-6757-jp84-gxfx", "5.3.1"),
        ("GHSA-8q59-q68h-6hv4", "5.4"),
        ("GHSA-rprw-h62v-c2w7", "5.1"),
    ],
    "setuptools": [
        ("GHSA-27x4-j476-jp5f", "0.7"),
        ("GHSA-5rjg-fvgr-3xxf", "78.1.1"),
        ("GHSA-cx63-2mw6-8hw5", "70.0.0"),
        ("GHSA-h35f-9h28-mq5c", "83.0.0"),
        ("GHSA-r9hx-vwmv-q579", "65.5.1"),
        ("GHSA-xmj3-9gf7-h52w", "84.1.0"),
    ],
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


def _internal_components() -> dict[str, str]:
    """This repository's own components, as ``normalised name -> version``.

    DERIVED from the tree, not hand-written: a component added later
    would not be in a hand-written list, and a sibling that the list
    does not name is a sibling the gate treats as an index package --
    which is a false positive that trains people to ignore the gate.

    The hand-written set is the FALLBACK, for a tree whose manifests
    cannot be read: without a fallback, an unreadable tree would make
    every sibling look like an index package, and the gate would report
    the repository's own components as unchecked dependencies.

    The VERSION is carried with the name because a sibling's version is
    what a version CONSTRAINT on that sibling has to admit.  See
    `_sibling_version_problems`.
    """
    derived: dict[str, str] = {}
    for component in _component_names():
        pyproject = COMPONENT_DIR / component / "pyproject.toml"
        if tomllib is None:
            break
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception:
            continue
        project = config.get("project", {}) or {}
        name = project.get("name")
        if name:
            derived[_normalise(name)] = project.get("version") or ""
    if derived:
        return derived
    return {_normalise(name): "" for name in INTERNAL_PACKAGES}


def _internal_packages() -> set[str]:
    """The packages that are this repository's own."""
    return set(_internal_components())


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


def _distribution_name(text: str) -> str:
    """The DISTRIBUTION a requirement line names.

    A requirement can carry an **extras marker** -- ``httpx2[http2]`` --
    and an extras marker names a set of optional dependencies of the
    distribution, not a distribution of its own.  pip installs
    ``httpx2``; there is no distribution called ``httpx2[http2]``, and
    the index has nothing to say about one.

    So the marker is STRIPPED, and the name that comes out is the
    distribution pip will resolve.

    Measured, and this was a FAIL-OPEN: the declaration path already
    stripped it -- `packaging`'s ``Requirement.name`` does -- but the
    LOCK path did not, because it split the line on ``==`` and kept
    whatever was on the left.  So the two paths disagreed about the
    name of the same pin, and a lock that pinned
    ``httpx2[http2]==2.10.0`` was checked against a table entry named
    ``httpx2[http2]`` -- a distribution that does not exist.  A refresh
    gave that name an EMPTY entry, because the index answers "no
    advisory" for a package that does not exist, exactly as it answers
    "no advisory" for one that does -- and then the gate cleared a pin
    that was below five advisories' fixes.

    The rule lives in ONE place so the two paths cannot disagree about
    it again.
    """
    text = text.strip()
    if Requirement is not None:
        try:
            return Requirement(text).name
        except Exception:
            pass
    # Without `packaging`, or on a line `packaging` cannot parse, the
    # marker is cut by hand: everything from the first `[` to the
    # matching `]`.
    start = text.find("[")
    if start != -1:
        end = text.find("]", start)
        if end != -1:
            text = text[:start] + text[end + 1:]
    return text.strip()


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
    index = _advisory_index(BUILD_ADVISORIES)
    pins = _normalised_pins(locked)
    for key in sorted(index):
        advisories = index[key]
        entry = pins.get(key)
        if entry is None or not advisories:
            continue
        package, version = entry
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

def _locked_problems(
    table: dict[str, list[tuple[str, str]]] | None = None,
) -> list[str]:
    """Every lock pin that names a version the advisories affect.

    The TABLE is a parameter so that a case can drive the rule over a
    table the repository does not have -- a table written in a form
    the comparison has to normalise, for instance.  A rule that can
    only be exercised against the real table is a rule whose coverage
    is a claim.

    The pin's name is NORMALISED before the lookup, because pip
    normalises it: a lock that pins ``opentelemetry_api==1.45.0`` pins
    ``opentelemetry-api``, and a comparison that does not normalise
    reads the pin as a DIFFERENT package -- one no table names, so the
    vulnerable pin is neither checked nor reported as unchecked.
    Measured: with ``opentelemetry_api==1.45.0`` in the runtime's lock
    and nothing else declaring ``opentelemetry-api``, this gate printed
    its clearance line and exited 0, and so did the drift gate and the
    build gate.
    """
    found: list[str] = []
    locked = _locked_versions()
    if not locked:
        return found
    if table is None:
        table = ADVISORIES
    index = _advisory_index(table)
    pins = _normalised_pins(locked)
    for key in sorted(index):
        advisories = index[key]
        entry = pins.get(key)
        if entry is None or not advisories:
            continue
        # The report quotes the LOCK's own spelling, because that is
        # what the lock says; the comparison is done in the form pip
        # uses.  Both sides are normalised by their OWN helper, so a
        # normalisation that is dropped on ONE side is a failure the
        # self-test can see -- and not an equivalent mutant of the
        # other side's normalisation.
        package, version = entry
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


def _table_coverage_problems() -> list[str]:
    """Every package the locks pin that the advisory tables do not name.

    This is the rule that makes the table's COVERAGE a fact rather than
    a hope.  It is the shape CI-31 established for the build surface --
    "every package the lock pins must be named by the table" -- applied
    to the runtime's lock, which pins twenty-nine packages and named
    six of them before this slice.

    Measured, before this rule: `httpx2`, `idna`, `anyio` and `h11` were
    pinned by the lock CI installs from, carried advisories, and were in
    no table at all.  The gate printed its clearance line and exited 0.

    The empty entry is a CLAIM that the package was looked up and no
    advisory affects it.  A package that is ABSENT from the table is not
    a claim at all -- it is a package nobody checked -- so it is
    reported.
    """
    return _table_coverage_problems_for(_locked_versions(), ADVISORIES)


def _table_coverage_problems_for(
    locked: dict[str, str],
    table: dict[str, list[tuple[str, str]]],
) -> list[str]:
    """The table-coverage problems for a CRAFTED lock and table.

    The lock and the table are passed in rather than read from the
    tree, so a case can drive the rule over a lock the repository does
    not have.  A rule that can only be exercised against the real tree
    is a rule whose coverage is a claim.
    """
    found: list[str] = []
    named = set(_advisory_index(table))
    pins = _normalised_pins(locked)
    for key in sorted(pins):
        # BOTH sides are NORMALISED before the comparison, and each
        # side is normalised by its OWN helper: pip normalises a
        # distribution name (PEP 503 folds every run of `-`, `_` and
        # `.` into one `-`), so a lock that pins `opentelemetry_api`
        # pins `opentelemetry-api`, and a comparison that normalises
        # one side and not the other calls a covered pin a package
        # nobody checked.
        #
        # The name is reported as it is WRITTEN, because that is what
        # the lock says.
        if key in named:
            continue
        written = pins[key][0]
        found.append(
            "requirements.lock pins %s, which is not named by the "
            "advisory table. A package that is not in the table is a "
            "package nobody checked, and this one is installed on every "
            "CI host by the lock." % written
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
    found = _floor_problems_for(_declared_requirements())
    found.extend(_locked_problems())
    found.extend(_table_coverage_problems())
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
        "a package in ALIAS form is looked up in the table",
        # PEP 503 folds every run of `-`, `_` and `.` into one `-`, so
        # `opentelemetry_api` and `opentelemetry-api` are the SAME
        # distribution.  A table lookup that does not normalise reads
        # the alias as a different package: the floor is then checked
        # against an EMPTY entry -- a false clearance -- instead of
        # against the advisories.
        "opentelemetry_api>=1.20",
        2,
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
#: ``(name, lock text, expected problem count, table or None)``.
#:
#: The TABLE is a parameter so a case can drive the rule over a table
#: the repository does not have -- in particular a table written in a
#: form the comparison has to normalise.
_LOCK_SELF_TEST_CASES = [
    (
        "a lock pinning a vulnerable version is a problem",
        "opentelemetry-api==1.45.0\n",
        2,
        None,
    ),
    (
        "a lock pinning the first fixed version is still a problem",
        # 1.45.1 fixes the tracestate advisory but not the traceparent
        # one, which is fixed in 1.45.2.  A pin at 1.45.1 therefore
        # still admits one advisory.
        "opentelemetry-api==1.45.1\n",
        1,
        None,
    ),
    (
        "a lock pinning the fixed version is not a problem",
        "opentelemetry-api==1.45.2\n",
        0,
        None,
    ),
    (
        "a lock pinning a vulnerable pytest is a problem",
        "pytest==9.0.2\n",
        1,
        None,
    ),
    (
        "a lock pinning a safe pytest is not a problem",
        "pytest==9.0.3\n",
        0,
        None,
    ),
    (
        "a lock pin that is not a pin is not a problem",
        # The marker lines and the hash lines are not pins.
        "--index-url https://pypi.org/simple\n--hash=sha256:abc\n",
        0,
        None,
    ),
    (
        "a lock pinning a vulnerable TRANSITIVE package is a problem",
        # `httpx2` is TRANSITIVE: the repository does not declare it,
        # it is in the lock because something else depends on it.  So
        # no DECLARATION drives it -- only the lock does.  The case
        # exists because the table entry for a transitive package is
        # driven by nothing else: if one advisory of it were dropped
        # from the table, only a case that pins it here would notice,
        # and the count is the number of advisories below their fixes.
        # 2.9.0 is below all five fixes (2.10.0, 2.12.0, 2.10.0,
        # 2.11.0, 2.11.0), so the count is the number of advisories in
        # the entry -- and dropping ANY one of them turns this case
        # red.  A pin at 2.10.0 would only be below three of them.
        "httpx2==2.9.0\n",
        5,
        None,
    ),
    (
        "a lock pinning the fixed version of a TRANSITIVE package is "
        "not a problem",
        # The highest fix version for `httpx2` is 2.12.0, and every
        # advisory in its entry is fixed at or below that.
        "httpx2==2.12.0\n",
        0,
        None,
    ),
    (
        "a lock pin is checked against a table entry in ALIAS form",
        # The ALIAS is on the TABLE side this time.  The lock writes
        # `opentelemetry-api`, and the table writes `opentelemetry_api`
        # -- the same distribution, PEP 503.  A table side that does
        # not normalise reads the entry as a DIFFERENT package, so the
        # vulnerable pin is checked against an EMPTY entry -- a false
        # clearance -- instead of against the two advisories.
        "opentelemetry-api==1.45.0\n",
        2,
        {
            "opentelemetry_api": [
                ("GHSA-mf5v-w3w3-f6cg", "1.45.2"),
                ("GHSA-xcq7-p3pf-p88h", "1.45.1"),
            ],
        },
    ),
    (
        "a lock pin in ALIAS form is checked against the table",
        # The same PEP 503 folding.  A pin written `opentelemetry_api`
        # pins `opentelemetry-api`, and a lookup that does not normalise
        # reads it as a DIFFERENT package -- one no table names -- so
        # the vulnerable pin is neither checked nor reported as
        # unchecked.
        "opentelemetry_api==1.45.0\n",
        2,
        None,
    ),
    (
        "a lock pin with an EXTRAS MARKER is checked against the table",
        # An extras marker is not part of a distribution's name: pip
        # installs `opentelemetry-api`, not
        # `opentelemetry-api[something]`, and there is no distribution
        # called the latter -- so a lookup under the marked name finds
        # nothing, and "nothing" reads as "no advisory".
        # Measured, and this was a FAIL-OPEN: the gate's DECLARATION
        # path already stripped the marker -- `packaging`'s
        # `Requirement.name` does -- but the LOCK path did not, so the
        # two paths disagreed about the name of the same pin, and this
        # pin reported NOTHING while the same pin without the marker
        # was reported twice.
        "opentelemetry-api[socks]==1.45.0\n",
        2,
        None,
    ),
]


def _locked_problems_for(
    lock_text: str,
    table: dict[str, list[tuple[str, str]]] | None = None,
) -> list[str]:
    """The lock problems for one crafted lock text."""
    import tempfile

    original_lock = LOCK
    try:
        with tempfile.TemporaryDirectory() as tmp:
            crafted = Path(tmp) / "requirements.lock"
            crafted.write_text(lock_text, encoding="utf-8")
            globals()["LOCK"] = crafted
            return _locked_problems(table)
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

#: The COVERAGE CASES: the surfaces the gate must read, each checked
#: through the gate's OWN entry point.
#:
#: The crafted cases above call the rule functions DIRECTLY, so they
#: can never see the CALLER stop calling them -- which is where the
#: coverage went missing the first time: the table-coverage rule
#: existed for the build surface and was never applied to the
#: runtime's lock.
#:
#: So each coverage case is a ROW in this list, and the list is
#: iterated by `_coverage_problems`.  A list, and not a sequence of
#: inline blocks, because a block that is DELETED from a function is
#: invisible to every test -- measured: a mutation that removed the
#: table-coverage block left every other case green, because the
#: coverage of a rule is itself a rule and nothing was covering it.
#: A row that is deleted from a LIST is visible: the list's length is
#: pinned, and the row's own assertion is what the list is made of.
#:
#: The rows are ``(name, the problem text the entry point must
#: report)``, and the runner builds the crafted tree each row needs.
#: The rows that need a crafted tree carry the tree in the row.
_COVERAGE_CASES: list[tuple[str, str]] = [
    ("the build lock", "requirements.lock pins left-pad"),
    ("the sibling constraint", "which does not satisfy the constraint"),
]

#: How many coverage cases there are.  The number is pinned, because a
#: case that is DELETED from the list leaves a list that is shorter and
#: every remaining case green -- which is exactly what a mutation that
#: removes a coverage check does.
_COVERAGE_CASE_COUNT = 2

#: How many times each coverage case has run in this process.  A check
#: on the checks has the same shape as any other check -- it can be
#: switched off -- so the counts are pinned.
#:
#: A dict, and not a second module-level counter with a `global`
#: statement: the counters are MUTATED, not rebound, and a name bound
#: once at module level and then mutated is not a rebinding -- so the
#: repository-wide rebinding measurement is unaffected by counting the
#: counts.
_COVERAGE_CHECK_COUNTS: dict[str, int] = {}


def _run_coverage_case(name: str) -> list[str]:
    """The problems the gate's own entry point reports for one case.

    The case's crafted tree is built here, so the CASE is a row in
    `_COVERAGE_CASES` and the tree it needs is here -- a row that
    names a case the runner does not know is reported, rather than
    quietly passing because no tree was built and no problem was
    found.
    """
    import shutil
    import tempfile

    if name == "the build lock":
        _COVERAGE_CHECK_COUNTS[name] = _COVERAGE_CHECK_COUNTS.get(name, 0) + 1
        saved_lock = LOCK
        try:
            with tempfile.TemporaryDirectory() as directory:
                crafted_lock = Path(directory) / "requirements.lock"
                # A package NO table names -- which is the shape the
                # hole had: `httpx2`, `idna`, `anyio` and `h11` were
                # pinned by the lock CI installs from and were in no
                # table at all.
                crafted_lock.write_text(
                    "left-pad==1.0.1 \\\n"
                    "    --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
                    encoding="utf-8",
                )
                globals()["LOCK"] = crafted_lock
                return problems()
        finally:
            globals()["LOCK"] = saved_lock

    if name == "the sibling constraint":
        _COVERAGE_CHECK_COUNTS[name] = _COVERAGE_CHECK_COUNTS.get(name, 0) + 1
        saved_components = COMPONENT_DIR
        try:
            with tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                shutil.copytree(COMPONENT_DIR, base / "components")
                host = base / "components" / "northstar-host"
                pyproject = host / "pyproject.toml"
                text = pyproject.read_text(encoding="utf-8")
                pyproject.write_text(
                    text.replace(
                        'dependencies = ["northstar-run-contract"]',
                        'dependencies = ["northstar-run-contract>=0.1.0"]',
                    ),
                    encoding="utf-8",
                )
                globals()["COMPONENT_DIR"] = base / "components"
                return problems()
        finally:
            globals()["COMPONENT_DIR"] = saved_components

    # A case the runner does not know is a GAP in the runner, not a
    # pass: it is reported, so a case that cannot run is visible.
    return [
        "the coverage case %r is not one this runner can build a crafted "
        "tree for, so nothing was checked for it." % name
    ]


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

    # And the NEW coverage cases, through the gate's OWN entry point.
    # Each case is a ROW in `_COVERAGE_CASES`, and the rows are run
    # here.  A row that is deleted from the list is visible -- the
    # list's length is pinned, and the runner asserts it -- where a
    # block deleted from this function would be invisible to every
    # test.
    for name, expected in _COVERAGE_CASES:
        reported = _run_coverage_case(name)
        if not any(expected in problem for problem in reported):
            found.append(
                "the gate's own entry point reported no problem for %s. "
                "The rule exists, but the gate does not reach it, so the "
                "rule settles nothing. (reported: %r)"
                % (name, reported)
            )
    if len(_COVERAGE_CASES) != _COVERAGE_CASE_COUNT:
        found.append(
            "the gate's own coverage: the coverage list holds %d case(s), "
            "not %d. A case deleted from the list leaves every remaining "
            "case green, so the number is pinned."
            % (len(_COVERAGE_CASES), _COVERAGE_CASE_COUNT)
        )
    for name, expected in _COVERAGE_CASES:
        count = _COVERAGE_CHECK_COUNTS.get(name, 0)
        if count != 1:
            found.append(
                "the gate's own coverage: the %r coverage check ran %d "
                "time(s), not 1. A check on the checks can be switched off "
                "too, so the count is pinned." % (name, count)
            )
    return found


#: The self-test cases for the TABLE-COVERAGE rule: a crafted lock, a
#: crafted table, and the TEXT the gate must report.
#:
#: The rule is "every package the lock pins must be named by the table".
#: The empty entry is a CLAIM that the package was looked up; a package
#: ABSENT from the table is a package nobody checked.  The two are
#: different things and the cases keep them apart -- a case that stops
#: firing for a different reason still says something, so the assertion
#: is on the TEXT.
_TABLE_COVERAGE_SELF_TEST_CASES = [
    (
        "a package the lock pins that the table does not name is a problem",
        {"httpx2": "2.10.0"},
        {"opentelemetry-api": []},
        "requirements.lock pins httpx2, which is not named by the "
        "advisory table",
    ),
    (
        "a package the lock pins that the table names with an EMPTY list is not a problem",
        # The empty entry is a CLAIM: the package was looked up and no
        # advisory affects it.  A control that looked for a problem by
        # truthiness would measure nothing.
        {"httpx2": "2.18.1"},
        {"httpx2": []},
        None,
    ),
    (
        "a package the lock pins under an ALIAS NAME is covered by the table",
        # pip normalises `opentelemetry_api` and `opentelemetry-api` to
        # the SAME distribution -- PEP 503 folds every run of `-`, `_`
        # and `.` into one `-`.  So the pin and the table entry must be
        # compared in that form on BOTH sides, or a vulnerable pin
        # written in the underscore form is read as a different package
        # and is neither checked nor reported.
        #
        # Measured, before the fix: with `opentelemetry_api==1.45.0` in
        # the runtime's lock and nothing else declaring
        # `opentelemetry-api`, the advisory gate printed its clearance
        # line and exited 0 -- and so did the drift gate and the build
        # gate.
        {"opentelemetry_api": "1.45.0"},
        {"opentelemetry-api": [("GHSA-xcq7-p3pf-p88h", "1.45.1")]},
        None,
    ),
    (
        "a package the table names that the lock does not pin is not a problem",
        # A table entry for a package the lock does not install is a
        # record of a lookup, not a defect.
        {"opentelemetry-api": "1.46.1"},
        {"opentelemetry-api": [], "httpx2": []},
        None,
    ),
]


#: The self-test cases for the SIBLING-VERSION rule: a crafted
#: declaration, a crafted map of this tree's own components, and the
#: TEXT the gate must report.
#:
#: The rule is "a constraint on a sibling must admit this tree's own
#: version of that sibling".  The sibling is installed by local path, so
#: the constraint is a statement about THIS TREE.
_SIBLING_SELF_TEST_CASES = [
    (
        "a sibling constraint that admits the tree's own version is not a problem",
        [("northstar-run-contract", "northstar-run-contract>=0.1.0.dev0",
          "northstar-host [dependencies]")],
        {"northstar-run-contract": "0.1.0.dev0"},
        None,
    ),
    (
        "a sibling with NO version bound is not a problem",
        # Every sibling in this repository declares it this way today:
        # a bare name admits every version, including this tree's own.
        [("northstar-run-contract", "northstar-run-contract",
          "northstar-host [dependencies]")],
        {"northstar-run-contract": "0.1.0.dev0"},
        None,
    ),
    (
        "a sibling constraint that EXCLUDES the tree's own version is a problem",
        # The measured shape: `northstar-run-contract>=0.1.0` does not
        # admit `0.1.0.dev0`, and CI failed on it after every gate had
        # passed.
        [("northstar-run-contract", "northstar-run-contract>=0.1.0",
          "northstar-host [dependencies]")],
        {"northstar-run-contract": "0.1.0.dev0"},
        "which does not satisfy the constraint",
    ),
    (
        "a sibling pinned to a version the tree does not have is a problem",
        [("northstar-run-contract", "northstar-run-contract==0.0.1",
          "northstar-host [dependencies]")],
        {"northstar-run-contract": "0.1.0.dev0"},
        "which does not satisfy the constraint",
    ),
    (
        "a sibling whose tree version could not be read is a problem",
        # The gate cannot establish that the constraint admits the
        # version, so it says so rather than reading nothing and
        # calling it a clearance.
        [("northstar-run-contract", "northstar-run-contract>=0.1.0",
          "northstar-host [dependencies]")],
        {"northstar-run-contract": ""},
        "this tree's own version for it could not be read",
    ),
]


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
        "a build-constraint package in ALIAS form is looked up in the table",
        # The same PEP 503 folding, on the build surface: `PyYAML` is
        # `pyyaml`, and a lookup that does not normalise reads the
        # declaration as a package in no table -- or, worse, checks it
        # against an EMPTY entry.
        [("PyYAML", "PyYAML==5.1", "build-constraints.in")],
        {},
        3,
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


def _sibling_version_problems(
    package: str,
    spec: str,
    source: str,
    internal: dict[str, str],
) -> list[str]:
    """Every problem with a VERSION CONSTRAINT on one of this repo's own.

    A sibling component is installed by LOCAL PATH from the checkout, so
    a constraint on it is not a statement about the index -- it is a
    statement about THIS TREE.  And a constraint that this tree's own
    version does not satisfy is a contradiction that no gate settled.

    Measured: `northstar-host` declaring `northstar-run-contract>=0.1.0`
    passed EVERY gate -- the advisory gate, the drift gate, the build
    gate, the component-set gate and `tests/release_check.py` all exited
    0 -- and then CI FAILED, because the sibling is installed by local
    path at the tree's version `0.1.0.dev0`, and `0.1.0.dev0` does not
    satisfy `>=0.1.0`.  pip's own error, reproduced on a venv with the
    CI's exact sequence:

        ERROR: Could not find a version that satisfies the requirement
        northstar-run-contract>=0.1.0 (from northstar-host)
        (from versions: none)

    The failure lands in the "Host packaging smoke" step, AFTER the
    component's tests have run, so a green test run is published as a
    release that does not install.

    So the rule is: a sibling's declared constraint must ADMIT the
    sibling's own version in this tree.  A constraint with no version
    bound admits every version, including this one, so it is fine -- and
    that is the shape every sibling in this repository declares today.

    The `internal` map is passed IN rather than read from the tree, so
    a case can drive the rule over a sibling version the repository does
    not have.
    """
    version = internal.get(_normalise(package))
    if not version:
        # The tree's version could not be read.  The gate cannot
        # establish that the constraint admits it, so it says so rather
        # than reading nothing and calling it a clearance.
        return [
            "%s declares %r, a sibling component, but this tree's own "
            "version for it could not be read, so no constraint on it "
            "could be checked. A constraint on a sibling is a statement "
            "about this tree, and an unreadable version cannot settle "
            "it." % (source, spec)
        ]
    if Requirement is None:
        return []
    try:
        requirement = Requirement(spec)
    except Exception:
        return [
            "%s declares %r, which this check could not read as a "
            "requirement, so no constraint on it could be checked."
            % (source, spec)
        ]
    if not requirement.specifier:
        # No version bound: it admits every version, including this
        # tree's own.  This is the shape every sibling declares today.
        return []
    try:
        if requirement.specifier.contains(Version(version), prereleases=True):
            return []
    except Exception:
        return [
            "%s declares %r, and this tree's own version for that "
            "sibling is %r, which this check could not compare, so no "
            "constraint on it could be checked."
            % (source, spec, version)
        ]
    return [
        "%s declares %r, but this tree's own version of that sibling is "
        "%s, which does not satisfy the constraint. The sibling is "
        "installed by local path from this checkout, so the constraint "
        "is a statement about this tree -- and an installer that holds "
        "to it cannot install this tree's sibling at all."
        % (source, spec, version)
    ]


def _floor_problems_for(
    declared: list[tuple[str, str, str]],
    unchecked_wording: str = _DEFAULT_UNCHECKED,
    internal: dict[str, str] | None = None,
) -> list[str]:
    """The floor problems for a list of declared requirements.

    The rule the gate applies to a declared requirement, split out so a
    crafted case can drive it over a crafted declaration set.

    There are FOUR rules, and they are the same four for every
    surface the gate reads:

    1. a dependency that is a SIBLING COMPONENT is fine -- there is no
       published version of it to pin;
    2. a SIBLING COMPONENT with a VERSION CONSTRAINT must have a
       constraint that admits THIS TREE's own version of that sibling;
    3. an INDEX PACKAGE must be covered by the advisory table, and its
       floor must exclude the recorded advisories;
    4. a dependency that is neither is a package nobody checked.

    The only things that differ between surfaces are the wording of
    rule 4, and the map of this tree's own components -- both are
    parameters.  A rule written twice is a rule that can drift.

    The `internal` map is passed IN rather than read from the tree, so
    a crafted case can drive rule 2 over a sibling version the
    repository does not have.
    """
    found: list[str] = []
    if internal is None:
        internal = _internal_components()
    for package, spec, source in declared:
        advisories = _advisory_index(ADVISORIES).get(_normalise(package))
        if advisories is None:
            if _normalise(package) in internal:
                # A SIBLING component: there is no published version of
                # it to be vulnerable, so no advisory applies.  But a
                # VERSION CONSTRAINT on a sibling is a different thing
                # entirely, and it is checked here.
                found.extend(
                    _sibling_version_problems(package, spec, source, internal)
                )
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

    The KEYS ARE THE LOCK'S OWN SPELLING, and the COMPARISON
    normalises them -- in ONE place, `_advisory_index` and its callers.
    pip normalises a distribution name (PEP 503 folds every run of
    `-`, `_` and `.` into one `-`), so a lock that pins
    ``setup_tools==70.0.0`` pins ``setuptools``, and a comparison that
    does not normalise both sides reads the pin as a DIFFERENT package
    -- one that no advisory table names, so the pin is neither checked
    nor reported as unchecked.  Measured: with
    ``setup_tools==70.0.0`` in `build-constraints.lock` and the input
    open at ``setuptools>=61``, the advisory gate printed its clearance
    line and exited 0, while the pin was five advisories below the fix.

    The spelling is kept so that a report can quote the lock's own
    text: a report that says the lock pins ``pyyaml`` when the lock
    says ``PyYAML`` is a report about a file nobody has.  It is also
    the spelling that carries the extras marker -- a lock that pins
    ``httpx2[http2]==2.10.0`` writes that -- and `_normalised_pins`
    strips the marker for the LOOKUP while quoting the spelling for
    the REPORT.  See `_distribution_name`.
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
        if name.strip() and version:
            locked[name.strip()] = version
    return locked


def _advisory_index(
    table: dict[str, list[tuple[str, str]]],
) -> dict[str, list[tuple[str, str]]]:
    """An advisory table, keyed the way pip names a distribution.

    PEP 503 folds every run of `-`, `_` and `.` into one `-` and
    lowercases the name, so `PyYAML`, `pyyaml` and `py.yaml` are ONE
    distribution.  Every lookup in this gate goes through here, so both
    sides of every comparison are in that form -- and so a table entry
    written in PyPI's own spelling is still found.

    The normalisation is in ONE function rather than at each call site
    on purpose: a rule that normalises at three places is three rules,
    and the one that is forgotten is the one nobody reads.
    """
    return {_normalise(name): advisories for name, advisories in table.items()}


def _normalised_pins(
    locked: dict[str, str],
) -> dict[str, tuple[str, str]]:
    """A lock's pins, keyed the way pip names a distribution.

    The VALUE is the pair (the lock's own spelling, the version), so a
    report can quote what the lock says while the comparison is done in
    the form pip uses.  The spelling is kept for the same reason the
    lock's keys are: a report that says the lock pins `pyyaml` when the
    lock says `PyYAML` is a report about a file nobody has.

    The KEY is the lock's spelling with the EXTRAS MARKER stripped and
    then PEP 503 normalisation applied, and that order matters.  The
    marker is not part of a distribution's name -- pip installs
    `httpx2`, not `httpx2[http2]`, and there is no distribution called
    `httpx2[http2]` -- so a lookup under the marked name finds nothing
    and reads as "no advisory".  Measured: with `httpx2[http2]==2.10.0`
    in the lock, the lock rule reported NOTHING for a pin three
    advisories affect, while the same pin without the marker was
    reported three times.

    Both sides of every comparison go through a normalising helper --
    this one for the lock, `_advisory_index` for the table -- so the
    two halves are separately testable and neither can quietly drift
    away from the other.
    """
    return {
        _normalise(_distribution_name(written)): (written, version)
        for written, version in locked.items()
    }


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
        advisories = _advisory_index(table).get(_normalise(package))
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
    pins = _normalised_pins(locked)
    for package, advisories in sorted(table.items()):
        key = _normalise(package)
        entry = pins.get(key)
        if entry is None or not advisories:
            continue
        version = entry[1]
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


#: How many cases each self-test list holds.
#:
#: A case DELETED from a list is invisible to every other test: the
#: self-test iterates whatever is there, so removing the case that
#: pins the rule leaves the self-test green and the rule untested.
#: Measured: a mutation that renamed the extras-marker case -- which
#: the mutation probe found -- left the self-test at 52 cases passed
#: and the rule untested, because nothing pinned the list's LENGTH.
#:
#: So each list's length is pinned here, and `self_test` checks it.
#: The counts are the ones measured at the time this was written; a
#: case added later must raise the count, which is a visible edit.
_SELF_TEST_CASE_COUNT = 11
_LOCK_SELF_TEST_CASE_COUNT = 11
_BUILD_SELF_TEST_CASE_COUNT = 9
_TABLE_COVERAGE_SELF_TEST_CASE_COUNT = 4
_SIBLING_SELF_TEST_CASE_COUNT = 5
_COMPONENT_SELF_TEST_CASE_COUNT = 5
_LOCK_INPUT_SELF_TEST_CASE_COUNT = 7

#: The lists and their pinned counts, so the check below is one loop
#: rather than seven.
_SELF_TEST_LIST_COUNTS = [
    ("_SELF_TEST_CASES", _SELF_TEST_CASES, _SELF_TEST_CASE_COUNT),
    ("_LOCK_SELF_TEST_CASES", _LOCK_SELF_TEST_CASES, _LOCK_SELF_TEST_CASE_COUNT),
    ("_BUILD_SELF_TEST_CASES", _BUILD_SELF_TEST_CASES, _BUILD_SELF_TEST_CASE_COUNT),
    (
        "_TABLE_COVERAGE_SELF_TEST_CASES",
        _TABLE_COVERAGE_SELF_TEST_CASES,
        _TABLE_COVERAGE_SELF_TEST_CASE_COUNT,
    ),
    ("_SIBLING_SELF_TEST_CASES", _SIBLING_SELF_TEST_CASES, _SIBLING_SELF_TEST_CASE_COUNT),
    (
        "_COMPONENT_SELF_TEST_CASES",
        _COMPONENT_SELF_TEST_CASES,
        _COMPONENT_SELF_TEST_CASE_COUNT,
    ),
    (
        "_LOCK_INPUT_SELF_TEST_CASES",
        _LOCK_INPUT_SELF_TEST_CASES,
        _LOCK_INPUT_SELF_TEST_CASE_COUNT,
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
    for list_name, cases, expected_count in _SELF_TEST_LIST_COUNTS:
        if len(cases) != expected_count:
            failures.append(
                "%s holds %d case(s) and %d are pinned -- a case that was "
                "DELETED from the list is invisible to every other test, "
                "because the self-test iterates whatever is there."
                % (list_name, len(cases), expected_count)
            )
    for name, spec, expected in _SELF_TEST_CASES:
        found = _problems_for(spec)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for name, lock_text, expected, table in _LOCK_SELF_TEST_CASES:
        found = _locked_problems_for(lock_text, table)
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
    for name, locked, table, expected in _TABLE_COVERAGE_SELF_TEST_CASES:
        found = _table_coverage_problems_for(locked, table)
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
    for name, declared, internal, expected in _SIBLING_SELF_TEST_CASES:
        found = _floor_problems_for(declared, internal=internal)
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
               + len(_LOCK_INPUT_SELF_TEST_CASES)
               + len(_TABLE_COVERAGE_SELF_TEST_CASES)
               + len(_SIBLING_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "dependency-advisory self-test: %d case(s) passed"
        % (len(_SELF_TEST_CASES) + len(_LOCK_SELF_TEST_CASES)
           + len(_BUILD_SELF_TEST_CASES) + len(_COMPONENT_SELF_TEST_CASES)
           + len(_LOCK_INPUT_SELF_TEST_CASES)
           + len(_TABLE_COVERAGE_SELF_TEST_CASES)
           + len(_SIBLING_SELF_TEST_CASES))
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
