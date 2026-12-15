#!/usr/bin/env python3
"""Check that the BUILD environments are locked and that CI applies the lock.

THE DEFECT
----------
`pip install <component>` runs the build in an ISOLATED build environment,
and pip installs that environment's own requirements -- the build backend
-- FROM THE INDEX, resolving an open range.  Every component in this
repository declares:

    [build-system]
    requires = ["setuptools>=61"]

so `setuptools>=61` reaches the index on **every** CI run that installs a
component, and the version that arrives is whatever the index offers that
day.

This is a separate surface from the runtime's `requirements.lock`, and the
runtime's lock does not cover it: the lock covers the packages the
RUNTIME imports, and `setuptools` is not one of them -- `setuptools` lives
in the BUILD environment.  A lock that named only runtime packages would
leave the build environment open while looking closed.

`setuptools>=61` admits eleven published advisories, read from the OSV
API:

    POST https://api.osv.dev/v1/query
    {"package": {"name": "setuptools", "ecosystem": "PyPI"}}

    GHSA-27x4-j476-jp5f / PYSEC-2013-22  fixed in 0.7
    GHSA-r9hx-vwmv-q579 / PYSEC-2022-43012 fixed in 65.5.1
    GHSA-cx63-2mw6-8hw5 / PYSEC-2026-1918  fixed in 70.0.0
    GHSA-5rjg-fvgr-3xxf / PYSEC-2025-49     fixed in 78.1.1
    GHSA-h35f-9h28-mq5c / PYSEC-2026-3447  fixed in 83.0.0
    GHSA-xmj3-9gf7-h52w                     fixed in 84.1.0

A floor of 61 is below every one of them.

THE MECHANISM, MEASURED
-----------------------
`PIP_CONSTRAINT` does NOT reach pip's isolated build environment.  pip
26.2 removed it (pip's own NEWS: "Constraints files, including
`PIP_CONSTRAINT`, no longer affect isolated build environments.  Use
`--build-constraint` or the `PIP_BUILD_CONSTRAINT` environment variable
to constrain build dependencies instead.").  This was MEASURED, not read:
with `PIP_CONSTRAINT` set to an impossible version, the build environment
still installed `setuptools 84.2.1`; with `PIP_BUILD_CONSTRAINT` set to
the same file, the build failed with `ResolutionImpossible`.

`--build-constraint` and `PIP_BUILD_CONSTRAINT` both work, and both honour
the hashes: a build constraint whose hash does not match the artefact
fails the install with "THESE PACKAGES DO NOT MATCH THE HASHES FROM THE
REQUIREMENTS FILE".  That was also measured, on a copy, with a fresh pip
cache -- the first attempt appeared to pass because pip had the artefact
cached from an earlier run.

THE PART THAT NEARLY MADE THE WHOLE FIX A NO-OP
------------------------------------------------
Both of those mechanisms only EXIST from pip 25.3 (2025-10-24).  On an
older pip:

  * the ENVIRONMENT VARIABLE is IGNORED SILENTLY -- the install succeeds
    with the build backend resolved from the index and the log says
    nothing at all;
  * the CLI FLAG is REFUSED -- "no such option: --build-constraint",
    exit 2.

Measured, with the constraint naming an impossible `setuptools==1.0`:

    pip 25.0.1   env var: ignored (exit 0)      flag: refused (exit 2)
    pip 25.1.1   env var: ignored (exit 0)      flag: refused (exit 2)
    pip 25.2     env var: ignored (exit 0)      flag: refused (exit 2)
    pip 25.3     env var: honoured (exit 1)     flag: honoured (exit 1)
    pip 26.3.1   env var: honoured (exit 1)     flag: honoured (exit 1)

CI runs Python 3.12, and CPython 3.12's `ensurepip` bundles pip 25.0.1
(`_PIP_VERSION = "25.0.1"` in `Lib/ensurepip/__init__.py`).  So a job
that set only the environment variable would have had a build constraint
that was a NO-OP on every CI run -- the exact defect this gate exists to
close, reproduced by the fix.

So the flag is required, the environment variable is kept beside it as
the belt to the flag's braces, and the locked pip has to be installed
BEFORE the first build -- because the pip that honours the flag has to
exist before the flag is used.  All three are checked below.

WHAT THIS CHECK DOES
--------------------
1. Every build requirement any component declares must be covered by the
   build-constraints lock: the locked version must satisfy the declared
   range, and every declared package must be pinned in the lock.
2. Every pin in the lock must carry at least one `--hash=sha256:` line.
3. Every locked version must exclude the versions the recorded advisories
   affect.
4. Every CI step that installs a component must have
   `PIP_BUILD_CONSTRAINT` set to the lock -- at the step or at the job
   level -- AND must carry the `--build-constraint` flag naming the lock.
5. Every CI step that installs pip must install it from the lock with
   `--require-hashes`.
6. Every job that builds a component must install pip from the lock
   BEFORE it builds: the pip that honours the flag has to exist first.

Rule 4 is the one that matters most: a lock nothing applies is a note,
and a constraint an old pip ignores is a note written in a mechanism that
looks load-bearing.

WHAT THIS CHECK DOES NOT DO
---------------------------
It does not check the components' RUNTIME dependencies.  That is
`scripts/check-dependency-advisories.py` and `scripts/check-lockfile-drift.py`,
which settle the runtime's own surface.

It does not lock the components' sibling dependencies.  Those are this
repository's own packages, installed by local path from the checkout;
there is no published version of them to pin.

Run: python3 scripts/check-build-constraints.py
"""
from __future__ import annotations

import os
import re
import sys
import tomllib
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - the gate's own dependency
    yaml = None

try:
    from packaging.requirements import Requirement
    from packaging.version import Version
except ImportError:  # pragma: no cover - the gate's own dependency
    Requirement = None
    Version = None

REPO = Path(__file__).resolve().parent.parent

#: The components that ship a wheel, and so have a build environment.
#: The components whose build environment this gate governs.
#:
#: DERIVED from the tree, not hand-written.  A hand-written list is a
#: list that stops naming what is there: measured, a component ADDED to
#: the tree with `[build-system] requires = ["setuptools>=61"]` -- the
#: exact CI-27 defect, an open range that admits nine advisories -- was
#: GREEN in this gate and in the advisory gate, because neither of them
#: read a component it did not already know about.
#:
#: The hand-written list survives as the FALLBACK, for a tree whose
#: components directory cannot be read.
COMPONENTS = (
    "northstar-agent-runtime",
    "northstar-agent-interop",
    "northstar-host",
    "northstar-run-contract",
    "northstar-run-evidence",
    "northstar-durable-run",
)

#: The directory the components live in.
COMPONENT_DIR = REPO / "components"


def _components() -> list[str]:
    """Every component directory that has a `pyproject.toml`.

    DERIVED from the tree, so a component added later is governed
    without anyone editing this file.
    """
    if not COMPONENT_DIR.is_dir():
        return list(COMPONENTS)
    found = sorted(
        path.parent.name for path in COMPONENT_DIR.glob("*/pyproject.toml")
    )
    return found or list(COMPONENTS)

#: The build-constraints lock, and the input it is compiled from.
#:
#: They are at the REPOSITORY ROOT, not in the runtime's directory, because
#: the build environment is not the runtime's: the lock covers every
#: component that ships a wheel.
LOCK = REPO / "build-constraints.lock"
LOCK_INPUT = REPO / "build-constraints.in"

#: The advisories that affect a build dependency, and the version that
#: fixes each one.  Read from the OSV API; see the module docstring.
#:
#: `package -> [(advisory id, fixed version)]`
#:
#: THIS IS A SECOND RECORD, AND IT IS NOW CHECKED AGAINST THE FIRST.
#:
#: The record of record is `BUILD_ADVISORIES` in
#: `scripts/check-dependency-advisories.py`, because that is the table
#: `scripts/refresh-advisory-table.py` writes -- it is the one a COMMAND
#: keeps current.  This table was a second, hand-maintained copy of the
#: same fact, and a second copy can drift: measured, a drift between
#: them was invisible to BOTH gates.  A refresh that corrected
#: setuptools' newest fix from 84.1.0 to 84.2.0 in the advisory gate's
#: table left this one at 84.1.0 -- and the components declare
#: `setuptools>=84.1.0`, so the range admitted a version the fresh
#: table calls vulnerable, this table's floor rule cleared it, and the
#: advisory gate never reads a component's `build-system.requires` at
#: all.  Both gates exited 0.
#:
#: So the two are now compared by `_table_agreement_problems`, and a
#: disagreement is reported by both gates rather than resolved by
#: whoever ran last.
#:
#: The PYSEC entries are here and NOT in the advisory gate's table, and
#: that is deliberate rather than a drift: a PYSEC entry is the SAME
#: advisory under its other identifier, so recording both would
#: double-count every one of them.  The agreement rule compares the
#: GHSA advisories -- the two records of the same advisory -- and
#: reports the PYSEC entries as an INFORMATION, not a problem.
ADVISORIES: dict[str, list[tuple[str, str]]] = {
    "setuptools": [
        ("GHSA-27x4-j476-jp5f", "0.7"),
        ("PYSEC-2013-22", "0.7"),
        ("GHSA-r9hx-vwmv-q579", "65.5.1"),
        ("PYSEC-2022-43012", "65.5.1"),
        ("GHSA-cx63-2mw6-8hw5", "70.0.0"),
        ("PYSEC-2026-1918", "70.0.0"),
        ("GHSA-5rjg-fvgr-3xxf", "78.1.1"),
        ("PYSEC-2025-49", "78.1.1"),
        ("GHSA-h35f-9h28-mq5c", "83.0.0"),
        ("PYSEC-2026-3447", "83.0.0"),
        ("GHSA-xmj3-9gf7-h52w", "84.1.0"),
    ],
    # `pip` had an EMPTY list here, which reads as "looked up, nothing
    # affects it".  OSV reports THIRTEEN advisories for pip, the newest
    # fixed in 26.2.0; the lock pins 26.3.1, so the pin excludes them
    # all -- but the RECORD said nothing, and an empty list in a table
    # whose entries are otherwise all real advisories is a false
    # clearance rather than a record.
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
    # `pyyaml` has EIGHT published advisories and was in NO table at
    # all: the advisory gate read the runtime's requirement files and
    # this gate read its own lock, and `pyyaml` sat in the gap between
    # them.  The lock pins 6.0.3, above every fix version.
    "pyyaml": [
        ("GHSA-rprw-h62v-c2w7", "5.1"),
        ("GHSA-3pqx-4fqf-j49f", "5.2"),
        ("GHSA-6757-jp84-gxfx", "5.3.1"),
        ("GHSA-8q59-q68h-6hv4", "5.4"),
    ],
    # `packaging` has NO published advisory.  It is listed with an
    # empty list so that its ABSENCE is a claim about a lookup rather
    # than a silence.
    "packaging": [],
}


#: The advisory gate, whose `BUILD_ADVISORIES` is the RECORD OF RECORD
#: for the build surface -- the table `scripts/refresh-advisory-table.py`
#: writes.
ADVISORY_GATE = REPO / "scripts" / "check-dependency-advisories.py"


def _load_advisory_gate():
    """The advisory gate module, loaded from its path.

    Its filename carries a hyphen, so it cannot be imported by name; it
    is loaded the way a script is.

    A refusal rather than a fallback: if the gate cannot be loaded,
    this gate cannot know what the record says, and a fallback table
    would be a THIRD copy of the fact -- which is the defect this
    slice is about.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "dependency_advisories", ADVISORY_GATE
    )
    if spec is None or spec.loader is None:
        raise ImportError("the advisory gate has no loader: %s" % ADVISORY_GATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _record_table() -> dict[str, list[tuple[str, str]]] | None:
    """The advisory gate's `BUILD_ADVISORIES`, or None if it cannot be read.

    None means "the record could not be read", and the caller reports
    that -- it does NOT mean "no advisories".  A record that cannot be
    read is not a clearance.
    """
    try:
        gate = _load_advisory_gate()
    except Exception:
        return None
    table = getattr(gate, "BUILD_ADVISORIES", None)
    if not isinstance(table, dict):
        return None
    return table


def _ghsa_only(
    table: dict[str, list[tuple[str, str]]],
) -> dict[str, dict[str, str]]:
    """A table reduced to the GHSA advisories, by normalised name.

    The PYSEC entries are dropped, because a PYSEC entry is the SAME
    advisory under its other identifier: keeping both would compare one
    advisory with itself and call the agreement a disagreement.

    The VALUE is the fix version, so two records of the same advisory
    with DIFFERENT fix versions are a disagreement too -- and that is
    the disagreement that mattered.
    """
    reduced: dict[str, dict[str, str]] = {}
    for name, advisories in table.items():
        entries: dict[str, str] = {}
        for advisory in advisories:
            identifier, fixed = advisory[0], advisory[1]
            if not str(identifier).startswith("GHSA-"):
                continue
            entries[str(identifier)] = str(fixed)
        reduced[_normalise(name)] = entries
    return reduced

#: The workflows that install or build this repository's components.
#:
#: EVERY workflow, not just the test one.  A gate that reads one
#: workflow leaves the others unchecked, and the unchecked one was
#: `release.yml` -- the workflow that builds the wheels that are
#: PUBLISHED.  The list is derived from the directory, so a workflow
#: added later is covered without editing this file.
WORKFLOW_DIR = REPO / ".github" / "workflows"


def _workflow_paths() -> list[Path]:
    """Every workflow file, sorted, so a report is stable."""
    if not WORKFLOW_DIR.is_dir():
        return []
    return sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


# --------------------------------------------------------------------------
# Reading the lock.
# --------------------------------------------------------------------------


def _absent_surface_problems() -> list[str]:
    """Every governed surface that is not there.

    A gate that reports its property over a surface that is NOT THERE has
    established nothing.  Measured, before this rule: with `components/`
    deleted from the tree, the gate printed "every component's build
    environment is locked to a hashed version" and exited 0 -- over no
    components at all.
    """
    found: list[str] = []
    if not COMPONENT_DIR.is_dir():
        found.append(
            "the components directory does not exist, so no component's "
            "build environment could be checked. A gate that reports its "
            "property over a surface that is not there has established "
            "nothing."
        )
    elif not _components():
        found.append(
            "the components directory contains no component with a "
            "pyproject.toml, so no build environment could be checked."
        )
    return found


def _normalise(name: str) -> str:
    """A package name in the form pip writes it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_lock(text: str) -> dict[str, tuple[str, int]]:
    """The pins in a lock file, as ``name -> (version, hash count)``.

    A pin line is ``name==version``; the marker lines (``--index-url``,
    ``--hash=...``) are not pins and are skipped.
    """
    locked: dict[str, tuple[str, int]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            if current is not None and "--hash=sha256:" in line:
                version, count = locked[current]
                locked[current] = (version, count + 1)
            continue
        if "==" not in line:
            continue
        name, _, version = line.partition("==")
        version = version.split()[0].strip()
        if not name.strip() or not version:
            continue
        current = _normalise(name.strip())
        locked[current] = (version, 0)
    return locked


def _declared_build_requires() -> dict[str, list[tuple[str, str]]]:
    """Every component's declared build requirements.

    As ``package -> [(specifier, component)]``, so a package that six
    components all declare is reported once, with the components named.

    A manifest that CANNOT BE READ is skipped here and reported by
    ``_component_surface_problems_for``: this function answers "what is
    declared", and a manifest it could not read has not declared
    anything -- which is an absence, not an answer.  The two rules read
    the same files, and each reports what it can actually see.
    """
    found: dict[str, list[tuple[str, str]]] = {}
    for component in _components():
        pyproject = COMPONENT_DIR / component / "pyproject.toml"
        if not pyproject.exists():
            continue
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception:
            continue
        requires = config.get("build-system", {}).get("requires", [])
        for spec in requires:
            key = _normalise(_package_name(spec))
            found.setdefault(key, []).append((spec, component))
    return found


def _component_build_surfaces() -> list[tuple[str, str, str | None]]:
    """Every component's BUILD SURFACE, as
    ``(component, specifier, source)``.

    ``source`` is the file the requirement was read from, or None when
    the component declares NO build system at all.

    The None is the point of this function.  pip's PEP 517 default for a
    project with no ``[build-system]`` section is
    ``setuptools>=40.8.0`` -- measured, from pip's own
    ``pip._internal.pyproject`` source -- so a component that declares
    no build system DOES declare one: the oldest backend pip will
    accept.  Reading that as "this component declares nothing" is
    reading an ABSENCE as an answer, and the answer it gives is the
    one that admits every published setuptools advisory.

    Measured, before this rule: removing a component's
    ``[build-system]`` section left BOTH gates exiting 0.
    """
    surfaces: list[tuple[str, str, str | None]] = []
    for component in _components():
        pyproject = COMPONENT_DIR / component / "pyproject.toml"
        if not pyproject.exists():
            continue
        source = _source_label(pyproject)
        try:
            config = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except Exception as error:
            surfaces.append((
                component,
                "",
                "%s (which could not be read: %s)" % (source, error),
            ))
            continue
        build_system = config.get("build-system")
        if not isinstance(build_system, dict) or not build_system.get("requires"):
            surfaces.append((
                component,
                _PIP_DEFAULT_BUILD_REQUIRES[0],
                None,
            ))
            continue
        for spec in build_system["requires"]:
            surfaces.append((component, spec, source))
    return surfaces


def _source_label(path: Path) -> str:
    """A manifest's name, as the reader would recognise it.

    The path is written relative to the repository when it is inside
    it, and absolutely otherwise.  A manifest outside the repository
    is not an error -- a case may drive the rule over a scratch tree
    -- but `Path.relative_to` RAISES on such a path, so a rule that
    used it directly would crash exactly where a case needed it to
    work.
    """
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


#: The build requirement pip itself uses when a project declares none.
#:
#: pip's PEP 517 default, read from pip's own source
#: (``pip._internal.pyproject``): a project with no ``[build-system]``
#: section gets ``setuptools>=40.8.0``.  A floor that admits every
#: published setuptools advisory -- the newest fix is 84.1.0.
_PIP_DEFAULT_BUILD_REQUIRES = ("setuptools>=40.8.0",)


def _package_name(spec: str) -> str:
    """The package a requirement names."""
    if Requirement is None:
        return spec.split(">=")[0].split("<")[0].split("==")[0].strip()
    return Requirement(spec).name


def _satisfies(spec: str, version: str) -> bool:
    """Whether ``version`` satisfies the requirement ``spec``."""
    if Requirement is None:
        return True
    try:
        requirement = Requirement(spec)
        return requirement.specifier.contains(Version(version), prereleases=True)
    except Exception:
        return False


# --------------------------------------------------------------------------
# The rules.
# --------------------------------------------------------------------------


def lock_problems(
    lock_text: str,
    declared: dict | None = None,
) -> list[str]:
    """Every way the lock does not cover the declared build requirements.

    The declared set is a PARAMETER so that a case can drive the rule
    over a declaration set the repository does not have -- several
    components declaring one package at DIFFERENT floors, which is the
    shape the rule's first-declaration-only bug could not see.
    """
    problems: list[str] = []
    locked = _parse_lock(lock_text)
    if not locked:
        return [
            "the build-constraints lock pins nothing, so the build "
            "environment resolves its backend from the index on every run"
        ]
    if declared is None:
        declared = _declared_build_requires()
    if not declared:
        # A gate that finds no component to check has checked nothing, and
        # a check that checks nothing passes.  This is the state a copy of
        # the tree without the components' sources would produce, and it
        # must fail loudly rather than report green.
        return [
            "no component's build requirements could be read, so there was "
            "nothing to check the lock against. A gate that checks nothing "
            "passes, and a pass that means nothing is not a pass."
        ]
    for key, declarations in sorted(declared.items()):
        # EVERY declaration is checked, not only the first one.
        #
        # Measured, before this fix: six components declared
        # `setuptools>=84.1.0` and one declared `setuptools>=90.0.0`,
        # and the lock pins 84.2.1.  The rule checked only the FIRST
        # declaration -- the alphabetically first component's -- so the
        # fifth component's stricter floor was invisible and the gate
        # exited 0, saying every component's build environment was
        # locked to a hashed version.  A rule that checks one of six
        # declarations has checked one sixth of what it claims.
        #
        # And the report names the components that declare the
        # requirement and the requirement THEY declare.  The old report
        # named every component and quoted ONE component's
        # specifier, so a reader was told the host declared a range it
        # does not declare.
        # One report per PACKAGE, but every declaration is checked and
        # every component is named with the requirement IT declares.
        # A report that lists six components and quotes one component's
        # specifier tells a reader that all six declare it.
        detail = "; ".join(
            "%s declares %r" % (component, spec)
            for spec, component in declarations
        )
        if key not in locked:
            problems.append(
                "no version of %s is pinned in the build-constraints lock, "
                "but %s. The build environment therefore resolves it from "
                "the index on every run." % (key, detail)
            )
            continue
        version, hash_count = locked[key]
        unsatisfied = [
            (component, spec)
            for spec, component in declarations
            if not _satisfies(spec, version)
        ]
        if unsatisfied:
            problems.append(
                "the build-constraints lock pins %s==%s, which does NOT "
                "satisfy every declaration of it: %s. The lock and the "
                "declaration disagree, and the build environment is "
                "installed from the lock."
                % (
                    key,
                    version,
                    "; ".join(
                        "%s declares %r" % (component, spec)
                        for component, spec in unsatisfied
                    ),
                )
            )
        if hash_count == 0:
            problems.append(
                "the build-constraints lock pins %s==%s with no --hash "
                "line. A pin without a hash is a version, not an artefact: "
                "the same version can be re-uploaded under a different "
                "hash, and the lock would accept it." % (key, version)
            )
    problems.extend(declaration_problems())
    return problems


def declaration_problems(declared: dict | None = None) -> list[str]:
    """Every DECLARED build range that admits a version an advisory affects.

    The advisory rule above reads the LOCK.  It says nothing about the
    DECLARATION, and the declaration is what a build resolves against
    when the constraint is not applied -- which is every build outside
    this repository's CI, and every build inside it if the constraint is
    ever dropped.

    So the declaration is checked on its own terms: the range must not
    admit any version the recorded advisories affect.  For a `>=` floor
    that means the floor itself must be at or above the newest fix.

    This is the rule that catches RE-WIDENING.  Without it, changing
    `setuptools>=84.1.0` back to `setuptools>=61` leaves every other
    rule satisfied -- the lock still pins a safe version, the lock still
    satisfies the range, the lock still carries hashes -- so the gate
    reads green on a widened declaration.  A widening is the one edit
    that makes the lock stop mattering, so it is the edit that has to
    fail.
    """
    problems: list[str] = []
    if declared is None:
        declared = _declared_build_requires()
    for key, declarations in sorted(declared.items()):
        advisories = ADVISORIES.get(key, [])
        if not advisories:
            continue
        for spec, component in declarations:
            floor = _declared_floor(spec)
            if floor is None:
                problems.append(
                    "%s declares the build requirement %r, whose lower "
                    "bound this check could not read, so no advisory could "
                    "be checked against it. (declared by: %s)"
                    % (component, spec, component)
                )
                continue
            for advisory, fixed in advisories:
                if floor < Version(fixed):
                    problems.append(
                        "%s declares the build requirement %r, whose lower "
                        "bound %s is below %s, the version that fixes %s. The "
                        "declaration admits a build backend with a known "
                        "defect, and the constraint that excludes it is a "
                        "CI setting rather than the component's own "
                        "contract."
                        % (component, spec, floor, fixed, advisory)
                    )
    return problems


def _declared_floor(spec: str) -> Version | None:
    """The lowest version a declared requirement admits.

    For `>=X` that is X.  For `==X` it is X.  For a range with no lower
    bound -- `*`, or `>X` -- there is no floor, and `None` says so: the
    range admits everything below the first advisory's fix, so the
    declaration cannot be shown to exclude it.
    """
    if Requirement is None or Version is None:
        return None
    try:
        requirement = Requirement(spec)
    except Exception:
        return None
    for specifier in requirement.specifier:
        if specifier.operator in (">=", "==", "~="):
            try:
                return Version(specifier.version)
            except Exception:
                return None
        if specifier.operator == ">":
            try:
                return Version(specifier.version) + 1
            except Exception:
                return None
        if specifier.operator == "<":
            return None
    return None


#: The sentinel for "read it from the tree".  It is not `None`, because
#: `None` means "the record could not be read" -- a different thing
#: entirely, and a thing the rule must report rather than treat as an
#: answer.  A sentinel that collides with a value is a sentinel that
#: hides one of the two cases.
_READ_FROM_TREE = object()


def _component_surface_problems_for(
    surfaces: list[tuple[str, str, str | None]] | None = None,
    table: dict[str, list[tuple[str, str]]] | None = _READ_FROM_TREE,
) -> list[str]:
    """Every component whose build requirement is not covered.

    The COMPONENT surface is a THIRD declaration surface, and it was
    the one nothing governed:

    - the runtime's requirement files, read by the advisory gate;
    - ``build-constraints.in``, read by the advisory gate's build
      surface;
    - every component's own ``build-system.requires`` -- which pip
      resolves in the isolated build environment of every
      ``pip install`` of that component.

    The third surface was governed by a FLOOR rule only, and a floor
    rule says nothing about a package it does not know.  So a
    component could declare a build requirement on a package that no
    advisory table names, and the gate would read green: the floor
    rule skipped it (``if not advisories: continue``), because a
    package with no advisories looks exactly like a package nobody
    checked.

    Two rules close that.

    1. **A build requirement on a package the record of record does
       not name is a problem.** The record is the table of what was
       looked up; a package that is not in it was never looked up.
    2. **A component that declares NO build system is a problem.**
       pip's own default for such a project is
       ``setuptools>=40.8.0`` -- a floor below every published
       setuptools advisory -- so "this component declares nothing" is
       not an answer, it is the loosest answer there is.

    The table is the RECORD OF RECORD, so this rule cannot drift from
    the table the refresh command writes: a package the command adds
    to the record is a package this rule stops complaining about, and
    a package the command's record does not name is a package this
    rule reports.
    """
    if surfaces is None:
        surfaces = _component_build_surfaces()
    if table is _READ_FROM_TREE:
        table = _record_table()
    if table is None:
        return [
            "the advisory gate (%s) could not be read, so the components' "
            "declared build requirements could not be checked against the "
            "record of record. A record that cannot be read is not a "
            "clearance." % ADVISORY_GATE
        ]
    named = {_normalise(name) for name in table}
    reduced = _ghsa_only(table)
    found: list[str] = []
    for component, spec, source in surfaces:
        if not spec:
            found.append(
                "%s's build requirements could not be read (%s), so no "
                "advisory could be checked against them. A requirement "
                "that could not be read is not a requirement that is "
                "safe." % (component, source)
            )
            continue
        key = _normalise(_package_name(spec))
        if source is None:
            # This component declares NO build system, so pip builds it
            # with its own default.  The default is the defect here, and
            # it is checked against the record's fix versions -- NOT
            # merely against the record's package set, because the
            # default's package (setuptools) IS named by the record, so
            # a coverage check alone would pass it.
            advisories = reduced.get(key, {})
            fixes = sorted(advisories.values())
            newest = fixes[-1] if fixes else None
            floor = _declared_floor(spec)
            if floor is None:
                found.append(
                    "%s declares no build system, so pip builds it with "
                    "its own default backend requirement %r, whose lower "
                    "bound this check could not read. A component that "
                    "declares no build system is a component whose build "
                    "environment is resolved from the index, unchecked."
                    % (component, spec)
                )
                continue
            if newest is not None and floor < Version(newest):
                found.append(
                    "%s declares no build system, so pip builds it with "
                    "its own default backend requirement %r. That default's "
                    "floor is %s, which is below %s -- the version that "
                    "fixes the newest recorded %s advisory. A component "
                    "that declares no build system is a component whose "
                    "build environment is resolved from the index, "
                    "unchecked." % (component, spec, floor, newest, key)
                )
            continue
        if key in named:
            continue
        found.append(
            "%s declares the build requirement %r, which is not named by "
            "the record of record (%s). The record is the table of what "
            "was looked up, so a build requirement that is not in it is "
            "a build requirement nobody checked -- and pip installs it "
            "in the isolated build environment of every install of this "
            "component. (declared by: %s)"
            % (component, spec, ADVISORY_GATE.name, source)
        )
    return found


def _table_agreement_problems_for(
    mine: dict[str, list[tuple[str, str]]] | None = None,
    record: dict[str, list[tuple[str, str]]] | None = _READ_FROM_TREE,
) -> list[str]:
    """The problems where this gate's table and the RECORD disagree.

    The two tables are two records of one fact -- the advisories that
    affect the build surface -- and they are maintained differently:
    the record in the advisory gate is written by a COMMAND, and this
    one is written by hand.  A second record that can drift is a
    record whose truth depends on which one a reader opens first.

    Measured: the disagreement was invisible to BOTH gates.  A refresh
    that corrected setuptools' newest fix from 84.1.0 to 84.2.0 in the
    advisory gate's table left this one at 84.1.0; the components
    declare `setuptools>=84.1.0`, so the range admitted 84.1.0 -- a
    version the fresh record calls vulnerable -- this table's floor
    rule cleared it, and the advisory gate does not read a component's
    `build-system.requires` at all.  Both gates exited 0.

    So the two are compared here, and the comparison is by ADVISORY ID
    and FIX VERSION, not by a count: a table that gained an advisory,
    lost one, or moved a fix version is a disagreement, and each of
    those is a different mistake with a different fix.

    The PYSEC entries are not disagreements: a PYSEC entry is the SAME
    advisory under its other identifier, so the advisory gate records
    it once and this gate records it twice.  That difference is
    reported as INFORMATION, because it explains itself -- but it is
    reported, so a reader is not left to find it.

    The tables are passed in rather than read from the tree, so a case
    can drive the rule over a disagreement the repository does not have.
    A rule that can only be exercised against the real tree is a rule
    whose coverage is a claim.
    """
    if mine is None:
        mine = ADVISORIES
    if record is _READ_FROM_TREE:
        record = _record_table()
    if record is None:
        # The record could not be read.  That is NOT "no advisories":
        # it is a record this gate cannot compare against, and a record
        # that cannot be read is not a clearance.
        return [
            "the advisory gate (%s) could not be read, so the advisories "
            "that affect the build surface could not be compared against "
            "the record of record. A record that cannot be read is not a "
            "clearance, and this gate's own table is a second copy that "
            "can drift." % ADVISORY_GATE
        ]

    mine_reduced = _ghsa_only(mine)
    record_reduced = _ghsa_only(record)

    found: list[str] = []
    for key in sorted(set(mine_reduced) | set(record_reduced)):
        mine_entries = mine_reduced.get(key)
        record_entries = record_reduced.get(key)
        # Each message says WHICH copy holds the fact, and the two
        # messages are worded so that a reader -- and a test -- can tell
        # them apart.  Two reports that name the same two copies in the
        # same order are indistinguishable, and an indistinguishable
        # pair cannot be checked.
        if mine_entries is None:
            found.append(
                "this gate's advisory table does not name %s, but the "
                "record of record (%s) does. Two records of one fact that "
                "disagree about which packages the fact covers is a record "
                "whose truth depends on which one a reader opens first."
                % (key, ADVISORY_GATE.name)
            )
            continue
        if record_entries is None:
            found.append(
                "the record of record (%s) does not name %s, but this "
                "gate's advisory table does. The record of record is the "
                "table a command writes, so this table names a package "
                "the command's record does not -- and a package in one "
                "table and not the other is a package one of the two "
                "gates never checked." % (ADVISORY_GATE.name, key)
            )
            continue
        for identifier in sorted(set(mine_entries) | set(record_entries)):
            mine_fix = mine_entries.get(identifier)
            record_fix = record_entries.get(identifier)
            # Each of the three states below is reported by its OWN
            # branch, and each branch ends the comparison for this
            # identifier.  A missing entry is NOT a disagreement about a
            # fix version: a version of None is not a version, so if the
            # missing-entry branches fell through to the version
            # comparison, a missing advisory would be reported as a
            # version disagreement and the report would name "None" as
            # the fix version -- and the branch that detects it would
            # be masked by a branch that merely mentions it.
            if mine_fix is None:
                found.append(
                    "the record of record (%s) records %s's %s, but this "
                    "gate's advisory table does not. An advisory the "
                    "command's record knows about and this gate does "
                    "not is an advisory this gate never checks the build "
                    "surface against."
                    % (ADVISORY_GATE.name, key, identifier)
                )
                continue
            if record_fix is None:
                found.append(
                    "this gate's advisory table records %s's %s, but the "
                    "record of record (%s) does not. The record of "
                    "record is written by a command; this one is "
                    "written by hand, and a hand-written copy of a "
                    "command's record is a copy that drifts."
                    % (key, identifier, ADVISORY_GATE.name)
                )
                continue
            # Both entries are present here.  The condition says so
            # explicitly rather than relying on the two branches above:
            # if a missing entry ever fell through to this comparison,
            # a MISSING advisory would be reported as a disagreement
            # about a fix version, and the version it disagrees about
            # would be None -- a version that is not a version.  A
            # masked branch is a branch nobody measured.
            if mine_fix is not None and record_fix is not None \
                    and mine_fix != record_fix:
                found.append(
                    "this gate's advisory table records %s's %s as fixed "
                    "in %s, and the record of record (%s) records it as "
                    "fixed in %s. Two records of one fact that disagree "
                    "about the fix version give two gates two verdicts on "
                    "the same pin." % (key, identifier, mine_fix,
                                       ADVISORY_GATE.name, record_fix)
                )
    return found


def _table_coverage_problems_for(table: dict[str, list] | None = None) -> list[str]:
    """The table-coverage problems for one crafted table.

    The table is passed in so a case can delete an entry and see the
    rule fire.  A rule that can only be exercised against the real
    table is a rule whose coverage is a claim.
    """
    if table is None:
        table = ADVISORIES
    problems: list[str] = []
    locked = _parse_lock(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}
    named = {_normalise(name) for name in table}
    for key in sorted(locked):
        if key in named:
            continue
        problems.append(
            "the build-constraints lock pins %s, which is not named by "
            "the advisory table. A package that is not in the table is a "
            "package nobody checked, and this one is installed from the "
            "index by every CI job." % key
        )
    for name in sorted(table):
        key = _normalise(name)
        if key not in locked:
            problems.append(
                "the advisory table names %s, which the build-constraints "
                "lock does not pin. A table entry for a package the lock "
                "does not install is a record of a lookup that no longer "
                "matches what CI installs." % name
            )
    return problems


def _table_coverage_problems() -> list[str]:
    """Every package the lock pins that the advisory table does not name.

    A table entry that is DELETED is invisible to every other rule: an
    advisory rule reads the table and finds nothing to say, and a lock
    rule reads the lock and finds a pin that satisfies the declared
    range.  So removing `packaging` from the table -- the exact shape
    of the CI-31 finding -- leaves the gate green.

    This rule closes that: every package the lock pins must be named by
    the table, and an empty entry must MEAN "no advisory applies", which
    is a claim about a lookup rather than a silence.
    """
    problems: list[str] = []
    locked = _parse_lock(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}
    for key in sorted(locked):
        if key in {_normalise(name) for name in ADVISORIES}:
            continue
        problems.append(
            "the build-constraints lock pins %s, which is not named by "
            "the advisory table. A package that is not in the table is a "
            "package nobody checked, and this one is installed from the "
            "index by every CI job." % key
        )
    for name in sorted(ADVISORIES):
        key = _normalise(name)
        if key not in locked:
            problems.append(
                "the advisory table names %s, which the build-constraints "
                "lock does not pin. A table entry for a package the lock "
                "does not install is a record of a lookup that no longer "
                "matches what CI installs." % name
            )
    return problems


def advisory_problems(lock_text: str) -> list[str]:
    """Every lock pin that names a version the advisories affect."""
    problems: list[str] = []
    locked = _parse_lock(lock_text)
    for package, advisories in sorted(ADVISORIES.items()):
        key = _normalise(package)
        if key not in locked or not advisories:
            continue
        version = locked[key][0]
        try:
            pinned = Version(version)
        except Exception:
            problems.append(
                "the build-constraints lock pins %s==%s, which is not a "
                "version this check could compare, so no advisory could be "
                "checked against it." % (package, version)
            )
            continue
        for advisory, fixed in advisories:
            if pinned < Version(fixed):
                problems.append(
                    "the build-constraints lock pins %s==%s, and %s affects "
                    "every version of %s below %s, which is the version "
                    "that fixes it. The build environment is installed from "
                    "this lock, so %s is the version the build runs on."
                    % (package, version, advisory, package, fixed, version)
                )
    return problems


def _logical_lines(body: str) -> list[str]:
    """The body as logical lines, with shell continuations joined.

    A shell command wrapped with a trailing backslash is ONE command
    spread over several physical lines.  Classifying physical lines
    separately means a classifier sees `python -m pip wheel` on one line
    and `components/$component` on the next, and matches neither the
    command nor its target.  That is how the release workflow's wheel
    build stayed invisible to the gate: the flag and the component were
    on different lines, and the line with the component had no "pip" on
    it at all.
    """
    lines: list[str] = []
    buffer = ""
    for raw in body.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        lines.append(buffer + stripped)
        buffer = ""
    if buffer:
        lines.append(buffer)
    return lines


def _steps_of(workflow: dict):
    """Every step in a workflow, as ``(job name, step name, step, job)``."""
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            yield job_name, step.get("name") or step.get("uses") or "?", step, job


def workflow_problems(workflow: dict, workflow_name: str = "?") -> list[str]:
    """Every CI step that installs a component without the lock applied.

    `workflow_name` is the FILE the workflow came from, so a problem
    says which file has the gap.  Without it a report names a step but
    not the workflow it lives in, and the reader has to go and find it.
    """
    problems: list[str] = []
    for job_name, name, step, job in _steps_of(workflow):
        body = step.get("run") or ""
        if not isinstance(body, str):
            continue
        env = dict(job.get("env") or {})
        env.update(step.get("env") or {})
        if _installs_a_component(body):
            constraint = str(env.get("PIP_BUILD_CONSTRAINT", ""))
            if not constraint:
                problems.append(
                    "the step %r in job %r of workflow %r installs a component "
                    "without setting PIP_BUILD_CONSTRAINT. pip installs the build "
                    "backend from the index, resolving an open range, so "
                    "the build environment is not the one this repository "
                    "pinned." % (name, job_name, workflow_name)
                )
            elif "build-constraints.lock" not in constraint:
                problems.append(
                    "the step %r in job %r of workflow %r sets PIP_BUILD_CONSTRAINT "
                    "to %r, which does not name the build-constraints lock. "
                    "The constraint is not the lock."
                    % (name, job_name, workflow_name, constraint)
                )
            # The environment variable alone is NOT enough, and this is
            # the rule that would have caught the defect it was written
            # for.  `PIP_BUILD_CONSTRAINT` only exists from pip 25.3, and
            # an older pip IGNORES IT SILENTLY: the install succeeds with
            # the build backend resolved from the index and the log says
            # nothing.  Measured: pip 25.0.1 and 25.2 built a component
            # successfully with a constraint naming an impossible
            # setuptools; pip 25.3 refused the same constraint.  The
            # runner's Python 3.12 ships pip 25.0.1.
            #
            # The CLI flag `--build-constraint` is what cannot be ignored:
            # an old pip REFUSES it ("no such option", exit 2).  So the
            # flag is required, and the environment variable is kept as
            # the belt to the flag's braces.
            if "--build-constraint" not in body:
                problems.append(
                    "the step %r in job %r of workflow %r installs a component "
                    "without the --build-constraint flag. PIP_BUILD_CONSTRAINT "
                    "only exists from pip 25.3, and an older pip ignores it "
                    "SILENTLY -- the install succeeds with the build "
                    "backend resolved from the index and the log says "
                    "nothing. The flag makes an old pip refuse instead."
                    % (name, job_name, workflow_name)
                )
            elif "build-constraints.lock" not in body:
                problems.append(
                    "the step %r in job %r of workflow %r passes --build-constraint "
                    "without naming the build-constraints lock. The "
                    "constraint is not the lock."
                    % (name, job_name, workflow_name)
                )
        if _installs_pip(body):
            if "build-constraints.lock" not in body:
                problems.append(
                    "the step %r in job %r of workflow %r installs pip without naming "
                    "the build-constraints lock. pip is the tool that "
                    "verifies every other lock, and it was itself an open "
                    "range resolved from the index."
                    % (name, job_name, workflow_name)
                )
            elif "--require-hashes" not in body:
                problems.append(
                    "the step %r in job %r of workflow %r installs pip from the "
                    "build-constraints lock without --require-hashes, so the "
                    "artefact's hash is not checked on the way in. pip is "
                    "the tool that verifies every other lock."
                    % (name, job_name, workflow_name)
                )
        for offender in _lock_paths_outside_the_job(
            body, job, name, job_name, workflow_name
        ):
            problems.append(offender)
        for offender in _install_from_the_index(body):
            problems.append(
                "the step %r in job %r of workflow %r installs from the "
                "index without a hashed lock: %r. An install from the "
                "index that is not pinned and not hashed is an open "
                "range -- the version that arrives is whatever the index "
                "offers that day. Install from one of the hashed locks "
                "with --require-hashes."
                % (name, job_name, workflow_name, offender)
            )
    problems.extend(_ordering_problems(workflow))
    return problems


def _ordering_problems(workflow: dict) -> list[str]:
    """Every job that builds a component without the locked pip installed first.

    `--build-constraint` only exists from pip 25.3, and the runner's
    Python 3.12 ships pip 25.0.1.  The flag makes the wrong pip FAIL
    rather than quietly do nothing -- which is the right failure, but it
    is still a failure, and a failure that stops the build is not a
    locked build.

    So the pip that honours the flag has to be installed first, and it
    has to be installed FROM the hashed lock.  A job that builds a
    component and never installs the locked pip is relying on whatever
    pip the runner happened to ship, and the runner's pip is an open
    range resolved from the index.
    """
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") or []
        builds_at = None
        locked_pip_at = None
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            body = step.get("run") or ""
            if not isinstance(body, str):
                continue
            if builds_at is None and _installs_a_component(body):
                builds_at = index
            if locked_pip_at is None and _installs_locked_pip(body):
                locked_pip_at = index
        if builds_at is None:
            continue
        if locked_pip_at is None:
            problems.append(
                "the job %r builds a component but never installs pip from "
                "the build-constraints lock. --build-constraint only exists "
                "from pip 25.3 and the runner's Python 3.12 ships pip "
                "25.0.1, so the flag makes the build FAIL rather than lock "
                "it. The locked pip has to be installed first."
                % job_name
            )
        elif locked_pip_at > builds_at:
            problems.append(
                "the job %r installs pip from the build-constraints lock at "
                "step %d but builds a component at step %d. The build runs "
                "with whatever pip the runner shipped, and that pip is an "
                "open range resolved from the index."
                % (job_name, locked_pip_at + 1, builds_at + 1)
            )
    return problems


def _installs_locked_pip(body: str) -> bool:
    """Whether a step's body installs pip FROM the build-constraints lock.

    The `--build-constraint <path>` argument names the lock, but the lock
    is not what is being installed -- so the argument is removed before
    the line is classified.  A component install that merely CONSTRAINS
    the build with the lock does not install pip.
    """
    for line in _logical_lines(body):
        if "pip install" not in line and "--upgrade pip" not in line:
            continue
        subject = re.sub(r"--build-constraint[= ]+\S+", "", line)
        if "build-constraints.lock" in subject:
            return True
    return False


def _installs_a_component(body: str) -> bool:
    """Whether a step's body installs one of this repository's components.

    A component install is `pip install` of a path in this repository, or
    of the component's own directory.  The runtime's own
    `pip install --require-hashes -r requirements.lock` is a DEPENDENCY
    install, not a component install -- but it builds nothing, so it is
    excluded either way.

    `pip wheel` counts too.  The release workflow BUILDS the published
    wheels with `pip wheel`, which runs the same isolated build
    environment as `pip install` and resolves the same open range of
    build backends.  A classifier that only knew the word "install"
    would see nothing in the workflow that produces the artefacts
    people download.
    """
    for line in _logical_lines(body):
        if "pip install" not in line and "pip wheel" not in line:
            continue
        # The `--build-constraint <path>` argument names the lock, but
        # the lock is not what is being INSTALLED -- the component is.
        # So the argument is removed before the line is classified;
        # otherwise every constrained install would look like a lock
        # install and no component install would ever be seen.
        subject = re.sub(r"--build-constraint[= ]+\S+", "", line)
        if "requirements.lock" in subject or "build-constraints.lock" in subject:
            continue
        if re.search(r"(^|\s)(\.|\.\./northstar-[a-z-]+)(\s|$|['\"]|;|&)", subject):
            return True
        if re.search(r"pip\s+install[^\n]*'\.\[[a-z]+\]'", subject):
            return True
        # `pip wheel` of a component directory: the release workflow
        # builds the six published wheels this way.  The component name
        # there is a SHELL VARIABLE (`components/$component`), so the
        # literal path is not in the command at all -- the names are in
        # the `for` list above it.  Both halves have to be looked for:
        # a `pip wheel` that reaches into `components/` and a `for`
        # list that names this repository's components.
        if "pip wheel" in line and re.search(r"components/", subject):
            # Either the component is named literally
            # (`components/northstar-run-contract`) or it is a shell
            # variable (`components/$component`) whose names live in the
            # `for` list above the command.  Both are a build of this
            # repository's components; only the second one has no
            # literal component name in the command at all.
            if re.search(r"components/northstar-[a-z-]+", subject):
                return True
            if re.search(r"components/\$", subject):
                for name in re.findall(r"northstar-[a-z-]+", body):
                    if name.startswith("northstar-"):
                        return True
    return False


def _installs_pip(body: str) -> bool:
    """Whether a step's body installs pip itself."""
    for line in _logical_lines(body):
        if "pip install" not in line and "--upgrade pip" not in line:
            continue
        # The `--build-constraint <path>` argument names the lock, but
        # the lock is not what is being installed, so it is removed
        # before the line is classified.
        subject = re.sub(r"--build-constraint[= ]+\S+", "", line)
        if "build-constraints.lock" in subject:
            continue
        if re.search(r"pip\s+install[^\n]*--upgrade\s+pip\b", subject):
            return True
        if re.search(r"pip\s+install[^\n]*\bpip\b", subject):
            return True
    return False


#: The lock files a CI step may name, with the repository-relative path
#: each one is at.
_LOCK_FILES = {
    "build-constraints.lock": "build-constraints.lock",
    "requirements.lock": "components/northstar-agent-runtime/requirements.lock",
}


def _job_working_directory(job: dict) -> str:
    """The directory a job's `run` steps start in, repository-relative.

    A job's `defaults.run.working-directory` is relative to the
    WORKSPACE ROOT, and a job that does not set one starts at the
    workspace root.  So the two are the same thing expressed two
    ways, and a rule that only understands one of them reads a path
    against the wrong base.
    """
    defaults = job.get("defaults") or {}
    run_defaults = defaults.get("run") or {}
    directory = str(run_defaults.get("working-directory") or "")
    return directory.strip().strip("/")


def _lock_paths_outside_the_job(
    body: str, job: dict, step_name: str, job_name: str, workflow_name: str
) -> list[str]:
    """The lock paths in a step that do not resolve inside the job.

    A step that installs from a lock names the lock by a PATH, and the
    path is resolved against the job's working directory.  A path that
    climbs out of the repository -- `../../build-constraints.lock` in a
    job that runs at the repository root -- names a file that is not
    there, and pip fails with a message about a missing file, which
    reads like a broken lock rather than a broken path.

    The path is resolved with the JOB's directory, not the
    repository's, because that is what the runner does.
    """
    problems: list[str] = []
    directory = _job_working_directory(job)
    for line in _logical_lines(body):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for lock_name in _LOCK_FILES:
            for match in re.finditer(re.escape(lock_name), line):
                # The path that names the lock: the whole path TOKEN
                # that ends with the file name.  Taking only the last
                # separator would drop the `../..` and turn a path
                # that climbs out of the repository into a bare file
                # name -- which is exactly the defect this rule is
                # here to catch.
                start = match.start()
                while start > 0 and line[start - 1] not in " \t'\"":
                    start -= 1
                path = line[start:match.end()].strip().strip("'\"")
                if not path:
                    continue
                # The path is resolved against the JOB's directory,
                # because that is the directory the runner is in.
                if "/" in path:
                    resolved = Path(path)
                elif directory:
                    resolved = Path(directory) / path
                else:
                    resolved = Path(path)
                if resolved.is_absolute():
                    continue
                try:
                    normalised = os.path.normpath(
                        str(Path(directory) / resolved) if directory
                        else str(resolved)
                    )
                except ValueError:
                    continue
                if normalised.startswith(".."):
                    problems.append(
                        "the step %r in job %r of workflow %r names the lock "
                        "%r as %r, which resolves OUTSIDE the repository "
                        "(the job runs in %r, so the path resolves to %r, "
                        "which does not exist). The lock is at %r. A path "
                        "that climbs out of the repository names a file "
                        "that is not there, and pip reports a missing file "
                        "rather than a wrong path."
                        % (step_name, job_name, workflow_name, lock_name,
                           path, directory or ".", normalised,
                           _LOCK_FILES[lock_name])
                    )
    return problems


#: The hashed locks a CI step may install FROM.  An install that names
#: one of these, with `--require-hashes`, is a verified artefact.
HASHED_LOCKS = ("build-constraints.lock", "requirements.lock")


def _install_from_the_index(body: str) -> list[str]:
    """The `pip install` lines in a step that install FROM THE INDEX.

    An install from the index is one that names no hashed lock.  Three
    shapes are exempt, and each for a stated reason:

    * a COMPONENT install -- this repository's own package, built from
      the checkout.  Its build environment is covered by the
      `--build-constraint` rule, which is a different surface.
    * a line that installs nothing from the index at all -- pip's own
      version banner, a `--dry-run`.
    * a line that names a hashed lock, or that carries
      `--require-hashes`.

    Everything else is an install from the index, and an install from
    the index that is not pinned and not hashed is an open range: the
    version that arrives is whatever the index offers that day.
    """
    offenders: list[str] = []
    for line in _logical_lines(body):
        if "pip install" not in line:
            continue
        # A COMMENT is not a command.  A shell comment -- a line whose
        # first non-blank character is `#` -- says what the code does
        # NOT do, and reading it as a command is how a rule starts
        # firing on the documentation of the thing it governs.
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        subject = re.sub(r"--build-constraint[= ]+\S+", "", line)
        # A component install: this repository's own code.
        if re.search(r"(^|\s)(\.|\.\./northstar-[a-z-]+)(\s|$|['\"]|;|&)", subject):
            continue
        if re.search(r"pip\s+install[^\n]*'\.\[[a-z]+\]'", subject):
            continue
        # A hashed lock, installed with its hashes checked.
        if any(lock in subject for lock in HASHED_LOCKS):
            continue
        if "--require-hashes" in subject:
            continue
        # Nothing is installed: a version banner or a dry run.
        if re.search(r"pip\s+install\s+--?(version|dry-run)\b", subject):
            continue
        # pip itself is covered by its OWN rule, which says more about
        # it: that pip must come from the hashed lock and be installed
        # with --require-hashes.  Counting it here as well would make
        # every pip case report two problems for one defect, and a
        # count that is a sum of several rules cannot attribute a
        # movement to the rule that moved.
        if re.search(r"pip\s+install[^\n]*(--upgrade\s+pip\b|\bpip\b)", subject):
            continue
        offenders.append(line.strip())
    return offenders



# --------------------------------------------------------------------------
# The self-test.
#
# Each case is a crafted input and the number of problems it must
# produce.  A rule that stops firing, or a rule that starts firing on
# clean input, is caught here rather than by a real defect reaching the
# pipeline.
# --------------------------------------------------------------------------

_CLEAN_LOCK = """\
setuptools==84.2.1 \\
    --hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2 \\
    --hash=sha256:3ff8b3b5492a0aa66960f4419365a86b84e013070d4313e4d4a6894f5d64d6bc
pip==26.3.1 \\
    --hash=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb \\
    --hash=sha256:ee241985dd691cdaad474d27452e5014a546fb24b174c8b6419f8b77792c6a79
"""

_LOCK_SELF_TEST_CASES = [
    (
        "a lock that covers the declared build requirements is clean",
        _CLEAN_LOCK,
        0,
    ),
    (
        "a lock that pins nothing is a problem",
        "",
        1,
    ),
    (
        "a lock that does not pin setuptools is a problem",
        "pip==26.3.1 \\\n    --hash=sha256:aa\n",
        1,
    ),
    (
        "a lock that pins a setuptools the declaration excludes is a problem",
        # 60.0.0 is below `setuptools>=61` AND below every advisory's fix,
        # so both halves fire: one lock problem and nine advisory problems.
        "setuptools==60.0.0 \\\n    --hash=sha256:aa\n",
        10,
    ),
    (
        "a lock that pins setuptools without a hash is a problem",
        "setuptools==84.2.1\n",
        1,
    ),
    (
        "a lock that pins a vulnerable setuptools is a problem",
        # The advisory half reports one problem per advisory that the pin
        # falls under: 70.0.0 is below 78.1.1, 83.0.0 and 84.1.0, so five
        # advisories.  And the lock pin no longer SATISFIES the declared
        # range, so the lock half reports one more.  A count that moved
        # with the advisory table is a count that needs re-deriving, so it
        # is stated exactly here.
        "setuptools==70.0.0 \\\n    --hash=sha256:aa\n",
        6,
    ),
    (
        "a lock that pins a vulnerable pip is a problem",
        # pip 25.3 is below five of pip's thirteen fix versions (26.0,
        # 26.1 twice, 26.1.2 and 26.2.0), so five advisory problems.  It
        # was NOT a problem before CI-31: the table had pip with an EMPTY
        # list, which reads as "looked up, nothing affects it" and is
        # false.
        "setuptools==84.2.1 \\\n    --hash=sha256:aa\n"
        "pip==25.3 \\\n    --hash=sha256:aa\n",
        5,
    ),
    (
        "a lock that pins a safe pip is not a problem",
        "setuptools==84.2.1 \\\n    --hash=sha256:aa\n"
        "pip==26.3.1 \\\n    --hash=sha256:aa\n",
        0,
    ),
    (
        "a lock that pins a vulnerable pyyaml is a problem",
        # pyyaml 5.1 is below three of pyyaml's four fix versions (5.2,
        # 5.3.1 and 5.4), so three advisory problems.  Before CI-31,
        # pyyaml was in NO advisory table at all, so nothing reported it.
        "setuptools==84.2.1 \\\n    --hash=sha256:aa\n"
        "pyyaml==5.1 \\\n    --hash=sha256:aa\n",
        3,
    ),
    (
        "a lock that pins a safe pyyaml is not a problem",
        "setuptools==84.2.1 \\\n    --hash=sha256:aa\n"
        "pyyaml==6.0.3 \\\n    --hash=sha256:aa\n",
        0,
    ),
    (
        "a lock that pins a packaging with no advisory is not a problem",
        # `packaging` has NO published advisory.  It is in the table with
        # an empty list so that its presence is a claim about a lookup.
        "setuptools==84.2.1 \\\n    --hash=sha256:aa\n"
        "packaging==26.0 \\\n    --hash=sha256:aa\n",
        0,
    ),
]

#: The self-test cases for the TABLE COVERAGE rule: a crafted table and
#: the number of problems it must produce.
#:
#: Each case names one DELETION or ADDITION against the real table, so
#: the case is about the shape of the table and not about a package's
#: advisories.
_TABLE_COVERAGE_SELF_TEST_CASES = [
    (
        "the real table covers the real lock",
        None,
        0,
    ),
    (
        "a deleted table entry is a problem",
        # The CI-31 shape: `packaging` removed from the table while the
        # lock still pins it.  Nothing else in the gate notices.
        "delete:packaging",
        1,
    ),
    (
        "a deleted pyyaml entry is a problem",
        "delete:pyyaml",
        1,
    ),
    (
        "a table entry for a package the lock does not pin is a problem",
        "add:tomli",
        1,
    ),
]


#: The AGREEMENT cases: two records of one fact that disagree.
#:
#: The record of record is `BUILD_ADVISORIES` in the advisory gate --
#: the table a COMMAND writes.  This gate's own table is a second,
#: hand-maintained copy.  A drift between them was invisible to BOTH
#: gates: measured, a refresh that corrected setuptools' newest fix from
#: 84.1.0 to 84.2.0 in the record left this copy at 84.1.0, and the
#: components declare `setuptools>=84.1.0` -- a range that admits
#: 84.1.0, which the fresh record calls vulnerable.  This copy's floor
#: rule cleared it, the advisory gate does not read a component's
#: `build-system.requires` at all, and both gates exited 0.
#:
#: Each case is ``(name, mine, record, expected problems)``, and the
#: expected count is a COUNT -- so a rule that stopped comparing, or a
#: rule that started comparing things it should not, is visible.
#: The DECLARATION SET cases: a package several components declare at
#: DIFFERENT floors, and the lock satisfies only some of them.
#:
#: Measured, before this rule (2026-12-15): six components declared
#: `setuptools>=84.1.0` and one declared `setuptools>=90.0.0`, the lock
#: pinned 84.2.1, and the rule checked only the FIRST declaration --
#: so the stricter floor was invisible and the gate exited 0.
_DECLARATION_SET_SELF_TEST_CASES = [
    (
        "every declaration of a package is checked, not only the first",
        [("setuptools>=84.1.0", "alpha"), ("setuptools>=90.0.0", "zulu")],
        "setuptools==84.2.1",
        1,
        "zulu declares 'setuptools>=90.0.0'",
        None,
    ),
    (
        "a report names only the component whose declaration fails",
        # The OLD report listed EVERY component and quoted ONE
        # component's specifier, so it told a reader that all six
        # declared a range only one declared.
        [("setuptools>=84.1.0", "alpha"), ("setuptools>=90.0.0", "zulu")],
        "setuptools==84.2.1",
        1,
        "zulu declares 'setuptools>=90.0.0'",
        "alpha declares",
    ),
    (
        "a package every component declares at the SAME floor is clean",
        [("setuptools>=84.1.0", "alpha"), ("setuptools>=84.1.0", "zulu")],
        "setuptools==84.2.1",
        0,
        None,
        None,
    ),
    (
        "a package the lock does not pin is reported",
        [("setuptools>=84.1.0", "alpha"), ("setuptools>=84.1.0", "zulu")],
        "pip==26.3.1",
        1,
        "no version of setuptools is pinned",
        None,
    ),
]


_COMPONENT_SURFACE_SELF_TEST_CASES = [
    (
        "a component whose build requirement the record names is clean",
        [("northstar-host", "setuptools>=84.1.0", "components/host/pyproject.toml")],
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        0,
        None,
    ),
    (
        "a component whose build requirement the record does NOT name is a problem",
        [("northstar-host", "left-pad>=1.0.0", "components/host/pyproject.toml")],
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        1,
        "which is not named by the record of record",
    ),
    (
        "a component that declares NO build system is a problem",
        # pip's own default, whose floor is below every published
        # setuptools advisory.  The package (setuptools) IS named by
        # the record, so a coverage check alone would pass it -- the
        # FLOOR is what has to be checked.
        #
        # The default is taken from the CONSTANT, not spelled out here:
        # a fact written twice is a fact that can drift, and a case
        # that spells out a value the rule also spells out would keep
        # passing if the constant were changed to a safe value.
[("northstar-host", _PIP_DEFAULT_BUILD_REQUIRES[0], None)],
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        1,
        "declares no build system",
    ),
    (
        "a component that declares NO build system, with a SAFE default, is clean",
        [("northstar-host", "setuptools>=84.1.0", None)],
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        0,
        None,
    ),
    (
        "a component whose manifest could not be READ is a problem",
        [("northstar-host", "", "components/host/pyproject.toml (which could not be read: bad toml)")],
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        1,
        "could not be read",
    ),
    (
        "a record that cannot be read is a problem",
        [("northstar-host", "setuptools>=84.1.0", "components/host/pyproject.toml")],
        None,
        1,
        "could not be read",
    ),
    (
        "the REAL component surface is clean",
        None,
        None,
        0,
        None,
    ),
]


_TABLE_AGREEMENT_SELF_TEST_CASES = [
    (
        "two records that agree are clean",
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        0,
        None,
    ),
    (
        "two records that disagree about a FIX VERSION is a problem",
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.2.0")]},
        1,
        "as fixed in",
    ),
    (
        "a record that knows an advisory this one does not is a problem",
        {"setuptools": []},
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        1,
        "but this gate's advisory table does not",
    ),
    (
        "this one knowing an advisory the record does not is a problem",
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        {"setuptools": []},
        1,
        "but the record of record",
    ),
    (
        "a package in one record and not the other is a problem",
        {"setuptools": [], "packaging": []},
        {"setuptools": []},
        1,
        "but this gate's advisory table does",
    ),
    (
        "a package the RECORD names and this one does not is a problem",
        # The other direction of the same disagreement, and a SEPARATE
        # branch in the rule: here the record of record knows a package
        # this gate's copy does not, so the build surface's advisories
        # for that package were never checked by this gate.
        {"setuptools": []},
        {"setuptools": [], "packaging": []},
        1,
        "does not name",
    ),
    (
        "the same advisory under a PYSEC id is not a disagreement",
        # A PYSEC entry is the SAME advisory under its other identifier.
        # Comparing them as two different advisories would call a
        # correct table a wrong one.
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0"),
                        ("PYSEC-2026-3447", "83.0.0")]},
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        0,
        None,
    ),
    (
        "a PYSEC entry with a DIFFERENT fix version is not a disagreement",
        # The PYSEC id is dropped before the comparison, so its fix
        # version cannot cause one either.
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0"),
                        ("PYSEC-2026-3447", "99.0.0")]},
        {"setuptools": [("GHSA-xmj3-9gf7-h52w", "84.1.0")]},
        0,
        None,
    ),
    (
        "a record that cannot be read is a problem",
        # `None` means "the record could not be read", NOT "no
        # advisories".  A record that cannot be read is not a
        # clearance.
        {"setuptools": []},
        None,
        1,
        "could not be read",
    ),
    (
        "the REAL tables agree",
        None,
        None,
        0,
        None,
    ),
]


#: The DECLARATION cases, each stated as a declared range and the number
#: of problems it must produce.
#:
#: These read the components' real `pyproject.toml` files for the
#: COMPONENT NAME, so the problem message names a component that exists,
#: but the RANGE under test is the one written here.  That is what lets
#: a case say "a declaration of `setuptools>=61` is a problem" without
#: the tree having to be mutated to prove it.
_DECLARATION_SELF_TEST_CASES = [
    (
        "a declaration at the advisory-safe floor is clean",
        "setuptools>=84.1.0",
        0,
    ),
    (
        "a declaration below the newest advisory's fix is a problem",
        # The floor 61 is below nine of the eleven fixes -- it is ABOVE
        # the two 0.7 fixes, so those two are excluded -- so nine
        # problems: one per advisory the floor admits.
        "setuptools>=61",
        9,
    ),
    (
        "a declaration below exactly one advisory's fix is a problem",
        # 84.0.0 is below only the 84.1.0 fix, so one problem.  A count
        # that is not a multiple of eleven means the rule is reading the
        # floor and not the whole table.
        "setuptools>=84.0.0",
        1,
    ),
    (
        "an exact declaration at the safe version is clean",
        "setuptools==84.2.1",
        0,
    ),
    (
        "an exact declaration below the fix is a problem",
        "setuptools==83.0.0",
        1,
    ),
    (
        "a declaration with no floor admits every vulnerable version",
        "setuptools",
        1,
    ),
    (
        "a declaration with only an upper bound admits every vulnerable "
        "version",
        "setuptools<85",
        1,
    ),
]


def _workflow(cases: list[dict]) -> dict:
    """A workflow with the given steps."""
    return {"jobs": {"test": {"steps": cases}}}


def _step(name: str, body: str, env: dict | None = None) -> dict:
    step = {"name": name, "run": body}
    if env:
        step["env"] = env
    return step


_CONSTRAINT_ENV = {
    "PIP_BUILD_CONSTRAINT": "${{ github.workspace }}/build-constraints.lock"
}

#: The flag a component install must carry, so an old pip refuses rather
#: than silently ignoring the constraint.
_CONSTRAINT_FLAG = '--build-constraint "$GITHUB_WORKSPACE/build-constraints.lock"'

#: The step that installs pip from the locked lock, and the step that
#: builds a component after it.
_LOCKED_PIP_STEP = (
    "Install the locked build tools",
    "python -m pip install --quiet --require-hashes "
    '-r "$GITHUB_WORKSPACE/build-constraints.lock"\n',
)

def _build_job(steps: list[dict], env: dict | None = None) -> dict:
    """A job that installs the locked pip first, then the given steps.

    The locked-pip step is prepended so that each case isolates ONE
    rule.  Without it the ordering rule fires on every case that builds
    a component, and the expected counts become a sum of several rules
    -- so a rule that stopped firing would move the count by an amount
    nobody could attribute.

    The job-level constraint is NOT set by default: a case that wants
    it passes ``env=dict(_CONSTRAINT_ENV)``, and a case that is ABOUT
    the missing constraint passes ``env={}``.  The default (no ``env``
    at all) is the same as ``env={}`` to the gate, so a case that says
    nothing about the constraint has none -- and its expected count
    then includes the missing-constraint problem, which is counted
    rather than assumed.
    """
    job = {"steps": [_step(*_LOCKED_PIP_STEP)] + steps}
    if env is not None:
        job["env"] = env
    return {"jobs": {"test": job}}


_WORKFLOW_SELF_TEST_CASES = [
    (
        "a step that installs a component with the constraint and the flag "
        "is clean",
        _build_job([
            _step(
                "Packaging smoke",
                "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                dict(_CONSTRAINT_ENV),
            )
        ]),
        0,
    ),
    (
        "a step that installs a component without the constraint is a problem",
        _build_job([
            _step("Packaging smoke", "python -m pip install --quiet .\n")
        ], env={}),
        2,
    ),
    (
        "a step that installs a component without the FLAG is a problem",
        # The environment variable alone is not enough: an old pip ignores
        # it silently, and the runner ships pip 25.0.1.
        _build_job([
            _step(
                "Packaging smoke",
                "python -m pip install --quiet .\n",
                dict(_CONSTRAINT_ENV),
            )
        ]),
        1,
    ),
    (
        "a step whose constraint names something else is a problem",
        _build_job([
            _step(
                "Packaging smoke",
                "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                {"PIP_BUILD_CONSTRAINT": "somewhere/else.txt"},
            )
        ]),
        1,
    ),
    (
        "a step whose flag names something else is a problem",
        _build_job([
            _step(
                "Packaging smoke",
                'python -m pip install --quiet --build-constraint '
                '"somewhere/else.txt" .\n',
                dict(_CONSTRAINT_ENV),
            )
        ]),
        1,
    ),
    (
        "a job-level constraint covers the step",
        {"jobs": {"test": {
            "env": dict(_CONSTRAINT_ENV),
            "steps": [
                _step(*_LOCKED_PIP_STEP),
                _step(
                    "Packaging smoke",
                    "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                ),
            ],
        }}},
        0,
    ),
    (
        "a step that installs a dependency lock is not a component install",
        # The step installs the runtime's DEPENDENCIES, so it builds
        # nothing -- but it does install pip from the index, which is a
        # problem in its own right.
        _workflow([
            _step(
                "Install",
                "python -m pip install --upgrade pip\n"
                "pip install --require-hashes -r requirements.lock\n",
            )
        ]),
        1,
    ),
    (
        "a step that upgrades pip from the lock with hashes is clean",
        _workflow([
            _step(
                "Install",
                "python -m pip install --require-hashes -r build-constraints.lock\n",
            )
        ]),
        0,
    ),
    (
        "a step that upgrades pip from the lock without hashes is a problem",
        _workflow([
            _step(
                "Install",
                "python -m pip install --upgrade pip\n"
                "python -m pip install -r build-constraints.lock\n",
            )
        ]),
        1,
    ),
    (
        "a step that upgrades pip from the index is a problem",
        _workflow([
            _step("Install", "python -m pip install --upgrade pip\n")
        ]),
        1,
    ),
    (
        "a job that builds a component without the locked pip is a problem",
        # The flag makes an old pip REFUSE, so the job fails rather than
        # builds unlocked -- but a failure is not a locked build.  The
        # locked pip has to be installed first.
        _workflow([
            _step(
                "Packaging smoke",
                "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                dict(_CONSTRAINT_ENV),
            )
        ]),
        1,
    ),
    (
        "a job that installs the locked pip before it builds is clean",
        {"jobs": {"test": {
            "env": dict(_CONSTRAINT_ENV),
            "steps": [
                _step(*_LOCKED_PIP_STEP),
                _step(
                    "Packaging smoke",
                    "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                ),
            ],
        }}},
        0,
    ),
    (
        "a job that builds a WHEEL without the constraint is a problem",
        # The release workflow builds the six PUBLISHED wheels with
        # `pip wheel`.  That runs the same isolated build environment as
        # `pip install` and resolves the same open range of backends, so
        # a classifier that only knew the word "install" would see
        # nothing in the workflow that produces the artefacts people
        # download.
        _build_job([
            _step(
                "Build wheels",
                'python -m pip wheel --no-deps --wheel-dir dist \\\n'
                '  "components/northstar-run-contract"\n',
            )
        ], env={}),
        2,
    ),
    (
        "a job that builds a WHEEL with the constraint and the flag is clean",
        _build_job([
            _step(
                "Build wheels",
                'python -m pip wheel --no-deps --wheel-dir dist \\\n'
                '  %s "components/northstar-run-contract"\n'
                % _CONSTRAINT_FLAG,
                dict(_CONSTRAINT_ENV),
            )
        ]),
        0,
    ),
    (
        "a WHEEL build whose component is a shell variable is still a build",
        # The release workflow names the component in a `for` list and
        # passes `components/$component`.  The literal path is nowhere
        # in the wheel command, so matching only a literal
        # `components/northstar-...` would miss the published build.
        _build_job([
            _step(
                "Build wheels",
                'for component in northstar-run-contract northstar-host; do\n'
                '  python -m pip wheel --no-deps --wheel-dir dist \\\n'
                '    "components/$component"\n'
                'done\n',
            )
        ], env={}),
        2,
    ),
    (
        "a command split over a shell continuation is one command",
        # The flag and the component are on different PHYSICAL lines.
        # A classifier that read physical lines would see the wheel
        # command without the flag and the component path without the
        # command, and match neither.
        _build_job([
            _step(
                "Build wheels",
                'python -m pip wheel --no-deps --wheel-dir dist \\\n'
                '  "components/northstar-host"\n',
                dict(_CONSTRAINT_ENV),
            )
        ]),
        1,
    ),
    (
        "an install from the index without a hashed lock is a problem",
        # The defect CI-30 is about: an exact pin, but an UNHASHED one,
        # installed from the index.  A pin without a hash is a version,
        # not an artefact.
        _build_job([
            _step(
                "Install the parser",
                "python -m pip install --quiet 'packaging==26.4'\n",
            )
        ]),
        1,
    ),
    (
        "an unpinned install from the index is a problem",
        _build_job([
            _step(
                "Install the parser",
                "python -m pip install --quiet packaging\n",
            )
        ]),
        1,
    ),
    (
        "an install from a hashed lock with --require-hashes is clean",
        _build_job([
            _step(
                "Install the parser",
                "python -m pip install --quiet --require-hashes "
                "-r build-constraints.lock\n",
            )
        ]),
        0,
    ),
    (
        # `--require-hashes` on its own is an exemption: pip REFUSES an
        # install whose requirements carry no hashes, so the install
        # cannot silently resolve an open range -- it fails instead.
        # The rule therefore does not fire on it.
        "an install with --require-hashes and no hashed lock is clean",
        _build_job([
            _step(
                "Install from an unhashed requirements file",
                "python -m pip install --quiet --require-hashes "
                "-r requirements.txt\n",
            )
        ]),
        0,
    ),
    (
        "a lock path that climbs out of the repository is a problem",
        # The `documentation` job runs at the workspace root, so
        # `../../build-constraints.lock` names a file two levels above
        # the repository.  pip would report a missing file, which reads
        # like a broken lock rather than a wrong path.
        {
            "jobs": {
                "documentation": {
                    "steps": [
                        _step(
                            "Install the parser",
                            "python -m pip install --quiet --require-hashes "
                            "-r ../../build-constraints.lock\n",
                        )
                    ]
                }
            }
        },
        1,
    ),
    (
        "a lock path that climbs out of a SUBDIRECTORY job is clean",
        # The same path, in a job that runs in a subdirectory, resolves
        # to the repository root -- which is where the lock is.
        {
            "jobs": {
                "agent-runtime": {
                    "defaults": {
                        "run": {
                            "working-directory": "components/northstar-agent-runtime"
                        }
                    },
                    "steps": [
                        _step(
                            "Install the parser",
                            "python -m pip install --quiet --require-hashes "
                            "-r ../../build-constraints.lock\n",
                        )
                    ]
                }
            }
        },
        0,
    ),
    (
        "a COMMENTED install is not an install",
        # A shell comment says what the code does NOT do.  Reading it as
        # a command is how a rule starts firing on the documentation of
        # the thing it governs.
        _build_job([
            _step(
                "Install the parser",
                # A comment that names an install the rule WOULD
                # fire on.  A comment about pip would be exempt anyway
                # (pip has its own rule), so this case would be
                # VACUOUS: it would pass whether or not the comment
                # exemption worked.
                "# python -m pip install --quiet packaging\n"
                "python -m pip install --quiet --require-hashes "
                "-r build-constraints.lock\n",
            )
        ]),
        0,
    ),
    (
        "a job that installs the locked pip AFTER it builds is a problem",
        {"jobs": {"test": {
            "env": dict(_CONSTRAINT_ENV),
            "steps": [
                _step(
                    "Packaging smoke",
                    "python -m pip install --quiet %s .\n" % _CONSTRAINT_FLAG,
                ),
                _step(*_LOCKED_PIP_STEP),
            ],
        }}},
        1,
    ),
]


#: How many cases each self-test list holds.
#:
#: A case DELETED from a list is invisible to every other test: the
#: self-test iterates whatever is there, so removing the case that pins
#: a rule leaves the self-test green and the rule untested.  The same
#: gap was found and closed in the advisory gate (CI-42), and it is
#: closed here for the same reason: the lists are the coverage, and
#: nothing was covering the coverage.
#:
#: The counts are the ones measured at the time this was written; a
#: case added later must raise the count, which is a visible edit.
_LOCK_SELF_TEST_CASE_COUNT = 11
_DECLARATION_SELF_TEST_CASE_COUNT = 7
_WORKFLOW_SELF_TEST_CASE_COUNT = 24
_TABLE_COVERAGE_SELF_TEST_CASE_COUNT = 4
_TABLE_AGREEMENT_SELF_TEST_CASE_COUNT = 10
_COMPONENT_SURFACE_SELF_TEST_CASE_COUNT = 7
_DECLARATION_SET_SELF_TEST_CASE_COUNT = 4

#: The lists and their pinned counts, so the check is one loop rather
#: than five.
_SELF_TEST_LIST_COUNTS = [
    ("_LOCK_SELF_TEST_CASES", _LOCK_SELF_TEST_CASES, _LOCK_SELF_TEST_CASE_COUNT),
    (
        "_DECLARATION_SELF_TEST_CASES",
        _DECLARATION_SELF_TEST_CASES,
        _DECLARATION_SELF_TEST_CASE_COUNT,
    ),
    (
        "_WORKFLOW_SELF_TEST_CASES",
        _WORKFLOW_SELF_TEST_CASES,
        _WORKFLOW_SELF_TEST_CASE_COUNT,
    ),
    (
        "_TABLE_COVERAGE_SELF_TEST_CASES",
        _TABLE_COVERAGE_SELF_TEST_CASES,
        _TABLE_COVERAGE_SELF_TEST_CASE_COUNT,
    ),
    (
        "_TABLE_AGREEMENT_SELF_TEST_CASES",
        _TABLE_AGREEMENT_SELF_TEST_CASES,
        _TABLE_AGREEMENT_SELF_TEST_CASE_COUNT,
    ),
    (
        "_COMPONENT_SURFACE_SELF_TEST_CASES",
        _COMPONENT_SURFACE_SELF_TEST_CASES,
        _COMPONENT_SURFACE_SELF_TEST_CASE_COUNT,
    ),
    (
        "_DECLARATION_SET_SELF_TEST_CASES",
        _DECLARATION_SET_SELF_TEST_CASES,
        _DECLARATION_SET_SELF_TEST_CASE_COUNT,
    ),
]


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch."""
    if Requirement is None or Version is None:
        print(
            "BUILD-CONSTRAINT SELF-TEST: the 'packaging' package is not "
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
    # The vacuity case: a tree with no components' sources must NOT make
    # the gate pass.  This was found by running the gate in a scratch tree
    # that held only the gate and the lock, and it passed there -- a check
    # that checks nothing is green.
    if not _declared_build_requires():
        failures.append(
            "the components' sources could not be read, so the self-test "
            "could not exercise the rules at all"
        )
    else:
        # The vacuity case: a lock that covers nothing must be a problem,
        # so a tree with no components cannot read as green.
        if not lock_problems(""):
            failures.append(
                "the gate found no problem with a lock that covers nothing, "
                "so a tree with no components would read as green"
            )
    # The DERIVED component list.  A hand-written list is a list that
    # stops naming what is there: measured, a component ADDED to the
    # tree with `[build-system] requires = ["setuptools>=61"]` -- the
    # exact CI-27 defect -- was GREEN in this gate, because the gate did
    # not read a component it did not already know about.  So the gate
    # must read a component that is in the tree but NOT in the
    # hand-written list.
    import tempfile

    saved_component_dir = COMPONENT_DIR
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            added = base / "northstar-self-test-added"
            added.mkdir()
            (added / "pyproject.toml").write_text(
                "[project]\n"
                'name = "northstar-self-test-added"\n'
                'version = "0.0.0"\n'
                "dependencies = []\n"
                "\n"
                "[build-system]\n"
                'requires = ["setuptools>=61"]\n'
                'build-backend = "setuptools.build_meta"\n',
                encoding="utf-8",
            )
            globals()["COMPONENT_DIR"] = base
            derived = _components()
            declared = _declared_build_requires()
    finally:
        globals()["COMPONENT_DIR"] = saved_component_dir

    if "northstar-self-test-added" not in derived:
        failures.append(
            "a component present in the tree but absent from the "
            "hand-written list was not read. The list must be DERIVED, "
            "or a component added later is unchecked -- measured: a new "
            "component with an open setuptools range was green."
        )
    if not any(
        spec == "setuptools>=61" and component == "northstar-self-test-added"
        for entries in declared.values()
        for spec, component in entries
    ):
        failures.append(
            "a component in the tree but not in the hand-written list was "
            "not among the declared build requirements, so its build "
            "environment is unchecked."
        )

    # And the ABSENT components directory.  A gate that reports its
    # property over a surface that is not there has established nothing:
    # measured, with `components/` deleted, the gate printed that every
    # component's build environment is locked, and exited 0.
    saved_absent = COMPONENT_DIR
    try:
        with tempfile.TemporaryDirectory() as directory:
            globals()["COMPONENT_DIR"] = Path(directory) / "not-here"
            absent_reported = _absent_surface_problems()
    finally:
        globals()["COMPONENT_DIR"] = saved_absent
    if not absent_reported:
        failures.append(
            "the gate reported no problem for a tree whose components "
            "directory is ABSENT. A gate that reports every component's "
            "build environment is locked over no components has "
            "established nothing."
        )

    for name, mutation, expected in _TABLE_COVERAGE_SELF_TEST_CASES:
        table = dict(ADVISORIES)
        if mutation is None:
            pass
        elif mutation.startswith("delete:"):
            table.pop(mutation.split(":", 1)[1], None)
        elif mutation.startswith("add:"):
            table[mutation.split(":", 1)[1]] = []
        found = _table_coverage_problems_for(table)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for (
        name,
        declarations,
        lock_text,
        expected,
        direction,
        forbidden,
    ) in _DECLARATION_SET_SELF_TEST_CASES:
        grouped: dict[str, list[tuple[str, str]]] = {}
        for spec, component in declarations:
            grouped.setdefault(_normalise(_package_name(spec)), []).append(
                (spec, component)
            )
        found = [
            problem
            for problem in lock_problems(lock_text, grouped)
            if "does NOT satisfy" in problem or "no version of" in problem
        ]
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
        if direction is not None:
            if not any(direction in problem for problem in found):
                failures.append(
                    "%s: expected a report naming %r, the gate reported: %s"
                    % (name, direction, "; ".join(found) or "(none)")
                )
        if forbidden is not None:
            # The component that DID declare the satisfied requirement
            # must NOT be named as the one that did not.  A report
            # that lists every component of a package tells a reader
            # that all of them declare the failing requirement.
            if any(forbidden in problem for problem in found):
                failures.append(
                    "%s: the report names %r, which declares a requirement "
                    "the lock DOES satisfy. A report that names a "
                    "component whose own declaration is satisfied points "
                    "a reader at the wrong manifest: %s"
                    % (name, forbidden, "; ".join(found) or "(none)")
                )
    for name, surfaces, table, expected, direction in _COMPONENT_SURFACE_SELF_TEST_CASES:
        if surfaces is None and table is None:
            # The REAL surface and the REAL record, read from the tree.
            found = _component_surface_problems_for()
        else:
            found = _component_surface_problems_for(surfaces, table)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
        if direction is not None:
            if not any(direction in problem for problem in found):
                failures.append(
                    "%s: expected a report naming %r, the gate reported: %s"
                    % (name, direction, "; ".join(found) or "(none)")
                )
    for name, mine, record, expected, direction in _TABLE_AGREEMENT_SELF_TEST_CASES:
        if mine is None and record is None:
            # The REAL tables, read from the tree.
            found = _table_agreement_problems_for()
        else:
            found = _table_agreement_problems_for(mine, record)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
        # The DIRECTION of the disagreement is checked as well as its
        # count.  Two branches that report the same fact with the same
        # wording are indistinguishable to a count, so a rule that
        # swapped them would pass a count-only test -- and a swapped
        # report points at the wrong copy.
        if direction is not None:
            if not any(direction in problem for problem in found):
                failures.append(
                    "%s: expected a report naming %r, the gate reported: %s"
                    % (name, direction, "; ".join(found) or "(none)")
                )
    for name, lock_text, expected in _LOCK_SELF_TEST_CASES:
        found = lock_problems(lock_text) + advisory_problems(lock_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    # The declaration cases name a component that exists in this tree, so
    # the problem message names something real, but the RANGE under test
    # is the one written in the case.  That is what lets a case prove
    # that a re-widened declaration is caught, without the tree being
    # mutated to prove it.
    a_real_component = "northstar-run-contract"
    for name, spec, expected in _DECLARATION_SELF_TEST_CASES:
        found = declaration_problems(
            {"setuptools": [(spec, a_real_component)]}
        )
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    for name, workflow_text, expected in _WORKFLOW_SELF_TEST_CASES:
        found = workflow_problems(workflow_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    if failures:
        for failure in failures:
            print("BUILD-CONSTRAINT SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (
                len(failures),
                len(_LOCK_SELF_TEST_CASES) + len(_DECLARATION_SELF_TEST_CASES)
                + len(_WORKFLOW_SELF_TEST_CASES) + len(_TABLE_COVERAGE_SELF_TEST_CASES)
                + len(_TABLE_AGREEMENT_SELF_TEST_CASES)
                + len(_COMPONENT_SURFACE_SELF_TEST_CASES)
                + len(_DECLARATION_SET_SELF_TEST_CASES),
            ),
            file=sys.stderr,
        )
        return 1
    print(
        "build-constraint self-test: %d case(s) passed"
        % (len(_LOCK_SELF_TEST_CASES) + len(_DECLARATION_SELF_TEST_CASES)
           + len(_WORKFLOW_SELF_TEST_CASES) + len(_TABLE_COVERAGE_SELF_TEST_CASES)
           + len(_TABLE_AGREEMENT_SELF_TEST_CASES)
           + len(_COMPONENT_SURFACE_SELF_TEST_CASES)
           + len(_DECLARATION_SET_SELF_TEST_CASES))
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    if yaml is None:
        print(
            "BUILD CONSTRAINT: the 'pyyaml' package is not installed, so the "
            "workflow could not be parsed and no CI step could be checked. "
            "A check that cannot read its input measures nothing.",
            file=sys.stderr,
        )
        return 1
    problems: list[str] = []
    if not LOCK.exists():
        problems.append(
            "the build-constraints lock does not exist, so the build "
            "environment resolves its backend from the index on every run"
        )
    else:
        lock_text = LOCK.read_text(encoding="utf-8")
        problems.extend(lock_problems(lock_text))
        problems.extend(advisory_problems(lock_text))
        problems.extend(_table_coverage_problems())
    # The two records of the build surface's advisories are compared
    # here, so a drift between them is reported by BOTH gates rather
    # than resolved by whoever ran last.
    problems.extend(_table_agreement_problems_for())
    # Every COMPONENT's own build requirement is checked against the
    # record of record.  This is the third declaration surface, and the
    # one that was governed by a floor rule only -- so a build
    # requirement on a package no table names was read as green.
    problems.extend(_component_surface_problems_for())
    workflow_paths = _workflow_paths()
    if not workflow_paths:
        problems.append(
            "no workflow file could be found, so no CI step could be "
            "checked. A check that reads nothing measures nothing."
        )
    problems.extend(_absent_surface_problems())
    for path in workflow_paths:
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for problem in workflow_problems(workflow, path.name):
            problems.append(problem)
    if problems:
        for problem in problems:
            print("BUILD CONSTRAINT: %s" % problem, file=sys.stderr)
        print(
            "\n%d build-constraint problem(s). A build environment that "
            "resolves its backend from the index is not a locked build "
            "environment." % len(problems),
            file=sys.stderr,
        )
        return 1
    print(
        "every component's build environment is locked to a hashed version, "
        "and every CI step that installs one applies the lock"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
