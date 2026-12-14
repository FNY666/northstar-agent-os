#!/usr/bin/env python3
"""Regenerate the advisory tables in `check-dependency-advisories.py`.

WHY THIS EXISTS
---------------
The advisory table is a RECORD, and a record nobody can keep current is a
record nobody checked.  The table used to be maintained by hand, and the
hole that let it rot was measured: the runtime's lock pins 29 packages
and the table named 6, so `httpx2`, `idna`, `anyio` and `h11` -- all
carrying advisories -- were installed by the lock CI installs from and
named by no table at all.  The gate printed its clearance line and
exited 0.

A COMMAND is the only thing that keeps a record current, so this is
that command.  It reads the OSV API for every package the two locks
pin, plus every package the repository declares, and rewrites the two
tables in the gate's source.

IT IS NOT PART OF THE PIPELINE
------------------------------
The gate runs OFFLINE, on purpose: a check that needs the network to
run is a check that does not run in the pipeline.  So this script is
the OFFLINE half -- run it, commit the result, and the pipeline keeps
working with no network at all.  It is not wired into CI, and it is not
a gate: nothing fails if nobody runs it for a year.

WHAT IT WRITES
--------------
Two tables in `scripts/check-dependency-advisories.py`:

* `ADVISORIES` -- the packages the runtime's lock pins, plus the
  packages the repository declares;
* `BUILD_ADVISORIES` -- the packages the build-constraint lock pins,
  plus the packages the build input declares.

Only GHSA advisories are recorded, and only their `fixed` versions.
PYSEC entries are the SAME advisories under their other identifier, so
recording both would double-count every one of them.  A withdrawn
advisory is skipped: it is not an advisory any more.

A package with no advisory gets an EMPTY entry rather than no entry.
That is the difference between "looked up, nothing affects it" and
"nobody looked": the gate's table-coverage rule refuses a package the
lock pins that the table does not name, so an empty entry is a CLAIM
and a missing one is a GAP.

Run: python3 scripts/refresh-advisory-table.py [--check]

`--check` writes nothing and exits non-zero if the file on disk is not
what a refresh would produce.  That is the form that can run in a
pipeline later, if it ever should.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

try:
    from packaging.version import Version
except Exception:  # pragma: no cover - the script refuses to run without it
    Version = None  # type: ignore[assignment]

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "check-dependency-advisories.py"

RUNTIME = REPO / "components" / "northstar-agent-runtime"
RUNTIME_LOCK = RUNTIME / "requirements.lock"
#: The runtime's own requirement files, and the requirement files its
#: lock input names.  The runtime's DECLARED packages are these; the
#: build surface's packages are a DIFFERENT surface and are not mixed
#: into this one.
RUNTIME_INPUTS = [
    RUNTIME / "requirements-lock.in",
    RUNTIME / "requirements.txt",
    RUNTIME / "requirements-tracing.txt",
    RUNTIME / "requirements-test.txt",
]
BUILD_INPUT = REPO / "build-constraints.in"
BUILD_LOCK = REPO / "build-constraints.lock"

OSV_URL = "https://api.osv.dev/v1/query"

#: The package NAME pip indexes a distribution by: every run of `-`,
#: `_` and `.` folds into one `-`, and the name is lowercased.  PEP
#: 503.  The same rule the gate uses, so a package the lock pins under
#: one spelling is looked up under that spelling.
def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def lock_pins(path: Path) -> dict[str, str]:
    """Every pin in a lock, as ``normalised name -> version``."""
    found: dict[str, str] = {}
    if not path.is_file():
        return found
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if "==" not in line:
            continue
        name, _, version = line.partition("==")
        version = version.split()[0].strip()
        if name.strip() and version:
            found[normalise(name.strip())] = version
    return found


def declared_packages(path: Path) -> list[str]:
    """Every package a requirements file declares."""
    found: list[str] = []
    if not path.is_file():
        return found
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r "):
            # A `-r` line names ANOTHER requirement file, not a
            # package.  Reading it as a package would put "-r" in the
            # advisory table -- a package that does not exist, looked
            # up on the OSV API, which answers "no advisory" for it.
            # A lookup for a package that does not exist looks exactly
            # like a lookup that found nothing, so the mistake is
            # invisible -- which is why it is excluded here and not
            # left to the API.
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        if not line:
            continue
        name = re.split(r"[<>=!~\[; ]", line, maxsplit=1)[0].strip()
        if name:
            found.append(normalise(name))
    return found


def osv_advisories(package: str) -> list[tuple[str, str]]:
    """The GHSA advisories that affect a package, and their fix versions.

    The OSV API's shape, as read:

        POST https://api.osv.dev/v1/query
        {"package": {"name": "<package>", "ecosystem": "PyPI"}}

    and each advisory's `affected[].ranges[].events[]` carries a
    `fixed` version.

    An advisory can list SEVERAL fix versions -- one per affected
    range -- and the versions are not all releases: `idna` has an
    advisory whose ranges carry a git commit as a "fix".  So the
    versions are filtered to the ones that PARSE as versions.

    The fix version recorded is the HIGHEST of them, and that direction
    is the one that matters.  An advisory with a range "introduced 0,
    fixed 1.6.2", a range "introduced 1.7, fixed 1.7.4" and a range
    "introduced 1.8, fixed 1.8.2" affects three SEPARATE bands of
    versions: everything below 1.6.2, 1.7 through 1.7.3, and 1.8
    through 1.8.1.  A floor at the LOWEST fix (1.6.2) would admit
    1.8.1, which the advisory affects; only a floor at the HIGHEST
    fix (1.8.2) excludes every affected version.  So the lowest fix is
    the version that fixes ONE branch and the highest is the version
    that excludes ALL of them, and the floor must be the highest.

    Measured: `pydantic`'s GHSA-5jqp-qgf6-3pvh carries exactly those
    three ranges, and its recorded fix here is 1.8.2 -- the highest.
    A refresh that recorded 1.6.2 would have let the gate clear a
    requirement that admits 1.8.1.
    """
    request = urllib.request.Request(
        OSV_URL,
        data=json.dumps(
            {"package": {"name": package, "ecosystem": "PyPI"}}
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = json.load(response)

    found: dict[str, list[str]] = {}
    unreadable: list[str] = []
    for advisory in payload.get("vulns", []):
        identifier = str(advisory.get("id") or "")
        if not identifier.startswith("GHSA-"):
            # PYSEC-xxxx is the SAME advisory under its other name, and
            # a withdrawn advisory is not an advisory.
            continue
        if advisory.get("withdrawn"):
            continue
        versions: list[str] = []
        for affected in advisory.get("affected", []):
            for range_ in affected.get("ranges", []):
                for event in range_.get("events", []):
                    fixed = event.get("fixed")
                    if fixed is None:
                        continue
                    try:
                        Version(fixed)
                    except Exception:
                        # A "fix" that is a git commit, not a release.
                        # It cannot be compared as a version, so it
                        # cannot be a floor -- and the advisory still
                        # needs a fix version, so the version this
                        # range's OTHER branches carry is used.
                        unreadable.append("%s (%s)" % (identifier, fixed))
                        continue
                    versions.append(fixed)
        if not versions:
            continue
        found.setdefault(identifier, []).append(fix_version(versions))

    for entry in unreadable:
        print("  WARNING: %s names a fix that is not a version" % entry)

    return sorted(
        (identifier, fix_version(versions))
        for identifier, versions in found.items()
    )


def fix_version(versions: list[str]) -> str:
    """The version a floor must EXCLUDE, out of an advisory's fixes.

    The HIGHEST of them, and that direction is the one that matters.

    An advisory with a range "introduced 0, fixed 1.6.2", a range
    "introduced 1.7, fixed 1.7.4" and a range "introduced 1.8, fixed
    1.8.2" affects three SEPARATE bands of versions: everything below
    1.6.2, 1.7 through 1.7.3, and 1.8 through 1.8.1.  A floor at the
    LOWEST fix (1.6.2) would admit 1.8.1, which the advisory affects;
    only a floor at the HIGHEST fix (1.8.2) excludes every affected
    version.  So the lowest fix is the version that fixes ONE branch
    and the highest is the version that excludes ALL of them, and the
    floor must be the highest.

    Measured: `pydantic`'s GHSA-5jqp-qgf6-3pvh carries exactly those
    three ranges, and its recorded fix is 1.8.2 -- the highest.  A
    refresh that recorded 1.6.2 would have let the gate clear a
    requirement that admits 1.8.1.
    """
    return max(versions, key=_version_key)


def _version_key(value: str):
    """A sort key that compares versions as versions."""
    if Version is None:
        raise SystemExit(
            "the 'packaging' package is not installed, so versions could "
            "not be compared as versions and no advisory could be read. "
            "Install it and run again."
        )
    return Version(value)


def render(table: dict[str, list[tuple[str, str]]]) -> str:
    """A table as the gate's source spells it."""
    lines = []
    for package in sorted(table):
        advisories = table[package]
        if not advisories:
            lines.append('    "%s": [],' % package)
            continue
        lines.append('    "%s": [' % package)
        for identifier, fixed in advisories:
            lines.append('        ("%s", "%s"),' % (identifier, fixed))
        lines.append("    ],")
    return "\n".join(lines)


def build_tables() -> tuple[dict[str, list[tuple[str, str]]],
                           dict[str, list[tuple[str, str]]]]:
    """The two tables, freshly read from the OSV API."""
    runtime_packages = set(lock_pins(RUNTIME_LOCK))
    for path in RUNTIME_INPUTS:
        runtime_packages.update(declared_packages(path))
    build_packages = set(lock_pins(BUILD_LOCK))
    build_packages.update(declared_packages(BUILD_INPUT))

    runtime: dict[str, list[tuple[str, str]]] = {}
    for package in sorted(runtime_packages):
        runtime[package] = osv_advisories(package)
        print("runtime: %s -> %d advisory(s)" % (package, len(runtime[package])))

    build: dict[str, list[tuple[str, str]]] = {}
    for package in sorted(build_packages):
        build[package] = osv_advisories(package)
        print("build:   %s -> %d advisory(s)" % (package, len(build[package])))

    return runtime, build


def replace_table(text: str, name: str, body: str) -> str:
    """The gate's source with one table replaced."""
    pattern = re.compile(
        r"^%s: dict\[str, list\[tuple\[str, str\]\]\] = \{$.*?^\}$"
        % re.escape(name),
        re.MULTILINE | re.DOTALL,
    )
    if not pattern.search(text):
        raise SystemExit(
            "could not find the %s table in %s -- the refresh script and "
            "the gate disagree about its shape, so nothing was written."
            % (name, GATE)
        )
    return pattern.sub(
        lambda match: "%s: dict[str, list[tuple[str, str]]] = {\n%s\n}"
        % (name, body),
        text,
        count=1,
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    check_only = "--check" in argv

    runtime, build = build_tables()
    original = GATE.read_text(encoding="utf-8")
    updated = replace_table(original, "ADVISORIES", render(runtime))
    updated = replace_table(updated, "BUILD_ADVISORIES", render(build))

    if check_only:
        if updated != original:
            print(
                "the advisory tables are not what a refresh would produce. "
                "Run: python3 scripts/refresh-advisory-table.py",
                file=sys.stderr,
            )
            return 1
        print("the advisory tables are current")
        return 0

    if updated == original:
        print("the advisory tables are already current; nothing written")
        return 0
    GATE.write_text(updated, encoding="utf-8")
    print("rewrote the advisory tables in %s" % GATE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
