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

THE RULES THAT MAKE IT FAIL-CLOSED
----------------------------------
Three of them, and each one was measured before it was written.

1. **A LOOKUP THAT DID NOT HAPPEN IS NOT A CLAIM.**  The OSV API
   answers `{}` for a package that has no advisory, and `{}` for a
   package that does not exist.  The two answers are byte-identical, so
   an empty answer cannot be written into the table without saying
   which one it was.  Measured: with a degraded answer, `httpx2`'s five
   advisories became zero, the table was written, and the gate then
   cleared a pin of `httpx2==2.10.0` -- five advisories below the fix.

   So an advisory may leave the table only when the answer EXPLAINS it:
   the answer says the advisory is WITHDRAWN, or a human names it with
   `--accept-removal`.  A loss that the answer does not explain is
   refused, and nothing is written.

2. **THE NAME A LOCK NAMES IS THE NAME PIP INSTALLS.**  A lock can pin
   `httpx2[http2]==2.10.0`, and the extras marker is not part of the
   distribution's name.  The refresh used to look up the whole string,
   got `{}` for a distribution that does not exist, and wrote an empty
   entry -- while the real `httpx2` entry went unconsulted.  Measured:
   the gate then cleared that pin.

   So the refresh and the gate now take the name from the GATE's own
   parser, and there is one rule rather than two that can disagree.

3. **A RESPONSE THAT IS NOT AN ANSWER IS REFUSED.**  A body that is not
   an object, or an object with no `vulns` key, is a different
   response -- not "no advisory".  The refresh refuses it and writes
   nothing.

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
      python3 scripts/refresh-advisory-table.py --accept-removal GHSA-xxxx

`--check` writes nothing and exits non-zero if the file on disk is not
what a refresh would produce.  That is the form that can run in a
pipeline later, if it ever should.
"""
from __future__ import annotations

import ast
import importlib.util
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

def _load_gate():
    """The gate module, so there is ONE rule for a package's name.

    The gate's filename carries a hyphen, so it cannot be imported by
    name; it is loaded the way a script is.

    The refresh and the gate must agree about what a requirement line
    NAMES.  Measured: the gate's declaration path stripped an extras
    marker and its lock path did not, so the two paths disagreed about
    the same pin -- and the refresh, which had a third copy of the
    rule, looked up `httpx2[http2]`, a distribution that does not
    exist, and wrote an empty entry for it.
    """
    spec = importlib.util.spec_from_file_location("dependency_advisories", GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _gate_rules():
    """The gate's own name rules -- or a refusal.

    A stand-in would be a SECOND copy of the rule, which is the defect
    this slice is about.  So there is none: if the gate cannot be
    loaded, the refresh refuses, because it cannot then know what name
    the gate will look up.
    """
    try:
        return _load_gate()
    except Exception as error:
        raise SystemExit(
            "the advisory gate (%s) could not be loaded, so the refresh "
            "cannot take the gate's own rule for a package's name -- and "
            "a second copy of that rule is the defect this script exists "
            "to close. Nothing was written. (%s)" % (GATE, error)
        )


def lock_pins(path: Path, rules=None) -> dict[str, str]:
    """Every pin in a lock, as ``normalised name -> version``.

    The NAME comes from the gate's own parser, so the refresh and the
    gate read the same pin the same way.  An extras marker is not part
    of a distribution's name -- pip installs `httpx2`, not
    `httpx2[http2]` -- and there is no distribution called
    `httpx2[http2]`, so an index lookup for one answers "no advisory"
    and an empty entry is written for a package that does not exist.
    """
    if rules is None:
        rules = _gate_rules()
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
        distribution = rules._distribution_name(name)
        if distribution and version:
            found[rules._normalise(distribution)] = version
    return found


def declared_packages(path: Path, rules=None) -> list[str]:
    """Every package a requirements file declares."""
    if rules is None:
        rules = _gate_rules()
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
        name = rules._package_name(line)
        if name:
            found.append(rules._normalise(name))
    return found


def osv_advisories(package: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The GHSA advisories that affect a package, and the ids withdrawn.

    The OSV API's shape, as read:

        POST https://api.osv.dev/v1/query
        {"package": {"name": package, "ecosystem": "PyPI"}}

    and each advisory's `affected[].ranges[].events[]` carries a
    `fixed` version.

    An advisory can list SEVERAL fix versions -- one per affected
    range -- and the versions are not all releases: `idna` has an
    advisory whose ranges carry a git commit as a "fix".  So the
    versions are filtered to the ones that PARSE as versions, and the
    HIGHEST of them is the one recorded -- see `fix_version`.

    The answer's SHAPE is checked before it is read.  The API answers
    `{}` for a package with no advisory AND `{}` for a package that
    does not exist -- byte-identical, measured -- so `{}` is the
    legitimate "no advisory" answer and is read as one.  A body that
    is not an object, or an object that is not empty and has no
    `vulns` key, is a DIFFERENT response and is refused: reading it as
    "no advisory" would record a lookup that never happened.

    The WITHDRAWN ids come back with the advisories, because a removal
    the answer EXPLAINS and a removal it does not are different things,
    and only the first may be written.
    """
    request = urllib.request.Request(
        OSV_URL,
        data=json.dumps(
            {"package": {"name": package, "ecosystem": "PyPI"}}
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as error:
        raise SystemExit(
            "the OSV API answered %s for %s, so no advisory could be read "
            "for it. The table was not written. (%s)"
            % (error.code, package, error)
        )
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as error:
        raise SystemExit(
            "the OSV API could not be reached for %s, so no advisory could "
            "be read for it. The table was not written. (%s)"
            % (package, error)
        )

    return advisories_from_payload(payload, package)


def advisories_from_payload(
    payload: object, package: str = "<unknown>"
) -> tuple[list[tuple[str, str]], list[str]]:
    """The advisories in an OSV answer, and the ids it says are withdrawn.

    Split out from `osv_advisories` so that the READING can be driven
    over a crafted answer -- including a degraded one -- without a
    network.  A rule that can only be exercised against the live
    service is a rule whose coverage is a claim.
    """
    if not isinstance(payload, dict):
        raise SystemExit(
            "the OSV API answered %r for %s, which is not an object, so "
            "no advisory could be read. The table was not written."
            % (type(payload).__name__, package)
        )
    if payload and "vulns" not in payload:
        raise SystemExit(
            "the OSV API answered an object with no 'vulns' key for %s. "
            "That is not an answer about advisories -- it is a different "
            "response -- and writing an empty entry for it would record "
            "a lookup that never happened. The table was not written."
            % package
        )

    found: dict[str, list[str]] = {}
    withdrawn: list[str] = []
    unreadable: list[str] = []
    for advisory in payload.get("vulns", []):
        identifier = str(advisory.get("id") or "")
        if advisory.get("withdrawn"):
            # A withdrawn advisory is not an advisory any more -- but its
            # id is RECORDED, so that a removal the answer explains can
            # be told from a loss.
            withdrawn.append(identifier)
            continue
        if not identifier.startswith("GHSA-"):
            # PYSEC-xxxx is the SAME advisory under its other name, and
            # recording both would double-count every one of them.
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

    return (
        sorted(
            (identifier, fix_version(versions))
            for identifier, versions in found.items()
        ),
        sorted(set(withdrawn)),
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


def build_tables(
    rules=None,
    lookup=None,
) -> tuple[
    dict[str, list[tuple[str, str]]],
    dict[str, list[tuple[str, str]]],
    set[str],
]:
    """The two tables, freshly read -- and the ids the answer withdrew.

    The lookup is a parameter so that a case can drive the refresh over
    a DEGRADED answer -- one that lost an advisory -- without a
    network.  A rule that can only be exercised against the live
    service is a rule whose coverage is a claim.
    """
    if rules is None:
        rules = _gate_rules()
    if lookup is None:
        lookup = osv_advisories

    runtime_packages = set(lock_pins(RUNTIME_LOCK, rules))
    for path in RUNTIME_INPUTS:
        runtime_packages.update(declared_packages(path, rules))
    build_packages = set(lock_pins(BUILD_LOCK, rules))
    build_packages.update(declared_packages(BUILD_INPUT, rules))

    withdrawn: set[str] = set()

    runtime: dict[str, list[tuple[str, str]]] = {}
    for package in sorted(runtime_packages):
        advisories, gone = lookup(package)
        withdrawn.update(gone)
        runtime[package] = advisories
        print("runtime: %s -> %d advisory(s)" % (package, len(advisories)))

    build: dict[str, list[tuple[str, str]]] = {}
    for package in sorted(build_packages):
        advisories, gone = lookup(package)
        withdrawn.update(gone)
        build[package] = advisories
        print("build:   %s -> %d advisory(s)" % (package, len(advisories)))

    return runtime, build, withdrawn


def read_table(text: str, name: str) -> dict[str, list[tuple[str, str]]]:
    """The table the gate's source currently holds.

    Read with `ast`, not by executing the gate: the source is the thing
    being compared against, and executing it would make the comparison
    depend on the module running.
    """
    pattern = re.compile(
        r"^%s: dict\[str, list\[tuple\[str, str\]\]\] = (?P<value>\{.*?\n\})$"
        % re.escape(name),
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if match is None:
        raise SystemExit(
            "could not find the %s table in %s -- the refresh script and "
            "the gate disagree about its shape, so nothing was written."
            % (name, GATE)
        )
    try:
        return ast.literal_eval(match.group("value"))
    except (ValueError, SyntaxError) as error:
        raise SystemExit(
            "the %s table in %s could not be read (%s), so the refresh "
            "cannot tell what it currently holds and nothing was written."
            % (name, GATE, error)
        )


def removed_advisories(
    old: dict[str, list[tuple[str, str]]],
    new: dict[str, list[tuple[str, str]]],
) -> list[tuple[str, str]]:
    """The advisories the old table held and the new one does not.

    Compared by ID, not by ID-and-fix-version: an advisory that is
    still there with a DIFFERENT fix version is not a removal, and a
    fix version that MOVES is the OSV data being corrected, which is
    an improvement.

    A package that is not in the NEW table at all is skipped: the set
    of packages comes from the lock files and the requirement files,
    not from the API, so a package that left it left because a FILE
    changed -- and that is a change a reviewer reads, not a loss.
    """
    removed: list[tuple[str, str]] = []
    for package, advisories in sorted(old.items()):
        if package not in new:
            # The package left the SET, and the set comes from the lock
            # files and the requirement files -- not from the API.  So
            # this is a FILE change, which a reviewer reads; it is not
            # a loss, and it is not an advisory removal.
            continue
        new_ids = {identifier for identifier, _ in new[package]}
        for identifier, _fixed in advisories:
            if identifier not in new_ids:
                removed.append((package, identifier))
    return removed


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


def main(argv: list[str] | None = None, lookup=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    check_only = "--check" in argv

    accepted: set[str] = set()
    for index, argument in enumerate(argv):
        if argument == "--accept-removal" and index + 1 < len(argv):
            accepted.update(
                piece.strip()
                for piece in argv[index + 1].split(",")
                if piece.strip()
            )

    rules = _gate_rules()
    runtime, build, withdrawn = build_tables(rules, lookup=lookup)

    original = GATE.read_text(encoding="utf-8")
    old_runtime = read_table(original, "ADVISORIES")
    old_build = read_table(original, "BUILD_ADVISORIES")

    # THE FAIL-CLOSED RULE.  An advisory may leave the table only when
    # the new answer explains it: it says the advisory is WITHDRAWN, or
    # a human named it.  A LOSS -- a degraded answer, a truncated
    # response, an answer about a different package -- is not a
    # removal, and it is refused.
    unexplained: list[tuple[str, str, str]] = []
    for label, old, new in (
        ("ADVISORIES", old_runtime, runtime),
        ("BUILD_ADVISORIES", old_build, build),
    ):
        for package, identifier in removed_advisories(old, new):
            why = None
            if identifier in withdrawn:
                why = "the answer says it is withdrawn"
            elif identifier in accepted:
                why = "a human accepted its removal"
            if why is None:
                unexplained.append((label, package, identifier))
            else:
                print(
                    "%s: %s's %s is leaving the table -- %s"
                    % (label, package, identifier, why)
                )

    if unexplained:
        print("", file=sys.stderr)
        print(
            "the refresh would DROP %d advisory(ies) the current table "
            "holds, and the answer does not explain them:"
            % len(unexplained),
            file=sys.stderr,
        )
        for label, package, identifier in unexplained:
            print(
                "  %s: %s -- %s" % (label, package, identifier),
                file=sys.stderr,
            )
        print(
            "\nA loss that the answer does not explain is not a removal. It "
            "is what a degraded answer looks like, and a table that lost "
            "an advisory clears a pin the advisory affects. Nothing was "
            "written.\nIf the removal is real, re-run with "
            "--accept-removal <advisory-id>.",
            file=sys.stderr,
        )
        return 1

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
