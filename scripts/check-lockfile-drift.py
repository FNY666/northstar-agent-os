#!/usr/bin/env python3
"""Check that the lockfile still describes the requirements it was compiled from.

A lockfile is a CLAIM: "these exact versions, with these exact hashes,
satisfy those requirements".  The claim goes stale the moment a
requirement changes, and a stale lock is worse than no lock -- CI keeps
installing the pinned versions while the requirement files say something
else, so the two disagree and nobody notices which one is read.

WHAT THIS CHECKS
----------------
1. **Every requirement in the lock's input is satisfied by the pinned
   version.**  If `requirements.txt` says `pytest>=9.0.3` and the lock
   pins `pytest==9.0.2`, the lock does not describe the requirement, and
   an installer that prefers the lock installs a version the requirement
   forbids.

2. **Every requirement in the lock's input appears in the lock.**  A
   requirement that was added and the lock not regenerated is the same
   disagreement, one step further on.

3. **Every pinned version carries at least one hash.**  A pin without a
   hash is a version, not an artefact: the same version can be
   re-uploaded under a different hash, and the lock would accept it.

THE CHECK IS OFFLINE AND DETERMINISTIC
---------------------------------------
It does NOT re-resolve the requirements against an index.  Re-resolving
would make the check a function of what the index offers today, which is
the opposite of what a lockfile is for, and it would need the network in
the pipeline.  The check compares the lock against the requirement
files, which are both in the tree, so the verdict is a function of the
tree alone.

WHAT IT DOES NOT CHECK
----------------------
That the hashes are the ones PyPI publishes.  That is what `pip install
--require-hashes` is for, and it is checked at install time by pip
itself, on every artefact, at the moment it is fetched.  This gate
settles the question the installer cannot: whether the lock and the
requirements still agree.

Run: python3 scripts/check-lockfile-drift.py
"""
from __future__ import annotations

import re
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

#: The lock's INPUT: the file the lock was compiled from.
LOCK_INPUT = RUNTIME / "requirements-lock.in"

#: The lock itself.
LOCK = RUNTIME / "requirements.lock"

#: A pinned requirement line: ``name==version`` with optional extras.
_PIN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?P<extras>\[[^\]]*\])?"
    r"==(?P<version>[^\s\\]+)"
)

#: A hash line.
_HASH = re.compile(r"^\s+--hash=sha256:[0-9a-f]{64}\s*\\?\s*$")


def _normalise(name: str) -> str:
    """A package name in the form pip indexes it by."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_lock(text: str) -> dict[str, tuple[str, int]]:
    """The locked versions, as ``{name: (version, hash count)}``.

    A pinned requirement may span several lines -- the version, then one
    or more ``--hash=`` lines -- so the parse walks lines and attaches
    each hash to the requirement it follows.
    """
    locked: dict[str, tuple[str, int]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if _HASH.match(line):
            if current is None:
                continue
            version, count = locked[current]
            locked[current] = (version, count + 1)
            continue
        match = _PIN.match(line.strip())
        if match is None:
            current = None
            continue
        current = _normalise(match.group("name"))
        locked[current] = (match.group("version"), 0)
    return locked


def _requirements_from_input(text: str, base: Path) -> list[tuple[str, str]]:
    """The requirements the lock's input declares, as ``(name, specifier)``.

    The ``-r`` lines are followed, because the input's whole purpose is
    to name the runtime's requirement files.  A missing file is an
    error the caller reports: a requirement file that is not there is a
    requirement nobody can check.
    """
    found: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r "):
            path = (base / line[3:].strip()).resolve()
            if not path.exists():
                found.append(("<missing:%s>" % line[3:].strip(), ""))
                continue
            found.extend(_requirements_from_input(path.read_text(encoding="utf-8"), path.parent))
            continue
        if line.startswith("-"):
            # Any other pip option.  There are none in this input; if one
            # appears it would change what the lock covers, so it is
            # reported rather than ignored.
            found.append(("<option:%s>" % line, ""))
            continue
        if ";" in line:
            line = line.split(";", 1)[0].strip()
        if not line:
            continue
        found.append((line, line))
    return found


def problems() -> list[str]:
    """Every disagreement between the lock and the requirements."""
    if Requirement is None or Version is None:
        return [
            "the 'packaging' package is not installed, so no requirement "
            "could be compared against the locked version and no check "
            "was made. A check that cannot compare its inputs measures "
            "nothing."
        ]
    found: list[str] = []
    if not LOCK_INPUT.exists():
        return ["%s does not exist, so there is nothing to check the lock against." % LOCK_INPUT.name]
    if not LOCK.exists():
        return ["%s does not exist, so the repository has no lockfile." % LOCK.name]

    locked = _parse_lock(LOCK.read_text(encoding="utf-8"))
    declared = _requirements_from_input(
        LOCK_INPUT.read_text(encoding="utf-8"), LOCK_INPUT.parent
    )

    for spec, raw in declared:
        name = _normalise(Requirement(spec).name) if raw else spec
        if name.startswith("<missing:"):
            found.append(
                "the lock's input names %s, which does not exist. A "
                "requirement file that is not there is a requirement "
                "nobody can check, and the lock cannot cover it."
                % name[len("<missing:"):-1]
            )
            continue
        if name.startswith("<option:"):
            found.append(
                "the lock's input carries the pip option %s. An option the "
                "lock's input does not explain is a change to what the "
                "lock covers, and it must be recorded rather than "
                "ignored." % name[len("<option:"):-1]
            )
            continue
        requirement = Requirement(spec)
        if requirement.name.lower().replace("_", "-") not in locked:
            found.append(
                "the requirement %r is declared by the lock's input but no "
                "version of %s is pinned in the lock. The lock does not "
                "describe the requirements, so CI would install a set of "
                "packages that the requirement files do not ask for."
                % (spec, requirement.name)
            )
            continue
        version, hash_count = locked[_normalise(requirement.name)]
        if not requirement.specifier.contains(Version(version), prereleases=True):
            found.append(
                "the requirement %r is declared by the lock's input, but "
                "the lock pins %s==%s, which does NOT satisfy it. The lock "
                "and the requirement disagree, and an installer that "
                "prefers the lock installs a version the requirement "
                "forbids." % (spec, requirement.name, version)
            )
        if hash_count == 0:
            found.append(
                "the lock pins %s==%s with no --hash line. A pin without a "
                "hash is a version, not an artefact: the same version can "
                "be re-uploaded under a different hash, and the lock "
                "would accept it." % (requirement.name, version)
            )
    return found


# --------------------------------------------------------------------------
# The self-test.
#
# Each case is a crafted pair of (lock text, input text) and the number
# of problems it must produce.  A rule that stops firing, or a rule that
# starts firing on clean input, is caught here rather than by a real
# defect reaching the pipeline.
# --------------------------------------------------------------------------

_CLEAN_LOCK = """\
# a comment
annotated-types==0.8.0 \\
    --hash=sha256:13b2beaad985e05e2d6407ee4c4f35590b11f8d693a258a561055cac8f64cab7 \\
    --hash=sha256:f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0
    # via pydantic
pytest==9.2.0 \\
    --hash=sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
    # via -r requirements-test.txt
"""

#: The same lock, pinning a version the requirement forbids.
_STALE_LOCK = _CLEAN_LOCK.replace("pytest==9.2.0", "pytest==9.0.2")

_SELF_TEST_CASES = [
    (
        "a lock that satisfies its input is not a problem",
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\n",
        0,
    ),
    (
        "a locked version that does not satisfy the requirement is a problem",
        _STALE_LOCK,
        "pytest>=9.0.3,<10\n",
        1,
    ),
    (
        "a requirement the lock does not pin is a problem",
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\njsonschema>=4.26,<5\n",
        1,
    ),
    (
        "a pin with no hash is a problem",
        """\
pytest==9.2.0
    # via -r requirements-test.txt
""",
        "pytest>=9.0.3,<10\n",
        1,
    ),
    (
        "a requirement file the input names must exist",
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\n-r requirements-nonexistent.txt\n",
        1,
    ),
    (
        "a pip option in the lock's input is a problem",
        # An option the lock's input does not explain is a change to
        # what the lock covers.
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\n--index-url https://example.invalid/simple\n",
        1,
    ),
]


def _problems_for(lock_text: str, input_text: str) -> list[str]:
    """The problems in one crafted (lock, input) pair.

    The pair is written into a temporary directory so the `-r` following
    and the "the file does not exist" rule are exercised against a real
    filesystem rather than a stub.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        lock = base / "requirements.lock"
        lock_input = base / "requirements-lock.in"
        lock.write_text(lock_text, encoding="utf-8")
        lock_input.write_text(input_text, encoding="utf-8")
        saved = (LOCK, LOCK_INPUT)
        try:
            globals()["LOCK"] = lock
            globals()["LOCK_INPUT"] = lock_input
            found = problems()
        finally:
            globals()["LOCK"] = saved[0]
            globals()["LOCK_INPUT"] = saved[1]
    return found


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch."""
    if Requirement is None or Version is None:
        print(
            "LOCKFILE DRIFT SELF-TEST: the 'packaging' package is not "
            "installed, so no case could be compared and none of the "
            "rules could be exercised. A self-test that cannot compare "
            "its cases measures nothing.",
            file=sys.stderr,
        )
        return 1
    failures: list[str] = []
    for name, lock_text, input_text, expected in _SELF_TEST_CASES:
        found = _problems_for(lock_text, input_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    if failures:
        for failure in failures:
            print("LOCKFILE DRIFT SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print("lockfile-drift self-test: %d case(s) passed" % len(_SELF_TEST_CASES))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    found = problems()
    if found:
        for problem in found:
            print("LOCKFILE DRIFT: %s" % problem, file=sys.stderr)
        print(
            "\n%d lockfile drift problem(s). A lock that does not describe "
            "the requirements is a lock that CI installs in place of the "
            "requirements." % len(found),
            file=sys.stderr,
        )
        return 1
    print(
        "the lockfile still describes the requirements it was compiled "
        "from, and every pinned version carries a hash"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
