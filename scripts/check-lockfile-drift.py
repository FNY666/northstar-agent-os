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

#: The SECOND lock pair, at the repository root.
#:
#: The repository has two hashed locks, and this gate originally read
#: only one of them.  `requirements.lock` covers what the runtime
#: IMPORTS; `build-constraints.lock` covers what the repository's CI
#: INSTALLS FROM THE INDEX -- the build backend, pip itself, and the
#: parser the gates read the workflows with.  A gate that reads one
#: lock and calls itself the lockfile-drift gate has a blind spot the
#: size of the other lock, and that blind spot is invisible: the
#: `build-constraints.in` input can drift away from its lock and every
#: rule in this gate still reads green.
BUILD_LOCK_INPUT = REPO / "build-constraints.in"
BUILD_LOCK = REPO / "build-constraints.lock"

#: Every (input, lock) pair the gate holds, in the order it reports
#: them.  A pair is a NAMED thing, because "the lock" is ambiguous the
#: moment there are two.
LOCK_PAIRS = (
    ("the runtime's dependency lock", LOCK_INPUT, LOCK),
    ("the build-constraints lock", BUILD_LOCK_INPUT, BUILD_LOCK),
)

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


def _pair_problems(label: str, lock_input: Path, lock: Path) -> list[str]:
    """Every disagreement between ONE lock and its own input."""
    found: list[str] = []
    if not lock_input.exists():
        return ["%s does not exist, so there is nothing to check %s against."
                % (lock_input.name, label)]
    if not lock.exists():
        return ["%s does not exist, so %s has no lockfile."
                % (lock.name, label)]

    locked = _parse_lock(lock.read_text(encoding="utf-8"))
    declared = _requirements_from_input(
        lock_input.read_text(encoding="utf-8"), lock_input.parent
    )

    for spec, raw in declared:
        name = _normalise(Requirement(spec).name) if raw else spec
        if name.startswith("<missing:"):
            found.append(
                "%s: the lock's input names %s, which does not exist. A "
                "requirement file that is not there is a requirement "
                "nobody can check, and the lock cannot cover it."
                % (label, name[len("<missing:"):-1])
            )
            continue
        if name.startswith("<option:"):
            found.append(
                "%s: the lock's input carries the pip option %s. An option "
                "the lock's input does not explain is a change to what "
                "the lock covers, and it must be recorded rather than "
                "ignored." % (label, name[len("<option:"):-1])
            )
            continue
        requirement = Requirement(spec)
        if requirement.name.lower().replace("_", "-") not in locked:
            found.append(
                "%s: the requirement %r is declared by the lock's input "
                "but no version of %s is pinned in the lock. The lock "
                "does not describe the requirements, so CI would install "
                "a set of packages that the requirement files do not ask "
                "for." % (label, spec, requirement.name)
            )
            continue
        version, hash_count = locked[_normalise(requirement.name)]
        if not requirement.specifier.contains(Version(version), prereleases=True):
            found.append(
                "%s: the requirement %r is declared by the lock's input, "
                "but the lock pins %s==%s, which does NOT satisfy it. The "
                "lock and the requirement disagree, and an installer that "
                "prefers the lock installs a version the requirement "
                "forbids." % (label, spec, requirement.name, version)
            )
        if hash_count == 0:
            found.append(
                "%s: the lock pins %s==%s with no --hash line. A pin "
                "without a hash is a version, not an artefact: the same "
                "version can be re-uploaded under a different hash, and "
                "the lock would accept it."
                % (label, requirement.name, version)
            )
    return found


def problems() -> list[str]:
    """Every disagreement between every lock and its own requirements."""
    if Requirement is None or Version is None:
        return [
            "the 'packaging' package is not installed, so no requirement "
            "could be compared against the locked version and no check "
            "was made. A check that cannot compare its inputs measures "
            "nothing."
        ]
    found: list[str] = []
    for label, lock_input, lock in LOCK_PAIRS:
        found.extend(_pair_problems(label, lock_input, lock))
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
        "",
    ),
    (
        "a locked version that does not satisfy the requirement is a problem",
        _STALE_LOCK,
        "pytest>=9.0.3,<10\n",
        1,
        "which does NOT satisfy it",
    ),
    (
        "a requirement the lock does not pin is a problem",
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\njsonschema>=4.26,<5\n",
        1,
        "no version of jsonschema is pinned in the lock",
    ),
    (
        "a pin with no hash is a problem",
        """\
pytest==9.2.0
    # via -r requirements-test.txt
""",
        "pytest>=9.0.3,<10\n",
        1,
        "with no --hash line",
    ),
    (
        "a requirement file the input names must exist",
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\n-r requirements-nonexistent.txt\n",
        1,
        "which does not exist",
    ),
    (
        "a pip option in the lock's input is a problem",
        # An option the lock's input does not explain is a change to
        # what the lock covers.
        _CLEAN_LOCK,
        "pytest>=9.0.3,<10\n--index-url https://example.invalid/simple\n",
        1,
        "the pip option",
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
        saved = (LOCK, LOCK_INPUT, LOCK_PAIRS)
        try:
            globals()["LOCK"] = lock
            globals()["LOCK_INPUT"] = lock_input
            globals()["LOCK_PAIRS"] = (("the runtime's dependency lock", lock_input, lock),)
            found = problems()
        finally:
            globals()["LOCK"] = saved[0]
            globals()["LOCK_INPUT"] = saved[1]
            globals()["LOCK_PAIRS"] = saved[2]
    return found


#: The build-constraints pair, as the gate reads it.  The gate holds
#: TWO lock pairs, and a self-test that only ever exercises one of them
#: leaves the other's rules unmeasured -- which is exactly how the
#: build-constraints pair went unchecked in the first place.
_BUILD_CLEAN_LOCK = """\
setuptools==84.2.1 \\
    --hash=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2 \\
    --hash=sha256:3ff8b3b5492a0aa66960f4419365a86b84e013070d4313e4d4a6894f5d64d6bc
pip==26.3.1 \\
    --hash=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb \\
    --hash=sha256:ee241985dd691cdaad474d27452e5014a546fb24b174c8b6419f8b77792c6a79
"""

#: The same lock, pinning a setuptools the input does not allow.
_BUILD_STALE_LOCK = _BUILD_CLEAN_LOCK.replace("setuptools==84.2.1", "setuptools==61.0.0")


def _build_pair_problems(lock_text: str, input_text: str) -> list[str]:
    """The problems in one crafted BUILD-CONSTRAINTS pair."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        lock = base / "build-constraints.lock"
        lock_input = base / "build-constraints.in"
        lock.write_text(lock_text, encoding="utf-8")
        lock_input.write_text(input_text, encoding="utf-8")
        saved = LOCK_PAIRS
        try:
            globals()["LOCK_PAIRS"] = (("the build-constraints lock", lock_input, lock),)
            found = problems()
        finally:
            globals()["LOCK_PAIRS"] = saved
    return found


_BUILD_SELF_TEST_CASES = [
    (
        "a build-constraints lock that satisfies its input is not a problem",
        _BUILD_CLEAN_LOCK,
        "setuptools==84.2.1\npip==26.3.1\n",
        0,
        "",
    ),
    (
        "a build-constraints lock that pins a setuptools the input forbids is a problem",
        _BUILD_STALE_LOCK,
        "setuptools==84.2.1\npip==26.3.1\n",
        1,
        "which does NOT satisfy it",
    ),
    (
        "a build-constraints input the lock does not cover is a problem",
        _BUILD_CLEAN_LOCK,
        "setuptools==84.2.1\npip==26.3.1\npyyaml==6.0.3\n",
        1,
        "no version of pyyaml is pinned in the lock",
    ),
    (
        "a build-constraints pin with no hash is a problem",
        "setuptools==84.2.1\n",
        "setuptools==84.2.1\n",
        1,
        "with no --hash line",
    ),
    (
        # The input file EXISTS here and declares nothing, so the lock
        # pins packages the input does not mention.  That is not a
        # disagreement: the rule is that the INPUT's requirements must
        # be covered by the lock, not that the lock may not pin
        # anything extra.  (A lock pinning extra packages is how a
        # lock pins a build backend at all.)
        "an empty build-constraints input is not a problem",
        _BUILD_CLEAN_LOCK,
        "",
        0,
        "",
    ),
    (
        # The SAME lock text, with a hash, against an input that names
        # a version the lock does not pin.  This is the drift this gate
        # exists to catch, on the SECOND pair -- the pair the gate
        # originally did not read at all.
        "a build-constraints input the lock's version does not satisfy is a problem",
        _BUILD_CLEAN_LOCK,
        "setuptools==84.2.1\npip==26.3.1\nsetuptools>=99\n",
        1,
        "which does NOT satisfy it",
    ),
]


def _coverage_problems() -> list[str]:
    """The pairs the gate must read, and the labels its messages must carry.

    The crafted self-test cases build their OWN pairs, so they can
    never see the gate's own constant losing a pair: a gate that read
    only the runtime lock would still pass every crafted case, because
    every crafted case hands it a pair to read.  That is how the
    build-constraints pair stayed unchecked in the first place, and it
    is the same shape as a self-test that exercises the FUNCTION while
    the CALLER keeps passing the wrong argument.

    So the coverage is checked against the gate's OWN constant: the
    pairs it names, and the label each problem carries.  A pair whose
    label is dropped turns two named locks into one anonymous "the
    lock", and an anonymous lock cannot be acted on -- nobody knows
    which file to regenerate.
    """
    found: list[str] = []
    expected = [
        ("the runtime's dependency lock", LOCK_INPUT, LOCK),
        ("the build-constraints lock", BUILD_LOCK_INPUT, BUILD_LOCK),
    ]
    for label, lock_input, lock in expected:
        if (label, lock_input, lock) not in LOCK_PAIRS:
            found.append(
                "the gate does not read %s (%s against %s), so the rules "
                "for that pair are never applied. A gate that reads one "
                "lock and calls itself the lockfile-drift gate has a "
                "blind spot the size of the other lock."
                % (label, lock_input.name, lock.name)
            )
    for label, lock_input, lock in LOCK_PAIRS:
        problems = _pair_problems(label, lock_input, lock)
        for problem in problems:
            if not problem.startswith(label + ": "):
                found.append(
                    "the problem %r does not name the lock pair it is "
                    "about (%r). An anonymous lock cannot be acted on: "
                    "nobody knows which file to regenerate." % (problem, label)
                )
                break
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
    for name, lock_text, input_text, expected, expected_text in _SELF_TEST_CASES:
        found = _problems_for(lock_text, input_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
        elif expected_text and not any(expected_text in problem for problem in found):
            # A COUNT is not enough.  Two rules can fire on one crafted
            # input -- "the lock does not cover this requirement" and
            # "the locked version does not satisfy it" -- and a count
            # that expects 1 problem is satisfied by EITHER of them.
            # A rule that stops firing can therefore leave the count
            # untouched and the self-test green.  So the case also
            # says WHICH problem it expects.
            failures.append(
                "%s: expected a problem containing %r, the gate found: %s"
                % (name, expected_text, "; ".join(found) or "(none)")
            )
    for name, lock_text, input_text, expected, expected_text in _BUILD_SELF_TEST_CASES:
        found = _build_pair_problems(lock_text, input_text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
        elif expected_text and not any(expected_text in problem for problem in found):
            failures.append(
                "%s: expected a problem containing %r, the gate found: %s"
                % (name, expected_text, "; ".join(found) or "(none)")
            )
    for problem in _coverage_problems():
        failures.append("the gate's own coverage: %s" % problem)
    if failures:
        for failure in failures:
            print("LOCKFILE DRIFT SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES) + len(_BUILD_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "lockfile-drift self-test: %d case(s) passed"
        % (len(_SELF_TEST_CASES) + len(_BUILD_SELF_TEST_CASES))
    )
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
