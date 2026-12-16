"""RED-before measurement for the MCP use-time gate remainders slice.

This slice closed two named remainders of the previous use-time gate
slice:

* **R-AUTH-FORM** -- a two-argument authorizer does not weigh the
  arguments, and the gate could not tell the caller wanted an
  argument-aware one;
* **R-INTERFACE-PARTIAL** -- the decomposed interface read three
  keywords of a JSON Schema, so a widening ``enum`` or an opened
  ``additionalProperties`` moved nothing.

The RED-before measurement has **two halves**, and both are measured
rather than asserted.

**Half one: the two remainders against the PREVIOUS module.**  The
previous module is kept as a **frozen blob** -- a base64 payload
inside this tool -- and this script writes it into a copy of the
component in place of the current module, then runs the two remainder
classes of the suite against that copy.  Every test that exercises a
remainder must **fail** there: a remainder that passed against the
previous module was never a remainder.

The blob is inlined rather than shipped as a file under ``tests/`` for
a measured reason: a ``.py`` file under a directory named ``tests/``
moves the repository's ``tests/``-corpus count, which another
window's gate holds to a stated figure.  A file that changes another
window's pin is a file this slice does not get to add, so the
previous module travels inside the tool that measures against it.

**Half two: each planted fault against the suite.**  A fault is applied
to a copy of the whole component and the component's own test suite is
run against that copy.  A fault that changes no reading must change no
test outcome either -- so every fault must produce at least one NAMED
failure.

The measurement is printed, not asserted: the teeth test in the suite
already asserts the equivalence (live reading vs mutant reading), and
this script is the other half -- the mutant reading must also break the
suite, not just differ.

Run:  python3 -m pytest tests/test_mcp_use_gate.py -q   (green)
      python3 tools/measure_red_variants_use_gate.py      (this)
"""
from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
TEST_FILE = COMPONENT_ROOT / "tests" / "test_mcp_use_gate.py"

#: The md5 of the previous module this slice's RED-before is measured
#: against.  The blob below is decoded and checked against it, so a
#: payload that was truncated or edited cannot silently become the
#: "before" the measurement claims.
PREVIOUS_MODULE_MD5 = "65727be2680284500fdf2a28b4e85edb"

#: The previous module, as a zlib-compressed base64 blob.
PREVIOUS_MODULE_BLOB = (
    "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"
)

#: The test classes that exercise the two remainders this slice closed.
REMAINDER_CLASSES = (
    "AuthorizerFormTests",
    "InterfaceConstraintTests",
)


def previous_module_source() -> str:
    """The previous module's source, from the frozen blob."""
    import hashlib

    raw = zlib.decompress(base64.b64decode(PREVIOUS_MODULE_BLOB))
    text = raw.decode("utf-8")
    digest = hashlib.md5(raw).hexdigest()
    if digest != PREVIOUS_MODULE_MD5:
        raise AssertionError(
            "the frozen previous module is not the one this slice's "
            "RED-before was measured against: %s != %s"
            % (digest, PREVIOUS_MODULE_MD5)
        )
    return text


def mutants() -> list[tuple[str, str, str, str]]:
    """The planted faults, read out of the suite's OWN table.

    The table is imported rather than parsed: a parser that
    reconstructs the table can disagree with it, and then the
    measurement would be of the parser's table rather than of the
    suite's.
    """
    sys.path.insert(0, str(COMPONENT_ROOT))
    sys.path.insert(0, str(COMPONENT_ROOT / "tests"))
    import test_mcp_use_gate as suite

    return [
        (mutant.name, mutant.module, mutant.needle, mutant.replacement)
        for mutant in suite._MUTANTS
    ]


def _copy_of_the_component(prefix: str) -> Path:
    """A copy of the whole component, in a fresh temporary directory."""
    workdir = Path(tempfile.mkdtemp(prefix=prefix))
    target = workdir / "component"
    shutil.copytree(
        COMPONENT_ROOT,
        target,
        ignore=shutil.ignore_patterns("__pycache__", "build", "*.egg-info"),
    )
    return workdir


def _run_suite(target: Path, selection: list[str]) -> tuple[int, list[str]]:
    """Run the suite in a copy, and report the named failures."""
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/test_mcp_use_gate.py",
            "-q",
            "--no-header",
            "-p",
            "no:cacheprovider",
        ]
        + selection,
        cwd=str(target),
        capture_output=True,
        text=True,
    )
    failures = [
        line.split("::")[-1]
        for line in completed.stdout.splitlines()
        if line.startswith("FAILED ") or line.startswith("SUBFAILED")
    ]
    return completed.returncode, failures


def run_red_variant(name: str, module: str, needle: str, replacement: str) -> list[str]:
    """Plant one fault in a copy and run the suite against the copy."""
    workdir = _copy_of_the_component("w3-use-gate-red-")
    target = workdir / "component"
    try:
        path = target / module
        source = path.read_text(encoding="utf-8")
        if needle not in source:
            raise AssertionError("the fault %s has no needle to plant" % name)
        path.write_text(source.replace(needle, replacement), encoding="utf-8")
        _code, failures = _run_suite(target, [])
        return failures
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_against_the_previous_module() -> list[str]:
    """Run the two remainder classes against the PREVIOUS module.

    The previous module stands in for the current one in a copy of the
    component.  Every test that exercises a remainder must fail there:
    a remainder that passed against the previous module was not a
    remainder, it was a test of behaviour that already existed.
    """
    workdir = _copy_of_the_component("w3-use-gate-before-")
    target = workdir / "component"
    try:
        (target / "mcp_use_gate.py").write_text(
            previous_module_source(), encoding="utf-8"
        )
        selection = [
            "tests/test_mcp_use_gate.py::%s" % name for name in REMAINDER_CLASSES
        ]
        _code, failures = _run_suite(target, selection)
        return failures
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> int:
    print("=== the two remainders against the PREVIOUS module ===")
    before = run_against_the_previous_module()
    for item in before:
        print("    RED  %s" % item)
    if not before:
        print("    *** NO NAMED FAILURE: the remainders were not remainders ***")
    print("    %d named failures against the previous module" % len(before))
    print()

    print("=== each planted fault against the suite ===")
    rows = []
    for name, module, needle, replacement in mutants():
        failures = run_red_variant(name, module, needle, replacement)
        rows.append((name, len(failures), failures[:3]))
    width = max(len(row[0]) for row in rows)
    broken = 0
    for name, count, sample in rows:
        flag = "RED" if count else "*** NO FAILURE ***"
        if not count:
            broken += 1
        print("%-*s  %2d named failures  %s" % (width, name, count, flag))
        for item in sample:
            print("        %s" % item)
    print()
    print("%d faults, %d with no named failure" % (len(rows), broken))
    return 1 if (broken or not before) else 0


if __name__ == "__main__":
    raise SystemExit(main())
