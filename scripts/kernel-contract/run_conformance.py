#!/usr/bin/env python3
"""The kernel-boundary conformance runner.

The runner is the piece that lets a **future third surface** be measured
without merging any code.  It reads a conformance vector file, hands each
case to every surface that claims it, and reports the result **per
surface**, **per case**, by **reason code name**.

A case passes when the surface's answer is the expected one:

* ``accept``    -- the surface accepted, and the case expected acceptance;
* ``refuse``    -- the surface refused, and the FIRST code it reported is
  the expected code (or, when the case lists several, the codes agree in
  the contract's order);
* ``not_implemented`` -- the surface does not implement the operation.

A surface that reports ``not_implemented`` is **undecided**, never a pass.
That distinction is the whole point: "the surfaces agree" and "the surfaces
were both asked" are different claims, and the runner refuses to conflate
them.

Exit code
---------

* ``0`` -- every case that was **asked** matched its expectation;
* ``1`` -- at least one case mismatched;
* ``2`` -- the run could not proceed (missing vector file, missing
  surface).

Undecided cases do **not** change the exit code.  A suite with no
implementations is a valid, honest, empty measurement.

Usage::

    python3 scripts/kernel-contract/run_conformance.py \\
        scripts/kernel-contract/conformance.v1.jsonl
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent

#: The surfaces the runner knows how to drive.  A new surface is added by
#: adding an entry here -- no code is merged into any other surface.
SURFACES: dict[str, list[str]] = {
    "python-host": [sys.executable, str(SCRIPTS / "python_surface.py")],
    "rust-authz": [
        str(
            ROOT
            / "crates"
            / "northstar-authz"
            / "target"
            / "release"
            / "examples"
            / "conformance"
        ),
    ],
    "native-kernel": [
        sys.executable,
        str(SCRIPTS / "native_kernel_surface.py"),
    ],
}


def rust_surface_command() -> list[str]:
    """The Rust surface's command.

    The default is the RELEASE build, because that is the artefact the
    crate ships and the one worth measuring.  A DEBUG build is
    reachable ONLY through the environment override, and it exists so
    the debug/release parity guard can be proven: a debug build has
    overflow checks on, so an arithmetic overflow PANICS the surface,
    and the runner must classify that death as a NAMED SURFACE FAILURE
    rather than as a silent mismatch or a pass.

    The override is a pointer to a binary, not a build flag: the runner
    never builds a debug binary itself, because the release build is
    the shipped artefact path and a runner that quietly swapped in a
    debug build would be measuring a different thing than it claims.
    """
    override = os.environ.get("NORTHSTAR_RUST_CONFORMANCE_BIN")
    if override:
        return [override]
    return SURFACES["rust-authz"]


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    # Split on "\n" ONLY.  ``str.splitlines()`` also splits on U+2028 and
    # U+2029, which would break a line whose payload contains one.
    with path.open("r", encoding="utf-8") as handle:
        for number, raw in enumerate(handle.read().split("\n"), start=1):
            if not raw:
                continue
            try:
                cases.append(json.loads(raw))
            except json.JSONDecodeError as error:
                raise SystemExit("%s:%d: %s" % (path, number, error))
    return cases


class SurfaceFailure(Exception):
    """A surface was present, was driven, and DIED.

    This is a distinct outcome from "the surface does not implement the
    operation" (undecided -- a gap) and from "the surface answered the
    wrong thing" (mismatch -- a defect).  A surface that panics, aborts
    or is killed has TRIED to answer and could not, so every case it owns
    is a **mismatch**: the surface is present and defective.

    The distinction is not pedantry.  A debug build of the Rust surface
    panics on an arithmetic overflow; the release build answers.  If a
    dying surface were reported as undecided, the defect would be
    indistinguishable from an operation nobody implemented -- which is
    exactly the confusion that hid the wrapping-add bug this contract
    measures.

    The failure carries the surface's own diagnostics, so the report can
    name the death rather than merely count it.
    """

    def __init__(
        self,
        surface: str,
        command: list[str],
        returncode: int,
        stderr: str,
        reason: str | None = None,
    ) -> None:
        super().__init__(surface)
        self.surface = surface
        self.command = command
        self.returncode = returncode
        self.stderr = stderr
        #: Why the surface died, when the death was not a plain non-zero
        #: exit.  A command that could not even be STARTED -- a missing
        #: binary, a file that is not executable -- is a different death
        #: from one that ran and failed, and the report must say which.
        self.reason = reason

    def label(self) -> str:
        """A one-line, named description of the death."""
        if self.reason:
            return self.reason
        return "surface_failed:%s(exit=%d)" % (self.surface, self.returncode)


def run_surface(command: list[str], cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Drive one surface over the cases and collect its answers."""
    payload = "\n".join(
        json.dumps(case, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        for case in cases
    )
    try:
        completed = subprocess.run(
            command,
            input=payload,
            capture_output=True,
            text=True,
            cwd=str(ROOT),
        )
    except (OSError, subprocess.SubprocessError) as error:
        # The command could not even be STARTED -- a missing binary, a
        # file that is not executable, a bad interpreter.  That is a
        # DEATH, not an absence: the surface was named, and the runner
        # tried to drive it.  Reporting it as undecided would make it
        # indistinguishable from an operation nobody implemented, which
        # is the confusion this class exists to prevent.
        raise SurfaceFailure(
            command[0],
            command,
            -1,
            "%s: %s" % (type(error).__name__, error),
            reason="surface_failed:%s(could_not_start:%s)" % (command[0], type(error).__name__),
        )
    if completed.returncode != 0:
        raise SurfaceFailure(
            command[0], command, completed.returncode, completed.stderr.strip()[-4000:]
        )
    answers: dict[str, Any] = {}
    for line in completed.stdout.split("\n"):
        if not line:
            continue
        record = json.loads(line)
        answers[record["id"]] = record["result"]
    return answers


def compare(expected: dict[str, Any], actual: dict[str, Any]) -> str:
    """Compare one answer with its expectation.  Returns a verdict name."""
    want_kind = expected["kind"]
    got_kind = actual["kind"]

    if want_kind == "not_implemented":
        return "undecided" if got_kind == "not_implemented" else "mismatch"

    if got_kind == "not_implemented":
        return "undecided"

    if got_kind != want_kind:
        return "mismatch"

    if want_kind == "refuse":
        want_codes = expected.get("codes", [])
        got_codes = actual.get("codes", [])
        if not want_codes:
            return "mismatch"
        if want_codes[0] != got_codes[0]:
            return "mismatch"
        if len(want_codes) > 1 and got_codes[: len(want_codes)] != want_codes:
            return "mismatch"
        if any(code.startswith("unmapped:") for code in got_codes):
            return "mismatch"
    return "pass"


def ensure_rust_binary() -> Path | None:
    """Build the Rust conformance binary if it is not there.

    A scratch copy of the tree has no ``target/`` directory, so the
    runner builds the binary itself rather than reporting the surface as
    absent.  A surface that cannot be built is reported as absent, which
    the comparison counts as UNDECIDED -- never as agreement.

    The build is a RELEASE build, and that is not a detail.  A debug
    build has overflow checks on, so an arithmetic overflow in the crate
    PANICS the surface: the process dies before it can answer, and the
    runner reports a surface failure rather than a mismatch against the
    case that should have caught the overflow.  A release build is also
    the configuration the crate ships in, so the release build is the
    one worth measuring.
    """
    binary = (
        ROOT
        / "crates"
        / "northstar-authz"
        / "target"
        / "release"
        / "examples"
        / "conformance"
    )
    if binary.is_file():
        return binary
    manifest = ROOT / "crates" / "northstar-authz" / "Cargo.toml"
    if not manifest.is_file():
        return None
    completed = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--release",
            "--manifest-path",
            str(manifest),
            "--example",
            "conformance",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=1800,
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr[-4000:])
        return None
    return binary if binary.is_file() else None


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print("no vector file at %s" % path, file=sys.stderr)
        return 2

    cases = load_cases(path)

    # Every known surface is run over EVERY case.  A surface that does not
    # implement an operation answers "not_implemented", which the
    # comparison counts as UNDECIDED -- never as agreement.  This is what
    # lets a new surface join by adding cases, without anyone editing
    # another surface's cases.
    known = sorted(SURFACES)
    by_surface: dict[str, list[dict[str, Any]]] = {
        surface: list(cases) for surface in known
    }
    # The case's own "surface" field names the surface the case was
    # AUTHORED against.  It is a hint for humans, not a filter: the two
    # Python/Rust surfaces share their operations, so both must be asked
    # the same question.
    authored = {}
    for case in cases:
        authored.setdefault(case["surface"], 0)
        authored[case["surface"]] += 1

    surfaces = known
    verdicts: dict[str, dict[str, str]] = {}
    totals: dict[str, dict[str, int]] = {}
    surface_failures: list[SurfaceFailure] = []

    rust_binary = ensure_rust_binary()
    for surface in surfaces:
        command = SURFACES.get(surface)
        if surface == "rust-authz":
            command = rust_surface_command()
            # An OVERRIDE supplies the binary, so the release build is
            # neither needed nor wanted: the runner must not report the
            # surface absent just because the release build failed to
            # compile in a tree where the caller pointed it somewhere
            # else.
            if os.environ.get("NORTHSTAR_RUST_CONFORMANCE_BIN"):
                rust_binary = Path(command[0])
        if command is None:
            print("unknown surface %r" % surface, file=sys.stderr)
            return 2
        if surface == "rust-authz" and rust_binary is None:
            # The crate could not be built here.  The surface is ABSENT,
            # so every case it owns is undecided -- not a pass.
            totals[surface] = {
                "pass": 0,
                "mismatch": 0,
                "undecided": len(by_surface[surface]),
            }
            verdicts[surface] = {
                case["id"]: "undecided" for case in by_surface[surface]
            }
            continue
        try:
            answers = run_surface(command, by_surface[surface])
        except SurfaceFailure as failure:
            # The surface was present and DIED.  Every case it owns is a
            # MISMATCH, not an undecided: "the surface tried and could not
            # answer" is a defect, while "the surface does not implement
            # this operation" is a gap.  The verdict is still named per
            # case, so the report says WHICH case killed it.
            failure.surface = surface
            surface_failures.append(failure)
            surface_verdicts = {
                case["id"]: "mismatch" for case in by_surface[surface]
            }
            verdicts[surface] = surface_verdicts
            totals[surface] = {
                "pass": 0,
                "mismatch": len(by_surface[surface]),
                "undecided": 0,
            }
            continue
        surface_verdicts: dict[str, str] = {}
        counts = {"pass": 0, "mismatch": 0, "undecided": 0}
        for case in by_surface[surface]:
            actual = answers.get(case["id"])
            if actual is None:
                verdict = "undecided"
            else:
                verdict = compare(case["expect"], actual)
            surface_verdicts[case["id"]] = verdict
            counts[verdict] += 1
        verdicts[surface] = surface_verdicts
        totals[surface] = counts

    # The report.
    for surface in surfaces:
        counts = totals[surface]
        print(
            "surface %-14s %d pass, %d mismatch, %d undecided"
            % (surface, counts["pass"], counts["mismatch"], counts["undecided"])
        )

    # The remaining undecided, grouped by the OPERATION the surface does
    # not implement.  A count alone says how much is undecided; the
    # grouping says WHAT is undecided, and names the missing operation
    # precisely -- which is the difference between a gap and an
    # inconvenience.
    for surface in surfaces:
        missing: dict[str, list[str]] = {}
        for case in cases:
            if verdicts[surface].get(case["id"]) != "undecided":
                continue
            missing.setdefault(case["op"], []).append(case["id"])
        if not missing:
            continue
        print("")
        print("undecided on %s, by missing operation:" % surface)
        for op in sorted(missing):
            print("  %-24s %d case(s)" % (op, len(missing[op])))
            for case_id in missing[op]:
                print("      %s" % case_id)

    mismatches = [
        (surface, case_id)
        for surface in surfaces
        for case_id, verdict in verdicts[surface].items()
        if verdict == "mismatch"
    ]
    if surface_failures:
        print("")
        print("SURFACE FAILURES (the surface was present and DIED):")
        for failure in surface_failures:
            print("  %s" % failure.label())
            print("    command:  %s" % " ".join(failure.command))
            tail = failure.stderr.strip().splitlines()
            for line in tail[-6:]:
                print("    stderr:   %s" % line)
            print("    every case it owns is counted as a MISMATCH, not an")
            print("    undecided: it tried to answer and could not.")

    if mismatches:
        print("")
        print("MISMATCHES:")
        dead = {failure.surface for failure in surface_failures}
        for surface, case_id in mismatches:
            case = next(c for c in cases if c["id"] == case_id)
            expected = case["expect"]
            print("  %s / %s" % (surface, case_id))
            print("    expected: %s" % json.dumps(expected, sort_keys=True))
            if surface in dead:
                # Re-running a dead surface would die again.  The
                # surface's DEATH is the actual answer.
                print("    actual:   <the surface failed>")
                continue
            print("    actual:   %s" % json.dumps(
                run_surface(
                    rust_surface_command() if surface == "rust-authz" else SURFACES[surface],
                    [case],
                ).get(case_id, {}), sort_keys=True
            ))

    total_mismatch = sum(counts["mismatch"] for counts in totals.values())
    print("")
    print(
        "%d case(s), %d surface(s), %d mismatch(es)"
        % (len(cases), len(surfaces), total_mismatch)
    )
    print(
        "cases authored per surface: %s"
        % ", ".join("%s=%d" % item for item in sorted(authored.items()))
    )
    return 1 if total_mismatch else 0


if __name__ == "__main__":
    raise SystemExit(main())
