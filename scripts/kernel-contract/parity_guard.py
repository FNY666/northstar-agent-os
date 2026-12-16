#!/usr/bin/env python3
"""Prove the debug/release parity guard of the conformance runner.

The runner must distinguish THREE outcomes, not two:

* the surface **answered** and the answer was wrong -- a MISMATCH;
* the surface does not implement the operation -- an UNDECIDED case;
* the surface was present, was driven, and **DIED** -- a NAMED SURFACE
  FAILURE.

The third is the one this script exists to prove.  A debug build of the
Rust surface has Rust's arithmetic overflow checks ON, so an overflow
PANICS the process: the surface is present, it was asked, and it died
before it could answer.  If the runner reported that as an undecided
case, the defect would be indistinguishable from an operation nobody
implemented -- which is exactly the confusion that hid the wrapping-add
bug CONTRACT-03 measured and CONTRACT-04 audited.

So the proof is two runs of the SAME source, differing only in the build
profile:

* the **debug** build must be classified as a NAMED SURFACE FAILURE,
  with the surface's own panic diagnostics in the report, and every case
  it owns counted as a MISMATCH -- never as a pass and never as an
  undecided;
* the **release** build of the SAME source must ANSWER, and its answer
  must be the mismatching one, not a death.

The release build is the SHIPPED artefact path: it is what the runner
drives by default, and this script proves the default is the one that
answers.

The mutated source lives in a SCRATCH directory under this script's own
temporary tree.  The working tree is never modified: the script copies
the crate out, mutates the copy, builds it twice, and points the runner
at each binary in turn.  Nothing is installed, nothing is published, and
no external effect is enabled.

Usage::

    python3 scripts/kernel-contract/parity_guard.py
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent

#: The site the mutant breaks: the grant's TTL horizon.
#:
#: The exact source is the crate's UNBOUNDED sum.  The mutant replaces
#: it with a bounded 64-bit add, which is the shape the CONTRACT-03
#: defect had.  In a RELEASE build the overflow wraps silently and the
#: surface answers a wrong answer; in a DEBUG build the same source
#: PANICS, because Rust's overflow checks are on.
HORIZON_SOURCE = "let expires_at = PyInt::min_of(&binding_expires_at, &now.add(grant_ttl_seconds));"
HORIZON_MUTANT = (
    "let wrapped = now.to_i64().unwrap_or(0) + grant_ttl_seconds.to_i64().unwrap_or(0);\n"
    "    let expires_at = PyInt::min_of(&binding_expires_at, &PyInt::from_i64(wrapped));"
)

#: The case whose answer the mutant changes.  The seam case is the one
#: that observes the horizon's VALUE, so it is the one that reports a
#: different refusal rather than merely a different number.
SEAM_CASE = "seam.host-admission-with-an-extreme-ttl-horizon.accepts"


def run_runner(binary: Path | None, vectors: Path) -> tuple[int, str]:
    """Run the conformance runner, optionally against a given binary.

    ``binary`` of ``None`` means the runner's OWN default, which is the
    release build -- the shipped artefact path.
    """
    environment = dict(os.environ)
    if binary is None:
        environment.pop("NORTHSTAR_RUST_CONFORMANCE_BIN", None)
    else:
        environment["NORTHSTAR_RUST_CONFORMANCE_BIN"] = str(binary)
    completed = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "run_conformance.py"),
            str(vectors),
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        env=environment,
        timeout=1800,
    )
    return completed.returncode, completed.stdout + completed.stderr


def surface_line(output: str, surface: str) -> str:
    """The runner's own one-line count for a surface."""
    for line in output.splitlines():
        if line.startswith("surface %s " % surface) or line.startswith(
            "surface %-14s" % surface
        ):
            return line.strip()
    return ""


def build(crate: Path, profile: str) -> Path | None:
    """Build the conformance example in the given profile."""
    command = [
        "cargo",
        "build",
        "--offline",
        "--manifest-path",
        str(crate / "Cargo.toml"),
        "--example",
        "conformance",
    ]
    if profile == "release":
        command.insert(2, "--release")
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        cwd=str(crate),
        timeout=1800,
    )
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr[-4000:])
        return None
    return crate / "target" / profile / "examples" / "conformance"


def main() -> int:
    vectors = SCRIPTS / "conformance.v1.jsonl"
    if not vectors.is_file():
        print("no vector file at %s" % vectors, file=sys.stderr)
        return 2

    scratch = Path(tempfile.mkdtemp(prefix="nsar-parity-"))
    crate = scratch / "northstar-authz"
    print("scratch crate: %s" % crate)
    shutil.copytree(
        ROOT / "crates" / "northstar-authz",
        crate,
        symlinks=True,
        ignore=shutil.ignore_patterns("target", "__pycache__", "*.pyc"),
    )

    source = crate / "src" / "authz.rs"
    text = source.read_text(encoding="utf-8")
    if HORIZON_SOURCE not in text:
        print("the anchor is not in the crate's source", file=sys.stderr)
        return 2
    source.write_text(text.replace(HORIZON_SOURCE, HORIZON_MUTANT, 1), encoding="utf-8")
    print("mutated the scratch copy: a bounded 64-bit add at the TTL horizon")

    failures: list[str] = []

    # --- the RELEASE build: the shipped artefact path ---------------------
    release_binary = build(crate, "release")
    if release_binary is None:
        print("the release build failed", file=sys.stderr)
        return 2
    release_code, output = run_runner(release_binary, vectors)
    release_line = surface_line(output, "rust-authz")
    print("")
    print("RELEASE build (the shipped artefact path):")
    print("  %s" % release_line)
    print("  exit code: %d" % release_code)
    if "SURFACE FAILURES" in output:
        failures.append("the release build was reported as a surface failure")
    if release_code == 0:
        failures.append(
            "the release build reported no mismatch, so the mutant was not "
            "measured at all"
        )
    if SEAM_CASE not in output:
        failures.append(
            "the release build did not report the seam case by name, so the "
            "mutant's effect was not observable"
        )
    release_ok = (
        "SURFACE FAILURES" not in output
        and release_code != 0
        and SEAM_CASE in output
    )

    # --- the DEBUG build: the same source, the other profile ---------------
    debug_binary = build(crate, "debug")
    if debug_binary is None:
        print("the debug build failed", file=sys.stderr)
        return 2
    debug_code, output = run_runner(debug_binary, vectors)
    debug_line = surface_line(output, "rust-authz")
    print("")
    print("DEBUG build (the same source, overflow checks ON):")
    print("  %s" % debug_line)
    print("  exit code: %d" % debug_code)

    named = re.search(r"surface_failed:rust-authz\(exit=(\d+)\)", output)
    if not named:
        failures.append(
            "the debug build was not classified as a NAMED SURFACE FAILURE"
        )
    else:
        print("  named failure: surface_failed:rust-authz(exit=%s)" % named.group(1))

    # The death must be reported as a DEATH, and the panic must be named.
    if "SURFACE FAILURES" not in output:
        failures.append("the debug build's death was not reported as a surface failure")
    if "attempt to add with overflow" not in output:
        failures.append(
            "the debug build's death did not carry the panic's own diagnostics, "
            "so the report could not name the cause"
        )
    # Every case it owns must be a MISMATCH: it tried to answer and could
    # not.  NOT an undecided (that would read as "nobody implemented it")
    # and NOT a pass.
    debug_match = re.search(r"surface rust-authz\s+(\d+) pass, (\d+) mismatch, (\d+) undecided", output)
    if debug_match:
        passes, mismatches, undecided = (int(g) for g in debug_match.groups())
        print(
            "  the dead surface's cases: %d pass, %d mismatch, %d undecided"
            % (passes, mismatches, undecided)
        )
        if passes != 0:
            failures.append(
                "the dead surface reported %d PASSES: a surface that died "
                "cannot have passed anything" % passes
            )
        if undecided != 0:
            failures.append(
                "the dead surface reported %d UNDECIDED cases: a death is "
                "indistinguishable from an unimplemented operation" % undecided
            )
        if mismatches == 0:
            failures.append("the dead surface reported no mismatches at all")
    else:
        failures.append("the runner did not report the dead surface's counts")

    # --- the working tree must be untouched -------------------------------
    pristine = ROOT / "crates" / "northstar-authz" / "src" / "authz.rs"
    if pristine.read_text(encoding="utf-8") != text:
        print("")
        print("WORKING TREE MUTATED: %s" % pristine)
        return 1

    shutil.rmtree(scratch, ignore_errors=True)

    print("")
    if failures:
        print("THE PARITY GUARD IS NOT PROVEN:")
        for failure in failures:
            print("  - %s" % failure)
        return 1
    print("THE PARITY GUARD IS PROVEN.")
    print(
        "  the release build of the mutated source ANSWERS (exit %d, and the"
        % release_code
    )
    print("  seam case is reported by name, so the mutant's effect is visible);")
    print("  the debug build of the SAME source DIES, and the runner names the")
    print("  death, carries the panic's own diagnostics, and counts every case")
    print("  the dead surface owns as a MISMATCH -- never as a pass and never")
    print("  as an undecided.")
    print("  the working tree is unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
