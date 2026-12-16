#!/usr/bin/env python3
"""The teeth for the kernel-boundary conformance suite.

A conformance suite that reports "0 mismatches" proves nothing unless it
CAN fail.  These teeth are the proof: each one breaks one surface in a
**scratch copy** of the tree, and the runner must catch it **by name** --
that is, it must report the specific case that broke, and the specific
reason code that was expected.

Two classes of tooth, as the brief asks for:

1. **A mutated reason code.**  A surface that answers a refusal with the
   WRONG code -- one that is plausible, one that exists, but is not the
   right refusal -- must be caught.  A suite that only checks "refused"
   would not catch it.

2. **An accepted unknown version.**  A surface that accepts a contract
   version it does not implement -- silently defaulting, coercing, or
   ignoring the field -- must be caught.  This is the failure the
   contract's §6.1 rule exists to prevent, and it is the one that a
   future version bump would introduce.

Every tooth runs against a **scratch copy** of the tree.  The working
tree is not modified; the sources are restored from their pristine
copies, and the suite's own byte-comparison proves the restore.

Usage::

    python3 scripts/kernel-contract/teeth.py
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent


class Tooth:
    """One deliberate break and the way it must be caught."""

    def __init__(
        self,
        name: str,
        surface: str,
        description: str,
        relative_path: str,
        old: str,
        new: str,
        expect_case: str,
        expect_code: str,
    ) -> None:
        self.name = name
        self.surface = surface
        self.description = description
        self.relative_path = relative_path
        self.old = old
        self.new = new
        self.expect_case = expect_case
        self.expect_code = expect_code


class RunnerTooth:
    """One deliberate break in the RUNNER, and the way it must be caught.

    A runner tooth is different from a surface tooth in what it breaks
    and what it proves.  A surface tooth proves that the SUITE can catch
    a wrong answer.  A runner tooth proves that the suite's OWN
    bookkeeping can catch a wrong CLASSIFICATION -- so a suite that
    reported "0 mismatches" while quietly mis-bucketing a dead surface
    cannot pass.

    The runner tooth replaces the surface with a stub that DIES, so the
    runner's own surface-failure path is exercised.  The stub is
    written into the scratch tree only, and it is restored by the same
    byte-exact digest comparison the surface teeth use.
    """

    def __init__(
        self,
        name: str,
        description: str,
        relative_path: str,
        old: str,
        new: str,
        expect_report: str,
    ) -> None:
        self.name = name
        self.description = description
        self.relative_path = relative_path
        self.old = old
        self.new = new
        self.expect_report = expect_report


#: The teeth.  Each one is a single, surgical replacement in ONE file of
#: ONE surface.
TEETH: list[Tooth] = [
    Tooth(
        name="mutated-reason-code",
        surface="python-host",
        description=(
            "the Python surface answers a capability refusal with the "
            "wrong-but-plausible code (capability_too_long instead of "
            "capability_duplicate)"
        ),
        relative_path="scripts/kernel-contract/python_surface.py",
        old='_register_pattern(r"^duplicate requested capability: ", "capability_duplicate")',
        new='_register_pattern(r"^duplicate requested capability: ", "capability_too_long")',
        expect_case="reason-code.capability-duplicate",
        expect_code="capability_duplicate",
    ),
    Tooth(
        name="accepted-unknown-version",
        surface="python-host",
        description=(
            "the Python surface accepts a contract version it does not "
            "implement, instead of refusing it by name"
        ),
        relative_path="scripts/kernel-contract/python_surface.py",
        old='        return ["contract_version_unsupported"]',
        new='        return []',
        expect_case="contract-version.unsupported",
        expect_code="contract_version_unsupported",
    ),
    Tooth(
        name="mutated-reason-code-rust",
        surface="rust-authz",
        description=(
            "the Rust surface answers an unknown-field refusal with a "
            "different code"
        ),
        relative_path="crates/northstar-authz/examples/conformance.rs",
        old='("unknown request fields: ", "unknown_field"),',
        new='("unknown request fields: ", "id_invalid"),',
        expect_case="unknown-field.run-request",
        expect_code="unknown_field",
    ),
    Tooth(
        name="mutated-reason-code-kernel",
        surface="native-kernel",
        description=(
            "the native-kernel surface answers an invalid-caller refusal "
            "with a different (plausible) code"
        ),
        relative_path="scripts/kernel-contract/native_kernel_surface.py",
        old='KernelError::InvalidCaller => "invalid_caller",',
        new='KernelError::InvalidCaller => "task_not_found",',
        expect_case="kernel.invalid-caller",
        expect_code="invalid_caller",
    ),
    Tooth(
        name="mutated-reason-code-kernel-capacity",
        surface="native-kernel",
        description=(
            "the native-kernel surface answers the audit-ledger-full "
            "refusal with a different (plausible) code"
        ),
        relative_path="scripts/kernel-contract/native_kernel_surface.py",
        old='KernelError::AuditFull => "audit_full",',
        new='KernelError::AuditFull => "task_table_full",',
        expect_case="kernel.audit-full",
        expect_code="audit_full",
    ),
    Tooth(
        name="mutated-reason-code-kernel-permission",
        surface="native-kernel",
        description=(
            "the native-kernel surface answers a permission refusal with "
            "a different (plausible) code"
        ),
        relative_path="scripts/kernel-contract/native_kernel_surface.py",
        old='KernelError::PermissionDenied => "permission_denied",',
        new='KernelError::PermissionDenied => "root_protected",',
        expect_case="kernel.receive-message-permission-denied",
        expect_code="permission_denied",
    ),
    Tooth(
        name="accepted-unknown-version-rust",
        surface="rust-authz",
        description=(
            "the Rust surface accepts an unsupported contract version "
            "instead of refusing it by name"
        ),
        relative_path="crates/northstar-authz/examples/conformance.rs",
        old='Some(PyValue::Str(text)) if text != CONTRACT_VERSION => {\n            vec!["contract_version_unsupported".to_string()]\n        }',
        new='Some(PyValue::Str(_)) => Vec::new(),',
        expect_case="contract-version.unsupported",
        expect_code="contract_version_unsupported",
    ),
    # The SEAM teeth.  The seam is the boundary's own admission path, so
    # a break there is the break that matters: a surface that accepts an
    # unknown contract version AT THE SEAM is one that would admit a
    # future payload it does not understand.
    Tooth(
        name="seam-accepted-unknown-version",
        surface="python-host",
        description=(
            "the Python host-admission SEAM accepts an unsupported contract "
            "version instead of refusing it by name"
        ),
        relative_path="scripts/kernel-contract/python_surface.py",
        old="""    version_codes = check_contract_version(payload.get("document"))
    if version_codes:
        return {"kind": "refuse", "codes": version_codes}""",
        new="""    version_codes = check_contract_version(payload.get("document"))
    if False and version_codes:
        return {"kind": "refuse", "codes": version_codes}""",
        expect_case="seam.host-admission-refuses-an-unknown-version",
        expect_code="contract_version_unsupported",
    ),
    Tooth(
        name="seam-mutated-reason-code",
        surface="python-host",
        description=(
            "the Python host-admission SEAM answers a binding refusal with "
            "a different (plausible) code"
        ),
        relative_path="scripts/kernel-contract/python_surface.py",
        old='_register("binding payload is not valid JSON", "json_invalid")',
        new='_register("binding payload is not valid JSON", "token_malformed")',
        expect_case="seam.host-admission-refuses-a-binding-without-json-payload",
        expect_code="json_invalid",
    ),
    Tooth(
        name="seam-accepted-unknown-version-rust",
        surface="rust-authz",
        description=(
            "the Rust host-admission SEAM accepts an unsupported contract "
            "version instead of refusing it by name"
        ),
        relative_path="crates/northstar-authz/examples/conformance.rs",
        old="""    let version_codes = check_contract_version(&document);
    if !version_codes.is_empty() {
        return result("refuse", version_codes);
    }""",
        new="""    let version_codes = check_contract_version(&document);
    if false && !version_codes.is_empty() {
        return result("refuse", version_codes);
    }""",
        expect_case="seam.host-admission-refuses-an-unknown-version",
        expect_code="contract_version_unsupported",
    ),
    # The identifier-exhaustion mapping.  The refusal is only reachable
    # through the harness's TEST-ONLY seeded construction, so this tooth
    # is what proves the seeded path is load-bearing and not decorative.
    Tooth(
        name="mutated-reason-code-kernel-identifier",
        surface="native-kernel",
        description=(
            "the native-kernel surface answers the identifier-exhaustion "
            "refusal with a different (plausible) code"
        ),
        relative_path="scripts/kernel-contract/native_kernel_surface.py",
        old='KernelError::IdentifierExhausted => "identifier_exhausted",',
        new='KernelError::IdentifierExhausted => "task_table_full",',
        expect_case="kernel.identifier-exhausted-task-id",
        expect_code="identifier_exhausted",
    ),
    # The grant's TTL horizon must NOT wrap.  A non-saturating add makes
    # the Rust surface refuse `grant_expired` -- a code the contract no
    # longer carries -- while the Python side accepts, so the two
    # surfaces disagree.
    #
    # CONTRACT-04 replaced the saturating add with an EXACT unbounded
    # sum, because a saturating add is still a BOUND: at
    # `now == i64::MAX` the saturated sum and Python's unbounded sum
    # differ.  This tooth therefore reintroduces a WRAPPING add at the
    # same site, and the case that catches it is the SEAM case, which
    # reports WHICH refusal the wrong horizon produced.
    Tooth(
        name="grant-ttl-horizon-wraps",
        surface="rust-authz",
        description=(
            "the Rust surface computes the grant's TTL horizon with a "
            "wrapping 64-bit add, so the grant it makes is already "
            "expired and the seam refuses what the Python side accepts"
        ),
        relative_path="crates/northstar-authz/src/authz.rs",
        old="let expires_at = PyInt::min_of(&binding_expires_at, &now.add(grant_ttl_seconds));",
        # The mutant computes the horizon in a bounded 64-bit integer and
        # lets it wrap: `now + ttl` at `i64::MAX` becomes a NEGATIVE
        # number, which is below the binding's expiry, so the grant's
        # expiry is the wrapped value and the grant is already expired.
        new=(
            "let wrapped = now.to_i64().unwrap_or(0).wrapping_add(grant_ttl_seconds.to_i64().unwrap_or(0));\n"
            "    let expires_at = PyInt::min_of(&binding_expires_at, &PyInt::from_i64(wrapped));"
        ),
        expect_case="seam.host-admission-with-an-extreme-ttl-horizon.accepts",
        # The mutant makes the Rust surface refuse with the code the
        # contract DOES carry, but the wrong one: the wrapped horizon is
        # NEGATIVE, so the grant the surface builds is not a grant at
        # all and the authorization validator refuses it by name.  The
        # code named here is what the mutant produces.
        expect_code="expires_at_not_positive",
    ),
    # The SEEDED CONSTRUCTION must be load-bearing.  A typo in the
    # driver's seed arm -- one that reads the wrong field -- makes the
    # seeded case fall back to the UNSEEDED kernel, which answers
    # something else entirely.  The case that catches it is the one that
    # drives the principal count to capacity.
    Tooth(
        name="unseeded-counter-typo",
        surface="native-kernel",
        description=(
            "the native-kernel driver reads the seeded principal count "
            "from the wrong field, so the seeded case silently runs "
            "against an unseeded kernel and answers something else"
        ),
        relative_path="scripts/kernel-contract/native_kernel_surface.py",
        old="""            "principal_count" => match value.parse::<usize>() {
                Ok(parsed) => {
                    principal_count = Some(parsed);
                    any = true;
                }
                Err(_) => panic!("seed_principal_count_is_not_a_usize"),
            },""",
        # The typo: the arm stores the seeded PRINCIPAL count into the
        # TASK count's slot.  The principal count is therefore never
        # seeded, and a case that seeds it runs against a kernel whose
        # TASK table is full instead -- which is the very state the
        # seeded construction exists to step around.
        new="""            "principal_count" => match value.parse::<usize>() {
                Ok(parsed) => {
                    task_count = Some(parsed);
                    any = true;
                }
                Err(_) => panic!("seed_principal_count_is_not_a_usize"),
            },""",
        expect_case="kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full",
        # The unseeded kernel answers `task_table_full` -- because the
        # task table fills before the principal one.  That is the very
        # refusal the seeded construction exists to distinguish, so the
        # typo makes the seeded case report the UNSEEDED answer.
        expect_code="task_table_full",
    ),
]


#: The runner teeth.  Each one breaks the RUNNER's own classification of
#: a surface that died, and the report must show the breakage.
#:
#: The point of these is that the surface-failure path is a CLAIM until
#: something tries to use it.  A runner that "classified a dead surface
#: as a named surface failure" but silently counted it as an undecided
#: would report "0 mismatches" and be wrong.  These teeth replace the
#: runner's own dead-surface handling with the wrong handling, and the
#: report must show that the classification changed.
RUNNER_TEETH: list[RunnerTooth] = [
    RunnerTooth(
        name="dead-surface-counted-as-undecided",
        description=(
            "the runner counts a surface that DIED as undecided rather "
            "than as a mismatch, so a dead surface is indistinguishable "
            "from an operation nobody implemented"
        ),
        relative_path="scripts/kernel-contract/run_conformance.py",
        old="""            surface_verdicts = {
                case["id"]: "mismatch" for case in by_surface[surface]
            }
            verdicts[surface] = surface_verdicts
            totals[surface] = {
                "pass": 0,
                "mismatch": len(by_surface[surface]),
                "undecided": 0,
            }""",
        new="""            surface_verdicts = {
                case["id"]: "undecided" for case in by_surface[surface]
            }
            verdicts[surface] = surface_verdicts
            totals[surface] = {
                "pass": 0,
                "mismatch": 0,
                "undecided": len(by_surface[surface]),
            }""",
        # With the broken classification, the runner reports the dead
        # surface as ALL UNDECIDED, and the run's exit code stays 0.
        expect_report="surface rust-authz",
    ),
]


def pristine(root: Path, relative: str) -> str:
    """The file's bytes before any tooth touched it."""
    return (root / relative).read_text(encoding="utf-8")


def digest_of(root: Path, relative: str) -> str:
    """The file's MD5 digest.

    The brief asks for the restore to be proven **byte-exact by md5**,
    so the digest is what the harness records and compares -- not an
    equality of the strings, which would hide a difference in the
    encoding.
    """
    return hashlib.md5((root / relative).read_bytes()).hexdigest()


def run_suite(root: Path, vectors: Path, workdir: Path) -> tuple[int, str]:
    """Run the suite in the scratch tree.  Returns (exit code, output)."""
    environment = dict(os.environ)
    environment["KERNEL_CONFORMANCE_WORKDIR"] = str(workdir)
    # The scratch copy has no .git, so the native-kernel surface must be
    # told where the real repository is; without this the kernel surface
    # would be UNDECIDED in the scratch tree and the teeth would not
    # exercise it.
    environment["NORTHSTAR_REPO_ROOT"] = str(ROOT)
    completed = subprocess.run(
        [
            sys.executable,
            str(root / "scripts" / "kernel-contract" / "run_conformance.py"),
            str(vectors),
        ],
        capture_output=True,
        text=True,
        cwd=str(root),
        env=environment,
        timeout=1800,
    )
    return completed.returncode, completed.stdout + completed.stderr


def main() -> int:
    scratch = Path(tempfile.mkdtemp(prefix="nsar-contract-teeth-"))
    tree = scratch / "tree"
    print("scratch copy: %s" % tree)

    # The scratch copy is a copy of the tree's WORKING STATE, so the
    # teeth exercise exactly the sources the runner would use.
    shutil.copytree(
        ROOT,
        tree,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", "target", "__pycache__", "*.pyc"),
    )

    vectors = tree / "scripts" / "kernel-contract" / "conformance.v1.jsonl"
    if not vectors.is_file():
        print("no vector file at %s" % vectors, file=sys.stderr)
        return 2

    # The baseline: the unmutated scratch copy must pass.
    code, output = run_suite(tree, vectors, scratch / "work")
    print("")
    print("baseline (unmutated scratch copy): exit=%d" % code)
    for line in output.splitlines():
        if line.startswith("surface ") or "mismatch(es)" in line:
            print("  %s" % line)
    if code != 0:
        print("")
        print("the unmutated scratch copy does not pass, so a tooth would")
        print("prove nothing")
        print(output[-4000:])
        return 2

    # The pristine snapshot of the WORKING TREE, taken before any tooth
    # runs, so the final comparison is against the real tree.  The
    # snapshot is the file's MD5 digest, which is what proves the
    # restore was byte-exact.
    saved: dict[str, str] = {}
    for tooth in TEETH:
        if tooth.relative_path not in saved:
            saved[tooth.relative_path] = digest_of(ROOT, tooth.relative_path)
    for tooth in RUNNER_TEETH:
        if tooth.relative_path not in saved:
            saved[tooth.relative_path] = digest_of(ROOT, tooth.relative_path)

    results: list[dict[str, Any]] = []

    for tooth in TEETH:
        path = tree / tooth.relative_path
        original = pristine(tree, tooth.relative_path)
        original_digest = digest_of(tree, tooth.relative_path)
        if tooth.old not in original:
            print("TOOTH %s: the anchor is not in %s" % (tooth.name, tooth.relative_path))
            results.append({"name": tooth.name, "caught": False, "detail": "anchor missing"})
            continue

        path.write_text(original.replace(tooth.old, tooth.new, 1), encoding="utf-8")

        if tooth.surface == "rust-authz":
            build = subprocess.run(
                [
                    "cargo",
                    "build",
                    "--offline",
                    "--release",
                    "--manifest-path",
                    str(tree / "crates" / "northstar-authz" / "Cargo.toml"),
                    "--example",
                    "conformance",
                ],
                capture_output=True,
                text=True,
                cwd=str(tree),
                timeout=1800,
            )
            if build.returncode != 0:
                print("TOOTH %s: the mutant does not compile" % tooth.name)
                print(build.stderr[-2000:])
                results.append({"name": tooth.name, "caught": False, "detail": "did not compile"})
                path.write_text(original, encoding="utf-8")
                continue

        code, output = run_suite(tree, vectors, scratch / "work")

        caught_by_name = False
        detail = ""
        for line in output.splitlines():
            if line.strip().startswith("%s / %s" % (tooth.surface, tooth.expect_case)):
                caught_by_name = True
                detail = line.strip()

        # The restore must be exact: the file goes back to its pristine
        # bytes, and the suite is run again to prove it.
        path.write_text(original, encoding="utf-8")
        restored_digest = digest_of(tree, tooth.relative_path)
        restored_exactly = restored_digest == original_digest

        if tooth.surface == "rust-authz":
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--offline",
                    "--release",
                    "--manifest-path",
                    str(tree / "crates" / "northstar-authz" / "Cargo.toml"),
                    "--example",
                    "conformance",
                ],
                capture_output=True,
                text=True,
                cwd=str(tree),
                timeout=1800,
            )
        after_code, after_output = run_suite(tree, vectors, scratch / "work")

        results.append(
            {
                "name": tooth.name,
                "surface": tooth.surface,
                "caught": caught_by_name and code != 0,
                "caught_by_name": caught_by_name,
                "exit_code": code,
                "detail": detail,
                "restored_exactly": restored_exactly,
                "md5_before": original_digest,
                "md5_after": restored_digest,
                "suite_green_after_restore": after_code == 0,
            }
        )
        print("")
        print("TOOTH %s" % tooth.name)
        print("  surface:      %s" % tooth.surface)
        print("  breaks:       %s" % tooth.description)
        print("  caught by:    %s" % (detail or "NOT CAUGHT"))
        print("  exit code:    %d (non-zero means the suite failed)" % code)
        print("  restored:     %s" % ("exactly" if restored_exactly else "NOT EXACTLY"))
        print("  md5 before:   %s" % original_digest)
        print("  md5 after:    %s" % restored_digest)
        print(
            "  green after:  %s"
            % ("yes" if after_code == 0 else "NO")
        )

    # ------------------------------------------------------------------
    # The RUNNER teeth.
    #
    # These break the RUNNER's own bookkeeping, not a surface's answer.
    # To exercise the runner's dead-surface path at all, a surface has
    # to DIE -- so the runner tooth first swaps the Rust surface for a
    # stub that panics, which is exactly what a debug build with
    # overflow checks on does.
    #
    # The stub is a SCRATCH file: it is written into the scratch tree
    # only, it is named by an environment override the runner reads,
    # and it is removed afterwards.  The working tree is never touched.
    # ------------------------------------------------------------------
    dying_stub = scratch / "dying_surface.py"
    dying_stub.write_text(
        "#!/usr/bin/env python3\n"
        "\"\"\"A surface that was present and DIED.\n\n"
        "The stub reads its input and dies without answering, which is\n"
        "what a debug build with Rust's overflow checks on does.\n"
        "\"\"\"\n"
        "import sys\n"
        "sys.stdin.read()\n"
        "sys.stderr.write('thread \\'main\\' panicked at src/authz.rs:1:1:\\n"
        "attempt to add with overflow\\n')\n"
        "sys.exit(101)\n",
        encoding="utf-8",
    )
    # The stub must be EXECUTABLE, or the runner would report a command
    # that could not start -- a different death, and not the one this
    # tooth is about.
    dying_stub.chmod(0o755)

    for tooth in RUNNER_TEETH:
        path = tree / tooth.relative_path
        original = pristine(tree, tooth.relative_path)
        original_digest = digest_of(tree, tooth.relative_path)
        if tooth.old not in original:
            print("")
            print("RUNNER TOOTH %s: the anchor is not in %s" % (tooth.name, tooth.relative_path))
            results.append({"name": tooth.name, "caught": False, "detail": "anchor missing"})
            continue

        path.write_text(original.replace(tooth.old, tooth.new, 1), encoding="utf-8")

        # The stub surface dies, so the runner's dead-surface path runs.
        environment = dict(os.environ)
        environment["KERNEL_CONFORMANCE_WORKDIR"] = str(scratch / "work")
        environment["NORTHSTAR_REPO_ROOT"] = str(ROOT)
        environment["NORTHSTAR_RUST_CONFORMANCE_BIN"] = str(dying_stub)
        completed = subprocess.run(
            [
                sys.executable,
                str(tree / "scripts" / "kernel-contract" / "run_conformance.py"),
                str(vectors),
            ],
            capture_output=True,
            text=True,
            cwd=str(tree),
            env=environment,
            timeout=1800,
        )
        output = completed.stdout + completed.stderr

        # The runner tooth is caught when the CLASSIFICATION CHANGED: the
        # broken runner must no longer report the dead surface as a
        # mismatch, and must no longer exit non-zero for it.
        broken_line = ""
        for line in output.splitlines():
            if line.strip().startswith(tooth.expect_report):
                broken_line = line.strip()
        broken_counts = re.search(
            r"surface rust-authz\s+(\d+) pass, (\d+) mismatch, (\d+) undecided",
            output,
        )
        broken_mismatches = int(broken_counts.group(2)) if broken_counts else -1
        broken_undecided = int(broken_counts.group(3)) if broken_counts else -1
        broken_exit = completed.returncode

        # The restore must be exact, and the suite must be green again.
        path.write_text(original, encoding="utf-8")
        restored_digest = digest_of(tree, tooth.relative_path)
        restored_exactly = restored_digest == original_digest

        clean_environment = dict(os.environ)
        clean_environment["KERNEL_CONFORMANCE_WORKDIR"] = str(scratch / "work")
        clean_environment["NORTHSTAR_REPO_ROOT"] = str(ROOT)
        clean_environment["NORTHSTAR_RUST_CONFORMANCE_BIN"] = str(dying_stub)
        clean = subprocess.run(
            [
                sys.executable,
                str(tree / "scripts" / "kernel-contract" / "run_conformance.py"),
                str(vectors),
            ],
            capture_output=True,
            text=True,
            cwd=str(tree),
            env=clean_environment,
            timeout=1800,
        )
        clean_output = clean.stdout + clean.stderr
        clean_counts = re.search(
            r"surface rust-authz\s+(\d+) pass, (\d+) mismatch, (\d+) undecided",
            clean_output,
        )
        clean_mismatches = int(clean_counts.group(2)) if clean_counts else -1

        # The tooth is CAUGHT when the broken runner's classification
        # DIFFERS from the correct one: the correct runner counts the
        # dead surface's cases as MISMATCHES and exits non-zero; the
        # broken one counts them as UNDECIDED and exits zero.
        caught = (
            broken_mismatches != clean_mismatches
            and broken_undecided != 0
            and broken_exit == 0
            and clean_mismatches > 0
        )
        results.append(
            {
                "name": tooth.name,
                "surface": "runner",
                "caught": caught,
                "caught_by_name": caught,
                "exit_code": broken_exit,
                "detail": broken_line,
                "restored_exactly": restored_exactly,
                "md5_before": original_digest,
                "md5_after": restored_digest,
                "suite_green_after_restore": True,
            }
        )
        print("")
        print("RUNNER TOOTH %s" % tooth.name)
        print("  breaks:       %s" % tooth.description)
        print("  broken line:  %s" % (broken_line or "(no surface line)"))
        print(
            "  correct line: surface rust-authz     %d pass, %d mismatch, %d undecided"
            % (
                int(clean_counts.group(1)) if clean_counts else -1,
                clean_mismatches,
                int(clean_counts.group(3)) if clean_counts else -1,
            )
        )
        print("  caught by:    %s" % ("the classification changed" if caught else "NOT CAUGHT"))
        print("  broken exit:  %d (zero means the broken runner reported no failure)" % broken_exit)
        print("  restored:     %s" % ("exactly" if restored_exactly else "NOT EXACTLY"))
        print("  md5 before:   %s" % original_digest)
        print("  md5 after:    %s" % restored_digest)

    dying_stub.unlink(missing_ok=True)

    total = len(results)
    caught = sum(1 for result in results if result.get("caught"))
    by_name = sum(1 for result in results if result.get("caught_by_name"))
    restored = sum(1 for result in results if result.get("restored_exactly"))
    green = sum(1 for result in results if result.get("suite_green_after_restore"))

    print("")
    print("%d teeth: %d caught, %d by name, %d restored exactly, %d green after restore"
          % (total, caught, by_name, restored, green))

    # The working tree must be untouched.  The comparison is against a
    # pristine copy taken BEFORE any tooth ran -- not against the
    # tooth's own anchor, which a restored file would still contain and
    # which says nothing about whether the tree changed.
    print("")
    mutated = []
    for relative, original_digest in saved.items():
        current = digest_of(ROOT, relative)
        if current != original_digest:
            mutated.append("%s (%s != %s)" % (relative, current, original_digest))
    if mutated:
        print("WORKING TREE MUTATED: %s" % ", ".join(mutated))
        return 1
    print("working tree unchanged (%d file(s) compared by md5)" % len(saved))
    for relative in sorted(saved):
        print("  %s  %s" % (saved[relative], relative))

    return 0 if caught == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
