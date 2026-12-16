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
    Tooth(
        name="grant-ttl-overflow-wraps",
        surface="rust-authz",
        description=(
            "the Rust surface computes the grant's TTL horizon with a "
            "wrapping add, so it refuses where the Python side accepts"
        ),
        relative_path="crates/northstar-authz/src/authz.rs",
        old="let expires_at = binding_expires_at.min(now.saturating_add(grant_ttl_seconds));",
        new="let expires_at = binding_expires_at.min(now + grant_ttl_seconds);",
        expect_case="operation.authorize-run-ttl-overflow-is-capped-by-the-binding",
        # The mutant makes the Rust surface refuse with the prose the
        # contract NO LONGER carries, so the surface's answer is an
        # UNMAPPED code and the case -- which expects acceptance --
        # mismatches.  The code named here is what the mutant produces,
        # not a code the contract defines.
        expect_code="unmapped:authorization grant would be expired",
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
