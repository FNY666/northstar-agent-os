#!/usr/bin/env python3
"""Revert each core guard in a throwaway copy of the component and confirm the
matching test goes red. A green test that survives removing the guard is not a
test of the guard.

    python3 tools/verify_invariants.py

Nothing in the checked-out tree is modified: each guard is reverted in a private
copy under /tmp, its test module is run there, and the result is reported. The
untouched tree is run as a baseline at the end, because a mutation only means
something when the unmutated suite was green to begin with.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

COMPONENT = Path(__file__).resolve().parents[1]
REPO = COMPONENT.parents[1]

# guard -> (mutated file, [(old, new), ...], test module glob)
GUARDS: list[tuple[str, str, list[tuple[str, str]], str, str]] = [
    (
        "compaction may only cut at a boundary with no pending tool call",
        "compaction.py",
        [("    prefix = transcript[:cut]\n    suffix = transcript[cut:]\n    if pending_tool_uses(prefix):\n        return False",
          "    prefix = transcript[:cut]\n    suffix = transcript[cut:]\n    if False and pending_tool_uses(prefix):\n        return False")],
        "test_compaction*",
        # The test that actually covers it: the cut rule, not a loop-level story about it. A
        # marker naming a test the pattern cannot reach is only a note, but a note that is always
        # printed is a note nobody reads - so point it at the real one.
        "test_cutting_after_an_unanswered_tool_use_is_unsafe",
    ),
    (
        "tool paths are contained in the workspace after resolving symlinks",
        "tools/__init__.py",
        [("    def _within(self, resolved: Path) -> bool:\n        try:",
          "    def _within(self, resolved: Path) -> bool:\n        return True\n        try:")],
        "test_tools*",
        "test_absolute_paths_outside_are_refused",
    ),
    (
        "the cost ceiling is checked before every generation",
        "loop.py",
        [('        if config.max_budget_usd is not None and self.budget.exhausted:',
          '        if False and config.max_budget_usd is not None and self.budget.exhausted:')],
        "test_budget*",
        "test_budget_ceiling_stops_before_the_next_generation",
    ),
    (
        "an exhausted parent cannot spawn a zero-budget child",
        "loop.py",
        [('        if self.config.max_budget_usd is not None and self.budget.exhausted:',
          '        if False and self.config.max_budget_usd is not None and self.budget.exhausted:')],
        "test_agents*",
        "test_child_delegation_refused_when_parent_budget_exhausted",
    ),
    (
        "a hook deny is terminal and cannot be overturned",
        "hooks.py",
        [("""                outcome.skipped.extend(other.name for other in registrations[registrations.index(registration) + 1 :])
                return outcome
            if result.decision == \"modify_input\":""",
          """                outcome.skipped.extend(other.name for other in registrations[registrations.index(registration) + 1 :])
                # MUTATION: a deny no longer ends the chain.
                outcome.denied = False
                outcome.denied_by = ""
            if result.decision == \"modify_input\":""")],
        "test_hooks*",
        "test_a_deny_stops_the_chain_and_cannot_be_overturned",
    ),
    (
        "plugin digest verification rejects drift",
        "plugin_manifest.py",
        [("        \"digest_ok\": not pinned_digest or pinned_digest == manifest.content_digest,",
          "        \"digest_ok\": False,")],
        "test_plugin_manifest*",
        "test_a_tampered_bundle_is_refused_until_it_is_reviewed_again",
    ),
    (
        "skills audit refuses symlink escapes",
        "skill_audit.py",
        [("            if entry.is_symlink():\n                continue\n            try:\n                resolved_entry = entry.resolve(strict=True)", "            if False:  # MUTATION: symlinks and containment no longer guarded\n                continue\n            try:\n                resolved_entry = entry.resolve(strict=True)"), ("                resolved_entry.relative_to(base.resolve())\n                resolved_candidate.relative_to(base.resolve())", "                pass")],
        "test_skill_check*",
        "test_symlinked_skill_outside_root_is_not_audited",
    ),
    (
        "usage and cost are recorded before the generation span ends",
        "loop.py",
        # Anchored on the comment above the call, not on the call's indentation: this is a
        # nested block that has already been reflowed once, and a guard whose anchor is a
        # whitespace accident reports "anchor not found" instead of a real result.
        [("                # goes missing from the trace with no error anywhere.\n                generation_span.record_usage(",
          "                # goes missing from the trace with no error anywhere.\n                generation_span.end()  # MUTATION: write after end\n                generation_span.record_usage(")],
        "test_tracing*",
        "test_no_attribute_anywhere_was_dropped_because_a_span_had_ended",
    ),
    (
        "the process backend applies the seccomp filter (no silent skip)",
        "tools/os_sandbox.py",
        [('    if seccomp_mode != "off" and sys.platform.startswith("linux"):',
          '    if False and seccomp_mode != "off":  # MUTATION: filter silently skipped')],
        "test_seccomp*",
        "test_filter_is_really_loaded",
    ),
    (
        "a per-call seccomp payload may only tighten, never loosen",
        "tools/seccomp.py",
        [("    if _STRICTNESS[requested] >= _STRICTNESS[service]:\n        return requested\n    return service",
          "    if _STRICTNESS[requested] >= _STRICTNESS[service]:\n        return requested\n    return requested  # MUTATION: loosening allowed")],
        "test_seccomp*",
        "test_tighten_only",
    ),
    (
        "untrusted tool input is bounded before deep copy",
        "loop.py",
        [("            check_json_tree_budget(call.input)\n            # Detach provider-owned nested values before hooks and policy inspect",
          "            # MUTATION: copy before the resource check.\n            # Detach provider-owned nested values before hooks and policy inspect")],
        "test_loop*",
        "test_deep_model_input_is_bounded_before_copy_hooks_or_gate",
    ),
    (
        "oversized structured tool output is capped before serialization",
        "tools/__init__.py",
        [("        elif _result_fits_text_budget(self.content, effective_cap, text_block_type=TextBlock):",
          "        elif True:  # MUTATION: serialize before checking the result cap")],
        "test_loop*",
        "test_oversized_structured_result_is_not_flattened_before_capping",
    ),
    (
        "delegated tool calls retain the host approval callback",
        "loop.py",
        [("                    can_use_tool=self.permissions.config.can_use_tool,",
          "                    can_use_tool=None,  # MUTATION: drop host approval from children")],
        "test_agents*",
        "test_child_tool_calls_still_pass_the_hosts_live_approval_callback",
    ),
]


def prepare(root: Path) -> Path:
    """Copy every component into a throwaway tree, keeping the `components/` layout.

    A copy of the runtime alone cannot be a green baseline: its own suite reaches across to
    `northstar-run-contract`, `northstar-host` and `northstar-durable-run` - the bridge tests
    validate against the *real* sibling components, deliberately - and the sidecar integration test
    drives the real `serve()`. Those imports failed in the copy, the baseline went red, and every
    mutation result became meaningless: a guard that "turns the test red" proves nothing when the
    suite was already broken for an unrelated reason. So the whole `components/` directory travels,
    and the path bootstrap the tests use keeps resolving exactly as it does in a checkout.
    """
    for source in sorted((REPO / "components").iterdir()):
        if not source.is_dir():
            continue
        target = root / "components" / source.name
        shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
    # The SDK contract tests resolve their demo workspace relative to the repo
    # root, outside `components/`; include it so the copied baseline represents
    # the same checkout shape as CI instead of failing before a guard mutation.
    shutil.copytree(REPO / "examples", root / "examples", ignore=shutil.ignore_patterns("__pycache__"))
    # The repository-level scripts are part of that shape too: a test that reads
    # `scripts/run-network-redteam-ci.py` resolves the repository root by walking
    # up from its own file, so in a copy without `scripts/` it pointed at a
    # directory that has no such file and the import failed before the guard
    # mutation could mean anything.
    shutil.copytree(REPO / "scripts", root / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
    # The offline ACP smoke drives the repository's own entry point, which
    # lives at the repository root and resolves the runtime relative to
    # itself.  Without it the copy reaches for a binary that was never
    # copied, and the baseline goes red for a reason that has nothing to do
    # with the component under test.
    shutil.copytree(REPO / "bin", root / "bin", ignore=shutil.ignore_patterns("__pycache__"))
    # The rust hex shadow test builds tools/hex-rust-shadow via cargo; without
    # tools/ the baseline copy fails on a missing manifest, not on a guard.
    shutil.copytree(REPO / "tools", root / "tools", ignore=shutil.ignore_patterns("__pycache__", "target"))
    # hex-rust-shadow depends on kernel/northstar-kernel-core by path.
    shutil.copytree(REPO / "kernel", root / "kernel", ignore=shutil.ignore_patterns("__pycache__", "target"))
    return root / "components/northstar-agent-runtime"


def run(component: Path, pattern: str, timeout: int = 300) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", pattern],
            cwd=str(component),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, TimeoutError) as error:
        return 124, f"UNKNOWN: test pattern {pattern} timed out after {timeout}s: {error}"
    return proc.returncode, proc.stdout + proc.stderr


def main() -> int:
    failures: list[str] = []
    unknowns: list[str] = []
    for title, filename, edits, pattern, marker in GUARDS:
        with tempfile.TemporaryDirectory(prefix="nsar-guard-") as tmp:
            component = prepare(Path(tmp))
            source = component / filename
            text = source.read_text(encoding="utf-8")
            for old, new in edits:
                if text.count(old) != 1:
                    failures.append(f"{title}: mutation anchor not found exactly once in {filename}")
                    break
                text = text.replace(old, new)
            else:
                source.write_text(text, encoding="utf-8")
                code, output = run(component, pattern)
                unknown = output.startswith("UNKNOWN:")
                red = code != 0 and not unknown
                names = [line for line in output.splitlines() if line.startswith(("FAIL:", "ERROR:"))]
                if unknown:
                    print(f"[    UNKNOWN] {title}")
                    print(f"            {output}")
                    unknowns.append(f"{title}: {output}")
                    continue
                hit = any(marker in line for line in names) if marker else bool(names)
                status = "RED" if red else "STILL GREEN"
                print(f"[{status:>11}] {title}")
                print(f"            tests: {pattern} -> {len(names)} failing: {'; '.join(name.split(' ')[1] for name in names[:3]) or output.strip()[-200:]}")
                if not red:
                    failures.append(f"{title}: removing the guard did NOT fail any test")
                elif not hit:
                    print(f"            note: the expected test id ({marker}) was not among them")
    # Sanity: the untouched tree must be green, or the mutations prove nothing.
    with tempfile.TemporaryDirectory(prefix="nsar-baseline-") as tmp:
        component = prepare(Path(tmp))
        code, output = run(component, "test_*.py", timeout=900)
        if output.startswith("UNKNOWN:"):
            print(f"\n[baseline copy] UNKNOWN: {output}")
        else:
            tail = [line for line in output.splitlines() if line.startswith(("Ran ", "OK", "FAILED"))]
            print(f"\n[baseline copy] {'OK' if code == 0 else 'BROKEN'}: {' | '.join(tail)}")
            if code != 0:
                print("[baseline failure details]")
                print(output[-20000:])
                failures.append("baseline copy of the untouched component is not green")
    if failures or unknowns:
        print("\nGUARD VERIFICATION PROBLEMS:")
        for item in failures:
            print(f"  - {item}")
        for item in unknowns:
            print(f"  - UNKNOWN/BLOCKED: {item}")
        return 1
    print(f"\nall {len(GUARDS)} guards verified: reverting each one turns its test red")
    return 0


if __name__ == "__main__":
    sys.exit(main())
