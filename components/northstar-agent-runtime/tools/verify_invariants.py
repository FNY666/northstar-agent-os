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

import fnmatch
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
        # The pattern collects BOTH plugin suites: the manifest's own
        # tests and the install suite, which is where the guard's named
        # witness lives.  The pattern used to be `test_plugin_manifest*`,
        # and the witness -- `test_a_tampered_bundle_is_refused_until_it_is_
        # reviewed_again` -- is in `test_plugin_install.py`, a file that
        # pattern never collects.  The mutation WAS caught, by three other
        # tests, and the marker was never among them: the registry named a
        # witness the harness could not see, and the mismatch was a NOTE.
        # A witness the pattern cannot reach is not a witness.
        "test_plugin_*",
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
    return root / "components/northstar-agent-runtime"


def registry_problems(component: Path | None = None) -> list[str]:
    """Every guard whose named witness its own pattern cannot collect.

    Each guard names a MARKER: the test that is supposed to notice when
    the guard is reverted.  The marker is a claim about the tree -- "this
    test, in this pattern, covers this guard" -- and a claim that cannot
    be checked is a claim that is wrong as often as it is right.

    One of them WAS wrong.  The plugin-digest guard's marker named
    ``test_a_tampered_bundle_is_refused_until_it_is_reviewed_again``,
    which lives in ``tests/test_plugin_install.py``, while the guard's
    pattern was ``test_plugin_manifest*``.  The pattern collects
    ``test_plugin_install.py`` never, so the marker could not appear in
    the run; the harness noticed, printed a NOTE, and went on.

    A witness the pattern cannot reach is not a witness.  This check
    looks for the marker in the test files the pattern collects, so a
    future guard cannot repeat the mistake silently.
    """
    base = COMPONENT if component is None else component
    tests = base / "tests"
    if not tests.is_dir():
        return [
            "the component holds no tests/ directory, so no guard's named "
            "witness can be checked against the pattern that collects it"
        ]
    problems: list[str] = []
    for title, _filename, _edits, pattern, marker in GUARDS:
        if not marker:
            problems.append(f"{title}: the guard names no witness at all")
            continue
        reachable = False
        for path in sorted(tests.glob("test_*.py")):
            if not fnmatch.fnmatch(path.name, pattern):
                continue
            if marker in path.read_text(encoding="utf-8"):
                reachable = True
                break
        if not reachable:
            problems.append(
                f"{title}: the named witness {marker!r} is in no test file the "
                f"pattern {pattern!r} collects, so the harness can never see it"
            )
    return problems


#: The verdict a mutation's test run earns.
RED = "RED"
GREEN = "STILL GREEN"
#: The verdict a run that could not be judged earns.
BROKEN = "ERRORED"

#: The marker unittest prints for a module that could not be IMPORTED.
#:
#: A module that raises on import becomes a synthetic
#: ``unittest.loader._FailedTest.<name>``, and that is a COLLECTION
#: error: the suite never ran.  A test that ran and raised is reported
#: by its real class (``test_module.Class.test_name``), and that IS
#: evidence -- the guard was reached and the test noticed.
#:
#: Measured on this host:
#:
#:     ERROR: test_broken (unittest.loader._FailedTest.test_broken)   <- never ran
#:     ERROR: test_raises (test_err.T.test_raises)                    <- ran, and raised
#:
#: So the discriminator is the class the line names, not the FAIL/ERROR
#: prefix.  Reading "non-zero exit" as "the test caught it" counts a
#: suite that never ran as proof.
COLLECTION_ERROR = "unittest.loader._FailedTest."


def classify_run(code: int, output: str) -> tuple[str, list[str], list[str]]:
    """Judge one test run: what happened, and which tests say so.

    ``(verdict, caught, unusable)``.

    ``caught`` are the lines that show a test RAN and objected -- a
    ``FAIL:`` (assertion) or an ``ERROR:`` from a real test class.
    ``unusable`` are the lines that show the suite could not run: a
    module that failed to import, so ``unittest`` collected a synthetic
    ``_FailedTest`` instead of the tests.

    A run whose only complaints are collection errors is ``BROKEN``:
    neither a pass nor a coverage proof.  A run with at least one real
    failure is ``RED``, even if other modules failed to import -- the
    guard's witness was reached, and the harness says WHICH witness.
    """
    caught: list[str] = []
    unusable: list[str] = []
    for line in output.splitlines():
        if not line.startswith(("FAIL:", "ERROR:")):
            continue
        if COLLECTION_ERROR in line:
            unusable.append(line)
        else:
            caught.append(line)
    if caught:
        return RED, caught, unusable
    if unusable:
        return BROKEN, caught, unusable
    if code != 0:
        # A non-zero exit with no named failure and no named error: the
        # runner itself failed (a bad pattern, an interpreter error).
        # Treating it as a pass would report a green guard over a run
        # that measured nothing.
        return BROKEN, caught, unusable
    return GREEN, caught, unusable


def run(component: Path, pattern: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", pattern],
            cwd=str(component),
            capture_output=True,
            text=True,
            check=False,
            timeout=300,
        )
    except (subprocess.TimeoutExpired, TimeoutError) as error:
        return 124, f"UNKNOWN: test pattern {pattern} timed out after 300s: {error}"
    return proc.returncode, proc.stdout + proc.stderr


def baseline_is_green(component: Path, pattern: str) -> tuple[bool, str]:
    """Is the untouched copy green OVER THIS PATTERN?

    The baseline is checked BEFORE any mutation is judged, because a
    mutation is only evidence when the suite it runs in was green to
    begin with.  Judging first and checking the baseline last means a
    suite that was already broken makes every mutation look like a
    successful catch.

    The baseline is taken over the guard's OWN pattern, not over the
    whole suite, because the whole suite is the wrong instrument twice
    over:

    * it is too slow to be a baseline -- the runtime's own suite is
      measured at 404 s on this host, and the harness's inner timeout is
      300 s, so the baseline TIMED OUT and the old harness printed the
      timeout as a note and judged every mutation against a baseline
      that never ran; and
    * it answers a question nobody asked.  The evidence a mutation needs
      is that the tests it is judged against were green before the
      mutation.  A green test in a different file says nothing about
      that, and a red test in a different file is not the mutation's
      fault.

    Every pattern is a subset of the suite, and each guard's pattern is
    checked against its own baseline, so a suite that is green for one
    guard and broken for another no longer makes one guard's verdict a
    statement about the other's.
    """
    code, output = run(component, pattern)
    if output.startswith("UNKNOWN:"):
        return False, output
    return code == 0, output


def main() -> int:
    failures: list[str] = []
    unknowns: list[str] = []
    # The registry is checked BEFORE any mutation runs: a guard whose
    # witness its own pattern cannot collect is judged against a witness
    # the harness will never see, and the run would go red through some
    # other test and read as a pass.
    for problem in registry_problems():
        print(f"[   NOT JUDGED] {problem}")
        failures.append(problem)
    if failures:
        print("\nGUARD VERIFICATION PROBLEMS:")
        for item in failures:
            print(f"  - {item}")
        return 1
    # The baseline runs FIRST, and every mutation is judged against it.
    # A mutation is only evidence when the suite it runs in was green to
    # begin with; judging the mutations first and checking the baseline
    # last means an already-broken suite makes every mutation look like a
    # successful catch.
    #
    # The baseline is taken over EACH GUARD'S OWN PATTERN, so each
    # verdict is a statement about the tests that produced it. The
    # baseline copy is made ONCE and reused: the copy is of an UNMUTATED
    # tree, so running a second pattern over it is running the same
    # suite, and the copy is thrown away when the run ends.
    with tempfile.TemporaryDirectory(prefix="nsar-baseline-") as tmp:
        component = prepare(Path(tmp))
        baselines: dict[str, tuple[bool, str]] = {}
        for _title, _filename, _edits, pattern, _marker in GUARDS:
            if pattern in baselines:
                continue
            baselines[pattern] = baseline_is_green(component, pattern)
        # The WHOLE suite is baselined too, so a tree whose suite is broken
        # is reported as broken even when no guard names the pattern that
        # breaks it.  It is not what any verdict rests on -- each verdict
        # rests on its own pattern's baseline -- but it is the tree's
        # health, and a harness that only ever looks at one file at a
        # time is the defect this whole slice is about.
        if not baselines:
            # With no guards there is no pattern to baseline, and the
            # tree's own health is the only thing left to report.
            baselines["test_*.py"] = baseline_is_green(component, "test_*.py")
        for pattern, (green, output) in baselines.items():
            if pattern == "test_*.py":
                # The whole-suite baseline is only taken when there are no
                # guards at all.  In the normal path it is not taken at
                # all, and that is a measured decision rather than an
                # omission: the runtime's whole suite is 404 s on this
                # host, against the harness's own 300 s inner timeout, so
                # a whole-suite baseline ALWAYS timed out -- and the old
                # harness printed that timeout as a note and judged every
                # mutation against a baseline that never ran.
                #
                # The CI job runs the whole suite itself, one step
                # earlier, so the tree's health is established there;
                # what is missing there, and what this harness supplies,
                # is the per-guard evidence.
                if output.startswith("UNKNOWN:"):
                    print(f"\n[baseline copy {pattern}] UNKNOWN: {output}")
                    unknowns.append(f"baseline copy ({pattern}): " + output)
                    continue
                tail = [
                    line
                    for line in output.splitlines()
                    if line.startswith(("Ran ", "OK", "FAILED"))
                ]
                print(f"\n[baseline copy {pattern}] {'OK' if green else 'BROKEN'}: {' | '.join(tail)}")
                if not green:
                    print("[baseline failure details]")
                    print(output[-20000:])
                    failures.append(
                        f"the baseline copy of the untouched component is not green for "
                        f"{pattern}"
                    )
                continue
            if output.startswith("UNKNOWN:"):
                print(f"\n[baseline copy {pattern}] UNKNOWN: {output}")
                unknowns.append(f"baseline copy ({pattern}): " + output)
                continue
            tail = [
                line
                for line in output.splitlines()
                if line.startswith(("Ran ", "OK", "FAILED"))
            ]
            print(f"\n[baseline copy {pattern}] {'OK' if green else 'BROKEN'}: {' | '.join(tail)}")
            if not green:
                print("[baseline failure details]")
                print(output[-20000:])
                failures.append(
                    f"the baseline copy of the untouched component is not green for "
                    f"{pattern}"
                )
    for title, filename, edits, pattern, marker in GUARDS:
        baseline_green = baselines[pattern][0]
        if not baseline_green:
            # No mutation is judged against a suite that was already
            # broken: every verdict below would be a statement about the
            # broken suite rather than about the guard.
            print(f"[   NOT JUDGED] {title}")
            print("            the baseline copy is not green, so no mutation can be judged")
            continue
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
                if unknown:
                    print(f"[    UNKNOWN] {title}")
                    print(f"            {output}")
                    unknowns.append(f"{title}: {output}")
                    continue
                verdict, caught, unusable = classify_run(code, output)
                names = caught + unusable
                status = verdict
                print(f"[{status:>11}] {title}")
                print(f"            tests: {pattern} -> {len(names)} failing: {'; '.join(name.split(' ')[1] for name in names[:3]) or output.strip()[-200:]}")
                if verdict == BROKEN:
                    # The suite could not run.  That is not a catch.
                    failures.append(
                        f"{title}: the test run ERRORED instead of failing -- the suite "
                        "did not run, so this proves nothing about the guard "
                        f"({'; '.join(unusable[:3]) or 'no named error'})"
                    )
                    continue
                if verdict != RED:
                    failures.append(f"{title}: removing the guard did NOT fail any test")
                    continue
                # The MARKER is the guard's named witness.  A run that
                # went red through some OTHER test is a red run, but the
                # marker is what the registry claims covers this guard --
                # and a marker that names a test the pattern never
                # collects is a claim the harness cannot check.
                if marker and not any(marker in line for line in caught):
                    failures.append(
                        f"{title}: the test run went red, but not through the named "
                        f"witness {marker!r} -- the marker does not name a test this "
                        f"pattern collects ({pattern})"
                    )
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
