"""Tests for sandbox_guard: the integration layer that fails closed.

THE DEFECT THIS CLOSES
-----------------------
``tools/os_sandbox.py`` fails closed on its own refusals -- a broken
capdrop probe, a broken seccomp probe, ``landlock="on"`` without
Landlock.  Those are refusals of *configuration*.

What was missing is a refusal of *outcome*, and a guard against the
failure mode nobody guards: **a silent fallback to a plain subprocess.**
A gate that refuses the sandboxed path but leaves the unsandboxed path
open is not a gate.

The teeth below assert the three properties that make this a gate:

* a refused audit spawns **nothing** (the runner is never called);
* a result that came back with less containment than was declared is
  reported as ``partial`` / ``not_enforced``, never as ``enforced``;
* there is no code path that runs the command without the sandbox.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sandbox_enforcement_audit import (  # noqa: E402
    ISOLATION_FS,
    ISOLATION_OS,
    LAYERS,
    DeclaredPolicy,
    ProbeResult,
    approval_for,
    probe_component_versions,
)
from sandbox_guard import (  # noqa: E402
    SCHEMA_PIN,
    STATUS_ENFORCED,
    STATUS_NOT_ENFORCED,
    STATUS_PARTIAL,
    STATUS_REFUSED,
    STATUSES,
    GuardedResult,
    SandboxGuardError,
    guarded_run_sandboxed,
    sandbox_guard_audit_event,
)

REQUEST = {"cmd": "echo", "args": ["hello"], "cwd": "/tmp"}


def _established(**overrides: str) -> dict[str, ProbeResult]:
    states = {layer: STATE for layer, STATE in ((layer, "established") for layer in LAYERS)}
    states.update(overrides)
    return {
        layer: ProbeResult(layer, state, f"fixture: {state}")
        for layer, state in states.items()
    }


class _FakeResult:
    """A stand-in for ``SandboxResult``."""

    def __init__(self, isolation_class: str) -> None:
        self.isolation_class = isolation_class


class _RecordingRunner:
    """A runner that records what it was asked to run."""

    def __init__(self, isolation_class: str = ISOLATION_OS) -> None:
        self.calls: list[object] = []
        self.isolation_class = isolation_class

    def __call__(self, request: object) -> _FakeResult:
        self.calls.append(request)
        return _FakeResult(self.isolation_class)


def _guard(runner: _RecordingRunner, **kwargs) -> GuardedResult:
    defaults = {
        "declared": DeclaredPolicy(
            backend="bwrap", required_isolation=ISOLATION_OS, seccomp="on", capdrop=True
        ),
        "approval": approval_for(REQUEST, approver="operator", seq=1),
        "observed_versions": probe_component_versions(),
        "probes": _established(),
        "runner": runner,
    }
    defaults.update(kwargs)
    return guarded_run_sandboxed(REQUEST, **defaults)


class NormalRunTests(unittest.TestCase):
    """Normal sandboxed execution still works."""

    def test_an_enforced_run_reports_enforced(self) -> None:
        runner = _RecordingRunner(ISOLATION_OS)
        result = _guard(runner)
        self.assertEqual(result.status, STATUS_ENFORCED, result.detail)
        self.assertTrue(result.ran)
        self.assertEqual(len(runner.calls), 1)

    def test_the_result_carries_the_audit(self) -> None:
        result = _guard(_RecordingRunner())
        self.assertTrue(result.audit.allow_spawn)

    def test_a_stronger_isolation_than_required_is_enforced(self) -> None:
        runner = _RecordingRunner(ISOLATION_OS)
        result = _guard(
            runner,
            declared=DeclaredPolicy(backend="bwrap", required_isolation=ISOLATION_FS),
        )
        self.assertEqual(result.status, STATUS_ENFORCED, result.detail)


class RefusalTests(unittest.TestCase):
    """A refusal spawns nothing."""

    def test_a_refused_audit_spawns_nothing(self) -> None:
        runner = _RecordingRunner()
        result = _guard(runner, probes=_established(seccomp="ignored"))
        self.assertEqual(result.status, STATUS_REFUSED)
        self.assertIsNone(result.result)
        self.assertEqual(runner.calls, [], "a refused audit must not spawn")

    def test_a_refusal_names_the_cause(self) -> None:
        result = _guard(_RecordingRunner(), probes=_established(seccomp="ignored"))
        self.assertTrue(result.detail)
        self.assertIn("seccomp", result.detail)

    def test_a_missing_approval_spawns_nothing(self) -> None:
        runner = _RecordingRunner()
        result = _guard(runner, approval=None)
        self.assertEqual(result.status, STATUS_REFUSED)
        self.assertEqual(runner.calls, [])

    def test_an_approval_for_a_different_request_spawns_nothing(self) -> None:
        runner = _RecordingRunner()
        other = approval_for({"cmd": "rm"}, approver="operator", seq=2)
        result = _guard(runner, approval=other)
        self.assertEqual(result.status, STATUS_REFUSED)
        self.assertEqual(runner.calls, [])

    def test_a_stale_component_spawns_nothing(self) -> None:
        runner = _RecordingRunner()
        versions = probe_component_versions()
        versions["bubblewrap"] = "0.0.1"
        result = _guard(runner, observed_versions=versions)
        self.assertEqual(result.status, STATUS_REFUSED)
        self.assertEqual(runner.calls, [])

    def test_a_refused_result_is_not_ran(self) -> None:
        result = _guard(_RecordingRunner(), probes=_established(seccomp="ignored"))
        self.assertFalse(result.ran)
        self.assertTrue(result.refused)


class PartialEnforcementTests(unittest.TestCase):
    """A run that came back weaker than declared is not 'enforced'."""

    def test_a_none_result_is_not_enforced(self) -> None:
        runner = _RecordingRunner("none")
        result = _guard(runner)
        self.assertEqual(result.status, STATUS_NOT_ENFORCED)
        self.assertTrue(result.ran)

    def test_a_weaker_but_nonzero_result_is_partial(self) -> None:
        runner = _RecordingRunner(ISOLATION_FS)
        result = _guard(runner)
        self.assertEqual(result.status, STATUS_PARTIAL)
        self.assertTrue(result.ran)

    def test_a_partial_result_names_both_classes(self) -> None:
        result = _guard(_RecordingRunner(ISOLATION_FS))
        self.assertIn(ISOLATION_FS, result.detail)
        self.assertIn(ISOLATION_OS, result.detail)

    def test_a_result_without_an_isolation_class_is_refused(self) -> None:
        class _NoClass:
            pass

        result = _guard(lambda req: _NoClass())
        self.assertEqual(result.status, STATUS_REFUSED)

    def test_the_effective_class_is_reported_on_a_partial_run(self) -> None:
        result = _guard(_RecordingRunner(ISOLATION_FS))
        self.assertEqual(result.effective_isolation, ISOLATION_FS)

    def test_a_refused_result_reports_no_effective_class(self) -> None:
        result = _guard(_RecordingRunner(), probes=_established(seccomp="ignored"))
        self.assertIsNone(result.effective_isolation)

    def test_the_statuses_are_distinct(self) -> None:
        self.assertEqual(len(set(STATUSES)), len(STATUSES))
        self.assertEqual(
            set(STATUSES),
            {STATUS_ENFORCED, STATUS_NOT_ENFORCED, STATUS_PARTIAL, STATUS_REFUSED},
        )


class NoFallbackTests(unittest.TestCase):
    """There is no path that runs the command without the sandbox."""

    def test_the_guard_module_never_calls_subprocess_directly(self) -> None:
        # A plain-subprocess fallback would show up here as a direct
        # spawn of the request's argv.
        import ast
        import pathlib

        source = pathlib.Path(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "sandbox_guard.py",
            )
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                self.assertNotIn(
                    name,
                    ("Popen", "run", "call", "check_call", "check_output", "execv"),
                    "the guard must not spawn anything itself",
                )

    def test_the_guard_never_falls_back_to_a_runner_it_chose(self) -> None:
        # The runner is always the caller's; the guard never substitutes
        # one of its own that skips the sandbox.
        runner = _RecordingRunner()
        result = _guard(runner, probes=_established(seccomp="ignored"))
        self.assertIsNone(result.result)
        self.assertEqual(runner.calls, [])

    def test_the_default_runner_is_the_real_sandbox(self) -> None:
        import pathlib

        import sandbox_guard

        # The guard's default runner must be the runtime's own sandbox.
        source = pathlib.Path(sandbox_guard.__file__).read_text(encoding="utf-8")
        self.assertIn("from tools.os_sandbox import run_sandboxed", source)


class ReportShapeTests(unittest.TestCase):
    """The guard's report is data."""

    def test_the_result_serialises(self) -> None:
        payload = _guard(_RecordingRunner()).as_dict()
        self.assertEqual(payload["status"], STATUS_ENFORCED)
        self.assertIn("audit", payload)
        self.assertEqual(payload["schema"], SCHEMA_PIN)

    def test_the_audit_event_carries_the_schema(self) -> None:
        event = sandbox_guard_audit_event("sandbox.guard", 3, status="refused")
        self.assertEqual(event["schema"], "audit.ndjson/1")
        self.assertEqual(event["seq"], 3)

    def test_the_audit_event_refuses_a_negative_seq(self) -> None:
        with self.assertRaises(SandboxGuardError):
            sandbox_guard_audit_event("sandbox.guard", -1)

    def test_the_audit_event_refuses_an_empty_kind(self) -> None:
        with self.assertRaises(SandboxGuardError):
            sandbox_guard_audit_event("  ", 1)


class ModuleDisciplineTests(unittest.TestCase):
    """The module keeps the house rules."""

    def test_the_module_reads_no_wall_clock(self) -> None:
        import ast
        import pathlib

        source = pathlib.Path(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "sandbox_guard.py",
            )
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    imported.add(node.module.split(".")[0])
        self.assertNotIn("time", imported)
        self.assertNotIn("datetime", imported)

    def test_the_version_pin_is_present(self) -> None:
        import sandbox_guard

        self.assertEqual(sandbox_guard.SANDBOX_GUARD_VERSION, "sandbox-guard.v1")
        self.assertEqual(sandbox_guard.SCHEMA_PIN, "northstar.sandbox-guard.v1")

    def test_the_module_has_a_self_check(self) -> None:
        import sandbox_guard

        self.assertTrue(callable(sandbox_guard.main))


if __name__ == "__main__":
    unittest.main()
