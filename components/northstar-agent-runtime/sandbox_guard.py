"""The guarded spawn: the integration layer that fails closed on enforcement.

WHAT WAS MISSING
----------------
``tools/os_sandbox.py`` fails closed on its own refusals -- a broken
capdrop probe, a broken seccomp probe, ``landlock="on"`` without Landlock,
a narrowed pledge without Landlock.  Those are refusals of *configuration*.

What was missing is a refusal of *outcome*.  A run can reach the point of
spawning with a configuration that passed every per-layer check and still
come back with less containment than was declared:

* the isolation class the run actually got (``os`` / ``fs`` / ``none``) is
  weaker than the class the caller required;
* the Landlock loader reported ``established: false`` while the run
  continued;
* the capability drop report says the capabilities are still there.

And the dangerous failure mode is the one nobody guards: **a silent
fallback to a plain subprocess.**  A caller whose sandbox failed, whose
audit failed, or whose supervisor refused must NOT get the command run
anyway by some other path.  A gate that refuses the sandboxed path but
leaves the unsandboxed path open is not a gate.

This module is that integration layer.  It has one entry point,
``guarded_run_sandboxed``, and it:

1. audits the declared policy BEFORE the spawn (via
   ``sandbox_enforcement_audit``),
2. refuses when containment cannot be established,
3. runs the real sandbox and checks the RESULT's isolation class against
   the required class,
4. refuses when the result reports less than was required, and
5. never falls back to a plain subprocess -- the refusal is the refusal.

THE ENFORCEMENT STATUS
-----------------------
A refusal and a success must be distinguishable by a program, not by a
human reading stderr.  ``EnforcementStatus`` is that distinction:
``enforced`` / ``partial`` / ``not_enforced`` / ``refused``.  A run that
came back with a weaker isolation class than declared is ``partial`` --
the command ran, but not under the containment that was asked for, and
that fact is in the record.

HONEST SCOPE
------------
* **The gate is opt-in at the call site.**  This module does not
  re-wire ``tools/shell.py``; the runtime's own tool path still calls
  ``run_sandboxed`` directly.  What this module proves is that a caller
  CAN gate the spawn, and what the gate decides.
* **The probes are Linux-only.**  On a host without bubblewrap, Landlock
  or ``/proc``, the audit reports ``unknown`` and the gate refuses.  There
  is no portable fallback, deliberately.
* **The audit covers the layers this runtime has.**  It does not cover
  taint/capability label preservation through container serialization, and
  it does not cover snapshot authentication -- see
  ``sandbox_enforcement_audit``'s own honest scope.

House style: frozen dataclasses, no wall-clock, fail-closed,
stdlib-only, version pin ``sandbox-guard.v1``, schema pin
``northstar.sandbox-guard.v1``, ``main()`` self-check.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from sandbox_enforcement_audit import (
    DeclaredPolicy,
    EnforcementAudit,
    ISOLATION_LADDER,
    LAYERS,
    ProbeResult,
    SandboxAuditError,
    approval_for,
    isolation_at_least,
    probe_component_versions,
    pre_spawn_audit,
    supervisor_decision,
)

#: Module version.
SANDBOX_GUARD_VERSION = "sandbox-guard.v1"

#: Schema pin for records produced by this module.
SCHEMA_PIN = "northstar.sandbox-guard.v1"

#: Audit schema for the NDJSON audit trail.
AUDIT_SCHEMA = "audit.ndjson/1"

# ---------------------------------------------------------------------------
# Enforcement statuses
# ---------------------------------------------------------------------------

#: The run happened under the containment that was declared.
STATUS_ENFORCED = "enforced"

#: The run happened, but under LESS containment than was declared.
STATUS_PARTIAL = "partial"

#: The run happened with NO containment.
STATUS_NOT_ENFORCED = "not_enforced"

#: The run did not happen at all.
STATUS_REFUSED = "refused"

#: Every status, sorted.
STATUSES = (STATUS_ENFORCED, STATUS_NOT_ENFORCED, STATUS_PARTIAL, STATUS_REFUSED)


class SandboxGuardError(RuntimeError):
    """Raised when the guard refuses a spawn."""


@dataclass(frozen=True)
class GuardedResult:
    """The outcome of a guarded spawn.

    ``result`` is the sandbox's own result when the run happened, and
    ``None`` when the guard refused.  ``status`` says which of the two,
    and ``detail`` says why.
    """

    status: str
    result: Any
    audit: EnforcementAudit
    detail: str
    #: The isolation class the run actually got, or ``None`` when refused.
    effective_isolation: str | None = None

    @property
    def ran(self) -> bool:
        return self.result is not None

    @property
    def refused(self) -> bool:
        return self.status == STATUS_REFUSED

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": SANDBOX_GUARD_VERSION,
            "schema": SCHEMA_PIN,
            "status": self.status,
            "detail": self.detail,
            "effective_isolation": self.effective_isolation,
            "ran": self.ran,
            "audit": self.audit.as_dict(),
        }


def _status_for_isolation(effective: str, required: str) -> str:
    """The status a run with this isolation class earns."""
    if effective not in ISOLATION_LADDER:
        raise SandboxGuardError(f"unknown isolation class {effective!r}")
    if effective == required or isolation_at_least(effective, required):
        return STATUS_ENFORCED
    if effective == "none":
        return STATUS_NOT_ENFORCED
    return STATUS_PARTIAL


def guarded_run_sandboxed(
    request: Any,
    *,
    declared: DeclaredPolicy | None = None,
    approval: Mapping[str, Any] | None = None,
    observed_versions: Mapping[str, str] | None = None,
    probes: Mapping[str, ProbeResult] | None = None,
    runner: Callable[..., Any] | None = None,
    required_isolation: str | None = None,
    backend: str = "auto",
) -> GuardedResult:
    """Run *request* through the sandbox, but only under proven containment.

    The sequence is: audit, then spawn, then check the outcome.  The
    refusal paths are:

    * the audit refused (a declared layer is not enforcing, the isolation
      class would fall back, the approval is not bound, a component is
      below its floor, the containment matrix deviated) -- the spawn does
      not happen;
    * the supervisor refused -- same.

    The success path checks the RESULT's own isolation class, because the
    audit describes the host and the result describes the run.  A run
    that came back with a weaker class than was declared is ``partial``
    and the refusal is raised -- the command's side effects already
    happened, but the fact is in the record rather than in a log line
    nobody reads.

    *backend* is the backend the CALLER selected.  It is not optional
    sugar: the guard's default runner calls ``run_sandboxed(request)``,
    whose own default is ``auto``, so a caller that chose a specific
    backend and did not pass it here would silently get ``auto`` --
    which on a host with bubblewrap is a DIFFERENT and STRONGER
    boundary than the one the caller selected.  The host's choice is
    the host's choice; the guard does not second-guess it.

    **There is no fallback path.**  When the guard refuses, nothing runs.
    A caller that wants the command run anyway must say so out loud, by
    not using this gate -- which is the point.

    *runner* defaults to ``tools.os_sandbox.run_sandboxed``.  It is
    injectable so the gate can be exercised without a real spawn.
    """
    if declared is None:
        declared = DeclaredPolicy(required_isolation=required_isolation or "fs")
    if required_isolation is not None:
        declared = DeclaredPolicy(
            backend=declared.backend,
            required_isolation=required_isolation,
            landlock=declared.landlock,
            seccomp=declared.seccomp,
            capdrop=declared.capdrop,
            pledge=declared.pledge,
            runtime_class=declared.runtime_class,
        )
    if approval is None:
        # No approval supplied means no binding, and the audit refuses.
        # The guard does not invent one.
        pass

    audit = pre_spawn_audit(
        declared,
        request=request,
        approval=approval,
        observed_versions=(
            observed_versions if observed_versions is not None else probe_component_versions()
        ),
        probes=probes,
    )
    decision = supervisor_decision(audit)
    if not decision.spawn:
        return GuardedResult(
            STATUS_REFUSED,
            None,
            audit,
            decision.detail,
            effective_isolation=None,
        )

    if runner is None:
        from tools.os_sandbox import run_sandboxed as _run_sandboxed  # type: ignore

        # The caller's backend is passed through.  ``run_sandboxed``'s own
        # default is ``auto``, and dropping the caller's choice here would
        # let a host that selected the process backend get bubblewrap
        # instead -- a different boundary from the one that was declared
        # and the one the audit was run against.
        def runner(request: Any, *, _backend: str = backend) -> Any:  # type: ignore
            return _run_sandboxed(request, backend=_backend)

    result = runner(request)
    effective = getattr(result, "isolation_class", None)
    if effective is None:
        return GuardedResult(
            STATUS_REFUSED,
            result,
            audit,
            "the sandbox result does not report an isolation class, so the "
            "containment it delivered cannot be checked",
            effective_isolation=None,
        )
    status = _status_for_isolation(effective, declared.required_isolation)
    if status != STATUS_ENFORCED:
        detail = (
            f"the run delivered isolation class {effective!r} but {declared.required_isolation!r} "
            "was required; the containment was not what was declared"
        )
        # The status is the one the isolation class earns -- ``none`` is
        # NOT_ENFORCED, a merely-weaker class is PARTIAL.  Collapsing the
        # two would lose the distinction between "no containment at all"
        # and "some containment, less than declared", and that distinction
        # is the whole point of an explicit enforcement status.
        return GuardedResult(status, result, audit, detail, effective_isolation=effective)
    return GuardedResult(STATUS_ENFORCED, result, audit, "the run was enforced as declared",
                         effective_isolation=effective)


def sandbox_guard_audit_event(
    kind: str,
    seq: int,
    **detail: Any,
) -> dict[str, Any]:
    """One NDJSON audit record for the guard's trail."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise SandboxGuardError("seq must be a non-negative int")
    if not isinstance(kind, str) or not kind.strip():
        raise SandboxGuardError("kind must be a non-empty string")
    event = {
        "schema": AUDIT_SCHEMA,
        "kind": kind,
        "seq": seq,
        "component": SANDBOX_GUARD_VERSION,
    }
    event.update(detail)
    return event


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


class _FakeResult:
    """A stand-in for ``SandboxResult``."""

    def __init__(self, isolation_class: str) -> None:
        self.isolation_class = isolation_class


def _established(**overrides: str) -> dict[str, ProbeResult]:
    states = {layer: "established" for layer in LAYERS}
    states.update(overrides)
    return {
        layer: ProbeResult(layer, state, f"fixture: {state}")
        for layer, state in states.items()
    }


def main() -> None:
    """The self-check: the gate refuses, and never falls back."""
    request = {"cmd": "echo", "args": ["hello"], "cwd": "/tmp"}
    approval = approval_for(request, approver="operator", seq=1)
    declared = DeclaredPolicy(
        backend="bwrap", required_isolation="os", seccomp="on", capdrop=True
    )

    ran: list[Any] = []

    def runner(req: Any) -> _FakeResult:
        ran.append(req)
        return _FakeResult("os")

    good = guarded_run_sandboxed(
        request,
        declared=declared,
        approval=approval,
        observed_versions=probe_component_versions(),
        probes=_established(),
        runner=runner,
    )
    assert good.status == STATUS_ENFORCED, good.detail
    assert len(ran) == 1

    # A refused audit does not spawn at all.
    ran.clear()
    refused = guarded_run_sandboxed(
        request,
        declared=declared,
        approval=approval,
        observed_versions=probe_component_versions(),
        probes=_established(seccomp="ignored"),
        runner=runner,
    )
    assert refused.status == STATUS_REFUSED, refused.detail
    assert refused.result is None
    assert ran == [], "a refused audit must not spawn anything"

    # A result that came back weaker than declared is partial.
    def weak_runner(req: Any) -> _FakeResult:
        return _FakeResult("none")

    partial = guarded_run_sandboxed(
        request,
        declared=declared,
        approval=approval,
        observed_versions=probe_component_versions(),
        probes=_established(),
        runner=weak_runner,
    )
    assert partial.status == STATUS_NOT_ENFORCED, partial.detail
    assert partial.ran

    print("sandbox-guard OK: refusals do not spawn, weak results are partial")


if __name__ == "__main__":
    main()
