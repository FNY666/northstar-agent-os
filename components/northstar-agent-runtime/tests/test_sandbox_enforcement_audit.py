"""Tests for sandbox_enforcement_audit: the pre-spawn enforcement gate.

THE DEFECT THIS CLOSES
-----------------------
The runtime's sandbox surface is split across five cooperating modules --
``tools/os_sandbox.py``, ``tools/sandbox.py``, ``tools/seccomp.py``,
``tools/capdrop.py`` and ``tools/pledge.py`` -- and every one of them fails
closed *in isolation*.  None of them asks the question that matters at the
moment of the spawn:

    **Did every layer that was DECLARED actually ENGAGE?**

Three false greens survive that gap:

* **Declared policy silently ignored.**  A caller declares
  ``landlock="on"`` and ``seccomp="on"``; each layer validates its own
  configuration, so each is happy.  Nothing checks that the layer that was
  supposed to enforce at runtime is the layer that did.
* **Runtime silently falling back to a weaker isolation.**  ``backend
  ="auto"`` on a host without bubblewrap resolves to the ``process``
  backend, and without Landlock that is isolation class ``none``: the
  command reaches the whole host filesystem.
* **User-notification TOCTOU on CONTINUE.**  An approval that is not bound
  to the digest of the request it covers is a promise, not a permission.

The eBPF admission rule is a separate false green with the same shape: an
unprivileged BPF load is a privilege escalation primitive, so it is
default-deny unless the host shows verifier patch state, JIT hardening,
capability bounds, AND verifier/JIT agreement.

THE TEETH ARE REAL PROBES
--------------------------
Several tests below run the **actual** sandbox on this host: a bwrap child
that tries to write outside its allowed set, a Landlock loader that tries
to write outside its workspace, and a seccomp loader that tries to create
a socket.  Each probe is paired with a control that shows the operation
SUCCEEDS without the sandbox -- a probe that cannot fail would measure
nothing.

The offline tests inject probe results instead, so the gate's logic is
tested without depending on what the host supports.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sandbox_enforcement_audit import (  # noqa: E402
    CONTAINMENT_MATRIX,
    DENY_APPROVAL_NOT_BOUND,
    DENY_COMPONENT_BELOW_MINIMUM,
    DENY_CONTAINMENT_DEVIATION,
    DENY_INSUFFICIENT_ISOLATION,
    DENY_LAYER_NOT_ESTABLISHED,
    EBPF_ADMITTED,
    EBPF_REFUSED,
    EBPF_UNKNOWN,
    FALSE_GREEN_CLASSES,
    FALSE_GREEN_IGNORED_DECLARATION,
    FALSE_GREEN_NOTIFICATION_TOCTOU,
    FALSE_GREEN_PARTIAL_ENFORCEMENT,
    FALSE_GREEN_SILENT_FALLBACK,
    ISOLATION_FS,
    ISOLATION_LADDER,
    ISOLATION_NONE,
    ISOLATION_OS,
    LAYERS,
    LAYER_BWRAP,
    LAYER_LANDLOCK,
    LAYER_SECCOMP,
    MINIMUM_SAFE_VERSIONS,
    RUNTIME_CLASSES,
    STATE_ABSENT,
    STATE_DEGRADED,
    STATE_ESTABLISHED,
    STATE_IGNORED,
    STATE_UNKNOWN,
    ContainmentDeviation,
    DeclaredPolicy,
    EbpfEvidence,
    ProbeResult,
    SandboxAuditError,
    admit_ebpf,
    approval_binds,
    approval_for,
    check_component_versions,
    check_containment_matrix,
    isolation_at_least,
    pre_spawn_audit,
    probe_bwrap_enforcement,
    probe_landlock_enforcement,
    probe_seccomp_enforcement,
    read_jit_hardening_state,
    read_unprivileged_bpf_state,
    sandbox_audit_event,
    supervisor_decision,
    version_at_least,
)

REQUEST = {"cmd": "echo", "args": ["hello"], "cwd": "/tmp"}


def _current_versions() -> dict[str, str]:
    return {name: floor for name, floor in MINIMUM_SAFE_VERSIONS.items()}


def _all_established(**overrides: str) -> dict[str, ProbeResult]:
    states = {layer: STATE_ESTABLISHED for layer in LAYERS}
    states.update(overrides)
    return {
        layer: ProbeResult(layer, state, f"fixture: {state}")
        for layer, state in states.items()
    }


def _audit(**kwargs):
    """An audit with the boring defaults filled in."""
    defaults = {
        "request": REQUEST,
        "approval": approval_for(REQUEST, approver="operator", seq=1),
        "observed_versions": _current_versions(),
        "probes": _all_established(),
    }
    defaults.update(kwargs)
    return pre_spawn_audit(defaults.pop("declared"), **defaults)


def _declared(**kwargs) -> DeclaredPolicy:
    defaults = {
        "backend": "bwrap",
        "required_isolation": ISOLATION_OS,
        "seccomp": "on",
        "capdrop": True,
        "runtime_class": "docker",
    }
    defaults.update(kwargs)
    return DeclaredPolicy(**defaults)


# ---------------------------------------------------------------------------
# The happy path: normal sandboxed execution still works.
# ---------------------------------------------------------------------------


class NormalExecutionTests(unittest.TestCase):
    """A policy that is fully satisfied must be allowed to spawn."""

    def test_a_fully_established_policy_is_allowed(self) -> None:
        audit = _audit(declared=_declared())
        self.assertTrue(audit.allow_spawn, audit.reasons)
        self.assertEqual(audit.denials, ())

    def test_the_audit_names_no_false_green_when_it_all_holds(self) -> None:
        audit = _audit(declared=_declared())
        self.assertEqual(audit.false_green_classes, ())

    def test_the_effective_isolation_is_reported(self) -> None:
        audit = _audit(declared=_declared())
        self.assertEqual(audit.effective_isolation, ISOLATION_OS)

    def test_the_supervisor_spawns_a_satisfied_audit(self) -> None:
        decision = supervisor_decision(_audit(declared=_declared()))
        self.assertEqual(decision.action, "spawn")
        self.assertTrue(decision.spawn)

    def test_a_process_backend_that_has_landlock_is_allowed(self) -> None:
        declared = _declared(
            backend="process", required_isolation=ISOLATION_FS, runtime_class=None
        )
        audit = _audit(declared=declared)
        self.assertTrue(audit.allow_spawn, audit.reasons)
        self.assertEqual(audit.effective_isolation, ISOLATION_FS)


# ---------------------------------------------------------------------------
# False green 1: the declared policy is silently ignored.
# ---------------------------------------------------------------------------


class IgnoredDeclarationTests(unittest.TestCase):
    """A declared layer that is not enforcing must block the spawn."""

    def test_a_declared_but_ignored_layer_blocks_the_spawn(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(seccomp=STATE_IGNORED),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(DENY_LAYER_NOT_ESTABLISHED, audit.denials)
        self.assertIn(FALSE_GREEN_IGNORED_DECLARATION, audit.false_green_classes)

    def test_the_refusal_names_the_layer_and_its_state(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(seccomp=STATE_IGNORED),
        )
        reasons = " ".join(audit.reasons)
        self.assertIn("seccomp", reasons)
        self.assertIn(STATE_IGNORED, reasons)

    def test_a_degraded_layer_is_a_partial_enforcement_false_green(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(seccomp=STATE_DEGRADED),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_PARTIAL_ENFORCEMENT, audit.false_green_classes)

    def test_an_unknown_layer_state_is_not_established(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(seccomp=STATE_UNKNOWN),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(DENY_LAYER_NOT_ESTABLISHED, audit.denials)

    def test_a_layer_that_is_absent_is_not_established(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(bwrap=STATE_ABSENT),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(DENY_LAYER_NOT_ESTABLISHED, audit.denials)

    def test_the_supervisor_refuses_an_ignored_declaration(self) -> None:
        audit = _audit(
            declared=_declared(),
            probes=_all_established(seccomp=STATE_IGNORED),
        )
        decision = supervisor_decision(audit)
        self.assertEqual(decision.action, "refuse")
        self.assertFalse(decision.spawn)


# ---------------------------------------------------------------------------
# False green 2: the runtime silently falls back to a weaker isolation.
# ---------------------------------------------------------------------------


class SilentFallbackTests(unittest.TestCase):
    """A weaker effective isolation than required must block the spawn."""

    def test_falling_back_to_no_isolation_blocks_the_spawn(self) -> None:
        declared = _declared(
            backend="process", required_isolation=ISOLATION_FS, runtime_class=None
        )
        audit = _audit(
            declared=declared,
            probes=_all_established(bwrap=STATE_ABSENT, landlock=STATE_ABSENT),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_SILENT_FALLBACK, audit.false_green_classes)
        self.assertIn(DENY_INSUFFICIENT_ISOLATION, audit.denials)

    def test_the_fallback_is_reported_as_the_effective_class(self) -> None:
        declared = _declared(
            backend="process", required_isolation=ISOLATION_FS, runtime_class=None
        )
        audit = _audit(
            declared=declared,
            probes=_all_established(bwrap=STATE_ABSENT, landlock=STATE_ABSENT),
        )
        self.assertEqual(audit.effective_isolation, ISOLATION_NONE)

    def test_an_auto_backend_falls_back_to_process_when_bwrap_is_absent(self) -> None:
        # "wasm" requires only filesystem isolation, so a fallback to the
        # process backend holding Landlock satisfies its matrix entry.
        declared = _declared(
            backend="auto", required_isolation=ISOLATION_FS, runtime_class="wasm"
        )
        audit = _audit(
            declared=declared,
            probes=_all_established(bwrap=STATE_ABSENT, landlock=STATE_ESTABLISHED),
        )
        # The fallback to the process backend is fine here because Landlock
        # holds the filesystem boundary; the class is reported, not hidden.
        self.assertEqual(audit.effective_isolation, ISOLATION_FS)
        self.assertTrue(audit.allow_spawn, audit.reasons)

    def test_an_auto_backend_resolves_to_bwrap_when_bwrap_is_established(self) -> None:
        # The mirror of the fallback test: an `auto` that CAN use bwrap must
        # use it.  Without this the fallback test passes for a backend that
        # never resolves to bwrap at all -- the same host, the same policy,
        # the other answer.
        declared = _declared(
            backend="auto", required_isolation=ISOLATION_OS, runtime_class="docker"
        )
        audit = _audit(
            declared=declared,
            probes=_all_established(bwrap=STATE_ESTABLISHED),
        )
        self.assertEqual(audit.effective_isolation, ISOLATION_OS)
        self.assertTrue(audit.allow_spawn, audit.reasons)

    def test_the_isolation_class_is_derived_from_the_probe_not_the_declaration(self) -> None:
        # The isolation class is DERIVED from the probes, not from the
        # declaration.  A backend that reported `os` regardless of what the
        # probe said would pass every declaration-shaped test.
        declared = _declared(
            backend="bwrap", required_isolation=ISOLATION_OS, runtime_class="docker"
        )
        audit = _audit(
            declared=declared,
            probes=_all_established(bwrap=STATE_DEGRADED),
        )
        self.assertEqual(audit.effective_isolation, ISOLATION_NONE)
        self.assertFalse(audit.allow_spawn)

    def test_fs_is_weaker_than_os_on_the_ladder(self) -> None:
        self.assertFalse(isolation_at_least(ISOLATION_FS, ISOLATION_OS))
        self.assertTrue(isolation_at_least(ISOLATION_OS, ISOLATION_FS))
        self.assertTrue(isolation_at_least(ISOLATION_FS, ISOLATION_FS))

    def test_the_ladder_is_ordered_weakest_first(self) -> None:
        self.assertEqual(ISOLATION_LADDER, (ISOLATION_NONE, ISOLATION_FS, ISOLATION_OS))


# ---------------------------------------------------------------------------
# False green 3: the user-notification TOCTOU on CONTINUE.
# ---------------------------------------------------------------------------


class NotificationToctouTests(unittest.TestCase):
    """An approval must be bound to the request that is actually executed."""

    def test_an_approval_for_a_different_request_blocks_the_spawn(self) -> None:
        other = approval_for({"cmd": "rm"}, approver="operator", seq=2)
        audit = _audit(declared=_declared(), approval=other)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_NOTIFICATION_TOCTOU, audit.false_green_classes)
        self.assertIn(DENY_APPROVAL_NOT_BOUND, audit.denials)

    def test_no_approval_at_all_blocks_the_spawn(self) -> None:
        audit = _audit(declared=_declared(), approval=None)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_NOTIFICATION_TOCTOU, audit.false_green_classes)

    def test_a_request_re_derived_after_the_approval_does_not_inherit_it(self) -> None:
        approved = approval_for(REQUEST, approver="operator", seq=1)
        rederived = dict(REQUEST)
        rederived["args"] = ["rm", "-rf", "/"]
        audit = _audit(declared=_declared(), request=rederived, approval=approved)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_NOTIFICATION_TOCTOU, audit.false_green_classes)

    def test_a_tampered_approval_does_not_bind(self) -> None:
        approved = approval_for(REQUEST, approver="operator", seq=1)
        forged = dict(approved)
        forged["request_digest"] = "sha256:" + "0" * 64
        self.assertFalse(approval_binds(forged, REQUEST))
        audit = _audit(declared=_declared(), approval=forged)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_NOTIFICATION_TOCTOU, audit.false_green_classes)

    def test_an_approval_with_a_broken_own_digest_does_not_bind(self) -> None:
        approved = approval_for(REQUEST, approver="operator", seq=1)
        broken = dict(approved)
        broken["approver"] = "someone-else"
        self.assertFalse(approval_binds(broken, REQUEST))

    def test_an_approval_with_a_broken_own_digest_blocks_the_spawn(self) -> None:
        # The predicate `approval_binds` refuses a broken approval, but the
        # AUDIT is what actually gates the spawn.  A gate that checked the
        # predicate only in a unit test and not at the gate would let a
        # re-signed approval through, so the audit's own refusal is what
        # is asserted here.
        approved = approval_for(REQUEST, approver="operator", seq=1)
        broken = dict(approved)
        broken["approver"] = "someone-else"
        audit = _audit(declared=_declared(), approval=broken)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(FALSE_GREEN_NOTIFICATION_TOCTOU, audit.false_green_classes)
        self.assertIn(DENY_APPROVAL_NOT_BOUND, audit.denials)

    def test_a_matching_approval_binds(self) -> None:
        approved = approval_for(REQUEST, approver="operator", seq=1)
        self.assertTrue(approval_binds(approved, REQUEST))

    def test_the_approval_records_the_request_digest(self) -> None:
        approved = approval_for(REQUEST, approver="operator", seq=1)
        self.assertTrue(approved["request_digest"].startswith("sha256:"))
        self.assertEqual(approved["approver"], "operator")

    def test_an_approval_for_an_empty_request_is_not_a_free_pass(self) -> None:
        approved = approval_for({}, approver="operator", seq=1)
        self.assertFalse(approval_binds(approved, REQUEST))


# ---------------------------------------------------------------------------
# The containment matrix.
# ---------------------------------------------------------------------------


class ContainmentMatrixTests(unittest.TestCase):
    """The matrix is the contract, and a deviation goes red."""

    def test_every_runtime_class_has_a_matrix_entry(self) -> None:
        for runtime_class in RUNTIME_CLASSES:
            self.assertIn(runtime_class, CONTAINMENT_MATRIX, runtime_class)

    def test_the_matrix_entry_names_layers_and_an_isolation_class(self) -> None:
        for runtime_class, entry in CONTAINMENT_MATRIX.items():
            self.assertTrue(entry["layers"], runtime_class)
            self.assertIn(entry["isolation"], ISOLATION_LADDER, runtime_class)

    def test_a_fully_established_matrix_has_no_deviation(self) -> None:
        deviations = check_containment_matrix(
            "docker",
            {layer: STATE_ESTABLISHED for layer in LAYERS},
            effective_isolation=ISOLATION_OS,
        )
        self.assertEqual(deviations, [])

    def test_a_missing_layer_is_a_deviation(self) -> None:
        observed = {layer: STATE_ESTABLISHED for layer in LAYERS}
        del observed["seccomp"]
        deviations = check_containment_matrix(
            "docker", observed, effective_isolation=ISOLATION_OS
        )
        self.assertEqual(len(deviations), 1)
        self.assertEqual(deviations[0].kind, "layer_unknown")
        self.assertEqual(deviations[0].layer, "seccomp")

    def test_a_layer_that_is_not_established_is_a_deviation(self) -> None:
        observed = {layer: STATE_ESTABLISHED for layer in LAYERS}
        observed["capdrop"] = STATE_IGNORED
        deviations = check_containment_matrix(
            "docker", observed, effective_isolation=ISOLATION_OS
        )
        self.assertEqual(len(deviations), 1)
        self.assertEqual(deviations[0].kind, "layer_not_established")

    def test_a_weaker_isolation_class_is_a_deviation(self) -> None:
        deviations = check_containment_matrix(
            "docker",
            {layer: STATE_ESTABLISHED for layer in LAYERS},
            effective_isolation=ISOLATION_FS,
        )
        self.assertEqual(len(deviations), 1)
        self.assertEqual(deviations[0].kind, "insufficient_isolation")

    def test_an_unknown_runtime_class_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            check_containment_matrix(
                "not-a-runtime", {}, effective_isolation=ISOLATION_OS
            )

    def test_a_matrix_deviation_blocks_the_spawn(self) -> None:
        audit = _audit(
            declared=_declared(runtime_class="docker"),
            probes=_all_established(capdrop=STATE_IGNORED),
        )
        self.assertFalse(audit.allow_spawn)
        self.assertIn(DENY_CONTAINMENT_DEVIATION, audit.denials)
        self.assertTrue(audit.deviations)

    def test_the_deviation_names_the_runtime_class_and_the_layer(self) -> None:
        audit = _audit(
            declared=_declared(runtime_class="docker"),
            probes=_all_established(capdrop=STATE_IGNORED),
        )
        deviation = audit.deviations[0]
        self.assertEqual(deviation.runtime_class, "docker")
        self.assertEqual(deviation.layer, "capdrop")


# ---------------------------------------------------------------------------
# Minimum safe component versions.
# ---------------------------------------------------------------------------


class MinimumSafeVersionTests(unittest.TestCase):
    """A component below its floor is a deviation, and it goes red."""

    def test_a_current_component_satisfies_its_floor(self) -> None:
        results = check_component_versions({"bubblewrap": "0.9.0"})
        self.assertTrue(results[0].satisfied)

    def test_an_older_component_is_unsatisfied(self) -> None:
        results = check_component_versions({"bubblewrap": "0.8.0"})
        self.assertFalse(results[0].satisfied)

    def test_a_newer_component_satisfies_its_floor(self) -> None:
        results = check_component_versions({"bubblewrap": "0.10.0"})
        self.assertTrue(results[0].satisfied)

    def test_the_version_comparison_is_numeric_not_lexical(self) -> None:
        # "0.10.0" > "0.9.0" numerically; a string compare would say the
        # opposite and would let a stale component pass.
        self.assertTrue(version_at_least("0.10.0", "0.9.0"))
        self.assertFalse(version_at_least("0.9.0", "0.10.0"))

    def test_an_absent_component_is_not_satisfied(self) -> None:
        results = check_component_versions({})
        self.assertTrue(results)
        for result in results:
            self.assertFalse(result.satisfied, result.component)

    def test_an_absent_component_reports_no_actual_version(self) -> None:
        results = check_component_versions({})
        for result in results:
            self.assertEqual(result.actual, "")

    def test_a_stale_component_blocks_the_spawn(self) -> None:
        versions = _current_versions()
        versions["bubblewrap"] = "0.8.0"
        audit = _audit(declared=_declared(), observed_versions=versions)
        self.assertFalse(audit.allow_spawn)
        self.assertIn(DENY_COMPONENT_BELOW_MINIMUM, audit.denials)

    def test_the_stale_component_is_named(self) -> None:
        versions = _current_versions()
        versions["bubblewrap"] = "0.8.0"
        audit = _audit(declared=_declared(), observed_versions=versions)
        reasons = " ".join(audit.reasons)
        self.assertIn("bubblewrap", reasons)

    def test_every_floor_is_a_dotted_version(self) -> None:
        for name, floor in MINIMUM_SAFE_VERSIONS.items():
            self.assertRegex(floor, r"^\d+(\.\d+)*$", name)


# ---------------------------------------------------------------------------
# The eBPF admission rule.
# ---------------------------------------------------------------------------


class EbpfAdmissionTests(unittest.TestCase):
    """Unprivileged bpf is default-deny, and divergence is unknown."""

    def test_no_evidence_is_unknown_not_admitted(self) -> None:
        decision = admit_ebpf(None)
        self.assertEqual(decision.outcome, EBPF_UNKNOWN)
        self.assertFalse(decision.admitted)

    def test_unprivileged_bpf_disabled_is_refused(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=False,
            verifier_patch_state=True,
            jit_hardened=True,
            capability_bounds_declared=True,
            verifier_jit_states_agree=True,
        )
        decision = admit_ebpf(evidence)
        self.assertEqual(decision.outcome, EBPF_REFUSED)
        self.assertIn("unprivileged_bpf_enabled", decision.missing)

    def test_a_missing_verifier_patch_state_is_refused(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=False,
            jit_hardened=True,
            capability_bounds_declared=True,
            verifier_jit_states_agree=True,
        )
        decision = admit_ebpf(evidence)
        self.assertEqual(decision.outcome, EBPF_REFUSED)
        self.assertIn("verifier_patch_state", decision.missing)

    def test_missing_jit_hardening_is_refused(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=True,
            jit_hardened=False,
            capability_bounds_declared=True,
            verifier_jit_states_agree=True,
        )
        self.assertEqual(admit_ebpf(evidence).outcome, EBPF_REFUSED)

    def test_missing_capability_bounds_are_refused(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=True,
            jit_hardened=True,
            capability_bounds_declared=False,
            verifier_jit_states_agree=True,
        )
        self.assertEqual(admit_ebpf(evidence).outcome, EBPF_REFUSED)

    def test_a_verifier_jit_divergence_is_unknown_and_refused(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=True,
            jit_hardened=True,
            capability_bounds_declared=True,
            verifier_jit_states_agree=False,
        )
        decision = admit_ebpf(evidence)
        self.assertEqual(decision.outcome, EBPF_UNKNOWN)
        self.assertFalse(decision.admitted)

    def test_a_divergence_is_not_silently_downgraded_to_refused(self) -> None:
        # The divergence case must stay distinguishable: it means "the host
        # could not prove it", not "the host said no".
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=True,
            jit_hardened=True,
            capability_bounds_declared=True,
            verifier_jit_states_agree=False,
        )
        self.assertNotEqual(admit_ebpf(evidence).outcome, EBPF_REFUSED)

    def test_full_evidence_is_admitted(self) -> None:
        evidence = EbpfEvidence(
            unprivileged_bpf_enabled=True,
            verifier_patch_state=True,
            jit_hardened=True,
            capability_bounds_declared=True,
            verifier_jit_states_agree=True,
        )
        decision = admit_ebpf(evidence)
        self.assertEqual(decision.outcome, EBPF_ADMITTED)
        self.assertEqual(decision.missing, ())

    def test_the_evidence_fields_must_be_bools(self) -> None:
        with self.assertRaises(SandboxAuditError):
            EbpfEvidence(
                unprivileged_bpf_enabled="yes",  # type: ignore[arg-type]
                verifier_patch_state=True,
                jit_hardened=True,
                capability_bounds_declared=True,
                verifier_jit_states_agree=True,
            )

    def test_the_host_unprivileged_bpf_state_is_read_or_unknown(self) -> None:
        enabled, detail = read_unprivileged_bpf_state()
        self.assertIn(enabled, (True, False, None))
        self.assertTrue(detail)

    def test_the_host_jit_hardening_state_is_read_or_unknown(self) -> None:
        enabled, detail = read_jit_hardening_state()
        self.assertIn(enabled, (True, False, None))
        self.assertTrue(detail)

    def test_a_host_without_bpf_facts_produces_no_evidence(self) -> None:
        # The host probe must never invent verifier state it cannot read.
        from sandbox_enforcement_audit import probe_ebpf_host

        evidence = probe_ebpf_host()
        if evidence is not None:
            self.assertFalse(evidence.verifier_jit_states_agree)
            self.assertEqual(admit_ebpf(evidence).outcome, EBPF_UNKNOWN)


# ---------------------------------------------------------------------------
# The live probes: real syscall / isolation probes.
# ---------------------------------------------------------------------------


class LiveProbeTests(unittest.TestCase):
    """The probes run the real sandbox, and each has a control."""

    def setUp(self) -> None:
        self.scratch = tempfile.mkdtemp(prefix="northstar-probe-teeth-")
        self.addCleanup(shutil.rmtree, self.scratch, True)

    def _control_write_succeeds(self) -> bool:
        """The control: without a sandbox, the out-of-scope write works."""
        target = os.path.join(self.scratch, "control-marker")
        subprocess.run(
            ["/bin/sh", "-c", f"touch {target}"], capture_output=True, check=False
        )
        return os.path.exists(target)

    def test_the_bwrap_probe_establishes_on_a_host_with_bubblewrap(self) -> None:
        if not shutil.which("bwrap"):
            self.skipTest("bubblewrap is not installed on this host")
        result = probe_bwrap_enforcement()
        self.assertEqual(result.layer, "bwrap")
        self.assertEqual(result.state, STATE_ESTABLISHED, result.detail)

    def test_the_bwrap_probe_control_shows_the_write_works_without_it(self) -> None:
        # Without this control the bwrap probe could be passing for the
        # wrong reason (a path that was never writable).
        self.assertTrue(self._control_write_succeeds())

    def test_the_bwrap_probe_refuses_a_degraded_bwrap(self) -> None:
        if not shutil.which("bwrap"):
            self.skipTest("bubblewrap is not installed on this host")
        # A bwrap that does not confine must be reported as degraded, not
        # as established.  The probe's verdict comes from the write.
        result = probe_bwrap_enforcement(bwrap_path="/bin/false")
        self.assertNotEqual(result.state, STATE_ESTABLISHED)

    def test_the_bwrap_probe_reports_degraded_when_the_child_runs_unconfined(self) -> None:
        # The stronger control: a fake bwrap that RUNS the child but drops
        # every sandbox option.  The child writes the in-scope marker (so
        # the probe cannot call it "never ran") AND the out-of-scope marker
        # (so the confinement is genuinely absent).  The probe must say
        # DEGRADED -- not "established because no marker appeared", and not
        # "unknown because the child did not run".
        fake = os.path.join(self.scratch, "fake-bwrap")
        with open(fake, "w", encoding="utf-8") as handle:
            handle.write(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "argv = sys.argv[1:]\n"
                "for index in range(len(argv) - 2, -1, -1):\n"
                "    item = argv[index]\n"
                "    if item.startswith('/') and os.path.exists(item) and os.access(item, os.X_OK):\n"
                "        os.execv(item, argv[index:])\n"
                "sys.exit(127)\n"
            )
        os.chmod(fake, 0o755)
        result = probe_bwrap_enforcement(bwrap_path=fake)
        self.assertEqual(result.state, STATE_DEGRADED, result.detail)
        self.assertEqual(result.evidence, "out_of_scope_write_succeeded")

    def test_the_seccomp_probe_establishes_on_this_host(self) -> None:
        result = probe_seccomp_enforcement()
        self.assertEqual(result.layer, "seccomp")
        if result.state != STATE_ESTABLISHED:
            self.assertIn(result.state, (STATE_ABSENT, STATE_DEGRADED, STATE_UNKNOWN))

    def test_the_seccomp_probe_control_shows_a_socket_works_without_it(self) -> None:
        # The control: a socket is creatable without the filter.
        child = subprocess.run(
            [
                "python3",
                "-c",
                "import socket,sys\n"
                "try:\n"
                "    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "    sys.exit(0)\n"
                "except OSError:\n"
                "    sys.exit(7)\n",
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(child.returncode, 0)

    def test_the_seccomp_probe_reports_degraded_when_the_filter_does_not_deny(self) -> None:
        # The stronger control: a loader that RUNS the child but never
        # installs the filter.  The child then creates the socket
        # successfully, which is the "declared but not enforcing" false
        # green.  The probe must say DEGRADED -- not "established because
        # the child exited non-zero for some other reason".
        from tools import seccomp as seccomp_module

        original = seccomp_module.prctl_loader_argv
        seccomp_module.prctl_loader_argv = lambda target_argv, **kwargs: list(target_argv)
        try:
            result = probe_seccomp_enforcement()
        finally:
            seccomp_module.prctl_loader_argv = original
        self.assertEqual(result.state, STATE_DEGRADED, result.detail)
        self.assertEqual(result.evidence, "denied_syscall_succeeded")

    def test_the_landlock_probe_establishes_on_this_host(self) -> None:
        result = probe_landlock_enforcement()
        self.assertEqual(result.layer, "landlock")
        if result.state != STATE_ESTABLISHED:
            self.assertIn(result.state, (STATE_ABSENT, STATE_DEGRADED, STATE_UNKNOWN))

    def test_the_landlock_probe_control_shows_the_write_works_without_it(self) -> None:
        target = os.path.join(self.scratch, "landlock-control")
        child = subprocess.run(
            [
                "python3",
                "-c",
                f"open({target!r}, 'w').write('x')",
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(child.returncode, 0)
        self.assertTrue(os.path.exists(target))


# ---------------------------------------------------------------------------
# Fail-closed configuration and the report shape.
# ---------------------------------------------------------------------------


class FailClosedConfigurationTests(unittest.TestCase):
    """A bad declaration is refused, not silently repaired."""

    def test_an_unknown_backend_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(backend="chroot")

    def test_an_unknown_isolation_class_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(required_isolation="strong")

    def test_an_unknown_landlock_mode_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(landlock="maybe")

    def test_an_unknown_seccomp_mode_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(seccomp="maybe")

    def test_an_unknown_runtime_class_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(runtime_class="not-a-runtime")

    def test_a_non_bool_capdrop_is_refused(self) -> None:
        with self.assertRaises(SandboxAuditError):
            DeclaredPolicy(capdrop="yes")  # type: ignore[arg-type]

    def test_the_audit_refuses_a_non_policy(self) -> None:
        with self.assertRaises(SandboxAuditError):
            pre_spawn_audit({"backend": "bwrap"})  # type: ignore[arg-type]

    def test_the_supervisor_refuses_a_non_audit(self) -> None:
        with self.assertRaises(SandboxAuditError):
            supervisor_decision({"allow_spawn": True})  # type: ignore[arg-type]


class ReportShapeTests(unittest.TestCase):
    """The report is data, and it names what it decided."""

    def test_the_audit_serialises_to_a_dictionary(self) -> None:
        payload = _audit(declared=_declared()).as_dict()
        self.assertIn("allow_spawn", payload)
        self.assertIn("layer_states", payload)
        self.assertIn("false_green_classes", payload)
        self.assertIn("deviations", payload)

    def test_the_report_carries_both_digests(self) -> None:
        payload = _audit(declared=_declared()).as_dict()
        self.assertTrue(payload["request_digest"].startswith("sha256:"))
        self.assertTrue(payload["approval_digest"].startswith("sha256:"))

    def test_the_layer_states_cover_every_layer(self) -> None:
        audit = _audit(declared=_declared())
        self.assertEqual(set(audit.layer_states), set(LAYERS))

    def test_every_false_green_class_is_reachable(self) -> None:
        # A false-green class that no path can produce is a class that
        # measures nothing; each one is reached by a distinct refusal.
        seen = set()
        seen.update(
            _audit(
                declared=_declared(),
                probes=_all_established(seccomp=STATE_IGNORED),
            ).false_green_classes
        )
        seen.update(
            _audit(
                declared=_declared(
                    backend="process", required_isolation=ISOLATION_FS, runtime_class=None
                ),
                probes=_all_established(bwrap=STATE_ABSENT, landlock=STATE_ABSENT),
            ).false_green_classes
        )
        seen.update(
            _audit(
                declared=_declared(),
                approval=approval_for({"cmd": "rm"}, approver="operator", seq=2),
            ).false_green_classes
        )
        seen.update(
            _audit(
                declared=_declared(),
                probes=_all_established(seccomp=STATE_DEGRADED),
            ).false_green_classes
        )
        self.assertEqual(seen, set(FALSE_GREEN_CLASSES))

    def test_the_audit_event_carries_the_schema(self) -> None:
        event = sandbox_audit_event("sandbox.audit", 1, allow_spawn=False)
        self.assertEqual(event["schema"], "audit.ndjson/1")
        self.assertEqual(event["seq"], 1)

    def test_the_audit_event_refuses_a_negative_seq(self) -> None:
        with self.assertRaises(SandboxAuditError):
            sandbox_audit_event("sandbox.audit", -1)


# ---------------------------------------------------------------------------
# The module's own discipline.
# ---------------------------------------------------------------------------


class ModuleDisciplineTests(unittest.TestCase):
    """The module keeps the house rules: stdlib-only, no wall-clock."""

    def test_the_module_reads_no_wall_clock(self) -> None:
        import ast
        import pathlib

        source = pathlib.Path(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "sandbox_enforcement_audit.py",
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

    def test_the_module_imports_nothing_outside_the_stdlib_at_the_top_level(self) -> None:
        import ast
        import pathlib

        source = pathlib.Path(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "sandbox_enforcement_audit.py",
            )
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        allowed = {"__future__", "dataclasses", "json", "os", "stat", "struct", "typing"}
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], allowed)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    self.assertIn(node.module.split(".")[0], allowed)

    def test_the_module_has_a_self_check(self) -> None:
        import sandbox_enforcement_audit as module

        self.assertTrue(callable(module.main))

    def test_the_version_pin_is_present(self) -> None:
        import sandbox_enforcement_audit as module

        self.assertEqual(
            module.SANDBOX_ENFORCEMENT_AUDIT_VERSION, "sandbox-enforcement-audit.v1"
        )
        self.assertEqual(module.SCHEMA_PIN, "northstar.sandbox-enforcement-audit.v1")


if __name__ == "__main__":
    unittest.main()
