from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from test_deterministic_kernel import evidence_for as base_evidence_for
from tools.deterministic_kernel import SandboxPolicy
from tools.execution_sandbox import (
    EVIDENCE_SCHEMA,
    POLICY_SCHEMA,
    IsolationPolicy,
    SandboxAdmissionError,
    SandboxEvidenceError,
    SandboxPolicyError,
    admit_execution,
    evidence_for,
)


CAPABILITIES = {
    "user_namespace": True,
    "mount_namespace": True,
    "pid_namespace": True,
    "ipc_namespace": False,
    "network_namespace": True,
    "landlock": False,
    "seccomp": True,
    "cgroup_v2": True,
    "no_new_privs": True,
    "readonly_workspace": True,
    "no_inherited_fds": True,
}


class ExecutionSandboxPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name)
        self.base = SandboxPolicy(workspace=self.workspace).plan(("true",))
        self.policy = IsolationPolicy()

    def tearDown(self):
        self.tmp.cleanup()

    def test_policy_and_compiled_plan_are_deterministic(self):
        first = self.policy.compile(self.base)
        second = self.policy.compile(self.base)
        self.assertEqual(self.policy.as_dict()["schema"], POLICY_SCHEMA)
        self.assertEqual(first.as_dict(), second.as_dict())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.base_plan_digest, self.base.digest)

    def test_policy_rejects_unknown_or_overlapping_capabilities(self):
        with self.assertRaises(SandboxPolicyError):
            IsolationPolicy(required_capabilities=("not-a-capability",))
        with self.assertRaises(SandboxPolicyError):
            IsolationPolicy(
                required_capabilities=("seccomp",),
                optional_capabilities=("seccomp",),
            )
        with self.assertRaises(SandboxPolicyError):
            IsolationPolicy(allowed_backends=("process",))

    def test_admission_accepts_only_complete_verified_evidence(self):
        plan = self.policy.compile(self.base)
        raw = evidence_for(self.policy, base_evidence_for(self.base), CAPABILITIES)
        self.assertEqual(raw["schema"], EVIDENCE_SCHEMA)
        receipt = admit_execution(plan, raw)
        self.assertEqual(receipt.status, "admitted")
        self.assertEqual(receipt.execution_plan_digest, plan.digest)
        self.assertEqual(receipt.as_dict()["admission_digest"], receipt.admission_digest)

    def test_required_capability_false_is_refused(self):
        plan = self.policy.compile(self.base)
        capabilities = dict(CAPABILITIES)
        capabilities["seccomp"] = False
        raw = evidence_for(self.policy, base_evidence_for(self.base), capabilities)
        with self.assertRaises(SandboxAdmissionError):
            admit_execution(plan, raw)

    def test_weak_backend_and_weak_base_evidence_are_refused(self):
        plan = self.policy.compile(self.base)
        raw_base = base_evidence_for(self.base)
        raw_base["backend"] = "process"
        raw_base["evidence_digest"] = ""
        # Rebuild through the existing fixture helper so the mutation is a
        # structurally valid but semantically weak host report.
        raw_base = base_evidence_for(self.base)
        raw_base["backend"] = "process"
        from tools.sandbox_evidence import _digest
        raw_base["evidence_digest"] = _digest({k: v for k, v in raw_base.items() if k != "evidence_digest"})
        raw = evidence_for(self.policy, raw_base, CAPABILITIES)
        with self.assertRaises(SandboxAdmissionError):
            admit_execution(plan, raw)

    def test_policy_and_evidence_binding_tampering_is_refused(self):
        plan = self.policy.compile(self.base)
        raw = evidence_for(self.policy, base_evidence_for(self.base), CAPABILITIES)

        tampered = copy.deepcopy(raw)
        tampered["isolation_policy_digest"] = "sha256:" + "f" * 64
        with self.assertRaises(SandboxEvidenceError):
            admit_execution(plan, tampered)

        tampered = copy.deepcopy(raw)
        tampered["capabilities"]["no_new_privs"] = False
        from tools.execution_sandbox import _digest
        tampered["evidence_digest"] = _digest({k: v for k, v in tampered.items() if k != "evidence_digest"})
        with self.assertRaises(SandboxAdmissionError):
            admit_execution(plan, tampered)

    def test_unknown_capability_and_unknown_evidence_fields_are_refused(self):
        plan = self.policy.compile(self.base)
        capabilities = dict(CAPABILITIES)
        capabilities["unexpected"] = True
        with self.assertRaises(SandboxEvidenceError):
            evidence_for(self.policy, base_evidence_for(self.base), capabilities)

        raw = evidence_for(self.policy, base_evidence_for(self.base), CAPABILITIES)
        raw["extra"] = True
        with self.assertRaises(SandboxEvidenceError):
            admit_execution(plan, raw)


if __name__ == "__main__":
    unittest.main()
