from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from tools.deterministic_kernel import (
    DeterministicKernel,
    EventIntegrityError,
    KernelError,
    RecoveryRequired,
    SandboxPolicy,
)
from tools.kernel_snapshot import SnapshotCorrupt, SnapshotStale, build_snapshot, snapshot_from_dict
from tools.sandbox_evidence import EvidenceError, SCHEMA as EVIDENCE_SCHEMA, verify_evidence


def canonical_digest(value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def evidence_for(plan, **overrides):
    body = {
        "schema": EVIDENCE_SCHEMA,
        "plan_digest": plan.digest,
        "backend": "bwrap",
        "runtime_digest": "sha256:runtime",
        "rootless": True,
        "workspace_readonly": True,
        "network_mode": "none",
        "seccomp_loaded": True,
        "seccomp_profile_digest": "sha256:seccomp",
        "cgroup_enforced": True,
        "cgroup_path": "/sys/fs/cgroup/northstar/run-1",
        "effective_memory_max_bytes": plan.data["memory_max_bytes"],
        "effective_pids_max": plan.data["pids_max"],
        "effective_cpu_max_percent": plan.data["cpu_max_percent"],
        "descendant_pids": 0,
    }
    body.update(overrides)
    body["evidence_digest"] = canonical_digest({k: v for k, v in body.items()})
    return body


class EventTamperGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "events.ndjson"
        self.kernel = DeterministicKernel(self.path)
        self.kernel.start_run("run-1", "sha256:input")

    def tearDown(self):
        self.tmp.cleanup()

    def _make_completed_run(self):
        plan = SandboxPolicy(workspace=Path(self.tmp.name)).plan(("true",))
        self.kernel.plan_step("run-1", "step-1", "effect-1", plan.digest)
        evidence = evidence_for(plan)
        self.kernel.run_step("run-1", "step-1", "effect-1", lambda: {"ok": True}, plan=plan, evidence=evidence)

    def _assert_event_integrity_after_edit(self, edit):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        edit(lines)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            self.kernel.replay("run-1")

    def test_payload_sequence_digest_and_previous_digest_tampering_are_refused(self):
        self._make_completed_run()
        for field in ("payload", "sequence", "previous_digest", "digest"):
            with self.subTest(field=field):
                # Recreate the fixture for each independent mutation.
                self.path.write_text("", encoding="utf-8")
                self.kernel = DeterministicKernel(self.path)
                self.kernel.start_run("run-1", "sha256:input")
                self._make_completed_run()

                def edit(lines, field=field):
                    event = json.loads(lines[-1])
                    if field == "payload":
                        event["payload"]["result"] = {"ok": "tampered"}
                    elif field == "sequence":
                        event["sequence"] += 1
                    elif field == "previous_digest":
                        event["previous_digest"] = "sha256:" + "f" * 64
                    else:
                        event["digest"] = "sha256:" + "f" * 64
                    lines[-1] = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

                self._assert_event_integrity_after_edit(edit)

    def test_deleted_middle_event_and_truncated_tail_are_refused(self):
        self._make_completed_run()
        self._assert_event_integrity_after_edit(lambda lines: lines.pop(1))

        self.path.write_text(self.path.read_text(encoding="utf-8")[:-2], encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            self.kernel.replay("run-1")

    def test_invalid_utf8_empty_line_and_malformed_json_are_refused(self):
        self._make_completed_run()
        original = self.path.read_bytes()
        for data in (original + b"\n\n", original + b"{not-json}\n", original + b"\xff\n"):
            with self.subTest(data_suffix=repr(data[-12:])):
                self.path.write_bytes(data)
                with self.assertRaises(EventIntegrityError):
                    self.kernel.replay("run-1")

    def test_duplicate_event_key_is_refused(self):
        self._make_completed_run()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        lines[0] = lines[0].replace('"sequence":1', '"sequence":1,"sequence":1', 1)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            self.kernel.replay("run-1")

    def test_scalar_event_payload_is_classified_as_integrity_error(self):
        self._make_completed_run()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        event = json.loads(lines[-1])
        event["payload"] = "not-an-object"
        lines[-1] = json.dumps(event, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(EventIntegrityError):
            self.kernel.replay("run-1")


class SnapshotAndSandboxGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name)
        self.plan = SandboxPolicy(workspace=self.workspace).plan(("true",))

    def tearDown(self):
        self.tmp.cleanup()

    def test_snapshot_digest_state_digest_anchor_and_schema_tampering_are_refused(self):
        from tools.deterministic_kernel import KernelState

        state = KernelState("run-1", "running", 1, {}, {}, {})
        snapshot = build_snapshot("run-1", state, "sha256:" + "a" * 64)
        mutations = (
            ("snapshot_digest", "sha256:" + "b" * 64, SnapshotCorrupt),
            ("state_digest", "sha256:" + "b" * 64, SnapshotCorrupt),
            ("last_event_digest", "sha256:" + "b" * 64, SnapshotCorrupt),
            ("schema", "future.snapshot.v9", SnapshotCorrupt),
            ("run_id", "other-run", SnapshotStale),
            ("sequence", 0, SnapshotStale),
        )
        for field, value, error in mutations:
            with self.subTest(field=field):
                raw = copy.deepcopy(snapshot.as_dict())
                raw[field] = value
                with self.assertRaises(error):
                    snapshot_from_dict(raw)

    def test_semantically_weakened_evidence_is_refused_even_with_recomputed_digest(self):
        for field, value in (
            ("network_mode", "unverified"),
            ("rootless", False),
            ("workspace_readonly", False),
            ("seccomp_loaded", False),
            ("cgroup_enforced", False),
            ("effective_memory_max_bytes", self.plan.data["memory_max_bytes"] + 1),
            ("effective_pids_max", self.plan.data["pids_max"] + 1),
            ("effective_cpu_max_percent", self.plan.data["cpu_max_percent"] + 1),
            ("descendant_pids", 1),
        ):
            with self.subTest(field=field):
                with self.assertRaises(EvidenceError):
                    verify_evidence(self.plan, evidence_for(self.plan, **{field: value}))

    def test_evidence_digest_plan_digest_and_unknown_fields_are_refused(self):
        raw = evidence_for(self.plan)
        raw["backend"] = "oci"
        with self.assertRaises(EvidenceError):
            verify_evidence(self.plan, raw)

        raw = evidence_for(self.plan)
        raw["evidence_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(EvidenceError):
            verify_evidence(self.plan, raw)

        raw = evidence_for(self.plan)
        raw["extra"] = True
        with self.assertRaises(EvidenceError):
            verify_evidence(self.plan, raw)

    def test_execution_does_not_start_without_verified_evidence_or_matching_plan(self):
        kernel = DeterministicKernel(self.workspace / "events.ndjson")
        kernel.start_run("run-1", "sha256:input")
        kernel.plan_step("run-1", "step-1", "effect-1", self.plan.digest)
        calls = []
        with self.assertRaises(KernelError):
            kernel.run_step("run-1", "step-1", "effect-1", lambda: calls.append(1), plan=self.plan)
        with self.assertRaises(KernelError):
            kernel.run_step("run-1", "step-1", "effect-1", lambda: calls.append(1), plan=self.plan, evidence=evidence_for(self.plan, network_mode="unverified"))
        self.assertEqual(calls, [])
        self.assertEqual(kernel.replay("run-1").steps["step-1"], "planned")

    def test_started_without_terminal_event_requires_reconciliation_and_completed_is_idempotent(self):
        kernel = DeterministicKernel(self.workspace / "events.ndjson")
        kernel.start_run("run-1", "sha256:input")
        kernel.plan_step("run-1", "step-1", "effect-1", self.plan.digest)
        kernel._append("run-1", "step.started", {"step_id": "step-1", "action_key": "effect-1"})
        calls = []
        with self.assertRaises(RecoveryRequired):
            kernel.run_step("run-1", "step-1", "effect-1", lambda: calls.append(1), plan=self.plan, evidence=evidence_for(self.plan))
        self.assertEqual(calls, [])

        # A completed step returns its durable result and never invokes the new effect.
        kernel._append("run-1", "step.completed", {"step_id": "step-1", "action_key": "effect-1", "result": {"ok": True}})
        self.assertEqual(kernel.run_step("run-1", "step-1", "effect-1", lambda: calls.append(2), plan=self.plan, evidence=evidence_for(self.plan)), {"ok": True})
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
