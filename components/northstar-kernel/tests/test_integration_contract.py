import copy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from northstar_kernel.integration_contract import (  # noqa: E402
    INTEGRATION_SCHEMA,
    IntegrationContractError,
    make_request,
    shadow_submit,
    validate_observation,
    validate_request,
)
from northstar_kernel.kernel_contract import ProcessSpec  # noqa: E402
from northstar_kernel.process_table import ProcessTable  # noqa: E402
from northstar_kernel.service import KernelService  # noqa: E402


SOURCE_SHA = "0123456789abcdef0123456789abcdef01234567"


class KernelIntegrationContractTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.cwd = self.root / "workspace"
        self.cwd.mkdir()
        self.spec = ProcessSpec(
            argv=("/bin/echo", "vertical-slice"),
            cwd=str(self.cwd),
            timeout_seconds=2.0,
            priority=100,
            labels={"slice": "kernel-integration-01"},
        )
        self.request = make_request(self.spec, source_sha=SOURCE_SHA)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_unified_contract_round_trip_and_canonical_sha(self):
        self.assertEqual(self.request["schema"], INTEGRATION_SCHEMA)
        self.assertEqual(validate_request(self.request).as_dict(), self.spec.as_dict())
        reordered = {"process": self.request["process"], "request_sha": self.request["request_sha"],
                     "source_sha": SOURCE_SHA, "schema": INTEGRATION_SCHEMA}
        self.assertEqual(validate_request(reordered).as_dict(), self.spec.as_dict())

    def test_l1_and_l2_shadow_paths_have_same_sha_and_observation(self):
        table = ProcessTable(self.root / "l1.db")
        try:
            l1 = shadow_submit(self.request, lambda spec: table.add(spec))
        finally:
            table.close()

        service_root = self.root / "l2"
        service = KernelService(service_root)
        try:
            l2 = shadow_submit(self.request, service.submit)
        finally:
            service.close()

        self.assertEqual(l1["source_sha"], l2["source_sha"])
        self.assertEqual(l1["request_sha"], l2["request_sha"])
        self.assertEqual(l1["state"], "queued")
        self.assertEqual(l2["state"], "queued")
        self.assertEqual(l1["process"], l2["process"])
        validate_observation(l1, self.request)
        validate_observation(l2, self.request)

    def test_fault_injection_is_fail_closed_without_callback(self):
        calls = []

        def must_not_run(spec):
            calls.append(spec)
            raise AssertionError("faulty envelope reached submit callback")

        faults = []
        wrong_schema = copy.deepcopy(self.request)
        wrong_schema["schema"] = "northstar.kernel.integration.v0"
        faults.append(wrong_schema)
        wrong_hash = copy.deepcopy(self.request)
        wrong_hash["request_sha"] = "sha256:" + "0" * 64
        faults.append(wrong_hash)
        unknown_field = copy.deepcopy(self.request)
        unknown_field["business_decision"] = "deny"
        faults.append(unknown_field)

        for faulty in faults:
            with self.subTest(fault=faulty):
                with self.assertRaises(IntegrationContractError):
                    shadow_submit(faulty, must_not_run)
        self.assertEqual(calls, [])

    def test_observation_state_and_identity_faults_are_rejected(self):
        table = ProcessTable(self.root / "obs.db")
        try:
            observation = shadow_submit(self.request, lambda spec: table.add(spec))
        finally:
            table.close()
        for field, value in (("state", "business-approved"), ("request_sha", "sha256:" + "1" * 64),
                             ("source_sha", "f" * 40)):
            faulty = copy.deepcopy(observation)
            faulty[field] = value
            with self.subTest(field=field):
                with self.assertRaises(IntegrationContractError):
                    validate_observation(faulty, self.request)

    def test_shim_only_adapts_record_fields(self):
        table = ProcessTable(self.root / "shim.db")
        try:
            seen = []

            def submit(spec):
                seen.append(spec.as_dict())
                return table.add(spec)

            observation = shadow_submit(self.request, submit)
        finally:
            table.close()
        self.assertEqual(seen, [self.spec.as_dict()])
        self.assertEqual(set(observation), {"schema", "source_sha", "request_sha", "state", "process"})
        self.assertNotIn("policy", observation)
        self.assertNotIn("decision", observation)


if __name__ == "__main__":
    unittest.main()
