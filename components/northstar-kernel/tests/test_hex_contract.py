import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from northstar_kernel.hex_contract import (  # noqa: E402
    CONTRACT_NAME,
    CONTRACT_VERSION,
    ERROR_CODES,
    HexContractError,
    inject_fault,
    make_request,
    make_response,
    shadow_dual_run,
    validate_response,
)


class HexContractTests(unittest.TestCase):
    def setUp(self):
        self.request = make_request("req-1", "query_contract", {"caller_task": 1})

    def test_request_response_schema_and_version_are_correlated(self):
        self.assertEqual(CONTRACT_NAME, "northstar.kernel.hex.v1")
        self.assertEqual(CONTRACT_VERSION, 1)
        response = make_response(self.request, result={"status": "ok"})
        self.assertEqual(validate_response(response, self.request), response)
        self.assertEqual(response["version"], CONTRACT_VERSION)
        self.assertEqual(response["request_id"], "req-1")

    def test_error_taxonomy_is_stable_and_fail_closed(self):
        expected = {
            "invalid_request", "version_mismatch", "invalid_caller", "permission_denied",
            "not_found", "invalid_state", "root_protected", "capacity_exceeded",
            "identifier_exhausted", "queue_full", "invalid_capability", "budget_exceeded",
            "killed", "timed_out", "corrupt_response",
        }
        self.assertEqual(ERROR_CODES, frozenset(expected))
        response = make_response(self.request, error="permission_denied")
        self.assertFalse(response["ok"])
        self.assertEqual(response["result"], None)
        self.assertEqual(validate_response(response, self.request), response)

    def test_primary_result_survives_shadow_mismatch_and_is_logged(self):
        primary = make_response(self.request, result={"source": "primary"})
        shadow = make_response(self.request, error="permission_denied")
        log = []
        result = shadow_dual_run(
            self.request,
            lambda request: primary,
            lambda request: shadow,
            mismatch_log=log,
        )
        self.assertEqual(result, primary)
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["kind"], "response_mismatch")
        self.assertEqual(log[0]["primary"], primary)

    def test_kill_fault_is_shadow_only(self):
        primary = make_response(self.request, result={"ok": True})
        log = []
        result = shadow_dual_run(
            self.request,
            lambda request: primary,
            lambda request: inject_fault(primary, "kill"),
            mismatch_log=log,
        )
        self.assertEqual(result, primary)
        self.assertEqual(log[0]["kind"], "killed")

    def test_timeout_fault_is_shadow_only(self):
        primary = make_response(self.request, result={"ok": True})
        log = []
        result = shadow_dual_run(
            self.request,
            lambda request: primary,
            lambda request: inject_fault(primary, "timeout"),
            mismatch_log=log,
        )
        self.assertEqual(result, primary)
        self.assertEqual(log[0]["kind"], "timed_out")

    def test_corrupt_response_is_shadow_only_and_logged(self):
        primary = make_response(self.request, result={"ok": True})
        log = []
        result = shadow_dual_run(
            self.request,
            lambda request: primary,
            lambda request: inject_fault(primary, "corrupt_response"),
            mismatch_log=log,
        )
        self.assertEqual(result, primary)
        self.assertEqual(log[0]["kind"], "corrupt_response")

    def test_unknown_or_wrong_version_response_is_rejected(self):
        response = make_response(self.request, result={"ok": True})
        response["version"] = CONTRACT_VERSION + 1
        with self.assertRaises(HexContractError):
            validate_response(response, self.request)


if __name__ == "__main__":
    unittest.main()
