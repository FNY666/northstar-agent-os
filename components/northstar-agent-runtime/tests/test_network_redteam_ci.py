import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "run-network-redteam-ci.py"
SPEC = importlib.util.spec_from_file_location("network_redteam_ci", SCRIPT)
CI = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = CI
SPEC.loader.exec_module(CI)


class NetworkRedteamCIGateTests(unittest.TestCase):
    def test_pass_matrix_is_preserved(self):
        module = types.SimpleNamespace(
            suite=lambda: [types.SimpleNamespace(status="pass")],
        )
        rows = CI.evaluate_matrix(module, (("suite", "fixture"),))
        self.assertEqual(rows[0]["status"], "pass")

    def test_failure_oracle_and_unknown_status_fail_closed(self):
        module = types.SimpleNamespace(
            failed=lambda: [types.SimpleNamespace(status="fail")],
            unknown=lambda: [types.SimpleNamespace(status="maybe")],
            raises=lambda: (_ for _ in ()).throw(ValueError("bad oracle")),
        )
        rows = CI.evaluate_matrix(module, (("failed", "failed"), ("unknown", "unknown"), ("raises", "raises")))
        self.assertTrue(all(row["status"] == "fail" for row in rows))
        self.assertEqual(rows[1]["unknown"], ["maybe"])
        self.assertEqual(rows[2]["reason"], "suite_exception")

    def test_missing_suite_is_not_a_pass(self):
        rows = CI.evaluate_matrix(types.SimpleNamespace(), (("missing", "missing"),))
        self.assertEqual(rows, [{"name": "missing", "status": "fail", "reason": "missing_matrix_function"}])

    def test_sensitive_material_and_dangerous_import_are_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.py"
            simulated_key = "AKIA" + "1234567890ABCDEF"
            path.write_text(f"import socket\nTOKEN = {simulated_key!r}\n", encoding="utf-8")
            findings = CI.scan_source(path)
        codes = {finding.code for finding in findings}
        self.assertIn("forbidden_import", codes)
        self.assertIn("secret_pattern", codes)


if __name__ == "__main__":
    unittest.main()
