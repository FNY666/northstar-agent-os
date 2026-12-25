import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = COMPONENT_ROOT.parent.parent
KERNEL_ROOT = COMPONENT_ROOT.parent / "northstar-kernel"
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(KERNEL_ROOT))
sys.path.insert(0, str(REPO_ROOT))

from hex_integration import HexAlertStore  # noqa: E402
from sidecar_client import SidecarClient  # noqa: E402
from tests.test_hex_soak import PersistentUnixResponder, percentile, sidecar_response  # noqa: E402

REQUESTS = 40
MISMATCH_EVERY = 17


class RustHexShadowTests(unittest.TestCase):
    def test_subprocess_binding_runs_as_real_hex_shadow(self):
        manifest = REPO_ROOT / "tools" / "hex-rust-shadow" / "Cargo.toml"
        build = subprocess.run(
            ["cargo", "build", "--manifest-path", str(manifest)],
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(build.returncode, 0, build.stderr)
        binary = REPO_ROOT / "tools" / "hex-rust-shadow" / "target" / "debug" / "northstar-hex-rust-shadow"
        self.assertTrue(binary.exists())

        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "sidecar.sock"
            alert_path = Path(directory) / "rust-alerts.jsonl"
            client = SidecarClient(str(socket_path), timeout_ms=1_000)
            store = HexAlertStore(alert_path)
            primary_times = []
            with PersistentUnixResponder(socket_path, sidecar_response, REQUESTS):
                for index in range(REQUESTS):
                    started = time.perf_counter()
                    result = client.execute("rust ffi probe", request_id=f"primary-{index}")
                    primary_times.append(time.perf_counter() - started)
                    self.assertEqual(result.text, "soak-primary")

            helper = subprocess.Popen(
                [str(binary), "--mismatch-every", str(MISMATCH_EVERY)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            dual_times = []
            mismatches = []
            try:
                def rust_shadow(envelope):
                    helper.stdin.write(json.dumps(envelope, separators=(",", ":")) + "\n")
                    helper.stdin.flush()
                    response = helper.stdout.readline()
                    self.assertTrue(response, "Rust shadow exited before returning a response")
                    return json.loads(response)

                with PersistentUnixResponder(socket_path, sidecar_response, REQUESTS):
                    for index in range(REQUESTS):
                        started = time.perf_counter()
                        result = client.execute_hex(
                            "rust ffi probe",
                            request_id=f"dual-{index}",
                            shadow=rust_shadow,
                            alert_store=store,
                            mismatch_log=mismatches,
                        )
                        dual_times.append(time.perf_counter() - started)
                        self.assertEqual(result.text, "soak-primary")
            finally:
                helper.terminate()
                helper.wait(timeout=5)
                if helper.stdin:
                    helper.stdin.close()
                if helper.stdout:
                    helper.stdout.close()

            expected = (REQUESTS - 1) // MISMATCH_EVERY + 1
            self.assertEqual(len(mismatches), expected, mismatches[:1])
            self.assertEqual(store.readout()["alert_count"], expected)
            self.assertTrue(all(alert["path"] == "SidecarClient.execute_hex" for alert in store.readout()["alerts"]))
            overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(primary_times, dual_times)]
            metrics = {
                "binding": "safe subprocess protocol",
                "rust_contract": "northstar-kernel-core::hex_contract::HexRequest/HexResponse",
                "real_path": "SidecarClient.execute_hex",
                "requests": REQUESTS,
                "mismatches": len(mismatches),
                "alerts": store.readout()["alert_count"],
                "mismatch_rate": len(mismatches) / REQUESTS,
                "overhead_percent_p50": percentile(overhead, 0.50),
                "overhead_percent_p95": percentile(overhead, 0.95),
                "negative_control": {
                    "injected": True,
                    "caught": len(mismatches) == expected,
                    "primary_preserved": True,
                },
            }
            print("RUST_HEX_SHADOW_METRICS " + json.dumps(metrics, sort_keys=True))
            self.assertTrue(metrics["negative_control"]["caught"])


if __name__ == "__main__":
    unittest.main()
