import json
import shutil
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

from egress_client import EgressClient  # noqa: E402
from hex_integration import HexAlertStore  # noqa: E402
from sidecar_client import SidecarClient  # noqa: E402
from tests.test_hex_soak import PersistentUnixResponder, egress_response, percentile, sidecar_response  # noqa: E402

REQUESTS = 300
MISMATCH_EVERY = 17


class RustHexShadowTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cargo"), "cargo not available in this CI job")
    def test_subprocess_optimization_and_egress_real_path(self):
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
            root = Path(directory)
            socket_path = root / "sidecar.sock"
            client = SidecarClient(str(socket_path), timeout_ms=1_000)
            primary_times = []
            with PersistentUnixResponder(socket_path, sidecar_response, REQUESTS):
                for index in range(REQUESTS):
                    started = time.perf_counter()
                    result = client.execute("rust ffi probe", request_id=f"primary-{index}")
                    primary_times.append(time.perf_counter() - started)
                    self.assertEqual(result.text, "soak-primary")

            def run_mode(mode, store_path):
                store = HexAlertStore(store_path)
                helper_args = [str(binary), "--mismatch-every", str(MISMATCH_EVERY)]
                if mode == "compact":
                    helper_args.append("--compact")
                helper = subprocess.Popen(
                    helper_args,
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
                        if mode == "compact":
                            request_id, text = response.rstrip("\n").split("\t", 1)
                            return {
                                "request_id": request_id,
                                "status": "ok",
                                "text": text,
                                "error": "",
                                "errors": [],
                                "truncated": False,
                                "wire_mode": "unchecked",
                            }
                        return json.loads(response)

                    with PersistentUnixResponder(socket_path, sidecar_response, REQUESTS):
                        for index in range(REQUESTS):
                            started = time.perf_counter()
                            result = client.execute_hex(
                                "rust ffi probe",
                                request_id=f"{mode}-{index}",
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
                return store, dual_times, mismatches

            json_store, json_times, json_mismatches = run_mode("json", root / "json-alerts.jsonl")
            compact_store, compact_times, compact_mismatches = run_mode("compact", root / "compact-alerts.jsonl")

            egress_socket = root / "egress.sock"
            egress_client = EgressClient("/var/run/northstar-egress/egress.sock", timeout_ms=1_000)
            egress_client.socket_path = str(egress_socket)
            egress_primary = []
            with PersistentUnixResponder(egress_socket, egress_response, REQUESTS):
                for index in range(REQUESTS):
                    started = time.perf_counter()
                    result = egress_client.request(
                        agent_id="rust-shadow-agent", run_id="rust-shadow-run", host="example.test",
                        port=443, method="GET", path="/rust-shadow", call_id=f"primary-{index}",
                    )
                    egress_primary.append(time.perf_counter() - started)
                    self.assertEqual(result.http_status, 200)

            egress_store = HexAlertStore(root / "egress-alerts.jsonl")
            egress_helper = subprocess.Popen(
                [str(binary), "--egress", "--mismatch-every", str(MISMATCH_EVERY)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
            )
            egress_dual = []
            egress_mismatches = []
            try:
                def egress_shadow(envelope):
                    egress_helper.stdin.write(json.dumps(envelope, separators=(",", ":")) + "\n")
                    egress_helper.stdin.flush()
                    response = egress_helper.stdout.readline()
                    self.assertTrue(response, "Rust Egress shadow exited before returning a response")
                    return json.loads(response)

                with PersistentUnixResponder(egress_socket, egress_response, REQUESTS):
                    for index in range(REQUESTS):
                        started = time.perf_counter()
                        result = egress_client.request_hex(
                            shadow=egress_shadow, alert_store=egress_store,
                            mismatch_log=egress_mismatches, request_id=f"egress-{index}",
                            agent_id="rust-shadow-agent", run_id="rust-shadow-run", host="example.test",
                            port=443, method="GET", path="/rust-shadow", call_id=f"dual-{index}",
                        )
                        egress_dual.append(time.perf_counter() - started)
                        self.assertEqual(result.http_status, 200)
            finally:
                egress_helper.terminate()
                egress_helper.wait(timeout=5)
                if egress_helper.stdin:
                    egress_helper.stdin.close()
                if egress_helper.stdout:
                    egress_helper.stdout.close()

            expected = (REQUESTS - 1) // MISMATCH_EVERY + 1
            self.assertEqual(len(json_mismatches), expected)
            self.assertEqual(len(compact_mismatches), expected)
            self.assertEqual(json_store.readout()["alert_count"], expected)
            self.assertEqual(compact_store.readout()["alert_count"], expected)
            self.assertTrue(all(alert["path"] == "SidecarClient.execute_hex" for alert in compact_store.readout()["alerts"]))
            self.assertEqual(len(egress_mismatches), expected)
            self.assertEqual(egress_store.readout()["alert_count"], expected)

            json_overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(primary_times, json_times)]
            compact_overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(primary_times, compact_times)]
            egress_overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(egress_primary, egress_dual)]
            metrics = {
                "binding": "safe subprocess protocol",
                "rust_contract": "northstar-kernel-core::hex_contract::HexRequest/HexResponse",
                "real_path": "SidecarClient.execute_hex",
                "requests_per_mode": REQUESTS,
                "mismatches_per_mode": expected,
                "alerts_per_mode": expected,
                "mismatch_rate": expected / REQUESTS,
                "before_json": {
                    "overhead_percent_p50": percentile(json_overhead, 0.50),
                    "overhead_percent_p95": percentile(json_overhead, 0.95),
                },
                "after_compact": {
                    "overhead_percent_p50": percentile(compact_overhead, 0.50),
                    "overhead_percent_p95": percentile(compact_overhead, 0.95),
                },
                "egress_rust_shadow": {
                    "requests": REQUESTS,
                    "mismatches": len(egress_mismatches),
                    "alerts": egress_store.readout()["alert_count"],
                    "overhead_percent_p50": percentile(egress_overhead, 0.50),
                    "overhead_percent_p95": percentile(egress_overhead, 0.95),
                },
                "negative_control": {
                    "injected": True,
                    "json_caught": len(json_mismatches) == expected,
                    "compact_caught": len(compact_mismatches) == expected,
                    "egress_caught": len(egress_mismatches) == expected,
                    "primary_preserved": True,
                },
            }
            print("RUST_HEX_SHADOW_OPTIMIZATION " + json.dumps(metrics, sort_keys=True))
            self.assertTrue(metrics["negative_control"]["compact_caught"])


if __name__ == "__main__":
    unittest.main()
