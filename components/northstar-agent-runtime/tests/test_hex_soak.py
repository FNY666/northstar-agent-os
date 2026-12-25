import json
import socket
import statistics
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
KERNEL_ROOT = COMPONENT_ROOT.parent / "northstar-kernel"
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(KERNEL_ROOT))

from egress_client import EgressClient  # noqa: E402
from hex_integration import HexAlertStore  # noqa: E402
from sidecar_client import SidecarClient  # noqa: E402

REQUESTS_PER_PATH = 500
MISMATCH_EVERY = 37


class PersistentUnixResponder:
    def __init__(self, path, response, count):
        self.path = str(path)
        self.response = response
        self.count = count
        self.error = None
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(16)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(timeout=10)
        self.listener.close()
        try:
            Path(self.path).unlink()
        except FileNotFoundError:
            pass
        if self.error:
            raise self.error
        if self.thread.is_alive():
            raise AssertionError("Unix responder did not consume the expected request count")

    def _serve(self):
        try:
            for _ in range(self.count):
                connection, _ = self.listener.accept()
                with connection:
                    raw = b""
                    while not raw.endswith(b"\n"):
                        chunk = connection.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                    request = json.loads(raw.decode("utf-8"))
                    connection.sendall((json.dumps(self.response(request)) + "\n").encode("utf-8"))
        except BaseException as error:
            self.error = error


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int((len(ordered) - 1) * fraction))]


def sidecar_response(request):
    return {"request_id": request["request_id"], "status": "ok", "text": "soak-primary"}


def egress_response(request):
    return {
        "request_id": request["request_id"],
        "status": "ok",
        "http_status": 200,
        "headers": {"content-type": "text/plain"},
        "body_b64": "c29hay1wcmltYXJ5",
        "truncated": False,
        "errors": [],
        "lease_id": "soak-lease",
    }


class HexShadowSoakTests(unittest.TestCase):
    def test_real_paths_shadow_soak_and_negative_control(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sidecar_socket = root / "sidecar.sock"
            egress_socket = root / "egress.sock"
            sidecar_client = SidecarClient(str(sidecar_socket), timeout_ms=1_000)
            egress_client = EgressClient("/var/run/northstar-egress/egress.sock", timeout_ms=1_000)
            egress_client.socket_path = str(egress_socket)
            sidecar_store = HexAlertStore(root / "sidecar-alerts.jsonl")
            egress_store = HexAlertStore(root / "egress-alerts.jsonl")

            sidecar_primary = []
            with PersistentUnixResponder(sidecar_socket, sidecar_response, REQUESTS_PER_PATH):
                for index in range(REQUESTS_PER_PATH):
                    started = time.perf_counter()
                    sidecar_client.execute(
                        "soak task",
                        request_id=f"sidecar-primary-{index}",
                    )
                    sidecar_primary.append(time.perf_counter() - started)

            egress_primary = []
            with PersistentUnixResponder(egress_socket, egress_response, REQUESTS_PER_PATH):
                for index in range(REQUESTS_PER_PATH):
                    started = time.perf_counter()
                    egress_client.request(
                        agent_id="soak-agent", run_id="soak-run", host="example.test",
                        port=443, method="GET", path="/soak", call_id=f"primary-{index}",
                    )
                    egress_primary.append(time.perf_counter() - started)

            sidecar_shadow = []
            sidecar_mismatches = []
            sidecar_alert_latency_ms = []
            with PersistentUnixResponder(sidecar_socket, sidecar_response, REQUESTS_PER_PATH):
                for index in range(REQUESTS_PER_PATH):
                    def shadow(envelope, index=index):
                        result = {
                            "request_id": envelope["request_id"],
                            "status": "ok",
                            "text": "soak-primary" if index % MISMATCH_EVERY else "injected-mismatch",
                            "error": "",
                            "errors": [],
                            "truncated": False,
                            "wire_mode": "unchecked",
                        }
                        return result

                    started = time.perf_counter()
                    result = sidecar_client.execute_hex(
                        "soak task", request_id=f"sidecar-dual-{index}",
                        shadow=shadow, alert_store=sidecar_store,
                        mismatch_log=sidecar_mismatches,
                    )
                    elapsed = time.perf_counter() - started
                    self.assertEqual(result.text, "soak-primary")
                    sidecar_shadow.append(elapsed)
                    if len(sidecar_mismatches) > len(sidecar_alert_latency_ms):
                        sidecar_alert_latency_ms.append(elapsed * 1000.0)

            egress_shadow = []
            egress_mismatches = []
            egress_alert_latency_ms = []
            with PersistentUnixResponder(egress_socket, egress_response, REQUESTS_PER_PATH):
                for index in range(REQUESTS_PER_PATH):
                    def shadow(envelope, index=index):
                        return {
                            "request_id": envelope["request_id"],
                            "status": "ok",
                            "http_status": 201 if index % MISMATCH_EVERY == 0 else 200,
                            "headers": {"content-type": "text/plain"},
                            "body_b64": "c29hay1wcmltYXJ5",
                            "truncated": False,
                            "deny_code": "",
                            "reason": "",
                            "errors": [],
                        }

                    started = time.perf_counter()
                    result = egress_client.request_hex(
                        shadow=shadow, alert_store=egress_store,
                        mismatch_log=egress_mismatches, request_id=f"egress-dual-{index}",
                        agent_id="soak-agent", run_id="soak-run", host="example.test",
                        port=443, method="GET", path="/soak", call_id=f"dual-{index}",
                    )
                    elapsed = time.perf_counter() - started
                    self.assertEqual(result.http_status, 200)
                    egress_shadow.append(elapsed)
                    if len(egress_mismatches) > len(egress_alert_latency_ms):
                        egress_alert_latency_ms.append(elapsed * 1000.0)

            sidecar_overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(sidecar_primary, sidecar_shadow)]
            egress_overhead = [100.0 * (dual - primary) / primary for primary, dual in zip(egress_primary, egress_shadow)]
            sidecar_alerts = sidecar_store.readout()["alert_count"]
            egress_alerts = egress_store.readout()["alert_count"]
            expected_mismatches = (REQUESTS_PER_PATH - 1) // MISMATCH_EVERY + 1
            self.assertEqual(len(sidecar_mismatches), expected_mismatches)
            self.assertEqual(len(egress_mismatches), expected_mismatches)
            self.assertEqual(sidecar_alerts, expected_mismatches)
            self.assertEqual(egress_alerts, expected_mismatches)

            metrics = {
                "requests_per_path": REQUESTS_PER_PATH,
                "paths": ["SidecarClient.execute_hex", "EgressClient.request_hex"],
                "total_requests": REQUESTS_PER_PATH * 2,
                "total_mismatches": len(sidecar_mismatches) + len(egress_mismatches),
                "total_alerts": sidecar_alerts + egress_alerts,
                "mismatch_rate": (len(sidecar_mismatches) + len(egress_mismatches)) / (REQUESTS_PER_PATH * 2),
                "injected_mismatch_every": MISMATCH_EVERY,
                "sidecar": {
                    "requests": REQUESTS_PER_PATH,
                    "mismatches": len(sidecar_mismatches),
                    "alerts": sidecar_alerts,
                    "alert_latency_ms_p50": percentile(sidecar_alert_latency_ms, 0.50),
                    "alert_latency_ms_p95": percentile(sidecar_alert_latency_ms, 0.95),
                    "overhead_percent_p50": percentile(sidecar_overhead, 0.50),
                    "overhead_percent_p95": percentile(sidecar_overhead, 0.95),
                },
                "egress": {
                    "requests": REQUESTS_PER_PATH,
                    "mismatches": len(egress_mismatches),
                    "alerts": egress_alerts,
                    "alert_latency_ms_p50": percentile(egress_alert_latency_ms, 0.50),
                    "alert_latency_ms_p95": percentile(egress_alert_latency_ms, 0.95),
                    "overhead_percent_p50": percentile(egress_overhead, 0.50),
                    "overhead_percent_p95": percentile(egress_overhead, 0.95),
                },
                "negative_control": {
                    "injected": True,
                    "caught": len(sidecar_mismatches) == expected_mismatches and len(egress_mismatches) == expected_mismatches,
                    "primary_preserved": True,
                },
            }
            print("HEX_SOAK_METRICS " + json.dumps(metrics, sort_keys=True))
            self.assertTrue(metrics["negative_control"]["caught"])


if __name__ == "__main__":
    unittest.main()
