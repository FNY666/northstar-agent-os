import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
KERNEL_ROOT = COMPONENT_ROOT.parent / "northstar-kernel"
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(KERNEL_ROOT))

from egress_client import EgressClient  # noqa: E402
from hex_integration import HexAlertStore  # noqa: E402
from sidecar_client import SidecarClient  # noqa: E402


class UnixResponder:
    def __init__(self, path, response):
        self.path = str(path)
        self.response = response
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.error = None

    def __enter__(self):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(1)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(timeout=2)
        self.listener.close()
        if self.error:
            raise self.error

    def _serve(self):
        try:
            connection, _ = self.listener.accept()
            with connection:
                raw = b""
                while not raw.endswith(b"\n"):
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    raw += chunk
                request = json.loads(raw.decode("utf-8"))
                payload = self.response(request)
                connection.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        except BaseException as error:  # surfaced by __exit__
            self.error = error


class HexInvocationPathTests(unittest.TestCase):
    def test_status_reader_rejects_incomplete_inner_readout(self):
        with tempfile.TemporaryDirectory() as directory:
            alert_path = Path(directory) / "alerts.jsonl"
            status_path = Path(directory) / "hex-status.json"
            store = HexAlertStore(alert_path, status_path=status_path)
            status = json.loads(status_path.read_text(encoding="utf-8"))

            del status["status"]["alerts"]
            status_path.write_text(json.dumps(status), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "readout is incomplete"):
                HexAlertStore.read_status(status_path)

            status["status"] = {"schema_version": "wrong.schema"}
            status_path.write_text(json.dumps(status), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "readout schema is invalid"):
                HexAlertStore.read_status(status_path)

    def test_egress_status_publication_failure_preserves_primary_and_alert(self):
        class FailingStatusStore(HexAlertStore):
            def write_status(self, *args, **kwargs):
                raise OSError("injected supervision publication failure")

        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "egress.sock"
            alert_path = Path(directory) / "alerts.jsonl"
            status_path = Path(directory) / "hex-status.json"
            store = FailingStatusStore(alert_path, status_path=status_path)

            def response(request):
                return {
                    "request_id": request["request_id"],
                    "status": "ok",
                    "http_status": 200,
                    "headers": {"content-type": "text/plain"},
                    "body_b64": "aGVsbG8=",
                    "truncated": False,
                    "errors": [],
                    "lease_id": "lease-1",
                }

            client = EgressClient("/var/run/northstar-egress/egress.sock", timeout_ms=1_000)
            client.socket_path = str(socket_path)
            mismatch_log = []

            def divergent_shadow(envelope):
                return {
                    "request_id": envelope["request_id"],
                    "status": "ok",
                    "http_status": 201,
                    "headers": {"content-type": "text/plain"},
                    "body_b64": "aGVsbG8=",
                    "truncated": False,
                    "deny_code": "",
                    "reason": "",
                    "errors": [],
                }

            with UnixResponder(socket_path, response):
                result = client.request_hex(
                    shadow=divergent_shadow, alert_store=store,
                    mismatch_log=mismatch_log, request_id="egress-hex-failing-status",
                    agent_id="agent-1", run_id="run-1", host="example.test",
                    port=443, method="GET", path="/task", call_id="call-1",
                )

            self.assertEqual(result.status, "ok")
            self.assertEqual(result.http_status, 200)
            self.assertEqual(len(mismatch_log), 1)
            self.assertEqual(len(alert_path.read_text(encoding="utf-8").splitlines()), 1)
            self.assertFalse(status_path.exists())

    def test_sidecar_real_socket_clean_run_has_no_alert(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "sidecar.sock"
            alert_path = Path(directory) / "alerts.jsonl"
            status_path = Path(directory) / "hex-status.json"
            store = HexAlertStore(alert_path, status_path=status_path)

            def response(request):
                return {
                    "request_id": request["request_id"],
                    "status": "ok",
                    "text": "sidecar-primary",
                }

            client = SidecarClient(str(socket_path), timeout_ms=1_000)
            shadow = lambda envelope: {
                "request_id": envelope["request_id"],
                "status": "ok",
                "text": "sidecar-primary",
                "error": "",
                "errors": [],
                "truncated": False,
                "wire_mode": "unchecked",
            }
            with UnixResponder(socket_path, response):
                result = client.execute_hex(
                    "real sidecar task", request_id="sidecar-hex-001",
                    shadow=shadow, alert_store=store,
                )

            self.assertEqual(result.text, "sidecar-primary")
            self.assertEqual(store.readout()["alert_count"], 0)
            self.assertFalse(alert_path.exists())
            status = HexAlertStore.read_status(status_path)
            self.assertEqual(status["schema_version"], "northstar.kernel.hex.supervision.v1")
            self.assertEqual(status["status"]["alert_count"], 0)
            self.assertEqual(status["status"]["per_path"], {})
            self.assertEqual(status["freshness"]["state"], "fresh")

    def test_egress_real_socket_mismatch_becomes_alert_and_readout(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "egress.sock"
            alert_path = Path(directory) / "alerts.jsonl"
            status_path = Path(directory) / "hex-status.json"
            store = HexAlertStore(alert_path, status_path=status_path)

            def response(request):
                return {
                    "request_id": request["request_id"],
                    "status": "ok",
                    "http_status": 200,
                    "headers": {"content-type": "text/plain"},
                    "body_b64": "aGVsbG8=",
                    "truncated": False,
                    "errors": [],
                    "lease_id": "lease-1",
                }

            client = EgressClient("/var/run/northstar-egress/egress.sock", timeout_ms=1_000)
            client.socket_path = str(socket_path)
            mismatch_log = []

            def divergent_shadow(envelope):
                return {
                    "request_id": envelope["request_id"],
                    "status": "ok",
                    "http_status": 201,
                    "headers": {"content-type": "text/plain"},
                    "body_b64": "aGVsbG8=",
                    "truncated": False,
                    "deny_code": "",
                    "reason": "",
                    "errors": [],
                }

            with UnixResponder(socket_path, response):
                result = client.request_hex(
                    shadow=divergent_shadow, alert_store=store,
                    mismatch_log=mismatch_log, request_id="egress-hex-001",
                    agent_id="agent-1", run_id="run-1", host="example.test",
                    port=443, method="GET", path="/task", call_id="call-1",
                )

            self.assertEqual(result.status, "ok")
            self.assertEqual(result.http_status, 200)
            self.assertEqual(len(mismatch_log), 1)
            readout = store.readout(now=1_001)
            self.assertEqual(readout["alert_count"], 1)
            self.assertEqual(readout["alerts"][0]["path"], "EgressClient.request_hex")
            self.assertEqual(readout["alerts"][0]["kind"], "response_mismatch")
            self.assertEqual(readout["alerts"][0]["request_id"], "egress-hex-001")
            alert_id = readout["latest_alert"]["alert_id"]
            self.assertEqual(readout["latest_alert"]["status"], "open")
            self.assertEqual(readout["per_path"]["EgressClient.request_hex"]["open"], 1)
            self.assertEqual(readout["freshness"]["state"], "fresh")
            live_status = HexAlertStore.read_status(status_path)
            self.assertEqual(live_status["status"]["latest_alert"]["status"], "open")
            self.assertEqual(live_status["status"]["per_path"]["EgressClient.request_hex"]["open"], 1)
            store.write_status(status_path, generated_at=100, max_age_seconds=300)
            status = HexAlertStore.read_status(status_path, now=401)
            self.assertEqual(status["status"]["latest_alert"]["status"], "open")
            self.assertEqual(status["status"]["per_path"]["EgressClient.request_hex"]["open"], 1)
            self.assertEqual(status["freshness"]["state"], "stale")

            acknowledged = store.acknowledge(
                alert_id, operator_id="operator-1", note="reviewed", occurred_at=1_002
            )
            self.assertEqual(acknowledged["status"], "acknowledged")
            self.assertEqual(store.readout(now=1_003)["latest_alert"]["status"], "acknowledged")
            resolved = store.resolve(
                alert_id, operator_id="operator-1", note="shadow corrected", occurred_at=1_004
            )
            self.assertEqual(resolved["status"], "resolved")
            live_status = HexAlertStore.read_status(status_path)
            self.assertEqual(live_status["status"]["latest_alert"]["status"], "resolved")
            final_readout = store.readout(now=1_005)
            self.assertEqual(final_readout["latest_alert"]["status"], "resolved")
            self.assertEqual(final_readout["per_path"]["EgressClient.request_hex"]["resolved"], 1)
            self.assertEqual(final_readout["per_path"]["EgressClient.request_hex"]["total"], 1)
            records = alert_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(records), 3)
            self.assertEqual(json.loads(records[1])["action"], "acknowledge")
            self.assertEqual(json.loads(records[2])["action"], "resolve")

    def test_sidecar_probe_hex_is_a_third_real_path(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = Path(directory) / "sidecar.sock"
            alert_path = Path(directory) / "alerts.jsonl"
            store = HexAlertStore(alert_path)

            def response(request):
                return {
                    "request_id": request["request_id"],
                    "status": "ok",
                    "text": "probe-primary",
                }

            def divergent_shadow(envelope):
                return {
                    "request_id": envelope["request_id"],
                    "status": "ok",
                    "text": "probe-shadow-different",
                    "error": "",
                    "errors": [],
                    "truncated": False,
                    "wire_mode": "unchecked",
                }

            client = SidecarClient(str(socket_path), timeout_ms=1_000)
            mismatch_log = []
            with UnixResponder(socket_path, response):
                result = client.probe_hex(
                    shadow=divergent_shadow,
                    alert_store=store,
                    request_id="probe-hex-001",
                    mismatch_log=mismatch_log,
                )

            self.assertEqual(result.text, "probe-primary")
            self.assertEqual(len(mismatch_log), 1)
            readout = store.readout()
            self.assertEqual(readout["alert_count"], 1)
            self.assertEqual(readout["latest_alert"]["path"], "SidecarClient.probe_hex")


if __name__ == "__main__":
    unittest.main()
