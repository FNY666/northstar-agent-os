"""HEX -- PIPELINE + WORKER POOL + MITM teeth (slices 9-11)."""
import hashlib
import http.client
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import mitm_proxy as mp    # noqa: E402
import pipeline as pipe    # noqa: E402
import worker_pool as wp   # noqa: E402


def pipeline_teeth():
    ev = hashlib.sha256(b"raw").hexdigest()
    case = {
        "task_id": "t1",
        "graph": {
            "assets": [{"ref": "root", "kind": "root_domain",
                        "value": "example.com"},
                       {"ref": "ep", "kind": "endpoint", "value": "/login",
                        "parent": "root"}],
            "exploration": [
                {"id": "g1", "kind": "goal", "state": "done",
                 "settled_rounds": 9},
                {"id": "f1", "kind": "fact", "state": "done",
                 "settled_rounds": 9},
                {"id": "find1", "kind": "finding", "state": "done",
                 "settled_rounds": 9, "evidence": "a" * 64}],
            "edges": [{"from": "g1", "rel": "spawns", "to": "f1"},
                      {"from": "f1", "rel": "proves", "to": "find1"}],
            "anchors": [{"node": "f1", "asset": "ep"},
                        {"node": "find1", "asset": "ep"}]},
        "allowlist": ["curl"], "scope": ["endpoint:/login"],
        "steps": [
            {"id": "s1", "title": "probe", "argv": ["curl", "/login"],
             "target": "endpoint:/login", "produces": ["banner"],
             "output": "nginx",
             "flow": {"method": "GET", "url": "http://example.com/login",
                      "status": 200,
                      "req_headers": {"Authorization": "Bearer secret1"},
                      "resp_body": "login page"}},
            {"id": "s2", "title": "destroy", "argv": ["rm", "-rf", "/"],
             "target": "endpoint:/login", "requires": ["banner"]}],
        "coverage": [],
        "retests": [{"finding_id": "find1", "finder_id": "alice",
                     "retester_id": "bob", "verdict": "fixed",
                     "evidence_hash": "b" * 64,
                     "new_evidence_hash": ev, "evidence_content": "raw",
                     "negative_control": {"request": "GET /login",
                                          "observed": "200"},
                     "comparable_env": True,
                     "trigger_still_works": False}]}
    # coverage keys are program-computed; discover via frontier default
    out = pipe.run_case(case)
    ok = out["executed"] == ["s1"]
    ok = ok and len(out["blocked"]) == 1
    ok = ok and out["blocked"][0]["step"] == "s2"
    ok = ok and out["graph_ok"] and out["traffic_verify"]
    ok = ok and out["traffic_flows"] == 1 and out["audit_verify"]
    ok = ok and out["retests"][0]["disposition"] == "fixed"
    ok = ok and out["star_map_bytes"] > 500
    return ok, "executed=%s blocked=%d terminal=%s" % (
        out["executed"], len(out["blocked"]), out["terminal"])


def worker_pool_teeth():
    steps = [{"id": "w%d" % i, "argv": ["curl", "/x"],
              "target": "host-a"} for i in range(6)]
    steps.append({"id": "bad", "argv": ["rm", "-rf", "/"],
                  "target": "host-a"})
    out = wp.run_pool(steps, ["curl"], ["host-a"], max_workers=3)
    ok = [r["id"] for r in out["results"]] == ["w%d" % i for i in range(6)]
    ok = ok and len(out["blocked"]) == 1
    ok = ok and out["blocked"][0]["step"] == "bad"
    ok = ok and out["audit_verify"]
    return ok, "done=%d blocked=%d" % (len(out["results"]),
                                       len(out["blocked"]))


def mitm_teeth():
    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"origin-ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    proxy, recorder = mp.serve(0)
    try:
        conn = http.client.HTTPConnection(
            "127.0.0.1", proxy.server_address[1], timeout=10)
        conn.request("GET",
                     "http://127.0.0.1:%d/hello" % origin.server_address[1],
                     headers={"Authorization": "Bearer topsecret"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
    finally:
        proxy.shutdown()
        origin.shutdown()
    ok = resp.status == 200 and body == b"origin-ok"
    ok = ok and len(recorder.flows) == 1
    ok = ok and "topsecret" not in str(recorder.export())
    import traffic_recorder as tr
    ok = ok and tr.TrafficRecorder.verify_export(recorder.export())
    return ok, "status=%d flows=%d" % (resp.status, len(recorder.flows))


def register(item):
    item("hex.pipeline.teeth", "HEX pipeline",
         "eight slices in one run: gate blocks destructive step, "
         "traffic recorded and verified, retest flips disposition, "
         "star map rendered", pipeline_teeth)
    item("hex.worker.pool.teeth", "HEX worker pool",
         "bounded parallel execution, gate-denied step blocked, "
         "deterministic result order", worker_pool_teeth)
    item("hex.mitm.proxy.teeth", "HEX mitm proxy",
         "HTTP forwarded unchanged through proxy, flow recorded with "
         "credentials redacted, export verifies", mitm_teeth)
