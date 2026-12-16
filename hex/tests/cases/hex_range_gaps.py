"""HEX -- RANGE GAPS 1-3 teeth (slices 22-24)."""
import os
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import attachment_pipeline as ap  # noqa: E402
import request_replay as rr       # noqa: E402
import terminal_evidence as te    # noqa: E402


def attachment_teeth():
    with tempfile.TemporaryDirectory() as tmp:
        zpath = os.path.join(tmp, "challenge.zip")
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("app.py", "@app.get('/flag')\ndef f(): pass\n"
                                  "password = 'hunter2'\n")
        out = ap.process(zpath, os.path.join(tmp, "out"))
        ok = out["extracted"] == ["app.py"]
        ok = ok and out["audit"]["routes"][0]["route"] == "/flag"
        ok = ok and len(out["audit"]["secret_hits"]) == 1
        ok = ok and "hunter2" not in str(out["audit"]["secret_hits"])
        # zip-slip refused
        evil = os.path.join(tmp, "evil.zip")
        with zipfile.ZipFile(evil, "w") as zf:
            zf.writestr("../escape.py", "x")
        try:
            ap.safe_extract(evil, os.path.join(tmp, "out2"))
            ok = False
        except ValueError:
            pass
    return ok, "routes=%d" % len(out["audit"]["routes"])


def terminal_teeth():
    bundle = te.capture([sys.executable, "-c", "print('hello-flag')"])
    ok = bundle["exit_code"] == 0 and "hello-flag" in bundle["stdout"]
    ok = ok and te.verify(bundle)
    empty = te.capture([sys.executable, "-c", "pass"])
    ok = ok and empty["observed_empty"] is True
    tampered = dict(bundle, stdout="forged")
    ok = ok and not te.verify(tampered)
    return ok, "sha=%s" % bundle["sha256"][:8]


def replay_teeth():
    state = {"token": "tok-1"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = ('<form><input name="csrf_token" value="%s"></form>'
                    % state["token"]).encode()
            self.send_response(200)
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(length).decode()
            good = ("csrf_token=%s" % state["token"]) in data and \
                "session=abc" in (self.headers.get("Cookie") or "")
            state["token"] = "tok-2"  # rotate after use
            body = b"ok" if good else b"bad"
            self.send_response(200 if good else 403)
            self.send_header("X-CSRF-Token", state["token"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % server.server_address[1]
        session = rr.ReplaySession()
        session.replay("GET", base + "/form")
        ok = session.csrf_token == "tok-1"
        out = session.replay("POST", base + "/submit",
                             body={"user": "admin"})
        ok = ok and out["status"] == 200 and out["body"] == "ok"
        ok = ok and session.csrf_token == "tok-2"  # rotation absorbed
    finally:
        server.shutdown()
    return ok, "csrf rotated to %s" % session.csrf_token


def register(item):
    item("hex.attachment.pipeline.teeth", "HEX attachment pipeline",
         "zip receive, zip-slip refused, static audit routes and "
         "redacted secret hits", attachment_teeth)
    item("hex.terminal.evidence.teeth", "HEX terminal evidence",
         "argv capture as hashed text bundle, empty output observed "
         "not success, tamper fails", terminal_teeth)
    item("hex.request.replay.teeth", "HEX request replay",
         "cookie jar, CSRF auto-inject and rotation absorbed across "
         "replays", replay_teeth)
