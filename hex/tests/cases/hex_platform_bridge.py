"""HEX -- PLATFORM BRIDGE + RANGE HELPERS teeth (36-37).

Verified against a local mock platform implementing the same three
interfaces; real CyLab/PortSwigger session wiring remains owed.
"""
import base64
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import platform_bridge as pb  # noqa: E402
import range_helpers as rh    # noqa: E402

FLAG = "flag{bridge_local}"


def bridge_teeth():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, body):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._send("challenge: sqli easy, instance at /item")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            data = parse_qs(self.rfile.read(length).decode())
            if self.path.endswith("/instance"):
                self._send("instance started")
            elif self.path.endswith("/submit"):
                self._send("correct" if data.get("flag") == [FLAG]
                           else "wrong")
            else:
                self._send("ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        bridge = pb.PlatformBridge(
            "http://127.0.0.1:%d" % server.server_address[1],
            cookies={"session": "test"})
        ok = "sqli" in bridge.read_challenge("1")["body"]
        ok = ok and "started" in bridge.start_instance("1")["body"]
        # unconfirmed submit refused
        ok = ok and not bridge.submit_flag("1", FLAG)["submitted"]
        out = bridge.submit_flag("1", FLAG, human_confirmed=True)
        ok = ok and out["submitted"] and out["body"] == "correct"
    finally:
        server.shutdown()
    return ok, "three interfaces ok, submit gated"


def helpers_teeth():
    ok = rh.flag_sanity(FLAG)["sane"]
    ok = ok and not rh.flag_sanity("flag{has space}")["sane"]
    ok = ok and rh.flag_xxd("AB") == "41 42"
    ok = ok and rh.exact_match("abc", "abd")["first_diff"] == 2
    ok = ok and rh.signed_unsigned(-1)["unsigned"] == 4294967295
    payload = base64.b64encode(b"echo hello-flag-from-script").decode()
    ok = ok and rh.b64_script("run " + payload) == ["echo hello-flag-from-script"]
    ok = ok and rh.fill_preserve("a\\b\nc") == "a\\\\b\\nc"
    ok = ok and rh.preflight_classify(502) == "range_down_retry_later"
    return ok, "helpers ok"


def register(item):
    item("hex.platform.bridge.teeth", "HEX platform bridge",
         "challenge read, instance start, human-gated flag submit "
         "against local mock platform", bridge_teeth)
    item("hex.range.helpers.teeth", "HEX range helpers",
         "flag sanity/xxd, exact match, signed conversion, base64 "
         "script, fill preservation, preflight classify", helpers_teeth)
