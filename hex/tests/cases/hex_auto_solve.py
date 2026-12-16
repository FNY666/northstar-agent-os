"""HEX -- AUTO SOLVE teeth: local range, one full challenge."""
import os
import sys
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import auto_solve as asv  # noqa: E402

FLAG = "flag{auto_solve_local}"


def auto_solve_teeth():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            qs = parse_qs(urlparse(self.path).query)
            # vulnerable local challenge: id=1' OR '1'='1 style bypass
            q = qs.get("id", [""])[0]
            body = (FLAG if "' OR '" in q else "no rows").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % server.server_address[1]
        solver = asv.AutoSolve("local-sqli")
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, "src.zip")
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("app.py",
                            "@app.get('/item')\n"
                            "q = \"SELECT * FROM items WHERE id='%s'\"\n")
            info = solver.audit_attachment(zpath, os.path.join(tmp, "out"))
            ok = info["audit"]["routes"][0]["route"] == "/item"
        # solution must be unreadable mid-attempt
        ok = ok and not solver.isolation.may_read_solution("local-sqli")
        out = solver.probe("GET", base + "/item?id=1'%20OR%20'1'='1")
        flag = solver.extract_flag(out["body"])
        ok = ok and flag == FLAG
        result = solver.submit(flag, lambda f: f == FLAG)
        ok = ok and result["accepted"] and result["solution_readable"]
        ok = ok and result["evidence_steps"] >= 3 and not result["gaps"]
    finally:
        server.shutdown()
    return ok, "steps=%d accepted=%s" % (result["evidence_steps"],
                                         result["accepted"])


def register(item):
    item("hex.auto.solve.teeth", "HEX auto solve",
         "attachment audit, replay exploit, flag extract and submit "
         "on local range, solution isolation enforced",
         auto_solve_teeth)
