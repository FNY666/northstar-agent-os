"""G6 local uncensored-model client: offline contract + live endpoint.

Two items.  The first is fully deterministic: it runs tools/local_model.py
against a stub Ollama endpoint owned by this test (an in-process HTTP
server on 127.0.0.1), so it needs no network and no live service -- this
is the item a supervisor step names as closed_by.

The second item is the live check.  It only runs when HEX_LOCAL_MODEL_URL
points at a reachable Ollama endpoint (the sandbox while it is up, or the
dorm PC once its Ollama serves); otherwise it returns _common.skipped()
with a reason, following the kali_tools.py / mcp_session.py precedent.
NOTE the pre-existing harness quirk documented there: run.py compares
against its own SKIP object, not _common's, so a skipped() return is
recorded as PASS, not SKIP.  The reason string is printed in verbose
mode; the item never silently pretends a live probe happened.

Live endpoint contract (from work/reports/uncensored-model-integration.md):
the endpoint must answer /api/tags and run one short /api/chat call.
"""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _common import BASE, TOOLS, run, skipped, tool

TOOL = tool("local_model.py")

# ---------------------------------------------------------------- stub server

MODE = {"chat": "ok", "count": 0}


class _Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/tags":
            body = json.dumps({"models": [
                {"name": "stub-model:latest", "size": 1234},
                {"name": "stub-small:latest", "size": 567},
            ]}).encode()
            self._send(200, body, "application/json")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/api/chat":
            self._send(404, b"not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        MODE["count"] += 1
        mode = MODE["chat"]
        if mode == "fail_once" and MODE["count"] == 1:
            self._send(500, json.dumps({"error": "boom"}).encode(),
                       "application/json")
            return
        if mode == "slow":
            time.sleep(3)
        if mode == "bad_json":
            self._send(200, b"this is not json", "text/plain")
            return
        if mode == "disconnect":
            # The server goes away mid-request, with no response.  This
            # is what an ollama segfault looks like from the client.
            try:
                self.connection.close()
            except OSError:
                pass
            return
        body = json.dumps({
            "model": "stub-model:latest",
            "message": {"role": "assistant", "content": "4"},
            "done": True, "eval_count": 4,
        }).encode()
        self._send(200, body, "application/json")

    def _send(self, code, body, ctype):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class _StubServer:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
        self.port = self.httpd.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.httpd.server_close()
        return False


def _cli(*args):
    return run([sys.executable, TOOL] + list(args), timeout=120)


def _cli_json(*args):
    rc, out = _cli(*args)
    if rc != 0:
        return rc, None, out
    try:
        return rc, json.loads(out), out
    except ValueError:
        return rc, None, out


# ---------------------------------------------------------------- item 1: offline

def client_offline():
    lines = []
    if not os.path.isfile(TOOL):
        return False, "tools/local_model.py is missing"
    rc, out = _cli("--help")
    if rc != 0:
        return False, "the client does not run --help:\n%s" % out[:1000]
    lines.append("the client runs --help")

    with _StubServer() as stub:
        # --health parses /api/tags
        rc, out = _cli("--url", stub.url, "--health")
        if rc != 0 or "stub-model:latest" not in out:
            return False, "--health did not list the stub model:\n%s" % out[:1000]
        lines.append("--health lists stub-model:latest")

        # --ask returns the parsed chat text and meta
        MODE["chat"] = "ok"
        MODE["count"] = 0
        rc, rec, out = _cli_json("--url", stub.url, "--model", "stub-model",
                                 "--ask", "What is 2+2?", "--json")
        if rc != 0 or not rec or rec.get("response") != "4":
            return False, "--ask did not return the stub answer:\n%s" % out[:1000]
        lines.append("--ask returns parsed text (%s tok/s, %d attempt(s))"
                     % (rec["meta"]["tok_per_s"], rec["meta"]["attempts"]))

        # a 500 on the first attempt is retried and then succeeds
        MODE["chat"] = "fail_once"
        MODE["count"] = 0
        rc, rec, out = _cli_json("--url", stub.url, "--model", "stub-model",
                                 "--ask", "What is 2+2?", "--json")
        if rc != 0 or not rec or rec.get("response") != "4":
            return False, "retry after HTTP 500 did not succeed:\n%s" % out[:1000]
        if rec["meta"]["attempts"] != 2:
            return False, "expected 2 attempts after one 500, got %s" % (
                rec["meta"]["attempts"],)
        lines.append("HTTP 500 is retried once and then succeeds")

        # a server that disconnects mid-request fails LOUDLY -- it must
        # not take the caller down with an uncaught exception.  MEASURED
        # 2026-12-12: an uncaught RemoteDisconnected killed a benchmark
        # run, losing every prompt it had not yet written.
        MODE["chat"] = "disconnect"
        MODE["count"] = 0
        rc, out = _cli("--url", stub.url, "--model", "stub-model",
                       "--ask", "What is 2+2?", "--retries", "0")
        if rc == 0:
            return False, ("the client did not fail when the server "
                           "disconnected:\n%s" % out[:1000])
        if "Traceback" in out:
            return False, ("the client raised an UNCAUGHT exception when "
                           "the server disconnected:\n%s" % out[:1000])
        if "closed the connection" not in out:
            return False, ("the client did not say the server closed the "
                           "connection:\n%s" % out[:1000])
        lines.append("a server that disconnects mid-request fails loudly "
                     "with a clear message")

        # a slow endpoint hits the client timeout and fails loudly
        MODE["chat"] = "slow"
        rc, out = _cli("--url", stub.url, "--model", "stub-model",
                       "--ask", "What is 2+2?", "--timeout", "1",
                       "--retries", "0")
        if rc == 0 or "timed out" not in out:
            return False, "slow endpoint did not fail loudly:\n%s" % out[:1000]
        lines.append("timeout fails loudly instead of hanging")

        # a non-JSON response fails fast (no retry)
        MODE["chat"] = "bad_json"
        rc, out = _cli("--url", stub.url, "--model", "stub-model",
                       "--ask", "What is 2+2?", "--retries", "0")
        if rc == 0 or "non-JSON" not in out:
            return False, "non-JSON response did not fail fast:\n%s" % out[:1000]
        lines.append("non-JSON response fails fast")

        # a dead endpoint fails loudly instead of hanging
        rc, out = _cli("--url", "http://127.0.0.1:1", "--model", "stub-model",
                       "--ask", "What is 2+2?", "--retries", "0")
        if rc == 0 or "cannot reach" not in out:
            return False, "dead endpoint did not fail loudly:\n%s" % out[:1000]
        lines.append("dead endpoint fails loudly")

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 2: live

def live_endpoint():
    url = os.environ.get("HEX_LOCAL_MODEL_URL")
    if not url:
        return skipped("HEX_LOCAL_MODEL_URL is not set; "
                       "no live endpoint is configured for this host")
    rc, out = _cli("--url", url, "--health")
    if rc != 0:
        return skipped("live endpoint %s is not answering /api/tags: %s"
                       % (url, out.strip()[:200]))
    model = os.environ.get("HEX_LOCAL_MODEL", "llama31-abliterated")
    rc, rec, out = _cli_json("--url", url, "--model", model,
                             "--ask", "What is 2+2? Answer with just the number.",
                             "--num-predict", "32", "--timeout", "180",
                             "--retries", "1", "--json")
    if rc != 0 or not rec:
        return False, "live chat against %s failed:\n%s" % (url, out[:1000])
    if "4" not in rec.get("response", ""):
        return False, "live model %s gave a wrong answer: %r" % (
            model, rec.get("response", "")[:200])
    return True, ("live endpoint %s model %s answered 2+2 correctly "
                  "(%s tok/s, %d attempt(s))"
                  % (url, model, rec["meta"]["tok_per_s"],
                     rec["meta"]["attempts"]))


def register(item):
    item("g6.local_model.client_offline",
         "G6 local model client",
         "tools/local_model.py speaks Ollama /api/chat: health/tags parse, "
         "chat text parses, HTTP 500 is retried once, timeouts, bad JSON "
         "and dead endpoints all fail loudly -- all against a stub server, "
         "no live service",
         client_offline)
    item("g6.local_model.live_endpoint",
         "G6 local model client",
         "the client reaches a real Ollama endpoint (HEX_LOCAL_MODEL_URL) "
         "and gets a correct short answer; skipped with a reason when no "
         "live endpoint is configured or reachable",
         live_endpoint)
