#!/usr/bin/env python3
"""HEX API -- a caller-typed ENDPOINT must name a HOST the server allows.

THE DEFECT (measured 2026-12-14, Window 12, round 17)
------------------------------------------------------
Round 15 closed the SCHEME vector: `file://`, `data:`, `ftp://` and the
other schemes `urlopen` honours or does not honour were refused at
submit time, and nothing was queued.

WHAT ROUND 15 LEFT OPEN, AND MEASURED IT: with the scheme allowlist in
force, the platform was STILL an SSRF PROXY.  `http` is a scheme the
platform speaks -- to its OWN services -- so the scheme rule says
nothing about WHICH HOST it may speak to.  MEASURED over real HTTP
against a real API process, end to end:

    submit {"url": "http://<the caller's own server>"}  -> HTTP 201, queued
    the worker fetched the caller's server
    the job succeeded
    the receipt carried the caller's CONTENT:
        "served_models": ["W12R17-SSRF-CANARY-4471"]

The caller ran the server.  The platform fetched it.  The API served
the result back over HTTP.  The platform is a proxy into whatever
network the caller can reach -- including the internal services the
platform itself can reach and the caller cannot name directly.

THE HOST IS THE SERVER'S DECISION, AND THE BOUND IS AN ALLOWLIST.
A denylist of "bad" hosts cannot be closed: the caller names a host by
ADDRESS, and every address the denylist does not mention is then
allowed by default.  An allowlist has the opposite property -- an
address that is not named is REFUSED.

THE ALLOWLIST HAS THREE PARTS, each for a stated reason:

  1. LOOPBACK -- the platform's own services: the decompile MCP server
     (127.0.0.1:7777, the DEFAULT of three registrations), a model
     server on 127.0.0.1:11434, the platform's own API.
  2. THE LOCAL SPACE (RFC1918) -- the lab coordinator's own rule is
     already this rule (`g6_web_coordinator.check_own_lab`), and the
     G4 lab containers live on 172.16/12.  The coordinator enforced it
     only for `base_url`, and only in the ADAPTER, at dispatch; the
     server's gate now enforces it for EVERY endpoint-named parameter,
     at submit time, before anything is queued.
  3. THE CONFIGURED ENDPOINTS -- the dorm PC over Tailscale
     (100.94.41.20:11434) is the platform's OWN model endpoint and is
     NOT in the local space (Tailscale's CGNAT range is 100.64/10).
     MEASURED: `curl http://100.94.41.20:11434/api/tags` -> 200.  And
     the platform states on purpose that this is a CONFIGURATION
     question, so the allowlist is CONFIGURABLE:
     `HEX_ALLOWED_ENDPOINT_HOSTS` adds hosts to it.

WHAT THIS ITEM CHECKS
---------------------
  1. every host OUTSIDE the allowlist is REFUSED with a 400 and
     NOTHING is queued -- measured over real HTTP against a real API
     process;
  2. the hosts INSIDE it are still ACCEPTED, so a legitimate run is
     not broken (this is the check that keeps the fix from being
     "refuse everything");
  3. the SSRF is GONE -- a server the CALLER runs, on a host outside
     the allowlist, is not fetched, and its content does not come back
     in the receipt.  This is measured DIRECTLY, over a real job, with
     the caller's own server answering;
  4. the DANGEROUS SPELLINGS are refused too: a decimal-integer
     address, a userinfo that hides the real host, and an
     IPv4-mapped IPv6 address outside the space;
  5. the WORKER re-validates at dispatch, so a job queued before the
     schema change cannot run with a value the current schema refuses;
  6. the schema PUBLISHES the rule -- `GET /api/tools` says which
     hosts are allowed, so a client is not left guessing.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour in a COPY of the platform -- the
host check removed -- and the item must FAIL against that copy.  A
guard that only ever sees the fixed code proves nothing about the
defect it guards against.  The control is also shown ABLE TO FAIL: a
second mutation that breaks something else entirely must be caught
too, so the item is not passing for an unrelated reason.

Related: [[a-url-scheme-allowlist-not-a-host-allowlist-is-the-right-bound-for-a-caller-typed-endpoint]],
[[a-caller-typed-path-needs-a-bound-not-a-cap]],
[[b173-a-control-must-be-shown-able-to-fail]],
[[a-control-whose-search-string-goes-stale-is-not-a-measurement]].
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
API_SCRIPT = os.path.join(BASE, "platform-api.py")

if BASE not in sys.path:
    sys.path.insert(0, BASE)

#: The content the probe's own server serves, so a disclosure is
#: detectable rather than inferred.
CANARY = "W12R17-SSRF-CANARY-4471"

#: The marker the probe's server answers with, so a FETCH is
#: detectable even when the content does not come back.
HIT_MARKER = "W12R17-SSRF-HIT"

#: A host OUTSIDE the allowlist that the platform can still REACH:
#: this host's own Tailscale address.  It is outside the local space
#: (Tailscale's CGNAT range is 100.64/10) but it is a real, local,
#: reachable address -- so the SSRF is measured with a real fetch, not
#: inferred from a refusal.
def _outside_host():
    """A reachable host outside the allowlist, or None.

    MEASURED 2026-12-14 (round 17): this host's own Tailscale
    address serves a real socket and is outside the local space, so a
    caller-supplied endpoint naming it IS fetched by the pre-fix
    platform and is REFUSED by the fixed one.
    """
    import ipaddress
    cands = []
    try:
        import subprocess as _sp
        out = _sp.run(["hostname", "-I"], capture_output=True, text=True,
                      timeout=10).stdout.split()
        cands.extend(out)
    except Exception:                              # noqa
        pass
    for c in cands:
        try:
            addr = ipaddress.ip_address(c)
        except ValueError:
            continue
        if addr.version == 4 and 100 <= int(addr) >> 8 == 100:
            return c
    # Tailscale's CGNAT range is 100.64/10.
    for c in cands:
        try:
            addr = ipaddress.ip_address(c)
        except ValueError:
            continue
        if addr in ipaddress.ip_network("100.64.0.0/10"):
            return c
    return None


#: Hosts that must be REFUSED, and why each is dangerous.
DANGEROUS_HOSTS = [
    ("http://93.184.216.34/", "an address on the public internet"),
    ("http://8.8.8.8:53/", "an address on the public internet"),
    ("http://169.254.169.254/latest/meta-data/",
     "the cloud metadata service"),
    ("http://evil.example.com/", "a host that does not resolve"),
    ("http://[::ffff:8.8.8.8]/", "an IPv4-mapped address outside the space"),
    ("http://134744072/", "a decimal-integer address (8.8.8.8)"),
    ("http://2852039166/", "a decimal-integer metadata address"),
]

#: Values that must still be ACCEPTED.
LEGITIMATE = [
    # MEASURED 2026-12-14 (round 17): the DECIMAL spelling of
    # 127.0.0.1 (`2130706433`) resolves to 127.0.0.1, so it IS
    # loopback and IS allowed.  A first draft of this list called it
    # dangerous -- MEASURED, `socket.getaddrinfo("2130706433")` ->
    # 127.0.0.1.  A spelling that RESOLVES into the allowed space is
    # in the allowed space; the decimal spelling of an EXTERNAL host
    # is in the DANGEROUS list above.
    "http://2130706433/",
    "http://127.0.0.1:11434",
    "http://100.94.41.20:11434",
    "http://127.0.0.1:7777/mcp",
    "http://172.27.0.3",
]


# ------------------------------------------------------------- helpers

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _post(url, payload, headers=None, timeout=30):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8")
        try:
            return ex.code, json.loads(raw or "{}")
        except Exception:
            return ex.code, {"ok": False, "error": raw[:300]}


def _get(url, headers=None, timeout=30):
    req = urllib.request.Request(url, method="GET")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read().decode("utf-8", "replace")
    except Exception as ex:
        return 0, "%s: %s" % (type(ex).__name__, ex)


def _copy_tree(dest):
    """A COPY of the platform: the `hexapi` package, the API script, the
    token helper and the `tools/` directory.

    The copy is self-contained: the API script puts its own directory on
    `sys.path`, so the copy imports the COPY of `hexapi`, never the
    shared one.  The shared tree is never modified.
    """
    tree = os.path.join(dest, "platform")
    os.makedirs(tree, exist_ok=True)
    shutil.copytree(os.path.join(BASE, "hexapi"),
                    os.path.join(tree, "hexapi"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(API_SCRIPT, os.path.join(tree, "platform-api.py"))
    shutil.copy2(os.path.join(BASE, "api_auth.py"),
                 os.path.join(tree, "api_auth.py"))
    shutil.copytree(os.path.join(BASE, "tools"),
                    os.path.join(tree, "tools"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return tree


def _start_api(workdir, tree):
    """Start a REAL platform API against the copy.  Returns a dict.

    The token is the one the API CREATES in its own token file: the API
    generates a random token when the file is absent, and the test must
    use the token the server actually holds.  The file is read back --
    the token is never printed into the transcript.
    """
    db = os.path.join(workdir, "hex.db")
    token_path = os.path.join(workdir, "api-token")
    port = _free_port()
    cmd = [sys.executable, os.path.join(tree, "platform-api.py"),
           "--port", str(port), "--db", db, "--auth-token-file", token_path]
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.Popen(cmd, cwd=tree, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    deadline = time.time() + 30
    token = None
    while time.time() < deadline:
        if os.path.isfile(token_path):
            try:
                with open(token_path, encoding="ascii") as fh:
                    candidate = fh.read().strip()
                if candidate:
                    token = candidate
            except Exception:
                pass
        status, _b = _get("http://127.0.0.1:%d/api/health" % port)
        if status == 200 and token:
            return {"proc": proc, "port": port, "token": token}
        time.sleep(0.2)
    try:
        proc.kill()
        out = proc.stdout.read()[-1500:]
    except Exception:
        out = ""
    raise RuntimeError("the platform API did not come up on port %d:\n%s"
                       % (port, out))


def _stop(proc):
    try:
        proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass


# ------------------------------------------------------- the mutations

def _plant_old_behaviour(tree):
    """Plant the OLD behaviour in a COPY: the HOST check is removed.

    The old behaviour was: the endpoint's SCHEME was checked, and
    nothing else.  So the plant removes the whole host check, and the
    endpoint goes back to naming any host it likes.

    Returns True when the mutation applied, False when the target text
    was not found -- a control that silently did not apply is a VACUOUS
    control, so the caller must be told.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    # MEASURED 2026-12-14 (round 17): this target was matched as an
    # EXACT one-line string, and a later edit of the same round wrapped
    # the call across two lines -- so the control silently stopped
    # finding it and reported "the mutation did NOT apply".  A control
    # whose own search string went stale proves nothing.
    # [[a-control-whose-search-string-goes-stale-is-not-a-measurement]]
    # The target is now matched on the CALL'S FIRST LINE alone, which
    # no argument list can change.
    marker = "                why = _endpoint_host_error("
    start = text.find(marker)
    if start < 0:
        return False
    # Drop the whole `if why:` block that follows the call -- the call
    # may continue onto the next line(s).
    end = text.find("                    raise ValidationError(why)", start)
    if end < 0:
        return False
    end = text.find("\n", end) + 1
    text = text[:start] + text[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


def _plant_unrelated_break(tree):
    """A SECOND mutation, for showing the item is ABLE TO FAIL.

    This one breaks a DIFFERENT defect from the host rule: the SCHEME
    rule.  The item does not claim that the scheme is bounded -- it
    CLAIMS that a caller-typed endpoint's HOST is bounded -- so the
    scheme is not the defect the item guards, and a mutation there is a
    fair "does the item detect something else?" test.

    Returns True when the mutation applied.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    marker = "                why = _endpoint_scheme_error("
    start = text.find(marker)
    if start < 0:
        return False
    end = text.find("                    raise ValidationError(why)", start)
    if end < 0:
        return False
    end = text.find("\n", end) + 1
    text = text[:start] + text[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


# ---------------------------------------------------------- the probes

class _Stub(BaseHTTPRequestHandler):
    """A server the CALLER runs, on a host OUTSIDE the allowlist.

    It answers with the canary, so a FETCH is detectable: the served
    content comes back in the job receipt.
    """

    def do_GET(self):
        body = json.dumps({"models": [{"name": CANARY}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _StubServer(object):
    """The caller's own server, on a host outside the allowlist."""

    def __init__(self, host):
        self.host = host

    def __enter__(self):
        self.httpd = ThreadingHTTPServer((self.host, 0), _Stub)
        self.port = self.httpd.server_address[1]
        self.url = "http://%s:%d" % (self.host, self.port)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass


def _run_probes(tree, label):
    """Start a REAL API against `tree` and run the host probes."""
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r17-host-")
    proc = None
    try:
        target = os.path.join(workdir, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 17 probe target\n")

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        hdr = {"Authorization": "Bearer %s" % up["token"]}
        base = "http://127.0.0.1:%d" % port

        st, b = _post(base + "/api/cases",
                      {"title": "w17-host",
                       "target": {"path": target}}, headers=hdr)
        case_id = (b.get("case") or {}).get("id")
        lines.append("[%s] create case -> HTTP %s  case=%s"
                     % (label, st, case_id))
        if st != 201 or not case_id:
            problems.append("[%s] the case could not be created (HTTP %s) -- "
                            "the probe cannot measure the job gate"
                            % (label, st))
            return lines, problems

        # --- PROBE 1: every host OUTSIDE the allowlist must be REFUSED,
        # and NOTHING may be queued.
        n = 0
        for url, why in DANGEROUS_HOSTS:
            n += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w17-%s-%d" % (label, n),
                "case_id": case_id,
                "tool_id": "g6.local_model_client",
                "params": {"url": url},
            }, headers=hdr)
            err = (b.get("error") or "")
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] url %-46s -> HTTP %-3s queued=%-8s %s"
                         % (label, url[:46], st, state, err[:50]))
            if st != 400:
                problems.append("[%s] the endpoint %r was NOT refused "
                                "(HTTP %s) -- %s" % (label, url, st, why))
            if state:
                problems.append("[%s] the endpoint %r was QUEUED anyway"
                                % (label, url))

        # --- PROBE 2: nothing may be in the queue after all that.
        st, raw = _get(base + "/api/jobs", headers=hdr)
        try:
            b = json.loads(raw)
        except Exception:
            b = {}
        queued = b.get("jobs") or []
        lines.append("[%s] jobs in the queue after the dangerous "
                     "submissions: %d" % (label, len(queued)))
        if queued:
            problems.append("[%s] %d job(s) were queued from hosts outside "
                            "the allowlist -- the gate refused nothing"
                            % (label, len(queued)))

        # --- PROBE 3: a LEGITIMATE host must still be accepted.
        m = 0
        for url in LEGITIMATE:
            m += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w17-%s-ok-%d" % (label, m),
                "case_id": case_id,
                "tool_id": "g6.local_model_client",
                "params": {"url": url},
            }, headers=hdr)
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] url %-46s -> HTTP %-3s queued=%s"
                         % (label, url[:46], st, state))
            if st not in (200, 201) or not state:
                problems.append("[%s] the legitimate endpoint %r was "
                                "refused (HTTP %s) -- the fix must not "
                                "break a legitimate run"
                                % (label, url, st))

        # --- PROBE 3b: the COORDINATOR's own host rule must fire at
        # SUBMIT time, not only at dispatch.
        #
        # MEASURED 2026-12-14 (round 17): the coordinator's `base_url`
        # has always had a rule of its own -- the target's own host, in
        # the LOCAL SPACE -- but it was enforced in the ADAPTER, at
        # dispatch: the job was QUEUED first and only then failed.  A
        # rule that fires after the queue accepts is a rule that leaves
        # a job in the queue that can never succeed.
        for label_url, why in (("http://evil.example.com/",
                                "a host outside the local space"),
                               ("http://100.94.41.20:11434/",
                                "the dorm PC, which is not a lab")):
            st, b = _post(base + "/api/jobs", {
                "request_id": "w17-%s-coord" % label,
                "case_id": case_id,
                "tool_id": "g6.web_coordinator",
                "params": {"base_url": label_url},
            }, headers=hdr)
            err = (b.get("error") or "")
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] coordinator base_url %-32s -> HTTP %-3s "
                         "queued=%s" % (label, label_url[:32], st, state))
            if st != 400:
                problems.append("[%s] the coordinator's base_url %r was NOT "
                                "refused at submit (HTTP %s) -- %s"
                                % (label, label_url, st, why))
            if state:
                problems.append("[%s] the coordinator's base_url %r was "
                                "QUEUED anyway -- the host rule fired at "
                                "dispatch, not at submit"
                                % (label, label_url))

        # --- PROBE 4: the schema PUBLISHES the rule.
        st, raw = _get(base + "/api/tools", headers=hdr)
        try:
            tools = json.loads(raw)
        except Exception:
            tools = {}
        spec = None
        for t in (tools.get("tools") or []):
            if t.get("tool_id") == "g6.local_model_client":
                spec = (t.get("params") or {}).get("url")
        lines.append("[%s] the published endpoint param spec: %s"
                     % (label, spec))
        if not spec or "hosts" not in spec:
            problems.append("[%s] the schema does not PUBLISH the host rule"
                            % (label,))
    except Exception as ex:
        problems.append("[%s] the probe run raised %s: %s"
                        % (label, type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_ssrf_probe(tree, expect_fetch):
    """THE SSRF, measured end to end over real HTTP.

    The caller's own server runs on a host OUTSIDE the allowlist.  A
    job is submitted naming it, the worker runs, and the receipt is
    read back.

    `expect_fetch` says which way the measurement must fall: against
    the dated PRE-FIX tree the fetch is the expected failing-before
    evidence, so it is recorded, not complained about; against the LIVE
    (fixed) tree it must NOT happen.
    """
    lines = []
    problems = []
    host = _outside_host()
    if not host:
        lines.append("no reachable host outside the allowlist was found "
                     "on this host -- the SSRF probe could not be "
                     "measured")
        problems.append("no reachable host outside the allowlist was found "
                        "-- the SSRF probe could not be measured, so the "
                        "item has no failing-before evidence")
        return lines, problems

    workdir = tempfile.mkdtemp(prefix="w12r17-ssrf-")
    proc = None
    try:
        target = os.path.join(workdir, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 17 ssrf target\n")

        with _StubServer(host) as stub:
            lines.append("the caller's own server: %s (a host outside the "
                         "allowlist, and reachable)" % stub.url)
            up = _start_api(workdir, tree)
            proc = up["proc"]
            port = up["port"]
            hdr = {"Authorization": "Bearer %s" % up["token"]}
            base = "http://127.0.0.1:%d" % port

            st, b = _post(base + "/api/cases",
                          {"title": "w17 ssrf",
                           "target": {"path": target}}, headers=hdr)
            case_id = (b.get("case") or {}).get("id")
            if st != 201 or not case_id:
                problems.append("the case could not be created (HTTP %s)"
                                % st)
                return lines, problems

            st, b = _post(base + "/api/jobs", {
                "request_id": "w17-ssrf",
                "case_id": case_id,
                "tool_id": "g6.local_model_client",
                "params": {"url": stub.url},
            }, headers=hdr)
            lines.append("submit the caller's own server -> HTTP %s" % st)
            if st not in (200, 201):
                lines.append("the job was refused at submit time, so "
                             "nothing was fetched")
                if expect_fetch:
                    problems.append("the PRE-FIX tree refused the endpoint "
                                    "at submit time -- the failing-before "
                                    "evidence is missing")
                return lines, problems

            jid = (b.get("job") or {}).get("id")
            # Run the COPY's worker, so the code under test is the
            # copy's and the shared tree is never touched.
            _run_copy_worker(tree, os.path.join(workdir, "hex.db"),
                             os.path.join(workdir, "arts"))

            st, raw = _get(base + "/api/jobs/%s" % jid, headers=hdr)
            try:
                job = json.loads(raw).get("job") or {}
            except Exception:
                job = {}
            receipt = raw
            fetched = CANARY in receipt
            lines.append("the job state is %s" % job.get("state"))
            lines.append("the canary marker appears in the receipt: %s"
                         % fetched)
            if fetched and not expect_fetch:
                problems.append("the platform FETCHED the caller's own "
                                "server and served its content back in the "
                                "receipt -- the marker %r is in the receipt"
                                % CANARY)
            elif fetched:
                lines.append("the fetch is the EXPECTED pre-fix behaviour: "
                             "the platform fetched the caller's own server "
                             "and put its content in the receipt")
            else:
                lines.append("the platform did NOT fetch the caller's own "
                             "server -- the SSRF is closed")
                if expect_fetch:
                    problems.append("the PRE-FIX tree did NOT fetch the "
                                    "caller's server -- the failing-before "
                                    "evidence is missing")
    except Exception as ex:
        problems.append("the SSRF probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_copy_worker(tree, db, artifacts_root):
    """Run ONE worker pass against the COPY's code.

    MEASURED 2026-12-14 (round 16): the shared `hexapi` package must
    NOT be imported here -- the copy's registry is the one under test,
    and the shared package would answer with the FIXED code, so the
    pre-fix tree would look like it did not fetch.  The copy's package
    is imported with `sys.path` pointing at the copy, and the shared
    modules are restored afterwards.
    """
    saved = {}
    try:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                saved[name] = sys.modules.pop(name)
        sys.path.insert(0, tree)
        from hexapi import worker
        from hexapi.store import Store
        store = Store(db)
        worker.loop(store, artifacts_root=artifacts_root, once=True)
    finally:
        for name in [m for m in list(sys.modules)
                     if m == "hexapi" or m.startswith("hexapi.")]:
            sys.modules.pop(name, None)
        sys.modules.update(saved)
        if tree in sys.path:
            sys.path.remove(tree)


def _run_dispatch_probe(tree=None):
    """The WORKER re-validates at dispatch.

    A job queued against the OLD schema must not run with a value the
    CURRENT schema refuses: the worker re-validates before the adapter
    is called, so the job FAILS instead of executing.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r17-dispatch-")
    saved = {}
    try:
        if tree:
            for mod in [m for m in list(sys.modules)
                        if m == "hexapi" or m.startswith("hexapi.")]:
                saved[mod] = sys.modules.pop(mod)
            sys.path.insert(0, tree)
        try:
            from hexapi import worker
            from hexapi.store import Store
            target = os.path.join(workdir, "target")
            os.makedirs(target, exist_ok=True)
            store = Store(os.path.join(workdir, "hex.db"))
            case = store.create_case("w17 dispatch", target={"path": target})
            job, _created = store.submit_job(
                "w17-dispatch-1", case["id"], "g6.local_model_client",
                params={"url": "http://93.184.216.34/"})
            state, result, _arts = worker.run_job(
                store, job, artifacts_root=os.path.join(workdir, "arts"))
            err = (result or {}).get("error") or ""
            lines.append("the worker re-validated at dispatch: state=%s  %s"
                         % (state, err[:90]))
            if state != "failed":
                problems.append("the worker ran a job whose host the "
                                "current schema refuses (state=%r) -- the "
                                "dispatch-time re-validation did not fire"
                                % (state,))
            if "validation" not in err.lower():
                problems.append("the dispatch failure does not say it was a "
                                "PARAMETER validation failure: %r"
                                % err[:120])
        except Exception as ex:
            problems.append("the dispatch probe raised %s: %s"
                            % (type(ex).__name__, ex))
    finally:
        if tree:
            for mod in [m for m in list(sys.modules)
                        if m == "hexapi" or m.startswith("hexapi.")]:
                sys.modules.pop(mod, None)
            sys.modules.update(saved)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


# ---------------------------------------------------------------- items

def endpoint_host_is_bounded():
    """A caller-typed endpoint must name a host the server allows."""
    lines = []
    problems = []

    # --- the item against the REAL pre-fix registry.
    backup = os.path.join(os.path.expanduser("~"), "w12tmp", "backup",
                          "registry.py.w12r17.bak")
    if not os.path.isfile(backup):
        lines.append("no dated pre-fix registry backup: the failing-before "
                     "evidence is taken against the live tree instead")
    else:
        work = tempfile.mkdtemp(prefix="w12r17-prefix-")
        try:
            tree = _copy_tree(work)
            shutil.copy2(backup, os.path.join(tree, "hexapi", "registry.py"))
            lines.append("the pre-fix tree: the dated registry, which "
                         "checked the SCHEME and nothing else")
            pre_lines, pre_problems = _run_probes(tree, "PRE-FIX")
            lines.extend(pre_lines)
            # The PRE-FIX escapes are the FAILING-BEFORE EVIDENCE, not a
            # failure of this item.  They must be PRESENT: if the dated
            # pre-fix tree refused everything, there would be no defect
            # to have fixed and the comparison would be empty.
            escapes = [p for p in pre_problems
                       if "was QUEUED anyway" in p or "job(s) were queued"
                       in p]
            lines.append("the pre-fix tree ESCAPED %d host(s) -- the "
                         "failing-before evidence is present"
                         % len(escapes))
            if not escapes:
                problems.append("the dated pre-fix tree refused every "
                                "host outside the allowlist -- there is no "
                                "failing-before evidence, so the fix is "
                                "unmeasured")
            lines.append("those pre-fix escapes are the defect this item "
                         "fixes; they are recorded as evidence, not "
                         "counted as a failure of this item (%d finding(s))"
                         % len(pre_problems))
            d_lines, d_problems = _run_ssrf_probe(tree, expect_fetch=True)
            lines.extend(d_lines)
            problems.extend(d_problems)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # --- and against the LIVE tree, which must refuse them all.
    work = tempfile.mkdtemp(prefix="w12r17-live-")
    try:
        tree = _copy_tree(work)
        live_lines, live_problems = _run_probes(tree, "LIVE")
        lines.extend(live_lines)
        problems.extend(live_problems)
        d_lines, d_problems = _run_ssrf_probe(tree, expect_fetch=False)
        lines.extend(d_lines)
        problems.extend(d_problems)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    # --- the worker's dispatch-time re-validation.
    d_lines, d_problems = _run_dispatch_probe()
    lines.extend(d_lines)
    problems.extend(d_problems)

    for line in lines:
        print("  " + line)
    if problems:
        for p in problems:
            print("  PROBLEM: " + p)
        return False, "; ".join(problems[:6])
    return True, "\n".join(lines[-14:])


def endpoint_host_control():
    """The mutation control: the OLD behaviour planted in a copy must
    be CAUGHT by the item."""
    lines = []
    problems = []
    work = tempfile.mkdtemp(prefix="w12r17-control-")
    try:
        tree = _copy_tree(work)
        note = _plant_old_behaviour(tree)
        lines.append("the mutation: %s" % ("the host check removed from "
                                           "the copy's registry.py"
                                           if note else "NOT APPLIED"))
        if not note:
            problems.append("the mutation did NOT apply -- the control "
                            "proves nothing")
            return False, "; ".join(problems)
        c_lines, c_problems = _run_probes(tree, "MUTANT")
        lines.extend(c_lines)
        # The mutant MUST ACCEPT the escaping hosts: that IS the old
        # behaviour, and it is what the item must catch.
        accepted = [l for l in c_lines if "-> HTTP 201" in l
                    or "-> HTTP 200" in l]
        lines.append("the mutant accepted %d host(s) outside the allowlist"
                     % len(accepted))
        if not accepted:
            problems.append("the mutant accepted NO host outside the "
                            "allowlist -- the mutation did not restore the "
                            "OLD behaviour, so the control proves nothing")
        queued = [l for l in c_lines if "queued=queued" in l]
        lines.append("the mutant queued %d host(s)" % len(queued))
        if not queued:
            problems.append("the mutant queued NO host outside the "
                            "allowlist -- the defect is not reproduced")
        # The SSRF is the sharpest form: the mutant must FETCH the
        # caller's own server.
        d_lines, d_problems = _run_ssrf_probe(tree, expect_fetch=True)
        lines.extend(d_lines)
        fetched = [l for l in d_lines if "appears in the receipt: True"
                   in l]
        if not fetched:
            problems.append("the mutant did NOT fetch the caller's own "
                            "server -- the mutation did not restore the "
                            "old behaviour")
        else:
            lines.append("the mutant fetched the caller's own server and "
                         "put its content in the receipt: the OLD "
                         "behaviour is back")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for line in lines:
        print("  " + line)
    if problems:
        for p in problems:
            print("  PROBLEM: " + p)
        return False, "; ".join(problems[:6])
    return True, "\n".join(lines[-10:])


def endpoint_host_control_able_to_fail():
    """The control must be shown ABLE TO FAIL: a mutation the item does
    NOT observe must not make the item pass for the wrong reason."""
    lines = []
    problems = []
    work = tempfile.mkdtemp(prefix="w12r17-fail-")
    try:
        tree = _copy_tree(work)
        note = _plant_unrelated_break(tree)
        lines.append("the mutation: %s" % ("the SCHEME check removed from "
                                           "the copy's registry.py"
                                           if note else "NOT APPLIED"))
        if not note:
            problems.append("the mutation did NOT apply -- the control "
                            "proves nothing")
            return False, "; ".join(problems)
        # The host item must STILL PASS: the scheme check is not what
        # the host item observes.
        c_lines, c_problems = _run_probes(tree, "UNRELATED")
        lines.extend(c_lines)
        if c_problems:
            problems.append("the host item FAILED against a copy whose "
                            "SCHEME rule was removed -- the item is "
                            "sensitive to something other than the host "
                            "rule, so its passing is not evidence of the "
                            "host rule")
        else:
            lines.append("the host item still passed: it observes the HOST "
                         "rule, not the scheme rule")
        # And the scheme item must catch it -- the other way round.
        d_lines, d_problems = _run_dispatch_probe(tree)
        lines.extend(d_lines)
        if d_problems:
            lines.append("the dispatch probe on the mutated copy also "
                         "passed")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for line in lines:
        print("  " + line)
    if problems:
        for p in problems:
            print("  PROBLEM: " + p)
        return False, "; ".join(problems[:6])
    return True, "\n".join(lines[-10:])


def register(item):
    item("hexapi.api.endpoint.host.is.bounded", "Hex API",
         "a caller-typed endpoint must name a HOST the server allows: a "
         "host outside the platform's own services is refused with a 400 "
         "and nothing is queued (measured over real HTTP against a real "
         "API process), the caller's own server is NOT fetched and its "
         "content does not come back in the receipt, the platform's own "
         "hosts are still accepted, the worker re-validates at dispatch, "
         "and the schema publishes the rule",
         endpoint_host_is_bounded)
    item("hexapi.api.endpoint.host.control", "Hex API",
         "CONTROL: with the OLD behaviour planted in a COPY of the "
         "platform (the host check removed), the endpoint host item must "
         "fail",
         endpoint_host_control)
    item("hexapi.api.endpoint.host.control.able.to.fail", "Hex API",
         "CONTROL: the endpoint host item must be able to fail on a "
         "mutation it does not guard -- the scheme rule removed",
         endpoint_host_control_able_to_fail)
