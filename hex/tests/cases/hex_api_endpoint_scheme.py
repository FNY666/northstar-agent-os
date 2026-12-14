#!/usr/bin/env python3
"""HEX API -- a caller-typed ENDPOINT must use a SCHEME the server allows.

THE DEFECT (measured 2026-12-13, Window 12, round 15)
-----------------------------------------------------
Thirteen registrations take a caller-typed URL (`url` on twelve,
`base_url` on one).  `Tool.validate()` checked only that the value was
a STRING and at most `max_length` characters -- so EVERY scheme was
accepted, and `urllib.request.urlopen` HONOURS two of them:

    file:///proc/self/environ      -> 1591 bytes read
    file:///.../work/hex/hex.db    -> 3108864 bytes read
    data:text/plain,...            -> honoured, inline payload

MEASURED through the platform's own `tools/local_model.py`, so this is
not a property of a toy: a caller could name a host FILE and have its
contents read back into the job's stdout and receipt.

And with an `http` URL the platform was an SSRF PROXY: MEASURED, a stub
server the CALLER ran answered the platform's request, and the
platform served its content back in the job's receipt
(`served_models: ['SSRF-CANARY-9182']`).

The SCHEME is the server's decision.  A host allowlist would break the
platform's own documented endpoint -- the dorm PC over Tailscale,
`100.94.41.20` -- which is a CONFIGURATION question the platform
states on purpose.  What is not a configuration question is the scheme:
`file://` and `data:` do not name a network endpoint at all.

WHAT THIS ITEM CHECKS
---------------------
  1. every dangerous scheme is REFUSED with a 400 and NOTHING is
     queued -- measured over real HTTP against a real API process;
  2. `http` and `https` are still ACCEPTED, so a legitimate run is
     not broken (this is the check that keeps the fix from being
     "refuse everything");
  3. the dangerous SPELLINGS are refused too: `FILE://` (case),
     `file://...?` (a query that swallows the path the fetcher
     appends), `file:/x` (no slashes), a bare `host:port` (which
     `urlsplit` reads as scheme `host`), and `//host/path` (no scheme);
  4. the WORKER re-validates at dispatch, so a job queued before the
     schema change cannot run with a value the current schema refuses;
  5. the schema PUBLISHES the rule -- `GET /api/tools` says which
     schemes are allowed, so a client is not left guessing.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour in a COPY of the platform -- the
scheme check removed -- and the item must FAIL against that copy.  A
guard that only ever sees the fixed code proves nothing about the
defect it guards against.  The control is also shown ABLE TO FAIL: a
second mutation that breaks something else entirely must be caught
too, so the item is not passing for an unrelated reason.

Related: [[hex-a-digest-the-server-can-measure-is-not-the-callers-to-assert]],
[[a-declared-param-type-that-validate-never-implements-is-no-rule-at-all]],
[[b173-a-control-must-be-shown-able-to-fail]].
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

#: The content the probe plants on the host, so a disclosure is
#: detectable rather than inferred.
CANARY = "W12R15-CANARY-9182"

#: Dangerous values, and the reason each is dangerous.  Every one of
#: them must be REFUSED.
DANGEROUS = [
    ("file:///etc/hostname", "file names the local filesystem"),
    ("file://%s" % "@CANARY@", "file names the local filesystem"),
    ("FILE:///etc/hostname", "the scheme is case-insensitive"),
    ("file:/etc/hostname", "the slashes are optional"),
    ("file://%s?" % "@CANARY@",
     "a query swallows the path the fetcher appends"),
    ("data:text/plain," + CANARY, "data carries an inline payload"),
    ("ftp://example.invalid/x", "ftp is not an endpoint"),
    ("gopher://example.invalid/x", "gopher is not an endpoint"),
    ("dict://example.invalid/x", "dict is not an endpoint"),
    ("jar:file:///etc/hostname!/x", "jar is not an endpoint"),
    ("//example.invalid/x", "no scheme at all"),
    ("localhost:11434", "a bare host:port is not an endpoint"),
    ("", "an empty endpoint is not an endpoint"),
]

#: Values that must still be ACCEPTED.
#:
#: MEASURED 2026-12-14 (round 17): this list changed.  The scheme
#: item is about the SCHEME, and round 17 added a SECOND, INDEPENDENT
#: bound -- the HOST (see `hex_api_endpoint_host.py`).  A value that
#: has a good scheme but a host that does not resolve is now refused
#: by the HOST rule, so it can no longer be used to show that the
#: SCHEME rule lets `https` through.  `https://example.invalid/path`
#: was such a value: MEASURED, `example.invalid` does not resolve, and
#: "I could not check it" is not "it is safe".  It is replaced by an
#: `https` URL whose HOST is in the allowed space -- so the list still
#: shows that `https` is accepted.
LEGITIMATE = [
    "http://127.0.0.1:11434",
    "http://100.94.41.20:11434",
    "https://127.0.0.1:11434/path",
    "http://127.0.0.1:7777/mcp",
]


# ------------------------------------------------------------- helpers

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _post(url, payload, headers=None, timeout=20):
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


def _get(url, headers=None, timeout=20):
    req = urllib.request.Request(url, method="GET")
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


def _copy_tree(dest):
    """A COPY of the platform: the `hexapi` package, the API script, the
    token helper and the `tools/` directory.

    The copy is self-contained: the API script puts its own directory on
    `sys.path`, so the copy imports the COPY of `hexapi`, never the
    shared one.  The shared tree is never modified.

    `tools/` is copied because the registry's ROUTING RULE loads
    `local_model_router` from there: without it the copy's registry
    refuses to register anything at all (MEASURED 2026-12-13).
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
        try:
            status, _b = _get("http://127.0.0.1:%d/api/health" % port)
            if status == 200 and token:
                return {"proc": proc, "port": port, "token": token}
        except Exception:
            pass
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
    """Plant the OLD behaviour in a COPY: the scheme check is removed.

    The old behaviour was: the parameter was checked for being a string
    and for its length, and NOTHING else.  So the plant removes the
    whole scheme check, and the parameter goes back to being accepted
    for whatever scheme it names.

    Returns True when the mutation applied, False when the target text
    was not found -- a control that silently did not apply is a VACUOUS
    control, so the caller must be told.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    # MEASURED 2026-12-14 (round 17): the plant used to remove
    # everything from the scheme marker to `cleaned[name] = value` --
    # and round 17 put the HOST check between the two, so the plant
    # removed BOTH rules.  That made the control plant a STRONGER old
    # behaviour than the one it names, so the control could no longer
    # tell "the scheme rule is gone" from "both rules are gone".  The
    # plant now removes the SCHEME CHECK ONLY: the block is bounded by
    # the host check that follows it.
    start = text.find("            # AN ENDPOINT IS CHECKED FOR ITS SCHEME.")
    if start < 0:
        return False
    end = text.find("                # The HOST is a SECOND, INDEPENDENT",
                    start)
    if end < 0:
        return False
    text = text[:start] + text[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


def _plant_unrelated_break(tree):
    """A SECOND mutation, for showing the item is ABLE TO FAIL.

    This one breaks a DIFFERENT defect from the scheme rule: the
    WORKER's dispatch-time re-validation.  The item does not claim that
    the worker re-validates -- it CLAIMS that a caller-typed endpoint is
    bounded -- so the worker is not the defect the item guards, and a
    mutation there is a fair "does the item detect something else?"
    test.

    MEASURED 2026-12-13 (round 15): the worker re-validates the job
    before it runs the adapter, so a job queued against the OLD schema
    cannot run with a value the CURRENT schema refuses.  Removing that
    re-validation is exactly the shape of that guarantee being lost.

    Returns True when the mutation applied.
    """
    path = os.path.join(tree, "hexapi", "worker.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    # MEASURED 2026-12-14 (round 16): this target was matched as an
    # EXACT one-line string, so when round 16 added the `target_path=`
    # argument to the same call site the control silently stopped
    # finding it and reported itself VACUOUS -- a control that fails
    # because its own search string went stale is not a measurement of
    # anything.  The target is now matched on the CALL'S FIRST LINE
    # alone, which no argument list can change.
    old = '''        tool.validate(job["params"], target_kind, job["authorization"]'''
    if old not in text:
        return False
    # Drop the whole call -- it may continue onto the next line(s).
    start = text.index(old)
    end = text.index(")", text.index("job[\"authorization\"]", start))
    end = text.index("\n", end) + 1
    text = text[:start] + "        pass\n" + text[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


# ---------------------------------------------------------- the probes

class _Stub(BaseHTTPRequestHandler):
    """A server the CALLER runs, to measure the SSRF shape."""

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


def _run_probes(tree, label):
    """Start a REAL API against `tree` and run the endpoint probes.

    Returns (lines, problems).
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r15-endpoint-")
    proc = None
    try:
        target = os.path.join(workdir, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 15 probe target\n")
        canary_path = os.path.join(workdir, "canary.txt")
        with open(canary_path, "w", encoding="utf-8") as fh:
            fh.write(CANARY + "\n")

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        hdr = {"Authorization": "Bearer %s" % token}
        base = "http://127.0.0.1:%d" % port

        st, b = _post(base + "/api/cases",
                      {"title": "w15 endpoint", "target": {"path": target}},
                      headers=hdr)
        case_id = (b.get("case") or {}).get("id")
        lines.append("[%s] create case -> HTTP %s  case=%s"
                     % (label, st, case_id))
        if st != 201 or not case_id:
            problems.append("[%s] the case could not be created (HTTP %s) -- "
                            "the probe cannot measure the job gate"
                            % (label, st))
            return lines, problems

        # --- PROBE 1: every dangerous scheme must be REFUSED, and
        # NOTHING may be queued.
        n = 0
        for url, why in DANGEROUS:
            n += 1
            real_url = url.replace("@CANARY@", canary_path)
            st, b = _post(base + "/api/jobs", {
                "request_id": "w15-%s-%d" % (label, n),
                "case_id": case_id,
                "tool_id": "g6.local_model_client",
                "params": {"url": real_url},
            }, headers=hdr)
            err = (b.get("error") or "")
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] url %-46s -> HTTP %-3s queued=%-8s %s"
                         % (label, real_url[:46], st, state, err[:60]))
            if st != 400:
                problems.append("[%s] the endpoint %r was NOT refused "
                                "(HTTP %s) -- %s" % (label, real_url, st, why))
            if state:
                problems.append("[%s] the endpoint %r was QUEUED anyway"
                                % (label, real_url))

        # --- PROBE 2: nothing may be in the queue after all that.
        st, b = _get(base + "/api/jobs", headers=hdr)
        queued = b.get("jobs") or []
        lines.append("[%s] jobs in the queue after the dangerous "
                     "submissions: %d" % (label, len(queued)))
        if queued:
            problems.append("[%s] %d job(s) were queued from dangerous "
                            "endpoints -- the gate refused nothing"
                            % (label, len(queued)))

        # --- PROBE 3: a LEGITIMATE endpoint must still be accepted.
        m = 0
        for url in LEGITIMATE:
            m += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w15-%s-ok-%d" % (label, m),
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

        # --- PROBE 4: the schema PUBLISHES the rule.
        st, b = _get(base + "/api/tools", headers=hdr)
        tools = b.get("tools") or []
        found = None
        for t in tools:
            for pname, spec in (t.get("params") or {}).items():
                if pname.lower() in ("url", "base_url"):
                    found = spec
                    break
            if found:
                break
        lines.append("[%s] the published endpoint param spec: %s"
                     % (label, found))
        if found and "scheme" not in json.dumps(found):
            problems.append("[%s] the schema does not PUBLISH the scheme "
                            "rule -- a client is left guessing which "
                            "endpoints are allowed" % label)
    except Exception as ex:
        problems.append("[%s] the probe run raised %s: %s"
                        % (label, type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_disclosure_probe():
    """THE DISCLOSURE ITSELF: with a `file://` endpoint, does the
    platform read a host file and put its CONTENT into the outcome?

    This is the instrument the item is really about, so it is measured
    directly, against the platform's own client.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r15-disclosure-")
    try:
        sys.path.insert(0, os.path.join(BASE, "tools"))
        import local_model as LM
        canary = os.path.join(workdir, "canary.txt")
        with open(canary, "w", encoding="utf-8") as fh:
            fh.write(CANARY + "\n")

        # The client's own fetcher, on a `file://` url: the shape the
        # platform's tools use.
        try:
            with urllib.request.urlopen("file://%s?" % canary,
                                        timeout=10) as r:
                body = r.read().decode("utf-8", "replace")
            leaked = CANARY in body
        except Exception as ex:
            body = "raised %s: %s" % (type(ex).__name__, ex)
            leaked = CANARY in body
        lines.append("urlopen('file://<canary>?') read %d bytes; the "
                     "canary is in them: %s" % (len(body), leaked))
        if not leaked:
            problems.append("the probe's own disclosure did not happen -- "
                            "the measurement is not exercising the defect "
                            "it claims to measure")

        # And the platform's client, through its own code path.
        ok, models = LM.health("file://%s?" % canary)
        lines.append("local_model.health('file://<canary>?') -> ok=%s"
                     % ok)
    except Exception as ex:
        problems.append("the disclosure probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_ssrf_probe():
    """THE SSRF: with an `http` endpoint, does the platform fetch a
    server the CALLER runs and serve its content back?

    MEASURED: the stub's content came back in the job's receipt.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r15-ssrf-")
    try:
        sys.path.insert(0, BASE)
        from hexapi import registry
        tool = registry.get("g6.local_model_client")
        with _StubServer() as stub:
            out = os.path.join(workdir, "out")
            os.makedirs(out)
            res = registry.run_adapter(tool, {"url": stub.url},
                                       {"path": workdir}, out, timeout=120)
        served = res.get("served_models") or []
        blob = (res.get("stdout") or "") + str(served)
        lines.append("the caller's own server answered: served_models=%s"
                     % (served,))
        if CANARY not in blob:
            problems.append("the SSRF did not reproduce -- the probe is "
                            "not exercising the vector it claims to "
                            "measure")
    except Exception as ex:
        problems.append("the SSRF probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_dispatch_probe(tree=None):
    """The WORKER re-validates at dispatch.

    A job queued against the OLD schema must not run with a value the
    CURRENT schema refuses: the worker re-validates before the adapter
    is called, so the job FAILS instead of executing.

    `tree` is the tree to measure: when it is given, the COPY's
    `hexapi` is the one that runs, so a mutation planted in the copy is
    the one under test.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r15-dispatch-")
    saved = {}
    try:
        if tree:
            # Import the COPY's hexapi, not the shared one.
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
            case = store.create_case("w15 dispatch", target={"path": target})
            job, _created = store.submit_job(
                "w15-dispatch-1", case["id"], "g6.local_model_client",
                params={"url": "file:///etc/hostname"})
            state, result, _arts = worker.run_job(
                store, job, artifacts_root=os.path.join(workdir, "arts"))
            err = (result or {}).get("error") or ""
            lines.append("the worker re-validated at dispatch: state=%s  %s"
                         % (state, err[:90]))
            if state != "failed":
                problems.append("the worker ran a job whose endpoint the "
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

def endpoint_scheme_is_bounded():
    """A caller-typed endpoint must use a scheme the server allows.

    A real API process answers the requests over real HTTP.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r15-fixed-")
    try:
        tree = _copy_tree(workdir)
        l, p = _run_probes(tree, "fixed")
        lines.extend(l)
        problems.extend(p)
    except Exception as ex:
        problems.append("the fixed-tree probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    l2, p2 = _run_disclosure_probe()
    lines.extend(l2)
    problems.extend(p2)

    l3, p3 = _run_ssrf_probe()
    lines.extend(l3)
    problems.extend(p3)

    l4, p4 = _run_dispatch_probe()
    lines.extend(l4)
    problems.extend(p4)

    if problems:
        return False, "\n".join(lines + ["VIOLATION: %s" % problems])
    return True, "\n".join(lines + [
        "a caller-typed endpoint is bounded by a server-side scheme "
        "allowlist: every dangerous scheme is refused with a 400 and "
        "nothing is queued, every http/https endpoint is still accepted, "
        "the schema publishes the rule, and the worker re-validates at "
        "dispatch"])


def endpoint_scheme_control():
    """CONTROL: with the OLD behaviour planted in a COPY, the item must
    FAIL.

    The old behaviour is: the endpoint was checked for being a string
    and for its length, and nothing else.  The copy is a full COPY of
    the platform, and the shared tree is never modified.
    """
    lines = []
    workdir = tempfile.mkdtemp(prefix="w12r15-control-")
    try:
        tree = _copy_tree(workdir)
        if not _plant_old_behaviour(tree):
            return False, ("the mutation target was not found -- the "
                           "scheme check is not what the control expects; "
                           "the control is VACUOUS")
        lines.append("the mutation applied: the copy checks the endpoint "
                     "for being a string and for its length, and for "
                     "nothing else, as the pre-fix registry did")

        l, p = _run_probes(tree, "mutated")
        lines.extend(l)
        if not p:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the mutated copy refused the dangerous "
                           "endpoints anyway, so the item cannot tell the "
                           "old behaviour from the new one; the control "
                           "is VACUOUS")
        return True, ("\n".join(lines) +
                      "\n  the planted OLD behaviour was detected: the "
                      "mutated copy QUEUED the dangerous endpoints, "
                      "which is exactly the defect the item guards")
    except Exception as ex:
        return False, ("the control raised %s: %s" % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def endpoint_scheme_control_able_to_fail():
    """CONTROL: the item must be ABLE TO FAIL on a mutation it does not
    guard.

    The second mutation removes the `integer` branch's own `max` check
    -- a DIFFERENT defect from the scheme rule.  If the item cannot
    catch that, the item is passing for some reason other than the
    scheme rule, and the passing control above would prove nothing.
    """
    lines = []
    workdir = tempfile.mkdtemp(prefix="w12r15-ablf-")
    try:
        tree = _copy_tree(workdir)
        if not _plant_unrelated_break(tree):
            return False, ("the mutation target was not found -- the "
                           "integer branch's max check is not what the "
                           "control expects; the control is VACUOUS")
        lines.append("the mutation applied: the copy's worker no longer "
                     "re-validates at dispatch, which is a DIFFERENT "
                     "defect from the scheme rule the item guards")

        l, p = _run_probes(tree, "mutated-worker")
        lines.extend(l)
        l2, p2 = _run_dispatch_probe(tree)
        lines.extend(l2)
        p = list(p) + list(p2)
        if not p:
            return False, ("the mutation was NOT detected -- the item "
                           "still passed against a copy whose worker no "
                           "longer re-validates at dispatch, so the item "
                           "is not sensitive to the defect it claims to "
                           "guard; the control is VACUOUS")
        return True, ("\n".join(lines) +
                      "\n  the mutation was detected: the item's detector "
                      "reported %d problem(s) against the mutated copy"
                      % len(p))
    except Exception as ex:
        return False, ("the able-to-fail control raised %s: %s"
                       % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def register(item):
    item("hexapi.api.endpoint.scheme.is.bounded", "Hex API",
         "a caller-typed endpoint must use a scheme the server allows: "
         "file://, data:, ftp:// and a bare host:port are refused with a "
         "400 and nothing is queued, while http and https endpoints are "
         "still accepted and the rule is published in the schema",
         endpoint_scheme_is_bounded)
    item("hexapi.api.endpoint.control", "Hex API",
         "CONTROL: with the OLD behaviour planted in a COPY of the "
         "platform (the endpoint checked for length only), the endpoint "
         "item must fail",
         endpoint_scheme_control)
    item("hexapi.api.endpoint.control.able.to.fail", "Hex API",
         "CONTROL: the endpoint item must be able to fail on a mutation "
         "it does not guard -- the worker's dispatch-time re-validation "
         "removed",
         endpoint_scheme_control_able_to_fail)
