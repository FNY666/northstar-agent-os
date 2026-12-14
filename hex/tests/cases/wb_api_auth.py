#!/usr/bin/env python3
"""The platform API must require a token, and the token must stay secret.

Round 9 (2026-12-12) closed the last item of the section 15.6 threat
note: the API had NO authentication, so any process on this host could
create cases and queue jobs.  Round 8 removed the off-host exposure
(loopback bind) and the web-page exposure (no wildcard CORS); this
removes the local-process exposure.

WHAT THESE ITEMS GUARD
----------------------
A guard that only reads the source proves the SOURCE says the right
thing.  The hazard is the RUNNING server, so every item here starts a
REAL `platform-api.py` on a free port and probes it over HTTP:

  * a request with NO token is refused (401);
  * a request with a WRONG token is refused (401);
  * a request with the CORRECT token is answered (200);
  * the token NEVER appears in any response body or header -- not in
    the 200, not in the 401, not in the `WWW-Authenticate` header, and
    not in the startup log;
  * `/api/health` stays reachable without a token, and carries no
    sensitive data;
  * the workbench on its own port still works END TO END through its
    proxy -- and the BROWSER never sees the token.

MUTATION CONTROLS
-----------------
Each guard has a control that shows the guard can go RED:

  * `--no-auth` -> the API answers everything to everybody, so the
    "no token is refused" guard must fail;
  * a COPY of `platform-api.py` with the gate removed -> same;
  * a COPY whose 401 body ECHOES the presented token -> the "the token
    never appears in a response" guard must fail.

The controls run against a COPY, never the shared tree.

WHY `/api/health` IS PUBLIC
----------------------------
The health payload is a readiness report: storage writable, worker
alive, queue depth, and the counts of registered tools and walkthrough
items.  It names no case, no job, no sample, no path and no analyst
activity.  Leaving it open is what lets the workbench say "the API is
up, the worker is down" without handing the secret to the browser,
and it keeps the endpoint usable by a monitor that has no business
holding the token.  The item asserts that claim rather than asserting
it in prose: the health body is checked for the fields that would make
it sensitive.

THE TOKEN IS NEVER PRINTED
---------------------------
No item in this file prints the token, and no failure message carries
it.  The token is compared, and the comparison's result is reported.
"""

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
API_SCRIPT = os.path.join(BASE, "platform-api.py")
WORKBENCH = os.path.join(BASE, "workbench")
SERVE_SCRIPT = os.path.join(WORKBENCH, "serve.py")

if BASE not in sys.path:
    sys.path.insert(0, BASE)
import api_auth                                       # noqa: E402


# ------------------------------------------------------------- helpers

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _get(url, headers=None, timeout=10, method="GET", body=None):
    """(status, headers, body) -- never raises."""
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode(
                "utf-8", "replace")
    except urllib.error.HTTPError as ex:
        try:
            text = ex.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        return ex.code, dict(ex.headers or {}), text
    except Exception as ex:
        return 0, {}, "ERROR: %s" % ex


def _start_api(script=API_SCRIPT, extra=None, port=None, db=None,
               token_file=None, workdir=None):
    """Start a REAL platform API on a free port; return (proc, port, dir)."""
    workdir = workdir or tempfile.mkdtemp(prefix="w10-auth-")
    port = port or _free_port()
    db = db or os.path.join(workdir, "hex.db")
    token_file = token_file or os.path.join(workdir, "api-token")
    cmd = [sys.executable, script, "--port", str(port), "--db", db,
           "--auth-token-file", token_file]
    cmd += list(extra or [])
    env = dict(os.environ)
    env["PYTHONPATH"] = BASE + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(cmd, cwd=BASE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    for _ in range(120):
        status, _h, _b = _get("http://127.0.0.1:%d/api/health" % port,
                              timeout=2)
        if status == 200:
            return proc, port, workdir
        if proc.poll() is not None:
            break
        time.sleep(0.25)
    out = ""
    try:
        out = proc.stdout.read() or ""
    except Exception:
        pass
    proc.kill()
    raise RuntimeError("the platform API did not come up on port %d:\n%s"
                       % (port, out[-1500:]))


def _start_workbench(api_port, token_file, port=None, workbench=SERVE_SCRIPT):
    """Start a REAL workbench proxy in front of `api_port`."""
    port = port or _free_port()
    cmd = [sys.executable, workbench, "--port", str(port),
           "--api", "http://127.0.0.1:%d" % api_port,
           "--platform-root", BASE,
           "--api-token-file", token_file]
    env = dict(os.environ)
    env["PYTHONPATH"] = BASE + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(cmd, cwd=os.path.dirname(workbench),
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    for _ in range(120):
        status, _h, _b = _get("http://127.0.0.1:%d/healthz" % port,
                              timeout=2)
        if status == 200:
            return proc, port
        if proc.poll() is not None:
            break
        time.sleep(0.25)
    out = ""
    try:
        out = proc.stdout.read() or ""
    except Exception:
        pass
    proc.kill()
    raise RuntimeError("the workbench did not come up on port %d:\n%s"
                       % (port, out[-1500:]))


def _stop(proc):
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _copy_api(dest_dir):
    """A COPY of platform-api.py, so a planted defect never touches the
    shared tree."""
    dest = os.path.join(dest_dir, "platform-api.py")
    shutil.copy2(API_SCRIPT, dest)
    return dest


# ------------------------------------------------------ the four guards

def _guard_missing_token():
    """A request with NO token must be refused with 401.

    Every route except `/api/health` is behind the gate.  The routes
    checked here are the ones that can CHANGE something (POST) and the
    ones that READ the platform's content (GET).
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        token_file = os.path.join(workdir, "api-token")
        routes = [("GET", "/api/state"), ("GET", "/api/tools"),
                  ("GET", "/api/notes/hex-api-contract.md"),
                  ("GET", "/api/cases"), ("GET", "/api/jobs"),
                  ("GET", "/api/activity"), ("GET", "/api/walkthrough/catalog")]
        bad = []
        for method, route in routes:
            st, headers, _b = _get("http://127.0.0.1:%d%s" % (port, route),
                                   method=method)
            if st != 401:
                bad.append("%s %s -> %s (expected 401)" % (method, route, st))
        # A WRITE must be refused too: the gate is not only about reads.
        st, _h, _b = _get("http://127.0.0.1:%d/api/cases" % port,
                          method="POST",
                          headers={"Content-Type": "application/json"},
                          body=json.dumps({"title": "w10 auth guard",
                                           "target": {"kind": "file",
                                                      "path": "/etc/hostname"}}))
        if st != 401:
            bad.append("POST /api/cases -> %s (expected 401)" % st)
        if bad:
            return False, ("these routes answered without a token: %s"
                           % "; ".join(bad))
        # The 401 must say what to do.
        st, headers, _b = _get("http://127.0.0.1:%d/api/state" % port)
        if "www-authenticate" not in {k.lower() for k in headers}:
            return False, ("the 401 carried no WWW-Authenticate header, so a "
                           "client is not told how to authenticate")
        return True, ("%d routes plus a write all answered 401 without a "
                      "token, with a WWW-Authenticate header"
                      % (len(routes) + 1))
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _guard_wrong_token():
    """A request with a WRONG token must be refused with 401.

    A wrong token must be refused the same way a missing one is -- and
    the response must not say WHICH part was wrong.
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        wrong = "0" * 64
        st, _h, body = _get("http://127.0.0.1:%d/api/state" % port,
                            headers={"Authorization": "Bearer " + wrong})
        if st != 401:
            return False, ("a wrong token was answered %s, expected 401"
                           % st)
        try:
            payload = json.loads(body)
        except Exception:
            return False, "the 401 body is not JSON: %r" % body[:200]
        err = str(payload.get("error") or "")
        if "wrong token" in err.lower():
            return False, ("the 401 says the token was WRONG -- a client "
                           "that can tell 'wrong' from 'missing' learns "
                           "which part of its guess was wrong: %r" % err)
        st2, _h2, _b2 = _get("http://127.0.0.1:%d/api/state" % port)
        st3, _h3, body3 = _get("http://127.0.0.1:%d/api/state" % port,
                               headers={"Authorization": "Bearer " + wrong})
        if (st2, st3) != (401, 401):
            return False, ("the missing-token and wrong-token responses "
                           "differ in status: %s vs %s" % (st2, st3))
        return True, ("a wrong token was answered 401, the same as a "
                      "missing one, and the body does not say which part "
                      "was wrong")
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _guard_correct_token():
    """The CORRECT token must get through, on the routes that matter."""
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        token = api_auth.read_token(os.path.join(workdir, "api-token"))
        if not token:
            return False, "the API did not create a token file"
        hdr = {"Authorization": "Bearer " + token}
        bad = []
        for route in ("/api/state", "/api/tools", "/api/cases", "/api/jobs",
                      "/api/walkthrough/catalog", "/api/health"):
            st, _h, _b = _get("http://127.0.0.1:%d%s" % (port, route),
                              headers=hdr)
            if st != 200:
                bad.append("%s -> %s" % (route, st))
        if bad:
            return False, ("the correct token was refused on: %s"
                           % "; ".join(bad))
        # The token must work in the X-Hex-Token header too, and must
        # NOT work as a query parameter (a query string lands in logs).
        st, _h, _b = _get("http://127.0.0.1:%d/api/state" % port,
                          headers={"X-Hex-Token": token})
        if st != 200:
            return False, ("the correct token in the X-Hex-Token header was "
                           "refused: %s" % st)
        st, _h, _b = _get("http://127.0.0.1:%d/api/state?token=%s"
                          % (port, token))
        if st != 401:
            return False, ("the token in a QUERY STRING was accepted "
                           "(%s); a query string lands in proxy logs, "
                           "browser history and Referer headers"
                           % st)
        return True, ("the correct token was accepted on 6 routes and in "
                      "the X-Hex-Token header, and was refused in a query "
                      "string")
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _guard_token_never_leaks():
    """The token must not appear in ANY response body or header.

    Checked over the routes and the three cases (no token, wrong token,
    right token), because a leak in the 401 is the most likely one: an
    error handler that echoes what it was given is a common mistake.
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        token_file = os.path.join(workdir, "api-token")
        token = api_auth.read_token(token_file)
        if not token:
            return False, "the API did not create a token file"
        wrong = "wrong-token-value"
        cases = [("no token", {}),
                 ("wrong token", {"Authorization": "Bearer " + wrong}),
                 ("right token", {"Authorization": "Bearer " + token})]
        routes = ["/api/state", "/api/tools", "/api/health",
                  "/api/cases", "/api/jobs", "/api/activity",
                  "/api/walkthrough/catalog", "/api/notes/hex-api-contract.md"]
        leaks = []
        for name, hdr in cases:
            for route in routes:
                st, headers, body = _get(
                    "http://127.0.0.1:%d%s" % (port, route), headers=hdr)
                blob = body + "\n" + "\n".join(
                    "%s: %s" % (k, v) for k, v in headers.items())
                if token in blob:
                    leaks.append("%s %s" % (name, route))
                if wrong in blob and name == "no token":
                    leaks.append("%s %s (echoed a token it never had)"
                                 % (name, route))
        # The startup log must not carry the token either.
        log = ""
        try:
            proc.terminate()
            proc.wait(timeout=10)
            log = proc.stdout.read() or ""
        except Exception:
            pass
        proc = None
        if token in log:
            leaks.append("the startup log")
        if leaks:
            return False, ("the token appeared in: %s" % "; ".join(leaks))
        return True, ("the token appeared in none of %d route/case "
                      "combinations, and not in the startup log"
                      % (len(routes) * len(cases)))
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _check_health_payload(payload):
    """The /api/health body check, on a payload.

    Split out from the guard so that a CONTROL can hand it a PLANTED
    payload and show the check is able to fail -- a guard that is only
    ever run against the live API cannot distinguish "it passes" from
    "it cannot fail".
    """
    # The fields health is ALLOWED to carry.
    allowed_top = {"ok", "api_version", "schema_version", "time",
                   "storage", "worker", "queue", "tools_registered",
                   "walkthrough_items"}
    # MEASURED 2026-12-13: another window added a `scopes` block to
    # /api/health at 21:57 (hexapi/api.py -> scope_table.describe_table),
    # so this guard's strict top-level allow-list went red on a NEW API
    # SURFACE rather than on a leak.  The block is the grant table's
    # SHAPE -- how many tokens hold a grant and WHICH SCOPE NAMES
    # exist -- and its own author says "No token and no digest is
    # reported".  So the field is allowed, but it is checked against the
    # same leak rules as the rest of the body: no token, no digest, no
    # grant.
    allowed_top.add("scopes")
    extra = set(payload) - allowed_top
    if extra:
        return False, ("the health payload carries fields outside the "
                       "readiness set: %s" % sorted(extra))
    # The storage block names the DATABASE path.  That is a local
    # path, not a sample or a case; it is allowed, but it must not
    # be a path into the sample tree.
    storage = payload.get("storage") or {}
    path = str(storage.get("path") or "")
    if "/samples/" in path or "/targets/" in path:
        return False, ("the health payload names a sample path: %r" % path)
    blob = json.dumps(payload)
    for needle in ("\"cases\"", "\"jobs\"", "\"content\"", "\"note\"",
                   "api-token", "Bearer"):
        if needle in blob:
            return False, ("the health payload contains %r -- it is "
                           "carrying more than readiness" % needle)
    # The scopes block must carry the SHAPE only: a token COUNT and
    # scope NAMES.  A digest or a token in here would be a leak, and
    # the allow-list alone would not catch it.
    scopes = payload.get("scopes")
    if scopes is not None:
        if not isinstance(scopes, dict):
            return False, ("the health payload's scopes block is not "
                           "an object: %r" % (scopes,))
        sub = set(scopes) - {"path", "tokens", "scopes"}
        if sub:
            return False, ("the scopes block carries fields outside "
                           "the shape set: %s" % sorted(sub))
        n = scopes.get("tokens")
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            return False, ("the scopes block's token count is not a "
                           "non-negative integer: %r" % (n,))
        for name in (scopes.get("scopes") or []):
            if not isinstance(name, str):
                return False, ("the scopes block lists a non-string "
                               "scope name: %r" % (name,))
        # A DIGEST is not a credential, but the grant table's keys
        # ARE digests and there is no reason for one to be in a
        # public readiness payload.  The scope module's own probe
        # checks the same thing on the authenticated call.
        for hexish in re.findall(r"\b[0-9a-f]{64}\b", json.dumps(scopes)):
            return False, ("the scopes block carries a sha-256 digest: "
                           "%s..." % hexish[:12])
    return True, ("the health payload carries only the readiness fields "
                  "(%d top-level keys)" % len(payload))


def _control_health_scopes_block_leaks():
    """CONTROL: the WIDENED health check must still REJECT a scopes
    block that carries a digest.

    The allow-list was widened on 2026-12-13 to admit the `scopes`
    block another window added to /api/health.  A widened allow-list is
    a weaker guard unless the widening is shown to be BOUNDED: this
    control plants a sha-256 digest inside the scopes block and shows
    the check catches it.  Without it, "scopes is allowed" would be an
    unbounded hole through which a grant table's keys could leak.
    """
    digest = hashlib.sha256(b"w10-planted-token").hexdigest()
    planted = {"ok": True, "api_version": "hex-api-v1",
               "schema_version": 1, "time": "2026-12-13 00:00:00",
               "storage": {"writable": True, "path": "/tmp/hex.db",
                           "schema_version": 1},
               "worker": {"available": True, "last_seen_s": 0.1},
               "queue": {"queued": 0, "running": 0, "succeeded": 0,
                         "failed": 0, "cancelled": 0, "total": 0},
               "tools_registered": 43, "walkthrough_items": 0,
               "scopes": {"path": "/tmp/scopes.json", "tokens": 1,
                          "scopes": ["tools:run"],
                          "grants": {digest: ["tools:run"]}}}
    ok, why = _check_health_payload(planted)
    if ok:
        return False, ("the health check ACCEPTED a scopes block carrying "
                       "a sha-256 digest (%s...) -- the widened allow-list "
                       "is not bounded" % digest[:12])
    # And the CLEAN shape must still pass, so the control is showing
    # the check's discrimination rather than its blanket refusal.
    clean = dict(planted)
    clean["scopes"] = {"path": "/tmp/scopes.json", "tokens": 1,
                       "scopes": ["tools:run"]}
    ok2, why2 = _check_health_payload(clean)
    if not ok2:
        return False, ("the health check REJECTED the clean scopes shape "
                       "as well (%s) -- the control is not discriminating" % why2)
    return True, ("the widened health check rejected a scopes block with a "
                  "digest and accepted the clean shape")


def _guard_health_is_public_and_harmless():
    """`/api/health` is reachable without a token, and carries nothing
    sensitive.

    The claim is checked, not asserted in prose: the body is inspected
    for the fields that WOULD make it sensitive -- a case id, a job id,
    a sample path, a note's content, a token.
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        st, _h, body = _get("http://127.0.0.1:%d/api/health" % port)
        if st != 200:
            return False, ("/api/health answered %s without a token, "
                           "expected 200" % st)
        try:
            payload = json.loads(body)
        except Exception:
            return False, "the health body is not JSON: %r" % body[:200]
        ok, why = _check_health_payload(payload)
        if not ok:
            return False, why
        return True, ("the health payload answered without a token and "
                      "carries only the readiness fields (%d top-level "
                      "keys)" % len(payload))
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _guard_token_file_not_served():
    """The TOKEN FILE must not be readable through ANY API route.

    The token lives at `<platform root>/work/hex/api-token`.  The API
    serves documents through `/api/notes/<name>`, and the state payload
    lists what it serves -- so a token file that fell inside one of the
    document globs would be readable by anyone who could read a
    document.  The globs are `notes/*.md`, `platform-update-proposals-
    *.md`, `*-brief-*.md` and `*.md`, and `work/hex/api-token` is in
    none of them -- but "is in none of them" is a claim about a
    directory layout, so it is CHECKED here.
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api()
        token_file = os.path.join(workdir, "api-token")
        token = api_auth.read_token(token_file)
        if not token:
            return False, "the API did not create a token file"
        # The state payload lists the documents; the token file must
        # not be among them.
        st, _h, body = _get("http://127.0.0.1:%d/api/state" % port,
                            headers={"Authorization": "Bearer " + token})
        if st != 200:
            return False, "the state payload answered %s" % st
        if "api-token" in body:
            return False, ("the state payload names the token file -- it "
                           "is inside a served directory")
        # And the fetch route must not serve it, by any spelling.
        for name in ("api-token", "../work/hex/api-token",
                     "..%2fwork%2fhex%2fapi-token"):
            st, _h, _b = _get("http://127.0.0.1:%d/api/notes/%s"
                              % (port, name),
                              headers={"Authorization": "Bearer " + token})
            if st == 200:
                return False, ("the notes route served %r with a 200 -- the "
                               "token file is readable" % name)
        return True, ("the state payload does not name the token file and "
                      "the notes route refused it in three spellings")
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _guard_workbench_end_to_end():
    """The workbench must still work END TO END, and the BROWSER must
    never see the token.

    The six endpoints the round-8 brief named must all answer 200
    through the proxy, and neither a response nor the page source may
    contain the token.
    """
    api = wb = None
    workdir = None
    try:
        api, port, workdir = _start_api()
        token_file = os.path.join(workdir, "api-token")
        token = api_auth.read_token(token_file)
        wb, wb_port = _start_workbench(port, token_file)
        routes = ["/", "/api/state", "/api/tools", "/api/health",
                  "/api/walkthrough/catalog", "/catalogue-audit.json"]
        bad = []
        for route in routes:
            st, headers, body = _get("http://127.0.0.1:%d%s" % (wb_port,
                                                                  route))
            if st != 200:
                bad.append("%s -> %s" % (route, st))
                continue
            blob = body + "\n" + "\n".join("%s: %s" % (k, v)
                                           for k, v in headers.items())
            if token and token in blob:
                bad.append("%s LEAKED the token" % route)
        if bad:
            return False, ("the workbench proxy: %s" % "; ".join(bad))
        # The page source itself must not carry it either.
        st, _h, page = _get("http://127.0.0.1:%d/" % wb_port)
        if token and token in page:
            return False, "the page source contains the token"
        return True, ("all %d endpoints answered 200 through the proxy and "
                      "the token appeared in none of them" % len(routes))
    finally:
        for p in (wb, api):
            if p:
                _stop(p)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


# ------------------------------------------------- the mutation controls

def _control_no_auth_flag():
    """CONTROL: with `--no-auth` the API must answer EVERYONE.

    Otherwise the "no token is refused" guard is measuring nothing --
    it would pass against an API that never asked for a token at all.
    """
    proc = port = workdir = None
    try:
        proc, port, workdir = _start_api(extra=["--no-auth"])
        st, _h, _b = _get("http://127.0.0.1:%d/api/state" % port)
        if st == 401:
            return False, ("with --no-auth the API still answered 401 -- "
                           "the rollback flag does not roll back, so the "
                           "no-token guard would pass for the wrong reason")
        return True, ("with --no-auth the API answered %s to a request "
                      "with NO token, so the no-token guard is measuring "
                      "something real" % st)
    finally:
        if proc:
            _stop(proc)
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)


def _control_gate_removed():
    """CONTROL: with the gate REMOVED from a COPY, the no-token guard
    must go RED.

    This is the control for the control: it proves the guard reads the
    gate, not something else that happens to answer 401.
    """
    workdir = tempfile.mkdtemp(prefix="w10-auth-mut-")
    proc = port = None
    try:
        copy = _copy_api(workdir)
        with open(copy, encoding="utf-8") as fh:
            text = fh.read()
        # Remove the gate by not wrapping the handler.
        old = "    if token:\n        handler = make_auth_handler(handler, token)\n"
        if old not in text:
            return False, ("the mutation target was not found in %s -- the "
                           "gate has been reworded and this control is now "
                           "VACUOUS" % copy)
        text = text.replace(old, "    # MUTATION: the gate is not applied\n")
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(text)
        proc, port, _wd = _start_api(script=copy)
        st, _h, _b = _get("http://127.0.0.1:%d/api/state" % port)
        if st == 401:
            return False, ("with the gate removed the API STILL answered "
                           "401 -- the guard is not reading the gate")
        return True, ("with the gate removed the API answered %s to a "
                      "request with no token, so the guard reads the gate"
                      % st)
    finally:
        if proc:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)


def _control_echoed_token():
    """CONTROL: a 401 that ECHOES THE SERVER'S OWN TOKEN must be caught
    by the no-leak guard.

    The no-leak guard is the easiest guard in this file to write
    vacuously -- it can pass simply because it never looks at the right
    place.  This control plants the realistic leak: the server's
    rejection carries the secret it was supposed to protect, the way a
    "expected token: X" debug message does.

    The leak is planted on the NO-TOKEN path, because that is the path
    a rejection actually takes: a request that presents the RIGHT
    token is answered 200 and never reaches the rejection at all.
    """
    workdir = tempfile.mkdtemp(prefix="w10-auth-leak-")
    proc = port = None
    try:
        copy = _copy_api(workdir)
        with open(copy, encoding="utf-8") as fh:
            text = fh.read()
        old = ('            body = json.dumps({\n'
               '                "ok": False,\n'
               '                "error": "authentication required",\n'
               '                "detail": {"reason": reason},\n'
               '            }, ensure_ascii=False).encode("utf-8")\n')
        if old not in text:
            return False, ("the mutation target was not found in %s -- the "
                           "rejection has been reworded and this control is "
                           "now VACUOUS" % copy)
        # The planted leak: the rejection carries the server's own token.
        new = ('            body = json.dumps({\n'
               '                "ok": False,\n'
               '                "error": "authentication required",\n'
               '                "detail": {"reason": reason,\n'
               '                           "expected": token},\n'
               '            }, ensure_ascii=False).encode("utf-8")\n')
        text = text.replace(old, new)
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(text)
        proc, port, wd = _start_api(script=copy)
        token = api_auth.read_token(os.path.join(wd, "api-token"))
        if not token:
            return False, "the copied API did not create a token file"
        st, _h, body = _get("http://127.0.0.1:%d/api/state" % port)
        if st != 401:
            return False, ("the copied API answered %s, expected 401" % st)
        if token not in body:
            return False, ("the planted leak did not leak -- the control "
                           "is measuring nothing")
        return True, ("the planted leak put the server's own token in the "
                      "401 body, so the no-leak guard can see a leak when "
                      "there is one")
    finally:
        if proc:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------- items

def register(item):
    item("wb.api.auth.missing.token", "Hex workbench",
         "the API must REFUSE a request with no token: every route but "
         "/api/health answers 401, including a write",
         _guard_missing_token)
    item("wb.api.auth.wrong.token", "Hex workbench",
         "the API must REFUSE a request with a wrong token, and must not "
         "say which part of the guess was wrong",
         _guard_wrong_token)
    item("wb.api.auth.correct.token", "Hex workbench",
         "the CORRECT token must be accepted, and must be refused in a "
         "query string",
         _guard_correct_token)
    item("wb.api.auth.token.never.leaks", "Hex workbench",
         "the token must appear in NO response body or header, and not in "
         "the startup log",
         _guard_token_never_leaks)
    item("wb.api.auth.health.public", "Hex workbench",
         "/api/health is reachable without a token and carries only "
         "readiness facts",
         _guard_health_is_public_and_harmless)
    item("wb.api.auth.control.health.scopes.leaks", "Hex workbench",
         "CONTROL: a scopes block carrying a sha-256 digest must be "
         "REJECTED by the widened health check, or the allow-list "
         "widened for it is an unbounded hole",
         _control_health_scopes_block_leaks)
    item("wb.api.auth.token.file.not.served", "Hex workbench",
         "the token FILE must not be readable through any API route",
         _guard_token_file_not_served)
    item("wb.api.auth.workbench.e2e", "Hex workbench",
         "the workbench on its own port still works END TO END through its "
         "proxy, and the browser never sees the token",
         _guard_workbench_end_to_end)
    item("wb.api.auth.control.no.auth", "Hex workbench",
         "CONTROL: with --no-auth the API answers everyone, so the "
         "no-token guard is measuring something real",
         _control_no_auth_flag)
    item("wb.api.auth.control.gate.removed", "Hex workbench",
         "CONTROL: with the gate removed from a COPY the no-token guard "
         "must go red -- the guard reads the gate",
         _control_gate_removed)
    item("wb.api.auth.control.echoed.token", "Hex workbench",
         "CONTROL: a 401 that echoes the presented token must be visible "
         "to the no-leak guard",
         _control_echoed_token)
