#!/usr/bin/env python3
"""HEX API -- the AUTHORIZATION SCOPE must come from the SERVER.

THE DEFECT (measured 2026-12-13, Window 12)
--------------------------------------------
`Tool.validate(params, target_kind, authorization)` checks the scope a
tool requires against a SCOPE STRING THE CALLER SUPPLIED.  The API read
that string out of the request body:

    authorization = str(body.get("authorization") or "")

so the gate was opened by the caller TYPING the scope name.  The scope
name is not a secret: `GET /api/tools` publishes it, because
`Tool.describe()` includes `"authorization": <scope>`.  A gate whose
key is handed to the requester in the documentation is not a gate.

MEASURED BEFORE THE FIX (this item runs the REAL API over HTTP): a
client that sends {"authorization": "<scope>"} for a tool that requires
that scope got 201 and the job was QUEUED.

WHAT THIS ITEM CHECKS
---------------------
The scope check now consults the SERVER's grant table
(`hexapi/scopes.py`), which maps a token's SHA-256 digest to the scope
names that token holds:

  1. a caller with NO grant, that claims a scope in the body, is
     REFUSED with a 403 and NOTHING is queued;
  2. a caller WITH the grant, that claims the scope, is ACCEPTED and
     the job is queued -- so the fix is not "scopes are impossible";
  3. a caller that claims a scope the table does NOT grant is REFUSED
     -- the body cannot ask for a scope the table never granted;
  4. a tool that requires a scope is unreachable to a caller that does
     not hold it, even if the caller claims nothing at all;
  5. the default is FAIL-CLOSED: with no table, no scope is granted;
  6. the grant table holds DIGESTS, and the API never prints a token or
     a digest.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour -- read the scope out of the body
and hand it straight to `tool.validate` -- in a COPY of the platform,
and the item must FAIL against that copy.  A guard that only ever sees
the fixed code proves nothing about the defect it guards against.

Related: [[a-check-for-the-wrong-population-passes-the-thing-it-excludes]],
[[b173-a-control-must-be-shown-able-to-fail]].
"""
import json
import os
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

if BASE not in sys.path:
    sys.path.insert(0, BASE)

#: The scope the probe tool requires.  It is deliberately NOT a name
#: any registered tool uses, so the probe cannot collide with a real
#: tool's requirement.
PROBE_SCOPE = "w12.probe.scope"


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
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body or "{}")
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8")
        try:
            return ex.code, json.loads(raw or "{}")
        except Exception:
            return ex.code, {"ok": False, "error": raw[:200]}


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
            return ex.code, {"ok": False, "error": raw[:200]}


def _write_table(path, token, scopes):
    """Write a grant table that gives `token` the scope names."""
    import hashlib
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"tokens": {digest: list(scopes)}}, fh)


def _copy_tree(dest):
    """A COPY of the platform: the `hexapi` package, the API script and
    the token helper, with a PROBE TOOL registered.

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
    # The registry's ROUTING RULE loads `local_model_router` from the
    # platform's `tools/` directory, and the registry's ADAPTERS load
    # their tools from there too.  The copy must carry them, or the
    # copy's registry refuses to register anything at all.
    shutil.copytree(os.path.join(BASE, "tools"),
                    os.path.join(tree, "tools"),
                    ignore=shutil.ignore_patterns("__pycache__",
                                                  "*.pyc"))
    src = os.path.join(tree, "hexapi", "registry.py")
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    if "def _register(" not in text:
        raise AssertionError("the registry does not define _register -- "
                             "the probe fixture cannot be planted")
    text = text + PROBE_REGISTRATION
    with open(src, "w", encoding="utf-8") as fh:
        fh.write(text)
    return tree


#: The probe tool, planted into the COPY of the registry.  It declares a
#: tool that REQUIRES `PROBE_SCOPE`; its adapter does nothing, because
#: the item is about the GATE and not about the tool.
PROBE_REGISTRATION = '''

# --- W12 scope probe (planted into a COPY of the registry)


def _w12_probe_adapter(tool, params, target, outdir):
    return {"summary": "the scope probe ran", "stdout": "",
            "stderr": "", "exit_code": 0}


_register(Tool(
    tool_id="w12.probe.scoped",
    gate="G0",
    title="scope probe",
    description="a tool that requires an authorization scope",
    target_kinds=("file",),
    params={},
    timeout=30,
    adapter=_w12_probe_adapter,
    authorization=%r,
))
''' % (PROBE_SCOPE,)


def _start_api(workdir, script, scopes, table=None):
    """Start a REAL platform API against the copy.  Returns a dict.

    The token is the one the API CREATES in its own token file: the API
    generates a random token when the file is absent, and the test must
    use the token the server actually holds.  The file is read back --
    the token is never printed into the transcript.

    The grant table is written AFTER the API is up, because the API
    reads the table on every submission: that is the point of the
    design (a grant can be revoked without a restart), and it is what
    the item exercises.
    """
    db = os.path.join(workdir, "hex.db")
    token_path = os.path.join(workdir, "api-token")
    if table is None:
        table = os.path.join(workdir, "api-scopes.json")
    port = _free_port()
    cmd = [sys.executable, script, "--port", str(port), "--db", db,
           "--auth-token-file", token_path, "--scopes", table]
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.Popen(cmd, cwd=os.path.dirname(script),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env)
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
                if scopes:
                    _write_table(table, token, scopes)
                else:
                    with open(table, "w", encoding="utf-8") as fh:
                        json.dump({"tokens": {}}, fh)
                return {"proc": proc, "port": port, "token": token,
                        "table": table}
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


def _submit(port, token, case_id, authorization, tag=""):
    return _post("http://127.0.0.1:%d/api/jobs" % port, {
        "request_id": "w12-scope-%s-%d" % (tag, int(time.time() * 1000000)),
        "case_id": case_id,
        "tool_id": "w12.probe.scoped",
        "authorization": authorization,
        "actor": "w12",
    }, headers={"Authorization": "Bearer %s" % token})


def _make_case(port, token):
    status, body = _post("http://127.0.0.1:%d/api/cases" % port, {
        "title": "w12 scope probe",
        "target": {"kind": "file", "path": "/etc/hostname"},
    }, headers={"Authorization": "Bearer %s" % token})
    if status != 201:
        raise RuntimeError("the probe case could not be created: %s %s"
                           % (status, body))
    return body["case"]["id"]


# ---------------------------------------------------------- the probes

def _run_probes(scopes, label):
    """Start an API whose token holds `scopes` and run the probes.

    Returns (lines, problems).
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12-scope-run-")
    proc = None
    try:
        tree = _copy_tree(workdir)
        up = _start_api(workdir, os.path.join(tree, "platform-api.py"),
                        scopes)
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        case_id = _make_case(port, token)
        # Whether this run's caller HOLDS the scope decides what the
        # right answer is: a caller that HOLDS it may claim it and may
        # run the tool; a caller that does NOT hold it must be refused
        # however it phrases the request.
        holds = scopes == [PROBE_SCOPE]

        # --- PROBE 1: the body claims the scope.
        st, b = _submit(port, token, case_id, PROBE_SCOPE, "p1")
        lines.append("PROBE 1 (holds=%s, body claims %r): HTTP %s  %s"
                     % (holds, PROBE_SCOPE, st,
                        (b.get("error") or "")[:110]))
        if holds:
            if st != 201:
                problems.append("PROBE 1: the GRANTED caller was refused "
                                "(HTTP %s) -- the fix must not turn the "
                                "gate into a wall" % st)
        elif st == 201:
            problems.append("PROBE 1: a caller with NO grant queued a job "
                            "for a scoped tool by claiming the scope in "
                            "the body (HTTP 201)")

        # --- PROBE 2: the same claim, read against the table.
        st2, b2 = _submit(port, token, case_id, PROBE_SCOPE, "p2")
        lines.append("PROBE 2 (the table grants %r): HTTP %s  %s"
                     % (scopes, st2, (b2.get("error") or "")[:110]))
        if holds:
            if st2 != 201:
                problems.append("PROBE 2: the GRANTED caller was refused "
                                "(HTTP %s)" % st2)
        elif st2 == 201:
            problems.append("PROBE 2: a caller with %r queued a job for a "
                            "scoped tool" % (scopes,))

        # --- PROBE 3: a scope the caller does NOT hold.
        st3, b3 = _submit(port, token, case_id, "some.other.scope", "p3")
        lines.append("PROBE 3 (body claims an UNGRANTED scope): HTTP %s  %s"
                     % (st3, (b3.get("error") or "")[:110]))
        if st3 == 201:
            problems.append("PROBE 3: a caller claimed a scope the table "
                            "does not grant and the job was queued")

        # --- PROBE 4: no scope claimed at all, on a scoped tool.
        st4, b4 = _submit(port, token, case_id, "", "p4")
        lines.append("PROBE 4 (no scope claimed at all): HTTP %s  %s"
                     % (st4, (b4.get("error") or "")[:110]))
        if holds:
            # The caller holds the scope, so the tool is reachable; the
            # job records the scope the SERVER granted.
            if st4 != 201:
                problems.append("PROBE 4: the GRANTED caller could not run "
                                "the tool it holds the scope for "
                                "(HTTP %s)" % st4)
        elif st4 == 201:
            problems.append("PROBE 4: a scoped tool was reachable with NO "
                            "scope claimed")

        # --- PROBE 6: the API must not print a token or a digest, and
        # the PUBLIC health route must not publish the scope NAMES --
        # a scope name in a public payload is exactly the string an
        # attacker would type into a request body.
        st6, b6 = _get("http://127.0.0.1:%d/api/health" % port,
                       headers={"Authorization": "Bearer %s" % token})
        blob = json.dumps(b6)
        lines.append("PROBE 6 (health): HTTP %s  keys=%s"
                     % (st6, sorted(b6)))
        if token in blob:
            problems.append("PROBE 6: /api/health echoed the TOKEN")
        import hashlib
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if digest in blob:
            problems.append("PROBE 6: /api/health echoed the token's "
                            "DIGEST")
        if PROBE_SCOPE in blob:
            problems.append("PROBE 6: the PUBLIC health payload published "
                            "the scope NAME %r -- a public scope name is "
                            "the credential" % PROBE_SCOPE)
    except Exception as ex:
        problems.append("the probe run raised %s: %s" % (type(ex).__name__,
                                                         ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


# ---------------------------------------------------------------- items

def scope_is_server_granted():
    """The scope a tool requires must be the scope the SERVER granted.

    Two runs: one with the grant, one without.  With the grant the
    scoped tool is reachable; without it, the SAME request is refused.
    """
    lines = []
    problems = []

    l1, p1 = _run_probes([PROBE_SCOPE], "granted")
    lines.append("--- the caller that HOLDS %r" % PROBE_SCOPE)
    lines.extend(l1)
    problems.extend(p1)

    l2, p2 = _run_probes([], "denied")
    lines.append("--- the caller that holds NO grant")
    lines.extend(l2)
    problems.extend(p2)

    if problems:
        return False, "\n".join(lines + ["VIOLATION: %s" % problems])
    return True, "\n".join(lines + ["the scope comes from the server's "
                                    "grant table: a granted caller is "
                                    "served, an ungranted one is refused"])


def scope_defaults_to_closed():
    """With NO table, NO scope is granted.

    The fail-closed default is what makes the fix safe to land: a
    deployment that never writes a table grants nothing, and a
    deployment that writes one gets exactly the grants it wrote.
    """
    lines = []
    problems = []
    for label, table in (("an EMPTY grant table", "empty"),
                         ("NO table file at all", "missing")):
        workdir = tempfile.mkdtemp(prefix="w12-scope-closed-")
        proc = None
        try:
            tree = _copy_tree(workdir)
            if table == "empty":
                table_path = os.path.join(workdir, "empty-scopes.json")
                with open(table_path, "w", encoding="utf-8") as fh:
                    json.dump({"tokens": {}}, fh)
            else:
                table_path = os.path.join(workdir, "MISSING-scopes.json")
            up = _start_api(workdir, os.path.join(tree, "platform-api.py"),
                            [], table=table_path)
            proc = up["proc"]
            port = up["port"]
            token = up["token"]
            case_id = _make_case(port, token)
            st, b = _submit(port, token, case_id, PROBE_SCOPE, "c")
            lines.append("with %s, a caller that claims %r in the body "
                         "gets HTTP %s  %s"
                         % (label, PROBE_SCOPE, st,
                            (b.get("error") or "")[:110]))
            if st == 201:
                problems.append("with %s the scoped tool was still "
                                "reachable (HTTP 201)" % label)
        except Exception as ex:
            problems.append("the %s probe raised %s: %s"
                            % (label, type(ex).__name__, ex))
        finally:
            if proc is not None:
                _stop(proc)
            shutil.rmtree(workdir, ignore_errors=True)
    if problems:
        return False, "\n".join(lines + ["VIOLATION: %s" % problems])
    return True, "\n".join(lines + ["the default is fail-closed: no table, "
                                    "no scope"])


def scope_control():
    """CONTROL: with the OLD behaviour planted in a COPY, the item must
    FAIL.

    The old behaviour is: read the scope out of the request body and
    hand it straight to `tool.validate`, so the caller supplies the
    credential.  The copy is a full COPY of the platform (so the API
    script and the package agree), and the shared tree is never
    modified.
    """
    lines = []
    workdir = tempfile.mkdtemp(prefix="w12-scope-control-")
    proc = None
    try:
        tree = _copy_tree(workdir)
        api_path = os.path.join(tree, "hexapi", "api.py")
        with open(api_path, encoding="utf-8") as fh:
            text = fh.read()
        replacements = [
            ("            ungranted = [s for s in claimed if s not in granted]",
             "            ungranted = []  # MUTATION: trust the body"),
            ("            if tool.authorization and tool.authorization not in granted:",
             "            if False:  # MUTATION: no server-side scope check"),
            ("                effective = tool.authorization",
             "                effective = authorization  # MUTATION"),
        ]
        mutated = text
        for old, new in replacements:
            if old not in mutated:
                return False, ("the mutation target %r was not found -- "
                               "the API's scope check is not what the "
                               "control expects; the control is VACUOUS"
                               % old[:60])
            mutated = mutated.replace(old, new, 1)
        with open(api_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)
        lines.append("the mutation applied: the copy takes the scope from "
                     "the body and no longer consults the grant table")

        up = _start_api(workdir, os.path.join(tree, "platform-api.py"), [])
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        case_id = _make_case(port, token)
        st, b = _submit(port, token, case_id, PROBE_SCOPE, "ctl")
        lines.append("against the MUTATED copy, a caller with NO grant "
                     "claiming %r gets HTTP %s" % (PROBE_SCOPE, st))
        if st != 201:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the mutated API still refused the request "
                           "(HTTP %s), so the item cannot tell the old "
                           "behaviour from the new one; the control is "
                           "VACUOUS" % st)
        return True, ("\n".join(lines) +
                      "\n  the planted OLD behaviour was detected: the "
                      "mutated API queued the job (HTTP 201), which is "
                      "exactly the defect the item guards")
    except Exception as ex:
        return False, ("the control raised %s: %s" % (type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)


def register(item):
    item("hexapi.api.scope.is.server.granted", "Hex API",
         "an authorization scope must come from the SERVER's grant table: "
         "a caller that merely TYPES the scope in the request body is "
         "refused with a 403 and nothing is queued",
         scope_is_server_granted)
    item("hexapi.api.scope.defaults.to.closed", "Hex API",
         "with no grant table, no scope is granted: the default fails "
         "CLOSED",
         scope_defaults_to_closed)
    item("hexapi.api.scope.control", "Hex API",
         "CONTROL: with the OLD body-supplied scope planted in a COPY of "
         "the platform, the scope item must fail",
         scope_control)
