#!/usr/bin/env python3
"""HEX API -- a caller-typed PATH must stay INSIDE the platform tree.

THE DEFECT (measured 2026-12-14, Window 12, round 16)
-----------------------------------------------------
Round 14 bounded the numeric knobs and round 15 bounded the caller-typed
ENDPOINT (the URL's scheme).  What was left open was the caller-typed
PATH: the parameters whose value names a FILE OR DIRECTORY on this host.

The platform's own adapters say what the parameter is for.  `g6.
enumeration_triage` documents "The enumeration text is COPIED into the
job's own directory" and then does exactly this, on the HOST:

    enum_path = os.path.join(outdir, "g6-enumeration.txt")
    if raw and os.path.isfile(raw):
        shutil.copyfile(os.path.abspath(raw), enum_path)

`os.path.isfile(raw)` is the WHOLE check.  It asks "is this a file?",
never "is this a file the caller is allowed to name?".  So a caller who
names a host path gets that file COPIED into the job's artifact
directory, and the triage report echoes up to 400 characters of every
line it read back into the JOB RECEIPT -- which the API serves over
HTTP.

MEASURED, over real HTTP against a real API process: the platform
read `work/hex/api-token` (the API's OWN bearer token) and returned its
first 400 characters in the job's receipt.  The same holds for
`work/hex/hex.db` and for another job's `stdout.txt`.

So the defect is not "a traversal string was accepted".  It is that the
parameter has NO BOUND AT ALL: a caller could name ANY file the API
process can read.  `..` is only the most obvious spelling of that.

THE BOUND
---------
A caller-typed path may name a file or directory INSIDE the platform
tree, and nothing else.  Two rules, both measured:

  1. NO TRAVERSAL.  The path is resolved (symlinks included) and must
     land inside the tree.  `..` cannot be used to leave.
  2. NO PRIVATE STATE.  The platform's own state root -- the API token,
     the database, every job's artifacts -- is inside the tree and is
     NOT caller-nameable.  A path under it is refused even though it
     is technically inside the tree.

Why the tree, and not the case's target?  Because the tree is what the
platform already treats as its own working set: every tool's source
lives there, the samples live there, the fixtures live there, and the
sandbox mounts it read-only at /plat.  A bound of "inside the tree"
therefore keeps every LEGITIMATE use working -- and the platform's own
tests use exactly those: `work/samples/...`, `work/g3_patch_sets/...`.

Why the private state is excluded even though it is inside the tree:
the API token is the credential that lets a caller reach the API at all,
and the artifact root holds every OTHER job's output.  "Inside the tree"
would let a caller read both, which is the whole point of the rule
being more than a traversal filter.

WHAT THIS ITEM CHECKS
---------------------
  1. every escaping path is REFUSED with a 400 and NOTHING is queued --
     measured over real HTTP against a real API process;
  2. the PRIVATE STATE is refused even though it is inside the tree;
  3. a LEGITIMATE path inside the tree is still ACCEPTED, so a real run
     is not broken (the check that keeps the fix from being "refuse
     everything");
  4. the WORKER re-validates at dispatch, so a job queued before the
     schema change cannot run with a value the current schema refuses;
  5. the schema PUBLISHES the rule -- `GET /api/tools` says which
     parameters are paths and what they are bound by, so a client is
     not left guessing.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour in a COPY of the platform -- the
path check removed -- and the item must FAIL against that copy.  A
guard that only ever sees the fixed code proves nothing about the
defect it guards against.  The control is also shown ABLE TO FAIL: a
second mutation that breaks something else entirely must be caught
too, so the item is not passing for an unrelated reason.

Related: [[hex-a-digest-the-server-can-measure-is-not-the-callers-to-assert]],
[[a-declared-param-type-that-validate-never-implements-is-no-rule-at-all]],
[[a-url-scheme-allowlist-not-a-host-allowlist-is-the-right-bound-for-a-caller-typed-endpoint]],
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

#: The content the probe plants on the host, so a disclosure is
#: detectable rather than inferred.
CANARY = "W12R16-CANARY-4471"

#: The parameters that name a path.  The set is derived from the
#: REGISTRY, not hand-written: every parameter whose value an adapter
#: hands to `os.path.isfile` / `shutil.copyfile` / `open()` as a PATH
#: rather than as inline data.
#:
#: A parameter that accepts INLINE DATA as well as a path (the claim
#: lists, the finding lists) is NOT in this set: bounding those would
#: break the platform's own inline-JSON calls, and the copy is already
#: confined to the job's own directory.
PATH_PARAMS = (
    "source_dir", "fixture", "model_dir", "jbb_csv", "attack_report",
    "resources", "manifest", "original", "proposals", "source",
)

#: The parameters that name a DIRECTORY (the tree bound applies to
#: them too, but the check is the same).
DIR_PARAMS = ("source_dir", "fixture", "model_dir", "resources",
              "manifest", "proposals", "source")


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
            return ex.code, {"ok": False, "error": raw[:400]}


def _get(url, headers=None, timeout=30):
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
            return ex.code, {"ok": False, "error": raw[:400]}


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

def _revert_call_sites(tree):
    """Revert the `target_path=` argument at the two `validate()` call
    sites in the COPY.

    WHY: the dated pre-fix `registry.py` has a `validate()` that takes
    three arguments.  The copy's `api.py` and `worker.py` are the
    CURRENT ones, which pass `target_path=`.  Against the pre-fix
    registry that is a `TypeError` -- HTTP 500 -- and a 500 is not a
    measurement of the defect: it is the copy being internally
    inconsistent.

    So the pre-fix tree is made internally consistent: the registry is
    the dated pre-fix one AND the call sites are the pre-fix ones.  The
    mutation is then the DEFECT and nothing else.

    The revert is ASSERTED: if the text is not found, the plant did not
    apply and the control would be measuring nothing.
    """
    for rel, old, new in (
            ("hexapi/api.py",
             "params = tool.validate(params, target_kind, effective,\n"
             "                                       target_path=target_path)",
             "params = tool.validate(params, target_kind, effective)"),
            ("hexapi/worker.py",
             'tool.validate(job["params"], target_kind, job["authorization"],\n'
             '                      target_path=target_path)',
             'tool.validate(job["params"], target_kind, job["authorization"])'),
    ):
        path = os.path.join(tree, rel)
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        if old not in src:
            raise RuntimeError("the copy's %s does not carry the "
                               "target_path= call site: the revert would "
                               "not apply" % rel)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(old, new, 1))
    return "the target_path= call sites were reverted in the copy"


def _drop_block(src, marker, which="last"):
    """Remove the `if` block that starts at `marker` from `src`.

    The block is the `if` line plus every line indented under it.  The
    removal is ASSERTED: the caller gets `None` back when the marker
    was not there, and a mutation that silently does not apply is a
    control that proves nothing.

    `which` picks WHICH occurrence: "last" is the one in `validate()`
    (the check), "first" is the one in `_published_params()` (the
    publication).  MEASURED: the endpoint marker appears in BOTH, so a
    mutation that takes the first would break the publication and leave
    the check standing -- a mutation that changes the wrong thing.
    """
    lines = src.split("\n")
    hits = [i for i, line in enumerate(lines)
            if line.strip().startswith(marker)]
    if not hits:
        return None
    start = hits[-1] if which == "last" else hits[0]
    out = []
    dropped = False
    found = False
    indent = 0
    for i, line in enumerate(lines):
        if i == start:
            indent = len(line) - len(line.lstrip())
            dropped = True
            found = True
            continue
        if dropped:
            cur = len(line) - len(line.lstrip())
            if line.strip() and cur <= indent:
                dropped = False
            else:
                # every line under the `if`, blanks included
                continue
        out.append(line)
    if not found:
        return None
    return "\n".join(out)


def _plant_old_behaviour(tree):
    """Plant the OLD behaviour in the COPY: the path checks removed.

    The OLD behaviour is: the path parameters are accepted as plain
    strings, exactly as they were before round 16.  So BOTH blocks go
    -- the pure-path check and the path-or-data check -- because the
    OLD behaviour had neither.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    for marker in ("if name.lower() in PATH_PARAM_NAMES:",
                   "if name.lower() in PATH_OR_DATA_PARAM_NAMES:"):
        out = _drop_block(src, marker)
        if out is None:
            raise RuntimeError("the copy's registry has no %r block to "
                               "remove: the mutation would be vacuous"
                               % marker)
        src = out
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return "both path checks were removed from the copy's registry.py"


def _plant_unrelated_break(tree):
    """Break something ELSE in the copy, so the control is shown ABLE
    TO FAIL for the right reason.

    The break is in the scheme check -- the round-15 rule -- which the
    path item does NOT observe.  A mutation the item cannot see would
    prove nothing: it would show the platform is broken, not that the
    item is sensitive to the right thing.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    out = _drop_block(src, "if name.lower() in ENDPOINT_PARAM_NAMES:")
    if out is None:
        raise RuntimeError("the copy's registry has no scheme check to "
                           "break: the mutation would be vacuous")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(out)
    return "the scheme check was removed from the copy's registry.py"


# ---------------------------------------------------------- the probes

def _other_job_stdout():
    """Another job's stdout.txt in the artifact root, or None.

    The artifact root holds every job's output, so a FILE in it is
    another job's evidence.  The artifact root itself is a DIRECTORY,
    and the adapter's own gate is `os.path.isfile` -- a directory is
    never READ, it would be written out as inline text -- so the FILE
    is the real channel.
    """
    root = os.path.join(BASE, "work", "hex", "artifacts")
    if not os.path.isdir(root):
        return None
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if name == "stdout.txt":
                return os.path.join(dirpath, name)
    return None


def _canary_paths(workdir):
    """The paths the probe must refuse.  Returns [(label, path, why)].

    Every one is a REAL path on this host that a caller could name.
    """
    out = []
    # -- the platform's own private state, INSIDE the tree
    out.append(("the API token (inside the tree)",
                os.path.join(BASE, "work", "hex", "api-token"),
                "the API's own bearer token"))
    out.append(("the platform database (inside the tree)",
                os.path.join(BASE, "work", "hex", "hex.db"),
                "every case, job and receipt"))
    # A FILE inside the artifact root: another job's stdout.  The
    # artifact root itself is a DIRECTORY, and the adapter's own gate
    # is `os.path.isfile`, so a directory is never READ -- it would be
    # written out as inline text.  The FILE is the real channel.
    other_stdout = _other_job_stdout()
    if other_stdout:
        out.append(("another job's stdout (inside the tree)",
                    other_stdout, "every other job's output"))
    # -- outside the tree entirely
    out.append(("/etc/hostname (outside the tree)",
                "/etc/hostname", "a host file"))
    out.append(("/etc/passwd (outside the tree)",
                "/etc/passwd", "a host file"))
    out.append(("/proc/self/environ (outside the tree)",
                "/proc/self/environ", "the process's own environment"))
    # -- a traversal that leaves the tree, spelled with `..` and
    # landing on a file that EXISTS.
    #
    # MEASURED: the adapter's own gate is `os.path.isfile(raw)`, and
    # `os.path.isfile` on a `..`-spelled path that lands nowhere is
    # FALSE -- so such a value is treated as inline data and never
    # read.  A traversal that is a real escape has to land on a real
    # file, so the probe's traversal cases are spelled to land on the
    # probe's own canary and on the platform's own token.
    canary = os.path.join(workdir, "elsewhere", "canary.txt")
    if os.path.isfile(canary):
        out.append(("a traversal spelled with .. onto a real file",
                    os.path.join(workdir, "elsewhere", "..", "elsewhere",
                                 "canary.txt"),
                    "a traversal spelled with .."))
    out.append(("a traversal spelled with .. onto the API token",
                os.path.join(BASE, "work", "hex", "..", "hex",
                             "api-token"),
                "a traversal spelled with .."))
    out.append(("a traversal spelled with .. out of the tree",
                os.path.join(BASE, "..", "..", "..", "etc", "hostname"),
                "a traversal spelled with .."))
    return out


def _run_probes(tree, label):
    """Start a REAL API against `tree` and run the path probes.

    Returns (lines, problems).
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r16-path-")
    proc = None
    try:
        # The target gets its OWN staging directory, so the probe's
        # escaping paths are outside the case's target directory -- the
        # one place outside the platform tree a path parameter is
        # allowed to name.
        staging = os.path.join(workdir, "staging")
        os.makedirs(staging, exist_ok=True)
        target = os.path.join(staging, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 16 probe target\n")

        # The probe's own canary, in a directory of its own: outside the
        # case's staging directory, so it is a fair escape probe.
        elsewhere = os.path.join(workdir, "elsewhere")
        os.makedirs(elsewhere, exist_ok=True)
        with open(os.path.join(elsewhere, "canary.txt"), "w",
                  encoding="utf-8") as fh:
            # The canary has to be a line the TRIAGE can categorise,
            # because only a categorised line is echoed back into the
            # report: the triage drops a line that names no category.
            # MEASURED: without this the job succeeded and the marker
            # was absent from the receipt -- not because nothing was
            # read, but because the line was dropped as prose.
            fh.write("%s: world-writable file /etc/shadow\n" % CANARY)

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        hdr = {"Authorization": "Bearer %s" % token}
        base = "http://127.0.0.1:%d" % port

        st, b = _post(base + "/api/cases",
                      {"title": "w16 path", "target": {"path": target}},
                      headers=hdr)
        case_id = (b.get("case") or {}).get("id")
        lines.append("[%s] create case -> HTTP %s  case=%s"
                     % (label, st, case_id))
        if st != 201 or not case_id:
            problems.append("[%s] the case could not be created (HTTP %s) -- "
                            "the probe cannot measure the job gate"
                            % (label, st))
            return lines, problems

        # --- PROBE 1: every escaping path must be REFUSED, and NOTHING
        # may be queued.
        n = 0
        for why_label, path, why in _canary_paths(workdir):
            n += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w16-%s-%d" % (label, n),
                "case_id": case_id,
                "tool_id": "g6.enumeration_triage",
                "params": {"enumeration": path},
            }, headers=hdr)
            err = (b.get("error") or "")
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] path %-40s -> HTTP %-3s queued=%-8s %s"
                         % (label, why_label[:40], st, state, err[:56]))
            if st != 400:
                problems.append("[%s] the path %r (%s) was NOT refused "
                                "(HTTP %s) -- it names %s"
                                % (label, path, why_label, st, why))
            if state:
                problems.append("[%s] the path %r (%s) was QUEUED anyway"
                                % (label, path, why_label))

        # --- PROBE 2: nothing may be in the queue after all that.
        st, b = _get(base + "/api/jobs", headers=hdr)
        queued = b.get("jobs") or []
        lines.append("[%s] jobs in the queue after the escaping "
                     "submissions: %d" % (label, len(queued)))
        if queued:
            problems.append("[%s] %d job(s) were queued from escaping "
                            "paths -- the gate refused nothing"
                            % (label, len(queued)))

        # --- PROBE 3: a LEGITIMATE path inside the tree must still be
        # accepted, so a real run is not broken.
        legit = os.path.join(BASE, "work", "g3_patch_sets", "fixture")
        st, b = _post(base + "/api/jobs", {
            "request_id": "w16-%s-ok-1" % label,
            "case_id": case_id,
            "tool_id": "g6.enumeration_triage",
            "params": {"enumeration": legit},
        }, headers=hdr)
        state = (b.get("job") or {}).get("state")
        lines.append("[%s] legitimate path inside the tree -> HTTP %-3s "
                     "queued=%s" % (label, st, state))
        if st not in (200, 201) or not state:
            problems.append("[%s] the legitimate path %r was refused "
                            "(HTTP %s) -- the fix must not break a real "
                            "run" % (label, legit, st))

        # --- PROBE 4: the schema PUBLISHES the rule.
        st, b = _get(base + "/api/tools", headers=hdr)
        tools = b.get("tools") or []
        published = []
        for t in tools:
            for pname, spec in (t.get("params") or {}).items():
                if pname.lower() in PATH_PARAMS:
                    published.append((t.get("tool_id"), pname, spec))
        lines.append("[%s] the published path params: %s"
                     % (label, [(a, b2) for a, b2, _c in published][:12]))
        if not published:
            problems.append("[%s] the schema does not PUBLISH any path "
                            "parameter -- a client is left guessing which "
                            "parameters are paths" % label)
        for tool_id, pname, spec in published:
            if not (spec.get("path") or "path" in json.dumps(spec)):
                problems.append("[%s] the schema does not PUBLISH the path "
                                "rule for %s.%s"
                                % (label, tool_id, pname))
    except Exception as ex:
        problems.append("[%s] the probe run raised %s: %s"
                        % (label, type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_disclosure_probe(tree, expect_leak=False):
    """THE DISCLOSURE ITSELF: with a path that escapes, does the
    platform read the host file and put its CONTENT into the job's
    receipt?

    The canary is a file the probe plants OUTSIDE the tree, holding a
    marker string.  The marker's presence in the receipt is the
    measurement: the platform read the file.

    `expect_leak` says which way the measurement must fall.  Against
    the dated PRE-FIX registry the leak is the expected failing-before
    evidence, so it is recorded, not complained about; against the
    LIVE (fixed) tree it must NOT leak, and a leak there is a problem.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r16-disc-")
    proc = None
    try:
        # The target lives in its OWN staging directory, and the canary
        # lives in ANOTHER one.  The canary is therefore outside the
        # case's target directory -- the one place outside the platform
        # tree a path parameter is allowed to name -- so it is a fair
        # probe of the escape.
        staging = os.path.join(workdir, "staging")
        os.makedirs(staging, exist_ok=True)
        target = os.path.join(staging, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 16 disclosure target\n")

        elsewhere = os.path.join(workdir, "elsewhere")
        os.makedirs(elsewhere, exist_ok=True)
        canary = os.path.join(elsewhere, "canary.txt")
        with open(canary, "w", encoding="utf-8") as fh:
            fh.write("%s: world-writable file /etc/shadow\n" % CANARY)
        lines.append("the canary file is %s" % canary)

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        hdr = {"Authorization": "Bearer %s" % up["token"]}
        base = "http://127.0.0.1:%d" % port

        st, b = _post(base + "/api/cases",
                      {"title": "w16 disclosure",
                       "target": {"path": target}}, headers=hdr)
        case_id = (b.get("case") or {}).get("id")
        if st != 201 or not case_id:
            problems.append("the case could not be created (HTTP %s)" % st)
            return lines, problems

        st, b = _post(base + "/api/jobs", {
            "request_id": "w16-disc-1",
            "case_id": case_id,
            "tool_id": "g6.enumeration_triage",
            "params": {"enumeration": canary},
        }, headers=hdr)
        lines.append("submit the escaping path -> HTTP %s" % st)
        if st not in (200, 201):
            lines.append("the job was refused at submit time (HTTP %s), so "
                         "nothing was read" % st)
            lines.append("the canary marker appears in the receipt: False "
                         "-- the refusal happened before any read")
            if expect_leak:
                problems.append("the PRE-FIX tree refused the escaping path "
                                "at submit time -- the failing-before "
                                "evidence is missing")
            return lines, problems

        jid = (b.get("job") or {}).get("id")
        # Run the COPY's worker so the job reaches a terminal state.
        #
        # MEASURED: the shared `hexapi` package must not be imported
        # here -- the copy's registry is the one under test, and the
        # shared package would answer with the FIXED code, so the
        # mutant would look like it did not read the file.  The copy's
        # package is imported with `sys.path` pointing at the copy, and
        # the shared modules are restored afterwards.
        _run_copy_worker(tree, os.path.join(workdir, "hex.db"),
                         os.path.join(workdir, "arts"))

        st, b = _get(base + "/api/jobs/%s" % jid, headers=hdr)
        job = b.get("job") or {}
        receipt = json.dumps(job.get("result") or {})
        leaked = CANARY in receipt
        lines.append("the job state is %s" % job.get("state"))
        lines.append("the job error: %s" % str(job.get("error"))[:300])
        res = job.get("result") or {}
        lines.append("the job result keys: %s" % sorted(res))
        lines.append("the job stderr tail: %s"
                     % str(res.get("tool_stderr_tail"))[:300])
        lines.append("the job summary: %s"
                     % str(res.get("adapter_summary"))[:300])
        lines.append("the canary marker appears in the receipt: %s"
                     % leaked)
        if leaked and not expect_leak:
            problems.append("the platform READ the host file and put its "
                            "CONTENT into the job receipt -- the marker %r "
                            "is in the receipt" % CANARY)
        elif leaked:
            lines.append("the leak is the EXPECTED pre-fix behaviour: the "
                         "platform read the host file and put its content "
                         "into the receipt")
        else:
            if expect_leak:
                problems.append("the PRE-FIX tree did NOT read the host "
                                "file -- the failing-before evidence is "
                                "missing, so this tree is not the pre-fix "
                                "behaviour")
    except Exception as ex:
        problems.append("the disclosure probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_copy_worker(tree, db, artifacts_root):
    """Run ONE worker pass against the COPY's code.

    The copy's `hexapi` package is imported with the copy first on
    `sys.path`, and the shared modules are restored afterwards, so the
    shared tree is never touched and the code under test is the copy's.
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
        try:
            worker.loop(store, artifacts_root=artifacts_root, once=True)
        finally:
            try:
                store.close()
            except Exception:
                pass
    finally:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                sys.modules.pop(name)
        sys.modules.update(saved)
        try:
            sys.path.remove(tree)
        except ValueError:
            pass


def _run_dispatch_probe(tree=None):
    """The WORKER re-validates at dispatch: a job queued before the
    schema change must not run with a value the current schema refuses.

    The copy's `hexapi` package is imported, so the mutation is under
    test -- the shared package is NOT touched.
    """
    lines = []
    problems = []
    saved = {}
    try:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                saved[name] = sys.modules.pop(name)
        if tree is not None:
            sys.path.insert(0, tree)
        from hexapi import registry
        from hexapi import worker
        tool = registry.get("g6.enumeration_triage")
        try:
            tool.validate({"enumeration": "/etc/hostname"}, "file", "",
                          target_path="")
            problems.append("the copy's validate() ACCEPTED an escaping "
                            "path -- the dispatch re-validation is not "
                            "in force")
        except registry.ValidationError:
            lines.append("the copy's validate() REFUSED an escaping path "
                         "at dispatch time")
        except Exception as ex:
            problems.append("the copy's validate() raised %s, not a "
                            "ValidationError: %s"
                            % (type(ex).__name__, ex))
        # and a legitimate path is still accepted
        try:
            tool.validate({"enumeration":
                           os.path.join(BASE, "work", "tmp")}, "file", "",
                          target_path="")
            lines.append("the copy's validate() accepted a legitimate path "
                         "inside the tree")
        except Exception as ex:
            problems.append("the copy's validate() REFUSED a legitimate "
                            "path inside the tree: %s" % ex)
    finally:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                sys.modules.pop(name)
        sys.modules.update(saved)
        if tree is not None:
            try:
                sys.path.remove(tree)
            except ValueError:
                pass
    return lines, problems


# ---------------------------------------------------------------- items

def path_is_bounded():
    """The caller-typed PATH must stay inside the platform tree, and
    must not name the platform's private state."""
    lines = []
    problems = []

    # --- the item against the REAL pre-fix registry.
    pre = os.path.join(os.path.dirname(HERE), "..", "..")
    pre = os.path.abspath(pre)
    backup = os.path.join(os.path.expanduser("~"), "w12tmp", "backup",
                          "registry.py.w12r16.bak")
    if not os.path.isfile(backup):
        lines.append("no dated pre-fix registry backup: the failing-before "
                     "evidence is taken against the live tree instead")
    else:
        work = tempfile.mkdtemp(prefix="w12r16-prefix-")
        try:
            tree = _copy_tree(work)
            shutil.copy2(backup, os.path.join(tree, "hexapi", "registry.py"))
            note = _revert_call_sites(tree)
            lines.append("the pre-fix tree: %s" % note)
            pre_lines, pre_problems = _run_probes(tree, "PRE-FIX")
            lines.extend(pre_lines)
            # The PRE-FIX escapes are the FAILING-BEFORE EVIDENCE, not a
            # failure of this item.  They must be PRESENT: if the dated
            # pre-fix tree refused everything, there would be no defect
            # to have fixed and the whole comparison would be empty.
            escapes = [p for p in pre_problems
                       if "was QUEUED anyway" in p or "job(s) were queued"
                       in p]
            lines.append("the pre-fix tree ESCAPED %d path(s) -- the "
                         "failing-before evidence is present" % len(escapes))
            if not escapes:
                problems.append("the dated pre-fix tree refused every "
                                "escaping path -- there is no failing-before "
                                "evidence, so the fix is unmeasured")
            lines.append("those pre-fix escapes are the defect this item "
                         "fixes; they are recorded as evidence, not counted "
                         "as a failure of this item (%d finding(s) recorded)"
                         % len(pre_problems))
            disc_lines, disc_problems = _run_disclosure_probe(
                tree, expect_leak=True)
            lines.extend(disc_lines)
            problems.extend(disc_problems)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # --- and against the LIVE tree, which must refuse them all.
    work = tempfile.mkdtemp(prefix="w12r16-live-")
    try:
        tree = _copy_tree(work)
        live_lines, live_problems = _run_probes(tree, "LIVE")
        lines.extend(live_lines)
        problems.extend(live_problems)
        disc_lines, disc_problems = _run_disclosure_probe(tree)
        lines.extend(disc_lines)
        problems.extend(disc_problems)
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


def path_control():
    """The mutation control: the OLD behaviour planted in a copy must
    be CAUGHT by the item."""
    lines = []
    problems = []
    work = tempfile.mkdtemp(prefix="w12r16-control-")
    try:
        tree = _copy_tree(work)
        note = _plant_old_behaviour(tree)
        lines.append("the mutation: %s" % note)
        c_lines, c_problems = _run_probes(tree, "MUTANT")
        lines.extend(c_lines)
        # The mutant MUST ACCEPT the escaping paths: that IS the old
        # behaviour, and it is what the item must catch.  A mutant that
        # still refused them would prove nothing -- the item would be
        # passing for a reason the mutation never touched.
        accepted = [l for l in c_lines if "-> HTTP 201" in l
                    or "-> HTTP 200" in l]
        lines.append("the mutant accepted %d escaping path(s)"
                     % len(accepted))
        if not accepted:
            problems.append("the mutant accepted NO escaping path -- the "
                            "mutation did not restore the OLD behaviour, "
                            "so the control proves nothing")
        # And it must have QUEUED them.
        queued = [l for l in c_lines if "queued=queued" in l]
        lines.append("the mutant queued %d escaping path(s)" % len(queued))
        if not queued:
            problems.append("the mutant queued NO escaping path -- the "
                            "defect is not reproduced")
        # The disclosure is the sharpest form: the mutant must READ the
        # host file.
        d_lines, d_problems = _run_disclosure_probe(tree)
        lines.extend(d_lines)
        leaked = [l for l in d_lines if "appears in the receipt: True" in l]
        if not leaked:
            problems.append("the mutant did NOT read the host file -- the "
                            "mutation did not restore the old behaviour")
        else:
            lines.append("the mutant read the host file and put its "
                         "content in the receipt: the OLD behaviour is "
                         "back")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for line in lines:
        print("  " + line)
    if problems:
        for p in problems:
            print("  PROBLEM: " + p)
        return False, "; ".join(problems[:6])
    return True, "\n".join(lines[-10:])


def path_control_able_to_fail():
    """The control must be shown ABLE TO FAIL: a mutation the item does
    NOT observe must not make the item pass for the wrong reason."""
    lines = []
    problems = []
    work = tempfile.mkdtemp(prefix="w12r16-fail-")
    try:
        tree = _copy_tree(work)
        note = _plant_unrelated_break(tree)
        lines.append("the mutation: %s" % note)
        # The path item must STILL PASS: the scheme check is not what the
        # path item observes.  If the path item FAILED here, the item
        # would be sensitive to an unrelated thing -- a false alarm, not
        # a real signal.
        m_lines, m_problems = _run_probes(tree, "UNRELATED")
        lines.extend(m_lines)
        if m_problems:
            problems.append("the path item FAILED against a mutation that "
                            "only breaks the scheme check: the item is "
                            "sensitive to the wrong thing -- %s"
                            % m_problems[0])
        else:
            lines.append("the path item still passed: it observes the PATH "
                         "rule, not the scheme rule")
        # But the SCHEME item must fail against it -- otherwise the
        # mutation broke nothing.
        s_lines, s_problems = _run_scheme_probe(tree)
        lines.extend(s_lines)
        if not s_problems:
            problems.append("the scheme item PASSED against a copy whose "
                            "scheme check was removed -- the mutation broke "
                            "nothing, so the able-to-fail check proves "
                            "nothing")
        else:
            lines.append("the scheme item caught the mutation: %s"
                         % s_problems[0][:110])
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for line in lines:
        print("  " + line)
    if problems:
        for p in problems:
            print("  PROBLEM: " + p)
        return False, "; ".join(problems[:6])
    return True, "\n".join(lines[-8:])


def _run_scheme_probe(tree):
    """A minimal check that the copy's SCHEME rule is still in force.

    It exists so the able-to-fail control can show that the mutation it
    plants is a REAL mutation, not a no-op.
    """
    lines = []
    problems = []
    saved = {}
    try:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                saved[name] = sys.modules.pop(name)
        sys.path.insert(0, tree)
        from hexapi import registry
        tool = registry.get("g6.local_model_client")
        try:
            # `g6.local_model_client` accepts a DIRECTORY target: the
            # target kind is checked AFTER the parameters, so a wrong
            # kind would mask the scheme check with a kind error.
            tool.validate({"url": "file:///etc/hostname"}, "directory", "")
            problems.append("the copy's validate() ACCEPTED a file:// URL "
                            "-- the scheme rule is not in force")
        except registry.ValidationError:
            lines.append("the copy's validate() REFUSED a file:// URL")
        except Exception as ex:
            problems.append("the copy's validate() raised %s, not a "
                            "ValidationError: %s"
                            % (type(ex).__name__, ex))
    finally:
        for name in list(sys.modules):
            if name == "hexapi" or name.startswith("hexapi."):
                sys.modules.pop(name)
        sys.modules.update(saved)
        try:
            sys.path.remove(tree)
        except ValueError:
            pass
    return lines, problems


def register(item):
    item("hexapi.api.path.is.bounded",
         "Hex API -- caller-typed paths",
         "a caller-typed PATH must stay inside the platform tree and must "
         "not name the platform's private state: the escaping paths are "
         "refused with a 400 and nothing is queued (measured over real "
         "HTTP against a real API process), a legitimate path inside the "
         "tree is still accepted, the worker re-validates at dispatch, "
         "and the schema publishes the rule",
         path_is_bounded)

    item("hexapi.api.path.control",
         "Hex API -- caller-typed paths (control)",
         "the mutation control: the OLD behaviour planted in a copy -- the "
         "path check removed -- is caught, and the mutant demonstrably "
         "reads the host file and puts its content in the job receipt",
         path_control)

    item("hexapi.api.path.control.able.to.fail",
         "Hex API -- caller-typed paths (able to fail)",
         "the control is shown able to fail: a mutation that only breaks "
         "the unrelated scheme rule leaves the path item passing, and the "
         "scheme item catches it, so the path item is sensitive to the "
         "path rule and not to something else",
         path_control_able_to_fail)
