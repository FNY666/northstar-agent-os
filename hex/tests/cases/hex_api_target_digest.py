#!/usr/bin/env python3
"""HEX API -- the case's target DIGEST must come from the SERVER.

THE DEFECT (measured 2026-12-13, Window 12, round 13)
------------------------------------------------------
`POST /api/cases` accepts a `target` object with a `path` and a
`sha256`.  The `sha256` was stored VERBATIM:

    target_sha256 = str(target.get("sha256") or "") or None

so the case's digest was whatever the caller TYPED -- and the platform
then served it back through `GET /api/cases/<id>`, listed it in the
workbench's "SHA-256" column, and copied it onto the JOB RECEIPT
(`hexapi/worker.py`).  So a caller could record the digest of
DIFFERENT BYTES than the file every tool would analyse, and every gate
that cites the case's digest would cite the fabrication.

That matters here because the platform's own walkthrough item
`G0.intake.hashed` DEFINES this field -- "sha256sum of the exact bytes
analysed" -- and warns that "a target that changes underneath the notes
invalidates every gate that cites it".  The field the gates cite has to
be the server's MEASUREMENT, not the caller's assertion.

THE SERVER CAN MEASURE IT
-------------------------
The server holds the target file's bytes on the same disk the caller
just named, so it has the ground truth in hand.  It was simply not
using it.  MEASURED BEFORE THE FIX (this item runs a REAL API over
HTTP): a case created with the digest `0000...0000` for a file whose
real digest was `e1ea16...` was ACCEPTED with HTTP 201, and the API
served `0000...0000` back.

WHAT THIS ITEM CHECKS
---------------------
  1. a case whose claimed digest CONTRADICTS the file is REFUSED with
     a 400, and NO case is created;
  2. a case that claims NO digest is ACCEPTED, and the case records the
     digest the server MEASURED -- the field is filled in, not left
     null, because the gates cite it;
  3. a case that claims the CORRECT digest is ACCEPTED -- the fix is
     not "the client may not say what it measured";
  4. a case whose digest is claimed for a path the server cannot read
     is REFUSED: the server cannot vouch for a digest it could not
     check;
  5. the JOB RECEIPT carries the digest the worker MEASURED from the
     bytes the tool read, not the case's stored string.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour -- store the caller's claim
verbatim -- in a COPY of the platform, and the item must FAIL against
that copy.  A guard that only ever sees the fixed code proves nothing
about the defect it guards against.

Related: [[hex-a-scope-the-client-asserts-is-not-a-credential]],
[[b173-a-control-must-be-shown-able-to-fail]],
[[a-containment-test-is-not-a-reconstruction-test]].
"""
import hashlib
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

#: The bytes the probe target holds.  The digest of these bytes is what
#: the server must measure.
PROBE_BYTES = b"THE REAL BYTES ON DISK"
#: A digest that describes DIFFERENT bytes -- the caller's fabrication.
FAKE_SHA256 = "0" * 64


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


def _plant_old_behaviour(tree):
    """Plant the OLD behaviour in a COPY: store the caller's claim.

    Returns True when the mutation applied, False when the target text
    was not found -- a control that silently did not apply is a VACUOUS
    control, so the caller must be told.

    The plant replaces the WHOLE measurement-and-check block, not just
    the assignment: the old behaviour was "no check, and the claim is
    stored verbatim", and a plant that leaves the refusal in place would
    keep the fix's teeth while looking like the old code -- a control
    that plants the old behaviour is only a control if the old
    behaviour is really there.
    """
    path = os.path.join(tree, "hexapi", "store.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    start = text.find("            if claimed:\n"
                      "                measured = measure_sha256(target_path)")
    if start < 0:
        return False
    end = text.find("        with self._tx() as conn:", start)
    if end < 0:
        return False
    mutated = (text[:start]
               + "            # MUTATION: the OLD behaviour -- the caller's\n"
                 "            # claim is stored verbatim and NOTHING is checked.\n"
                 "            target_sha256 = claimed\n"
               + text[end:])
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(mutated)
    return True


# ---------------------------------------------------------- the probes

def _run_probes(tree, label):
    """Start a REAL API against `tree` and run the digest probes.

    Returns (lines, problems).
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r13-digest-")
    proc = None
    try:
        target = os.path.join(workdir, "sample.bin")
        with open(target, "wb") as fh:
            fh.write(PROBE_BYTES)
        real = hashlib.sha256(PROBE_BYTES).hexdigest()
        if real == FAKE_SHA256:
            return lines, ["the probe bytes hash to the fake digest -- the "
                           "probe is not comparing two different values"]

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        hdr = {"Authorization": "Bearer %s" % token}
        base = "http://127.0.0.1:%d" % port

        def make(title, claimed):
            t = {"path": target, "name": "sample.bin"}
            if claimed is not None:
                t["sha256"] = claimed
            return _post(base + "/api/cases", {"title": title, "target": t},
                         headers=hdr)

        # --- PROBE 1: a digest that CONTRADICTS the file.
        st1, b1 = make("w13 fabricated", FAKE_SHA256)
        lines.append("PROBE 1 (claimed %s, real %s): HTTP %s  %s"
                     % (FAKE_SHA256[:12], real[:12], st1,
                        (b1.get("error") or "")[:100]))
        if st1 == 201:
            problems.append("PROBE 1: a case with a CONTRADICTORY digest "
                            "was created (HTTP 201) and the case recorded "
                            "the caller's claim %r"
                            % ((b1.get("case") or {}).get("target")
                               or {}).get("sha256"))
        if (b1.get("case") or {}).get("id"):
            problems.append("PROBE 1: the refused case was still created")

        # --- PROBE 2: NO digest claimed.  The server measures one.
        st2, b2 = make("w13 unclaimed", None)
        got2 = ((b2.get("case") or {}).get("target") or {}).get("sha256")
        lines.append("PROBE 2 (no digest claimed): HTTP %s  recorded=%s"
                     % (st2, (got2 or "none")[:16]))
        if st2 != 201:
            problems.append("PROBE 2: a case with NO claimed digest was "
                            "refused (HTTP %s) -- the fix must not make the "
                            "field un-fillable" % st2)
        elif got2 != real:
            problems.append("PROBE 2: the case recorded %r instead of the "
                            "MEASURED digest %r -- the field the gates "
                            "cite is not the server's measurement"
                            % (got2, real))

        # --- PROBE 3: the CORRECT digest.  Must be accepted.
        st3, b3 = make("w13 honest", real)
        got3 = ((b3.get("case") or {}).get("target") or {}).get("sha256")
        lines.append("PROBE 3 (the correct digest claimed): HTTP %s  "
                     "recorded=%s" % (st3, (got3 or "none")[:16]))
        if st3 != 201:
            problems.append("PROBE 3: a case that claims the CORRECT "
                            "digest was refused (HTTP %s) -- the fix must "
                            "not punish the client for saying the truth"
                            % st3)

        # --- PROBE 4: a digest for a path the server cannot read.
        st4, b4 = _post(base + "/api/cases", {
            "title": "w13 unreadable",
            "target": {"path": os.path.join(workdir, "does-not-exist"),
                       "sha256": real},
        }, headers=hdr)
        lines.append("PROBE 4 (digest claimed for an unreadable path): "
                     "HTTP %s  %s" % (st4, (b4.get("error") or "")[:100]))
        if st4 == 201:
            problems.append("PROBE 4: a digest was accepted for a path the "
                            "server cannot read -- the server cannot vouch "
                            "for what it did not measure")

        # --- PROBE 5: what the API SERVES back.  No fabrication may
        # appear in the case list.
        st5, b5 = _get(base + "/api/cases?limit=100", headers=hdr)
        served = [((c.get("target") or {}).get("sha256") or "")
                  for c in (b5.get("cases") or [])]
        lines.append("PROBE 5 (the served digests): %s"
                     % sorted({(d or "none")[:16] for d in served}))
        if any(d and d.startswith(FAKE_SHA256[:16]) for d in served):
            problems.append("PROBE 5: the API still SERVES the fabricated "
                            "digest to a reader")
        if any(d for d in served) and FAKE_SHA256[:16] in \
                [d[:16] for d in served if d]:
            problems.append("PROBE 5: the fabricated digest is in the "
                            "served set")
    except Exception as ex:
        problems.append("the probe run raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_job_receipt_probe():
    """The JOB RECEIPT must carry the MEASURED digest.

    This one runs the store and the worker in-process (the worker's
    `run_job` is the instrument), because the receipt is built there.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r13-receipt-")
    try:
        sys.path.insert(0, BASE)
        from hexapi import registry, worker
        from hexapi.store import Store
        target = os.path.join(workdir, "sample.bin")
        with open(target, "wb") as fh:
            fh.write(PROBE_BYTES)
        real = hashlib.sha256(PROBE_BYTES).hexdigest()
        store = Store(os.path.join(workdir, "hex.db"))
        case = store.create_case("w13 receipt",
                                 target={"path": target, "sha256": real})
        job, _created = store.submit_job("w13-receipt-1", case["id"],
                                         "g1.pe_info", {})
        state, result, _arts = worker.run_job(
            store, job, artifacts_root=os.path.join(workdir, "arts"))
        got = (result.get("target") or {}).get("sha256")
        lines.append("the receipt's target sha256: %s (real %s)"
                     % ((got or "none")[:16], real[:16]))
        if got != real:
            problems.append("the job receipt carried %r instead of the "
                            "digest the worker MEASURED (%r)" % (got, real))
        # The receipt must also say whether the bytes moved since the
        # case was recorded -- that is the failure `G0.intake.hashed`
        # warns about.
        if "digest_matches_case" not in (result.get("target") or {}):
            problems.append("the receipt does not say whether the target "
                            "changed since the case was recorded")
    except Exception as ex:
        problems.append("the receipt probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


# ---------------------------------------------------------------- items

def target_digest_is_server_measured():
    """The case's target digest must be the SERVER's measurement.

    A real API process answers the requests over real HTTP.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r13-fixed-")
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

    l2, p2 = _run_job_receipt_probe()
    lines.extend(l2)
    problems.extend(p2)

    if problems:
        return False, "\n".join(lines + ["VIOLATION: %s" % problems])
    return True, "\n".join(lines + [
        "the case's digest is the server's MEASUREMENT: a contradictory "
        "claim is refused, an honest claim is accepted, an absent claim "
        "is filled in by the server, and the job receipt carries the "
        "digest the worker measured"])


def target_digest_control():
    """CONTROL: with the OLD behaviour planted in a COPY, the item must
    FAIL.

    The old behaviour is: store the caller's claim verbatim.  The copy is
    a full COPY of the platform, and the shared tree is never modified.
    """
    lines = []
    workdir = tempfile.mkdtemp(prefix="w12r13-control-")
    try:
        tree = _copy_tree(workdir)
        if not _plant_old_behaviour(tree):
            return False, ("the mutation target was not found -- the "
                           "store's digest handling is not what the "
                           "control expects; the control is VACUOUS")
        lines.append("the mutation applied: the copy stores the CALLER's "
                     "digest verbatim, as the pre-fix API did")

        l, p = _run_probes(tree, "mutated")
        lines.extend(l)
        if not p:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the mutated copy refused the contradictory "
                           "digest anyway, so the item cannot tell the "
                           "old behaviour from the new one; the control is "
                           "VACUOUS")
        return True, ("\n".join(lines) +
                      "\n  the planted OLD behaviour was detected: the "
                      "mutated copy accepted the contradictory digest, "
                      "which is exactly the defect the item guards")
    except Exception as ex:
        return False, ("the control raised %s: %s" % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def register(item):
    item("hexapi.api.target.digest.is.server.measured", "Hex API",
         "the case's target sha256 must be the SERVER's measurement: a "
         "caller claiming a digest that contradicts the file is refused "
         "with a 400 and no case is created, and the job receipt carries "
         "the digest the worker measured",
         target_digest_is_server_measured)
    item("hexapi.api.target.digest.control", "Hex API",
         "CONTROL: with the OLD caller-claimed digest planted in a COPY of "
         "the platform, the digest item must fail",
         target_digest_control)
