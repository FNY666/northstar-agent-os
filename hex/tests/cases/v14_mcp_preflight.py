"""v13.8 -- the decompile MCP server's PREFLIGHT must be able to fail.

THE DEFECT THIS EXISTS TO CATCH
-------------------------------
MEASURED 2026-12-13 on this host: the decompile MCP server on
127.0.0.1:7777 had been running for NINE DAYS and every new session
was refused with

    HTTP 500 transport error: Already connected to a transport.

while its own `/healthz` answered `{"status":"ok"}` and its `/metrics`
answered `decompile_active_transports 1`.  A health check therefore
could not tell a SERVING server from a BRICKED one: the health
endpoint says the process is alive, and the question a real job asks
is whether a SESSION can be opened.

The preflight asks the real question -- it opens a real session with
the platform's OWN client (`tools/mcp_call.py`) -- and reports
SERVING / BRICKED / DOWN.

WHY THE PREFLIGHT'S TEETH MATTER MORE THAN USUAL
------------------------------------------------
A preflight that always says SERVING is worse than no preflight,
because it is asked precisely when something is wrong.  So each guard
is shown able to fail.

The teeth
---------
The preflight is mutated in a COPY (never in the shared tree) and
each mutation must change the verdict that the unmutated tool
produces for the SAME measured state:

  1. the session probe's FAILURE branch removed -> a refused
     handshake is reported as SERVING;
  2. the health check removed -> a server that does not answer at
     all is reported as SERVING instead of DOWN;
  3. the bricked-verdict branch removed -> a refused handshake is
     reported as SERVING instead of BRICKED.

Each tooth also asserts the UNMUTATED tool reaches the right verdict
for the same state, so a tooth cannot pass by being inert in both
directions.

THE TWO STATES ARE MEASURED, NOT ASSUMED
-----------------------------------------
The test measures the LIVE server in BOTH states.  SERVING is the
normal state.  BRICKED is produced for real: the test opens a
session with a raw HTTP client and then ABANDONS it without the
DELETE that releases the transport -- which is exactly how the
nine-day-old process was bricked.  No fault injection into the
server's own code is needed, because the fault IS the abandoned
session.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _common import BASE                                  # noqa: E402

TOOL = os.path.join(BASE, "tools", "mcp_preflight.py")
URL = "http://127.0.0.1:7777/mcp"
HEALTH = "http://127.0.0.1:7777/healthz"
METRICS = "http://127.0.0.1:7777/metrics"


def _load(tag, path):
    # A COPY of the tool lives in a temp dir, so it cannot find the
    # platform's own MCP client by walking up from its own path.  The
    # tool reads HEX_BASE for exactly this: the copy is the tool, but
    # the CLIENT it drives is the platform's real one -- a copy that
    # re-implemented the client would be measuring a different thing.
    os.environ.setdefault("HEX_BASE", BASE)
    spec = importlib.util.spec_from_file_location("w14_pf_%s" % tag, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["w14_pf_%s" % tag] = mod
    spec.loader.exec_module(mod)
    return mod


def _server_up():
    try:
        urllib.request.urlopen(HEALTH, timeout=8).read()
        return True
    except Exception:
        return False


def _abandon_a_session():
    """Brick the server for real: open a session and never release it.

    This is exactly how the nine-day-old process was bricked -- a
    client that vanished without the DELETE that frees the transport.
    The abandoned session holds the server's single transport, so the
    NEXT initialize() is refused.
    """
    hdr = {"Content-Type": "application/json",
           "Accept": "application/json, text/event-stream"}
    payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2024-11-05",
                          "capabilities": {},
                          "clientInfo": {"name": "w14-preflight",
                                         "version": "1"}}}
    req = urllib.request.Request(URL, data=json.dumps(payload).encode(),
                                 headers=hdr, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
    except Exception:
        # A refused initialize is already bricked.
        return True
    # No DELETE: the transport is now held by nobody.
    return True


def _restore():
    """Restart the server so the next test sees a SERVING one."""
    script = os.path.join(BASE, "tools", "restart_decompile.sh")
    try:
        subprocess.run(["bash", script, "7777"], capture_output=True,
                       text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return _server_up()


def preflight_has_teeth():
    """Each guard must be shown able to fail."""
    if not os.path.isfile(TOOL):
        return False, "tools/mcp_preflight.py is missing"
    if not _server_up():
        from _common import skipped
        return skipped("the decompile MCP server is not running on :7777 "
                       "(start it with tools/restart_decompile.sh 7777)")
    lines = []
    tmp = tempfile.mkdtemp(prefix="w14-pf-teeth-")
    ref = _load("ref", TOOL)
    try:
        src = open(TOOL).read()

        def variant(tag, old, new, count=1):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "pf_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, count))
            return _load(tag, path), None

        # ---- the SERVING state, measured on the live server ----------
        serving = ref.preflight(URL, HEALTH, METRICS, timeout=120)
        if serving["verdict"] != "SERVING":
            return False, ("the live server did not measure as SERVING "
                           "(verdict %r, detail %r) -- the tooth would be "
                           "measuring nothing"
                           % (serving["verdict"], serving["detail"]))
        lines.append("the live server measures as SERVING (a real session "
                     "opened and listed %s)"
                     % serving["detail"].split()[-2]
                     if serving["detail"].split()[-1:] == ["tools"]
                     else "the live server measures as SERVING")

        # TEETH 1: the session probe's FAILURE detection removed -> the
        # probe reports a refused handshake as a successful one, and the
        # tool then reports the BRICKED server as SERVING.
        mod, err = variant("no_failure",
                           '            return False, line.strip()',
                           '            return True, line.strip()')
        if mod is None:
            return False, err
        # With the branch removed the tool must no longer reach
        # "SERVING" for a probe that failed -- so the bricked server
        # must be reported as something else.
        _abandon_a_session()
        try:
            broken = ref.preflight(URL, HEALTH, METRICS, timeout=120)
            broken_mod = mod.preflight(URL, HEALTH, METRICS, timeout=120)
        finally:
            _restore()
        if broken["verdict"] != "BRICKED":
            return False, ("the live server did not measure as BRICKED "
                           "after a session was abandoned (verdict %r, "
                           "detail %r) -- the tooth would be measuring "
                           "nothing" % (broken["verdict"], broken["detail"]))
        if broken_mod["verdict"] != "SERVING":
            return False, ("teeth 1: with the probe's failure detection "
                           "removed the BRICKED server was reported as %r, "
                           "not SERVING -- the mutation does not bite"
                           % broken_mod["verdict"])
        if broken_mod["verdict"] == broken["verdict"]:
            return False, ("teeth 1: with the probe's failure detection "
                           "removed the verdict did not CHANGE (%r -> %r) "
                           "-- the mutation does not bite"
                           % (broken["verdict"], broken_mod["verdict"]))
        lines.append("teeth 1: a refused handshake is NOT reported as "
                     "SERVING (%s vs %s -- the tool without the failure "
                     "detection calls it SERVING)"
                     % (broken["verdict"], broken_mod["verdict"]))

        # TEETH 2: the health check removed -> a server that does not
        # answer is reported as SERVING instead of DOWN.
        mod, err = variant("no_health",
                           '    if h is None:\n'
                           '        report["verdict"] = "DOWN"',
                           '    if False:\n'
                           '        report["verdict"] = "DOWN"')
        if mod is None:
            return False, err
        down_ref = ref.preflight(URL, "http://127.0.0.1:1/healthz",
                                 METRICS, timeout=30)
        down_mod = mod.preflight(URL, "http://127.0.0.1:1/healthz",
                                 METRICS, timeout=30)
        if down_ref["verdict"] != "DOWN":
            return False, ("the dead endpoint did not measure as DOWN "
                           "(verdict %r) -- the tooth would be measuring "
                           "nothing" % down_ref["verdict"])
        if down_mod["verdict"] == "DOWN":
            return False, ("teeth 2: with the health check removed the "
                           "server that does not answer was STILL "
                           "reported as DOWN -- the mutation does not bite")
        lines.append("teeth 2: a server that does not answer is DOWN, "
                     "and the tool without the health check says %r"
                     % down_mod["verdict"])

        # TEETH 3: the BRICKED branch removed -> a refused handshake is
        # reported as SERVING instead of BRICKED.
        mod, err = variant("no_bricked",
                           '    report["verdict"] = "BRICKED"',
                           '    report["verdict"] = "SERVING"')
        if mod is None:
            return False, err
        _abandon_a_session()
        try:
            b_ref = ref.preflight(URL, HEALTH, METRICS, timeout=120)
            b_mod = mod.preflight(URL, HEALTH, METRICS, timeout=120)
        finally:
            _restore()
        if b_ref["verdict"] != "BRICKED":
            return False, ("the bricked server did not measure as "
                           "BRICKED (verdict %r) -- the tooth would be "
                           "measuring nothing" % b_ref["verdict"])
        if b_mod["verdict"] == b_ref["verdict"]:
            return False, ("teeth 3: with the BRICKED branch removed the "
                           "verdict did not CHANGE (%r -> %r) -- the "
                           "mutation does not bite"
                           % (b_ref["verdict"], b_mod["verdict"]))
        lines.append("teeth 3: a refused handshake is BRICKED, and the "
                     "tool without the branch says %r" % b_mod["verdict"])

        # The server must be SERVING again after the test's restore.
        final = ref.preflight(URL, HEALTH, METRICS, timeout=120)
        if final["verdict"] != "SERVING":
            return False, ("the server was left %r after the test -- the "
                           "test must leave the host as it found it"
                           % final["verdict"])
        lines.append("the server was left SERVING, as it was found")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "; ".join(lines)


def register(item):
    item("v14.mcp.preflight.has.teeth", "v13.8 self-improvement",
         "the decompile MCP server's preflight must be able to fail: a "
         "server that answers /healthz but REFUSES every session is "
         "BRICKED, not SERVING, and a server that does not answer at all "
         "is DOWN -- measured on the live server in both states, with "
         "the SERVING branch, the health check and the BRICKED branch "
         "each shown to stop working when removed",
         preflight_has_teeth)
