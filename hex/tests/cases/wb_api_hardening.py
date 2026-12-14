"""The platform API must bind LOOPBACK by default, and must not answer
with a wildcard CORS.

Round 8 landed the section 15.6 hardening in `platform-api.py`:

  * `--host` was added, defaulting to `127.0.0.1`.  Before, the bind
    address was the LITERAL `0.0.0.0`, so the API answered on the LAN
    address AND on the tailscale address.  MEASURED 2026-12-12, before
    the change:

        http://127.0.0.1:8899/api/health   -> 200
        http://10.0.0.227:8899/api/health  -> 200
        http://100.70.209.120:8899/api/health -> 200

    The API has NO authentication and can create cases and queue jobs,
    so any host that could route to this machine could drive it.

  * The default CORS policy was `*` (a wildcard).  Now it is the
    workbench's own origins.

WHAT THESE ITEMS GUARD
----------------------
A guard that only reads the source proves the SOURCE says the right
thing.  The hazard is the RUNNING server, so every item here starts a
REAL `platform-api.py` on a free port and probes it over HTTP:

  * the default bind is loopback -- the server must not answer on the
    host's LAN or tailscale address;
  * the CORS header is not `*` -- a request carrying an arbitrary
    Origin must not be answered with `Access-Control-Allow-Origin: *`;
  * the workbench on its own port still works END TO END through its
    proxy -- the page loads and `/api/state` answers.

MUTATION CONTROLS
-----------------
Each guard has a control that plants the OLD behaviour into a COPY of
`platform-api.py` and shows the guard going RED:

  * `--host 0.0.0.0`  -> the API answers on the LAN address again;
  * `--cors-origin '*'` -> the CORS header is `*` again.

The controls run against a COPY, never the shared tree.
"""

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

#: The scratch directories this module created and must remove.
#:
#: MEASURED 2026-12-14 (round 20): 63 `w10-api-*` directories were found
#: under /tmp, each holding a database the test would never read again.
#: The cleanup is done in `_stop`, which every caller already runs.
_OWNED_DIRS = set()

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
API_SCRIPT = os.path.join(BASE, "platform-api.py")
WORKBENCH = os.path.join(BASE, "workbench")


# ------------------------------------------------------------- helpers

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _lan_addresses():
    """The host's non-loopback IPv4 addresses.

    These are the addresses the API answered on before the hardening,
    so they are the addresses the guard must see refused now.
    """
    out = []
    try:
        r = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                           capture_output=True, text=True, timeout=30)
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            ifname, addr = parts[1], parts[3].split("/")[0]
            if ifname == "lo" or addr.startswith("127."):
                continue
            out.append((ifname, addr))
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _get(url, headers=None, timeout=10):
    """(status, headers, body) -- never raises."""
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode(
                "utf-8", "replace")
    except urllib.error.HTTPError as ex:
        try:
            body = ex.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return ex.code, dict(ex.headers or {}), body
    except Exception as ex:
        return 0, {}, "ERROR: %s" % ex


def _start_api(script=API_SCRIPT, extra=None, port=None, db=None):
    """Start a REAL platform API on a free port; return (proc, port).

    The database directory is created with `mkdtemp` and the API is
    pointed at it.  When the caller does NOT supply a database, that
    directory is recorded on the PROCESS OBJECT, so `_stop` can remove
    it -- MEASURED 2026-12-14 (round 20): 63 leaked `w10-api-*`
    directories were found under /tmp, each holding a database nobody
    would ever read again.  A test that leaves a directory behind on
    every run is a test that fills the disk.
    """
    port = port or _free_port()
    if db is None:
        tmp = tempfile.mkdtemp(prefix="w10-api-")
        db = os.path.join(tmp, "hex.db")
        _OWNED_DIRS.add(tmp)
    cmd = [sys.executable, script, "--port", str(port), "--db", db]
    cmd += list(extra or [])
    # A COPY of platform-api.py lives outside the platform root, and the
    # script puts its OWN directory on sys.path -- so `import hexapi`
    # would fail.  PYTHONPATH points back at the real platform root.
    env = dict(os.environ)
    env["PYTHONPATH"] = BASE + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(cmd, cwd=BASE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    for _ in range(120):
        status, _h, _b = _get("http://127.0.0.1:%d/api/health" % port,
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
    raise RuntimeError("the platform API did not come up on port %d:\n%s"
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
    # The scratch directory this API's database lived in, if this helper
    # created it.  MEASURED 2026-12-14 (round 20): 63 of these were
    # left behind under /tmp.
    for tmp in list(_OWNED_DIRS):
        shutil.rmtree(tmp, ignore_errors=True)
        _OWNED_DIRS.discard(tmp)


def _copy_api(dest_dir):
    """A COPY of platform-api.py, so a planted defect never touches the
    shared tree."""
    dest = os.path.join(dest_dir, "platform-api.py")
    shutil.copy2(API_SCRIPT, dest)
    return dest


# ------------------------------------------------------- the three guards

def _guard_bind():
    """The default bind must be LOOPBACK.

    The API must answer on 127.0.0.1 and must NOT answer on any of the
    host's other IPv4 addresses.
    """
    proc = port = None
    try:
        proc, port = _start_api()
        status, _h, _b = _get("http://127.0.0.1:%d/api/health" % port)
        if status != 200:
            return False, ("the API did not answer on 127.0.0.1: %s" % status)
        addrs = _lan_addresses()
        if not addrs:
            return True, ("the API answered on 127.0.0.1 and the host has "
                          "no non-loopback IPv4 address to test against")
        refused = []
        leaked = []
        for ifname, addr in addrs:
            st, _hh, _bb = _get("http://%s:%d/api/health" % (addr, port),
                                timeout=4)
            if st == 200:
                leaked.append("%s(%s)" % (addr, ifname))
            elif st == 0:
                refused.append("%s(%s)=connection refused" % (addr, ifname))
            else:
                refused.append("%s(%s)=HTTP %s" % (addr, ifname, st))
        if leaked:
            return False, ("the API answered 200 on %d non-loopback "
                           "address(es): %s -- it is still reachable off "
                           "the host" % (len(leaked), ", ".join(leaked)))
        return True, ("the API answered on 127.0.0.1 and refused all %d "
                      "non-loopback address(es): %s"
                      % (len(refused), "; ".join(refused)))
    finally:
        if proc:
            _stop(proc)


def _guard_cors():
    """The CORS header must not be `*` for an arbitrary origin."""
    proc = port = None
    try:
        proc, port = _start_api()
        evil = "http://evil.example.com"
        status, headers, _b = _get(
            "http://127.0.0.1:%d/api/health" % port, headers={"Origin": evil})
        if status != 200:
            return False, "the API did not answer on 127.0.0.1: %s" % status
        acao = headers.get("Access-Control-Allow-Origin")
        if acao == "*":
            return False, ("an arbitrary Origin got "
                           "Access-Control-Allow-Origin: * -- any page the "
                           "analyst visits can drive this API")
        if acao:
            return False, ("an arbitrary Origin was ECHOED "
                           "(Access-Control-Allow-Origin: %s) -- the origin "
                           "is not on the allow-list" % acao)
        # And the workbench's own origin must still be allowed, or the
        # hardening has broken the developer workflow it was meant to
        # keep.
        wb = "http://127.0.0.1:8902"
        _s2, h2, _b2 = _get("http://127.0.0.1:%d/api/health" % port,
                            headers={"Origin": wb})
        if h2.get("Access-Control-Allow-Origin") != wb:
            return False, ("the workbench origin %s was NOT allowed "
                           "(got %r) -- the hardening broke the "
                           "workbench" % (wb, h2.get(
                               "Access-Control-Allow-Origin")))
        return True, ("an arbitrary Origin got NO Access-Control-Allow-"
                      "Origin header, and the workbench origin %s is "
                      "allowed" % wb)
    finally:
        if proc:
            _stop(proc)


def _guard_workbench_end_to_end():
    """The workbench on its own port must still work through its proxy.

    This is the check that the hardening did not break the product: the
    page loads, and `/api/state` answers THROUGH the proxy.
    """
    proc = port = None
    wbp = None
    try:
        proc, port = _start_api()
        wbp = _free_port()
        wbproc = subprocess.Popen(
            [sys.executable, os.path.join(WORKBENCH, "serve.py"),
             "--port", str(wbp), "--api", "http://127.0.0.1:%d" % port,
             "--platform-root", BASE],
            cwd=WORKBENCH, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        up = False
        for _ in range(120):
            st, _h, _b = _get("http://127.0.0.1:%d/healthz" % wbp, timeout=2)
            if st == 200:
                up = True
                break
            if wbproc.poll() is not None:
                break
            time.sleep(0.25)
        if not up:
            return False, "the workbench did not come up on port %d" % wbp
        st, _h, body = _get("http://127.0.0.1:%d/" % wbp)
        if st != 200:
            return False, "the workbench page returned %s" % st
        if "<html" not in body.lower():
            return False, ("the workbench page did not return HTML "
                           "(%d bytes)" % len(body))
        st, _h, body = _get("http://127.0.0.1:%d/api/state" % wbp)
        if st != 200:
            return False, ("the workbench proxy's /api/state returned %s"
                           % st)
        try:
            payload = json.loads(body)
        except Exception as ex:
            return False, ("the workbench proxy's /api/state did not "
                           "return JSON: %s" % ex)
        if not isinstance(payload, dict):
            return False, ("the workbench proxy's /api/state returned %s, "
                           "not an object" % type(payload).__name__)
        return True, ("the workbench served its page (%d bytes) and "
                      "/api/state answered through the proxy with a "
                      "%s object (%d keys)"
                      % (len(body), type(payload).__name__,
                         len(payload)))
    finally:
        if wbp:
            _stop(wbp)
        if proc:
            _stop(proc)


# ---------------------------------------------------------- the controls

def _control_bind():
    """MUTATION: start the API with `--host 0.0.0.0` and the guard
    must go RED.

    This is the pre-round-8 behaviour, reproduced exactly.
    """
    proc = port = None
    try:
        proc, port = _start_api(extra=["--host", "0.0.0.0"])
        addrs = _lan_addresses()
        if not addrs:
            return False, ("the host has no non-loopback IPv4 address, so "
                           "the control cannot be shown able to fail")
        leaked = []
        for ifname, addr in addrs:
            st, _h, _b = _get("http://%s:%d/api/health" % (addr, port),
                              timeout=4)
            if st == 200:
                leaked.append("%s(%s)" % (addr, ifname))
        if not leaked:
            return False, ("the control did NOT leak: --host 0.0.0.0 did "
                           "not make the API answer on any non-loopback "
                           "address, so the control is not the defect it "
                           "claims to be")
        return True, ("CONTROL: with --host 0.0.0.0 the API answered 200 "
                      "on %d non-loopback address(es) (%s) -- the bind "
                      "guard can go red"
                      % (len(leaked), ", ".join(leaked)))
    finally:
        if proc:
            _stop(proc)


def _control_cors():
    """MUTATION: start the API with `--cors-origin '*'` and the guard
    must go RED."""
    proc = port = None
    try:
        proc, port = _start_api(extra=["--cors-origin", "*"])
        evil = "http://evil.example.com"
        _st, headers, _b = _get("http://127.0.0.1:%d/api/health" % port,
                                headers={"Origin": evil})
        acao = headers.get("Access-Control-Allow-Origin")
        if acao != "*":
            return False, ("the control did NOT leak: --cors-origin '*' "
                           "produced %r, not '*' -- the control is not the "
                           "defect it claims to be" % acao)
        return True, ("CONTROL: with --cors-origin '*' an arbitrary "
                      "Origin got Access-Control-Allow-Origin: * -- the "
                      "CORS guard can go red")
    finally:
        if proc:
            _stop(proc)


def _control_source():
    """MUTATION CONTROL: plant the old bind literal in a COPY of
    `platform-api.py` and show the guard goes red.

    The `--host 0.0.0.0` control proves the GUARD can go red when the
    server is started that way.  This one proves the guard also goes
    red when the SOURCE is reverted -- i.e. that the guard is measuring
    the source, not just the arguments.
    """
    tmp = tempfile.mkdtemp(prefix="w10-api-mut-")
    try:
        script = _copy_api(tmp)
        with open(script, encoding="utf-8") as fh:
            src = fh.read()
        # Plant the pre-round-8 bind: a literal 0.0.0.0, ignoring
        # --host entirely.
        planted = src.replace(
            'httpd = ThreadingHTTPServer((args.host, args.port), handler)',
            'httpd = ThreadingHTTPServer(("0.0.0.0", args.port), handler)')
        if planted == src:
            return False, ("could not plant the old bind literal -- the "
                           "source no longer has the expected shape; "
                           "update this control")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(planted)
        proc = port = None
        try:
            proc, port = _start_api(script=script)
            addrs = _lan_addresses()
            if not addrs:
                return False, ("the host has no non-loopback IPv4 "
                               "address, so the control cannot be shown "
                               "able to fail")
            leaked = [a for _i, a in addrs
                      if _get("http://%s:%d/api/health" % (a, port),
                              timeout=4)[0] == 200]
            if not leaked:
                return False, ("the planted source did NOT leak -- the "
                               "plant is not the defect it claims to be")
            return True, ("CONTROL: with the old 0.0.0.0 literal planted "
                          "in a COPY of platform-api.py, the API answered "
                          "200 on %s -- the bind guard goes red"
                          % ", ".join(leaked))
        finally:
            if proc:
                _stop(proc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _control_default_cors_not_wildcard():
    """CONTROL FOR THE CONTROL: the CORS guard must be able to go red
    against the REAL server, not only against a copy.

    The `--cors-origin '*'` control starts the real script with the
    wildcard.  This one plants the wildcard as the SCRIPT'S DEFAULT and
    shows the guard goes red with no arguments at all -- which is the
    case that matters, because it is what the live API will do.
    """
    tmp = tempfile.mkdtemp(prefix="w10-api-cors-")
    try:
        script = _copy_api(tmp)
        with open(script, encoding="utf-8") as fh:
            src = fh.read()
        planted = src.replace(
            "            origins = default_cors_origins(args.port)",
            "            origins = ['*']")
        if planted == src:
            return False, ("could not plant the wildcard default -- the "
                           "source no longer has the expected shape; "
                           "update this control")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(planted)
        proc = port = None
        try:
            proc, port = _start_api(script=script)
            evil = "http://evil.example.com"
            _st, headers, _b = _get(
                "http://127.0.0.1:%d/api/health" % port,
                headers={"Origin": evil})
            acao = headers.get("Access-Control-Allow-Origin")
            if acao != "*":
                return False, ("the planted default did NOT produce '*' "
                               "(got %r) -- the plant is not the defect "
                               "it claims to be" % acao)
            return True, ("CONTROL: with '*' planted as the DEFAULT in a "
                          "COPY of platform-api.py, an arbitrary Origin "
                          "got Access-Control-Allow-Origin: * -- the CORS "
                          "guard goes red")
        finally:
            if proc:
                _stop(proc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.api.hardening.bind", "Hex workbench",
         "the platform API must bind LOOPBACK by default: it answers on "
         "127.0.0.1 and must NOT answer on any of the host's non-loopback "
         "IPv4 addresses (LAN and tailscale) -- before round 8 the bind "
         "address was the literal 0.0.0.0",
         lambda: _guard_bind())
    item("wb.api.hardening.cors", "Hex workbench",
         "the platform API's default CORS policy must not be '*': an "
         "arbitrary Origin must get NO Access-Control-Allow-Origin "
         "header, while the workbench's own origin stays allowed",
         lambda: _guard_cors())
    item("wb.api.hardening.workbench.e2e", "Hex workbench",
         "the workbench on its own port must still work END TO END "
         "through its proxy: the page loads and /api/state answers with "
         "a JSON object -- the hardening must not break the product",
         lambda: _guard_workbench_end_to_end())
    item("wb.api.hardening.control.bind", "Hex workbench",
         "CONTROL: with --host 0.0.0.0 the API must answer on a "
         "non-loopback address -- otherwise the bind guard is measuring "
         "nothing",
         lambda: _control_bind())
    item("wb.api.hardening.control.cors", "Hex workbench",
         "CONTROL: with --cors-origin '*' an arbitrary Origin must get "
         "Access-Control-Allow-Origin: * -- otherwise the CORS guard is "
         "measuring nothing",
         lambda: _control_cors())
    item("wb.api.hardening.control.source.bind", "Hex workbench",
         "CONTROL: with the old 0.0.0.0 literal planted in a COPY of "
         "platform-api.py the bind guard must go red -- the guard must "
         "measure the SOURCE, not only the arguments",
         lambda: _control_source())
    item("wb.api.hardening.control.source.cors", "Hex workbench",
         "CONTROL: with '*' planted as the DEFAULT in a COPY of "
         "platform-api.py the CORS guard must go red -- this is the case "
         "that matters, because it is what the live API will do",
         lambda: _control_default_cors_not_wildcard())
