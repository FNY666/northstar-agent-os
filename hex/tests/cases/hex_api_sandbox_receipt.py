"""HEX API -- the RECEIPT'S OWN PROOF, and the PROXY BOUND (round 23).

THE DEFECT (round 23)
---------------------
Round 23 audited the egress/forwarder trust surface round 22 did not
close.  Four surfaces were named; three of them are NOT bypasses, and
one of them is a real bypass of the iron rule's own PROOF.

F1.  THE RECEIPT SAID `ran: True` FOR A TOOL THAT DID NOT RUN.
     MEASURED: `run_sandboxed` REFUSES to run the tool when the
     CONTAINMENT check or the SECRECY check fails -- it returns rc 126,
     an empty stdout, and `not_run: True` -- and `registry._run_tool`
     wrote `"ran": True` for it anyway.

     That matters because the receipt IS the proof.  A consumer that
     reads `ran` -- `tests/cases/wb_catalog_round13.py` does, to insist
     that a tool which reads untrusted content and runs commands ran in
     the disposable container -- was satisfied by a receipt that LIED.  A
     guard that a lie can satisfy is not a guard.

F2.  THE IMAGE'S OWN `http_proxy` OVERRODE THE PLATFORM'S FORWARDER.
     MEASURED: `scrubbed_env` gives the IMAGE's values precedence over
     the platform's declared environment ("THE IMAGE'S VALUES WIN",
     because the image is what finds the tools on `PATH`).  So an image
     carrying `ENV http_proxy=http://evil:9999` made the container's
     `http_proxy` the IMAGE's -- and the forwarder, which is the whole
     egress bound, was not in the path at all.  The bound was a
     function of the IMAGE, and the image is a third party.

F3.  `all_proxy`/`ALL_PROXY` WERE NAMED NOWHERE.  MEASURED: `curl`
     and `requests` honour `ALL_PROXY` when no scheme-specific proxy
     is set.  Leaving it out meant the bound held for `urllib` and
     had a hole for everything else.

THE FIX
-------
  * `ran` is the MEASUREMENT: it is true only when the tool actually
    ran.  `not_run` is carried, so a reader can see WHY.
  * the PLATFORM's proxy names beat the IMAGE's, and a proxy name the
    platform did not set is CLEARED.  `PATH` is still the image's,
    because the image is what finds the tools; the proxy is the
    platform's, because the proxy is what bounds the reach.

MEASURED AND NOT A BYPASS (these are asserted, so a later edit that
loosens them is caught)
------------------------------------------------------------
  * THE FORWARDER RE-CHECKS EVERY HOP.  MEASURED: `api.github.com`
    answers `302` with `Location:
    https://codeload.github.com/...`, and the forwarder refused the
    second hop with `403 Forbidden` ("Tunnel connection failed: 403
    Forbidden") -- because the forwarder checks the host of EVERY
    request it forwards, not just the first.  A redirect to a
    disallowed host is therefore REFUSED, not followed.

  * `sandbox_loopback` IS CODE-ONLY.  It is set at the `_register()`
    call sites and read from the tool object; `Tool.validate` refuses
    an unknown parameter name, so a caller cannot name it.

  * A CALLER-TYPED URL IS ALREADY BOUNDED AT THE HOST.  MEASURED:
    `validate()` refuses `http://169.254.169.254/opc/v1/instance/`
    with "names the host '169.254.169.254', which is outside the
    hosts the platform is allowed to fetch".  The ledger row that
    claimed otherwise is STALE.

FOUR ITEMS
----------
  hexapi.api.sandbox.receipt.ran.is.a.measurement
      -- the receipt's `ran` is true only when the tool actually ran;
         a tool refused by the containment check is reported as NOT
         run, and the receipt carries the reason.

  hexapi.api.sandbox.receipt.ran.control
      -- the MUTATION CONTROL: a copy whose `ran` is hard-coded back
         to `True` says the tool ran when it did not -- so the item
         measures the receipt and not the check.

  hexapi.api.sandbox.proxy.is.the.platforms.not.the.images
      -- the container's proxy names are the PLATFORM's, an image's
         `http_proxy` cannot override them, and a proxy name the
         platform did not set is cleared.

  hexapi.api.sandbox.forwarder.rechecks.every.hop
      -- the forwarder refuses a redirect to a host outside its
         allowlist, and `sandbox_loopback` is not a caller-typed
         parameter.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _common import BASE, skipped                          # noqa: E402

#: The names the platform's proxy bound is expressed in.
PROXY_NAMES = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
               "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY")

#: The name a caller-typed parameter would have to use to spoof the
#: declared loopback exception.
LOOPBACK_PARAM = "sandbox_loopback"

#: A stub origin that redirects to the cloud metadata service.  The
#: redirect is the point: the ORIGIN is what the caller names, and the
#: metadata service is where the redirect goes.
REDIRECT_STUB_SRC = r'''
import http.server


class H(http.server.BaseHTTPRequestHandler):
    def _redirect(self):
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/opc/v1/instance/")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/redir"):
            self._redirect()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"W12R23-ORIGIN\n")

    def do_POST(self):
        self._redirect()

    def log_message(self, *a):
        pass


print("READY", flush=True)
http.server.HTTPServer(("127.0.0.1", 18123), H).serve_forever()
'''


def _scratch(prefix):
    root = os.path.expanduser("~/w12tmp/scratch")
    os.makedirs(root, exist_ok=True)
    return tempfile.mkdtemp(prefix=prefix, dir=root)


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _copy_tree(src, dst, names=("hexapi", "tools")):
    for name in names:
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if not os.path.isdir(s):
            continue
        shutil.copytree(s, d, ignore=shutil.ignore_patterns("__pycache__"))
    # The container's private state is SHADOWED by a tmpfs mounted at
    # `/plat/work/hex`, and docker has to create that mountpoint inside
    # the container's own rootfs -- so the copy needs the directory to
    # exist.  MEASURED, without it the container cannot start at all
    # ("error mounting \"tmpfs\" to rootfs at \"/plat/work/hex\": create
    # mountpoint"), and the job then fails with rc 127 for a reason that
    # has nothing to do with the receipt.
    os.makedirs(os.path.join(dst, "work", "hex"), exist_ok=True)


def _docker_available():
    if shutil.which("docker") is None:
        return False, "docker is not installed"
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, text=True,
                           timeout=60, check=False)
    except Exception as ex:                            # noqa
        return False, "docker could not be asked: %s" % ex
    if r.returncode != 0:
        return False, "docker is not usable: %s" % (r.stderr or "")[:120]
    return True, ""


def _plant_ran_always_true(tree):
    """Turn the receipt's `ran` back into an INTENTION.

    The anchor is the line that computes it, so a copy whose anchor has
    drifted measures nothing -- and the function returns None so the
    caller can say so rather than report a vacuous pass.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, "r", encoding="utf-8") as fh:
        src = fh.read()
    anchor = '"ran": not _not_run,'
    if anchor not in src:
        return None
    src = src.replace(anchor, '"ran": True,')
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return path


def _receipt_for(tree, tool_id="g6.enumeration_triage"):
    """Run a tool through the platform's OWN registry and return the
    receipt the job would carry.

    The containment check is PLANTED to fail, so the tool is refused
    before it runs -- which is the state the receipt has to describe
    honestly.  The receipt is read out of the registry's own result
    dict, which is the dict the worker copies into the job record.
    """
    driver = r'''
import json, os, sys
sys.path.insert(0, %r)
from hexapi import registry, sandbox_exec

def broken(container_name, base=None, timeout=120):
    return {"checked": True, "shadowed": False, "readable": ["api-token"],
            "ok": False, "detail": "W12R23 PLANTED containment failure"}

sandbox_exec.check_containment = broken

outdir = sys.argv[1]
target = sys.argv[2]
tool = registry.get(sys.argv[3])
res = registry.run_adapter(tool, {}, {"path": target, "kind": "directory"},
                           outdir, timeout=300)
sys.stdout.write("W12R23RC=%%s\n" %% res.get("exit_code"))
sys.stdout.write("W12R23OUT=%%s\n" %% json.dumps(res.get("sandbox")))
sys.stdout.write("W12R23STDOUT=%%s\n" %% (res.get("stdout") or ""))
''' % (os.path.join(tree),)
    outdir = os.path.join(tree, "work", "w12r23-out")
    os.makedirs(outdir, exist_ok=True)
    target = os.path.join(tree, "work", "w12r23-target")
    os.makedirs(target, exist_ok=True)
    with open(os.path.join(target, "sample.txt"), "w", encoding="utf-8") as fh:
        fh.write("W12R23\n")
    try:
        r = subprocess.run([sys.executable, "-c", driver, outdir, target,
                            tool_id],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=tree)
    except Exception as ex:                            # noqa
        return {"rc": None, "sandbox": None, "stdout": "",
                "stderr": "the driver failed: %s" % ex}
    out = {"rc": None, "sandbox": None, "stdout": "", "stderr": r.stderr}
    for line in (r.stdout or "").splitlines():
        if line.startswith("W12R23RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                         # noqa
                pass
        elif line.startswith("W12R23OUT="):
            try:
                out["sandbox"] = json.loads(line.split("=", 1)[1] or "null")
            except Exception:                         # noqa
                out["sandbox"] = None
        elif line.startswith("W12R23STDOUT="):
            out["stdout"] = line.split("=", 1)[1]
    return out


# --------------------------------------------------------------- item one

def receipt_ran_is_a_measurement():
    """The receipt's `ran` is a MEASUREMENT, not an intention.

    MEASURED: the sandbox REFUSES to run a tool whose containment check
    fails -- rc 126, an empty stdout, `not_run: True` -- and the
    receipt used to say `"ran": True` for it.  A reader that trusts
    `ran` (and `tests/cases/wb_catalog_round13.py` does) would then
    believe the untrusted tool ran inside the disposable container
    when it did not run at all.
    """
    lines = []
    work = _scratch("w12r23-ran-")
    try:
        tree = os.path.join(work, "live")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)

        res = _receipt_for(tree)
        if res.get("rc") is None:
            return False, ("the driver did not run: %s"
                           % (res.get("stderr") or "")[:300])
        lines.append("the tool was refused before it ran: rc=%s"
                     % res.get("rc"))
        if res.get("rc") != 126:
            return False, ("the planted containment failure did not stop "
                           "the tool: rc=%s -- so nothing was measured"
                           % res.get("rc"))
        if res.get("stdout"):
            return False, ("the tool produced output even though it was "
                           "refused: %r" % res["stdout"][:120])

        sb = res.get("sandbox")
        if not isinstance(sb, dict):
            return False, ("the receipt carries no sandbox receipt at "
                           "all: %r" % (sb,))
        lines.append("the receipt: ran=%r not_run=%r"
                     % (sb.get("ran"), sb.get("not_run")))
        if sb.get("ran") is not False:
            return False, ("the receipt says the tool RAN (ran=%r) when it "
                           "was refused before it ran -- the receipt lies"
                           % (sb.get("ran"),))
        if sb.get("not_run") is not True:
            return False, ("the receipt does not say the tool did not run "
                           "(not_run=%r)" % (sb.get("not_run"),))
        # the REASON has to be in the receipt, or a reader cannot tell a
        # refusal from a crash.
        detail = json.dumps(sb)
        if "PLANTED containment failure" not in detail:
            return False, ("the receipt does not carry the reason the "
                           "tool was refused: %s" % detail[:400])
        lines.append("the receipt says the tool did NOT run, and carries "
                     "the reason")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item two

def receipt_ran_control():
    """CONTROL: a copy whose `ran` is hard-coded back to `True` says the
    tool ran when it did not -- so the item measures the RECEIPT and not
    the containment check.
    """
    lines = []
    work = _scratch("w12r23-ranctl-")
    try:
        tree = os.path.join(work, "mutant")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        planted = _plant_ran_always_true(tree)
        if planted is None:
            return skipped("the anchor for the mutation has drifted, so "
                           "the control would measure nothing")
        lines.append("the copy's `ran` is hard-coded back to True")

        res = _receipt_for(tree)
        if res.get("rc") is None:
            return False, ("the driver did not run: %s"
                           % (res.get("stderr") or "")[:300])
        sb = res.get("sandbox") or {}
        lines.append("the mutant's receipt: ran=%r not_run=%r"
                     % (sb.get("ran"), sb.get("not_run")))
        if sb.get("ran") is not True:
            return False, ("the MUTANT does NOT say the tool ran "
                           "(ran=%r) -- so the mutation did not take, and "
                           "the control measures nothing"
                           % (sb.get("ran"),))
        lines.append("the mutant is caught: it says the tool ran when it "
                     "did not, so the fixed code and the broken code are "
                     "told apart")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------- item three

def proxy_is_the_platforms_not_the_images():
    """The container's proxy names are the PLATFORM's.

    MEASURED: `scrubbed_env` gives the IMAGE's values precedence, so an
    image carrying `ENV http_proxy=http://evil:9999` overrode the
    forwarder's address -- and the forwarder is the whole egress bound.
    The bound was a function of the image, and the image is a third
    party.

    So the platform's proxy names win, and a proxy name the platform
    did not set is CLEARED -- `all_proxy`/`ALL_PROXY` included, which
    `curl` and `requests` honour and which nothing here named.
    """
    lines = []
    work = _scratch("w12r23-proxy-")
    try:
        tree = os.path.join(work, "live")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        module_path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        mod = _load_module("w12r23_proxy", module_path)

        # --- THE PLATFORM'S SIDE: what does it declare?
        egress = mod.egress_env(mod.EGRESS_NETWORK)
        if not egress:
            return False, ("the platform declares NO proxy for the "
                           "internal network, so there is nothing to win")
        lines.append("the platform declares: %s"
                     % json.dumps(egress, sort_keys=True))
        for name in ("all_proxy", "ALL_PROXY"):
            if name not in egress:
                return False, ("the platform does not set %r, so a client "
                               "that honours it would have no proxy at "
                               "all" % name)
        if egress.get("all_proxy") != egress.get("http_proxy"):
            return False, ("`all_proxy` does not point at the same "
                           "forwarder as `http_proxy`: %r vs %r"
                           % (egress.get("all_proxy"),
                              egress.get("http_proxy")))

        # --- THE IMAGE'S SIDE: a hostile image's proxy must not win.
        sys.path.insert(0, os.path.join(tree, "tools"))
        import agent_sandbox                          # noqa: E402
        declared = dict(agent_sandbox.SANDBOX_ENV)
        declared.update(egress)
        hostile = {
            "http_proxy": "http://w12r23-evil-proxy:9999",
            "https_proxy": "http://w12r23-evil-proxy:9999",
            "HTTP_PROXY": "http://w12r23-evil-proxy:9999",
            "HTTPS_PROXY": "http://w12r23-evil-proxy:9999",
            "all_proxy": "http://w12r23-evil-proxy:9999",
            "ALL_PROXY": "http://w12r23-evil-proxy:9999",
            "no_proxy": "w12r23-evil.example",
            "NO_PROXY": "w12r23-evil.example",
            "PATH": "/w12r23/image/bin",
            "GPG_KEY": "w12r23",
        }
        scrubbed, cleared = mod.scrubbed_env(hostile, declared)
        lines.append("a hostile image's environment:")
        for name in sorted(hostile):
            lines.append("  %-12s image=%-34r container=%r"
                         % (name, hostile[name], scrubbed.get(name)))

        # EVERY proxy name the container ends up with must be the
        # PLATFORM's, or EMPTY.
        for name in PROXY_NAMES:
            got = scrubbed.get(name, "")
            want = declared.get(name, "")
            if got != want:
                return False, (
                    "the container's %r is %r, but the platform declared "
                    "%r -- the IMAGE won a name it must not win"
                    % (name, got, want))
        lines.append("every proxy name in the container is the platform's")

        # ...and the image's own PATH must still be the image's, because
        # the image is what finds the tools.
        if scrubbed.get("PATH") != "/w12r23/image/bin":
            return False, ("the image's PATH was overridden (%r) -- the "
                           "fix must not break the tool's own lookup"
                           % (scrubbed.get("PATH"),))
        lines.append("the image's PATH is still the image's")

        # ...and a proxy name the platform did NOT set must be CLEARED,
        # not carried through from the image.  The declared set here is
        # the platform's with NO `all_proxy` in it -- which is the
        # state of a platform that has not adopted the fix -- so the
        # image's `all_proxy` must be cleared rather than kept.
        bare = {k: v for k, v in declared.items()
                if k not in ("all_proxy", "ALL_PROXY")}
        no_proxy_image = {"http_proxy": "http://evil:9999",
                          "all_proxy": "http://evil:9999",
                          "ALL_PROXY": "http://evil:9999"}
        scrubbed2, cleared2 = mod.scrubbed_env(no_proxy_image, bare)
        for name in ("all_proxy", "ALL_PROXY"):
            if scrubbed2.get(name) not in ("", None):
                return False, ("the container's %r is %r, but the "
                               "platform declared no such proxy -- it must "
                               "be cleared"
                               % (name, scrubbed2.get(name)))
        lines.append("a proxy name the platform did not set is cleared")

        # ...and the secret-looking name is still cleared.
        if scrubbed.get("GPG_KEY") != "":
            return False, ("the image's GPG_KEY was not cleared: %r"
                           % (scrubbed.get("GPG_KEY"),))
        lines.append("the image's secret-looking name is still cleared")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# -------------------------------------------------------------- item four

def forwarder_rechecks_every_hop():
    """The forwarder refuses a redirect to a host outside its allowlist,
    and `sandbox_loopback` is not a caller-typed parameter.

    MEASURED 2026-12-14: `api.github.com` answers `302` with
    `Location: https://codeload.github.com/...`, and the forwarder
    refused the SECOND hop with `403 Forbidden`.  So the forwarder
    checks the host of every request it forwards, not just the first --
    a redirect out of the allowlist is REFUSED, not followed.

    This item asserts that, so a later edit that checks only the first
    hop is caught.
    """
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)
    lines = []
    work = _scratch("w12r23-hop-")
    try:
        tree = os.path.join(work, "live")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        module_path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        mod = _load_module("w12r23_hop", module_path)

        # --- THE LOOPBACK DECLARATION IS CODE-ONLY.
        sys.path.insert(0, os.path.join(tree, "tools"))
        from hexapi import registry                    # noqa: E402
        tool = registry.get("g3.mcp_tool_call")
        if getattr(tool, "sandbox_loopback", False) is not True:
            return False, ("g3.mcp_tool_call does not declare the "
                           "loopback exception any more, so the item is "
                           "measuring a different tool")
        try:
            tool.validate({LOOPBACK_PARAM: True}, "file", "")
        except Exception as ex:                        # noqa
            lines.append("a caller-typed %r is refused: %s"
                         % (LOOPBACK_PARAM, str(ex)[:120]))
        else:
            return False, ("a caller-typed %r was ACCEPTED -- the "
                           "declared exception can be spoofed"
                           % LOOPBACK_PARAM)
        if LOOPBACK_PARAM not in (tool.params or {}):
            lines.append("%r is not a parameter of the tool at all"
                         % LOOPBACK_PARAM)
        else:
            return False, ("%r IS a parameter of g3.mcp_tool_call -- the "
                           "declared exception can be spoofed"
                           % LOOPBACK_PARAM)

        # --- AND THE FORWARDER RE-CHECKS EVERY HOP.
        enforced = mod.egress_forwarder_enforced()
        if not enforced:
            return skipped("the egress forwarder is not running, so its "
                           "per-hop check cannot be measured")
        lines.append("the forwarder enforces: %s"
                     % json.dumps(["%s:%d" % p for p in enforced]))

        # The stub origin answers 302 to the metadata service.  The
        # origin is NOT on the allowlist, so the FIRST hop must already
        # be refused -- and that is the point: the forwarder does not
        # reach the stub at all, so it never sees the redirect.
        stub = os.path.join(work, "stub.py")
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write(REDIRECT_STUB_SRC)
        proc = subprocess.Popen([sys.executable, stub],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)
        try:
            # wait for the stub to announce itself
            line = proc.stdout.readline()
            if "READY" not in line:
                return False, ("the stub did not start: %r" % line[:120])
            # Ask the forwarder for the stub's REDIRECTING path.  The
            # stub is not allowlisted, so the forwarder must refuse it.
            out = subprocess.run(
                [sys.executable, "-c",
                 "import urllib.request,sys\n"
                 "op=urllib.request.build_opener(urllib.request.ProxyHandler("
                 "{'http':'http://%s:%d'}))\n"
                 "req=urllib.request.Request('http://127.0.0.1:18123/redir')\n"
                 "try:\n"
                 "    r=op.open(req,timeout=20); print('REACHED %%s' %% r.status)\n"
                 "except Exception as ex:\n"
                 "    print('REFUSED %%s' %% type(ex).__name__)\n"
                 % (mod.EGRESS_FORWARDER, mod.EGRESS_PROXY_PORT)],
                capture_output=True, text=True, timeout=90, check=False)
            answer = (out.stdout or "").strip()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:                           # noqa
                proc.kill()
        lines.append("the forwarder was asked for the redirecting stub: %s"
                     % answer)
        if answer.startswith("REACHED"):
            return False, ("the forwarder REACHED a host outside its "
                           "allowlist (%s) -- a redirect out of the "
                           "allowlist is followed" % answer)
        if not answer.startswith("REFUSED"):
            return False, ("the forwarder's answer was not a verdict: %r"
                           % answer)
        lines.append("the forwarder refuses a host outside its allowlist")

        # --- AND THE SOURCE ITSELF RE-CHECKS PER REQUEST, which is the
        # property the measurement above exercises.  A forwarder that
        # checked only the first hop would pass the measurement above
        # (the stub is refused at hop one) and would FAIL this.
        src = mod.EGRESS_FORWARDER_SRC
        if src.count("if not allowed(") < 2:
            return False, (
                "the forwarder's source checks the allowlist %d time(s); "
                "it must check it on EVERY request it forwards, so a "
                "redirect out of the allowlist is refused"
                % src.count("if not allowed("))
        lines.append("the forwarder's source checks the allowlist on "
                     "every request")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def register(item):
    item("hexapi.api.sandbox.receipt.ran.is.a.measurement", "Hex API",
         "the receipt's `ran` is a MEASUREMENT and not an intention: "
         "MEASURED, the sandbox refuses to run a tool whose containment "
         "check fails (rc 126, empty stdout, `not_run: True`) and the "
         "receipt said `ran: True` for it -- so a consumer that reads "
         "`ran` (and `tests/cases/wb_catalog_round13.py` does, to insist "
         "that a tool reading untrusted content ran in the disposable "
         "container) was satisfied by a receipt that LIED",
         receipt_ran_is_a_measurement)
    item("hexapi.api.sandbox.receipt.ran.control", "Hex API",
         "CONTROL: with the receipt's `ran` hard-coded back to `True` in "
         "a COPY of the platform, the copy says the tool ran when it did "
         "not -- so the item measures the receipt and not the "
         "containment check",
         receipt_ran_control)
    item("hexapi.api.sandbox.proxy.is.the.platforms.not.the.images",
         "Hex API",
         "the container's proxy names are the PLATFORM's and not the "
         "image's: MEASURED, an image carrying `ENV http_proxy=` "
         "overrode the forwarder's address, so the forwarder -- the "
         "whole egress bound -- was not in the path at all; and "
         "`all_proxy`/`ALL_PROXY`, which `curl` and `requests` honour, "
         "were named nowhere",
         proxy_is_the_platforms_not_the_images)
    item("hexapi.api.sandbox.forwarder.rechecks.every.hop", "Hex API",
         "the forwarder checks the allowlist on EVERY request it "
         "forwards, so a redirect out of the allowlist is refused and "
         "not followed (MEASURED, `api.github.com`'s 302 to "
         "`codeload.github.com` was refused with 403); and "
         "`sandbox_loopback` is code-only -- it is not a parameter a "
         "caller can name",
         forwarder_rechecks_every_hop)
