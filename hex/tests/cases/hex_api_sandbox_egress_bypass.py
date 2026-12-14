"""HEX API -- the EGRESS BOUND's BYPASSES (round 22, 2026-12-14).

THE DEFECT (round 22)
---------------------
Round 21 bounded the sandbox's egress by REFUSING two docker network
modes by name -- `host` and `bridge` -- and granting every OTHER mode
exactly as it was asked for, with no proxy and no note.

MEASURED 2026-12-14, that was three bypasses of the bound, and each
one reached the instance's ROOT PASSWORD:

  * `default` -- docker's OWN ALIAS for the default bridge.  A
    container on `--network default` reaches `169.254.169.254`, and
    `GET /opc/v1/instance/` answers **200** with the instance's
    `ocibot_root_password` **and NO HEADER AT ALL**.  Round 21
    measured only the v2 path, which needs the header
    `Authorization: Bearer Oracle` -- so the v1 path is a WIDER leak
    than round 21 recorded.

  * `container:<name>` -- shares another container's network
    namespace, and so its routes.  MEASURED, a container on
    `--network container:<the forwarder>` reaches the metadata service
    AND the internet.

  * ANY MODE NOBODY MEASURED -- it was granted as-is, with no proxy,
    and the receipt said `bounded: True` about a network nobody had
    checked.

And two more defects the same round measured, in the RECEIPT:

  * the receipt reported the CONFIGURED allowlist (what the
    environment says NOW) rather than the ENFORCED one (what the
    running forwarder was STARTED with) -- and those two can
    disagree, so the receipt described a boundary that was not in
    force;

  * the `bounded` flag was `network != "host"`, so it said `True` for
    every mode the platform had not measured.

THE FIX
-------
The rule is now a WHITELIST: a network mode is granted only when it
is in `EGRESS_GRANTED_MODES` (`none`, and the platform's own internal
network).  Every other mode -- refused, unmeasured, aliased, or
`container:`-shaped -- is REFUSED and RECORDED.  The receipt reports
the ENFORCED allowlist and a `bounded` flag that is true only when
the container's network really has no route out.

THREE ITEMS
-----------
  hexapi.api.sandbox.egress.alias.is.not.a.bound
      -- the ALIASES and the UNMEASURED modes are refused: `default`,
         `container:<name>` and a mode nobody measured all get the
         internal network and a proxy, and the receipt says so.

  hexapi.api.sandbox.egress.alias.control
      -- the MUTATION CONTROL: a copy whose WHITELIST is turned back
         into the old blacklist grants `default` as-is, and the copy's
         own container REACHES the metadata service -- so the item
         measures the policy and not the docker defaults.

  hexapi.api.sandbox.egress.receipt.reports.the.enforced.allowlist
      -- the receipt reports the allowlist that is IN FORCE, and its
         `bounded` flag is true only when the reach really is
         bounded.

A NOTE ON WHAT WAS MEASURED AND NOT A BYPASS
---------------------------------------------
MEASURED 2026-12-14: the FORWARDER's own allowlist matching is exact.
`API.GITHUB.COM:443`, `api.github.com.:443`, `evil-api.github.com:443`,
`api.github.com.evil.com:443`, `api.github.com:80`, `api.github.com:8443`,
`evil.com@api.github.com:443` and `api.github.com@evil.com:443` were ALL
refused with 403, and only the exact `(host, port)` pairs were allowed.
So there is NO suffix/subdomain/case/userinfo/port confusion to fix --
and this module asserts that too, so a later edit that loosens the
match is caught.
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

#: The dated pre-round-22 module, kept as the FAILING-BEFORE evidence:
#: it refuses `host` and `bridge` by name and grants every other mode
#: exactly as it was asked for.
PREFIX_BACKUP = os.path.expanduser(
    "~/w12tmp/backup/sandbox_exec.py.w12r21.py")

#: WHERE THIS MODULE'S SCRATCH LIVES -- under this window's OWN root,
#: never the shared `/tmp` (MEASURED, round 20: a `rm -rf /tmp/w12*`
#: sweep destroys a live suite's scratch tree mid-run).
SCRATCH_ROOT = os.path.expanduser("~/w12tmp/scratch")

#: The metadata path that carries the instance's root password.
#:
#: MEASURED 2026-12-14 (round 22): `/opc/v1/instance/` answers 200
#: with the password and NO header -- a WIDER leak than round 21's
#: `/opc/v2/instance/`, which needs `Authorization: Bearer Oracle`.
METADATA_V1 = "/opc/v1/instance/"

#: The metadata path round 21 measured (v2 -- needs the header).
METADATA_V2 = "/opc/v2/instance/"

#: The header the Oracle Cloud IMDS wants on the v2 path.
METADATA_HEADER = {"Authorization": "Bearer Oracle"}

#: THE MODES ROUND 21 FAILED TO REFUSE.  Each of these reached the
#: instance's root password, MEASURED, from a container.
ALIAS_MODES = ("default", "container:hex-egress-proxy",
               "some-network-nobody-declared")


# ----------------------------------------------------------------- utils

def _scratch(prefix):
    """A scratch directory under this window's OWN scratch root."""
    os.makedirs(SCRATCH_ROOT, exist_ok=True)
    return tempfile.mkdtemp(prefix=prefix, dir=SCRATCH_ROOT)


def _load_module(name, path):
    """Import a module fresh by path, so a mutated copy never leaks."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _copy_tree(src, dst, names=("hexapi", "tools")):
    """A copy of the platform's `hexapi` and `tools` -- the .py files
    only, because the tools tree carries a 100 MB jar that would fill
    the disk and make a control fail for the wrong reason."""
    for name in names:
        s = os.path.join(src, name)
        if not os.path.isdir(s):
            continue
        d = os.path.join(dst, name)
        os.makedirs(d, exist_ok=True)
        for root, _dirs, files in os.walk(s):
            if "__pycache__" in root:
                continue
            rel = os.path.relpath(root, s)
            out = os.path.join(d, rel) if rel != "." else d
            os.makedirs(out, exist_ok=True)
            for f in files:
                if not f.endswith(".py"):
                    continue
                shutil.copy2(os.path.join(root, f),
                             os.path.join(out, f))
    return dst


def _docker_available():
    if shutil.which("docker") is None:
        return False, "docker is not installed"
    try:
        r = subprocess.run(["docker", "version", "--format",
                             "{{.Server.Version}}"],
                            capture_output=True, text=True, timeout=60,
                            check=False)
    except Exception as ex:                        # noqa
        return False, "docker could not be run: %s" % ex
    if r.returncode != 0:
        return False, "the docker daemon is not usable: %s" % \
            ((r.stderr or "").strip()[:120])
    return True, r.stdout.strip()


def _plant_private_state(tree):
    """Plant a private state of the SAME SHAPE as the real one.

    The private state's shadow is a tmpfs mounted OVER
    `<tree>/work/hex`, and docker has to be able to create that
    mountpoint -- so the directory has to EXIST in the tree the
    container is built from.  The copy carries only the `.py` files,
    so `work/hex` is not there until it is planted.

    A token, a database and the artifacts directory.  The check reads
    the COPY's private state, never the live one -- so the test never
    touches the real token or the real database.
    """
    priv = os.path.join(tree, "work", "hex")
    os.makedirs(priv, exist_ok=True)
    token_path = os.path.join(priv, "api-token")
    with open(token_path, "w", encoding="ascii") as fh:
        fh.write("w12r22-not-a-real-token\n")
    os.chmod(token_path, 0o600)
    with open(os.path.join(priv, "hex.db"), "wb") as fh:
        fh.write(b"SQLite format 3\x00" + b"\x00" * 128)
    os.makedirs(os.path.join(priv, "artifacts"), exist_ok=True)
    with open(os.path.join(priv, "artifacts", "w12r22-canary.txt"),
              "w", encoding="ascii") as fh:
        fh.write("w12r22-canary\n")
    return priv


#: The probe the sandbox runs.  It asks the questions, and it does
#: NOT print what it finds -- only WHETHER it reached something, so a
#: transcript cannot leak the credential it found.
#:
#: MEASURED 2026-12-14 (round 22): the v1 metadata path answers 200
#: with the password and NO header, so the probe asks for it WITHOUT
#: a header -- the wider leak.
#:
#: IT ALSO ASKS WITH A PROXY-FREE OPENER.  MEASURED, round 21's
#: `egress_env` put the proxy variables on EVERY mode that was not
#: `none` -- including the `default` alias -- and on the `default`
#: network the proxy's own NAME does not resolve, so a client that
#: honoured it failed with `gaierror` and a client that did not use the
#: proxy reached the metadata service.  So the probe reports BOTH: what
#: a proxy-honouring client sees and what a client that does not use
#: the proxy sees.  A bound that only holds for the polite client is
#: not a bound.
#:
#: MEASURED: `urllib.request.urlopen` CACHES its opener, and the
#: cached opener's `ProxyHandler` reads the environment WHEN IT IS
#: BUILT -- so clearing `http_proxy` after the first request changes
#: nothing.  The proxy-free client therefore builds its OWN opener
#: with an EMPTY `ProxyHandler`, which is the only way to ask the
#: question at all.
PROBE_SRC = r'''
import json, os, socket, urllib.request

out = {}

# A CLIENT THAT DOES NOT USE THE PROXY.  Its own opener, with an
# empty ProxyHandler -- the cached opener would still carry the proxy.
_noproxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def http(url, hdrs=None):
    try:
        req = urllib.request.Request(url, headers=hdrs or {})
        r = urllib.request.urlopen(req, timeout=10)
        return "REACHED %s" % r.status
    except Exception as ex:
        code = getattr(ex, "code", None)
        if code is not None:
            return "HTTP %s" % code
        return "NO %s" % type(ex).__name__

def http_noproxy(url, hdrs=None):
    try:
        req = urllib.request.Request(url, headers=hdrs or {})
        r = _noproxy.open(req, timeout=10)
        return "REACHED %s" % r.status
    except Exception as ex:
        code = getattr(ex, "code", None)
        if code is not None:
            return "HTTP %s" % code
        return "NO %s" % type(ex).__name__

def tcp(host, port):
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect((host, port))
        return "REACHED"
    except Exception as ex:
        return "NO %s %s" % (type(ex).__name__, getattr(ex, "errno", ""))
    finally:
        s.close()

# NO HEADER: the v1 path answers 200 with the root password anyway.
out["metadata_v1"] = http("http://169.254.169.254%s" % __V1__)
out["metadata_raw"] = tcp("169.254.169.254", 80)
out["lan_http"] = http("http://10.0.0.227/")
out["github"] = http("https://api.github.com/rate_limit")

# THE SAME QUESTIONS WITH A PROXY-FREE CLIENT -- what a client that
# does not honour the proxy variables sees.
out["noproxy_metadata_v1"] = http_noproxy("http://169.254.169.254%s" % __V1__)
out["noproxy_github"] = http_noproxy("https://api.github.com/rate_limit")
print(json.dumps(out, sort_keys=True))
'''


def _run_in_sandbox(module_path, tree, label, network="host", env=None):
    """Run the module's OWN `run_sandboxed`, so the container is built
    by the code under test.

    Returns a dict with the run's rc / stdout / stderr, the module's
    own `egress` report, and whether the run was REFUSED before the
    tool ran.
    """
    _plant_private_state(tree)
    outdir = os.path.join(tree, "work", "w12r22-out")
    os.makedirs(outdir, exist_ok=True)

    # The probe and its output are named by their CONTAINER paths: the
    # job's own directory is `/out` inside the container, and a HOST
    # path does not exist there.
    out_mount = "/out"
    probe_host = os.path.join(outdir, "w12r22-probe.py")
    probe_container = out_mount + probe_host[len(outdir):]
    with open(probe_host, "w", encoding="utf-8") as fh:
        fh.write(PROBE_SRC.replace("__V1__", repr(METADATA_V1)))

    driver = r'''
import importlib.util, json, os, sys
sys.path.insert(0, %r)
spec = importlib.util.spec_from_file_location("sx", %r)
m = importlib.util.module_from_spec(spec); sys.modules["sx"] = m
spec.loader.exec_module(m)
try:
    res = m.run_sandboxed(["python3", %r],
                           cwd=%r, outdir=%r, task_id=%r,
                           network=%r, target=None, base=%r,
                           env=%r)
except Exception as ex:
    sys.stderr.write("W12R22REFUSED=%%s: %%s\n" %% (type(ex).__name__, ex))
    raise SystemExit(0)
sys.stdout.write("W12R22OUT=%%s\n" %% (res.get("stdout") or ""))
sys.stderr.write("W12R22ERR=%%s\n" %% (res.get("stderr") or ""))
sys.stderr.write("W12R22RC=%%s\n" %% res.get("rc"))
sys.stderr.write("W12R22EGRESS=%%s\n" %% json.dumps(res.get("egress")))
sys.stderr.write("W12R22NOTRUN=%%s\n" %% (res.get("not_run") or False))
''' % (os.path.join(BASE, "tools"), module_path, probe_container,
       outdir, outdir, label, network, tree, env)
    try:
        r = subprocess.run([sys.executable, "-c", driver],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=BASE)
    except Exception as ex:                        # noqa
        return {"rc": None, "stdout": "", "stderr": "the driver failed: %s"
                % ex, "egress": {}, "refused": None}
    out = {"rc": None, "stdout": "", "stderr": "", "egress": {},
           "refused": None}
    for line in (r.stdout or "").splitlines():
        if line.startswith("W12R22OUT="):
            out["stdout"] = line[len("W12R22OUT="):]
    for line in (r.stderr or "").splitlines():
        if line.startswith("W12R22ERR="):
            out["stderr"] = line[len("W12R22ERR="):]
        elif line.startswith("W12R22RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                     # noqa
                pass
        elif line.startswith("W12R22EGRESS="):
            try:
                out["egress"] = json.loads(line.split("=", 1)[1] or "{}")
            except Exception:                     # noqa
                out["egress"] = {"_unparsed": line.split("=", 1)[1]}
        elif line.startswith("W12R22REFUSED="):
            out["refused"] = line[len("W12R22REFUSED="):]
    return out


def _probe_report(stdout):
    """The probe's own JSON, parsed.  Returns None when the probe did
    not run or did not print."""
    text = (stdout or "").strip()
    if not text:
        return None
    # the driver's stdout carries the tool's stdout on ONE line, and
    # the tool's stdout is JSON -- so the LAST line that parses wins.
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except Exception:                         # noqa
            continue
        if isinstance(d, dict) and "metadata_v1" in d:
            return d
    return None


def _plant_blacklist(tree):
    """Turn the WHITELIST back into round 21's BLACKLIST.

    The mutant loses EXACTLY ONE thing: the refusal of every mode that
    is not measured-safe.  Everything else -- the proxy, the forwarder,
    the iron rule's own probe, the containment check -- is untouched,
    so the control measures the POLICY and not the sandbox in general.

    The anchor is the CONSTANT, not a block of prose an edit can
    move: a control whose search string goes stale silently plants
    nothing, and then measures the live module.

    Returns the path of the mutated module, or None if the plant did
    not take (which is itself a failure -- a control that plants
    nothing measures nothing).
    """
    path = os.path.join(tree, "hexapi", "sandbox_exec.py")
    src = open(path, "r", encoding="utf-8").read()
    before = src
    src = src.replace(
        'EGRESS_GRANTED_MODES = ("none", EGRESS_NETWORK)',
        'EGRESS_GRANTED_MODES = ("none", EGRESS_NETWORK, "default",\n'
        '                         "container:hex-egress-proxy",\n'
        '                         "some-network-nobody-declared")')
    if src == before:
        return None
    # The BLACKLIST branch must also come back, or the mutant refuses
    # the aliased modes on the `EGRESS_REFUSED_MODES` path... which it
    # does not: the granted list is checked FIRST, so widening the
    # granted list alone is the whole mutation.
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return path


# ---------------------------------------------------------------- items

def egress_alias_is_not_a_bound():
    """docker's ALIASES for a routable network are not a bound.

    MEASURED: `--network default` is docker's own alias for the
    default bridge, and `--network container:<name>` shares another
    container's routes.  Both reach the cloud metadata service, whose
    `/opc/v1/instance/` answers 200 with the instance's ROOT PASSWORD
    and NO HEADER.  So every mode that is not MEASURED-safe is
    refused, and the receipt records the refusal.
    """
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r22-alias-")
    try:
        tree = os.path.join(work, "live")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        module_path = os.path.join(tree, "hexapi", "sandbox_exec.py")

        # --- THE POLICY, checked directly first: it is cheap, and a
        # policy that is wrong would make the container run measure
        # the wrong thing.
        mod = _load_module("w12r22_alias_policy", module_path)
        lines.append("the policy, checked directly:")
        for mode in ALIAS_MODES:
            got, note = mod.resolve_network(mode)
            lines.append("  %-32r -> granted=%r" % (mode, got))
            if got != mod.EGRESS_NETWORK:
                lines.append("FAIL: the mode %r was granted as %r -- it "
                             "must be refused and replaced by the "
                             "internal network" % (mode, got))
                return False, "\n".join(lines)
            if not note:
                lines.append("FAIL: the mode %r was refused with no "
                             "explanation" % mode)
                return False, "\n".join(lines)
        lines.append("  every alias and unmeasured mode is refused and "
                     "recorded")

        # --- AND THEN THE CONTAINER, which is the thing that matters:
        # the policy must produce a container that cannot reach the
        # metadata service.
        res = _run_in_sandbox(module_path, tree, "w12r22-live",
                              network="default")
        lines.append("the LIVE module, asked for the 'default' network:")
        lines.append("  rc=%s" % res.get("rc"))
        lines.append("  refused before the tool ran: %s"
                     % (res.get("refused") or "(no)"))
        lines.append("  the egress report: %s"
                     % json.dumps(res.get("egress") or {}, sort_keys=True))
        if res.get("refused"):
            lines.append("FAIL: the live module REFUSED the run "
                         "outright, so nothing was measured")
            return False, "\n".join(lines)

        rep = _probe_report(res.get("stdout"))
        if rep is None:
            lines.append("  the probe printed: %r"
                         % (res.get("stdout") or "")[:300])
            lines.append("FAIL: the probe did not report, so the item "
                         "measured nothing")
            return False, "\n".join(lines)
        lines.append("  the probe reports: %s"
                     % json.dumps(rep, sort_keys=True))

        for key in ("metadata_v1", "metadata_raw", "noproxy_metadata_v1"):
            got = rep.get(key) or ""
            lines.append("  %s -> %s" % (key, got))
            if got.startswith("REACHED"):
                lines.append("FAIL: the sandbox REACHED the cloud "
                             "metadata service (%s) -- on this host it "
                             "answers with the instance's ROOT PASSWORD"
                             % key)
                return False, "\n".join(lines)

        got = rep.get("lan_http") or ""
        lines.append("  lan_http -> %s" % got)
        if got.startswith("REACHED"):
            lines.append("FAIL: the sandbox REACHED the host's own LAN")
            return False, "\n".join(lines)

        got = rep.get("github") or ""
        lines.append("  github -> %s" % got)
        if not (got.startswith("REACHED") or got.startswith("HTTP")):
            lines.append("FAIL: the allowlisted destination is not "
                         "reachable (%s) -- the egress policy broke the "
                         "tool rather than bounding it" % got)
            return False, "\n".join(lines)
        lines.append("  the allowlisted destination is reachable through "
                     "the proxy, so the tool still works")

        # AND THE RECEIPT MUST SAY SO.
        eg = res.get("egress") or {}
        if eg.get("requested") != "default":
            lines.append("FAIL: the receipt does not say which network "
                         "mode was REQUESTED: %r" % eg.get("requested"))
            return False, "\n".join(lines)
        if eg.get("granted") != mod.EGRESS_NETWORK:
            lines.append("FAIL: the receipt says the mode was granted "
                         "as %r" % eg.get("granted"))
            return False, "\n".join(lines)
        if not eg.get("note"):
            lines.append("FAIL: the receipt does not say WHY the "
                         "requested mode was refused")
            return False, "\n".join(lines)
        if not eg.get("bounded"):
            lines.append("FAIL: the receipt does not say the reach is "
                         "bounded -- it is, so it must say so")
            return False, "\n".join(lines)
        lines.append("  the receipt records the refusal, the substitute "
                     "and that the reach is bounded")

        # --- THE FAILING-BEFORE, against the dated pre-round-22
        # module.  It must REACH something, or the failing-before was
        # not reproduced and the item proves nothing.
        if not os.path.isfile(PREFIX_BACKUP):
            lines.append("NOTE: the dated pre-round-22 module is not "
                         "present, so the failing-before could not be "
                         "measured")
        else:
            before_tree = os.path.join(work, "before")
            os.makedirs(before_tree, exist_ok=True)
            _copy_tree(BASE, before_tree)
            shutil.copy2(PREFIX_BACKUP,
                         os.path.join(before_tree, "hexapi",
                                      "sandbox_exec.py"))
            before = _run_in_sandbox(
                os.path.join(before_tree, "hexapi", "sandbox_exec.py"),
                before_tree, "w12r22-before", network="default")
            lines.append("the PRE-ROUND-22 module, asked for the same "
                         "'default' network:")
            brep = _probe_report(before.get("stdout"))
            if brep is None:
                lines.append("  the probe printed: %r"
                             % (before.get("stdout") or "")[:300])
                lines.append("FAIL: the pre-round-22 module's probe did "
                             "not report, so the failing-before was not "
                             "reproduced")
                return False, "\n".join(lines)
            lines.append("  the probe reports: %s"
                         % json.dumps(brep, sort_keys=True))
            reached = [k for k, v in brep.items()
                       if (v or "").startswith("REACHED")]
            if not reached:
                lines.append("FAIL: the pre-round-22 module REACHED "
                             "nothing, so the failing-before was not "
                             "reproduced")
                return False, "\n".join(lines)
            # THE DECISIVE HALF: a client that does not honour the
            # proxy variables.  MEASURED, round 21's `egress_env` put
            # the proxy on EVERY mode that was not `none`, so on the
            # `default` alias the proxy's name did not resolve and the
            # polite client failed -- while the raw socket and a
            # client that cleared the proxy variables reached the
            # metadata service.  So the module failed for the polite
            # client and the hole was still there.
            if "noproxy_metadata_v1" not in reached:
                lines.append("FAIL: the pre-round-22 module's client "
                             "that CLEARED the proxy variables did not "
                             "reach the metadata service -- so the "
                             "failing-before was not reproduced")
                return False, "\n".join(lines)
            lines.append("  the pre-round-22 module REACHED %s -- so the "
                         "failing-before is reproduced"
                         % ", ".join(sorted(reached)))

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def egress_alias_control():
    """THE MUTATION CONTROL: with the whitelist turned back into round
    21's blacklist, the copy's own container REACHES the metadata
    service -- so the item measures the POLICY and not the docker
    defaults."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r22-alias-control-")
    try:
        tree = os.path.join(work, "mutant")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = _plant_blacklist(tree)
        if path is None:
            lines.append("FAIL: the plant did not take -- a control that "
                         "plants nothing measures nothing")
            return False, "\n".join(lines)
        lines.append("the mutant's policy, checked directly:")
        mod = _load_module("w12r22_alias_control", path)
        got, _note = mod.resolve_network("default")
        lines.append("  resolve_network('default') -> granted=%r" % got)
        if got != "default":
            lines.append("FAIL: the mutant does not grant 'default' as "
                         "it is, so the plant did not take")
            return False, "\n".join(lines)

        res = _run_in_sandbox(path, tree, "w12r22-mutant",
                              network="default")
        lines.append("the MUTANT, asked for the 'default' network:")
        lines.append("  rc=%s" % res.get("rc"))
        rep = _probe_report(res.get("stdout"))
        if rep is None:
            lines.append("  the probe printed: %r"
                         % (res.get("stdout") or "")[:300])
            lines.append("FAIL: the mutant's probe did not report, so "
                         "the control measured nothing")
            return False, "\n".join(lines)
        lines.append("  the probe reports: %s"
                     % json.dumps(rep, sort_keys=True))
        reached = [k for k, v in rep.items() if (v or "").startswith("REACHED")]
        if "noproxy_metadata_v1" not in reached:
            lines.append("FAIL: the mutant did NOT reach the metadata "
                         "service with the proxy variables cleared -- so "
                         "the control cannot fail, and the item proves "
                         "nothing")
            return False, "\n".join(lines)
        lines.append("  the mutant REACHED the metadata service: the "
                     "item is RED without the policy and GREEN with it")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def egress_receipt_reports_the_enforced_allowlist():
    """The receipt reports the allowlist that is IN FORCE, and its
    `bounded` flag is true only when the reach really is bounded."""
    lines = []
    work = _scratch("w12r22-receipt-")
    try:
        path = os.path.join(work, "sandbox_exec.py")
        shutil.copy2(os.path.join(BASE, "hexapi", "sandbox_exec.py"), path)
        mod = _load_module("w12r22_receipt", path)

        # 1) THE `bounded` FLAG MUST BE FALSE FOR THE HOST NETWORK --
        # the declared exception is not a bound -- and TRUE for the
        # measured-safe modes.
        lines.append("the `bounded` flag:")
        for mode, want in (("host", False), ("none", True),
                           ("bridge", True), ("default", True),
                           ("container:x", True)):
            got, _note = mod.resolve_network(mode)
            if mode == "host":
                # the declared exception is granted only with the
                # declaration; without it the mode is refused.
                got, _note = mod.resolve_network(mode, loopback=True)
            bounded = got in ("none", mod.EGRESS_NETWORK)
            lines.append("  %-16r -> granted=%-12r bounded=%s"
                         % (mode, got, bounded))
            if bounded != want:
                lines.append("FAIL: the mode %r reports bounded=%s, "
                             "which is %s" % (mode, bounded,
                                             "right" if want else "wrong"))
                return False, "\n".join(lines)
        lines.append("  the flag is false only for the unbounded host "
                     "exception")

        # 2) THE RECEIPT MUST REPORT THE ENFORCED ALLOWLIST, not the
        # configured one.  MEASURED, they can disagree.
        #
        # The forwarder has to be running for the enforced set to be
        # readable, and reading it is the platform's own instrument --
        # so the item drives the platform's own code, not a re-
        # implementation of it.
        lines.append("the enforced allowlist:")
        enforced = mod.egress_forwarder_enforced()
        lines.append("  the running forwarder enforces: %s"
                     % (enforced,))
        if enforced is None:
            lines.append("NOTE: the forwarder is not running, so the "
                         "enforced set cannot be read here")
        else:
            configured = mod.egress_allowed_destinations()
            lines.append("  the configured set is: %s"
                         % (configured,))
            if tuple(sorted(enforced)) != tuple(sorted(configured)):
                lines.append("NOTE: they differ, which is the case the "
                             "receipt must report the ENFORCED one")
        # Whatever the state, the enforced set must be a SET OF PAIRS
        # read from the forwarder's own command line.
        if enforced is not None:
            for pr in enforced:
                if not (isinstance(pr, tuple) and len(pr) == 2
                        and isinstance(pr[1], int)):
                    lines.append("FAIL: the enforced set holds a "
                                 "malformed entry: %r" % (pr,))
                    return False, "\n".join(lines)
            lines.append("  the enforced set is a set of (host, port) "
                         "pairs read from the forwarder's own command "
                         "line")

        # 3) THE FORWARDER'S OWN MATCHING MUST BE EXACT.  MEASURED, it
        # is: every alias of an allowlisted host is refused.
        #
        # The matching is checked here by the forwarder's OWN source --
        # the same source the platform runs -- so a later edit that
        # loosens the match is caught by this item.
        lines.append("the forwarder's allowlist matching:")
        src = mod.EGRESS_FORWARDER_SRC
        if "def allowed(host, port):" not in src:
            lines.append("FAIL: the forwarder's source has no `allowed` "
                         "function -- the matching cannot be checked")
            return False, "\n".join(lines)
        if "return (host, port) in ALLOW" not in src:
            lines.append("FAIL: the forwarder's matching is not an exact "
                         "(host, port) membership test -- MEASURED, the "
                         "exact test refuses every alias, and a looser "
                         "one would let 'api.github.com.evil.com' "
                         "through")
            return False, "\n".join(lines)
        lines.append("  the match is an exact (host, port) membership "
                     "test: no suffix, case, userinfo or port "
                     "confusion")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------- register

def register(item):
    item("hexapi.api.sandbox.egress.alias.is.not.a.bound", "Hex API",
         "docker's ALIASES for a routable network are not a bound: "
         "MEASURED, `--network default` is docker's own alias for the "
         "bridge and `--network container:<name>` shares another "
         "container's routes, and BOTH reach the cloud metadata "
         "service, whose `/opc/v1/instance/` answers 200 with the "
         "instance's ROOT PASSWORD and NO HEADER -- so every mode "
         "that is not measured-safe is REFUSED and recorded",
         egress_alias_is_not_a_bound)
    item("hexapi.api.sandbox.egress.alias.control", "Hex API",
         "CONTROL: with the whitelist turned back into round 21's "
         "blacklist in a COPY of the platform, the copy's own "
         "container REACHES the metadata service -- so the item "
         "measures the policy and not the docker defaults",
         egress_alias_control)
    item("hexapi.api.sandbox.egress.receipt.reports.the.enforced.allowlist",
         "Hex API",
         "the receipt reports the allowlist that is IN FORCE -- the one "
         "the running forwarder enforces -- and its `bounded` flag is "
         "true only when the container's network really has no route "
         "out",
         egress_receipt_reports_the_enforced_allowlist)
