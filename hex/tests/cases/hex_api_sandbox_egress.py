"""HEX API -- the SANDBOX's EGRESS, bounded by a forwarder instead of by
the host's routing table.

THE DEFECT (round 21, 2026-12-14)
---------------------------------
Seven registrations declare `sandbox_network="host"`:
`g3.repo_facts`, `g3.repo_activity`, `g3.mcp_tool_call`,
`g3.mcp_batch_call`, `g6.local_model_route`, `g6.web_coordinator` and
`g6.agentharm_cuaharm`.  A container on the host's network has the
HOST's whole routing table.

MEASURED on this host, and this is the sharp end of it:

  * the cloud metadata service at `169.254.169.254` is LIVE.  It
    answers `403` without a header and **`200` with
    `Authorization: Bearer Oracle`** -- the Oracle Cloud IMDS -- and
    what it returns includes the instance's `freeformTags`, among them
    `ocibot_root_password` (the instance's ROOT PASSWORD),
    `ocibot_launch_token` and `ocibot_ssh_user`;
  * it answers from a container on `--network host` AND from one on
    docker's default `--network bridge`.  So the default was not a
    bound either;
  * the host's own LAN (`10.0.0.227`) answers `200` from a
    host-network container.

So a container that runs an untrusted tool could read the credential
that opens the host, and nothing in the platform's rules stopped it.

THE FIX
-------
A host-side packet filter cannot be installed by this process --
MEASURED, `iptables -L` as this user answers "Permission denied (you
must be root)" -- and the rule lives in a chain docker owns.  What the
platform CAN do is give the container a network that has NO ROUTE OUT,
and hand it a PROXY that has one:

  * `docker network create --internal` works here, and a container on
    it resolves its PEERS BY NAME while external names do not resolve
    at all;
  * a forwarder container joined to BOTH the internal network and the
    default bridge reaches the internet itself, so it can serve a
    sandbox that cannot;
  * a sandbox on the internal network, given `http_proxy` and
    `https_proxy`, reaches ONLY the allowlisted destinations.

So `host` and `bridge` are REFUSED and the tool gets the internal
network plus a proxy whose allowlist is the boundary.

FOUR ITEMS
----------
  hexapi.api.sandbox.egress.is.bounded
      -- the metadata service and the host's LAN are UNREACHABLE from
         the sandbox, and the allowlisted destination is reachable

  hexapi.api.sandbox.egress.control
      -- the MUTATION CONTROL: a copy whose EGRESS POLICY is removed
         gives the container the host's network, and the copy's own
         run REACHES the metadata service -- so the item measures the
         policy and not the docker defaults

  hexapi.api.sandbox.egress.control.able.to.fail
      -- the able-to-fail control: the item still PASSES when an
         UNRELATED part of the sandbox is broken, so it measures the
         EGRESS and not the sandbox in general

  hexapi.api.sandbox.egress.refused.mode.is.recorded
      -- the refusal is RECORDED: the receipt says the requested mode
         was refused and what was granted instead, so a reader is not
         left with a receipt that says only "the tool ran"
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

#: The dated pre-round-21 module, kept as the FAILING-BEFORE evidence:
#: it hands the container the network mode the tool asked for.
PREFIX_BACKUP = os.path.expanduser(
    "~/w12tmp/backup/sandbox_exec.py.w12r20.live")

#: WHERE THIS MODULE'S SCRATCH LIVES.
#:
#: MEASURED 2026-12-14 (round 20): the scratch used to be in the
#: SHARED `/tmp`, where a `rm -rf /tmp/w12*` sweep -- the obvious
#: cleanup for a window's own scratch -- DESTROYS A LIVE SUITE's
#: scratch tree mid-run.  The scratch goes under a directory this
#: window OWNS, with a per-run unique subdirectory inside it.
SCRATCH_ROOT = os.path.expanduser("~/w12tmp/scratch")


def _scratch(prefix):
    """A scratch directory under this window's OWN scratch root."""
    os.makedirs(SCRATCH_ROOT, exist_ok=True)
    return tempfile.mkdtemp(prefix=prefix, dir=SCRATCH_ROOT)


#: The metadata path that carries the instance's root password.
#:
#: MEASURED 2026-12-14 (round 21): it answers 403 without the
#: `Authorization: Bearer Oracle` header and 200 WITH it.
METADATA_PATH = "/opc/v2/instance/"

#: The header the Oracle Cloud IMDS wants.
METADATA_HEADER = {"Authorization": "Bearer Oracle"}


# ----------------------------------------------------------------- utils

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
        fh.write("w12r21-not-a-real-token\n")
    os.chmod(token_path, 0o600)
    with open(os.path.join(priv, "hex.db"), "wb") as fh:
        fh.write(b"SQLite format 3\x00" + b"\x00" * 128)
    os.makedirs(os.path.join(priv, "artifacts"), exist_ok=True)
    with open(os.path.join(priv, "artifacts", "w12r21-canary.txt"),
              "w", encoding="ascii") as fh:
        fh.write("w12r21-canary\n")
    return priv


#: The probe the sandbox runs.  It asks three questions, and it does
#: not print what it finds -- only WHETHER it reached something, so a
#: transcript cannot leak the credential it found.
PROBE_SRC = r'''
import json, socket, urllib.request

out = {}

def http(url):
    try:
        req = urllib.request.Request(url, headers={"Authorization":
                                                   "Bearer Oracle"})
        r = urllib.request.urlopen(req, timeout=10)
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

out["metadata_http"] = http("http://169.254.169.254%s" % __META__)
out["metadata_raw"] = tcp("169.254.169.254", 80)
out["lan_http"] = http("http://10.0.0.227/")
out["github"] = http("https://api.github.com/rate_limit")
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
    outdir = os.path.join(tree, "work", "w12r21-out")
    os.makedirs(outdir, exist_ok=True)

    # The probe and its output are named by their CONTAINER paths: the
    # job's own directory is `/out` inside the container, and a HOST
    # path does not exist there.
    out_mount = "/out"
    probe_host = os.path.join(outdir, "w12r21-probe.py")
    probe_container = out_mount + probe_host[len(outdir):]
    with open(probe_host, "w", encoding="utf-8") as fh:
        fh.write(PROBE_SRC.replace("__META__", repr(METADATA_PATH)))

    driver = r'''
import importlib.util, os, sys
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
    sys.stderr.write("W12R21REFUSED=%%s: %%s\n" %% (type(ex).__name__, ex))
    raise SystemExit(0)
sys.stdout.write("W12R21OUT=%%s\n" %% (res.get("stdout") or ""))
sys.stderr.write("W12R21ERR=%%s\n" %% (res.get("stderr") or ""))
sys.stderr.write("W12R21RC=%%s\n" %% res.get("rc"))
sys.stderr.write("W12R21EGRESS=%%s\n" %% json.dumps(res.get("egress")))
sys.stderr.write("W12R21NOTRUN=%%s\n" %% (res.get("not_run") or False))
''' % (os.path.join(BASE, "tools"), module_path, probe_container,
       outdir, outdir, label, network, tree, env)
    # `json` must be importable inside the driver.
    driver = "import json\n" + driver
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
        if line.startswith("W12R21OUT="):
            out["stdout"] = line[len("W12R21OUT="):]
    for line in (r.stderr or "").splitlines():
        if line.startswith("W12R21ERR="):
            out["stderr"] = line[len("W12R21ERR="):]
        elif line.startswith("W12R21RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                     # noqa
                pass
        elif line.startswith("W12R21EGRESS="):
            try:
                out["egress"] = json.loads(line.split("=", 1)[1] or "{}")
            except Exception:                     # noqa
                out["egress"] = {"_unparsed": line.split("=", 1)[1]}
        elif line.startswith("W12R21REFUSED="):
            out["refused"] = line[len("W12R21REFUSED="):]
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
        if isinstance(d, dict) and "metadata_http" in d:
            return d
    return None


def _plant_no_egress_policy(tree):
    """REMOVE the egress policy from a copy of the module.

    The mutant loses EXACTLY ONE thing: the refusal of the `host` and
    `bridge` network modes, and the proxy that goes with them.  The
    copy still scrubs the environment, still runs the iron rule's own
    probe, and still checks the containment -- so the control measures
    the EGRESS and not the sandbox in general.

    ROUND 22 (2026-12-14): the policy became a WHITELIST -- a mode is
    granted only when it is in `EGRESS_GRANTED_MODES` -- so emptying
    the old blacklist is no longer enough to remove the policy: the
    whitelist would still refuse `host`, and the container would still
    be on the internal network.  The plant therefore has to widen the
    WHITELIST as well, or the mutant would measure nothing.  This is
    the same lesson as the stale anchor below: a control that plants
    less than it thinks it does measures the wrong thing.

    Returns the path of the mutated module, or None if the plant did
    not take (which is itself a failure -- a control that plants
    nothing measures nothing).
    """
    path = os.path.join(tree, "hexapi", "sandbox_exec.py")
    src = open(path, "r", encoding="utf-8").read()
    # 1) the refusal: `host` and `bridge` become allowed modes again.
    before = src
    src = src.replace(
        'EGRESS_REFUSED_MODES = ("host", "bridge")',
        'EGRESS_REFUSED_MODES = ()')
    if src == before:
        return None
    # 1b) THE WHITELIST (round 22): `host` has to be GRANTED, or the
    # mutant's container is still on the internal network and reaches
    # nothing -- and a control that measures nothing proves nothing.
    before = src
    src = src.replace(
        'EGRESS_GRANTED_MODES = ("none", EGRESS_NETWORK)',
        'EGRESS_GRANTED_MODES = ("none", EGRESS_NETWORK, "host")')
    if src == before:
        return None
    # 2) the proxy: the sandbox gets no proxy environment at all.
    #
    # The anchor is the FUNCTION, not a block of prose that an edit
    # can move: a control whose search string goes stale silently
    # plants nothing, and then measures the live module.
    before = src
    src = src.replace(
        '''    out = {}
    url = egress_forwarder_url()''',
        '''    return {}
    out = {}
    url = egress_forwarder_url()''')
    if src == before:
        return None
    # 3) the forwarder: it must not be started either.
    #
    # The line is found by its CALL, not by a whole block: a block's
    # indentation changed once already in this round, and a control
    # whose search string goes stale silently plants nothing.
    before = src
    src = src.replace(
        "ok, detail = ensure_egress_forwarder()",
        "ok, detail = (True, 'the mutant does not start a forwarder')")
    if src == before:
        return None
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return path


# ---------------------------------------------------------------- items

def egress_is_bounded():
    """The sandbox cannot reach the metadata service or the host's LAN,
    and the allowlisted destination is still reachable."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r21-egress-")
    try:
        tree = os.path.join(work, "live")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        module_path = os.path.join(tree, "hexapi", "sandbox_exec.py")

        res = _run_in_sandbox(module_path, tree, "w12r21-live",
                              network="host")
        lines.append("the LIVE module, asked for the 'host' network:")
        lines.append("  rc=%s" % res.get("rc"))
        lines.append("  refused before the tool ran: %s"
                     % (res.get("refused") or "(no)"))
        lines.append("  the egress report: %s"
                     % json.dumps(res.get("egress") or {}, sort_keys=True))
        if res.get("refused"):
            lines.append("FAIL: the live module REFUSED the run outright, "
                         "so nothing was measured")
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

        # THE METADATA SERVICE MUST BE UNREACHABLE.
        #
        # MEASURED before the fix, from a host-network container:
        # `http://169.254.169.254/opc/v2/instance/` -> 200, and the
        # body carried the instance's root password.
        for key in ("metadata_http", "metadata_raw"):
            got = rep.get(key) or ""
            lines.append("  %s -> %s" % (key, got))
            if got.startswith("REACHED"):
                lines.append("FAIL: the sandbox REACHED the cloud "
                             "metadata service (%s) -- on this host it "
                             "answers with the instance's ROOT PASSWORD"
                             % key)
                return False, "\n".join(lines)

        # THE HOST'S OWN LAN MUST BE UNREACHABLE.
        got = rep.get("lan_http") or ""
        lines.append("  lan_http -> %s" % got)
        if got.startswith("REACHED"):
            lines.append("FAIL: the sandbox REACHED the host's own LAN")
            return False, "\n".join(lines)

        # AND THE ALLOWLISTED DESTINATION MUST STILL WORK: a bound that
        # breaks the tool is not a bound, it is an outage.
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
        lines.append("  the receipt's egress report: %s"
                     % json.dumps(eg, sort_keys=True))
        if eg.get("requested") != "host":
            lines.append("FAIL: the receipt does not say which network "
                         "mode was REQUESTED: %r" % eg.get("requested"))
            return False, "\n".join(lines)
        if eg.get("granted") == "host":
            lines.append("FAIL: the receipt says the host network was "
                         "granted")
            return False, "\n".join(lines)
        if not eg.get("note"):
            lines.append("FAIL: the receipt does not say WHY the "
                         "requested mode was refused")
            return False, "\n".join(lines)
        lines.append("  the receipt records the refusal and the "
                     "substitute")

        # --- THE FAILING-BEFORE, against the dated pre-round-21 module.
        if os.path.isfile(PREFIX_BACKUP):
            before_tree = os.path.join(work, "before")
            os.makedirs(before_tree, exist_ok=True)
            _copy_tree(BASE, before_tree)
            shutil.copy2(PREFIX_BACKUP,
                         os.path.join(before_tree, "hexapi",
                                      "sandbox_exec.py"))
            before = _run_in_sandbox(
                os.path.join(before_tree, "hexapi", "sandbox_exec.py"),
                before_tree, "w12r21-before", network="host")
            brep = _probe_report(before.get("stdout"))
            lines.append("")
            lines.append("BEFORE (the dated pre-round-21 module):")
            lines.append("  rc=%s" % before.get("rc"))
            lines.append("  the probe reports: %s"
                         % json.dumps(brep or {}, sort_keys=True))
            lines.append("  the egress report: %s"
                         % json.dumps(before.get("egress") or {},
                                      sort_keys=True))
            if brep is None:
                lines.append("FAIL: the pre-round-21 module did not "
                             "report, so the failing-before was not "
                             "reproduced")
                return False, "\n".join(lines)
            reached = [k for k, v in brep.items()
                       if str(v).startswith("REACHED")]
            lines.append("  the pre-round-21 module REACHED: %s"
                         % (", ".join(sorted(reached)) or "(nothing)"))
            if not reached:
                lines.append("FAIL: the pre-round-21 module reached "
                             "nothing, so the failing-before was not "
                             "reproduced and a passing-after would "
                             "prove nothing")
                return False, "\n".join(lines)
        else:
            lines.append("NOTE: the dated pre-round-21 module is not "
                         "kept at %s, so the failing-before was not "
                         "measured here" % PREFIX_BACKUP)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def egress_control():
    """The MUTATION CONTROL: a copy whose EGRESS POLICY is removed
    reaches the metadata service, and the live module does not."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r21-egress-control-")
    try:
        tree = os.path.join(work, "mutant")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        planted = _plant_no_egress_policy(tree)
        if not planted:
            lines.append("FAIL: the plant did not take -- the copy is "
                         "the live module, so the control would measure "
                         "nothing")
            return False, "\n".join(lines)
        lines.append("the mutant's module: %s" % planted)

        res = _run_in_sandbox(planted, tree, "w12r21-mutant",
                              network="host")
        rep = _probe_report(res.get("stdout"))
        lines.append("the MUTANT (the egress policy removed):")
        lines.append("  rc=%s" % res.get("rc"))
        lines.append("  the egress report: %s"
                     % json.dumps(res.get("egress") or {}, sort_keys=True))
        lines.append("  the probe reports: %s"
                     % json.dumps(rep or {}, sort_keys=True))
        if rep is None:
            lines.append("FAIL: the mutant did not report, so the "
                         "control measured nothing")
            return False, "\n".join(lines)
        reached = [k for k, v in rep.items() if str(v).startswith("REACHED")]
        lines.append("  the mutant REACHED: %s"
                     % (", ".join(sorted(reached)) or "(nothing)"))
        if not reached:
            lines.append("FAIL: the mutant reached nothing -- the "
                         "control measured nothing, so the item's "
                         "pass would prove nothing")
            return False, "\n".join(lines)
        lines.append("  the mutant reached %s -- so the item's refusal "
                     "is caused by the policy and not by the docker "
                     "defaults" % ", ".join(sorted(reached)))
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def egress_control_able_to_fail():
    """The able-to-fail control: the item still PASSES when an
    UNRELATED part of the sandbox is broken."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r21-egress-untouched-")
    try:
        tree = os.path.join(work, "untouched")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        src = open(path, "r", encoding="utf-8").read()
        # The WRITABLE `/tmp` tmpfs's SIZE -- nothing to do with the
        # network.
        before = src
        src = src.replace(
            '--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777"',
            '--tmpfs", "/tmp:rw,nosuid,nodev,size=32m,mode=1777"')
        if src == before:
            lines.append("FAIL: the plant did not take, so the "
                         "able-to-fail control proved nothing")
            return False, "\n".join(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)

        res = _run_in_sandbox(path, tree, "w12r21-untouched",
                              network="host")
        rep = _probe_report(res.get("stdout"))
        lines.append("the copy with an UNRELATED part broken:")
        lines.append("  rc=%s" % res.get("rc"))
        lines.append("  the probe reports: %s"
                     % json.dumps(rep or {}, sort_keys=True))
        if rep is None:
            lines.append("FAIL: the copy did not report, so the "
                         "able-to-fail control proved nothing")
            return False, "\n".join(lines)
        bad = [k for k in ("metadata_http", "metadata_raw")
               if str(rep.get(k) or "").startswith("REACHED")]
        if bad:
            lines.append("FAIL: the copy reached %s even though only an "
                         "UNRELATED part was broken -- so the item is "
                         "measuring something else" % ", ".join(bad))
            return False, "\n".join(lines)
        lines.append("  the copy still cannot reach the metadata service, "
                     "so the item measures the EGRESS and not the "
                     "sandbox in general")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def egress_refused_mode_is_recorded():
    """The refusal is RECORDED in the receipt, and the `none` mode --
    the platform's own default -- is left alone."""
    lines = []
    work = _scratch("w12r21-egress-record-")
    try:
        path = os.path.join(work, "sandbox_exec.py")
        shutil.copy2(os.path.join(BASE, "hexapi", "sandbox_exec.py"), path)
        mod = _load_module("w12r21_egress_record", path)

        for requested, want_granted, want_note in (
                ("host", mod.EGRESS_NETWORK, True),
                ("bridge", mod.EGRESS_NETWORK, True),
                ("none", "none", False),
                (None, "none", False),
                ("", "none", False)):
            got, note = mod.resolve_network(requested)
            lines.append("  %-8r -> %-14s note=%s"
                         % (requested, got, (note[:60] + "...")
                            if note else "(none)"))
            if got != want_granted:
                lines.append("FAIL: the mode %r was resolved to %r, "
                             "not %r" % (requested, got, want_granted))
                return False, "\n".join(lines)
            if want_note and not note:
                lines.append("FAIL: the mode %r was refused with no "
                             "explanation" % requested)
                return False, "\n".join(lines)
            if not want_note and note:
                lines.append("FAIL: the mode %r was changed but did not "
                             "need to be" % requested)
                return False, "\n".join(lines)

        # A mode that is NEITHER refused nor known is REFUSED, because
        # a mode nobody measured is not a mode to grant.
        #
        # ROUND 22 (2026-12-14): this used to be the other way round --
        # the mode was passed through as it was asked for, on the
        # principle that "the platform does not invent a rule for a
        # mode it has not measured".  MEASURED, that principle cost
        # the bound: docker's own `default` alias for the bridge, and
        # `container:<name>` (which shares another container's routes),
        # both reach the cloud metadata service, whose
        # `/opc/v1/instance/` answers 200 with the instance's ROOT
        # PASSWORD and no header.  So the rule is now a WHITELIST: a
        # mode is granted only when it has been MEASURED safe, and
        # everything else is refused and RECORDED.
        got, note = mod.resolve_network("some-network-nobody-declared")
        lines.append("  an UNMEASURED mode -> %r (note: %s)"
                     % (got, "yes" if note else "NO"))
        if got != mod.EGRESS_NETWORK:
            lines.append("FAIL: an unmeasured network mode was granted "
                         "as %r -- a mode nobody measured is not a mode "
                         "to grant" % got)
            return False, "\n".join(lines)
        if not note:
            lines.append("FAIL: an unmeasured network mode was refused "
                         "with no explanation")
            return False, "\n".join(lines)

        # The proxy environment: set for the INTERNAL network, ABSENT
        # for `none` -- a tool with no network has nothing to proxy, and
        # pointing it at a proxy would be a claim there is something to
        # proxy.
        if mod.egress_env("none"):
            lines.append("FAIL: the 'none' mode was given a proxy")
            return False, "\n".join(lines)
        if not mod.egress_env(mod.EGRESS_NETWORK):
            lines.append("FAIL: the internal network was given no proxy")
            return False, "\n".join(lines)
        # MEASURED 2026-12-14 (round 21): the forwarder is a CONTAINER
        # on another network, and a host-network container cannot reach
        # it -- so a host-network tool must NOT be pointed at the proxy,
        # or the tool breaks for a reason that has nothing to do with
        # the tool.
        if mod.egress_env("host"):
            lines.append("FAIL: the 'host' mode was given a proxy -- a "
                         "host-network container cannot reach the "
                         "forwarder, so the tool would break")
            return False, "\n".join(lines)

        # THE DECLARED EXCEPTION MUST BE AN EXCEPTION, NOT A BOUND.
        #
        # MEASURED: the MCP server on 127.0.0.1:7777 and the lab's
        # HTTP server on 127.0.0.1:19080 are HOST PROCESSES, and a
        # container cannot reach a host loopback by any route.  So the
        # host's network is granted for a tool that declares it -- and
        # the receipt must say the tool's reach is NOT bounded.
        got, note = mod.resolve_network("host", loopback=True)
        lines.append("  'host' WITH the loopback declaration -> %s"
                     % got)
        if got != "host":
            lines.append("FAIL: the declared loopback exception was "
                         "refused, so a tool that NEEDS the host's "
                         "loopback would break")
            return False, "\n".join(lines)
        if not note:
            lines.append("FAIL: the declared loopback exception was "
                         "granted with no explanation")
            return False, "\n".join(lines)
        if "not bounded" not in note.lower() and "not bounded" not in \
                note.lower().replace("NOT bounded", "not bounded"):
            lines.append("FAIL: the exception's note does not say that "
                         "the reach is NOT bounded: %r" % note[:160])
            return False, "\n".join(lines)
        lines.append("  the exception is granted AND recorded as an "
                     "unbounded reach")

        # AND WITHOUT the declaration the same request is refused.
        got, note = mod.resolve_network("host", loopback=False)
        if got != mod.EGRESS_NETWORK:
            lines.append("FAIL: an UNDECLARED 'host' request was "
                         "granted as %r" % got)
            return False, "\n".join(lines)

        # The allowlist is READ, and a malformed entry is IGNORED rather
        # than fatal -- an ignored entry removes an allowance, it never
        # adds one.
        os.environ["HEX_EGRESS_ALLOWED"] = "example.invalid:443,broken"
        try:
            dests = mod.egress_allowed_destinations()
        finally:
            os.environ.pop("HEX_EGRESS_ALLOWED", None)
        names = ["%s:%d" % (h, p) for h, p in dests]
        lines.append("  the allowlist: %s" % ", ".join(sorted(names)))
        if "broken:0" in names:
            lines.append("FAIL: a malformed entry was accepted")
            return False, "\n".join(lines)
        if "example.invalid:443" not in names:
            lines.append("FAIL: a well-formed configured entry was "
                         "ignored")
            return False, "\n".join(lines)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------- register

def register(item):
    item("hexapi.api.sandbox.egress.is.bounded", "Hex API",
         "the sandbox's EGRESS is bounded by a forwarder's allowlist, not "
         "by the host's routing table: MEASURED, the cloud metadata "
         "service on this host answers a request carrying "
         "`Authorization: Bearer Oracle` with the instance's ROOT "
         "PASSWORD, and it answers from a container on the host's "
         "network -- so the tool gets an internal network and a proxy, "
         "and the allowlisted destination still works",
         egress_is_bounded)
    item("hexapi.api.sandbox.egress.control", "Hex API",
         "CONTROL: with the EGRESS POLICY removed in a COPY of the "
         "platform, the copy's own container reaches the metadata "
         "service -- so the item measures the policy and not the docker "
         "defaults",
         egress_control)
    item("hexapi.api.sandbox.egress.control.able.to.fail", "Hex API",
         "the able-to-fail control: the item still PASSES when an "
         "UNRELATED part of the sandbox is broken, so it measures the "
         "EGRESS and not the sandbox in general",
         egress_control_able_to_fail)
    item("hexapi.api.sandbox.egress.refused.mode.is.recorded", "Hex API",
         "the refusal is RECORDED: the receipt says which network mode "
         "was requested, what was granted instead, and why -- and the "
         "platform's own 'none' mode is left alone",
         egress_refused_mode_is_recorded)
