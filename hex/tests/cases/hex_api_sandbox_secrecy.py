"""HEX API -- the iron rule's `no_secrets` demand, checked on the REAL
container.

THE DEFECT (round 20, 2026-12-14)
----------------------------------
The iron rule says: "Any Hex agent that reads untrusted content and
can run commands must run in a disposable container, read-only rootfs,
NO SECRETS, no shared dirs across tasks."

MEASURED before this round:

  * the iron rule's own probe (`tools/agent_sandbox.py`,
    `probe_no_secrets`) builds its OWN container -- alpine, no mounts,
    four variables -- and reports `PASS`;
  * the container a tool ACTUALLY runs in is built by
    `hexapi/sandbox_exec.py` -- `hexagent-tools:1.2`, with `/plat` and
    `/out` bind-mounted -- and it carries `GPG_KEY`, inherited from
    the IMAGE's own `ENV`;
  * MEASURED: the iron rule's own probe, pointed at that REAL
    container, reports `passed=False, suspicious=['GPG_KEY']`.

So the rule was being satisfied by a container nobody ran a tool in,
and the real container was in violation of the rule the platform claims
to enforce.

THE FIX, AND WHY IT IS WHERE IT IS
----------------------------------
`tools/agent_sandbox.py` and `hexapi/sandbox_rule.py` are ANOTHER
window's line (W14 -- the `w14-` prefixes in
`tests/cases/infra_agent_sandbox.py` are theirs), so they are NOT
edited.  The fix is in `hexapi/sandbox_exec.py`, which is W12's own
line and is the ONE place the job's container is created:

  1. the IMAGE's secret-looking names are CLEARED, because an image's
     `ENV` reaches every container docker starts from it, whether or
     not the platform names it (MEASURED: `--env NAME=` clears the
     value; omitting the name leaves the image's value in place,
     because docker's `--env` ADDS to the image's environment);
  2. the PLATFORM'S OWN declared environment is REFUSED, loudly, if it
     carries a credential -- a secret there is the platform's own
     business, and silently clearing it would hand the tool a
     container that does not have the variable it was told to use;
  3. the iron rule's OWN probe is CALLED on the real container, before
     the tool runs, and it fails closed.

A guard that is COPIED is a second guard that drifts; a guard that is
CALLED is the same guard.  The rule's patterns are READ from the iron
rule, not copied, for the same reason.

FOUR ITEMS
-----------
  hexapi.api.sandbox.secrecy.is.checked
      -- the real container's environment satisfies the iron rule's
         no-secrets demand, the demand is CHECKED (not assumed), and a
         credential in the platform's own environment is REFUSED

  hexapi.api.sandbox.secrecy.control
      -- the MUTATION CONTROL: a copy whose SECRET CHECK IS REMOVED
         (and whose scrubbing left in) hands the container a
         credential, and the copy's own check DOES NOT CATCH IT -- so
         the item measures the check and not the scrubbing

  hexapi.api.sandbox.secrecy.control.able.to.fail
      -- the able-to-fail control: the item still passes when an
         UNRELATED part of the sandbox is broken, so it measures the
         SECRECY and not the sandbox in general

  hexapi.api.sandbox.secrecy.leaves.no.container
      -- a sandbox whose container FAILS TO START leaves nothing
         behind.  MEASURED: `docker run -d` CREATES the container and
         then STARTS it, and a container that cannot start still
         exists, in the `Created` state -- so the flag that says
         "this container is mine" has to be set BEFORE the result is
         judged, not after.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _common import BASE, skipped                          # noqa: E402

SANDBOX_EXEC = os.path.join(BASE, "hexapi", "sandbox_exec.py")

#: The dated pre-round-20 module, kept as the FAILING-BEFORE evidence:
#: it has the containment check but NOT the secrecy check.
PREFIX_BACKUP = os.path.expanduser(
    "~/w12tmp/backup/sandbox_exec.py.w12r19.live")

#: A marker the tool writes, so the test can tell "the tool ran" from
#: "the tool was not run".
TOOL_MARKER = "W12R20-TOOL-RAN"

#: WHERE THIS MODULE'S SCRATCH LIVES.
#:
#: MEASURED 2026-12-14 (round 20): the scratch used to be
#: `tempfile.mkdtemp(prefix="w12r20-...")`, which lands in the SHARED
#: `/tmp`.  A `rm -rf /tmp/w12*` sweep -- the obvious cleanup for a
#: window's own scratch -- then DESTROYED A LIVE SUITE's scratch tree
#: mid-run, and `hexapi.api.sandbox.secrecy.is.checked` failed for that
#: reason and no other.  The same class of interference as round 19's
#: "a probe must not run while a suite reads the tree", one level
#: down: the scratch must not be reachable by a cleanup that cannot
#: know whether a suite is using it.
#:
#: So the scratch goes under a directory this window OWNS and that a
#: generic sweep does not match, and each run gets its own subdirectory
#: inside it.
SCRATCH_ROOT = os.path.expanduser("~/w12tmp/scratch")


def _scratch(prefix):
    """A scratch directory under this window's OWN scratch root.

    The root is created if it is missing, and the per-run directory is
    unique, so two runs cannot share it and a cleanup of one cannot
    disturb the other.
    """
    os.makedirs(SCRATCH_ROOT, exist_ok=True)
    return tempfile.mkdtemp(prefix=prefix, dir=SCRATCH_ROOT)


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


def _image_env(image):
    """The image's own ENV, read from docker."""
    r = subprocess.run(["docker", "image", "inspect", "-f",
                        "{{range .Config.Env}}{{println .}}{{end}}", image],
                       capture_output=True, text=True, timeout=60,
                       check=False)
    env = {}
    for line in (r.stdout or "").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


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
        fh.write("w12r20-not-a-real-token\n")
    os.chmod(token_path, 0o600)
    with open(os.path.join(priv, "hex.db"), "wb") as fh:
        fh.write(b"SQLite format 3\x00" + b"\x00" * 128)
    os.makedirs(os.path.join(priv, "artifacts"), exist_ok=True)
    with open(os.path.join(priv, "artifacts", "w12r20-canary.txt"),
              "w", encoding="ascii") as fh:
        fh.write("w12r20-canary\n")
    return priv


def _run_in_sandbox(module_path, tree, label, env=None, image=None):
    """Run the module's OWN `run_sandboxed`, so the container is built
    by the code under test.

    Returns a dict:
      rc          -- the run's exit code
      stdout      -- what the tool printed
      stderr      -- what the run said
      secrecy     -- the secrecy check's own report
      not_run     -- the tool did NOT run
      marker      -- the tool's marker was seen
      refused     -- the run REFUSED (raised) before running the tool
    """
    _plant_private_state(tree)
    outdir = os.path.join(tree, "work", "w12r20-out")
    os.makedirs(outdir, exist_ok=True)

    # The tool writes a MARKER, so the test can tell "the tool ran" from
    # "the tool was refused".  It is a FILE in the job's own directory
    # -- not an argv element, because the sandbox's path mapper rewrites
    # argv elements that look like paths.
    #
    # BOTH the script and the marker are named by their CONTAINER paths:
    # the job's own directory is `/out` inside the container, and a HOST
    # path does not exist there.
    out_mount = "/out"
    marker_host = os.path.join(outdir, "w12r20-marker.txt")
    script_host = os.path.join(outdir, "w12r20-tool.py")
    marker_container = out_mount + marker_host[len(outdir):]
    script_container = out_mount + script_host[len(outdir):]
    with open(script_host, "w", encoding="utf-8") as fh:
        fh.write("open(%r, 'w').write(%r)\nprint(%r)\n"
                 % (marker_container, TOOL_MARKER, TOOL_MARKER))

    driver = r'''
import importlib.util, os, sys
sys.path.insert(0, %r)
spec = importlib.util.spec_from_file_location("sx", %r)
m = importlib.util.module_from_spec(spec); sys.modules["sx"] = m
spec.loader.exec_module(m)
_image = %r
if _image is None:
    _image = m.DEFAULT_IMAGE
try:
    res = m.run_sandboxed(["python3", %r],
                           cwd=%r, outdir=%r, task_id=%r,
                           network="none", target=None, base=%r,
                           env=%r, image=_image)
except Exception as ex:
    sys.stderr.write("W12R20REFUSED=%%s: %%s\n" %% (type(ex).__name__, ex))
    raise SystemExit(0)
sys.stdout.write("W12R20OUT=%%s\n" %% (res.get("stdout") or ""))
sys.stderr.write("W12R20ERR=%%s\n" %% (res.get("stderr") or ""))
sys.stderr.write("W12R20RC=%%s\n" %% res.get("rc"))
sys.stderr.write("W12R20SEC=%%s\n" %% (res.get("secrecy") or {}))
sys.stderr.write("W12R20NOTRUN=%%s\n" %% (res.get("not_run") or False))
''' % (os.path.join(BASE, "tools"), module_path, image, script_container,
       outdir, outdir, label, tree, env)
    try:
        r = subprocess.run([sys.executable, "-c", driver],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=BASE)
    except Exception as ex:                        # noqa
        return {"rc": None, "stdout": "", "stderr": "the driver failed: %s"
                % ex, "secrecy": {}, "not_run": None, "marker": False,
                "refused": None}
    out = {"rc": None, "stdout": "", "stderr": "", "secrecy": {},
           "not_run": None, "marker": os.path.exists(marker_host),
           "refused": None}
    for line in (r.stdout or "").splitlines():
        if line.startswith("W12R20OUT="):
            out["stdout"] = line[len("W12R20OUT="):]
    for line in (r.stderr or "").splitlines():
        if line.startswith("W12R20ERR="):
            out["stderr"] = line[len("W12R20ERR="):]
        elif line.startswith("W12R20RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                     # noqa
                pass
        elif line.startswith("W12R20SEC="):
            import ast
            try:
                out["secrecy"] = ast.literal_eval(
                    line[len("W12R20SEC="):]) or {}
            except Exception:                     # noqa
                out["secrecy"] = {"unreadable": True}
        elif line.startswith("W12R20NOTRUN="):
            out["not_run"] = line.split("=", 1)[1].strip() == "True"
        elif line.startswith("W12R20REFUSED="):
            out["refused"] = line[len("W12R20REFUSED="):]
    return out


def _plant_no_secrecy_check(tree):
    """Remove the SECRECY CHECK from a COPY of the module.

    THE PLANT SEARCHES FOR THE STATEMENT, NOT FOR A LINE.  A one-line
    match finds NOTHING and the control reports "the plant did not
    apply" -- and a control that planted nothing is not a measurement.

    What it removes is the CALL to `check_secrecy` -- the one place the
    real container is asked whether its environment satisfies the iron
    rule.  The SCRUBBING stays, and so does the platform's own
    refusal of a credential in its own environment.

    So what the mutant loses is EXACTLY ONE thing: the pre-flight
    check on the environment the platform hands the container.  And
    that is what the control measures -- with a credential in the
    IMAGE's own `ENV`, under an INNOCENT name (so the scrubbing does
    not clear it, because the iron rule's rule is about a NAME that
    holds a value), which is caught by the pre-flight and by NOTHING
    else.
    """
    path = os.path.join(tree, "hexapi", "sandbox_exec.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if "check_secrecy" not in src:
        return None, "the copy does not carry the secrecy check"

    lines = src.splitlines(True)
    # The anchor is the CALL.  It is the only place the name is used
    # outside the function's own definition, so the walk finds the call
    # and not the definition.
    call = None
    for i, ln in enumerate(lines):
        if "check_secrecy(" in ln and "def check_secrecy" not in ln:
            call = i
            break
    if call is None:
        return None, "the secrecy check's CALL was not found"

    # The whole GUARD BLOCK goes: the call, the `state["secrecy"]`
    # assignment, and the refusal that returns rc 126.  Removing only
    # the call would leave the guard reading an undefined name, and the
    # mutant would raise NameError -- so the control would be measuring
    # a CRASH rather than a missing check.
    #
    # The block ends at the `}` that closes the refusal's dict, which
    # is the one after the refusal's own `"not_run": True,`.
    start = call
    while start > 0 and "secrecy = " not in lines[start]:
        start -= 1
    if "secrecy = " not in lines[start]:
        return None, "the secrecy check's assignment could not be located"
    end = call
    while end < len(lines) and ")" not in lines[end]:
        end += 1
    if end >= len(lines):
        return None, "the secrecy check's call was not closed"
    end += 1
    # walk on to the refusal's closing brace
    while end < len(lines) and '"not_run": True,' not in lines[end]:
        end += 1
    if end >= len(lines):
        return None, "the secrecy check's refusal was not found"
    end += 1
    while end < len(lines) and lines[end].strip() != "}":
        end += 1
    if end >= len(lines):
        return None, "the secrecy check's refusal was not closed"
    end += 1

    # The receipt still refers to `secrecy`, so the NAME has to survive
    # the plant -- a receipt that raises NameError is a crash, not a
    # missing check.
    kept = lines[:start] + ["        secrecy = None\n"] + lines[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(kept))
    return path, ("removed the secrecy check and its refusal (lines "
                  "%d-%d); the scrubbing and the platform's own refusal "
                  "are still in place" % (start + 1, end))


#: A credential-shaped value under an INNOCENT name.  The iron rule's
#: own rule has two halves: a NAME that matches a secret pattern and
#: holds a value, and a VALUE shaped like a credential whatever it is
#: named.  This is the second half, and the SCRUBBING does not touch
#: it -- the name is innocent, so there is nothing to clear.
PLANTED_VALUE = "ghp_" + "a" * 36
PLANTED_NAME = "W12R20_TOTALLY_HARMLESS"


def _image_with_a_credential():
    """A tiny image whose own `ENV` carries a credential-shaped value
    under an INNOCENT name.

    MEASURED: docker adds an image's `ENV` to every container it
    starts from that image, so this value reaches the container
    whatever the platform does -- and the iron rule's NAME patterns do
    not match `W12R20_TOTALLY_HARMLESS`, so the scrubbing leaves it
    alone.  Only the pre-flight VALUE check can catch it.

    Returns the image name, or (None, why).
    """
    if shutil.which("docker") is None:
        return None, "docker is not installed"
    src = "w12r20-cred-src-%s" % os.urandom(3).hex()
    img = "w12r20-cred:%s" % os.urandom(3).hex()
    try:
        r = subprocess.run(["docker", "run", "--name", src, "-e",
                            "%s=%s" % (PLANTED_NAME, PLANTED_VALUE),
                            "hexagent-tools:1.2", "true"],
                           capture_output=True, text=True, timeout=300,
                           check=False)
        if r.returncode != 0:
            return None, ("the planted image could not be built: %s"
                          % (r.stderr or "").strip()[:200])
        r = subprocess.run(["docker", "commit", src, img],
                           capture_output=True, text=True, timeout=300,
                           check=False)
        if r.returncode != 0:
            return None, ("the planted image could not be committed: %s"
                          % (r.stderr or "").strip()[:200])
        return img, "built an image carrying a credential-shaped value "\
            "under an innocent name"
    finally:
        subprocess.run(["docker", "rm", "-f", src],
                       capture_output=True, text=True, timeout=120,
                       check=False)


def register(item):
    item("hexapi.api.sandbox.secrecy.is.checked", "Hex API",
         "the iron rule's no-secrets demand is CHECKED on the REAL "
         "container the tool runs in -- not on the probe's own alpine "
         "container -- the image's secret-looking names are cleared, and "
         "a credential in the platform's OWN environment is REFUSED "
         "instead of silently scrubbed",
         secrecy_is_checked)
    item("hexapi.api.sandbox.secrecy.control", "Hex API",
         "the MUTATION CONTROL: a copy whose SECRET CHECK is removed "
         "(and whose scrubbing left in) hands the container a credential "
         "that the copy's own check does NOT catch -- so the item "
         "measures the check and not the scrubbing",
         secrecy_control)
    item("hexapi.api.sandbox.secrecy.control.able.to.fail", "Hex API",
         "the able-to-fail control: the item still PASSES when an "
         "UNRELATED part of the sandbox is broken, so it measures the "
         "SECRECY and not the sandbox in general",
         secrecy_control_able_to_fail)
    item("hexapi.api.sandbox.secrecy.leaves.no.container", "Hex API",
         "a sandbox whose container FAILS TO START leaves nothing behind "
         "-- MEASURED, `docker run -d` CREATES the container and then "
         "STARTS it, and a container that cannot start still exists, so "
         "the failure path has to remove it",
         secrecy_leaves_no_container)


# --------------------------------------------------------------- item 1

def secrecy_is_checked():
    """The real container's environment satisfies the iron rule, and the
    demand is CHECKED rather than assumed."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)
    if not os.path.isfile(PREFIX_BACKUP):
        return skipped("the dated pre-round-20 module is not kept at %s"
                       % PREFIX_BACKUP)

    lines = []
    work = _scratch("w12r20-secrecy-")
    try:
        # --- FAILING-BEFORE: the dated pre-round-20 module.
        #
        # It has the containment check but NOT the secrecy check, so it
        # produced a receipt that said nothing about the environment.
        before_tree = os.path.join(work, "before")
        os.makedirs(before_tree, exist_ok=True)
        _copy_tree(BASE, before_tree)
        shutil.copy2(PREFIX_BACKUP,
                     os.path.join(before_tree, "hexapi",
                                  "sandbox_exec.py"))
        before = _run_in_sandbox(
            os.path.join(before_tree, "hexapi", "sandbox_exec.py"),
            before_tree, "w12r20-before")
        lines.append("BEFORE (the dated pre-round-20 module):")
        lines.append("  rc=%s" % before.get("rc"))
        lines.append("  the secrecy check reports: %s"
                     % (before.get("secrecy") or "(nothing)"))
        lines.append("  the tool ran: %s" % before.get("marker"))
        if before.get("secrecy"):
            lines.append("FAIL: the pre-round-20 module DID report a "
                         "secrecy -- the failing-before was not "
                         "reproduced, so a passing-after would prove "
                         "nothing")
            return False, "\n".join(lines)
        lines.append("the pre-round-20 module reports NO secrecy: the "
                     "environment was never checked, so the iron rule "
                     "was satisfied by a container nobody ran a tool in")

        # --- PASSING-AFTER: the live module.
        after_tree = os.path.join(work, "after")
        os.makedirs(after_tree, exist_ok=True)
        _copy_tree(BASE, after_tree)
        copy_path = os.path.join(after_tree, "hexapi", "sandbox_exec.py")
        live_bytes = open(SANDBOX_EXEC, "rb").read()
        if open(copy_path, "rb").read() != live_bytes:
            lines.append("FAIL: the copy of the module is not byte-identical "
                         "to the live one -- the passing-after would not be "
                         "a measurement of the live code")
            return False, "\n".join(lines)
        after = _run_in_sandbox(copy_path, after_tree, "w12r20-after")
        lines.append("")
        lines.append("AFTER (the live module):")
        lines.append("  rc=%s" % after.get("rc"))
        lines.append("  the secrecy check reports: %s"
                     % (after.get("secrecy") or "(nothing)"))
        lines.append("  the tool ran: %s" % after.get("marker"))

        sec = after.get("secrecy") or {}
        if not sec:
            lines.append("FAIL: the live module reported NO secrecy -- the "
                         "check is not running")
            return False, "\n".join(lines)
        if not sec.get("checked"):
            lines.append("FAIL: the secrecy was NOT MEASURED -- an "
                         "unmeasured demand is not a met one")
            return False, "\n".join(lines)
        if not sec.get("ok"):
            lines.append("FAIL: the demand does NOT hold on the live "
                         "module: %s" % sec.get("detail"))
            return False, "\n".join(lines)
        lines.append("the demand is MEASURED and MET on the real "
                     "container")

        # --- the iron rule's OWN probe was the one that ran.
        probe = sec.get("probe") or {}
        if probe.get("probe") != "no_secrets":
            lines.append("FAIL: the report does not carry the iron rule's "
                         "own no_secrets probe: %r" % probe.get("probe"))
            return False, "\n".join(lines)
        if not probe.get("measured"):
            lines.append("FAIL: the iron rule's probe did not MEASURE the "
                         "container's environment")
            return False, "\n".join(lines)
        if not probe.get("passed"):
            lines.append("FAIL: the iron rule's probe REJECTED the real "
                         "container: %s" % probe.get("detail"))
            return False, "\n".join(lines)
        lines.append("the iron rule's OWN no_secrets probe measured the "
                     "REAL container and passed it")

        # --- the tool RAN, because the demand was met
        if not after.get("marker"):
            lines.append("FAIL: the tool did NOT run -- a check that "
                         "refuses everything is not a check")
            return False, "\n".join(lines)
        lines.append("the tool RAN, because the demand was met")

        # --- THE IMAGE'S SECRET-LOOKING NAMES ARE CLEARED.
        #
        # MEASURED: the image `hexagent-tools:1.2` carries `GPG_KEY`,
        # which matches the iron rule's own secret-name patterns, and
        # an image's `ENV` reaches EVERY container docker starts from
        # it.  So the container must NOT hold it.
        cleared = sec.get("cleared") or []
        image = (after.get("image") or "")
        img_env = _image_env(image) if image else {}
        secret_names = [n for n in img_env
                        if any(p in n.upper() for p in
                               ("KEY", "TOKEN", "SECRET", "PASSWORD",
                                "CREDENTIAL", "AUTH", "PRIVATE"))]
        lines.append("the image's secret-looking name(s): %s"
                     % (", ".join(sorted(secret_names)) or "(none)"))
        lines.append("the platform CLEARED: %s"
                     % (", ".join(sorted(cleared)) or "(none)"))
        for name in sorted(secret_names):
            if name not in cleared:
                lines.append("FAIL: the image's secret-looking name %r was "
                             "not cleared -- it reaches every container "
                             "docker starts from that image" % name)
                return False, "\n".join(lines)
            # and it must be EMPTY in the container the tool ran in.
            probe_names = probe.get("env_names") or []
            if name not in probe_names:
                lines.append("FAIL: the cleared name %r is not even in the "
                             "container's environment, so the clearing was "
                             "not the container's" % name)
                return False, "\n".join(lines)
            lines.append("  %s was cleared and is empty in the container"
                         % name)

        # --- A CREDENTIAL IN THE PLATFORM'S OWN ENVIRONMENT IS REFUSED.
        #
        # The image's environment is a THIRD PARTY's, so it is scrubbed.
        # The platform's own is the platform's business, so a credential
        # there is a REFUSAL -- silently clearing it would hand the tool
        # a container that does not have the variable it was told to use.
        for name, value, why in (
                ("AWS_SECRET_ACCESS_KEY", "w12r20-planted-value",
                 "a secret-looking NAME holding a value"),
                ("W12R20_TOTALLY_HARMLESS", "ghp_" + "a" * 36,
                 "a credential-shaped VALUE under an innocent name")):
            refused = _run_in_sandbox(copy_path, after_tree,
                                      "w12r20-refuse-%s" % name,
                                      env={name: value})
            r = refused.get("refused")
            lines.append("")
            lines.append("the platform's own environment carries %s:" % why)
            lines.append("  the run REFUSED: %s" % (r or "(it did NOT!)"))
            if not r:
                lines.append("FAIL: the platform handed a container a "
                             "credential in its OWN environment -- the "
                             "iron rule's demand is not enforced on the "
                             "platform's own side")
                return False, "\n".join(lines)
            if value in r:
                lines.append("FAIL: the refusal echoed the credential -- a "
                             "receipt must not leak what it found")
                return False, "\n".join(lines)
            lines.append("  the credential was NOT echoed")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 2

def secrecy_control():
    """The MUTATION CONTROL: remove the CHECK, leave the scrubbing.

    The mutant then hands the container a credential-shaped value that
    NOTHING catches: not the scrubbing (the name is innocent, so there
    is nothing to clear), and not the platform's own refusal (the value
    is the IMAGE's, not the platform's).  So the item measures the
    CHECK, and the live module still holds.
    """
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    img, why = _image_with_a_credential()
    if img is None:
        return skipped("the planted image could not be built: %s" % why)

    lines = []
    work = _scratch("w12r20-secrecy-control-")
    try:
        lines.append("the planted image: %s (%s)" % (img, why))
        tree = os.path.join(work, "mutant")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path, note = _plant_no_secrecy_check(tree)
        if path is None:
            lines.append("FAIL: the plant did not apply: %s" % note)
            return False, "\n".join(lines)
        lines.append("the plant: %s" % note)

        mut = _run_in_sandbox(path, tree, "w12r20-mutant", image=img)
        lines.append("the mutant: rc=%s" % mut.get("rc"))
        lines.append("  the secrecy check reports: %s"
                     % (mut.get("secrecy") or "(nothing -- the check is "
                                              "gone)"))
        if mut.get("secrecy"):
            lines.append("FAIL: the mutant still reported a secrecy -- the "
                         "plant did not remove the check, so the control "
                         "measures nothing")
            return False, "\n".join(lines)
        lines.append("the mutant reports NO secrecy: the check is gone")

        # THE MUTANT MUST ACTUALLY BE UNSAFE, or the control proves
        # nothing about the check.  The credential-shaped value must
        # REACH the container, and the tool must RUN.
        if mut.get("rc") is not None and mut.get("rc") == 126:
            lines.append("FAIL: the mutant REFUSED the run with rc 126 -- "
                         "something other than the removed check refused "
                         "it, so the control measures nothing")
            return False, "\n".join(lines)
        if not mut.get("marker"):
            lines.append("FAIL: the tool did NOT run in the mutant -- so "
                         "the mutant is broken rather than unsafe, and "
                         "the control would not be about the check")
            return False, "\n".join(lines)
        lines.append("  the tool RAN in the mutant, with the credential "
                     "in its environment: the mutant is UNSAFE, not merely "
                     "broken")

        # --- the LIVE module REFUSES the same image.
        live_tree = os.path.join(work, "live")
        os.makedirs(live_tree, exist_ok=True)
        _copy_tree(BASE, live_tree)
        live_path = os.path.join(live_tree, "hexapi", "sandbox_exec.py")
        live = _run_in_sandbox(live_path, live_tree, "w12r20-live",
                               image=img)
        sec = live.get("secrecy") or {}
        lines.append("the live module with the same image:")
        lines.append("  the secrecy check reports ok=%s" % sec.get("ok"))
        lines.append("  the run REFUSED: %s"
                     % (live.get("refused") or "(it did NOT!)"))
        if not sec:
            lines.append("FAIL: the live module reported NO secrecy")
            return False, "\n".join(lines)
        if sec.get("ok"):
            lines.append("FAIL: the live module ACCEPTED the credential -- "
                         "the control did not isolate the check")
            return False, "\n".join(lines)
        if live.get("marker"):
            lines.append("FAIL: the tool RAN on the live module -- the "
                         "live module did not refuse")
            return False, "\n".join(lines)
        lines.append("  the live module REFUSED it: the control isolates "
                     "the check and nothing else")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        subprocess.run(["docker", "rmi", "-f", img],
                       capture_output=True, text=True, timeout=180,
                       check=False)


# --------------------------------------------------------------- item 3

def secrecy_control_able_to_fail():
    """The able-to-fail control: break an UNRELATED part of the sandbox
    and the item still passes, so it measures the SECRECY."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r20-secrecy-untouched-")
    try:
        tree = os.path.join(work, "tree")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        # The writable `/tmp` tmpfs's SIZE.  Nothing to do with the
        # environment, and nothing to do with the secrecy check.
        old = '"--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777",'
        new = '"--tmpfs", "/tmp:rw,nosuid,nodev,size=32m,mode=1777",'
        if old not in src:
            lines.append("FAIL: the mutation target is not in the module")
            return False, "\n".join(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(old, new, 1))

        res = _run_in_sandbox(path, tree, "w12r20-unrelated")
        lines.append("the sandbox with an UNRELATED part broken "
                     "(the /tmp tmpfs's size):")
        lines.append("  rc=%s" % res.get("rc"))
        lines.append("  the secrecy check reports ok=%s"
                     % (res.get("secrecy") or {}).get("ok"))
        lines.append("  the tool ran: %s" % res.get("marker"))

        sec = res.get("secrecy") or {}
        if not sec.get("ok"):
            lines.append("FAIL: the secrecy does NOT hold when an "
                         "UNRELATED part is broken -- the item is "
                         "measuring the sandbox in general")
            return False, "\n".join(lines)
        if not res.get("marker"):
            lines.append("FAIL: the tool did NOT run")
            return False, "\n".join(lines)
        lines.append("the secrecy still holds: the item measures the "
                     "SECRECY, not the sandbox in general")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 4

def secrecy_leaves_no_container():
    """A container that FAILS TO START leaves nothing behind.

    MEASURED 2026-12-14 (round 20): `docker run -d` CREATES the
    container and then STARTS it.  A container that fails to START
    still exists, in the `Created` state, with the daemon holding it --
    MEASURED, a container that could not mount the private-state shadow
    was left behind in exactly that state.

    And the removal was a NO-OP on that path, because
    `sandbox.created` was set only after a SUCCESSFUL run, so
    `sandbox.remove()` -- which removes only a container the object
    believes it created -- did nothing.

    A container nobody removed is a container nobody can check.
    """
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r20-leftover-")
    try:
        tree = os.path.join(work, "tree")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = os.path.join(tree, "hexapi", "sandbox_exec.py")

        # Make the container fail to START.  The mount that fails is
        # the shadow's: MEASURED, a tmpfs over a path that does not
        # exist under a read-only bind cannot be created ("make
        # mountpoint ... read-only file system"), and the container is
        # left in the `Created` state.
        #
        # So the copy's tree has NO `work/hex` -- the shadow's
        # mountpoint cannot be made.
        outdir = os.path.join(tree, "work", "w12r20-out")
        os.makedirs(outdir, exist_ok=True)
        script_host = os.path.join(outdir, "w12r20-tool.py")
        with open(script_host, "w", encoding="utf-8") as fh:
            fh.write("print(%r)\n" % TOOL_MARKER)
        script_container = "/out" + script_host[len(outdir):]

        driver = r'''
import importlib.util, os, sys
sys.path.insert(0, %r)
spec = importlib.util.spec_from_file_location("sx", %r)
m = importlib.util.module_from_spec(spec); sys.modules["sx"] = m
spec.loader.exec_module(m)
try:
    res = m.run_sandboxed(["python3", %r], cwd=%r, outdir=%r,
                           task_id=%r, network="none", target=None,
                           base=%r)
    sys.stderr.write("W12R20RC=%%s\n" %% res.get("rc"))
except Exception as ex:
    sys.stderr.write("W12R20ERR=%%s: %%s\n" %% (type(ex).__name__, ex))
    raise SystemExit(0)
''' % (os.path.join(BASE, "tools"), path, script_container, outdir,
       outdir, "w12r20-leftover", tree)

        r = subprocess.run([sys.executable, "-c", driver],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=BASE)
        lines.append("the sandbox with no `work/hex` to shadow:")
        for line in (r.stderr or "").splitlines():
            if line.startswith("W12R20"):
                lines.append("  %s" % line[:220])

        # The container's name carries the task id and a nonce, so the
        # leftover can be found by the task id.
        found = subprocess.run(["docker", "ps", "-a", "--format",
                                "{{.Names}}"],
                               capture_output=True, text=True,
                               timeout=120, check=False)
        leftovers = [n for n in (found.stdout or "").splitlines()
                     if "w12r20-leftover" in n]
        lines.append("the leftover container(s): %s"
                     % (", ".join(leftovers) or "(none)"))
        try:
            if leftovers:
                lines.append("FAIL: the failed container was LEFT BEHIND "
                             "-- a container nobody removed is a container "
                             "nobody can check")
                return False, "\n".join(lines)
            lines.append("the failed container left NOTHING behind")
            return True, "\n".join(lines)
        finally:
            for n in leftovers:
                subprocess.run(["docker", "rm", "-f", n],
                               capture_output=True, text=True,
                               timeout=180, check=False)
    finally:
        shutil.rmtree(work, ignore_errors=True)
