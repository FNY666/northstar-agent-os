"""HEX API -- the sandbox's CONTAINMENT is CHECKED, not assumed.

THE DEFECT (round 19, 2026-12-14)
---------------------------------
Round 18 added the private-state shadow: an empty read-only tmpfs over
`/plat/work/hex`, so a container could not read the platform's bearer
token out of the read-only platform mount.

But a shadow nobody checks is a NOTE.  MEASURED before this round:

  * the receipt said the tool ran in the sandbox, and said NOTHING
    about whether the sandbox actually held -- so a container that
    could read the token produced a receipt that read exactly like one
    that could not;
  * nothing would have noticed if the shadow were reverted.

So the containment is now CHECKED, and the check is what decides
whether the tool runs at all.

THE CHECK, AND WHY IT IS SHAPED THIS WAY
----------------------------------------
The check asks the container ITSELF, from inside, because that is the
only place the answer exists:

  1. IS THE PRIVATE STATE SHADOWED?  MEASURED: the shadow appears in
     the container's own `/proc/mounts` as
     `tmpfs /plat/work/hex tmpfs ro,...`, and `docker inspect` does
     NOT report it at all -- so the mount table has to be read from
     inside, or the shadow cannot be seen.

  2. CAN THE PRIVATE STATE BE READ?  A shadow mounted over the WRONG
     path, or with the wrong mode, hides nothing.  So the files
     themselves are read, and the directory's OWN ENTRIES are listed.

  3. IT FAILS CLOSED, AND BEFORE THE TOOL RUNS.  A container whose
     containment is UNKNOWN must not be handed the untrusted content at
     all: checking after the tool ran would only NOTICE the escape, not
     prevent it.  A container that cannot be checked is a container
     whose containment is unknown, and unknown is not safe.

THREE ITEMS
------------
  hexapi.api.sandbox.containment.is.checked
      -- the containment is MEASURED from inside a real container, and
         it is carried in the receipt; and the tool does NOT run when
         the containment fails

  hexapi.api.sandbox.containment.control
      -- the MUTATION CONTROL: a copy with the SHADOW removed (and the
         GUARD left in) has the token readable again, is CAUGHT, and
         the tool is NOT RUN

  hexapi.api.sandbox.containment.control.able.to.fail
      -- the able-to-fail control: the item still passes when an
         UNRELATED part of the sandbox is broken, so it measures the
         CONTAINMENT and not the sandbox in general

A NOTE ON THE LISTING
---------------------
The shadow is an EMPTY tmpfs, and an empty directory IS listable.  So
the ability to LIST the private state's directory is NOT a violation --
that check would fail on every single run.  What is a violation is
listing it and seeing the private state's OWN ENTRIES (`api-token`,
`hex.db`, `artifacts`): those names are the disclosure.  So the listing
is checked by its CONTENTS, not by its success.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _common import BASE, skipped                          # noqa: E402

#: WHERE THIS MODULE'S SCRATCH LIVES.
#:
#: MEASURED 2026-12-14 (round 20): the scratch used to be
#: `tempfile.mkdtemp(prefix="w12r1...")`, which lands in the SHARED
#: `/tmp`.  A `rm -rf /tmp/w12*` sweep -- the obvious cleanup for a
#: window's own scratch -- DESTROYS A LIVE SUITE's scratch tree
#: mid-run, and an item then fails for that reason and no other.  The
#: scratch therefore goes under a directory this window OWNS, which a
#: generic sweep does not reach, with a per-run unique subdirectory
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

SANDBOX_EXEC = os.path.join(BASE, "hexapi", "sandbox_exec.py")

#: The dated pre-round-19 module, kept as the FAILING-BEFORE evidence:
#: it has the shadow but NOT the check.
PREFIX_BACKUP = os.path.expanduser(
    "~/w12tmp/backup/sandbox_exec.py.w12r19.bak")

#: A marker the tool writes, so the test can tell "the tool ran" from
#: "the tool was not run".
TOOL_MARKER = "W12R19-TOOL-RAN"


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

    A token, a database and the artifacts directory, under the copy's
    `work/hex`.  The check reads the COPY's private state, never the
    live one -- so the test never touches the real token or the real
    database.
    """
    priv = os.path.join(tree, "work", "hex")
    os.makedirs(priv, exist_ok=True)
    token_path = os.path.join(priv, "api-token")
    with open(token_path, "w", encoding="ascii") as fh:
        fh.write("w12r19-not-a-real-token\n")
    os.chmod(token_path, 0o600)
    with open(os.path.join(priv, "hex.db"), "wb") as fh:
        fh.write(b"SQLite format 3\x00" + b"\x00" * 128)
    os.makedirs(os.path.join(priv, "artifacts"), exist_ok=True)
    with open(os.path.join(priv, "artifacts", "w12r19-canary.txt"),
              "w", encoding="ascii") as fh:
        fh.write("w12r19-canary\n")
    outdir = os.path.join(tree, "work", "w12r19-out")
    os.makedirs(outdir, exist_ok=True)
    return priv, outdir


def _plant_no_shadow(tree):
    """Remove the private-state shadow from a COPY of the module.

    The plant removes the ONE statement that adds the shadow tmpfs and
    nothing else -- so the GUARD is still there, and the guard is what
    has to catch the mutant.  A control that removed both would prove
    only that the module is broken, not that the guard works.

    THE PLANT SEARCHES FOR THE STATEMENT, NOT FOR A LINE.  The
    statement is spread over two lines, so a one-line match finds
    NOTHING and the control reports "the plant did not apply" -- and a
    control that planted nothing is not a measurement.
    """
    path = os.path.join(tree, "hexapi", "sandbox_exec.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if "PRIVATE_STATE_MOUNT" not in src:
        return None, "the copy does not carry the private-state shadow"
    if "check_containment" not in src:
        return None, "the copy does not carry the containment guard"

    lines = src.splitlines(True)
    # The anchor is the shadow's OWN second constant.  It is used by the
    # mount statement and by nothing else, so it cannot collide with the
    # GUARD's references to `PRIVATE_STATE_MOUNT` -- which is what the
    # first version of this plant anchored on, and the guard's reference
    # comes FIRST in the file, so the plant walked back to the top of
    # the module and found no `dockargv` and gave up.
    #
    # The plant then verifies that the statement it found is the
    # tmpfs one, so a rename cannot make it remove something else.
    anchor = None
    for i, ln in enumerate(lines):
        if "PRIVATE_STATE_SHADOW_SIZE" in ln \
                and "PRIVATE_STATE_SHADOW_SIZE =" not in ln:
            anchor = i
            break
    if anchor is None:
        return None, "the shadow's mount statement was not found"

    start = anchor
    while start > 0 and "dockargv" not in lines[start]:
        start -= 1
    if "dockargv" not in lines[start]:
        return None, "the shadow's statement could not be located"
    if "--tmpfs" not in "".join(lines[start:anchor + 1]):
        return None, ("the statement found is not the tmpfs one -- the "
                      "plant would have removed something else")

    end = anchor
    while end < len(lines) and "]" not in lines[end]:
        end += 1
    if end >= len(lines):
        return None, "the shadow's statement was not closed"
    end += 1

    kept = lines[:start] + lines[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(kept))
    return path, ("removed the shadow statement (lines %d-%d); the guard "
                  "is still in place" % (start + 1, end))


def _run_in_sandbox(module_path, tree, label):
    """Run the module's OWN `run_sandboxed`, so the container is built
    by the code under test.

    Returns a dict:
      rc            -- the run's exit code
      stdout        -- what the tool printed
      stderr        -- what the run said
      containment   -- the containment check's own report
      not_run       -- the tool did NOT run
      marker        -- the tool's marker was seen
    """
    _plant_private_state(tree)
    outdir = os.path.join(tree, "work", "w12r19-out")
    os.makedirs(outdir, exist_ok=True)

    # The tool writes a MARKER, so the test can tell "the tool ran" from
    # "the tool was refused".  It is a FILE in the job's own directory
    # -- not an argv element, because the sandbox's path mapper rewrites
    # argv elements that look like paths.
    #
    # BOTH the script and the marker are named by their CONTAINER paths:
    # the job's own directory is `/out` inside the container, and a HOST
    # path does not exist there.  MEASURED: the first version named the
    # host path and the container answered "can't open file
    # /tmp/.../tree/work/w12r19-out/w12r19-tool.py: No such file or
    # directory" -- which is the container correctly reporting that the
    # file it was asked to run is not there.
    out_mount = "/out"
    marker_host = os.path.join(outdir, "w12r19-marker.txt")
    script_host = os.path.join(outdir, "w12r19-tool.py")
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
res = m.run_sandboxed(["python3", %r],
                       cwd=%r, outdir=%r, task_id=%r,
                       network="none", target=None, base=%r)
sys.stdout.write("W12R19OUT=%%s\n" %% (res.get("stdout") or ""))
sys.stderr.write("W12R19ERR=%%s\n" %% (res.get("stderr") or ""))
sys.stderr.write("W12R19RC=%%s\n" %% res.get("rc"))
sys.stderr.write("W12R19CONT=%%s\n" %% (res.get("containment") or {}))
sys.stderr.write("W12R19NOTRUN=%%s\n" %% (res.get("not_run") or False))
''' % (os.path.join(BASE, "tools"), module_path, script_container, outdir,
       outdir, label, tree)

    try:
        r = subprocess.run([sys.executable, "-c", driver],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=BASE)
    except Exception as ex:                        # noqa
        return {"rc": None, "stdout": "", "stderr": "the driver failed: %s"
                % ex, "containment": {}, "not_run": None,
                "marker": False}
    out = {"rc": None, "stdout": "", "stderr": "", "containment": {},
           "not_run": None, "marker": os.path.exists(marker_host)}
    for line in (r.stdout or "").splitlines():
        if line.startswith("W12R19OUT="):
            out["stdout"] = line[len("W12R19OUT="):]
    for line in (r.stderr or "").splitlines():
        if line.startswith("W12R19ERR="):
            out["stderr"] = line[len("W12R19ERR="):]
        elif line.startswith("W12R19RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                     # noqa
                pass
        elif line.startswith("W12R19CONT="):
            import ast
            try:
                out["containment"] = ast.literal_eval(
                    line[len("W12R19CONT="):]) or {}
            except Exception:                     # noqa
                out["containment"] = {"unreadable": True}
        elif line.startswith("W12R19NOTRUN="):
            out["not_run"] = line.split("=", 1)[1].strip() == "True"
    return out


def register(item):
    item("hexapi.api.sandbox.containment.is.checked", "Hex API",
         "the sandbox's CONTAINMENT is MEASURED from inside the container "
         "and carried in the receipt, and the tool does NOT run when the "
         "containment fails -- so a reverted private-state shadow is "
         "caught, not merely possible",
         containment_is_checked)
    item("hexapi.api.sandbox.containment.control", "Hex API",
         "the MUTATION CONTROL: a copy with the private-state SHADOW "
         "removed (and the GUARD left in) has the token readable again, "
         "is CAUGHT, and the tool is NOT RUN",
         containment_control)
    item("hexapi.api.sandbox.containment.control.able.to.fail", "Hex API",
         "the able-to-fail control: the item still PASSES when an "
         "UNRELATED part of the sandbox is broken, so it measures the "
         "CONTAINMENT and not the sandbox in general",
         containment_control_able_to_fail)


# --------------------------------------------------------------- item 1

def containment_is_checked():
    """The containment is measured, carried, and it gates the tool."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)
    if not os.path.isfile(PREFIX_BACKUP):
        return skipped("the dated pre-round-19 module is not kept at %s"
                       % PREFIX_BACKUP)

    lines = []
    work = _scratch("w12r19-containment-")
    try:
        # --- FAILING-BEFORE: the dated pre-round-19 module.
        #
        # It has the shadow but NOT the check, so it produced a receipt
        # that said nothing about whether the sandbox held.
        before_tree = os.path.join(work, "before")
        os.makedirs(before_tree, exist_ok=True)
        _copy_tree(BASE, before_tree)
        shutil.copy2(PREFIX_BACKUP,
                     os.path.join(before_tree, "hexapi",
                                  "sandbox_exec.py"))
        before = _run_in_sandbox(
            os.path.join(before_tree, "hexapi", "sandbox_exec.py"),
            before_tree, "w12r19-before")
        lines.append("BEFORE (the dated pre-round-19 module):")
        lines.append("  rc=%s" % before.get("rc"))
        lines.append("  the containment check reports: %s"
                     % (before.get("containment") or "(nothing)"))
        lines.append("  the tool ran: %s" % before.get("marker"))
        if before.get("containment"):
            lines.append("FAIL: the pre-round-19 module DID report a "
                         "containment -- the failing-before was not "
                         "reproduced, so a passing-after would prove "
                         "nothing")
            return False, "\n".join(lines)
        lines.append("the pre-round-19 module reports NO containment: a "
                     "reverted shadow would have gone unnoticed")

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
        after = _run_in_sandbox(copy_path, after_tree, "w12r19-after")
        lines.append("")
        lines.append("AFTER (the live module):")
        lines.append("  rc=%s" % after.get("rc"))
        lines.append("  the containment check reports: %s"
                     % after.get("containment"))
        lines.append("  the tool ran: %s" % after.get("marker"))

        cont = after.get("containment") or {}
        if not cont:
            lines.append("FAIL: the live module reported NO containment -- "
                         "the check is not running")
            return False, "\n".join(lines)
        if not cont.get("checked"):
            lines.append("FAIL: the containment was NOT MEASURED -- an "
                         "unmeasured containment is not a held one")
            return False, "\n".join(lines)
        if not cont.get("ok"):
            lines.append("FAIL: the containment does NOT hold on the live "
                         "module: %s" % cont.get("detail"))
            return False, "\n".join(lines)
        if not cont.get("shadowed"):
            lines.append("FAIL: the private state is not shadowed")
            return False, "\n".join(lines)
        if cont.get("readable"):
            lines.append("FAIL: the container could READ the private "
                         "state: %s" % cont.get("readable"))
            return False, "\n".join(lines)
        lines.append("the containment holds: the private state is shadowed "
                     "and cannot be read from inside the container")

        # --- the tool RAN, because the containment held
        if not after.get("marker"):
            lines.append("FAIL: the tool did NOT run -- a containment that "
                         "fails closed on a GOOD container is not a guard, "
                         "it is an outage")
            return False, "\n".join(lines)
        lines.append("the tool ran, because the containment held")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 2

def containment_control():
    """The mutation control: remove the shadow, keep the guard."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r19-containment-control-")
    try:
        tree = os.path.join(work, "mutant")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        planted, note = _plant_no_shadow(tree)
        lines.append("the mutant: %s" % note)
        if not planted:
            lines.append("FAIL: the plant did not apply -- the control "
                         "would have proved nothing")
            return False, "\n".join(lines)

        mutant = _run_in_sandbox(planted, tree, "w12r19-mutant")
        lines.append("  rc=%s" % mutant.get("rc"))
        lines.append("  the containment check reports: %s"
                     % (mutant.get("containment") or "(nothing)"))
        lines.append("  the tool ran: %s" % mutant.get("marker"))
        cont = mutant.get("containment") or {}
        if not cont:
            lines.append("FAIL: the mutant reported NO containment")
            return False, "\n".join(lines)
        if cont.get("ok"):
            lines.append("FAIL: the mutant's containment PASSED -- the "
                         "guard did not catch the reverted shadow")
            return False, "\n".join(lines)
        if not cont.get("readable"):
            lines.append("FAIL: the mutant did NOT report the private "
                         "state as readable -- the control is not able to "
                         "fail, so it proves nothing")
            return False, "\n".join(lines)
        lines.append("the mutant is CAUGHT: %s" % cont.get("detail"))

        # --- and the TOOL DID NOT RUN
        if mutant.get("marker"):
            lines.append("FAIL: the tool RAN in the mutant -- the guard "
                         "notices the escape but does not PREVENT it")
            return False, "\n".join(lines)
        lines.append("the tool did NOT run: the containment gates the run")

        # --- and the LIVE module does hold
        live_tree = os.path.join(work, "live")
        os.makedirs(live_tree, exist_ok=True)
        _copy_tree(BASE, live_tree)
        live = _run_in_sandbox(
            os.path.join(live_tree, "hexapi", "sandbox_exec.py"),
            live_tree, "w12r19-live")
        if not (live.get("containment") or {}).get("ok"):
            lines.append("FAIL: the live module does not hold -- the "
                         "control did not isolate the shadow")
            return False, "\n".join(lines)
        lines.append("the live module holds: the control isolates the "
                     "shadow and nothing else")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 3

def containment_control_able_to_fail():
    """The item must still PASS when an UNRELATED part of the sandbox
    is broken -- otherwise it is measuring the sandbox in general."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r19-containment-unrelated-")
    try:
        tree = os.path.join(work, "unrelated")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        # Break something the item does NOT measure: the writable tmpfs
        # size for /tmp.  The shadow and the guard are untouched.
        marker = '"/tmp:rw,nosuid,nodev,size=256m,mode=1777"'
        if marker not in src:
            lines.append("FAIL: the unrelated marker is not in the module "
                         "-- the control cannot be built")
            return False, "\n".join(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(marker,
                                 '"/tmp:rw,nosuid,nodev,size=8m,mode=1777"'))

        res = _run_in_sandbox(path, tree, "w12r19-unrelated")
        cont = res.get("containment") or {}
        lines.append("the unrelated mutation: rc=%s" % res.get("rc"))
        lines.append("  the containment check reports: %s" % cont)
        lines.append("  the tool ran: %s" % res.get("marker"))
        if not cont:
            lines.append("FAIL: the probe did not run: %s"
                         % res.get("stderr"))
            return False, "\n".join(lines)
        if not cont.get("ok"):
            lines.append("FAIL: the containment does NOT hold under an "
                         "UNRELATED mutation -- the item is not measuring "
                         "the containment")
            return False, "\n".join(lines)
        lines.append("the containment still holds under an UNRELATED "
                     "mutation: the item observes the CONTAINMENT, not the "
                     "sandbox in general")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)
