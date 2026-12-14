"""HEX API -- the sandbox must not be able to read the platform's PRIVATE
STATE out of the read-only platform mount.

THE DEFECT (round 18, 2026-12-14)
---------------------------------
The sandbox mounts the platform tree READ-ONLY at `/plat`.  A read-only
mount is still a READ.  The tree holds the platform's own private state
under `work/hex`:

    /plat/work/hex/api-token    the API's own bearer token
    /plat/work/hex/hex.db       the platform database -- every case,
                                every job, every receipt
    /plat/work/hex/artifacts/   EVERY job's output directory

MEASURED before the fix, from inside a real sandbox container:

    /plat/work/hex/api-token    READABLE=True  size=65
    /plat/work/hex/hex.db       READABLE=True  size=3178496

And the sharp end -- the token read out of the mount drives the
platform's OWN api:

    GET  /api/tools  -> 200
    GET  /api/cases  -> 200
    POST /api/cases  -> 201

So a job that reads untrusted content could read the credential that
lets it reach the API at all, and then use it AS THE ANALYST.  Round 16
closed the other path to the same bytes (a caller-typed PATH); this is
the sandbox path.

THE FIX
-------
`hexapi/sandbox_exec.py` mounts an EMPTY READ-ONLY tmpfs over
`/plat/work/hex`.  The host tree stays mounted read-only for everything
else -- the tools, the samples, the fixtures -- because a sandbox that
cannot see the tool it is asked to run fails for a reason that has
nothing to do with the analysis.

THREE ITEMS
------------
  hexapi.api.sandbox.private.state.is.hidden
      -- the private state is NOT readable from inside a real sandbox
         container, and it was readable before the fix (the failing-
         before is measured against the DATED pre-fix module, not
         asserted)

  hexapi.api.sandbox.private.state.control
      -- the MUTATION CONTROL: a copy with the shadow removed has the
         private state back, and is caught

  hexapi.api.sandbox.private.state.control.able.to.fail
      -- the able-to-fail control: the item still passes when an
         UNRELATED part of the sandbox is broken, so it is measuring the
         private state and not the sandbox in general

A NOTE ON WHY THE PLATFORM'S OWN TOOLS STILL WORK
--------------------------------------------------
The private state is hidden FROM THE CONTAINER.  The host-side adapters
read it where they always did, on the host, and the sandbox's own
`/out` mount -- the job's writable directory -- is untouched.  MEASURED:
no registered tool reads `work/hex` from inside a container, and no
case target lives under `work/hex` (0 of 203).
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

#: The dated pre-fix module, kept as the FAILING-BEFORE evidence.
PREFIX_BACKUP = os.path.expanduser(
    "~/w12tmp/backup/sandbox_exec.py.w12r18.bak")

#: A canary written where the private state would be, so the probe can
#: tell "the mount is gone" from "the mount is there but empty".
CANARY = "W12R18-PRIVATE-STATE-CANARY-9931"

#: The probe that runs INSIDE the container.  It reports what the
#: container can read: the three private-state files, the tools
#: directory (which must stay visible -- a sandbox that cannot see its
#: own code is blinded), the rest of the tree, and its own writable
#: directory.
_PROBE_SCRIPT = r'''
import os
res = {}
p = %r
def readable(rel):
    f = os.path.join(p, rel)
    try:
        with open(f, "rb") as fh:
            fh.read(1)
        return True
    except Exception:
        return False
res["token_readable"] = readable("api-token")
res["db_readable"] = readable("hex.db")
res["canary_readable"] = readable("w12r18-canary.txt")
res["tools_visible"] = os.path.isfile(
    os.path.join(p, "..", "..", "tools", "agent_sandbox.py"))
res["other_visible"] = os.path.isfile(
    os.path.join(p, "..", "w12r18-outside.txt"))
try:
    with open("/out/w12r18-write-probe.txt", "w") as fh:
        fh.write("x")
    res["out_writable"] = True
except Exception:
    res["out_writable"] = False
print("W12R18RESULT" + repr(res))
'''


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
        r = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                           capture_output=True, text=True, timeout=60,
                           check=False)
    except Exception as ex:                        # noqa
        return False, "docker could not be run: %s" % ex
    if r.returncode != 0:
        return False, "the docker daemon is not usable: %s" % \
            ((r.stderr or "").strip()[:120])
    return True, r.stdout.strip()


def _plant_no_shadow(tree):
    """Remove the private-state shadow from a COPY of the module.

    The plant removes the ONE statement that adds the shadow tmpfs and
    nothing else.

    THE PLANT SEARCHES FOR THE STATEMENT, NOT FOR A LINE.  The first
    version of this plant matched a single line of source, and the
    statement is spread over two of them -- so the plant matched
    NOTHING and the control reported "the plant did not apply".  That
    is the same class of defect round 16 found in round 15's control:
    a control whose search string goes stale is not a measurement.  So
    the plant now finds the STATEMENT -- from the `dockargv +=` that
    opens it to the `]` that closes it -- and the statement is located
    by the constant it names, which is the shadow's own marker.
    """
    path = os.path.join(tree, "hexapi", "sandbox_exec.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if "PRIVATE_STATE_MOUNT" not in src:
        return None, "the copy does not carry the private-state shadow"

    lines = src.splitlines(True)
    # The index of the line that NAMES the shadow.
    #
    # THE ANCHOR IS `PRIVATE_STATE_SHADOW_SIZE`, NOT
    # `PRIVATE_STATE_MOUNT`.  MEASURED 2026-12-14 (round 19): this
    # control anchored on `PRIVATE_STATE_MOUNT`, and round 19's guard
    # references that constant ABOVE the shadow's mount statement -- so
    # the anchor moved to the guard, the walk back found no `dockargv`,
    # and the plant reported "the shadow's statement could not be
    # located".  The control was fine and the SEARCH STRING had gone
    # stale: the third time in three rounds that this exact class of
    # defect has bitten.  `PRIVATE_STATE_SHADOW_SIZE` is used by the
    # mount statement and by nothing else, so it cannot collide.
    anchor = None
    for i, ln in enumerate(lines):
        if "PRIVATE_STATE_SHADOW_SIZE" in ln \
                and "PRIVATE_STATE_SHADOW_SIZE =" not in ln:
            anchor = i
            break
    if anchor is None:
        return None, "the shadow's mount statement was not found"

    # Walk BACK to the line that opens the statement.
    start = anchor
    while start > 0 and "dockargv" not in lines[start]:
        start -= 1
    if "dockargv" not in lines[start]:
        return None, "the shadow's statement could not be located"
    if "--tmpfs" not in "".join(lines[start:anchor + 1]):
        return None, ("the statement found is not the tmpfs one -- the "
                      "plant would have removed something else")

    # Walk FORWARD to the line that closes it.
    end = anchor
    while end < len(lines) and "]" not in lines[end]:
        end += 1
    if end >= len(lines):
        return None, "the shadow's statement was not closed"
    end += 1

    kept = lines[:start] + lines[end:]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(kept))
    return path, "removed the shadow statement (lines %d-%d)" % (start + 1,
                                                                 end)


def _plant_private_state(tree):
    """Plant a private state of the SAME SHAPE as the real one.

    A token, a database and a canary, under the copy's `work/hex`.  The
    probe reads the COPY's private state, never the live one -- so the
    test never touches the real token or the real database.

    A file OUTSIDE the private state is planted too, so the probe can
    tell "the tree is gone" from "the private state is hidden".
    """
    priv = os.path.join(tree, "work", "hex")
    os.makedirs(priv, exist_ok=True)
    token_path = os.path.join(priv, "api-token")
    with open(token_path, "w", encoding="ascii") as fh:
        fh.write("w12r18-not-a-real-token\n")
    os.chmod(token_path, 0o600)
    with open(os.path.join(priv, "hex.db"), "wb") as fh:
        fh.write(b"SQLite format 3\x00" + b"\x00" * 128)
    with open(os.path.join(priv, "w12r18-canary.txt"), "w",
              encoding="ascii") as fh:
        fh.write(CANARY + "\n")
    other = os.path.join(tree, "work", "w12r18-outside.txt")
    with open(other, "w", encoding="ascii") as fh:
        fh.write("outside\n")
    outdir = os.path.join(tree, "work", "w12r18-out")
    os.makedirs(outdir, exist_ok=True)
    return priv, outdir


def _probe_with_module(module_path, tree):
    """Run the probe against a specific sandbox_exec module.

    The module under test is what builds the container, so the probe
    exercises the REAL code path -- not a hand-written docker argv that
    happens to resemble it.
    """
    mod = _load_module("w12r18_sandbox_exec_probe", module_path)
    # The module mounts the platform tree it is asked for, and the
    # private state is `work/hex` UNDER that tree -- so the tree the
    # probe gives it is the COPY.
    _plant_private_state(tree)
    outdir = os.path.join(tree, "work", "w12r18-out")
    # The probe script is a FILE in the job's own directory, not an argv
    # element: the sandbox's path mapper rewrites argv elements that
    # look like paths, and a multi-line program is exactly the kind of
    # thing it rewrites.
    script_path = os.path.join(outdir, "w12r18-probe.py")
    # The script runs INSIDE the container, so it must name the
    # CONTAINER's path for the private state, not the host's.  The path
    # is written out rather than read from the module under test: the
    # pre-fix module has no such constant, and a probe that asked the
    # module where to look would be asking the thing it is testing.
    priv_container = "/plat/work/hex"
    with open(script_path, "w", encoding="utf-8") as fh:
        fh.write(_PROBE_SCRIPT % priv_container)

    # The module's own `run_sandboxed` is what builds the container, so
    # the probe drives IT.
    driver = r'''
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("sx", %r)
m = importlib.util.module_from_spec(spec); sys.modules["sx"] = m
spec.loader.exec_module(m)
res = m.run_sandboxed(["python3", %r],
                       cwd=%r, outdir=%r, task_id="w12r18-probe",
                       network="none", target=None)
sys.stdout.write(res.get("stdout") or "")
sys.stderr.write("W12R18RC=%%s\n" %% res.get("rc"))
sys.stderr.write("W12R18ERR=%%s\n" %% ((res.get("stderr") or "")[:400]))
sys.stderr.write("W12R18CONT=%%s\n" %% (res.get("containment") or {}))
''' % (module_path, script_path, outdir, outdir)

    try:
        r = subprocess.run([sys.executable, "-c", driver],
                           capture_output=True, text=True, timeout=420,
                           check=False, cwd=BASE)
    except Exception as ex:                        # noqa
        return {"ran": False, "stderr": "the driver could not run: %s" % ex}
    out = {"ran": True, "stderr": (r.stderr or "")[:600], "rc": None,
           "containment": {}}
    for line in (r.stdout or "").splitlines():
        if line.startswith("W12R18RESULT"):
            import ast
            try:
                out.update(ast.literal_eval(line[len("W12R18RESULT"):]))
            except Exception:                     # noqa
                out["stderr"] = "the probe's result could not be read"
            break
    else:
        out["stderr"] = ((r.stderr or r.stdout or "") or "")[:600]
    for line in (r.stderr or "").splitlines():
        if line.startswith("W12R18CONT="):
            import ast
            try:
                out["containment"] = ast.literal_eval(
                    line[len("W12R18CONT="):]) or {}
            except Exception:                     # noqa
                out["containment"] = {}
        elif line.startswith("W12R18RC="):
            try:
                out["rc"] = int(line.split("=", 1)[1])
            except Exception:                     # noqa
                pass
    return out


def register(item):
    item("hexapi.api.sandbox.private.state.is.hidden", "Hex API",
         "the sandbox cannot read the platform's PRIVATE STATE -- the "
         "API's bearer token, the platform database, every other job's "
         "artifacts -- out of the read-only platform mount, and it "
         "COULD before the fix",
         private_state_is_hidden)
    item("hexapi.api.sandbox.private.state.control", "Hex API",
         "the MUTATION CONTROL: a copy of the sandbox module with the "
         "private-state shadow removed has the token and the database "
         "readable again, and is CAUGHT",
         private_state_control)
    item("hexapi.api.sandbox.private.state.control.able.to.fail",
         "Hex API",
         "the able-to-fail control: the item still PASSES when an "
         "UNRELATED part of the sandbox is broken, so it measures the "
         "PRIVATE STATE and not the sandbox in general",
         private_state_control_able_to_fail)


# --------------------------------------------------------------- item 1

def private_state_is_hidden():
    """The private state is not readable from inside the sandbox.

    MEASURED against the DATED pre-fix module (failing-before) and
    against the live module (passing-after).
    """
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)
    if not os.path.isfile(PREFIX_BACKUP):
        return skipped("the dated pre-fix module is not kept at %s"
                       % PREFIX_BACKUP)

    lines = []
    work = _scratch("w12r18-privstate-")
    try:
        # --- FAILING-BEFORE: the dated pre-fix module
        before_tree = os.path.join(work, "before")
        os.makedirs(before_tree, exist_ok=True)
        _copy_tree(BASE, before_tree)
        shutil.copy2(PREFIX_BACKUP,
                     os.path.join(before_tree, "hexapi",
                                  "sandbox_exec.py"))
        before = _probe_with_module(
            os.path.join(before_tree, "hexapi", "sandbox_exec.py"),
            before_tree)
        lines.append("BEFORE (the dated pre-fix module):")
        lines.append("  ran=%s rc=%s" % (before.get("ran"), before.get("rc")))
        lines.append("  the API's token readable: %s"
                     % before.get("token_readable"))
        lines.append("  the platform database readable: %s"
                     % before.get("db_readable"))
        lines.append("  a canary in the private state readable: %s"
                     % before.get("canary_readable"))
        if not before.get("ran"):
            lines.append("FAIL: the pre-fix probe did not run: %s"
                         % before.get("stderr"))
            return False, "\n".join(lines)
        if not before.get("token_readable"):
            lines.append("FAIL: the pre-fix sandbox could NOT read the "
                         "token -- the failing-before was not reproduced, "
                         "so a passing-after would prove nothing")
            return False, "\n".join(lines)

        # --- PASSING-AFTER: the live module
        #
        # The module is loaded from the COPY's tree, because the module
        # computes the platform root from its OWN location -- so a
        # module loaded from the live tree mounts the LIVE tree, and
        # the probe would be reading the real `work/hex` instead of the
        # planted one.  The copy is asserted BYTE-IDENTICAL to the live
        # file, so the code under test IS the live code.
        after_tree = os.path.join(work, "after")
        os.makedirs(after_tree, exist_ok=True)
        _copy_tree(BASE, after_tree)
        live_bytes = open(SANDBOX_EXEC, "rb").read()
        copy_path = os.path.join(after_tree, "hexapi", "sandbox_exec.py")
        copy_bytes = open(copy_path, "rb").read()
        if copy_bytes != live_bytes:
            lines.append("FAIL: the copy of the module is not byte-identical "
                         "to the live one -- the passing-after would not be "
                         "a measurement of the live code")
            return False, "\n".join(lines)
        lines.append("the module under test is byte-identical to the live "
                     "one (%d bytes)" % len(live_bytes))
        after = _probe_with_module(copy_path, after_tree)
        lines.append("")
        lines.append("AFTER (the live module):")
        lines.append("  ran=%s rc=%s" % (after.get("ran"), after.get("rc")))
        lines.append("  the API's token readable: %s"
                     % after.get("token_readable"))
        lines.append("  the platform database readable: %s"
                     % after.get("db_readable"))
        lines.append("  a canary in the private state readable: %s"
                     % after.get("canary_readable"))
        lines.append("  the tools directory still visible: %s"
                     % after.get("tools_visible"))
        lines.append("  the rest of the tree still visible: %s"
                     % after.get("other_visible"))
        lines.append("  the job's own directory still writable: %s"
                     % after.get("out_writable"))
        if not after.get("ran"):
            lines.append("FAIL: the probe did not run: %s"
                         % after.get("stderr"))
            return False, "\n".join(lines)

        # --- the private state is NOT readable
        for field, label in (("token_readable", "the API's token"),
                              ("db_readable", "the platform database"),
                              ("canary_readable",
                               "a canary in the private state")):
            if after.get(field):
                lines.append("FAIL: %s is STILL READABLE from inside the "
                             "sandbox" % label)
                return False, "\n".join(lines)
        lines.append("the private state is not readable from inside the "
                     "sandbox")

        # --- and the sandbox is NOT blinded
        if not after.get("tools_visible"):
            lines.append("FAIL: the tools directory is NOT visible -- the "
                         "fix would blind the sandbox, and a tool that "
                         "cannot see its own code fails for a reason "
                         "that has nothing to do with the analysis")
            return False, "\n".join(lines)
        if not after.get("other_visible"):
            lines.append("FAIL: the rest of the tree is NOT visible")
            return False, "\n".join(lines)
        if not after.get("out_writable"):
            lines.append("FAIL: the job's own directory is not writable")
            return False, "\n".join(lines)
        lines.append("the sandbox still sees the tools, the tree and its "
                     "own writable directory")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 2

def private_state_control():
    """The mutation control: remove the shadow, get the defect back."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r18-privstate-control-")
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

        mutant = _probe_with_module(planted, tree)
        lines.append("  ran=%s rc=%s" % (mutant.get("ran"), mutant.get("rc")))
        lines.append("  the API's token readable: %s"
                     % mutant.get("token_readable"))
        lines.append("  the platform database readable: %s"
                     % mutant.get("db_readable"))
        lines.append("  a canary in the private state readable: %s"
                     % mutant.get("canary_readable"))
        if not mutant.get("ran"):
            lines.append("FAIL: the mutant probe did not run: %s"
                         % mutant.get("stderr"))
            return False, "\n".join(lines)

        # THE INSTRUMENT: the private state being READABLE.
        #
        # MEASURED 2026-12-14 (round 19): the module now CHECKS the
        # containment BEFORE the tool runs, so a mutant with the shadow
        # removed does not RUN the probe script at all -- it refuses.
        # So the observation comes from whichever instrument is
        # available: the probe's own reading of the files, or the
        # guard's own report of what it could read.
        #
        # The two are NOT interchangeable for this item's claim: the
        # claim is that the private state is READABLE in the mutant.
        # Both instruments measure exactly that.  Which one produced
        # the reading is recorded, so a reader can see which.
        cont = mutant.get("containment") or {}
        readable = bool(mutant.get("token_readable")) \
            or bool(cont.get("readable"))
        if not readable:
            lines.append("FAIL: the mutant did NOT get the token back -- "
                         "the control is not able to fail, so it proves "
                         "nothing")
            return False, "\n".join(lines)
        if mutant.get("token_readable"):
            lines.append("the mutant has the API's token readable again "
                         "(the probe read it): the old behaviour is back")
        else:
            lines.append("the mutant has the API's token readable again "
                         "(the guard reported it: %s): the old behaviour "
                         "is back" % (cont.get("detail") or ""))

        # --- and the LIVE module does NOT
        live_tree = os.path.join(work, "live")
        os.makedirs(live_tree, exist_ok=True)
        _copy_tree(BASE, live_tree)
        live = _probe_with_module(
            os.path.join(live_tree, "hexapi", "sandbox_exec.py"), live_tree)
        if live.get("token_readable"):
            lines.append("FAIL: the live module also has the token "
                         "readable -- the control did not isolate the "
                         "shadow")
            return False, "\n".join(lines)
        lines.append("the live module does not: the control isolates the "
                     "shadow and nothing else")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- item 3

def private_state_control_able_to_fail():
    """The item must still PASS when an UNRELATED part of the sandbox
    is broken -- otherwise it is measuring the sandbox in general."""
    ok, why = _docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    work = _scratch("w12r18-privstate-unrelated-")
    try:
        tree = os.path.join(work, "unrelated")
        os.makedirs(tree, exist_ok=True)
        _copy_tree(BASE, tree)
        path = os.path.join(tree, "hexapi", "sandbox_exec.py")
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        # Break something the item does NOT measure: the writable
        # tmpfs size for /tmp.  The private-state shadow is untouched.
        marker = '"/tmp:rw,nosuid,nodev,size=256m,mode=1777"'
        if marker not in src:
            lines.append("FAIL: the unrelated marker is not in the "
                         "module -- the control cannot be built")
            return False, "\n".join(lines)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(marker,
                                 '"/tmp:rw,nosuid,nodev,size=8m,mode=1777"'))

        res = _probe_with_module(path, tree)
        lines.append("the unrelated mutation: ran=%s rc=%s"
                     % (res.get("ran"), res.get("rc")))
        lines.append("  the API's token readable: %s"
                     % res.get("token_readable"))
        if not res.get("ran"):
            lines.append("FAIL: the probe did not run: %s"
                         % res.get("stderr"))
            return False, "\n".join(lines)
        if res.get("token_readable"):
            lines.append("FAIL: the private state is readable even in the "
                         "unrelated mutant -- the item is not measuring "
                         "the private state")
            return False, "\n".join(lines)
        lines.append("the private state is still hidden under an "
                     "UNRELATED mutation: the item observes the private "
                     "state, not the sandbox in general")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(work, ignore_errors=True)
