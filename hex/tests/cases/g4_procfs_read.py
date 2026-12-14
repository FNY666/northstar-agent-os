"""G4 -- the procfs-read checker: the GENERALISED capability.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
MEASURED (2026-12-05, host, frida 17.30.0 -- work/tmp/frida_file_api2.py):

    regular unsized          len=18       head='instance-09131739\n'
    regular sized            len=18       head='instance-09131739\n'
    procfs unsized           len=0        head=''
    procfs sized             len=9014     head='b5af9ce80000-...'

frida's `File.readText()` with NO size argument reads ZERO BYTES from a
procfs file -- procfs reports st_size == 0 and frida trusts it -- and
reports SUCCESS.

The UnCrackable L1 agent read /proc/self/maps that way.  So it derived
NO bases from the maps, hooked only the one instance
`Process.enumerateModules()` happened to name, and the capture said
"HOOKS-NEVER-FIRED" -- a verdict that reads like a wrong capture point
and was in fact an EMPTY READ.

THE FAULT WAS FIXED IN TWO AGENTS BY HAND.  THAT IS THE PROBLEM.

A hand fix does not generalise.  The next agent -- the next family, the
next round -- will have the same shape of fault, and nothing will catch
it until a 12-minute guest round trip fails in a way that does not name
its cause.

So the capability is a CHECKER: it reads a capture agent's source,
traces the path of every file read, and reports any procfs read that
asks for no amount -- plus any procfs read with no receipt for an empty
result.  It runs on the HOST, in milliseconds, and needs no emulator.

AND THE CHECKER IS PROVEN TO HAVE TEETH
----------------------------------------
A checker that accepts the very agents measured to break is not a
checker.  So the teeth check reverts each of the two defects -- the
sized read and the receipt -- and requires the checker to FAIL on the
reverted copy.  It also requires a MISSING file to be an error, not a
pass.

THE CHECKER ITSELF WAS WRONG THREE TIMES
-----------------------------------------
Its first version reported "the agent reads no procfs file" for BOTH
fixed agents -- because the path flows through a helper
(`readProcfs(path)`) and the checker only looked at literals.  Its
second version still passed the reverted agents, for two reasons found
by the teeth check:

  1. the checker stripped string literals while stripping comments, so
     it could not see the path argument at the call site;
  2. the "does the agent read procfs at all" test used `^/proc/` with
     no MULTILINE flag, so it only ever matched at the very start of
     the file -- and therefore never matched anything.

A tool that passes on the broken code proves nothing, and this one did.
So the teeth check is part of the capability.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(BASE, "work", "tools", "g4")
CHECKER = os.path.join(TOOLS, "g4_procfs_read.py")
TEETH = os.path.join(TOOLS, "g4_procfs_read_teeth.py")
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")

AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]


def register(item):
    item("g4.procfs.read.checker.exists",
         "G4 dynamic analysis",
         "there is a HOST-SIDE checker that reads a capture agent's source "
         "and reports any procfs read that asks for no amount -- because "
         "frida's unsized readText() returns 0 bytes from procfs and "
         "reports SUCCESS",
         checker_exists)
    item("g4.procfs.read.checker.accepts.the.fixed.agents",
         "G4 dynamic analysis",
         "the checker ACCEPTS the two agents that were fixed by hand (it "
         "must not cry wolf)",
         accepts_fixed)
    item("g4.procfs.read.checker.has.teeth",
         "G4 dynamic analysis",
         "reverting either measured defect -- the sized read or the "
         "empty-read receipt -- makes the checker REPORT A FAULT, and a "
         "missing file is an error rather than a pass; the checker was "
         "written wrong three times and only caught the faults once its "
         "own teeth check was run",
         checker_has_teeth)
    item("g4.procfs.read.rejects.the.pre.fix.agent",
         "G4 dynamic analysis",
         "the checker REJECTS the exact pre-fix agent -- the one whose "
         "empty maps read produced the HOOKS-NEVER-FIRED verdict -- so "
         "the fix is proven against the real defect and not only against "
         "a synthetic one",
         rejects_pre_fix)


# --------------------------------------------------------------------------
def checker_exists():
    skip = need(CHECKER, TEETH)
    if skip:
        return skip
    src = open(CHECKER, errors="replace").read()
    lines = []
    for needle, why in (
            ("MEASURED", "the measured reading of frida's file API"),
            ("readText(65536)", "the measured sized read"),
            ("procfs-empty", "the empty-read receipt"),
            ("resolve_path", "the path tracing")):
        if needle not in src:
            return False, ("the checker does not mention %s" % why)
        lines.append("the checker models %s" % why)
    rc, out = run([sys.executable, CHECKER, "--help"], timeout=120)
    if rc != 0:
        return False, "the checker does not run:\n%s" % out[:1500]
    lines.append("the checker runs")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def accepts_fixed():
    skip = need(CHECKER)
    if skip:
        return skip
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        rc, out = run([sys.executable, CHECKER, agent_path], timeout=120)
        lines.append("$ python3 g4_procfs_read.py %s" % agent_path)
        for line in out.split("\n"):
            if line.strip():
                lines.append("  " + line.strip())
        if rc != 0:
            ok = False
            lines.append("%s is REJECTED by the checker -- it must accept "
                         "the agents that were fixed by hand" % what)
        else:
            lines.append("%s is accepted" % what)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def checker_has_teeth():
    skip = need(CHECKER, TEETH)
    if skip:
        return skip
    rc, out = run([sys.executable, TEETH], timeout=600)
    lines = ["$ python3 g4_procfs_read_teeth.py", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    caught = out.count("FAIL (as required)")
    if caught < 6:
        return False, ("only %d of the 6 expected defects were caught by the "
                       "checker (2 agents x 3 defects):\n%s" % (caught, out))
    lines.append("all 6 reverted defects are caught by the checker")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def rejects_pre_fix():
    """The checker must reject the EXACT pre-fix read, not a synthetic one."""
    skip = need(CHECKER)
    if skip:
        return skip
    agent_path = AGENTS[0][0]
    skip = need(agent_path)
    if skip:
        return skip

    original = open(agent_path, errors="replace").read()
    old = """    const f = new File(path, 'r');
    let text = '';
    try {
        text = f.readText(PROCFS_READ_BYTES);
    } catch (e) {
        f.close();
        throw e;
    }
    f.close();"""
    new = """    const f = new File(path, 'r');
    const text = f.readText();
    f.close();"""
    if old not in original:
        # the agent has been refactored: the exact pre-fix block is gone,
        # so this case cannot prove the fix against the real defect.
        return False, ("the L1 agent no longer contains the read block this "
                       "case reverts -- the pre-fix form is:")
    broken = original.replace(old, new)

    tmp = os.path.join(BASE, "work", "tmp")
    if not os.path.isdir(tmp):
        os.makedirs(tmp)
    p = os.path.join(tmp, "_g4_procfs_prefix_agent.js")
    try:
        with open(p, "w") as fh:
            fh.write(broken)
        rc, out = run([sys.executable, CHECKER, p], timeout=120)
    finally:
        try:
            os.remove(p)
        except OSError:
            pass

    lines = ["$ python3 g4_procfs_read.py <the pre-fix agent>", out.strip()]
    if rc == 0:
        return False, ("the checker ACCEPTS the pre-fix agent -- the read "
                       "that produced the HOOKS-NEVER-FIRED verdict:\n%s"
                       % out)
    if "NO size" not in out:
        return False, ("the checker rejects the pre-fix agent but does not "
                       "say why:\n%s" % out)
    lines.append("the checker rejects the pre-fix agent and names the "
                 "unsized read")
    return True, "\n".join(lines)
