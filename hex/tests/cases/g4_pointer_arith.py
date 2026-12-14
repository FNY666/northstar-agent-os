"""G4 -- the pointer-arithmetic checker: the GENERALISED capability.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
MEASURED (2026-12-05, guest run 16, on the UnCrackable L1 agent): after
the procfs read was fixed, TWO faults that had never executed fired at
once.

    {"kind": "error", "detail": {"error": "TypeError: not a function"}}
    {"kind": "error", "detail": {"step": "poll",
                                 "error": "TypeError: cannot read property of null"}}

The maps bases come out of `parseInt()` as plain NUMBERS.  The hook
code did `bases[k].add(offset)` on them, and a number has no `.add`.

Those faults were LATENT: the code path had never run, because the
maps read returned an empty string.  The fix for the empty read
exposed them.

MEASURED (2026-12-05, guest run 17): the agent did not load AT ALL:

    {"type": "error", "description": "TypeError: cannot define variable 'ptr'"}

because the agent declared `function ptr(v)`, and `ptr` is a frida
RUNTIME GLOBAL.  A global cannot be redefined.  So the agent produced
NO capture and NO error in the capture -- the worst kind of fault.

ALL THREE FAULTS WERE FIXED IN TWO AGENTS BY HAND.  THAT IS THE
PROBLEM.

A hand fix does not generalise.  The next agent -- the next family, the
next round -- will have the same shape of fault, and nothing will catch
it until a 12-minute guest round trip fails in a way that does not name
its cause.

So the capability is a CHECKER: it reads a capture agent's source,
resolves the KIND of every expression (pointer / number / nullable) by
following assignments, map producers and call sites, and reports the
mix-ups.  It runs on the HOST, in milliseconds, and needs no emulator.

AND THE CHECKER IS PROVEN TO HAVE TEETH
----------------------------------------
A checker that accepts the very agents measured to break is not a
checker.  So the teeth check reverts each of the four defects and
requires the checker to FAIL on the reverted copy.  It also requires a
MISSING file to be an error, not a pass.

THE CHECKER ITSELF HAD NO TEETH FOR FOUR ROUNDS
-----------------------------------------------
  1. `function_params` used `re.match` (anchored at the string start)
     instead of `re.search`, so every parameter list came back EMPTY.
  2. `find_functions` only matched `function name(...)`, so the poll --
     an ANONYMOUS function inside `setInterval(function () {...})` --
     was INVISIBLE to the checker.  The poll is where the ternary
     that makes the maps parameter nullable lives.
  3. the null guard was found by scanning a TEXT WINDOW of the
     preceding source, but a `for` loop's own braces close and reopen
     around the index, so the guard was never seen.
  4. the map's VALUES were resolved one hop from the call site, but
     the map reaches the hook function as a PARAMETER, so the producer
     is two hops away.

A tool that passes on the broken code proves nothing, and this one did
four times over.  So the teeth check is part of the capability.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(BASE, "work", "tools", "g4")
CHECKER = os.path.join(TOOLS, "g4_pointer_arith.py")
TEETH = os.path.join(TOOLS, "g4_pointer_arith_teeth.py")
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")

AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]


def register(item):
    item("g4.pointer.arith.checker.exists",
         "G4 dynamic analysis",
         "there is a HOST-SIDE checker that reads a capture agent's source "
         "and reports pointer arithmetic done on a NUMBER, a pointer "
         "compared against a number, a nullable value indexed without a "
         "guard, and a helper that redefines a frida runtime global -- all "
         "four measured on the guest",
         checker_exists)
    item("g4.pointer.arith.checker.accepts.the.fixed.agents",
         "G4 dynamic analysis",
         "the checker ACCEPTS the two agents that were fixed by hand (it "
         "must not cry wolf)",
         accepts_fixed)
    item("g4.pointer.arith.checker.has.teeth",
         "G4 dynamic analysis",
         "reverting ANY of the four measured defects makes the checker "
         "REPORT A FAULT, and a missing file is an error rather than a "
         "pass; the checker had no teeth for four rounds -- it could not "
         "even see the poll -- and only caught the faults once its own "
         "teeth check was run",
         checker_has_teeth)
    item("g4.pointer.arith.rejects.the.runtime.global",
         "G4 dynamic analysis",
         "the checker REJECTS the agent that named its helper `ptr` -- "
         "the exact form that made the guest agent fail to load with "
         "\"TypeError: cannot define variable 'ptr'\" and produced no "
         "capture at all",
         rejects_runtime_global)


# --------------------------------------------------------------------------
def checker_exists():
    skip = need(CHECKER, TEETH)
    if skip:
        return skip
    src = open(CHECKER, errors="replace").read()
    lines = []
    for needle, why in (
            ("MEASURED", "the measured guest faults"),
            ("RUNTIME_GLOBALS", "the list of runtime globals"),
            ("enclosing_guards", "the block-scope guard analysis"),
            ("map_value_producer", "the two-hop map-producer resolution"),
            ("find_functions", "the function finder")):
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
        lines.append("$ python3 g4_pointer_arith.py %s" % agent_path)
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
    lines = ["$ python3 g4_pointer_arith_teeth.py", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    caught = out.count("FAIL (as required)")
    if caught < 9:
        return False, ("only %d of the 9 expected defects were caught by "
                       "the checker (2 agents x 3 + 2 global + 2 missing "
                       "file):\n%s" % (caught, out))
    lines.append("all 9 reverted defects are caught by the checker")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def rejects_runtime_global():
    """The checker must reject the EXACT form that broke the guest."""
    skip = need(CHECKER)
    if skip:
        return skip
    agent_path = AGENTS[0][0]
    skip = need(agent_path)
    if skip:
        return skip

    original = open(agent_path, errors="replace").read()
    if 'function toPointer(v) {' not in original:
        return False, ("the L1 agent no longer contains the helper this "
                       "case renames back -- the pre-fault form is "
                       "`function ptr(v) {`")
    broken = original.replace('function toPointer(v) {', 'function ptr(v) {')

    tmp = os.path.join(BASE, "work", "tmp")
    if not os.path.isdir(tmp):
        os.makedirs(tmp)
    p = os.path.join(tmp, "_g4_ptr_global_agent.js")
    try:
        with open(p, "w") as fh:
            fh.write(broken)
        rc, out = run([sys.executable, CHECKER, p], timeout=120)
    finally:
        try:
            os.remove(p)
        except OSError:
            pass

    lines = ["$ python3 g4_pointer_arith.py <the agent that names its "
             "helper `ptr`>", out.strip()]
    if rc == 0:
        return False, ("the checker ACCEPTS the agent that redefines the "
                       "runtime global `ptr` -- the exact form that made "
                       "the guest agent fail to load:\n%s" % out)
    if "cannot define variable" not in out:
        return False, ("the checker rejects the agent but does not name "
                       "the fault:\n%s" % out)
    lines.append("the checker rejects the runtime-global redefinition and "
                 "names the fault")
    return True, "\n".join(lines)
