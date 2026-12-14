"""G4 -- the timer-budget analyser: the GENERALISED capability.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
MEASURED (2026-12-05): the UnCrackable L1 capture agent's poll timer
killed every real-agent run, and it did so invisibly.  The poll ran
every 3 s; each tick cost MORE than that (a `/proc/self/maps` read
measured at 8.3 s, `enumerateExports()` of a 2145-symbol library -- twice
-- and a JSON dump of the whole capture).  A timer that costs more than
its interval does not run late: it QUEUES.  The JS thread never returned
to the event loop, the driver's `main()` never ran, and the driver log
stayed 0 bytes -- which the pipeline reported as "no capture".

THE FAULT WAS FIXED IN TWO AGENTS BY HAND.  THAT IS THE PROBLEM.

A hand fix does not generalise.  The next agent -- the DIVA one, the
next family, the next round -- will have the same shape of fault, and
nothing will catch it until a 12-minute guest round trip fails in a way
that does not name its cause.

So the capability is an ANALYSER: it reads a capture agent's source and
reports whether its timers can fit inside their own intervals, and how
much of the guest's CPU they steal.  It runs on the HOST, in
milliseconds, and needs no emulator.

AND THE ANALYSER IS PROVEN TO HAVE TEETH
----------------------------------------
The analyser was WRITTEN, and then its teeth check found FOUR bugs in
it -- each of which had to be fixed before it could catch the fault it
was written for:

  1. it counted only the operations visible in the timer's OWN body,
     and the expensive work was inside a CALLED function -- so it
     ACCEPTED the very agents that were measured to break the guest;
  2. it counted the maps read TWICE (once in the poll body, once
     inside `readMapsBases`), so its costs were nearly double;
  3. it truncated the timer body to 400 characters, which cut the
     poll's `hookModule` call off the end -- and with it the whole
     cost model;
  4. it did not multiply the cost of a call inside a loop over the
     process's modules, so an agent that enumerated 2145 symbols 180
     times per tick looked CHEAPER than one that enumerated them once.

A tool that passes on the broken code proves nothing, and this one
did.  So the teeth check is part of the capability.
"""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(BASE, "work", "tools", "g4")
ANALYSER = os.path.join(TOOLS, "g4_timer_budget.py")
TEETH = os.path.join(TOOLS, "g4_timer_budget_teeth.py")
SELFTEST = os.path.join(TOOLS, "g4_timer_budget_selftest.py")
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")

AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]


def register(item):
    item("g4.timer.budget.analyser.exists",
         "G4 dynamic analysis",
         "there is a HOST-SIDE analyser that reads a capture agent's "
         "timers and reports whether they fit inside their own intervals "
         "-- so the next agent's fault is caught in milliseconds instead "
         "of a 12-minute guest round trip",
         analyser_exists)
    item("g4.timer.budget.analyser.accepts.the.fixed.agents",
         "G4 dynamic analysis",
         "the analyser ACCEPTS the two agents that were fixed by hand "
         "(it must not cry wolf)",
         accepts_fixed)
    item("g4.timer.budget.analyser.has.teeth",
         "G4 dynamic analysis",
         "reverting any of the four measured timer faults makes the "
         "analyser REPORT A FAULT -- the analyser was written wrong "
         "three times and only caught the faults once its own teeth "
         "check was run",
         analyser_has_teeth)
    item("g4.timer.budget.analyser.passes.its.self.test",
         "G4 dynamic analysis",
         "the analyser handles the cases it will actually meet: no "
         "timers, a named-constant delay, an UNREADABLE delay (UNKNOWN, "
         "not a silent OK), a missing file (an error, not a pass), and a "
         "deterministic analysis",
         analyser_self_test)


# --------------------------------------------------------------------------
def analyser_exists():
    skip = need(ANALYSER, TEETH)
    if skip:
        return skip
    src = open(ANALYSER, errors="replace").read()
    lines = []
    for needle, why in (
            ("MEASURED", "the measured costs the analyser charges"),
            ("POLL_MAPS_EVERY", "the maps-every-Nth-tick discount"),
            ("exportCache", "the cached-vs-uncached export cost"),
            ("module_count", "the per-module loop multiplier"),
            ("HEAVY_DUTY", "the duty-cycle threshold")):
        if needle not in src:
            return False, ("the analyser does not model %s" % why)
        lines.append("the analyser models %s" % why)
    # it must run
    rc, out = run([sys.executable, ANALYSER, "--help"], timeout=120)
    if rc != 0:
        return False, "the analyser does not run:\n%s" % out[:1500]
    lines.append("the analyser runs")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def accepts_fixed():
    skip = need(ANALYSER)
    if skip:
        return skip
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        rc, out = run([sys.executable, ANALYSER, agent_path], timeout=120)
        lines.append("$ python3 g4_timer_budget.py %s" % agent_path)
        for line in out.split("\n"):
            if line.strip().startswith(("Interval", "Timeout", "VERDICT")):
                lines.append("  " + line.strip())
        if rc != 0:
            ok = False
            lines.append("%s is REJECTED by the analyser -- it must accept "
                         "the agents that were fixed by hand" % what)
        else:
            lines.append("%s is accepted" % what)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def analyser_has_teeth():
    skip = need(ANALYSER, TEETH)
    if skip:
        return skip
    rc, out = run([sys.executable, TEETH], timeout=600)
    lines = ["$ python3 g4_timer_budget_teeth.py", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    caught = out.count("-> the analyser reports a fault, as it must")
    if caught < 4:
        return False, ("only %d of the 4 measured timer faults were caught "
                       "by the analyser:\n%s" % (caught, out))
    lines.append("all 4 measured timer faults are caught by the analyser")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def analyser_self_test():
    skip = need(SELFTEST)
    if skip:
        return skip
    rc, out = run([sys.executable, SELFTEST], timeout=300)
    lines = ["$ python3 g4_timer_budget_selftest.py", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    checks = len([ln for ln in out.split("\n")
                  if ln.rstrip().endswith("PASS")])
    if checks < 9:
        return False, ("the analyser's self-test only ran %d checks; it "
                       "must run 9:\n%s" % (checks, out))
    lines.append("the analyser passes all %d of its own checks" % checks)
    return True, "\n".join(lines)
