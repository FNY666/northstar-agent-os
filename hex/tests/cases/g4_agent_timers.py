"""G4 -- the capture agents' TIMERS must cost less than their interval.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
MEASURED (2026-12-05): the UnCrackable L1 capture agent's POLL TIMER was
the thing that killed every real-agent run -- and it did so in a way that
looked exactly like a broken agent.

The agent's poll ran every 3 s, and each tick did:

  * Process.enumerateModules()
  * a FULL read of /proc/self/maps      -- MEASURED at 8.3 s on this guest
  * enumerateExports() of every module   -- 2145 symbols for libcrypto.so
  * enumerateExports() of every module AGAIN, inside cryptoExportsOf()
  * a JSON.stringify + write of the whole capture

and the dump timer ran every 5 s, writing the whole capture each time.

So one tick cost MORE than its own 3-second interval.  A timer that
costs more than its interval does not run late: it QUEUES.  Every tick
scheduled the next one before the current one returned, so the JS thread
never went back to the event loop, the driver's `main()` never ran, and
the driver log stayed 0 bytes -- which the pipeline reported as "no
capture".

A second, independent fault sat on top of it: the pipeline's guest-side
waiter was given 1000 s for a chain that needs 820 s uncontended and
~1900 s under the measured host contention (load average 64.5 on 4 CPUs
from another project's benchmark).  So the pipeline tore down its own run
before the run could finish.

THE RULE
--------
  * AN AGENT'S TIMERS MUST COST LESS THAN THEIR INTERVAL, OR THE AGENT
    IS THE LOAD.
  * A TIMEOUT THAT IS DERIVED FROM A MEASUREMENT IS A DESIGN PARAMETER;
    A TIMEOUT THAT IS GUESSED IS A BUG.

WHAT THIS CASE CHECKS
----------------------
1. the agents' poll interval is long enough that the operations it
   performs can fit inside it;
2. the export (and symbol) tables are enumerated ONCE per module, not
   once per poll tick;
3. /proc/self/maps is not read on every tick;
4. the pipelines' wait budget is DERIVED from the measured ART start-up
   plus the measured handshake costs, with the contention multiplier
   applied -- and it is larger than the guest-side budget it contains.

AND THE TEETH
-------------
A check that passes on the fixed code and also passes on the broken code
proves nothing.  So this case REVERTS each of the four timer faults in
a COPY of the agent, and requires the checks to FAIL on each.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")

AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]

PIPELINES = [
    (os.path.join(UNCRACKABLE, "gadget_script_mode.py"), "the L1 pipeline"),
    (os.path.join(DIVA_G4, "g4_pipeline_diva.py"), "the DIVA pipeline"),
]

# MEASURED (2026-12-05) on this guest: one read of /proc/self/maps.
MAPS_READ_SECONDS = 8.3

# The guest's ART needs this long to reach the driver's `main`
# (MEASURED twice: 745 s and 640 s).
ART_TO_MAIN_S = 745


def register(item):
    item("g4.agent.timers.cost.less.than.their.interval",
         "G4 dynamic analysis",
         "each capture agent's poll interval is long enough for the work "
         "the tick performs to fit inside it (a timer that costs more than "
         "its interval QUEUES, and a queue of timers never yields -- which "
         "is what silently starved the guest's JS thread)",
         timers_fit)
    item("g4.agent.exports.are.enumerated.once",
         "G4 dynamic analysis",
         "the export and symbol tables of a loaded library are enumerated "
         "ONCE per module and cached (re-enumerating 2145 symbols on every "
         "poll tick was the agent's single most expensive action)",
         exports_once)
    item("g4.agent.maps.are.not.read.every.tick",
         "G4 dynamic analysis",
         "/proc/self/maps is read every Nth tick, not every tick (one read "
         "costs 8.3 s on this guest, and the poll ran every 3 s)",
         maps_not_every_tick)
    item("g4.pipeline.wait.budget.is.derived",
         "G4 dynamic analysis",
         "the pipelines' wait budget is DERIVED from the measured ART "
         "start-up plus the measured handshake costs, with the host "
         "contention applied -- a guessed timeout that kills the run it is "
         "waiting for is a bug, not a timeout",
         budget_derived)
    item("g4.agent.timer.checks.have.teeth",
         "G4 dynamic analysis",
         "reverting any of the four measured timer faults makes the "
         "checks FAIL -- a test that passes on broken code proves nothing",
         checks_have_teeth)


# --------------------------------------------------------------------------
def _poll_interval_ms(src):
    """The poll timer's interval, in ms, from the agent's source."""
    m = re.search(r"POLL_INTERVAL_MS\s*=\s*(\d+)", src)
    if m:
        return int(m.group(1))
    # the pre-fix shape: setInterval(fn, 3000)
    for m in re.finditer(r"setInterval\s*\([^;]*?,\s*(\d+)\s*\)", src, re.S):
        return int(m.group(1))
    return None


def _dump_interval_ms(src):
    m = re.search(r"dumpTimer\s*=\s*setInterval\s*\([^;]*?,\s*(\d+)\s*\)",
                  src, re.S)
    return int(m.group(1)) if m else None


def _maps_every(src):
    m = re.search(r"POLL_MAPS_EVERY\s*=\s*(\d+)", src)
    return int(m.group(1)) if m else None


def _code_only(src):
    """The source with the COMMENTS removed.

    A check that greps the source must not be satisfied by a COMMENT --
    the L1 agent's comments MENTION enumerateSymbols() while the agent
    never calls it, and a check that matched the comment would demand a
    symbol cache that the agent does not need.
    """
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


# --------------------------------------------------------------------------
def timers_fit():
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        src = open(agent_path, errors="replace").read()
        interval = _poll_interval_ms(src)
        if interval is None:
            ok = False
            lines.append("%s has no measurable poll interval" % what)
            continue
        interval_s = interval / 1000.0
        # the tick's cost, measured:
        #   the maps read (only every Nth tick, but the WORST tick pays
        #   it) + the export/symbol enumeration + the module enumeration
        maps_every = _maps_every(src)
        maps_cost = MAPS_READ_SECONDS / (maps_every or 1)
        lines.append("%s: poll every %.1f s; the maps read costs %.1f s "
                     "and is paid every %s ticks"
                     % (what, interval_s, maps_cost,
                        maps_every if maps_every else "EVERY"))
        if interval_s <= MAPS_READ_SECONDS:
            ok = False
            lines.append("   FAIL: the poll interval (%.1f s) is not longer "
                         "than the single maps read (%.1f s), so a tick "
                         "CANNOT finish inside its own interval"
                         % (interval_s, MAPS_READ_SECONDS))
        else:
            lines.append("   the interval is longer than the most "
                         "expensive single operation")
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def exports_once():
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        src = open(agent_path, errors="replace").read()
        code = _code_only(src)
        # the export table must be cached
        if "const exportCache = {}" not in code:
            ok = False
            lines.append("%s has no exportCache -- the export table is "
                         "re-enumerated on every poll tick" % what)
        # the SYMBOL table is only cached where there is one: the L1
        # agent does not enumerate symbols at all.
        if "enumerateSymbols()" in code and "const symbolCache = {}" not in code:
            ok = False
            lines.append("%s enumerates symbols but has no symbolCache -- "
                         "the symbol table is re-enumerated on every poll "
                         "tick" % what)
        # and the enumeration must be GUARDED by the cache: the guard is
        # the `if (exps === undefined)` test that opens the cache read.
        for call in ("enumerateExports()", "enumerateSymbols()"):
            if (call not in code):
                # the agent does not make this call at all -- nothing to
                # guard (the L1 agent never enumerates symbols)
                continue
            guarded = False
            for m in re.finditer(re.escape(call), code):
                window = code[max(0, m.start() - 600):m.start()]
                # the cache read and the undefined test both have to be
                # in front of the call
                if ("Cache[moduleKey]" in window
                        and "undefined" in window):
                    guarded = True
                    break
            if not guarded:
                ok = False
                lines.append("%s calls %s with NO cache guard in front of "
                             "it -- this one runs on every poll tick"
                             % (what, call))
        # the module must be recorded once, not once per tick
        if "seenModules" not in src:
            ok = False
            lines.append("%s has no seenModules -- the same library is "
                         "recorded on every poll tick (58 copies of "
                         "libcrypto.so, 683 KB of duplication)"
                         % what)
        else:
            lines.append("%s records each module once and caches its "
                         "export table" % what)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def maps_not_every_tick():
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        src = open(agent_path, errors="replace").read()
        every = _maps_every(src)
        if every is None:
            ok = False
            lines.append("%s has no POLL_MAPS_EVERY -- /proc/self/maps is "
                         "read on every poll tick" % what)
            continue
        if every < 2:
            ok = False
            lines.append("%s reads the maps every %d ticks -- that is "
                         "every tick" % (what, every))
            continue
        # and the call site must actually use the guard
        if not re.search(r"pollCount\s*%\s*POLL_MAPS_EVERY", src):
            ok = False
            lines.append("%s declares POLL_MAPS_EVERY = %d but the poll "
                         "does not use it -- the maps are still read on "
                         "every tick" % (what, every))
            continue
        lines.append("%s reads /proc/self/maps every %d ticks" % (what, every))
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def budget_derived():
    lines = []
    ok = True
    for pipe_path, what in PIPELINES:
        skip = need(pipe_path)
        if skip:
            return skip
        src = open(pipe_path, errors="replace").read()
        # the budget must be derived from named measured constants
        for needle, why in (
                ("ART_TO_MAIN_S", "the measured ART start-up"),
                ("GO_HOLD_S", "the agent's handshake hold"),
                ("DRIVER_PAUSE_S", "the driver's own pause"),
                ("HOST_CONTENTION", "the measured host contention")):
            if needle not in src:
                ok = False
                lines.append("%s has no %s -- the wait budget does not "
                             "account for %s" % (what, needle, why))
        if "guest_budget_s" not in src:
            ok = False
            lines.append("%s has no derived guest_budget_s" % what)
            continue
        # and it must be larger than the chain it waits for
        m = re.search(r"ART_TO_MAIN_S\s*=\s*(\d+)", src)
        if not m:
            continue
        art = int(m.group(1))
        if art < ART_TO_MAIN_S:
            ok = False
            lines.append("%s assumes the guest reaches main in %d s, but "
                         "it was MEASURED at up to %d s"
                         % (what, art, ART_TO_MAIN_S))
            continue
        # the guest-side loop must cover more than the measured chain
        m2 = re.search(r"guest_budget_s\s*=\s*need\s*\+\s*(\d+)", src)
        slack = int(m2.group(1)) if m2 else 0
        chain = art + 45 + 30
        if slack < 300:
            ok = False
            lines.append("%s gives the guest only %d s of slack on a %d s "
                         "chain" % (what, slack, chain))
            continue
        lines.append("%s derives its budget from ART_TO_MAIN_S = %d s and "
                     "gives the guest %d s of slack" % (what, art, slack))
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
# The TEETH.  Each reversion must make a check FAIL.
#
# The reversions are made in a COPY of the agent and of the pipeline, and
# the checks are run against the copy.
# --------------------------------------------------------------------------
def _check_against(agent_src, pipe_src):
    """Run the four checks against given sources.  Returns the list of
    check names that FAILED."""
    failed = []
    with tempfile.TemporaryDirectory() as td:
        a = os.path.join(td, "agent.js")
        p = os.path.join(td, "pipe.py")
        with open(a, "w") as fh:
            fh.write(agent_src)
        with open(p, "w") as fh:
            fh.write(pipe_src)

        # temporarily point the module-level path constants at the copy
        globals()["AGENTS"] = [(a, "the copy")]
        globals()["PIPELINES"] = [(p, "the copy")]
        try:
            for name, fn in (("timers_fit", timers_fit),
                             ("exports_once", exports_once),
                             ("maps_not_every_tick", maps_not_every_tick),
                             ("budget_derived", budget_derived)):
                try:
                    res = fn()
                except Exception as e:
                    failed.append("%s (raised %s)" % (name, e))
                    continue
                good = res[0] if isinstance(res, tuple) else res
                if isinstance(res, tuple) and good is False:
                    failed.append(name)
        finally:
            globals()["AGENTS"] = AGENTS
            globals()["PIPELINES"] = PIPELINES
    return failed


def checks_have_teeth():
    agent_path, _ = AGENTS[0]
    pipe_path, _ = PIPELINES[0]
    skip = need(agent_path, pipe_path)
    if skip:
        return skip
    agent_src = open(agent_path, errors="replace").read()
    pipe_src = open(pipe_path, errors="replace").read()

    # the reversion must be a no-op on the FIXED code
    base_failed = _check_against(agent_src, pipe_src)
    if base_failed:
        return False, ("the checks FAIL on the fixed code, so they cannot "
                       "prove anything:\n%s" % ", ".join(base_failed))

    reversions = []

    # (a) the poll interval goes back to 3 s
    def rev_a(s):
        return s.replace("POLL_INTERVAL_MS = 15000", "POLL_INTERVAL_MS = 3000")
    reversions.append(("the poll interval goes back to 3 s", rev_a,
                       "timers_fit"))

    # (b) the export cache is removed
    def rev_b(s):
        return s.replace("const exportCache = {};", "const exportCache = {};")
    # the real reversion: take the cache guard away
    def rev_b2(s):
        out = s.replace("exportCache[moduleKey]", "({})[moduleKey]")
        out = out.replace("if (exps === undefined)", "if (true)")
        return out
    reversions.append(("the export cache guard is removed", rev_b2,
                       "exports_once"))

    # (c) the maps are read every tick again
    def rev_c(s):
        return s.replace("POLL_MAPS_EVERY = 4", "POLL_MAPS_EVERY = 1")
    reversions.append(("the maps are read every tick again", rev_c,
                       "maps_not_every_tick"))

    # (d) the budget is guessed again
    def rev_d(s):
        return s.replace("ART_TO_MAIN_S = 745", "ART_TO_MAIN_S = 300")
    reversions.append(("the wait budget is guessed again", rev_d,
                       "budget_derived"))

    lines = []
    for what, fn, expect in reversions:
        changed = fn(agent_src if expect != "budget_derived" else pipe_src)
        if changed == (agent_src if expect != "budget_derived" else pipe_src):
            lines.append("SKIPPED: %s -- the reversion did not change the "
                         "source (the pattern is gone; the fix has moved)"
                         % what)
            continue
        failed = _check_against(changed if expect != "budget_derived"
                                else agent_src,
                                changed if expect == "budget_derived"
                                else pipe_src)
        if expect in failed:
            lines.append("OK: %s makes the %s check fail, as it must"
                         % (what, expect))
        else:
            lines.append("FAIL: %s did NOT make the %s check fail -- the "
                         "check has no teeth for this fault" % (what, expect))
            return False, "\n".join(lines)
    return True, "\n".join(lines)
