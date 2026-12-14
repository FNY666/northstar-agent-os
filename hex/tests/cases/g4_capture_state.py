#!/usr/bin/env python3
"""G4 -- a capture carries the INSTRUMENT'S OWN STATE.

THE FAULT THIS CASE EXISTS FOR
------------------------------
MEASURED (2026-12-05, guest run 18): the agent installed **38** hooks
and the capture's verdict was:

    "state": "HOOKS-NEVER-FIRED",
    "why": "the hooks are installed but none of them fired: the provider
            reaches the AES through a symbol that is not in TARGETS, or
            through a library this agent does not hook"

while the guest's own driver log said:

    [driver] cipher provider= AndroidOpenSSL
    [driver] app verdict  = true
    [driver] app key hex  = 8d127684cbc37c17616d806cf50473cc

**The application's AES-ECB decryption SUCCEEDED.**  And the capture
said the hooks never fired.

That verdict cannot distinguish two situations that demand **OPPOSITE**
responses:

  (a) the hook never fired  -> the CAPTURE POINT is wrong;
  (b) the hook fired and the READ inside it refused -> the capture point
      is RIGHT and the READ is wrong.

So the instrument asserted (a), and the host spent hours hunting for a
capture point that was already right.

> **THE INSTRUMENT'S OWN STATE IS PART OF THE EVIDENCE.**  A capture
> that cannot explain itself is a trap -- and this trap was not an
> empty capture, it was a capture with a CONFIDENT verdict that was
> wrong.

THE CAPABILITY
--------------
  * `hits` -- how many times each hook fired;
  * `read_refusals[]` -- every refused read, with its reason;
  * a new verdict, `HOOKS-FIRED-READ-FAILED`.

The refusals live in the SHARED memory-read layer
(`work/samples/round4/uncrackable/g4_memread.js`), so BOTH agents get
them -- the layer was DUPLICATED in the two agents in an earlier round,
and the same four bugs were found twice, so the layer was factored out
and tested once.

THE TEETH
---------
A capture-shape check that only looks at the CURRENT source proves
nothing.  So this case also REVERTS the capability and requires the
check to FAIL on the reverted copy:

  1. the hit counter removed -> the capture cannot say whether its
     hooks fired;
  2. the refusals not drained into the capture -> the capture cannot
     say why a read refused;
  3. the `HOOKS-FIRED-READ-FAILED` verdict removed -> a capture that
     fired but read nothing is misreported as "never fired", which is
     the ORIGINAL fault.
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")
LAYER = os.path.join(UNCRACKABLE, "g4_memread.js")
LAYER_TEST = os.path.join(UNCRACKABLE, "test_memread_layer.js")

AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]


def register(item):
    item("g4.memread.layer.refusals",
         "G4 dynamic analysis",
         "the SHARED memory-read layer records every REFUSED read with "
         "its reason -- an unmapped read, a null pointer, a length out of "
         "range -- and the layer's own host test proves it: an unmapped "
         "read is recorded, a null-pointer read is recorded, a successful "
         "read records NOTHING, and taking the refusals clears the list",
         layer_refusals)
    item("g4.agent.capture.carries.the.instrument.state",
         "G4 dynamic analysis",
         "BOTH agents' captures carry the instrument's own state -- the "
         "per-hook hit counts, the drained read refusals, and the "
         "HOOKS-FIRED-READ-FAILED verdict -- so a capture can tell "
         "\"never fired\" from \"fired and refused\", which demand "
         "OPPOSITE responses",
         capture_carries_state)
    item("g4.agent.capture.state.check.has.teeth",
         "G4 dynamic analysis",
         "reverting ANY of the three capabilities -- the hit counter, the "
         "drained refusals, the new verdict -- makes the capture-shape "
         "check FAIL; a check that only passes on the current source "
         "proves nothing",
         state_check_has_teeth)
    item("g4.agent.capture.reports.a.refused.hook",
         "G4 dynamic analysis",
         "a hook that frida REFUSED to install is counted and named in "
         "the verdict, and gets its OWN state (HOOK-REFUSED) -- because a "
         "refused hook and a hook that never fired demand OPPOSITE "
         "responses",
         refused_hook_is_visible)


# --------------------------------------------------------------------------
def layer_refusals():
    skip = need(LAYER, LAYER_TEST)
    if skip:
        return skip
    rc, out = run(["node", LAYER_TEST, LAYER], timeout=300)
    lines = ["$ node test_memread_layer.js g4_memread.js"]
    lines.extend(out.strip().split("\n")[-40:])
    if rc != 0:
        return False, "\n".join(lines)
    if "0 failed" not in out:
        return False, ("the layer test did not report a failure count -- "
                       "it must report how many checks FAILED:\n%s"
                       % out[-2000:])
    # the refusals must be among the checks
    for needle in ("an unmapped read is RECORDED",
                   "a null-pointer read is RECORDED",
                   "a successful read records NO refusal",
                   "taking the refusals CLEARS the list"):
        if needle not in out:
            return False, ("the layer test does not check %r:\n%s"
                           % (needle, out[-2000:]))
    lines.append("the layer records refusals and the test proves it")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def _state_faults(src):
    """(faults) -- the ways the agent's source fails to carry the state.

    The check is SEMANTIC, not a token search.  The first version of it
    looked for the STRINGS `hits: {}` and `read_refusals: []` and
    `HOOKS-FIRED-READ-FAILED`, and the teeth check showed why that is
    not enough: removing the hit counter -- the line that makes the
    count a count instead of a constant -- still left every string in
    place, so the check PASSED on a reverted agent.  A check that
    passes on the broken code proves nothing.

    So the check now asks whether the arithmetic is there.

    MEASURED (2026-12-10): the check was still not strong enough.  It
    asked "is there AT LEAST ONE increment?", and the L1 agent has TWO
    increment sites -- the native hook site (`captured.hits[tag]`) and
    the Java hook site (`captured.hits['javax.crypto.Cipher!doFinal']`).
    Reverting only the first left the second in place, so the check
    still passed on a reverted agent: the capability was HALF-PRESENT
    and the check said nothing was wrong.

    The rule is therefore stronger and per-site: EVERY increment site
    must be an increment.  One site reverted is a defect, and the check
    must see it.
    """
    faults = []
    if 'hits: {}' not in src:
        faults.append("the capture has no `hits` map")
    # the counter must be an INCREMENT, not an assignment
    if not re.search(r'captured\.hits\[[^\]]+\]\s*=\s*'
                     r'\(?\s*captured\.hits\[[^\]]+\]\s*\|\|\s*0\s*\)?\s*\+\s*1',
                     src):
        faults.append("no hook counts its own hits (the counter is not "
                      "an increment)")
    # EVERY increment site must be an increment.  A source where one
    # site was reverted to a plain assignment still has the OTHER site
    # as an increment, so "at least one" is not enough.
    broken = _broken_hit_sites(src)
    if broken:
        faults.append("%d hit-counter site(s) are not increments: %s"
                      % (len(broken), ", ".join(broken)))
    if 'read_refusals: []' not in src:
        faults.append("the capture has no `read_refusals` list")
    if 'takeRefusals' not in src:
        faults.append("the capture never drains the layer's refusals")
    # the refusals must actually be PUSHED into the capture
    if not re.search(r'read_refusals\.push\s*\(', src):
        faults.append("the drained refusals are never pushed into the "
                      "capture")
    if 'HOOKS-FIRED-READ-FAILED' not in src:
        faults.append("there is no HOOKS-FIRED-READ-FAILED verdict")
    if 'hook_hits' not in src:
        faults.append("the verdict does not carry the hit count")
    return faults


# Every `captured.hits[...] = ...` ASSIGNMENT, with the text of the RHS.
_HIT_ASSIGN = re.compile(
    r'captured\.hits\[(?P<key>[^\]]+)\]\s*=\s*'
    r'(?P<rhs>[^;\n]*(?:\n[^;\n]*)?);')


def _hit_sites(src):
    """Every hit-counter assignment in `src`, as (key, rhs) pairs."""
    return [(m.group("key").strip(), " ".join(m.group("rhs").split()))
            for m in _HIT_ASSIGN.finditer(src)]


def _broken_hit_sites(src):
    """The hit-counter sites whose right-hand side is NOT an increment.

    A site is a counter only if it ADDS ONE to the previous value.  Any
    other right-hand side -- a bare `x || 0`, a constant, an
    assignment of something else -- is a broken counter, and the capture
    will report a hit count that does not count hits.
    """
    broken = []
    for key, rhs in _hit_sites(src):
        if re.search(r'\+\s*1\s*$', rhs):
            continue
        broken.append("%r := %r" % (key, rhs[:60]))
    return broken


def capture_carries_state():
    skip = need(*[p for p, _ in AGENTS])
    if skip:
        return skip
    lines = []
    ok = True
    for path, what in AGENTS:
        src = open(path, errors="replace").read()
        faults = _state_faults(src)
        lines.append("$ grep the state of %s" % path)
        if faults:
            ok = False
            lines.append("%s does NOT carry the instrument state:" % what)
            for f in faults:
                lines.append("    - %s" % f)
        else:
            lines.append("%s carries: the hit map, the hit counter, the "
                         "drained refusals, the refusal count in the "
                         "verdict, and the HOOKS-FIRED-READ-FAILED verdict"
                         % what)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def _write_reverted(src, old, new, tag):
    """Write a reverted copy and return its path."""
    d = os.path.join(BASE, "work", "tmp", "g4-state-teeth")
    if not os.path.isdir(d):
        os.makedirs(d)
    p = os.path.join(d, "agent_%s.js" % tag)
    with open(p, "w") as fh:
        fh.write(src)
    return p


def state_check_has_teeth():
    skip = need(*[p for p, _ in AGENTS])
    if skip:
        return skip
    lines = []
    problems = []
    for path, what in AGENTS:
        src = open(path, errors="replace").read()
        # The number of hit-counter sites is MEASURED from the agent, not
        # assumed.  MEASURED (2026-12-10): the reverter used to rewrite
        # only the FIRST site, so reverting "the hit counter" left the
        # other site as a working increment and the check passed on a
        # HALF-BROKEN agent.  The reversion must remove the capability
        # COMPLETELY -- every site -- for the teeth check to mean
        # anything.
        n_sites = len(_hit_sites(src))
        reverts = [
            # ALL the counters, not just the first: the DIVA agent has
            # TWO hook sites, and the L1 agent has TWO as well (the
            # native hook and the Java hook).  Removing one of them
            # leaves the capability half-present -- which is not the
            # same defect as removing it.
            ("the hit counter is removed",
             r"captured\.hits\[([^\]]+)\]\s*=\s*"
             r"\(?\s*captured\.hits\[\1\]\s*\|\|\s*0\s*\)?\s*\+\s*1;",
             r"captured.hits[\1] = captured.hits[\1] || 0;", 0),
            ("the refusals are not drained into the capture",
             r"captured\.read_refusals\.push\(refusals\[i\]\);",
             r"/* the refusals are dropped */", 1),
            ("the HOOKS-FIRED-READ-FAILED verdict is removed",
             "HOOKS-FIRED-READ-FAILED",
             "HOOKS-NEVER-FIRED", 1),
        ]
        for tag, (name, old, new, count) in enumerate(reverts):
            new_src, n = re.subn(old, new, src, count=count)
            if not n:
                problems.append("%s: the reversion %r does not match the "
                                "agent any more -- the check or the agent "
                                "has drifted" % (what, name))
                continue
            if tag == 0 and n != n_sites:
                # every hit-counter site must be reverted, or the
                # reversion is partial and proves nothing
                problems.append("%s: the reversion %r rewrote %d of the %d "
                                "hit-counter sites -- a PARTIAL reversion "
                                "leaves the capability working, so the "
                                "teeth check would pass on a broken agent"
                                % (what, name, n, n_sites))
                continue
            p = _write_reverted(new_src, "", "", "%s_%d" % (what[:1], tag))
            if p is None:
                continue
            reverted = open(p, errors="replace").read()
            faults = _state_faults(reverted)
            if not faults:
                problems.append("%s: the reversion %r STILL PASSES -- the "
                                "capture-shape check does not cover that "
                                "capability" % (what, name))
            else:
                lines.append("the reversion %r is caught by the check (%s): "
                             % (name, faults[0]))
        lines.append("%s has %d hit-counter site(s), all reverted together"
                     % (what, n_sites))
    if problems:
        lines.append("")
        for p in problems:
            lines.append("PROBLEM: %s" % p)
        return False, "\n".join(lines)
    lines.append("every reverted capability is caught by the check")
    return True, "\n".join(lines)


if __name__ == "__main__":
    for fn in (layer_refusals, capture_carries_state, state_check_has_teeth):
        r = fn()
        print("--- %s: %s" % (fn.__name__, r[0]))
        if isinstance(r, tuple) and len(r) > 1:
            print(r[1])


# --------------------------------------------------------------------------
# A REFUSED HOOK MUST BE VISIBLE
# --------------------------------------------------------------------------
# MEASURED (2026-12-10, guest run 26): the capture recorded
#
#     { "kind": "hook-failed",
#       "detail": { "module": "libcrypto.so", "symbol": "EVP_CipherUpdate",
#                   "error": "unable to intercept function at 0xefa28540" } }
#
# and the verdict said NOTHING about it: it reported "hooks_installed: 25"
# and went on to "HOOKS-NEVER-FIRED", which blames the CAPTURE POINT.
#
# But a hook frida REFUSED to install is a DIFFERENT defect from a hook
# that was installed and never fired, and the two demand OPPOSITE
# responses:
#
#   (a) installed and never fired  -> the capture point is wrong;
#   (b) refused to install          -> the capture point may be RIGHT
#                                      and the hook could not be placed.
#
# An instrument that reports (b) as (a) sends the next person hunting
# for a capture point that is already right.  So the verdict must COUNT
# the refused hooks and must name them.
def _hook_failure_problems(src):
    """The problems with the refused-hook visibility in `src`."""
    problems = []
    if "hook-failed" not in src:
        problems.append("the agent never records a hook-failed event")
        return problems
    if "hooks_refused" not in src:
        problems.append("the verdict does not count the refused hooks")
    if "HOOK-REFUSED" not in src:
        problems.append("the verdict has no HOOK-REFUSED state")
    # the HOOK-REFUSED branch must come BEFORE the HOOKS-NEVER-FIRED
    # branch -- otherwise the never-fired verdict still wins.
    #
    # MEASURED (2026-12-10): the first version compared the positions of
    # the two STRINGS, and the agent's own COMMENT mentions
    # "HOOKS-NEVER-FIRED" before the code does -- so a correct agent was
    # reported as wrong.  The check must look at the CODE, not the
    # prose.  So the state names are looked up as ASSIGNMENTS
    # (`v.state = 'HOOK-REFUSED'`), and the prose is stripped first.
    code = _strip_comments(src)
    i_refused = code.find("v.state = 'HOOK-REFUSED'")
    i_never = code.find("v.state = 'HOOKS-NEVER-FIRED'")
    if i_refused < 0:
        problems.append("the verdict has no `v.state = 'HOOK-REFUSED'` "
                        "branch")
    if i_never < 0:
        problems.append("the verdict has no `v.state = "
                        "'HOOKS-NEVER-FIRED'` branch")
    if i_refused >= 0 and i_never >= 0 and i_refused > i_never:
        problems.append("the HOOK-REFUSED verdict comes AFTER the "
                        "HOOKS-NEVER-FIRED verdict, so a refused hook is "
                        "still reported as a capture point that was wrong")
    return problems


def _strip_comments(src):
    """`src` with its comments removed.

    MEASURED (2026-12-10): a check that searches the raw source cannot
    tell a comment from code, and this agent's prose mentions the very
    state names the checks are looking for -- which produced a FALSE
    FAILURE on a correct agent.
    """
    out = []
    in_block = False
    for raw in src.split("\n"):
        line = raw
        i = 0
        kept = []
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end < 0:
                    i = len(line)
                    break
                in_block = False
                i = end + 2
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                in_block = True
                i += 2
                continue
            kept.append(line[i])
            i += 1
        out.append("".join(kept))
    return "\n".join(out)


def refused_hook_is_visible():
    skip = need(*[p for p, _ in AGENTS])
    if skip:
        return skip
    lines = []
    ok = True
    for path, what in AGENTS:
        src = open(path, errors="replace").read()
        problems = _hook_failure_problems(src)
        lines.append("$ check the refused-hook visibility of %s" % path)
        if problems:
            ok = False
            lines.append("%s does NOT make a refused hook visible:" % what)
            for p in problems:
                lines.append("    - %s" % p)
        else:
            lines.append("%s counts the refused hooks, names them, and "
                         "gives them their own verdict" % what)

    # ---- the TEETH ---------------------------------------------------
    # A crafted agent whose verdict ignores the refused hooks must be
    # reported.  Without this, the check is a grep that passes on an
    # agent that says nothing about a refused hook.
    src0 = open(AGENTS[0][0], errors="replace").read()
    crafted = src0.replace("'HOOK-REFUSED'", "'HOOK-REFUSED-DISABLED'")
    crafted = crafted.replace("hooks_refused: hookFailures.length", "")
    problems = _hook_failure_problems(crafted)
    if not problems:
        lines.append("CONTROL FAILED: a crafted agent that ignores the "
                     "refused hooks was NOT reported -- the check cannot "
                     "fail, so it proves nothing")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a crafted agent that ignores the refused "
                 "hooks is reported: %s" % problems[0])
    return ok, "\n".join(lines)
