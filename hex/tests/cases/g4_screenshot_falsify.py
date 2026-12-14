#!/usr/bin/env python3
"""G4 -- a screenshot must pass a falsification check before it is admissible.

THE FAULT THIS CASE EXISTS FOR
------------------------------
Round 4 (`notes/round4-notepadpp-gates.md`) recorded a retraction:

    "This retracted an earlier round-4 claim that the Notepad++ splash
     screen rendered.  The framebuffer was black from the start."

The cause was the DECODER: the round-4 XWD decoder unpacked pixels
big-endian and hard-coded `0xFF0000 = red`, and applied to a completely
black framebuffer it produced "a plausible-looking photograph of a
chair".  So the platform once accepted a picture of a chair as a
screenshot.

P33 states the rule:

> "A screenshot must pass a falsification check before it is admissible.
>  Minimum: distinct-colour count, non-black pixel count, and the
>  bounding box of non-black pixels."

WHAT THIS CASE PROVES
----------------------
  1. the tool runs and returns a VERDICT for a real capture;
  2. every MEASURED blank capture from the round-4 corpus is REJECTED;
  3. the MEASURED control capture -- an ordinary `xterm` through the
     SAME capture pipeline -- is ADMISSIBLE, so the check does not
     reject everything;
  4. the round-4 defect, reproduced EXACTLY, is REJECTED by the
     cross-check -- and the reproduced defect is MORE colourful than the
     correct decode (1319 colours vs 487), so a colour count alone
     could never have caught it;
  5. a missing file is an error, never a pass.

THE TEETH
---------
A check that only proves the capability is PRESENT proves nothing.  So
this case also REVERTS the capability and requires the check to FAIL on
the reverted copy.  The reverts are the exact things that make the
check work:

  1. the flat-capture rule removed -> a blank capture passes;
  2. the content-box rule removed -> a 9x35 window border passes;
  3. the source cross-check removed -> the round-4 defect passes;
  4. the whole verdict replaced by "always ADMISSIBLE" -> everything
     passes.

Each revert must make the check fail on its own.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, work

TOOL = os.path.join(BASE, "tools", "screenshot_falsify.py")
CORPUS = os.path.join(BASE, "work", "samples", "round4", "notepadpp")
TEETH = os.path.join(BASE, "work", "tools", "g4", "g4_screenshot_falsify_teeth.py")

# the measured blanks: fully black framebuffers (the Wine renderer never
# painted) -- the state the round-4 receipt retracted a claim about
BLANKS = ["npp-arm64-full.xwd", "np-probe-empty-root.xwd",
          "np-fresh-byid.xwd", "npp-wm-root.xwd"]
# the measured border-only captures: 311 lit pixels forming a 9x35 window
# border, so NOT blank but carrying no content either
BORDERS = ["np-cleared-root.xwd", "npp-final-active.xwd"]
# the measured control: an ordinary xterm through the SAME pipeline
CONTROL = "np-control-xterm.xwd"
# a real screen capture with actual content
REAL = "np-fresh-root.xwd"


def register(item):
    item("g4.screenshot.falsification.check",
         "G4 dynamic analysis",
         "a screenshot is measured and given a VERDICT before it is "
         "admissible: every measured blank and border-only capture is "
         "REJECTED, the measured control is ADMISSIBLE, and the round-4 "
         "defect is reproduced and caught",
         falsification_check)
    item("g4.screenshot.falsification.has.teeth",
         "G4 dynamic analysis",
         "reverting the flat-capture rule, the content-box rule, the "
         "source cross-check, or the verdict itself makes the check FAIL "
         "on the reverted copy -- a check that cannot fail proves nothing",
         has_teeth)


# --------------------------------------------------------------------------
def _falsify(*paths):
    rc, out = run([sys.executable, TOOL, "--json"] + list(paths), timeout=600)
    try:
        return rc, json.loads(out)
    except ValueError:
        return rc, None


def falsification_check():
    missing = [n for n in BLANKS + BORDERS + [CONTROL, REAL]
               if not os.path.exists(os.path.join(CORPUS, n))]
    if missing:
        return False, "missing corpus captures: %s" % ", ".join(missing)
    if not os.path.exists(TOOL):
        return False, "missing %s" % TOOL

    lines = []
    ok = True

    # 1. the measured blanks are REJECTED
    rc, receipts = _falsify(*[os.path.join(CORPUS, n) for n in BLANKS])
    if receipts is None:
        return False, "the tool did not produce JSON:\n%s" % receipts
    for name, r in zip(BLANKS, receipts):
        lines.append("blank   %-26s -> %s" % (name, r["verdict"]))
        if r["verdict"] != "REJECTED":
            ok = False
            lines.append("   !! a blank capture was %s, not REJECTED"
                         % r["verdict"])

    # 2. the measured border-only captures are REJECTED too
    rc, receipts = _falsify(*[os.path.join(CORPUS, n) for n in BORDERS])
    if receipts is None:
        return False, "the tool did not produce JSON for the borders"
    for name, r in zip(BORDERS, receipts):
        lit = r["metrics"]["lit_pixels"]
        lines.append("border  %-26s -> %s (%d lit pixels)"
                     % (name, r["verdict"], lit))
        if r["verdict"] != "REJECTED":
            ok = False
            lines.append("   !! a border-only capture was %s, not REJECTED"
                         % r["verdict"])

    # 3. the measured control is ADMISSIBLE -- the check must not reject
    #    everything, or it proves nothing
    rc, receipts = _falsify(os.path.join(CORPUS, CONTROL))
    if receipts is None:
        return False, "the tool did not produce JSON for the control"
    r = receipts[0]
    lines.append("control %-26s -> %s (%.2f%% lit, %d distinct colours)"
                 % (CONTROL, r["verdict"],
                    100 * r["metrics"]["lit_fraction"],
                    r["metrics"]["distinct_colours"]))
    if r["verdict"] != "ADMISSIBLE":
        ok = False
        lines.append("   !! the measured control was %s, not ADMISSIBLE"
                     % r["verdict"])

    # 4. a real screen capture is ADMISSIBLE
    rc, receipts = _falsify(os.path.join(CORPUS, REAL))
    if receipts is None:
        return False, "the tool did not produce JSON for the real capture"
    r = receipts[0]
    lines.append("real    %-26s -> %s (%.2f%% lit, %d distinct colours)"
                 % (REAL, r["verdict"],
                    100 * r["metrics"]["lit_fraction"],
                    r["metrics"]["distinct_colours"]))
    if r["verdict"] != "ADMISSIBLE":
        ok = False
        lines.append("   !! a real screen capture was %s, not ADMISSIBLE"
                     % r["verdict"])

    # 5. the round-4 defect, reproduced EXACTLY, is caught by the
    #    cross-check against the capture's own source
    png = os.path.join(CORPUS, "np-fresh-root.png")
    xwd = os.path.join(CORPUS, "np-fresh-root.xwd")
    if not (os.path.exists(png) and os.path.exists(xwd)):
        return False, "missing the PNG/XWD pair for the cross-check"
    rc, out = run([sys.executable, TOOL, "--cross-check", "--json",
                   png, xwd], timeout=600)
    try:
        receipts = json.loads(out)
    except ValueError:
        return False, "the cross-check did not produce JSON:\n%s" % out[:1500]
    r = receipts[0]
    lines.append("cross-check a real PNG against its XWD -> %s" % r["verdict"])
    if r["verdict"] != "ADMISSIBLE":
        ok = False
        lines.append("   !! a matching PNG/XWD pair was %s" % r["verdict"])

    # and the reproduced round-4 defect must be REJECTED
    rc, out = run([sys.executable, TOOL, "--self-test"], timeout=600)
    lines.append("$ python3 tools/screenshot_falsify.py --self-test")
    lines.extend(out.strip().split("\n"))
    if rc != 0:
        ok = False
        lines.append("   !! the tool's own self-test failed (rc=%d)" % rc)
    else:
        for needle in ("cross-check round-4 buggy decode",
                       "buggy decode is MORE colourful"):
            if needle not in out:
                ok = False
                lines.append("   !! the self-test did not report %r" % needle)

    # 6. a missing file is an error, never a pass
    rc, out = run([sys.executable, TOOL,
                   os.path.join(CORPUS, "does-not-exist.xwd")], timeout=120)
    lines.append("missing capture -> rc=%d (must be non-zero)" % rc)
    if rc == 0:
        ok = False
        lines.append("   !! a missing capture exited 0")

    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def has_teeth():
    if not os.path.exists(TEETH):
        return False, "missing %s" % TEETH
    if not os.path.exists(TOOL):
        return False, "missing %s" % TOOL
    rc, out = run([sys.executable, TEETH], timeout=900)
    lines = ["$ python3 work/tools/g4/g4_screenshot_falsify_teeth.py"]
    lines.extend(out.strip().split("\n"))
    if rc != 0:
        return False, "\n".join(lines)
    # "caught: <reverted capability> let the <defect> through" -- one per
    # reverted capability.  Five reverts are applied: the flat rule, the
    # blank rule, the content-box rule, the source cross-check, and the
    # verdict itself.
    caught = out.count("  caught:")
    if caught < 5:
        return False, ("\n".join(lines) +
                       "\nonly %d of the 5 expected defects were caught"
                       % caught)
    lines.append("all 5 reverted capabilities are caught by the check")
    return True, "\n".join(lines)
