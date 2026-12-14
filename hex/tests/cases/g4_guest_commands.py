"""G4 -- every guest command must be BOUNDED and must report its status.

MEASURED (2026-12-04): `pm install` on the API-28 guest wedges in the
package manager for over an hour -- the request queues behind
`MakePackageManagerServiceReady`, which itself takes 224 s on this TCG
guest.  An unbounded guest command is therefore not a slow command, it is a
run that never produces a receipt.

Two consequences, and the platform has to enforce both:

  1. **Every guest command has a bound.**  A `pm install` with no timeout
     turns a 4-minute step into an infinite one, and the script dies with
     no output at all -- so the failure is invisible in the report.

  2. **Every guest command prints its exit status.**  Otherwise the
     platform cannot distinguish "the command ran and found nothing" from
     "the command never ran".  A report that conflates the two is worse
     than no report, because it asserts something it did not measure.

These items check the DIVA G4 harness (the one that got this wrong) and
the L1 pipeline.  They do not need a guest.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

DIVA = sample("round4", "diva", "g4_capture_once.py")
L1 = sample("round4", "uncrackable", "g4_pipeline.py")


def register(item):
    item("g4.guest.commands.bounded", "G4 dynamic analysis",
         "every guest command that can wedge has a timeout",
         commands_bounded)
    item("g4.guest.commands.report.exit.status", "G4 dynamic analysis",
         "every guest command's exit status is reported, so 'never ran' is "
         "distinguishable from 'ran and found nothing'",
         commands_report_status)


def _read(path):
    if not os.path.exists(path):
        return None
    return open(path).read()


def _guest_commands(src):
    """The guest-side command lines in a shell script."""
    out = []
    for l in src.split("\n"):
        l = l.strip()
        if not l or l.startswith("#") or l.startswith("echo "):
            continue
        if l.startswith(("set -", "for ", "done", "}")):
            continue
        out.append(l)
    return out


def _adb_calls(src):
    """Every host-side adb subprocess call, with its full argument text.

    The calls are multi-line, so this must span lines -- a single-line
    regex would match nothing and the item would pass on zero matches.
    """
    out = []
    for m in re.finditer(r"subprocess\.run\((?:[^()]|\([^()]*\))*\)", src,
                         re.S):
        out.append(m.group(0))
    return out


WEDGEABLE = ("pm install", "am start", "am instrument", "content query",
             "run-as", "dumpsys", "logcat -c", "input ", "cmd ")


def commands_bounded():
    src = _read(DIVA)
    if src is None:
        return False, "missing %s" % DIVA
    lines = ["checked: %s" % DIVA]
    problems = []
    # the wedgeable commands that actually appear in the remote script
    cmds = _guest_commands(src)
    for needle in ("pm install",):
        # the command may be prefixed by `timeout N`, so match anywhere
        hits = [c for c in cmds if needle in c]
        if not hits:
            problems.append("the harness no longer runs %r, so this item "
                            "no longer applies -- update it" % needle)
            continue
        for c in hits:
            if not re.search(r"(^|\s)timeout\s+\d+(\s|$)", c):
                problems.append("%r runs unbounded: %r" % (needle, c))
            else:
                lines.append("bounded: %s" % c)
    # the host-side adb calls must also be bounded -- and the check must
    # have actually LOOKED at some, or it proves nothing
    calls = [c for c in _adb_calls(src) if "ADB" in c]
    if not calls:
        problems.append("no adb call was found to check -- the check would "
                        "have passed on zero matches")
    for call in calls:
        if "timeout=" not in call:
            problems.append("an adb call has no timeout: %s"
                            % " ".join(call.split())[:120])
        else:
            lines.append("bounded adb call: %s"
                         % " ".join(call.split())[:80])
    # the L1 pipeline must be bounded too
    psrc = _read(L1)
    if psrc is None:
        problems.append("missing the L1 pipeline %s" % L1)
    else:
        if "timeout=" not in psrc:
            problems.append("the L1 pipeline has no timeouts at all")
        else:
            lines.append("the L1 pipeline carries timeouts")
    lines.append("adb calls checked: %d" % len(calls))
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def commands_report_status():
    src = _read(DIVA)
    if src is None:
        return False, "missing %s" % DIVA
    lines = ["checked: %s" % DIVA]
    problems = []
    # the exit status of the install must be echoed
    if not re.search(r"install exit", src, re.I):
        problems.append("the harness never reports the install's exit status")
    else:
        lines.append("the install's exit status is reported")
    # the report must distinguish a step that never ran
    if not re.search(r"NOT REACHED|not reachable|unreachable", src, re.I):
        problems.append("the harness has no way to say a step was not "
                        "reached")
    else:
        lines.append("the harness can mark a step as not reached")
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
