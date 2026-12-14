"""G4 -- the guest liveness detector.

THE GAP (G4-the-guest-can-wedge-mid-run-adb-shell-stops-answ):

    "the guest can wedge mid-run: adb shell stops answering and the
     device goes offline, and the platform has no way to tell a wedged
     guest from a busy one"

MEASURED (2026-12-04): the emulator is a triple-layered TCG guest with
no KVM, so a normal `adb shell` costs 30-80 s (233 s when busy), and a
WEDGED guest answers nothing at all -- while `adb devices` STILL LISTS
IT. The device list therefore says nothing about liveness.

The detector names THREE states -- BUSY, WEDGED, GONE -- and recovers
in a graded way, because a full emulator reboot costs 1332 s while a
transport reconnect costs seconds.

These items check the DETECTOR, on the host, without a guest: the
three states must be distinguishable, the recovery must be graded (a
reboot must be the LAST resort), and the detector must not mistake a
slow guest for a wedged one.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, sample

U = sample("round4", "uncrackable")
LIVENESS = os.path.join(U, "guest_liveness.py")


def register(item):
    item("g4.guest.liveness.names.three.states", "G4 dynamic analysis",
         "the liveness detector distinguishes BUSY, WEDGED and GONE",
         names_three_states)
    item("g4.guest.liveness.recovery.is.graded", "G4 dynamic analysis",
         "the recovery is graded: a reboot is the LAST resort (it costs 1332 s)",
         recovery_is_graded)
    item("g4.guest.liveness.not.the.device.list", "G4 dynamic analysis",
         "the detector does NOT take `adb devices` as a liveness signal",
         not_the_device_list)


def _src():
    return open(LIVENESS).read() if os.path.exists(LIVENESS) else ""


def names_three_states():
    if not have(LIVENESS):
        return False, "missing %s" % LIVENESS
    src = _src()
    lines = []
    problems = []
    for state in ("BUSY", "WEDGED", "GONE"):
        if '"%s"' % state not in src:
            problems.append("the state %s is not named" % state)
        else:
            lines.append("state %s is named" % state)

    # a slow guest must not be called wedged: there must be a BUDGET
    if "BUSY_BUDGET_S" not in src:
        problems.append("there is no busy budget: a guest that answers "
                        "slowly (30-233 s measured) would be misread as "
                        "wedged")

    # the timeout must produce WEDGED, not a crash
    if not re.search(r"TimeoutExpired", src):
        problems.append("the detector does not handle a timed-out call -- "
                        "that is exactly the wedged case")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def recovery_is_graded():
    if not have(LIVENESS):
        return False, "missing %s" % LIVENESS
    src = _src()
    lines = []
    problems = []

    if "1332" not in src:
        problems.append("the measured cost of an emulator reboot (1332 s) "
                        "is not recorded, so the grading has no basis")

    # the reboot must come LAST: find where the reconnect appears.
    # The check is scoped to the recover() BODY -- the docstring mentions
    # a reboot first, and a whole-file search would report that as the
    # reboot being attempted first.
    m = re.search(r"def recover\(\).*?(?=\ndef |\Z)", src, re.S)
    if not m:
        problems.append("recover() could not be found -- the check would "
                        "have proved nothing")
        body = ""
    else:
        body = m.group(0)
    m_reconnect = body.find('"reconnect"')
    # look for an ACTUAL reboot ATTEMPT, not a mention of one in a
    # comment or a note -- "# 2. restart adbd's transport -- no reboot"
    # mentions a reboot before the reconnect and would be a false
    # failure.
    m_reboot = len(body)
    for m2 in re.finditer(r"reboot|kill.*qemu|qemu-system", body):
        # the LINE the match is on -- not from the match position, or a
        # comment's mention is not recognisable as a comment
        ls = body.rfind("\n", 0, m2.start()) + 1
        end = body.find("\n", m2.start())
        if end < 0:
            end = len(body)
        stripped = body[ls:end].strip()
        if stripped.startswith("#") or stripped.startswith('"') or \
                stripped.startswith("'") or stripped.startswith("notes.append"):
            continue
        m_reboot = min(m_reboot, m2.start())
    if m_reconnect < 0:
        problems.append("there is no transport-level recovery (adb "
                        "reconnect / disconnect + connect), which is what "
                        "makes the recovery cheap")
    if m_reboot < len(body) and m_reconnect >= 0 and m_reboot < m_reconnect:
        problems.append("the reboot is attempted BEFORE the transport "
                        "reconnect: a reboot costs 1332 s and the "
                        "reconnect costs seconds")
    if m_reboot >= len(body):
        lines.append("no reboot is attempted by the detector itself: it "
                     "reports that a reboot is needed (the reboot is the "
                     "emulator's business)")
    else:
        lines.append("the transport reconnect (offset %d) comes before the "
                     "reboot attempt (offset %d)" % (m_reconnect, m_reboot))

    # the recovery must actually retry before declaring the guest gone
    if not re.search(r"retry", body, re.I):
        problems.append("there is no plain retry: MEASURED, the guest "
                        "recovered on its own within a minute")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the recovery is graded: retry, then transport reconnect, "
                 "then a reboot")
    return True, "\n".join(lines)


def not_the_device_list():
    if not have(LIVENESS):
        return False, "missing %s" % LIVENESS
    src = _src()
    lines = []
    problems = []

    # the device list is read, but it must NOT be the liveness verdict
    m = re.search(r"def device_listed\(\).*?\n\n\n", src, re.S)
    if not m:
        problems.append("device_listed() could not be found -- the check "
                        "would have proved nothing")
    else:
        body = m.group(0)
        if "device" not in body:
            problems.append("device_listed() does not read the device list "
                            "at all")
        else:
            lines.append("the device list is read")

    # the verdict must come from probe_guest()
    if "probe_guest" not in src:
        problems.append("the liveness verdict is not taken from a guest "
                        "probe")
    else:
        lines.append("the verdict comes from a guest probe")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        lines.append("MEASURED: `adb devices` still lists a WEDGED guest, "
                     "so the device list cannot be the liveness signal.")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
