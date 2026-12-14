"""G4 -- the guest readiness gate must prove the scratch space is WRITABLE.

MEASURED (2026-12-04): the guest's /data partition went READ-ONLY after a
long, heavily contended session.  `adb shell` still answered and
`sys.logbootcomplete` was still `1`, so the readiness probe that the
platform had -- boot flag plus package manager -- said "usable".  But
every `adb push` failed with

    remote secure_mkdirs failed: Read-only file system

and the run died deep inside with a message that looks like a permissions
problem rather than a dead guest.

MEASURED (2026-12-04, later): the probe used `cmd package list packages`,
and this guest has NO `cmd` binary:

    bash: line 1: cmd: command not found

so the package-manager property could never be true and the gate waited
forever on a ready guest -- 1400 s of "boot=True pm=False" before anyone
looked at what the probe actually asked for.

MEASURED (2026-12-04, later still): replacing `cmd` with `pm list
packages` was ALSO wrong, because `pm` blocks in the guest's package
manager until PMS is ready (MakePackageManagerServiceReady: 224051 ms),
so the probe round-trip took 309 s and then timed out.

The rule that fixes both: **a readiness gate must ask for the capability
the next step needs, not for a service that happens to be nearby.**  The
G4 path runs the target's own `classes.dex` through `app_process32` with
`CLASSPATH` and needs no package manager at all, so the gate probes
`app_process32`.

So the gate has three properties, and all three must hold:

  * the framework finished booting (`sys.logbootcomplete`),
  * the runtime the work needs exists (`/system/bin/app_process32`),
  * a WRITE to the scratch space succeeds.

These items guard the gate's implementation.  They do not need a guest:
they check that the gate asks all three questions, that it does not poll
`sys.boot_completed` (which is never set on this AVD, so polling it is a
hang rather than a wait), and that it records the reasoning.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, work

REBOOT = work("reboot_emulator.py")
PIPELINE = work("samples", "round4", "uncrackable", "g4_pipeline.py")


def register(item):
    item("g4.guest.gate.probes.write", "G4 dynamic analysis",
         "the guest readiness gate asks whether the scratch space is "
         "WRITABLE, not just whether the guest answers",
         gate_probes_write)
    item("g4.guest.gate.no.boot.completed.poll", "G4 dynamic analysis",
         "the gate does NOT poll sys.boot_completed (it is never set on "
         "this AVD, so polling it is a hang, not a wait)",
         gate_no_boot_poll)
    item("g4.guest.gate.one.round.trip", "G4 dynamic analysis",
         "the gate asks all its questions in ONE adb round-trip -- each "
         "round-trip costs minutes on this guest",
         gate_one_round_trip)
    item("g4.guest.gate.pm.probe.exists", "G4 dynamic analysis",
         "the readiness probe asks for the capability the work NEEDS "
         "(app_process32), not for a service that happens to be nearby "
         "(the package manager, which blocks for 224 s)",
         gate_pm_probe_exists)


def _read(path):
    if not os.path.exists(path):
        return None
    return open(path).read()


def gate_probes_write():
    src = _read(REBOOT)
    if src is None:
        return False, "missing %s" % REBOOT
    lines = ["checked: %s" % REBOOT]
    problems = []
    # the write probe
    if not re.search(r"touch\s+/data/local/tmp", src):
        problems.append("the gate never writes to the scratch space")
    if "WRITE_OK" not in src:
        problems.append("the gate never checks the result of the write")
    if "writable" not in src:
        problems.append("the gate does not record a writability property")
    # the gate must require all three together -- the exact names have
    # changed twice (cmd -> pm -> app_process32), so the check is on the
    # conjunction, not on the third property's spelling
    if not re.search(r"if boot and \w+ and writable:", src):
        problems.append("the gate does not require boot AND runtime AND "
                        "writable together")
    else:
        m2 = re.search(r"if boot and (\w+) and writable:", src)
        lines.append("the gate requires boot AND %s AND writable"
                     % m2.group(1))
    # the pipeline must have the same check
    psrc = _read(PIPELINE)
    if psrc is None:
        problems.append("missing the G4 pipeline")
    else:
        if "guest_writable" not in psrc:
            problems.append("the G4 pipeline has no writability probe")
        if "Read-only file system" not in psrc:
            problems.append("the G4 pipeline does not recognise the "
                            "read-only-partition failure")
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def gate_no_boot_poll():
    src = _read(REBOOT)
    if src is None:
        return False, "missing %s" % REBOOT
    lines = ["checked: %s" % REBOOT]
    problems = []
    # sys.boot_completed must not be the thing being waited for
    if "getprop sys.boot_completed" in src:
        problems.append("the gate polls sys.boot_completed, which is never "
                        "set on this AVD (encrypted userdata) -- that is a "
                        "HANG, not a wait")
    if "sys.logbootcomplete" not in src:
        problems.append("the gate does not use sys.logbootcomplete, which "
                        "IS set on this AVD")
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def gate_one_round_trip():
    src = _read(REBOOT)
    if src is None:
        return False, "missing %s" % REBOOT
    lines = ["checked: %s" % REBOOT]
    problems = []
    # find the probe string inside wait_for_usable and count the adb calls
    m = re.search(r'def wait_for_usable\(.*?\n(.*?)\n\ndef ', src, re.S)
    if not m:
        problems.append("wait_for_usable was not found")
    else:
        body = m.group(1)
        n_adb = len(re.findall(r"adb\(", body))
        lines.append("adb calls inside wait_for_usable: %d" % n_adb)
        if n_adb != 1:
            problems.append("wait_for_usable issues %d adb round-trips; "
                            "each one costs minutes on this guest, so the "
                            "probe must be ONE round-trip" % n_adb)
        # and the probe must ask for all three properties at once
        for needle in ("sys.logbootcomplete", "app_process32",
                       "/data/local/tmp"):
            if needle not in body:
                problems.append("the probe does not ask for %s" % needle)
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def gate_pm_probe_exists():
    """The readiness probe must ask for what the work NEEDS, in an instant.

    Two measured failures, and the rule they give:

    1. `cmd package list packages` -- this guest has NO `cmd` binary
       (measured: 'cmd: command not found'), so the property was
       permanently false and the gate waited 1400 s on a ready guest.

    2. `pm list packages` -- `pm` blocks in the guest's package manager
       until PMS is ready (MakePackageManagerServiceReady: 224051 ms), so
       the probe round-trip took 309 s and then timed out at 560 s.

    The G4 path runs the target's own `classes.dex` through
    `app_process32` with `CLASSPATH`, which needs no package manager at
    all.  So the gate probes `app_process32`: it exists on every Android
    build, it answers instantly, and it is exactly the capability the next
    step needs.

    The rule: **a readiness gate must ask for the capability the next step
    needs, not for a service that happens to be nearby.**
    """
    src = _read(REBOOT)
    if src is None:
        return False, "missing %s" % REBOOT
    lines = ["checked: %s" % REBOOT]
    problems = []
    m = re.search(r'def wait_for_usable\(.*?\n(.*?)\n\ndef ', src, re.S)
    if not m:
        problems.append("wait_for_usable was not found")
        return False, "\n".join(lines)
    body = m.group(1)
    # strip the docstring's prose: the check must look at the PROBE, not
    # at the comment that explains why the old probes were dropped
    probe = ""
    pm = re.search(r'probe\s*=\s*\((.*?)\)\s*\n', body, re.S)
    if pm:
        probe = pm.group(1)
    else:
        problems.append("the probe string was not found in wait_for_usable")
    lines.append("probe: %s" % " ".join(probe.split())[:160])
    for bad, why in (("cmd package", "this guest has no `cmd` binary"),
                     ("pm list", "`pm` blocks in PMS for 224 s")):
        if re.search(re.escape(bad), probe):
            problems.append("the gate probes %r, but %s" % (bad, why))
    if "app_process32" not in probe:
        problems.append("the gate does not probe app_process32, the "
                        "runtime the G4 path actually uses")
    else:
        lines.append("the gate probes app_process32")
    # the reasoning must be recorded, not just the fix
    if "command not found" not in src:
        problems.append("the gate does not record why `cmd` was dropped -- "
                        "a fix without its reason gets reverted by the "
                        "next person")
    else:
        lines.append("the gate records the measured reason")
    if "224051" not in src and "224 s" not in src:
        problems.append("the gate does not record the measured PMS cost")
    else:
        lines.append("the gate records the measured PMS cost")
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
