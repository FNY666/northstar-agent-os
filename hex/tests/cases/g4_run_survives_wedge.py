"""G4 -- a wedged run must not lose the run.

THE GAP (G4-a-g4-run-must-be-able-to-wedge-without-losing-th):

    "a G4 run must be ABLE TO WEDGE without losing the run: the guest
     call that wedges must not abort the pipeline"

MEASURED (2026-12-04): the guest wedges mid-run.  An `adb shell` that
took 30 s once took 400 s and timed out, and the guest came back a
minute later with no repair at all.  The platform has a liveness
detector for that (`g4_guest_liveness.py`), but the detector does not
help if the thing it detects is FATAL: a pipeline that dies on the first
timeout throws away everything it had already learned.

There are THREE things a pipeline must do to survive a wedge, and this
module checks all three:

  1. **No guest call may be fatal.**  Every one of them catches the
     timeout and reports it.  This includes `adb push` -- which is easy
     to forget, because it feels like a host-side operation.

  2. **A timed-out push must be VERIFIED, not assumed.**  MEASURED: a
     push that timed out may have landed COMPLETELY -- the bytes travel
     over a binary channel and the timeout is on the shell's own wait.
     So the guest is asked for the file's size and the push is repeated
     if the sizes disagree.

  3. **The run must be RESUMABLE.**  This is the part that turns "the
     run was lost" into "the run was interrupted": the artefacts live
     ON THE GUEST, the agent keeps dumping every 5 s for an hour, and
     the host can come back later and read them without re-running
     anything.  Without a resume path, every wedge costs the whole
     run -- and the run costs ~20 minutes on this guest.

These items check the L1 pipeline on the HOST.  They need no guest.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, sample

U = sample("round4", "uncrackable")
PIPELINE = os.path.join(U, "gadget_script_mode.py")


def register(item):
    item("g4.pipeline.no.guest.call.is.fatal", "G4 dynamic analysis",
         "no guest call in the pipeline aborts the run on a timeout "
         "(a wedged guest must not lose the run)",
         no_guest_call_is_fatal)
    item("g4.pipeline.verifies.a.timed.out.push", "G4 dynamic analysis",
         "a push that timed out is VERIFIED on the guest, not assumed to "
         "have landed",
         verifies_a_timed_out_push)
    item("g4.pipeline.is.resumable", "G4 dynamic analysis",
         "the run can be RESUMED: the artefacts live on the guest, so a "
         "wedge interrupts the run instead of destroying it",
         is_resumable)
    item("g4.pipeline.stages.everything.it.runs", "G4 dynamic analysis",
         "the pipeline pushes EVERY artefact the run depends on (a "
         "pipeline with a hidden precondition is not a pipeline)",
         stages_everything_it_runs)


def _src():
    return open(PIPELINE).read() if os.path.exists(PIPELINE) else ""


def _guest_calls(src):
    """The adb invocations that touch the guest.

    Every `subprocess.run` that mentions the ADB binary is a guest call.
    The host-side `node --check` is not one: node runs on the host and
    cannot wedge the guest.
    """
    calls = []
    for m in re.finditer(r"subprocess\.run\((.*?)\)\n", src, re.S):
        body = m.group(1)
        if "ADB" not in body:
            continue
        # a call that is wrapped by a helper is handled by that helper
        calls.append(body)
    return calls


def _guest_calling_functions(src):
    """The functions that make a guest call.

    A function is one that calls `subprocess.run` with the ADB binary.
    The `node --check` call is host-side and cannot wedge the guest, so
    it does not count.
    """
    out = []
    # split the source into top-level function bodies
    parts = re.split(r"\n(?=def )", src)
    for p in parts:
        m = re.match(r"def\s+(\w+)\s*\(", p)
        if not m:
            continue
        name = m.group(1)
        if "subprocess.run" in p and "ADB" in p:
            out.append((name, p))
    return out


def no_guest_call_is_fatal():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _src()
    lines = []
    problems = []

    # 1. the timeout must be caught somewhere, and the catch must not
    #    re-raise.
    if "TimeoutExpired" not in src:
        problems.append("the pipeline never handles a timed-out guest "
                        "call: MEASURED, the guest wedges mid-run and the "
                        "call times out")
    else:
        lines.append("the pipeline handles TimeoutExpired")

    # 2. EVERY function that makes a guest call must handle the timeout.
    #    This is the structural form of "no guest call is fatal": a
    #    function that calls adb without catching TimeoutExpired kills
    #    the run the moment the guest wedges.
    for name, body in _guest_calling_functions(src):
        if "TimeoutExpired" not in body:
            problems.append("the function %s() makes a guest call but does "
                            "not handle TimeoutExpired: a wedged guest "
                            "would abort the run" % name)
        else:
            lines.append("%s() handles TimeoutExpired" % name)

    # 3. the push must not abort the run on a non-zero rc.
    if re.search(r"if\s+push\.returncode\s*!=\s*0:\s*\n\s*return\s+4", src):
        problems.append("a failed push returns 4 and ends the run: a "
                        "push that timed out may have landed completely "
                        "(MEASURED), so the run must continue and verify")
    else:
        lines.append("a failed push does not end the run")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("no guest call aborts the run on a timeout")
    return True, "\n".join(lines)


def verifies_a_timed_out_push():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _src()
    lines = []
    problems = []

    if "sh_push" not in src:
        problems.append("the push does not go through a timeout-tolerant "
                        "helper (sh_push): `adb push` is a guest call and "
                        "can wedge like any other")
    else:
        lines.append("the push goes through sh_push()")

    if "TimeoutExpired" not in src:
        problems.append("sh_push does not catch TimeoutExpired")
    else:
        lines.append("sh_push catches TimeoutExpired")

    # the guest must be asked for the size, and the push repeated if the
    # sizes disagree
    if not re.search(r"wc -c <", src):
        problems.append("the pipeline never asks the guest for the size "
                        "of the pushed file: a timed-out push may have "
                        "landed completely, so the bytes must be verified "
                        "on the guest")
    else:
        lines.append("the guest is asked for the pushed file's size")

    if not re.search(r"!= *want", src):
        problems.append("the size the guest reports is never compared with "
                        "the host's, so a truncated or missing push would "
                        "go unnoticed")
    else:
        lines.append("the guest's size is compared with the host's")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("a timed-out push is verified against the guest")
    return True, "\n".join(lines)


def is_resumable():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _src()
    lines = []
    problems = []

    if "--resume" not in src:
        problems.append("the pipeline has no resume path: without one, a "
                        "wedge costs the WHOLE run -- and the run costs "
                        "~20 minutes on this guest")
    else:
        lines.append("the pipeline has a --resume path")

    if not re.search(r"def resume\s*\(", src):
        problems.append("--resume is a flag but there is no resume() to "
                        "call")
    else:
        lines.append("resume() exists")

    # the resume must READ the artefacts from the guest -- the capture,
    # the agent log, the driver log and the logcat
    m = re.search(r"def resume\s*\(.*?\n(?=\S)", src, re.S)
    body = m.group(0) if m else ""
    if not body:
        problems.append("the resume() body could not be found -- the "
                        "check would have proved nothing")
    else:
        for artefact, what in (("g4_capture.json", "the capture"),
                               ("g4_agent.log", "the agent log"),
                               ("gadget_run.log", "the driver log"),
                               ("logcat", "the guest logcat")):
            if artefact not in body:
                problems.append("resume() does not read %s (%s): a resume "
                                "that reads only part of the evidence is "
                                "the same as no resume" % (artefact, what))
            else:
                lines.append("resume() reads %s" % artefact)

    # and it must not RE-RUN anything: a resumed run that starts the
    # driver a second time leaves two drivers fighting over the capture
    if re.search(r"run_gadget\.sh", body):
        problems.append("resume() starts the driver again (run_gadget.sh): "
                        "two drivers would fight over the capture file, "
                        "and the resume would destroy the run it was "
                        "meant to recover")
    else:
        lines.append("resume() does not start anything")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the run is resumable: a wedge interrupts it, it does "
                 "not destroy it")
    return True, "\n".join(lines)


# ---------------------------------------------------------------------------
def stages_everything_it_runs():
    """The pipeline must push every artefact the run depends on.

    MEASURED (2026-12-04): the pipeline pushed ONLY the agent, and
    relied on `stage_guest.py` having been run by hand before it.  So
    the guest's `run_gadget.sh`, `app.dex` and `drv.dex` were WHATEVER
    an earlier staging had left there -- and the run produced an EMPTY
    driver log, because the driver's dex on the guest was not the one
    the script ran.

    The symptom was indistinguishable from "the driver produced no
    output", and it cost a full round of misdiagnosis.

    A pipeline with a hidden precondition is not a pipeline.  So the
    pipeline must push, and verify on the guest:
      * the application's ORIGINAL classes.dex,
      * the driver dex,
      * the gadget,
      * the guest-side run script,
      * the agent.
    """
    src = open(PIPELINE, errors="replace").read()
    lines = []
    problems = []

    required = {
        "the application classes.dex": "app.dex",
        "the driver dex": "drv.dex",
        "the gadget": "frida-gadget.so",
        "the guest-side run script": "run_gadget.sh",
        "the agent": "g4_agent.js",
    }
    for what, remote in required.items():
        if remote not in src:
            problems.append("the pipeline never pushes %s (%s)"
                            % (what, remote))
        else:
            lines.append("the pipeline pushes %s -> %s" % (what, remote))

    # and every push must be VERIFIED on the guest, not assumed
    if src.count("guest_has_remote") < 2:
        problems.append("the pipeline does not verify its pushes on the "
                        "guest")
    else:
        lines.append("the pushes are verified on the guest")

    # the push must happen BEFORE the run script is invoked
    push_at = src.find("sh_push")
    run_at = src.find("run_gadget.sh")
    if push_at < 0 or run_at < 0 or push_at > run_at:
        problems.append("the run script is invoked before the artefacts "
                        "are pushed")
    else:
        lines.append("the artefacts are pushed before the run")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the pipeline is self-staging: no hidden precondition")
    return True, "\n".join(lines)
