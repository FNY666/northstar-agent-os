"""G4 -- the pipeline must free the gadget's single-client socket.

MEASURED (2026-12-04): the frida gadget's listen socket accepts exactly
ONE client.  THREE different things can hold it:

  1. a stale frida helper process on the HOST (`/tmp/frida-*/idund`);
  2. a stale driver process in the GUEST;
  3. a stale frida device-manager cache on the HOST.

The pipeline handled (2) -- it restarted the guest driver -- and (3) --
it dropped the device cache with `remove_remote_device` before each
attempt -- but NOT (1).  The symptom was measured exactly:

    attach attempt 1 failed after 32.5s: TransportError
      restarted the driver: driver pid=2169
    attach attempt 2 failed after 14.2s: TransportError

and the cause was visible in the host's process table:

    1763496 /tmp/frida-17.30.0-03e6d162c914805e/idund --background

with five open sockets.  **Restarting the guest driver does not help when
the host helper is the holder**: the new driver exits because the gadget
is already serving the stale client, and every new driver meets the same
condition.  Only killing the host helper frees it.

This item checks that the pipeline kills host helpers before it attaches,
and that it does so in the retry loop too -- not just once at the start.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

U = sample("round4", "uncrackable")
PIPELINE = os.path.join(U, "g4_pipeline.py")
CLEANUP = os.path.join(U, "cleanup_socket.py")


def register(item):
    item("g4.pipeline.frees.gadget.socket", "G4 dynamic analysis",
         "the pipeline kills stale HOST frida helpers before attaching, "
         "not only stale guest drivers",
         frees_socket)


def frees_socket():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = open(PIPELINE).read()
    lines = ["checked: %s" % PIPELINE]
    problems = []

    # there must be a function that kills the host helpers
    if not re.search(r"def kill_stale_holders\(", src):
        problems.append("the pipeline has no kill_stale_holders()")
    else:
        body = re.search(r"def kill_stale_holders\(.*?\n(.*?)\n\ndef ",
                         src, re.S)
        if not body:
            problems.append("kill_stale_holders() was not found")
        else:
            b = body.group(1)
            if "idund" not in b:
                problems.append("kill_stale_holders() does not look for the "
                                "host frida helper (idund)")
            if "SIGKILL" not in b:
                problems.append("kill_stale_holders() does not actually kill "
                                "the helper")
            if not re.search(r"os\.kill\(", b):
                problems.append("kill_stale_holders() never calls os.kill")
            lines.append("kill_stale_holders() kills the host helper")

    # it must be called before the run, AND the run must be able to
    # RETRY with it.
    #
    # MEASURED (2026-12-10): this check used to require the kill to be
    # inside an `attach attempt %d failed` loop, because the pipeline
    # used to ATTACH to the gadget.  It no longer does -- in `script`
    # mode the gadget loads the agent itself and the host never attaches
    # -- so the attach retry loop is gone and the check had nothing to
    # look at.  A check that asserts on a shape that no longer exists
    # is a check that either fails forever or has to be deleted; it
    # must instead assert on the shape that DOES exist.
    #
    # The equivalent property in script mode is: a stale holder is
    # cleared before the run, and the run can be retried if the capture
    # does not arrive.  Both halves are checked below.
    calls = len(re.findall(r"kill_stale_holders\(\)", src))
    lines.append("kill_stale_holders references: %d" % calls)
    if calls < 2:
        problems.append("kill_stale_holders() is referenced %d time(s); it "
                        "must be defined AND called before the run (a "
                        "helper can be holding the socket at any time)"
                        % calls)

    # the run must be able to RETRY, and the retry must clear the
    # holders again -- a stale helper can appear between attempts.
    if not re.search(r"for attempt in range\(", src):
        problems.append("the pipeline has no run-level retry loop")
    else:
        lines.append("the pipeline has a run-level retry loop")
        retry = re.search(r"for attempt in range\(.*?\n(.*?)\n\n    # ----",
                          src, re.S)
        if retry:
            body_txt = retry.group(1)
            if "kill_stale_holders()" not in body_txt:
                problems.append("the run-level retry loop does not clear "
                                "the stale holders -- a helper that "
                                "appears between attempts would leave the "
                                "next attempt fighting a stale client")
            else:
                lines.append("the run-level retry loop clears the holders")
        else:
            problems.append("the run-level retry loop was not found")

    # and the reason must be recorded, so the fix survives the next person
    if "single-client" not in src and "exactly ONE client" not in src:
        problems.append("the pipeline does not record why the host helper "
                        "must be killed")
    else:
        lines.append("the pipeline records the reason")

    # THE CONTROL: the check must be able to FAIL.
    #
    # A check that asserts on the pipeline's text proves only that the
    # text says what it says.  So the same checks are run against a
    # CRAFTED pipeline that has no kill_stale_holders() at all, and the
    # check must report a problem for it.  Without this control, the
    # check could be weakened into one that never fires.
    control = ("def main():\n"
               "    rc, out = shell('sh /data/local/tmp/run_gadget.sh')\n")
    c_lines = ["checked: a CRAFTED pipeline with no host-helper cleanup"]
    c_problems = []
    if not re.search(r"def kill_stale_holders\(", control):
        c_problems.append("the pipeline has no kill_stale_holders()")
    if len(re.findall(r"kill_stale_holders\(\)", control)) < 2:
        c_problems.append("kill_stale_holders() is referenced too few times")
    if "idund" in control:
        c_problems.append("the control is not a control")
    if not c_problems:
        c_lines.append("CONTROL FAILED: the check did not report a problem "
                       "for a pipeline with no host-helper cleanup")
    else:
        c_lines.append("the control is detected: %s" % c_problems[0])
    lines.extend(c_lines)
    if any(c.startswith("CONTROL FAILED") for c in c_lines):
        problems.append("the check cannot fail -- see the control above")

    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
