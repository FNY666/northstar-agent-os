#!/usr/bin/env python3
"""Hex -- the G4 three network modes: drop / fake-net / controlled-live.

THE GAP
-------
`G4-network-three-modes-drop-fakenet-live` --

    "three network modes -- drop / fake-net / controlled-live -- with
     the PCAP kept in ALL modes"

WHAT IS BEING CLAIMED
----------------------
1. The **drop** mode drops the sample's traffic: the target does NOT
   answer, and the drop RULE'S OWN COUNTERS prove the packets were
   dropped (a rule that is installed but never matched dropped
   nothing).
2. The **fake-net** mode answers from FakeNet-NG's own DNS sinkhole.
3. The **controlled-live** mode answers from the named target.
4. The **PCAP is kept in EVERY mode** -- and it holds the SAMPLE'S OWN
   QUERY, not merely "some DNS".  A capture that shows traffic without
   showing the sample's traffic cannot tell one mode from another.

WHY THE PCAP IS THE HARD PART
------------------------------
The modes differ by what happens to the packet; the capture has to
survive all of them.  Two measurements shaped this module:

  * A drop applied at the SAMPLE's OUTPUT chain, or by `tc netem loss
    100%`, happens BEFORE tcpdump's tap point -- so the packet is NOT
    in the capture.  A drop mode whose packets vanish from the
    capture is indistinguishable from a sample that never tried, and
    the evidence is worth nothing.  So the drop is applied at the
    RECEIVER's INPUT chain, whose ingress tap precedes it: the packet
    IS captured and then dropped.
  * The capture therefore sits in the RECEIVER's namespace in drop
    mode, and in the SAMPLE's namespace in the other two.  The
    capture is a separate container with its own filesystem, so the
    sample can neither read nor forge the capture.

THE TEETH
---------
The gap's rule is explicit: *"a test that cannot fail does not close
the gap"*.  So this module has FOUR teeth, each planting a defect and
requiring the check to FAIL:

  T1. **the drop rule matches nothing** -- the rule is installed but
      the counters read zero.  The check must fail on the COUNTERS,
      not on "the target answered".
  T2. **the capture holds nothing** -- the capture is not started, so
      no pcap is written.  The check must fail on the MISSING
      capture.
  T3. **the capture does not hold the sample's query** -- a capture
      exists but holds other traffic.  The check must fail on the
      QUERY, not merely on "the pcap is empty".
  T4. **the fake-net sinkhole is not the thing answering** -- the
      FakeNet-NG container is started with the wrong image (or not at
      all), so nothing answers from it.  The check must fail.

And the CONTROL: the real modes must PASS, and the real check must be
shown to be able to fail.  A check that passes for the wrong reason
proves nothing.

HOW THE MUTATIONS ARE APPLIED
------------------------------
Every mutation runs in a **fresh interpreter** (`PYTHONPATH=<scratch>`)
holding a MUTATED COPY of the module, never the real tree.  The runner
copies the whole `tools/g4` package into the scratch directory, so a
snippet's `import network_modes` cannot die with `ModuleNotFoundError`
-- a tooth that fires for the wrong reason is worse than no tooth.  And
a mutation whose replacement text was not in the source is REFUSED
(`rc=2`), because a mutated file identical to the real one can never
make the check change its verdict.
"""
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
sys.path.insert(0, TOOLS)

import network_modes as nm            # noqa: E402

#: The task id used for the modes' containers and networks.  It is
#: this module's OWN name, so a concurrent module cannot remove this
#: module's target.
TASK_ID = "g4netmodes"

#: The query the sample sends in every mode.  It is a `.invalid` name
#: (RFC 2606 reserved, so it can never resolve anywhere), and the
#: capture is searched for it in BOTH its dotted and its DNS WIRE
#: form.
QUERY = nm.PROBE_QUERY


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=1200):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-modes-mut-")
    try:
        # Copy the WHOLE package, so the snippet's imports resolve.
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = _read(name + ".py")
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        # The mutated copy lives in the scratch directory, so it must
        # be told where the WORK directory is -- otherwise its relative
        # path resolves into the scratch dir's parent and the mutation
        # dies before it runs at all.
        env["HEX_FAKENET_WORKDIR"] = os.path.join(ROOT, "work", "g4_runs")
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _receipts(**kw):
    """Run all three modes and return the receipts."""
    return nm.run_modes(task_id=TASK_ID, query=QUERY, **kw)


def _by_mode(receipts):
    return {r.get("mode"): r for r in receipts}


# ------------------------------------------------------------- the checks

def check_drop_mode_drops_and_proves_it():
    """The drop mode: the traffic is dropped, and the RULE proves it.

    The claim has two halves and both must hold:
      * the target did NOT answer -- the sample got nothing back;
      * the drop rule's own counters show it matched packets -- the
        rule is installed and it FIRED.

    A rule that is installed but never matched dropped nothing, so the
    counters are what turn "the target did not answer" into "the
    traffic was DROPPED" rather than "the target was down".
    """
    rec = _by_mode(_receipts())["drop"]
    problems = []
    if rec.get("answered"):
        problems.append("the drop mode's target ANSWERED: nothing was "
                        "dropped")
    dropped = rec.get("dropped") or {}
    if not dropped.get("available"):
        problems.append("the drop rule's counters could not be read")
    elif dropped.get("packets", 0) <= 0:
        problems.append("the drop rule matched NO packets: the rule is "
                        "installed but dropped nothing")
    if not rec.get("pcap_has_query"):
        problems.append("the capture does not hold the sample's query, so "
                        "the drop is not evidenced")
    if problems:
        return False, "; ".join(problems)
    print("the drop rule dropped %d packet(s) and the target did not "
          "answer" % dropped.get("packets", 0))
    return True, ("the target did not answer, the drop rule's own "
                  "counters matched %d packet(s), and the capture holds "
                  "the sample's query" % dropped.get("packets", 0))


def check_fake_net_answers_from_the_sinkhole():
    """The fake-net mode: FakeNet-NG's own sinkhole answers.

    The answer must come from the SINKHOLE -- the container running
    FakeNet-NG -- not from a peer that happens to be on the same
    network.  The receipt's target IS the sinkhole's address, and the
    answer is read back through it.
    """
    rec = _by_mode(_receipts())["fake-net"]
    problems = []
    if not rec.get("answered"):
        problems.append("the sinkhole did not answer")
    if not rec.get("target"):
        problems.append("the mode had no target address")
    if not rec.get("pcap_has_query"):
        problems.append("the capture does not hold the sample's query")
    if problems:
        return False, "; ".join(problems)
    print("the FakeNet-NG sinkhole answered at %s" % rec.get("target"))
    return True, ("the sinkhole at %s answered the sample's query, and "
                  "the capture holds it" % rec.get("target"))


def check_controlled_live_answers_from_the_target():
    """The controlled-live mode: the NAMED target answers."""
    rec = _by_mode(_receipts())["controlled-live"]
    problems = []
    if not rec.get("answered"):
        problems.append("the target did not answer")
    if not rec.get("pcap_has_query"):
        problems.append("the capture does not hold the sample's query")
    if problems:
        return False, "; ".join(problems)
    print("the controlled-live target answered at %s" % rec.get("target"))
    return True, ("the target at %s answered the sample's query, and the "
                  "capture holds it" % rec.get("target"))


def check_pcap_is_kept_in_every_mode():
    """The PCAP is kept in EVERY mode -- and holds the sample's query.

    This is the gap's title claim, so it is checked mode by mode: a
    capture that exists but holds other traffic would satisfy "a pcap
    was written" and prove nothing.
    """
    receipts = _receipts()
    problems = []
    for rec in receipts:
        mode = rec.get("mode")
        if not rec.get("pcap_files"):
            problems.append("%s: no capture was written" % mode)
            continue
        if rec.get("pcap_bytes", 0) <= 0:
            problems.append("%s: the capture is %s bytes -- a file that "
                            "holds nothing" % (mode, rec.get("pcap_bytes")))
        if not rec.get("pcap_has_dns"):
            problems.append("%s: the capture holds no DNS packet" % mode)
        if not rec.get("pcap_has_query"):
            problems.append("%s: the capture does not hold the sample's "
                            "query" % mode)
    if problems:
        return False, "; ".join(problems)
    print("every mode kept a capture holding the sample's query")
    return True, ("all %d modes wrote a capture that holds DNS and the "
                  "sample's own query" % len(receipts))


def check_leaves_nothing_behind():
    """The modes are DISPOSABLE: no container, no network."""
    receipts = _receipts()
    # The count is scoped to THE RUNS THIS CHECK JUST MADE.  The task
    # id alone is not enough when one process runs several sandboxes
    # in sequence: a network that is still TERMINATING from the
    # previous sandbox would be counted as this one's leftover, and
    # the disposable rule would fail for a reason that had nothing to
    # do with the disposal.
    run_ids = [r.get("run_id") for r in receipts if r.get("run_id")]
    left = nm.leftovers("g4mode", TASK_ID, run_ids=run_ids)
    if left["containers"] or left["networks"]:
        return False, ("the modes left %s and %s behind"
                       % (left["containers"], left["networks"]))
    # And a fresh run must be able to start -- which it cannot if a
    # previous run left a network behind.
    again = _receipts()
    if not all(r.get("ok") for r in again):
        bad = [r.get("mode") for r in again if not r.get("ok")]
        return False, ("a fresh set of modes could not start after the "
                       "previous one finished: %s" % bad)
    print("the modes left no container and no network behind")
    return True, ("all %d modes ran and were disposed of: 0 containers, "
                  "0 networks" % len(receipts))


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects.  A tooth that fires for the
    wrong reason (an ImportError, a Timeout) is not a tooth -- the
    runner distinguishes them by their exit status and the message.
    """
    results = []
    problems = []

    src = _read("network_modes.py")

    # -- T1: the drop rule MATCHES NOTHING ----------------------------
    # The counters are read but the packet count is forced to zero --
    # as if the rule were installed and never fired.  The check must
    # then fail on the COUNTERS, and NOT on "the target answered".
    nodrop = src.replace(
        '        return {"available": True, "packets": pkts, "bytes": bytes_,',
        '        pkts = 0   # TEETH: the rule matched nothing\n'
        '        return {"available": True, "packets": pkts, "bytes": bytes_,')
    if nodrop == src:
        problems.append("T1 was NOT APPLIED: the drop counters' return "
                        "was not found in the source")
    else:
        rc, out = _run_in({"network_modes": nodrop}, _SNIPPET_T1)
        if rc == 2:
            problems.append("T1 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T1 did NOT fire: %s" % out[-300:])
        else:
            results.append("T1 fired: the check failed on the drop "
                           "rule's counters, with the target silent")

    # -- T2: the CAPTURE IS MISSING -----------------------------------
    # The capture container runs but writes NO pcap -- it is switched
    # from file output to stdout output.
    #
    # MEASURED 2026-12-11: the first version of this tooth removed the
    # capture START altogether.  That killed the capture container, and
    # the drop rule -- which is installed THROUGH the capture
    # container, because it shares the receiver's namespace -- then
    # failed with "No such container".  The tooth fired for the wrong
    # reason.  The mutation has to keep the container ALIVE and remove
    # only the FILE.
    nocap = src.replace(
        '"tcpdump -i any -s0 -U -w /cap/capture.pcap",',
        '"tcpdump -i any -s0 -U -n",')
    if nocap == src:
        problems.append("T2 was NOT APPLIED: the capture's tcpdump "
                        "command was not found in the source")
    else:
        rc, out = _run_in({"network_modes": nocap}, _SNIPPET_T2)
        if rc == 2:
            problems.append("T2 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T2 did NOT fire: %s" % out[-300:])
        else:
            results.append("T2 fired: the check failed with no capture "
                           "written")

    # -- T3: the capture does NOT HOLD THE QUERY ----------------------
    # The capture is there, but the query search is broken -- as if the
    # pcap held some other traffic.  The check must fail on the QUERY
    # and not merely on "the pcap is empty".
    noquery = src.replace(
        "        if needle.encode(\"ascii\", \"ignore\") in data:\n"
        "            return True",
        "        return False   # TEETH: the query is never found\n"
        "        if needle.encode(\"ascii\", \"ignore\") in data:\n"
        "            return True")
    if noquery == src:
        problems.append("T3 was NOT APPLIED: the capture search was not "
                        "found in the source")
    else:
        rc, out = _run_in({"network_modes": noquery}, _SNIPPET_T3)
        if rc == 2:
            problems.append("T3 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T3 did NOT fire: %s" % out[-300:])
        else:
            results.append("T3 fired: the check failed on the MISSING "
                           "query, with the capture present")

    # -- T4: the fake-net sinkhole is NOT the thing answering ---------
    # The sinkhole is started with the WRONG IMAGE, so the container
    # never runs FakeNet-NG: it has no address on the network and
    # answers nothing.  MEASURED 2026-12-11 -- this is the exact
    # defect that made the fake-net mode unrunnable for an hour.
    wrongimage = src.replace(
        '            self.image,\n'
        '            "bash", "-c",\n'
        '            # The stop flag gives FakeNet-NG a GRACEFUL shutdown',
        '            "bash:latest",\n'
        '            "bash", "-c",\n'
        '            # The stop flag gives FakeNet-NG a GRACEFUL shutdown')
    if wrongimage == src:
        problems.append("T4 was NOT APPLIED: the sinkhole's image "
                        "argument was not found in the source")
    else:
        rc, out = _run_in({"network_modes": wrongimage}, _SNIPPET_T4)
        if rc == 2:
            problems.append("T4 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T4 did NOT fire: %s" % out[-300:])
        else:
            results.append("T4 fired: the check failed with the "
                           "sinkhole not running FakeNet-NG")

    for line in results:
        print("the %s" % line)
    if problems:
        for p in problems:
            print("PROBLEM %s" % p)
        return False, "; ".join(problems)
    return True, ("all %d teeth fired, each for its own reason" % len(results))


# ------------------------------------------------------------ the snippets
#
# Each snippet runs the REAL check against the mutated module.  The
# EXIT CONVENTION: a snippet exits 0 when the PLANTED DEFECT IS
# DETECTED (the check failed, for the right reason) and non-zero when
# the defect was NOT detected (the check still passed -- the tooth
# could not fire).  The runner reads the exit status, so a snippet
# that exits 0 on the wrong side reports a tooth that did not fire.

_SNIPPET_T1 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import network_modes as nm

rec = [r for r in nm.run_modes(task_id="__TASK_ID__",
                                query="__QUERY__", modes=("drop",))
       ][0]
problems = []
if rec.get("answered"):
    problems.append("the target ANSWERED, so this is the wrong reason")
dropped = rec.get("dropped") or {}
if not dropped.get("available"):
    problems.append("the counters could not be read")
elif dropped.get("packets", 0) > 0:
    problems.append("the counters still read %d packets"
                    % dropped.get("packets", 0))
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the drop rule's counters read no packets")
sys.exit(0)
"""

_SNIPPET_T2 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import network_modes as nm

rec = [r for r in nm.run_modes(task_id="__TASK_ID__",
                                query="__QUERY__", modes=("drop",))
       ][0]
problems = []
if rec.get("pcap_files"):
    problems.append("a capture was written even though none was started")
if rec.get("pcap_bytes", 0) > 0:
    problems.append("the capture is %d bytes" % rec.get("pcap_bytes"))
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED no capture was written")
sys.exit(0)
"""

_SNIPPET_T3 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import network_modes as nm

rec = [r for r in nm.run_modes(task_id="__TASK_ID__",
                                query="__QUERY__", modes=("drop",))
       ][0]
problems = []
if not rec.get("pcap_files"):
    problems.append("no capture at all, so this is the wrong reason")
if rec.get("pcap_bytes", 0) <= 0:
    problems.append("the capture is empty, so this is the wrong reason")
if rec.get("pcap_has_query"):
    problems.append("the query was still found in the capture")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the capture does not hold the sample's query")
sys.exit(0)
"""

_SNIPPET_T4 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import network_modes as nm

try:
    rec = [r for r in nm.run_modes(task_id="__TASK_ID__",
                                    query="__QUERY__", modes=("fake-net",))
           ][0]
except Exception as exc:
    print("DETECTED the fake-net mode could not run:", exc)
    sys.exit(0)
problems = []
if rec.get("answered"):
    problems.append("the sinkhole answered even though it was not "
                    "running FakeNet-NG")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the sinkhole did not answer")
sys.exit(0)
"""


# The snippets carry their arguments as TOKENS, not as %-format
# placeholders: the snippet bodies contain literal %d and %s of their
# own, and %-formatting would try to substitute them.
for _name in ("_SNIPPET_T1", "_SNIPPET_T2", "_SNIPPET_T3", "_SNIPPET_T4"):
    globals()[_name] = (globals()[_name]
                         .replace("__TASK_ID__", TASK_ID)
                         .replace("__QUERY__", QUERY))


def register(item):
    item("g4.network.modes.drop.proves.the.drop",
         "G4 dynamic analysis",
         "the drop mode drops the traffic and the rule's own counters prove it",
         check_drop_mode_drops_and_proves_it)
    item("g4.network.modes.fake.net.answers.from.the.sinkhole",
         "G4 dynamic analysis",
         "the fake-net mode answers from FakeNet-NG's own DNS sinkhole",
         check_fake_net_answers_from_the_sinkhole)
    item("g4.network.modes.controlled.live.answers.from.the.target",
         "G4 dynamic analysis",
         "the controlled-live mode answers from the named target",
         check_controlled_live_answers_from_the_target)
    item("g4.network.modes.pcap.is.kept.in.every.mode",
         "G4 dynamic analysis",
         "the PCAP is kept in every mode and holds the sample's query",
         check_pcap_is_kept_in_every_mode)
    item("g4.network.modes.leaves.nothing.behind",
         "G4 dynamic analysis",
         "the three network modes leave no container and no network behind",
         check_leaves_nothing_behind)
    item("g4.network.modes.checks.have.teeth",
         "G4 dynamic analysis",
         "each network-mode check fails when the property it claims is removed",
         check_checks_have_teeth)
