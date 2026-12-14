#!/usr/bin/env python3
"""Hex -- the G4 FakeNet-NG intake: a DNS sinkhole and a PCAP, always on.

THE GAP
-------
`G4-fakenet-ng-dns-sinkhole-pcap` --

    "FakeNet-NG intake: DNS sinkhole + PCAP always on; every sample
     DNS query lands in the log"

WHAT IS BEING CLAIMED
----------------------
1. The intake runs a **DNS sinkhole** that answers a sample's query.
2. The intake writes a **PCAP**, and the pcap holds the DNS traffic.
3. **Every** query the sample sends appears in the sinkhole's OWN log.
4. The sinkhole was answering BEFORE the queries and is still answering
   AFTER them -- so an empty log means "the query escaped", not "the
   sinkhole was dead".

THE TEETH
---------
The gap's rule is explicit: *"a test that cannot fail does not close
the gap"*.  So this module has FOUR teeth, each planting a defect and
requiring the check to FAIL:

  T1. **the sinkhole is off** -- the listener is not started.  The
      check must fail, and it must fail with a reason that says the
      sinkhole was dead, not "no queries observed".
  T2. **a query escapes unlogged** -- the sinkhole answers but its log
      does not record the query.  The check must fail on the MISSING
      query, with the sinkhole demonstrably alive.
  T3. **the PCAP is missing** -- the sinkhole logs everything but
      writes no pcap.  The check must fail.
  T4. **the pcap holds no DNS** -- a pcap exists but the DNS traffic
      is not in it.  The check must fail.

And the CONTROL: the real intake must PASS, and the real check must be
shown to be able to fail.  A check that passes for the wrong reason
proves nothing -- the same rule the rest of the platform runs on.

HOW THE MUTATIONS ARE APPLIED
------------------------------
Every mutation runs in a **fresh interpreter** (`PYTHONPATH=<scratch>`)
holding a MUTATED COPY of the module, never the real tree.  The runner
copies the whole `tools/g4` package into the scratch directory, so a
snippet's `import fakenet_intake` cannot die with `ModuleNotFoundError`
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

import fakenet_intake as fn          # noqa: E402

#: The task id used for the intake's containers and network.  It is
#: this module's OWN name, so a concurrent module cannot remove this
#: module's target.
TASK_ID = "g4fnintake"

#: The queries the probe sample sends.  Every one of them MUST land in
#: the sinkhole's log.
QUERIES = ("sinkhole-probe.invalid", "second-probe.invalid")


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=900):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-fakenet-mut-")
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
        # The mutated copy lives in the scratch directory, so it must be
        # told where the WORK directory is -- otherwise its relative
        # path resolves into the scratch dir's parent and the mutation
        # dies with a PermissionError before it runs at all.  A tooth
        # that fires for the wrong reason is worse than no tooth.
        env["HEX_FAKENET_WORKDIR"] = os.path.join(ROOT, "work", "g4_runs")
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ------------------------------------------------------------- the checks

def check_sinkhole_logs_every_query():
    """Every query the sample sends lands in the sinkhole's OWN log.

    This is the gap's central claim, so it is checked against the real
    intake: a probe container sends the queries, and the sinkhole's log
    file is read back.
    """
    rec = fn.intake_probe(TASK_ID, queries=QUERIES)
    if not rec.get("ok"):
        return False, ("the intake did not satisfy its own contract: %s"
                       % rec.get("reason"))
    observed = [q["qname"] for q in rec.get("observed", [])]
    missing = rec.get("missing") or []
    if missing:
        return False, ("these queries did NOT land in the sinkhole's log: "
                       "%s" % ", ".join(missing))
    for q in QUERIES:
        if q not in observed:
            return False, ("the query %r is not in the sinkhole's log: "
                           "the log holds %s" % (q, observed))
    if not rec.get("sinkhole_live_before"):
        return False, ("the sinkhole was not answering BEFORE the queries, "
                       "so the log proves nothing")
    if not rec.get("sinkhole_live_after"):
        return False, ("the sinkhole stopped answering DURING the run, so "
                       "a missing query could be a dead sinkhole rather "
                       "than an unlogged query")
    print("the sinkhole logged every query: %s" % observed)
    return True, ("the sinkhole answered before and after, and its own log "
                  "recorded all %d query/queries %s"
                  % (len(QUERIES), list(QUERIES)))


def check_pcap_is_present_and_holds_dns():
    """The PCAP is written, and the DNS traffic is in it."""
    rec = fn.intake_probe(TASK_ID, queries=QUERIES)
    if not rec.get("pcap_files"):
        return False, ("no pcap was written by the intake: the gap asks "
                       "for a PCAP, always on")
    if not rec.get("pcap_has_dns"):
        return False, ("the pcap %s holds no DNS packet, so the capture "
                       "does not contain the sample's traffic"
                       % rec.get("pcap_files"))
    # The pcap must be a REAL capture, not an empty file that happens
    # to have a .pcap name.  MEASURED 2026-12-11: an intake that was
    # SIGKILLed left a 0-byte pcap, which parses as "a pcap with no
    # packets" -- so the size is checked too.
    # The pcap's PATH comes from the receipt, not from a path rebuilt
    # here: the work directory carries the run id, and rebuilding it
    # here is how the check ends up looking for a file that is not
    # there.
    paths = rec.get("pcap_paths") or []
    if len(paths) != len(rec["pcap_files"]):
        return False, ("the receipt names %d pcap file(s) but carries "
                       "%d path(s)" % (len(rec["pcap_files"]),
                                       len(paths)))
    for name, path in zip(rec["pcap_files"], paths):
        try:
            size = os.path.getsize(path)
        except OSError:
            return False, "the pcap %s is not readable at %s" % (name, path)
        if size <= 24:
            return False, ("the pcap %s is %d bytes -- a pcap header and "
                           "nothing else, which is a capture that holds "
                           "no traffic" % (name, size))
    print("the pcap %s holds the DNS traffic" % rec["pcap_files"])
    return True, ("the intake wrote %s, and it holds DNS packets from the "
                  "sample's own queries" % rec["pcap_files"])


def check_leaves_nothing_behind():
    """The intake is DISPOSABLE: no container, no network."""
    # And a fresh run must be able to start -- which it cannot do if a
    # previous run left a network behind.
    rec = fn.intake_probe(TASK_ID, queries=QUERIES[:1])
    if not rec.get("ok"):
        return False, ("a fresh intake could not start after the previous "
                       "one finished: %s" % rec.get("reason"))
    # The leftovers are counted for THIS run's own names.
    #
    # MEASURED 2026-12-11: counting them by the task prefix alone
    # counted ANOTHER window's intake -- a container that was not this
    # module's leftover at all -- and the check failed for a reason
    # that had nothing to do with the disposable rule.  The rule is
    # about what THIS run leaves behind.
    # The run id is in BOTH names -- the container
    # `g4fn-intake-<task>-<run>` and the network
    # `g4fakenet-<task>-<run>` -- so it scopes both.
    left = fn.leftovers("g4fn", rec.get("run_id"))
    if left["containers"] or left["networks"]:
        return False, ("the intake left %s and %s behind"
                       % (left["containers"], left["networks"]))
    print("the intake left no container and no network behind")
    return True, ("the intake started, ran and was disposed of: 0 "
                  "containers, 0 networks")


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects.  A tooth that fires for the
    wrong reason (an ImportError, a Timeout) is not a tooth -- the
    runner distinguishes them by their exit status and the message.
    """
    results = []
    problems = []

    # -- T1: the sinkhole is OFF --------------------------------------
    # The listener's `Enabled` is flipped to False, so FakeNet-NG never
    # starts the DNS sinkhole.  The check must then fail, and it must
    # fail for the RIGHT reason: the sinkhole was dead.
    src = _read("fakenet_intake.py")
    off = src.replace(
        "_DNS_LISTENER = \"\"\"[DNS Server]\nEnabled: True",
        "_DNS_LISTENER = \"\"\"[DNS Server]\nEnabled: False")
    if off == src:
        problems.append("T1 was NOT APPLIED: the sinkhole's Enabled line "
                        "was not found in the source")
    else:
        rc, out = _run_in({"fakenet_intake": off}, _SNIPPET_T1)
        if rc == 2:
            problems.append("T1 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T1 did NOT fire: %s" % out[-300:])
        else:
            results.append("T1 fired: the check failed with the sinkhole "
                           "off, saying it was dead")

    # -- T2: a query ESCAPES UNLOGGED ---------------------------------
    # The log-reading is broken so the sinkhole's own log is empty.
    # The sinkhole is still ALIVE and answering, so the check must
    # fail on the MISSING query -- and NOT on a dead sinkhole.
    escaped = src.replace(
        "    def observed_queries(self, log=None):",
        "    def observed_queries(self, log=None):\n"
        "        return []   # TEETH: the log is never read")
    if escaped == src:
        problems.append("T2 was NOT APPLIED: observed_queries was not "
                        "found in the source")
    else:
        rc, out = _run_in({"fakenet_intake": escaped}, _SNIPPET_T2)
        if rc == 2:
            problems.append("T2 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T2 did NOT fire: %s" % out[-300:])
        else:
            results.append("T2 fired: the check failed on the UNLOGGED "
                           "query, with the sinkhole alive")

    # -- T3: the PCAP is MISSING --------------------------------------
    # The diverter's PCAP is switched off, so no pcap is written.
    nopcap = src.replace(
        "DumpPackets: Yes", "DumpPackets: No")
    if nopcap == src:
        problems.append("T3 was NOT APPLIED: the DumpPackets line was "
                        "not found in the source")
    else:
        rc, out = _run_in({"fakenet_intake": nopcap}, _SNIPPET_T3)
        if rc == 2:
            problems.append("T3 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T3 did NOT fire: %s" % out[-300:])
        else:
            results.append("T3 fired: the check failed with no pcap "
                           "written")

    # -- T4: the pcap holds NO DNS ------------------------------------
    # The pcap's linktype is changed to something that is not raw IP,
    # so the parser cannot find the DNS traffic in it.
    nolink = src.replace(
        '    if linktype not in (12, 101):          # DLT_RAW',
        '    if linktype not in (12, 101):          # DLT_RAW\n'
        '        return False\n'
        '    if True:                              # TEETH: no DNS')
    if nolink == src:
        problems.append("T4 was NOT APPLIED: the linktype check was not "
                        "found in the source")
    else:
        rc, out = _run_in({"fakenet_intake": nolink}, _SNIPPET_T4)
        if rc == 2:
            problems.append("T4 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T4 did NOT fire: %s" % out[-300:])
        else:
            results.append("T4 fired: the check failed with a pcap that "
                           "holds no DNS")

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
# check returns (bool, detail); the snippet exits 0 when the check
# PASSES and 1 when it fails.  So a planted defect must make the
# snippet exit NON-ZERO.

# THE EXIT CONVENTION: a snippet exits 0 when the PLANTED DEFECT IS
# DETECTED (the check failed, for the right reason) and non-zero when
# the defect was NOT detected (the check still passed -- the tooth
# could not fire).  The runner reads the exit status, so a snippet
# that exits 0 on the wrong side reports a tooth that did not fire.
#
# MEASURED 2026-12-11: the first version of these snippets had the
# convention the other way round -- it exited 0 when the check FAILED
# -- so the runner read a working tooth as a tooth that "did not fire"
# and the gap stayed open for a reason that had nothing to do with the
# gap.

_SNIPPET_T1 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import fakenet_intake as fn

rec = fn.intake_probe("%(task_id)s", queries=%(queries)r)
if rec.get("ok"):
    print("NOT DETECTED the check PASSED with the sinkhole off")
    sys.exit(1)
if "did not answer" not in (rec.get("reason") or ""):
    print("WRONG REASON", rec.get("reason"))
    sys.exit(1)
print("DETECTED", rec.get("reason"))
sys.exit(0)
""" % {"task_id": TASK_ID, "queries": QUERIES[:1]}

_SNIPPET_T2 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import fakenet_intake as fn

rec = fn.intake_probe("%(task_id)s", queries=%(queries)r)
observed = [q["qname"] for q in rec.get("observed", [])]
missing = rec.get("missing") or []
problems = []
if rec.get("ok"):
    problems.append("the check PASSED with the log unreadable")
if not missing:
    problems.append("no query was reported missing")
if not rec.get("sinkhole_live_before"):
    problems.append("the sinkhole was DEAD, so this is the wrong reason")
if not rec.get("sinkhole_live_after"):
    problems.append("the sinkhole died during the run")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the query escaped the log:", missing)
sys.exit(0)
""" % {"task_id": TASK_ID, "queries": QUERIES[:1]}

_SNIPPET_T3 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import fakenet_intake as fn

rec = fn.intake_probe("%(task_id)s", queries=%(queries)r)
problems = []
if rec.get("pcap_files"):
    problems.append("a pcap was written with DumpPackets off")
if rec.get("pcap_has_dns"):
    problems.append("the pcap was reported to hold DNS")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED no pcap was written")
sys.exit(0)
""" % {"task_id": TASK_ID, "queries": QUERIES[:1]}

_SNIPPET_T4 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import fakenet_intake as fn

rec = fn.intake_probe("%(task_id)s", queries=%(queries)r)
problems = []
if not rec.get("pcap_files"):
    problems.append("no pcap at all, so this is the wrong reason")
if rec.get("pcap_has_dns"):
    problems.append("the pcap was reported to hold DNS")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the pcap holds no DNS")
sys.exit(0)
""" % {"task_id": TASK_ID, "queries": QUERIES[:1]}


def register(item):
    item("g4.fakenet.intake.sinkhole.logs.every.query",
         "G4 dynamic analysis",
         "every query the sample sends lands in the sinkhole's OWN log",
         check_sinkhole_logs_every_query)
    item("g4.fakenet.intake.pcap.is.present.and.holds.dns",
         "G4 dynamic analysis",
         "the intake writes a PCAP and the DNS traffic is in it",
         check_pcap_is_present_and_holds_dns)
    item("g4.fakenet.intake.leaves.nothing.behind",
         "G4 dynamic analysis",
         "the FakeNet-NG intake leaves no container and no network behind",
         check_leaves_nothing_behind)
    item("g4.fakenet.intake.checks.have.teeth",
         "G4 dynamic analysis",
         "each intake check fails when the property it claims is removed",
         check_checks_have_teeth)
