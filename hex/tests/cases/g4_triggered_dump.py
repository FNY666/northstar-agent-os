"""G4 dynamic analysis -- the BEHAVIOUR-TRIGGERED DUMP.

The gap is `G4-behavior-triggered-dump-on-injection`:

    "Behavior-triggered dump: dump process/module image at injection,
     hollowing, substitution, or in-memory unpacking"

    blocked_by: "needs Frida hook trigger points; depends on G4 dynamic
     capture progress"

WHAT THE GAP IS ACTUALLY ASKING FOR
-----------------------------------
The platform already has a TIMED dump: `tools/g5_dump_rebuild.py`'s
`dump_process()` stops a process (at its exec, or after a settle delay)
and reads its image.  A timed dump is a dump at a moment chosen by the
CLOCK.  A triggered dump is a dump at a moment chosen by the SAMPLE'S
OWN BEHAVIOUR.  The two are not interchangeable, and the difference is
MEASURED here, not asserted.

THE SAMPLE
----------
`work/samples/g4-tdump/unpacker.c` is a real in-memory unpacker:

  1. it allocates an anonymous page,
  2. writes the DECODED payload into it (the payload is XOR-obfuscated
     in the FILE, so it is not on disk in the clear),
  3. `mprotect`s the page EXECUTABLE -- THE TRANSITION,
  4. holds,
  5. and then WIPES the page.

So the decoded payload exists in memory only between steps 2 and 5.  A
timed dump taken at step 1 sees nothing; a timed dump taken at step 5
sees nothing.  ONLY a dump taken AT the transition sees it.

THE MEASUREMENT
---------------
Three dumps of ONE run:

  before     -- the sample was spawned but not resumed: nothing of its
                own has run yet.  The BASELINE.
  triggered  -- taken AT the transition, by the agent, inside the hook.
  final      -- the CONTROL, taken a fixed delay after the triggered
                dump, by the harness, over the RPC channel.

And the assertion is the one the gap asks for: the payload is present
in the TRIGGERED dump, and ABSENT from both the BEFORE dump and the
FINAL dump.  That is what makes the trigger load-bearing: a tool that
dumped on a timer would have shown nothing in either direction.

THE TEETH
---------
Three mutations, each planting the specific defect the matching check
claims to catch, each run in a FRESH INTERPRETER over a MUTATED COPY
of the tool.  A mutation makes the check FAIL.  The same snippet
against the UNMUTATED source must NOT report the defect (the CONTROL
CONVENTION): a snippet that reports on every input is a constant, not a
tooth.

  T1 -- the trigger's PROT_EXEC bit is broken: the tool no longer
        recognises the executable transition, so the triggered dump is
        never taken and the payload is never seen.
  T2 -- the "the payload must be ABSENT from the final dump" half is
        removed: a control that shows the payload still there passes
        the check, and the trigger is no longer shown to be
        load-bearing.
  T3 -- the agent's memory read is replaced with the API that Frida 17
        REMOVED (`Memory.readByteArray`): every range read fails, the
        dumps are empty, and the check must notice -- an EMPTY dump
        that reports no error is a trap, and the tool has to say so.

T3 is the one that measured a real defect on this host: the first
version of the agent used `Memory.readByteArray(ptr, n)`, which no
longer exists in Frida 17.  It threw "TypeError: not a function" for
EVERY range, so the dumps were empty while the receipt reported no
error at all.  The tool now records the read failures.
"""
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
SCRATCH = os.path.join(ROOT, "work")
sys.path.insert(0, TOOLS)

import triggered_dump as td  # noqa: E402

#: The sample's source, and where it is built.
UNPACKER_C = os.path.join(SCRATCH, "samples", "g4-tdump", "unpacker.c")
UNPACKER_BIN = os.path.join(SCRATCH, "samples", "g4-tdump", "unpacker")

#: The decoded payload, as the harness looks for it.  The file holds it
#: XOR-obfuscated, so this byte string is in the FILE nowhere.
MARKER = "90909090ccccccccdeadbeef"

#: How long the sample holds the payload before wiping it, and how long
#: the control dump waits.  MEASURED 2026-12-13: the control's window
#: has to be comfortably inside the sample's lifetime, or the control
#: is taken too early and proves nothing.
HOLD_SECONDS = 8
FINAL_DELAY_MS = 12000


def register(item):
    item("g4.triggered.dump.captures.the.unpacked.payload",
         "G4 dynamic analysis",
         "the behaviour-triggered dump takes the module/process image AT "
         "the sample's own transition, and the DECODED payload is in that "
         "dump and in NEITHER the before dump nor the final control",
         check_captures_payload)
    item("g4.triggered.dump.is.not.a.timed.dump",
         "G4 dynamic analysis",
         "the triggered dump is NOT what a timed dump would have got: the "
         "payload is absent before the transition and absent again after "
         "the sample wipes it",
         check_not_a_timed_dump)
    item("g4.triggered.dump.reports.its.own.blindness",
         "G4 dynamic analysis",
         "the tool reports its OWN blind spots: an empty dump, a missing "
         "control and an unreadable range are stated, not hidden",
         check_reports_blindness)
    item("g4.triggered.dump.checks.have.teeth",
         "G4 dynamic analysis",
         "the triggered dump's checks have TEETH: three mutations, each "
         "in a fresh interpreter over a mutated copy, each caught",
         check_teeth)


# ----------------------------------------------------------------- helpers

def _build_sample():
    """Build the unpacker.  Returns (path, reason-if-not-built)."""
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        return None, "neither gcc nor cc is available"
    if not os.path.isfile(UNPACKER_C):
        return None, "the sample's source is missing: %s" % UNPACKER_C
    outdir = os.path.dirname(UNPACKER_BIN)
    os.makedirs(outdir, exist_ok=True)
    r = subprocess.run([cc, "-O0", "-o", UNPACKER_BIN, UNPACKER_C],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None, "the sample did not build: %s" % (r.stderr or "")[:400]
    return UNPACKER_BIN, None


def _run_dump(sample, outdir, final_delay_ms=FINAL_DELAY_MS,
              hold=HOLD_SECONDS, trigger="exec"):
    return td.trigger_dump(sample, outdir=outdir, trigger=trigger,
                            final_delay_ms=final_delay_ms,
                            marker=MARKER, args=[str(hold)])


def _hits(rec, which):
    d = (rec.get("dumps") or {}).get(which) or {}
    return d.get("marker_hits") or []


def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=420, extra=None):
    """Run a snippet against MUTATED copies of the tool.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-tdump-mut-", dir=SCRATCH)
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            if text == _read(name + ".py"):
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        text = snippet.replace("__SCRATCH_PATH__", scratch)
        for key, val in (extra or {}).items():
            text = text.replace('"__%s__"' % key, '"%s"' % val)
            text = text.replace("__%s__" % key, '"%s"' % val)
        r = subprocess.run([sys.executable, "-c", text],
                           capture_output=True, text=True, timeout=timeout,
                           env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _control(snippet, mods=None):
    """The snippet must NOT detect the defect in the UNMUTATED source."""
    rc, out = _run_in(mods or {}, snippet)
    if rc == 0:
        raise AssertionError(
            "the CONTROL FAILED: the snippet reported the defect on the "
            "UNMUTATED source, so it detects nothing:\n%s" % out[-800:])
    if rc == 2:
        raise AssertionError("the CONTROL could not be run: %s" % out[-400:])
    return out


# ------------------------------------------------------------------ checks

def check_captures_payload():
    """The triggered dump HOLDS the decoded payload."""
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-tdump-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s"
                           % rec.get("error"))
        ev = rec.get("trigger_event")
        if not ev:
            return False, ("the trigger DID NOT FIRE -- the sample's own "
                           "transition was not observed, so nothing was "
                           "dumped at it")
        trig = _hits(rec, "triggered")
        if not trig:
            return False, ("the triggered dump does NOT hold the decoded "
                           "payload (marker %s): the trigger fired, but "
                           "the dump at the trigger missed the bytes"
                           % MARKER)
        # The module image must also be a real image.
        mi = (rec.get("dumps") or {}).get("triggered") or {}
        if not mi.get("module_image_is_elf"):
            return False, ("the triggered dump's MODULE IMAGE is not an "
                           "ELF image, so it is not a dump of the module")
        return True, ("the trigger fired on %s (prot=%s) and the triggered "
                      "dump holds the decoded payload at %s; the module "
                      "image is %d byte(s) of ELF"
                      % (ev.get("api"), ev.get("prot"),
                         trig[0].get("offset"),
                         mi.get("module_image_bytes")))
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def check_not_a_timed_dump():
    """The payload is ABSENT before and AFTER -- so the trigger did it.

    This is the check that makes the gap's claim load-bearing: if the
    payload were visible in the before dump or the final dump, then a
    plain timed dump would have caught it and the trigger would be
    decoration.
    """
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-tdump-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        problems = []
        if _hits(rec, "before"):
            problems.append("the payload was already visible in the BEFORE "
                            "dump, so a timed dump would have caught it")
        if _hits(rec, "final"):
            problems.append("the payload was STILL visible in the FINAL "
                            "control dump, so the trigger captured nothing "
                            "the timer would not have")
        if not _hits(rec, "triggered"):
            problems.append("the payload was not in the triggered dump")
        if problems:
            return False, "; ".join(problems)
        return True, ("the decoded payload is absent from the BEFORE dump "
                      "and absent from the FINAL control dump, and present "
                      "in the TRIGGERED dump -- a timed dump would have "
                      "seen nothing in either direction")
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def check_reports_blindness():
    """The tool states its OWN blind spots.

    An empty dump that reports no error is a trap, so the receipt has
    to carry the read failures, the skipped ranges, and whether the
    control was taken at all.
    """
    problems = []
    src = _read("triggered_dump.py")

    # 1. the receipt carries the read failures
    if "chunk_errors" not in src:
        problems.append("the receipt does not carry the range read "
                        "failures")
    # 2. the receipt carries the ranges that were skipped
    if "\"skipped\"" not in src:
        problems.append("the receipt does not carry the skipped ranges")
    # 3. a missing control is an error, not a quiet hole
    if "the control dump was never taken" not in src:
        problems.append("a control dump that was never taken is not "
                        "reported as an error")
    # 4. the ranges that were skipped are actually reported by the run
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-tdump-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, "the dump did not run: %s" % rec.get("error")
        if "skipped" not in (rec.get("dumps") or {}).get("triggered", {}):
            problems.append("the receipt's dumps carry no 'skipped' key")
        if "chunk_errors" not in rec:
            problems.append("the receipt carries no 'chunk_errors' key")
        if rec.get("chunk_errors") and not rec.get("agent_errors"):
            # a read failure that is not surfaced anywhere else would be
            # hidden, so the agent's own error list must mention it too
            problems.append("a range read failure was not reported by the "
                            "agent")
        if problems:
            return False, "; ".join(problems)
        return True, ("the receipt carries the range read failures, the "
                      "skipped ranges and the control's status")
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


# ------------------------------------------------------------------- teeth



#: The snippet every tooth uses: it takes a triggered dump of the
#: sample and answers "does the TRIGGERED dump hold the decoded
#: payload?".  The teeth mutate the TOOL and the CHECK separately, and
#: each one asks this question of a different mutation.
#
#: The marker is looked for in the RANGE FILES ON DISK, not in the
#: tool's own summary: the summary is the thing under test, so a check
#: that reads it can only confirm that the tool agrees with itself.
#: The snippet the teeth use.  It takes a triggered dump of the sample
#: and answers "does the TRIGGERED dump hold the decoded payload?".
#:
#: THE POLARITY: exit 0 = the DEFECT was detected (the payload is NOT
#: there -- the trigger failed to capture it); exit 1 = no defect (the
#: payload IS there).  A tooth must not report the defect on the
#: UNMUTATED tool, so the CONTROL's exit code is 1.
#:
#: The marker is looked for in the RANGE FILES ON DISK, not in the
#: tool's own summary: the summary is the thing under test, so a check
#: that reads it can only confirm that the tool agrees with itself.
_PROBE = r'''
import os, sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090ccccccccdeadbeef")

rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__, trigger="exec",
                       final_delay_ms=12000, marker="90909090ccccccccdeadbeef",
                       args=["8"])

def raw_holds(which):
    """Does the dump's RAW BYTES hold the marker?"""
    d = (rec.get("dumps") or {}).get(which) or {}
    rdir = d.get("range_dir")
    if not rdir or not os.path.isdir(rdir):
        return False
    for fn in os.listdir(rdir):
        with open(os.path.join(rdir, fn), "rb") as fh:
            if MARKER in fh.read():
                return True
    return False

if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

if not raw_holds("triggered"):
    sys.stderr.write("the triggered dump does NOT hold the decoded "
                     "payload in its raw bytes\n")
    sys.exit(0)
sys.exit(1)
'''


def check_teeth():
    """The teeth.  Each mutation is caught; each control passes.

    A tooth has TWO halves, and both are run here:

      * the CONTROL: the UNMUTATED tool must NOT report the defect --
        a snippet that reports on every input is a constant, not a
        tooth;
      * the MUTATION: the mutated tool MUST report it -- a mutation
        that makes the check fail is the evidence that the check is
        load-bearing.
    """
    fired = []
    sample, why = _build_sample()
    if sample is None:
        return False, why
    src = _read("triggered_dump.py")

    def probe(mods, snippet, extra=None):
        outdir = tempfile.mkdtemp(prefix="g4-tdump-tooth-", dir=SCRATCH)
        try:
            rc, out = _run_in(mods, snippet,
                              extra=dict({"SAMPLE": sample,
                                          "OUTDIR": outdir},
                                         **(extra or {})))
            return rc, out
        finally:
            shutil.rmtree(outdir, ignore_errors=True)

    # --- T1: the trigger's PROT_EXEC test is removed ------------------
    #
    # MEASURED 2026-12-13: the tool fires on an mprotect that makes a
    # page EXECUTABLE.  Drop the PROT_EXEC test and the trigger never
    # fires on the unpacker's transition -- so the triggered dump is
    # never taken, and the payload is never seen.
    #
    # MEASURED 2026-12-13: the FIRST version of this tooth removed the
    # PROT_EXEC test altogether -- and it did not fire, because the
    # sample's FIRST mprotect IS the executable one, so the trigger
    # still fired on it.  A mutation that changes the source without
    # changing the behaviour proves nothing.  The load-bearing bit is
    # the CONSTANT: the sample makes TWO mprotect calls (the executable
    # one, prot=5, and the wipe, prot=3), and only the executable one
    # is the transition.  Break the constant and the trigger never
    # recognises the transition -- so the triggered dump is never taken
    # and the payload is never seen.
    t1_old = "var PROT_EXEC = 4;"
    t1_new = "var PROT_EXEC = 4096;"
    if t1_old not in src:
        return False, "the T1 mutation target is not in the source"
    t1_mod = src.replace(t1_old, t1_new)

    rc, out = probe({}, _PROBE)
    if rc == 2:
        return False, "the T1 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T1 CONTROL FAILED: the probe reported the "
                       "defect on the UNMUTATED tool, so it detects "
                       "nothing:\n%s" % out[-500:])
    rc, out = probe({"triggered_dump": t1_mod}, _PROBE)
    if rc == 2:
        return False, "T1's mutation was NOT applied"
    if rc != 0:
        return False, ("T1 did NOT fire: the mutation was applied and the "
                       "defect went unnoticed:\n%s" % out[-500:])
    fired.append("T1 (the trigger's PROT_EXEC bit)")

    # --- T2: the "absent from the final dump" half is removed ---------
    #
    # The check that makes the trigger load-bearing is the THREE-WAY
    # check in the tool (`trigger_is_load_bearing`): the payload is
    # absent from the BEFORE dump, present in the TRIGGERED dump, and
    # absent from the FINAL control.  Drop the FINAL half and a run
    # whose control still holds the payload is ACCEPTED -- and the
    # trigger is no longer shown to be doing any work.
    #
    # The scenario is REAL, not synthetic: the sample is run with
    # "no-wipe", so it leaves the payload in place.  Its FINAL control
    # dump then really does hold the payload, and the check must
    # REJECT that run.
    t2_old = """    if dump_holds((rec.get("dumps") or {}).get("final"), needle):
        problems.append("the payload was STILL visible in the FINAL "
                        "control dump, so the trigger captured nothing "
                        "the timer would not have")"""
    t2_new = """    if False:
        problems.append("the payload was STILL visible in the FINAL "
                        "control dump, so the trigger captured nothing "
                        "the timer would not have")"""
    if t2_old not in src:
        return False, "the T2 mutation target is not in the source"
    t2_mod = src.replace(t2_old, t2_new)

    # The probe asks the tool's own THREE-WAY check whether the run is
    # load-bearing.  Exit 0 == the check REJECTED the run (which is
    # what must happen for the scenario).
    snippet_t2 = r'''
import os, sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090ccccccccdeadbeef")
rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__, trigger="exec",
                       final_delay_ms=12000, marker="90909090ccccccccdeadbeef",
                       args=["8", "no-wipe"])
ok, problems = td.trigger_is_load_bearing(rec, MARKER)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if not ok else 1)
'''
    # The CONTROL: with the UNMUTATED tool, the scenario (a control dump
    # that still holds the payload) is REJECTED, so the probe exits 0.
    rc, out = probe({}, snippet_t2)
    if rc == 2:
        return False, "the T2 control could not be run: %s" % out[-300:]
    if rc != 0:
        return False, ("the T2 CONTROL FAILED: the unmutated check "
                       "accepted a control dump that still holds the "
                       "payload:\n%s" % out[-500:])
    # The MUTATION: with the FINAL-absence half removed, the same
    # scenario is ACCEPTED -- so the check no longer rejects it, and
    # the trigger is no longer shown to be load-bearing.
    rc, out = probe({"triggered_dump": t2_mod}, snippet_t2)
    if rc == 2:
        return False, "T2's mutation was NOT applied"
    if rc != 1:
        return False, ("T2 did NOT fire: with the absence half removed, "
                       "the check still rejected the scenario, so that "
                       "half was not load-bearing:\n%s" % out[-500:])
    fired.append("T2 (the final-dump absence half)")


    # --- T3: the removed Frida 17 memory-read API ---------------------
    #
    # MEASURED 2026-12-13: `Memory.readByteArray(ptr, n)` no longer
    # exists in Frida 17.  It throws for EVERY range, so the dumps come
    # back empty while the receipt reports no error -- the classic trap
    # ("an empty capture that cannot explain itself is not a pass").
    # The tool must notice, and the check must notice too.
    t3_old = "buf = r.base.readByteArray(r.size);"
    t3_new = "buf = Memory.readByteArray(r.base, r.size);"
    if t3_old not in src:
        return False, "the T3 mutation target is not in the source"
    t3_mod = src.replace(t3_old, t3_new)

    rc, out = probe({}, _PROBE)
    if rc == 2:
        return False, "the T3 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T3 CONTROL FAILED: the probe reported the "
                       "defect on the UNMUTATED tool:\n%s" % out[-500:])
    rc, out = probe({"triggered_dump": t3_mod}, _PROBE)
    if rc == 2:
        return False, "T3's mutation was NOT applied"
    if rc != 0:
        return False, ("T3 did NOT fire: with the removed Frida 17 API "
                       "in place, the dumps came back empty but the "
                       "defect went unnoticed:\n%s" % out[-500:])
    fired.append("T3 (the removed Frida 17 memory-read API)")

    return True, ("all %d teeth fired: %s" % (len(fired), fired))
