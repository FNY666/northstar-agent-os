"""G4 dynamic analysis -- the TRIGGERED DUMP OF A MODULE HOLLOWING.

The gap is `G4-a-triggered-dump-of-a-module-hollowing-sample-th`:

    "a triggered dump of a MODULE-HOLLOWING sample (the module's own
     image replaced by another image at the same address)"

    blocked_by: "the substitution trigger kind is measured; hollowing
                 needs a sample that maps a second image OVER the
                 module's own mapping, which the sandbox's read-only
                 /sample bind does not allow"

WHAT THE GAP ASKS FOR
---------------------
A module HOLLOWING is the module's own image being REPLACED by another
image, at the same address.  The observable is the BACKING: the
module's ranges stop being served by the module's own file and are
served by a DIFFERENT file instead.

It is NOT the same thing as a substitution.  A substitution writes
bytes into the module's own mapping, and the mapping's BACKING is
unchanged.  A hollowing replaces the mapping, and the backing changes.
The two are told apart by the backing, not by the bytes.

THE BLOCKER ON THE GAP ROW WAS WRONG, AND WHY
---------------------------------------------
The row said the hollowing needs "a sample that maps a second image
OVER the module's own mapping, which the sandbox's read-only /sample
bind does not allow".  MEASURED: `/sample` is a WRITABLE bind --
`tools/g4/sandbox.py` mounts it with `--bind`, not `--ro-bind` (the
READ-ONLY bind is on the EVIDENCE directory, `/out`, and on the
harness's trace view).  So the read-only bind was never the obstacle.
The obstacle was elsewhere, and it is fixed below.

THE SAMPLE
----------
The sample is built by THIS test, under `work/samples/g4-tdump/`, from
a source that lives in this repository.  It is self-contained: no
external sample, no live target, no network.

It hollows ITSELF:

  1. it reads its own mappings from /proc/self/maps (by INODE, because
     the maps line names the executable by the path AS PASSED to
     execve, which may be relative);
  2. it builds a SECOND image in a memfd: its own file's bytes, then
     each mapping's CURRENT MEMORY written over them (so the
     relocations stay applied), then a distinct PAYLOAD region;
  3. it maps the second image over each of its own mappings with
     MAP_FIXED;
  4. and it keeps running, out of the second image.

THE THREE FACTS MEASURED WHILE BUILDING IT
------------------------------------------
  * The second image must be built from the CURRENT MEMORY, not from
    the file.  MEASURED: the first version mapped the file's bytes over
    the running image and the process died with
    `SIGSEGV {si_code=SEGV_MAPERR, si_addr=0xca0}` -- the file holds
    the PRE-relocation values, so the replacement REVERTED the PIE's
    relocations and the next PLT call jumped to a pre-relocation
    address.
  * The mappings must be taken from /proc/self/maps, not from the
    ELF's program headers.  MEASURED: a PIE's second LOAD segment has
    vaddr 0x1fca0 and file offset 0xfca0, so mapping the file's bytes
    at the segment's vaddr with the segment's offset puts every byte
    0x10000 away from where the program expects it.  `mmap`'s length
    must also be a multiple of the page size, or it fails with EINVAL.
  * The MARKER must not be in the file.  MEASURED: the first version
    stored it in the clear in `.rodata`, so the BEFORE dump already
    held it and the hollowing could not be told from "the file always
    had it".  It is now XOR-obfuscated in the file.

THE DEFECT THIS FILE FIXES
---------------------------
The tool had NO hollowing trigger at all.  MEASURED, before the fix:
the trigger never fired, and the marker was only in the FINAL dump
taken seconds later by the clock.  And the FIRST version of the new
trigger fired on the first of the sample's three `mmap`s -- before the
data segment, which holds the payload, had been replaced -- so the
triggered dump STILL missed the marker.  The trigger now fires when the
module's own path no longer backs ANY of the module's ranges: the
image has been WHOLLY replaced, which is the moment the hollowing has
happened.

THE TEETH
---------
Three mutations, each planting the specific defect the matching check
claims to catch, each run in a FRESH INTERPRETER over a MUTATED COPY
of the tool.  A mutation makes the check FAIL.  The same snippet
against the UNMUTATED source must NOT report the defect (the CONTROL
CONVENTION): a snippet that reports on every input is a constant, not a
tooth.

  T1 -- the trigger fires on the FIRST replacement instead of the
        complete one (the "the whole image was replaced" test is
        removed): the triggered dump misses the payload, because the
        data segment had not been replaced yet.
  T2 -- the check's "the BEFORE dump must show the module's own path"
        half is removed: a receipt whose "before" state is not the
        module at all would be ACCEPTED, and the comparison would not
        be about a replacement.
  T3 -- the check's "the module's own path must not back the
        TRIGGERED dump's ranges" half is removed: a run whose image
        was never replaced would be ACCEPTED, and the hollowing would
        no longer be shown to have happened.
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
HOLLOW_C = os.path.join(SCRATCH, "samples", "g4-tdump", "hollower.c")
HOLLOW_BIN = os.path.join(SCRATCH, "samples", "g4-tdump", "hollower")

#: The DECODED payload, as the harness looks for it.  The file holds it
#: XOR-obfuscated, so this byte string is in the FILE nowhere.
MARKER = "90909090decafbadfeedface5a5a5a5a"

#: How long the sample holds the hollowed image, and how long the
#: control dump waits.
HOLD_SECONDS = 20
FINAL_DELAY_MS = 5000


def register(item):
    item("g4.triggered.dump.of.a.module.hollowing",
         "G4 dynamic analysis",
         "the triggered dump catches a MODULE HOLLOWING: the module's "
         "ranges are no longer backed by the module's own file, and the "
         "second image's payload is in the triggered dump",
         check_captures_hollowing)
    item("g4.triggered.dump.of.a.module.hollowing.is.not.a.timed.dump",
         "G4 dynamic analysis",
         "the hollowing trigger is NOT what a timed dump would have got: "
         "the BEFORE dump still shows the module's own file backing its "
         "ranges, and the file on disk does not hold the payload",
         check_not_a_timed_dump)
    item("g4.triggered.dump.of.a.module.hollowing.checks.have.teeth",
         "G4 dynamic analysis",
         "the hollowing dump's checks have TEETH: three mutations, each "
         "in a fresh interpreter over a mutated copy, each caught",
         check_teeth)


# ----------------------------------------------------------------- helpers

def _build_sample():
    """Build the hollower.  Returns (path, reason-if-not-built)."""
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        return None, "neither gcc nor cc is available"
    if not os.path.isfile(HOLLOW_C):
        return None, "the sample's source is missing: %s" % HOLLOW_C
    outdir = os.path.dirname(HOLLOW_BIN)
    os.makedirs(outdir, exist_ok=True)
    r = subprocess.run([cc, "-O0", "-o", HOLLOW_BIN, HOLLOW_C],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None, "the sample did not build: %s" % (r.stderr or "")[:400]
    return HOLLOW_BIN, None


def _run_dump(sample, outdir, final_delay_ms=FINAL_DELAY_MS,
              hold=HOLD_SECONDS, trigger="module-hollowing", extra=()):
    return td.trigger_dump(sample, outdir=outdir, trigger=trigger,
                            final_delay_ms=final_delay_ms,
                            marker=MARKER, args=[str(hold)] + list(extra))


def _hits(rec, which):
    d = (rec.get("dumps") or {}).get(which) or {}
    return d.get("marker_hits") or []


def _backings(rec, which):
    d = (rec.get("dumps") or {}).get(which) or {}
    return set(d.get("backings") or [])


def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=420, extra=None):
    """Run a snippet against MUTATED copies of the tool.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-hollow-mut-", dir=SCRATCH)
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


# ------------------------------------------------------------------ checks

def check_captures_hollowing():
    """The triggered dump shows the module's image REPLACED."""
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-hollow-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        ev = rec.get("trigger_event")
        if not ev:
            return False, ("the trigger DID NOT FIRE -- the hollowing "
                           "was not observed, so nothing was dumped at it")
        detail = ev.get("detail") or {}
        if detail.get("new_backing") == detail.get("old_backing"):
            return False, ("the trigger fired but the backing did not "
                           "change: %s -> %s"
                           % (detail.get("old_backing"),
                              detail.get("new_backing")))
        trig = _hits(rec, "triggered")
        if not trig:
            return False, ("the triggered dump does NOT hold the second "
                           "image's payload (marker %s): the trigger "
                           "fired, but the dump at the trigger missed it"
                           % MARKER)
        ok, problems = td.hollowing_is_load_bearing(rec, bytes.fromhex(MARKER))
        if not ok:
            return False, ("the hollowing is not load-bearing: %s"
                           % "; ".join(problems))
        # The hollowed module image must still be a real image: a
        # hollowing replaces the image, it does not corrupt it.
        mi = (rec.get("dumps") or {}).get("triggered") or {}
        if not mi.get("module_image_is_elf"):
            return False, ("the triggered dump's MODULE IMAGE is not an "
                           "ELF image, so the hollowed image was not "
                           "captured")
        return True, ("the trigger fired on %s: the module's ranges are "
                      "now backed by %s instead of %s, and the second "
                      "image's payload is at offset %s"
                      % (ev.get("api"), detail.get("new_backing"),
                         detail.get("old_backing"), trig[0].get("offset")))
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def check_not_a_timed_dump():
    """The BEFORE dump shows the module's OWN file backing its ranges.

    A hollowing PERSISTS, so there is no "the later dump has no needle"
    half here: the later dump has it too.  The comparison that means
    something is against the BEFORE dump -- the pre-transition state --
    and against the FILE on disk, which does not hold the payload.
    """
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-hollow-run-", dir=SCRATCH)
    try:
        with open(sample, "rb") as fh:
            disk = fh.read()
        needle = bytes.fromhex(MARKER)
        if needle in disk:
            return False, ("the sample's FILE ON DISK already holds the "
                           "marker, so the payload cannot mark the "
                           "replacement")
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        problems = []
        before = _backings(rec, "before")
        triggered = _backings(rec, "triggered")
        if not before:
            problems.append("the BEFORE dump names no backing file")
        else:
            if not any(p.endswith("hollower") for p in before):
                problems.append("the BEFORE dump does not show the "
                                "module's own file backing its ranges: %s"
                                % sorted(before))
        if not triggered:
            problems.append("the TRIGGERED dump names no backing file")
        else:
            if any(p.endswith("hollower") for p in triggered):
                problems.append("the TRIGGERED dump STILL shows the "
                                "module's own file backing its ranges, so "
                                "the image was not replaced: %s"
                                % sorted(triggered))
        if _hits(rec, "before"):
            problems.append("the payload was ALREADY visible in the "
                            "BEFORE dump")
        if not _hits(rec, "triggered"):
            problems.append("the payload is NOT in the triggered dump")
        if problems:
            return False, "; ".join(problems)
        return True, ("the BEFORE dump shows the module's own file backing "
                      "its ranges and the TRIGGERED dump shows a DIFFERENT "
                      "one, and the file on disk does not hold the payload "
                      "-- so only the trigger caught the replacement")
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


# ------------------------------------------------------------------- teeth

#: The snippet every tooth uses.  It takes a triggered dump of the
#: hollowing sample and asks the TOOL's own check whether the hollowing
#: was caught.
#:
#: THE POLARITY: exit 0 = the DEFECT was detected (the hollowing was
#: NOT caught, or the check wrongly accepted it); exit 1 = no defect.
#: A tooth must not report the defect on the UNMUTATED tool, so the
#: CONTROL's exit code is 1.
_PROBE = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090decafbadfeedface5a5a5a5a")

rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-hollowing",
                       final_delay_ms=5000,
                       marker="90909090decafbadfeedface5a5a5a5a",
                       args=["20"])

if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

ok, problems = td.hollowing_is_load_bearing(rec, MARKER)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if not ok else 1)
'''


def check_teeth():
    """The teeth.  Each mutation is caught; each control passes."""
    fired = []
    sample, why = _build_sample()
    if sample is None:
        return False, why
    src = _read("triggered_dump.py")

    def probe(mods, snippet=None, extra=None):
        outdir = tempfile.mkdtemp(prefix="g4-hollow-tooth-", dir=SCRATCH)
        try:
            rc, out = _run_in(mods, snippet or _PROBE,
                              extra=dict({"SAMPLE": sample,
                                          "OUTDIR": outdir},
                                         **(extra or {})))
            return rc, out
        finally:
            shutil.rmtree(outdir, ignore_errors=True)

    # --- T1: the trigger fires on the FIRST replacement --------------
    #
    # MEASURED 2026-12-13: the hollowing replaces the module's image
    # SEGMENT BY SEGMENT, so the first replacement is not the
    # transition -- the transition is COMPLETE.  With the completeness
    # test removed the trigger fires on the first of the sample's
    # three `mmap`s, and the payload -- which lives in the module's
    # DATA segment -- is not in the triggered dump.
    t1_old = """      if (still > 0) { return; }"""
    t1_new = """      if (false) { return; }"""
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
        return False, ("T1 did NOT fire: with the completeness test "
                       "removed, the trigger fired on the first "
                       "replacement and the defect went unnoticed:\n%s"
                       % out[-500:])
    fired.append("T1 (the trigger fires on the first replacement)")

    # --- T2: the check's "the BEFORE dump shows the module's own
    #         path" half is removed ------------------------------
    #
    # MEASURED 2026-12-14: T2's FIRST TWO targets were in the AGENT --
    # the "the new backing is not the module's own path" guard, and
    # then the "the mapping must land inside the module's range" guard.
    # NEITHER fired, and the reason is the same both times: the
    # COMPLETENESS test already subsumes them.  The trigger only fires
    # once no range of the module is backed by the module's own path,
    # so neither of those guards can ever be the thing that decides.
    # A mutation that changes the source without changing the
    # behaviour proves nothing.
    #
    # The load-bearing bit is in the CHECK: the half that says the
    # BEFORE dump's ranges must be backed by the MODULE's own path.
    # Without it, a receipt whose "before" state is not the module at
    # all -- some other image, some other process -- would be ACCEPTED,
    # and the comparison would not be about a replacement.
    t2_old = """        if not in_before:
            problems.append("the BEFORE dump does not show the module's "
                            "own path (%s) backing its ranges, so the "
                            "before state is not the module" % mod_path)"""
    t2_new = """        if False:
            problems.append("the BEFORE dump does not show the module's "
                            "own path (%s) backing its ranges, so the "
                            "before state is not the module" % mod_path)"""
    if t2_old not in src:
        return False, "the T2 mutation target is not in the source"
    t2_mod = src.replace(t2_old, t2_new)

    # The probe hands the check a receipt whose BEFORE dump does not
    # show the module's own path -- the "before" state is not the
    # module -- and asks whether the check rejects it.
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090decafbadfeedface5a5a5a5a")
rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-hollowing",
                       final_delay_ms=5000,
                       marker="90909090decafbadfeedface5a5a5a5a",
                       args=["20"])
if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

# The BEFORE state is not the module: its path backs none of the
# before dump's ranges.
mod_path = (rec.get("trigger_event") or {}).get("module_path")
b = rec["dumps"]["before"]
b["backings"] = [p for p in (b.get("backings") or []) if p != mod_path]

ok, problems = td.hollowing_is_load_bearing(rec, MARKER)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if not ok else 1)
'''
    # The CONTROL: with the UNMUTATED tool, a receipt whose before
    # state is not the module is REJECTED, so the probe exits 0.
    rc, out = probe({}, snippet_t2)
    if rc == 2:
        return False, "the T2 control could not be run: %s" % out[-300:]
    if rc != 0:
        return False, ("the T2 CONTROL FAILED: the unmutated check "
                       "accepted a receipt whose before state is not the "
                       "module:\n%s" % out[-500:])
    # The MUTATION: with that half removed, the same receipt is
    # ACCEPTED -- so the half was load-bearing.
    rc, out = probe({"triggered_dump": t2_mod}, snippet_t2)
    if rc == 2:
        return False, "T2's mutation was NOT applied"
    if rc != 1:
        return False, ("T2 did NOT fire: with the before-state half "
                       "removed, the check still rejected the receipt, so "
                       "that half was not load-bearing:\n%s" % out[-500:])
    fired.append("T2 (the before-state half)")

    # --- T3: the "the BEFORE dump shows the module's own file" half is
    #         removed -------------------------------------------------
    #
    # The half that shows the hollowing CHANGED something: if the
    # BEFORE dump did not show the module's own file backing its
    # ranges, then the "before" state is not the module and the
    # comparison is not about a replacement.  Drop it and a run whose
    # image was never replaced would be ACCEPTED.
    t3_old = """        if in_triggered:
            problems.append("the TRIGGERED dump STILL shows the module's "
                            "own path (%s) backing its ranges, so the "
                            "module's image was not replaced" % mod_path)"""
    t3_new = """        if False:
            problems.append("the TRIGGERED dump STILL shows the module's "
                            "own path (%s) backing its ranges, so the "
                            "module's image was not replaced" % mod_path)"""
    if t3_old not in src:
        return False, "the T3 mutation target is not in the source"
    t3_mod = src.replace(t3_old, t3_new)

    # The probe hands the check a receipt whose BEFORE and TRIGGERED
    # dumps are backed by the SAME paths -- an image that was never
    # replaced -- and asks whether the check rejects it.
    snippet_t3 = r'''
import os, sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090decafbadfeedface5a5a5a5a")
rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-hollowing",
                       final_delay_ms=5000,
                       marker="90909090decafbadfeedface5a5a5a5a",
                       args=["20"])
if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

# Make the module's own path appear in the TRIGGERED dump too: the
# image was never replaced.
mod_path = (rec.get("trigger_event") or {}).get("module_path")
t = rec["dumps"]["triggered"]
backs = list(t.get("backings") or [])
if mod_path and mod_path not in backs:
    backs.append(mod_path)
t["backings"] = backs

ok, problems = td.hollowing_is_load_bearing(rec, MARKER)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if not ok else 1)
'''
    # The CONTROL: with the UNMUTATED tool, a receipt whose image was
    # never replaced is REJECTED, so the probe exits 0.
    rc, out = probe({}, snippet_t3)
    if rc == 2:
        return False, "the T3 control could not be run: %s" % out[-300:]
    if rc != 0:
        return False, ("the T3 CONTROL FAILED: the unmutated check "
                       "accepted a receipt whose image was never "
                       "replaced:\n%s" % out[-500:])
    # The MUTATION: with that half removed, the same receipt is
    # ACCEPTED -- so the half was load-bearing.
    rc, out = probe({"triggered_dump": t3_mod}, snippet_t3)
    if rc == 2:
        return False, "T3's mutation was NOT applied"
    if rc != 1:
        return False, ("T3 did NOT fire: with the before/triggered half "
                       "removed, the check still rejected the receipt, so "
                       "that half was not load-bearing:\n%s" % out[-500:])
    fired.append("T3 (the before/triggered backing half)")

    return True, ("all %d teeth fired: %s" % (len(fired), fired))
