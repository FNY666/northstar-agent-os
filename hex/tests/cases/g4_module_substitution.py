"""G4 dynamic analysis -- the TRIGGERED DUMP OF A MODULE SUBSTITUTION.

The gap is `G4-a-triggered-dump-of-a-module-substitution-sample`:

    "a triggered dump of a MODULE-SUBSTITUTION sample (code written
     into the module's own image), and of a HOLLOWING sample (the image
     replaced by another)"

    blocked_by: "the exec and module-write trigger kinds are measured;
                 hollowing needs a sample that replaces its own image"

WHAT THIS FILE CLOSES, AND WHAT IT DOES NOT
-------------------------------------------
The gap names TWO things: a SUBSTITUTION sample and a HOLLOWING sample.
This file closes the SUBSTITUTION half, with evidence.  The HOLLOWING
half is a different transition -- the module's image is REPLACED, not
written into -- and it is recorded as its own gap rather than claimed
here.

WHAT A MODULE SUBSTITUTION IS
------------------------------
A module substitution is a write of CODE into the module's OWN image.
The bytes on disk and the bytes in memory stop agreeing.  That is the
thing a "hollowed" or "patched" sample is made of, and it is what the
G5 rebuild consumes: a module image taken from memory can be different
from the module image on disk in exactly one place.

THE SAMPLE
----------
`work/samples/g4-tdump/substituter.c` substitutes into its own `.text`:

  1. it takes a PAGE-ALIGNED slot inside its own text;
  2. it `mprotect`s that page READ|WRITE|EXECUTE;
  3. it copies the DECODED stub over the slot -- THE SUBSTITUTION;
  4. it flushes the instruction cache;
  5. and it CALLS the slot, so the substitution is not a decoration.

The stub is obfuscated in the FILE (XOR 0x5a), so the file's bytes and
the runtime bytes at the same file offset DIFFER -- which is the whole
point.

THREE FACTS MEASURED ON THIS HOST, EACH OF WHICH COST A RUN
-------------------------------------------------------------
  * The page must become RWX, not RW.  `mprotect(page, PROT_READ |
    PROT_WRITE)` on our own text page SUCCEEDS and the process then
    dies with `SIGSEGV {si_code=SEGV_ACCERR}` on the NEXT INSTRUCTION
    FETCH, because dropping EXECUTE makes the code we are standing in
    unexecutable.  It reads like a host limitation and it is not one.

  * The instruction cache has to be flushed.  With the bytes substituted
    and READ BACK from memory showing exactly the substituted bytes, the
    sample still ran the ORIGINAL code -- the CPU kept executing the
    instructions it had already fetched.  Only under gdb (which flushes
    on its own) did the new code run.  The fix is
    `__builtin___clear_cache`.

  * The copy has to be a REAL `memcpy` CALL.  With a compile-time
    constant length, gcc expands `memcpy` of 16 bytes INLINE into a
    single `stp` store, and there is then no memcpy call at all -- so
    the hook never fires and the tool reports "no trigger" for a
    substitution that really happened.

THE DEFECT THIS FILE FIXES
---------------------------
The tool's `module-write` trigger fired on `memcpy`'s **onEnter** --
at the ENTRY of the copy, BEFORE the copy had happened.  So the dump
taken at the trigger could not contain the substituted bytes: the
transition had not occurred yet.

MEASURED, before the fix, on this sample:

    trigger fired: yes (api=memcpy, in_module=True)
    before   marker_hits: []
    triggered marker_hits: []        <-- the trigger captured NOTHING
    final    marker_hits: [...]      <-- the CLOCK captured it

The trigger fired and captured nothing a timer would not have.  The
trigger now fires on `memcpy`'s **onLeave**, and there is a STRICT
`module-substitution` kind that fires only for a write into the
module's EXECUTABLE image.

THE TEETH
---------
Three mutations, each planting the specific defect the matching check
claims to catch, each run in a FRESH INTERPRETER over a MUTATED COPY
of the tool.  A mutation makes the check FAIL.  The same snippet
against the UNMUTATED source must NOT report the defect (the CONTROL
CONVENTION): a snippet that reports on every input is a constant, not a
tooth.

  T1 -- the trigger fires BEFORE the copy again (`onLeave` -> the
        onEnter path): the triggered dump misses the substituted bytes.
        This is the defect that was actually measured.
  T2 -- the strict trigger's executable-range test is removed, so the
        trigger fires on a write into the module's DATA: the tool
        reports a substitution that is not one.
  T3 -- the check's "the file on disk must not already hold the needle"
        half is removed: a sample whose file carries the substituted
        bytes in the clear would be ACCEPTED, and the trigger would be
        doing nothing a plain dump of the file would not do.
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
SUBST_C = os.path.join(SCRATCH, "samples", "g4-tdump", "substituter.c")
SUBST_BIN = os.path.join(SCRATCH, "samples", "g4-tdump", "substituter")

#: The DECODED stub, as the harness looks for it: four NOPs, the
#: aarch64 `ret`, and the marker.  The file holds it XOR-obfuscated, so
#: this byte string is in the FILE nowhere.
MARKER = "90909090c0035fd6deadbeef"

#: How long the sample holds the substituted image, and how long the
#: control dump waits.  MEASURED 2026-12-13: the control's window has
#: to be comfortably inside the sample's lifetime, or the control is
#: taken too early and proves nothing.
HOLD_SECONDS = 20
FINAL_DELAY_MS = 4000


def register(item):
    item("g4.triggered.dump.of.a.module.substitution",
         "G4 dynamic analysis",
         "the triggered dump catches a MODULE SUBSTITUTION: the "
         "substituted bytes are in the module image at the trigger, and "
         "the file on disk does not hold them",
         check_captures_substitution)
    item("g4.triggered.dump.of.a.module.substitution.is.not.a.timed.dump",
         "G4 dynamic analysis",
         "the substitution trigger is NOT what a timed dump would have "
         "got: the file on disk does not hold the substituted bytes, so "
         "a dump of the file would have shown the original code",
         check_not_a_timed_dump)
    item("g4.triggered.dump.of.a.module.substitution.is.selective",
         "G4 dynamic analysis",
         "the strict trigger fires for a write into the module's "
         "EXECUTABLE image and REFUSES a write into its data",
         check_is_selective)
    item("g4.triggered.dump.of.a.module.substitution.checks.have.teeth",
         "G4 dynamic analysis",
         "the substitution dump's checks have TEETH: three mutations, "
         "each in a fresh interpreter over a mutated copy, each caught",
         check_teeth)


# ----------------------------------------------------------------- helpers

def _build_sample():
    """Build the substituter.  Returns (path, reason-if-not-built)."""
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        return None, "neither gcc nor cc is available"
    if not os.path.isfile(SUBST_C):
        return None, "the sample's source is missing: %s" % SUBST_C
    outdir = os.path.dirname(SUBST_BIN)
    os.makedirs(outdir, exist_ok=True)
    r = subprocess.run([cc, "-O0", "-o", SUBST_BIN, SUBST_C],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None, "the sample did not build: %s" % (r.stderr or "")[:400]
    return SUBST_BIN, None


def _run_dump(sample, outdir, final_delay_ms=FINAL_DELAY_MS,
              hold=HOLD_SECONDS, trigger="module-substitution", extra=()):
    return td.trigger_dump(sample, outdir=outdir, trigger=trigger,
                            final_delay_ms=final_delay_ms,
                            marker=MARKER, args=[str(hold)] + list(extra))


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
    scratch = tempfile.mkdtemp(prefix="g4-subst-mut-", dir=SCRATCH)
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

def check_captures_substitution():
    """The triggered dump's MODULE IMAGE holds the substituted bytes."""
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-subst-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        ev = rec.get("trigger_event")
        if not ev:
            return False, ("the trigger DID NOT FIRE -- the substitution "
                           "was not observed, so nothing was dumped at it")
        trig = _hits(rec, "triggered")
        if not trig:
            return False, ("the triggered dump does NOT hold the "
                           "substituted bytes (marker %s): the trigger "
                           "fired, but the dump at the trigger missed them"
                           % MARKER)
        # The MODULE IMAGE -- not just the range set -- must hold them.
        mi = (rec.get("dumps") or {}).get("triggered") or {}
        if not mi.get("module_image_is_elf"):
            return False, ("the triggered dump's MODULE IMAGE is not an "
                           "ELF image, so it is not a dump of the module")
        ok, problems = td.substitution_is_load_bearing(
            rec, bytes.fromhex(MARKER), sample)
        if not ok:
            return False, ("the substitution is not load-bearing: %s"
                           % "; ".join(problems))
        return True, ("the trigger fired on %s into %s (prot=%s) and the "
                      "module image at the trigger holds the substituted "
                      "bytes at offset %s; the file on disk does not"
                      % (ev.get("api"), ev.get("addr"),
                         (ev.get("detail") or {}).get("range_prot"),
                         trig[0].get("offset")))
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def check_not_a_timed_dump():
    """The FILE does not hold the substituted bytes -- so the trigger
    did work that a dump of the file would not have done.

    A substitution PERSISTS, so there is no "the later dump has no
    needle" half here: the later dump has it too.  The comparison that
    means something is against the FILE, which is the "before" state
    that is always there.
    """
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-subst-run-", dir=SCRATCH)
    try:
        with open(sample, "rb") as fh:
            disk = fh.read()
        needle = bytes.fromhex(MARKER)
        if needle in disk:
            return False, ("the sample's FILE ON DISK already holds the "
                           "marker, so a dump of the file would have "
                           "caught it and the trigger would be doing "
                           "nothing")
        rec = _run_dump(sample, outdir)
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        problems = []
        if _hits(rec, "before"):
            problems.append("the substituted bytes were ALREADY visible "
                            "in the BEFORE dump")
        if not _hits(rec, "triggered"):
            problems.append("the substituted bytes are NOT in the "
                            "triggered dump")
        # The module image at the trigger must differ from the file at
        # the substitution's own file offset.
        ev = rec.get("trigger_event") or {}
        fo = ev.get("range_file_offset")
        mi = (rec.get("dumps") or {}).get("triggered") or {}
        path = mi.get("module_image_path")
        if fo is None:
            problems.append("the trigger event carries no file offset")
        elif path and os.path.isfile(path):
            with open(path, "rb") as fh:
                image = fh.read()
            if fo + len(needle) <= len(disk) and fo + len(needle) <= len(image):
                if disk[fo:fo + len(needle)] == image[fo:fo + len(needle)]:
                    problems.append("the module image at the trigger is "
                                    "IDENTICAL to the file at offset %d, so "
                                    "nothing was substituted" % fo)
        if problems:
            return False, "; ".join(problems)
        return True, ("the file on disk does NOT hold the substituted "
                      "bytes, and the module image at the trigger DOES -- "
                      "so a dump of the file would have shown the "
                      "original code and only the trigger caught the "
                      "substitution")
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


def check_is_selective():
    """The strict trigger refuses a write that is NOT a substitution.

    The sample's "data-only" mode writes the same marker into the
    module's DATA section.  That is a write into the module, but it is
    not a substitution: it is not code, and it is not in the
    executable image.  A trigger that fires on it would report a
    substitution that did not happen.
    """
    sample, why = _build_sample()
    if sample is None:
        return False, why
    outdir = tempfile.mkdtemp(prefix="g4-subst-run-", dir=SCRATCH)
    try:
        rec = _run_dump(sample, outdir, trigger="module-substitution",
                        extra=["data-only"])
        if not rec.get("ok"):
            return False, ("the dump did not run: %s" % rec.get("error"))
        if rec.get("trigger_event"):
            prot = ((rec.get("trigger_event") or {}).get("detail")
                    or {}).get("range_prot")
            return False, ("the strict trigger FIRED on a write into the "
                           "module's DATA (prot=%s): that is not a "
                           "substitution" % prot)
        # And the LOOSE kind must still fire on it -- otherwise the
        # strict kind would be refusing everything.
        outdir2 = tempfile.mkdtemp(prefix="g4-subst-run2-", dir=SCRATCH)
        try:
            rec2 = _run_dump(sample, outdir2, trigger="module-write",
                             extra=["data-only"])
            if not rec2.get("ok"):
                return False, ("the loose run did not run: %s"
                               % rec2.get("error"))
            if not rec2.get("trigger_event"):
                return False, ("the LOOSE trigger did not fire on the "
                               "data-only write either, so the strict "
                               "kind is refusing everything")
        finally:
            shutil.rmtree(outdir2, ignore_errors=True)
        return True, ("the strict trigger refused the write into the "
                      "module's DATA and the loose trigger still fired "
                      "on it: the two kinds are distinct")
    finally:
        shutil.rmtree(outdir, ignore_errors=True)


# ------------------------------------------------------------------- teeth

#: The snippet every tooth uses.  It takes a triggered dump of the
#: substitution sample and asks the TOOL's own check whether the
#: substitution was caught.
#:
#: THE POLARITY: exit 0 = the DEFECT was detected (the substitution was
#: NOT caught, or the check wrongly accepted it); exit 1 = no defect.
#: A tooth must not report the defect on the UNMUTATED tool, so the
#: CONTROL's exit code is 1.
_PROBE = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090c0035fd6deadbeef")

rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-substitution",
                       final_delay_ms=4000,
                       marker="90909090c0035fd6deadbeef",
                       args=["20"])

if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

ok, problems = td.substitution_is_load_bearing(rec, MARKER, __SAMPLE__)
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
        outdir = tempfile.mkdtemp(prefix="g4-subst-tooth-", dir=SCRATCH)
        try:
            rc, out = _run_in(mods, snippet or _PROBE,
                              extra=dict({"SAMPLE": sample,
                                          "OUTDIR": outdir},
                                         **(extra or {})))
            return rc, out
        finally:
            shutil.rmtree(outdir, ignore_errors=True)

    # --- T1: the trigger fires BEFORE the copy again ------------------
    #
    # This is the defect that was MEASURED on this host: the trigger
    # used to fire on `memcpy`'s onEnter, so the dump at the trigger
    # was taken before the copy had happened and could not hold the
    # substituted bytes.  Put the onEnter path back and the check must
    # reject the run.
    t1_old = """    onLeave: function (retval) {
      if (CFG.trigger !== 'module-write' &&
          CFG.trigger !== 'module-substitution') { return; }"""
    t1_new = """    onLeave: function (retval) {
      if (true) { fire('memcpy', this.dst, this.n, null,
                       { transition: 'module-write',
                         range_prot: 'rwx',
                         wrote_after_the_copy: true }); return; }
      if (CFG.trigger !== 'module-write' &&
          CFG.trigger !== 'module-substitution') { return; }"""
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
        return False, ("T1 did NOT fire: with the trigger firing before "
                       "the copy, the defect went unnoticed:\n%s"
                       % out[-500:])
    fired.append("T1 (the trigger firing before the copy)")

    # --- T2: the strict trigger's executable-range test is removed ---
    #
    # The `module-substitution` kind fires only for a write into the
    # module's EXECUTABLE image.  Drop the executable test and it fires
    # on the sample's "data-only" write too -- and the check must
    # reject a run that reports a substitution which did not happen.
    t2_old = """      if (CFG.trigger === 'module-substitution' && !isExec) { return; }"""
    t2_new = """      if (false) { return; }"""
    if t2_old not in src:
        return False, "the T2 mutation target is not in the source"
    t2_mod = src.replace(t2_old, t2_new)

    # The probe asks the tool's own check whether the run is a
    # substitution.  Exit 0 == the check REJECTED the run.
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090c0035fd6deadbeef")
rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-substitution",
                       final_delay_ms=4000,
                       marker="90909090c0035fd6deadbeef",
                       args=["20", "data-only"])
ev = rec.get("trigger_event") or {}
prot = (ev.get("detail") or {}).get("range_prot")
if ev and prot and "x" not in prot:
    sys.stderr.write("the trigger fired on a NON-EXECUTABLE range "
                     "(%s): that is not a substitution\n" % prot)
    sys.exit(0)
sys.exit(1)
'''
    # The CONTROL: with the UNMUTATED tool, the data-only write is
    # REFUSED, so the probe exits 1 (no defect).
    rc, out = probe({}, snippet_t2)
    if rc == 2:
        return False, "the T2 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T2 CONTROL FAILED: the unmutated trigger "
                       "fired on a write into the module's data:\n%s"
                       % out[-500:])
    # The MUTATION: with the executable test removed, the trigger fires
    # on the data-only write, and the probe must notice.
    rc, out = probe({"triggered_dump": t2_mod}, snippet_t2)
    if rc == 2:
        return False, "T2's mutation was NOT applied"
    if rc != 0:
        return False, ("T2 did NOT fire: with the executable-range test "
                       "removed, the trigger fired on a write into the "
                       "module's data and the defect went unnoticed:\n%s"
                       % out[-500:])
    fired.append("T2 (the strict trigger's executable-range test)")

    # --- T3: the "the file must not hold it" half is removed ---------
    #
    # The half that makes the trigger load-bearing against a plain dump
    # of the file: if the sample's FILE already carried the substituted
    # bytes, a dump of the file would have caught them and the trigger
    # would be doing nothing.  Drop that half and a check that accepts
    # such a sample no longer means anything.
    t3_old = """            if _find(disk, needle):
                problems.append("the sample's FILE ON DISK already holds "
                                "the needle, so a dump of the file would "
                                "have caught it and the trigger is doing "
                                "nothing the file dump would not")"""
    t3_new = """            if False:
                problems.append("the sample's FILE ON DISK already holds "
                                "the needle, so a dump of the file would "
                                "have caught it and the trigger is doing "
                                "nothing the file dump would not")"""
    if t3_old not in src:
        return False, "the T3 mutation target is not in the source"
    t3_mod = src.replace(t3_old, t3_new)

    # The probe hands the check a sample whose FILE holds the needle,
    # and asks whether the check rejects it.
    snippet_t3 = r'''
import os, sys, tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import triggered_dump as td

MARKER = bytes.fromhex("90909090c0035fd6deadbeef")

rec = td.trigger_dump(__SAMPLE__, outdir=__OUTDIR__,
                       trigger="module-substitution",
                       final_delay_ms=4000,
                       marker="90909090c0035fd6deadbeef",
                       args=["20"])

if not rec.get("ok"):
    sys.stderr.write("the run failed: %s\n" % rec.get("error"))
    sys.exit(3)

# A COPY of the sample whose FILE holds the needle in the clear: a
# plain dump of that file would have caught the substitution.
fake = os.path.join(os.path.dirname(__OUTDIR__), "fake_sample.bin")
with open(__SAMPLE__, "rb") as fh:
    data = bytearray(fh.read())
if MARKER not in data:
    data[0:len(MARKER)] = MARKER
with open(fake, "wb") as fh:
    fh.write(bytes(data))

ok, problems = td.substitution_is_load_bearing(rec, MARKER, fake)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if not ok else 1)
'''
    # The CONTROL: with the UNMUTATED tool, a sample whose file holds
    # the needle is REJECTED, so the probe exits 0.
    rc, out = probe({}, snippet_t3)
    if rc == 2:
        return False, "the T3 control could not be run: %s" % out[-300:]
    if rc != 0:
        return False, ("the T3 CONTROL FAILED: the unmutated check "
                       "accepted a sample whose file already holds the "
                       "needle:\n%s" % out[-500:])
    # The MUTATION: with that half removed, the same sample is
    # ACCEPTED -- so the half was load-bearing.
    rc, out = probe({"triggered_dump": t3_mod}, snippet_t3)
    if rc == 2:
        return False, "T3's mutation was NOT applied"
    if rc != 1:
        return False, ("T3 did NOT fire: with the file half removed, the "
                       "check still rejected the sample, so that half was "
                       "not load-bearing:\n%s" % out[-500:])
    fired.append("T3 (the file-on-disk half)")

    return True, ("all %d teeth fired: %s" % (len(fired), fired))
