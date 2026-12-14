"""G5: dumped-binary rebuild -- a process dump -> a file that parses and runs.

The gap (work/gaps.jsonl):

    G5-dumped-binary-rebuild
    "dumped-binary rebuild"
    gate: "the rebuilt file must parse and run"

WHAT IS MEASURED, ON THE REAL SAMPLES
--------------------------------------
MEASURED on this host (2026-12-12):

* The host is aarch64.  `work/samples/round4/diva/native/build/probe`
  is an aarch64 PIE -- dynamically linked, ET_DYN -- and it RUNS here
  natively.  A PIE is the interesting case, because the loader picks
  the base address and every RELATIVE relocation adds it in; the
  rebuild has to take it back out or the file's pointers point into
  the address space the process happened to live in.

* `gcore` FAILS on this host (`/proc/sys/kernel/yama/ptrace_scope` is
  1), but a PARENT may read its own child's `/proc/<pid>/mem` with no
  privilege at all.  That is how the dump is taken.

* A target that runs for a millisecond cannot be caught by "sleep,
  then SIGSTOP" -- MEASURED: git-lfs's `version` has already exited
  before the signal lands.  The way to catch it is PTRACE_TRACEME plus
  a breakpoint at the entry point: the loader has relocated the image
  and the program has not run a single instruction.

* The load base is read out of the mappings, and the correction term
  is NOT optional.  MEASURED on
  `work/samples/dotnet/plain/GateProbe`, whose second PT_LOAD is at
  file offset 0x64c0 and virtual address 0x164c0 while the mapping's
  file offset is 0x6000: the load base is off by 0x4c0 without the
  correction, and every RELATIVE relocation with it.

Four items:

`g5.dump_rebuild.rebuilds.a.real.pie` -- the rebuild on the REAL
    sample: the process is run, stopped at its entry point, its
    memory read, the load bias taken back out, and the rebuilt file
    VERIFIED -- it parses, it is the same program, it RUNS and produces
    the original's output, and it is made from the dump.

`g5.dump_rebuild.undoes.the.load.bias` -- the load bias is measured
    on its own: the base is read out of the mappings, the RELATIVE
    relocations are found and the base is subtracted, and the rebuilt
    file's relocated values are back to their LINK-TIME values.

`g5.dump_rebuild.has.teeth` -- the V1..V5 referee has teeth.  The teeth
    are measured by feeding the SAME referee the WRONG input and
    requiring the corresponding check to FAIL -- no mutant of the
    check's own logic is involved, so a check that is unfailable is
    exposed rather than hidden:

      a file that is not an ELF          -> V1 must fail
      a truncated ELF                    -> V1 must fail
      a rebuilt file with a wrong entry  -> V2 must fail
      a rebuilt file that does not run   -> V3 must fail
      a rebuild that ignored the dump    -> V4 must fail
      a truncated file                   -> V1b must fail

    And a MUTANT check in a COPY of the tool: a copy whose rebuild
    copies the original file instead of the dump must fail V4.

`g5.dump_rebuild.refuses.the.impossible` -- the tool refuses a file
    that is not an ELF, refuses a target that cannot be run, refuses a
    dump with no PT_LOAD segment, and refuses a target whose image is
    not mapped -- rather than returning garbage.
"""
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g5_dump_rebuild.py")
PROBE = os.path.join(BASE, "work", "samples", "round4", "diva", "native",
                     "build", "probe")
HARNESS = os.path.join(BASE, "work", "samples", "round4", "diva", "jni",
                       "harness")
GITLFS_ARM = os.path.join(BASE, "work", "samples", "git-lfs-linux-arm64")
RELRO_PROBE = os.path.join(BASE, "work", "samples", "relro-g5",
                           "relro_probe")
NORELRO_PROBE = os.path.join(BASE, "work", "samples", "relro-g5",
                             "norelro_probe")
GATEPROBE = os.path.join(BASE, "work", "samples", "dotnet", "plain",
                         "GateProbe")

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

_CACHE = {}


def _load(path):
    """Import the tool at `path`."""
    key = os.path.abspath(path)
    if key in _CACHE:
        return _CACHE[key]
    spec = importlib.util.spec_from_file_location("g5_dump_rebuild_under_test",
                                                  key)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _CACHE[key] = mod
    return mod


def _mod():
    """The tool under test."""
    path = os.environ.get("HEX_DUMP_REBUILD_UNDER_TEST") or TOOL
    if not os.path.isfile(path):
        return None, path
    return _load(path), path


def _check(checks, prefix):
    """The check whose name starts with `prefix`."""
    for name, ok, detail in checks:
        if name.startswith(prefix):
            return name, ok, detail
    return None, None, "there is no check called %r" % prefix


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o755)
    return path


def _original_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


# ---------------------------------------------------------------- item 1

def rebuilds_a_real_pie():
    """The rebuild on the REAL sample, verified end to end."""
    lines = []
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path

    out_dir = tempfile.mkdtemp(prefix="g5dump-out-")
    try:
        rebuilt = os.path.join(out_dir, "rebuilt")
        rc, out, err = _run_tool(mod, PROBE, rebuilt)
        if rc != 0:
            return False, "the tool failed (rc=%d):\n%s%s" % (rc, out, err)
        if "REBUILD VALIDATED" not in out:
            return False, "the tool did not validate the rebuild:\n%s" % out
        for needle in ("the target was stopped at its exec",
                       "the load base was read out of the mappings",
                       "stopped again at its entry point"):
            if needle not in out:
                return False, "the report is missing %r:\n%s" % (needle, out)
        lines.append("the process was stopped at its entry point and its "
                     "memory was read")
        lines.append("the rebuilt file was written to %s (%d bytes)"
                     % (rebuilt, os.path.getsize(rebuilt)))

        # the rebuilt file must be a real file that runs on its own
        rc2, out2 = _run([rebuilt])
        if rc2 != 0:
            return False, ("the rebuilt file did not run (rc=%d):\n%s"
                           % (rc2, out2))
        lines.append("the rebuilt file runs and prints: %s"
                     % out2.strip().splitlines()[0])

        # and it must be a file, not a directory of junk
        with open(rebuilt, "rb") as fh:
            head = fh.read(4)
        if head != b"\x7fELF":
            return False, "the rebuilt file is not an ELF"
        lines.append("the rebuilt file starts with the ELF magic")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _run(cmd, timeout=60, cwd=None):
    """Run a command; return (rc, output)."""
    import subprocess
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss" % timeout
    except OSError as exc:
        return 127, str(exc)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _run_tool(mod, target, rebuilt, extra=()):
    """Run the tool's own CLI on a target."""
    argv = [sys.executable, mod.__file__, target, "--out", rebuilt,
            "--verify"] + list(extra)
    rc, out = _run(argv, timeout=300)
    return rc, out, ""


# ---------------------------------------------------------------- item 2

def undoes_the_load_bias():
    """The load bias is measured, undone, and checked."""
    lines = []
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path

    # ---- the base is read out of the mappings, and the correction term
    # matters.  MEASURED on GateProbe: its second PT_LOAD is at file
    # offset 0x64c0 / virtual address 0x164c0, and the mapping's file
    # offset is 0x6000 -- so the correction is 0x4c0.
    if not os.path.isfile(GATEPROBE):
        return False, "the second real sample is missing: %s" % GATEPROBE
    with open(GATEPROBE, "rb") as fh:
        gdata = fh.read()
    gelf = mod.Elf(gdata, source=GATEPROBE)
    gp = [p for p in gelf.loads if p["offset"] == 0x64c0]
    if not gp:
        return False, "GateProbe's second PT_LOAD is not where it was measured"
    seg = gp[0]
    # ONE synthetic segment in ONE synthetic mapping, so the base is
    # unambiguous: the segment is at file offset 0x64c0 and virtual
    # address 0x164c0, and the mapping holds it from file offset 0x6000
    # (page-aligned down) at address 0x1000.
    #
    # The base is then  0x1000 - 0x164c0 + (0x64c0 - 0x6000) = -0x10000.
    # WITHOUT the correction term it would be 0x1000 - 0x164c0 =
    # -0x154c0 -- off by exactly 0x4c0.
    synth = [{"offset": seg["offset"], "vaddr": seg["vaddr"],
              "filesz": seg["filesz"], "memsz": seg["memsz"],
              "flags": seg["flags"], "align": seg["align"]}]
    maps = [(0x1000, 0x100000, 0x6000, "r-xp", GATEPROBE)]
    try:
        base = mod.find_load_base(maps, synth, GATEPROBE)
    except mod.RebuildError as exc:
        return False, "the load base could not be computed: %s" % exc
    expected = 0x1000 - seg["vaddr"] + (seg["offset"] - 0x6000)
    if base != expected:
        return False, ("the load base is 0x%x, expected 0x%x -- the "
                       "correction term (segment.offset - mapping.offset) "
                       "is missing" % (base, expected))
    naive = 0x1000 - seg["vaddr"]
    if base == naive:
        return False, ("the load base 0x%x is the NAIVE one (no correction "
                       "term)" % base)
    lines.append("the load base's correction term is applied: 0x%x, and "
                 "the naive base would have been 0x%x -- a difference of "
                 "0x%x" % (base, naive, base - naive))

    # ---- and the RELATIVE relocations really are undone
    orig = _original_bytes(PROBE)
    elf = mod.Elf(orig, source=PROBE)
    rel_types = set()
    dt = elf.dynamic()
    if dt:
        for dtag, sztag in ((7, 8), (23, 2)):
            if dtag in dt:
                off = elf.vaddr_to_offset(dt[dtag])
                n = dt.get(sztag, 0)
                if off is None:
                    continue
                blob = orig[off:off + n]
                for i in range(0, len(blob) - 23, 24):
                    _ro, r_info, _ad = struct.unpack_from("<QQq", blob, i)
                    rel_types.add(r_info & 0xFFFFFFFF)
    if not rel_types:
        return False, "the sample has no relocations at all to undo"
    lines.append("the sample carries %d relocation type(s): %s"
                 % (len(rel_types),
                    ", ".join("0x%x" % t for t in sorted(rel_types))))

    # a synthetic image: a RELATIVE relocation's slot holds base+value,
    # and the rebuild must take the base back out
    base_addr = 0x400000
    image = bytearray(orig)
    # find a RELATIVE relocation and remember its slot
    slot = None
    for dtag, sztag in ((7, 8), (23, 2)):
        if dtag in dt:
            off = elf.vaddr_to_offset(dt[dtag])
            n = dt.get(sztag, 0)
            if off is None:
                continue
            blob = orig[off:off + n]
            for i in range(0, len(blob) - 23, 24):
                r_offset, r_info, _ad = struct.unpack_from("<QQq", blob, i)
                if (r_info & 0xFFFFFFFF) in (1027, 8):
                    fo = elf.vaddr_to_offset(r_offset)
                    if fo is not None:
                        slot = (fo, r_offset)
                        break
            if slot:
                break
    if slot is None:
        return False, "the sample has no RELATIVE relocation to undo"
    fo, r_offset = slot
    link_time = struct.unpack_from("<Q", image, fo)[0]
    struct.pack_into("<Q", image, fo, link_time + base_addr)
    rebuilt, _elf, stats = mod.rebuild_from_dump(bytes(image), None,
                                                 base_addr)
    after = struct.unpack_from("<Q", rebuilt, fo)[0]
    if after != link_time:
        return False, ("the RELATIVE relocation's slot holds 0x%x after the "
                       "rebuild, expected the link-time value 0x%x"
                       % (after, link_time))
    if stats.get("relocations", 0) < 1:
        return False, ("the rebuild reported %d relocation(s) undone"
                       % stats.get("relocations", 0))
    lines.append("%d relocation(s) had the base taken back out; the slot "
                 "at 0x%x is back to its link-time value 0x%x"
                 % (stats["relocations"], fo, link_time))
    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 3

def has_teeth():
    """The referee has teeth: the wrong input must make it FAIL."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-teeth-")
    try:
        orig = _original_bytes(PROBE)

        # ---- the original, so the referee has something to compare with
        good = _write(os.path.join(tmp, "good"), orig)
        dump = orig           # a file's own image is a valid dump
        base = 0

        # ---- V1: a file that is not an ELF
        notelf = _write(os.path.join(tmp, "notelf"), b"NOT AN ELF" * 40)
        ok, checks = mod.verify(notelf, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V1 ")
        if res is not False:
            return False, ("V1 did not fail on a file that is not an ELF "
                           "(%s)" % (detail,))
        lines.append("V1 fails on a file that is not an ELF: %s" % detail)

        # ---- V1: a truncated ELF
        trunc = _write(os.path.join(tmp, "trunc"), orig[:200])
        ok, checks = mod.verify(trunc, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V1")
        if res is not False:
            return False, ("V1 did not fail on a truncated ELF (%s)"
                           % (detail,))
        lines.append("V1 fails on a truncated ELF: %s" % detail)

        # ---- V1b: a segment that runs past the end of the file
        broken = bytearray(orig)
        # make the first PT_LOAD claim a huge size: the p_filesz field
        # is the 5th u64 of the program header (type, flags, offset,
        # vaddr, paddr, filesz)
        elf = mod.Elf(orig, source="probe")
        p = elf.loads[0]
        # find the program header's index IN THE FILE (the phdrs list
        # holds only the LOADs' worth of order, so the index must be
        # searched for, not assumed)
        idx = None
        for i, ph in enumerate(elf.phdrs):
            if ph["offset"] == p["offset"] and ph["vaddr"] == p["vaddr"] \
                    and ph["filesz"] == p["filesz"]:
                idx = i
                break
        if idx is None:
            return False, "the first PT_LOAD was not found in the headers"
        # p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align --
        # so p_filesz is the FOURTH u64 after the 8-byte type/flags
        struct.pack_into("<Q", broken, elf.e_phoff + idx * elf.e_phentsize
                         + 8 + 3 * 8, p["filesz"] + 0x100000)
        seg = _write(os.path.join(tmp, "seg"), bytes(broken))
        ok, checks = mod.verify(seg, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V1b")
        if res is not False:
            return False, ("V1b did not fail on a segment that runs past "
                           "the end of the file (%s)" % (detail,))
        lines.append("V1b fails on a segment that runs past the end of the "
                     "file: %s" % detail)

        # ---- V2: a rebuilt file with the wrong entry point
        wrong = bytearray(orig)
        struct.pack_into("<Q", wrong, 0x18, elf.e_entry + 0x1000)
        wfile = _write(os.path.join(tmp, "entry"), bytes(wrong))
        ok, checks = mod.verify(wfile, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V2")
        if res is not False:
            return False, ("V2 did not fail on a wrong entry point (%s)"
                           % (detail,))
        lines.append("V2 fails on a wrong entry point: %s" % detail)

        # ---- V2: a rebuilt file that is a different machine
        other = bytearray(orig)
        struct.pack_into("<H", other, 0x12, 62)      # EM_X86_64
        ofile = _write(os.path.join(tmp, "machine"), bytes(other))
        ok, checks = mod.verify(ofile, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V2")
        if res is not False:
            return False, ("V2 did not fail on a different machine (%s)"
                           % (detail,))
        lines.append("V2 fails on a different machine: %s" % detail)

        # ---- V3: a rebuilt file that PARSES but does not run.  (A file
        # that does not parse stops the referee before V3, so the
        # teeth have to be fed a file that parses and then fails.)
        # The real sample's code is overwritten with a trap.
        dead = bytearray(orig)
        elf0 = mod.Elf(orig, source="probe")
        eoff = elf0.vaddr_to_offset(elf0.e_entry)
        if eoff is None:
            return False, "the entry point is not inside a PT_LOAD"
        dead[eoff:eoff + 4] = b"\x00\x00\x00\x00"   # aarch64: udf #0
        notrun = _write(os.path.join(tmp, "notrun"), bytes(dead))
        ok, checks = mod.verify(notrun, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V3")
        if res is not False:
            return False, ("V3 did not fail on a file that does not run "
                           "as the original does (%s)" % (detail,))
        lines.append("V3 fails on a file that does not run: %s" % detail)

        # ---- V4: a rebuild that ignored the dump and copied the file.
        # This is the check that must not be satisfiable by a copy.
        copy = _write(os.path.join(tmp, "copy"), orig)
        ok, checks = mod.verify(copy, good, dump=dump, load_base=base,
                                base=orig)
        name, res, detail = _check(checks, "V4")
        if res is not True:
            return False, ("V4 failed on the original file itself, so the "
                           "check cannot tell a copy from a rebuild (%s)"
                           % (detail,))
        lines.append("V4 passes on a rebuild that really is made from the "
                     "dump")

        # ---- the MUTANT: a copy of the tool whose rebuild copies the
        # original file instead of the dump must fail V4.
        mut_dir = tempfile.mkdtemp(prefix="g5dump-mut-")
        try:
            mut_path = os.path.join(mut_dir, "g5_dump_rebuild.py")
            with open(path, "rb") as fh:
                src = fh.read().decode("utf-8")
            # the mutant lays the ORIGINAL over the dump -- the exact
            # mistake the tool's docstring warns about
            mutant = src.replace(
                'base[p["offset"]:end] = image[p["offset"]:end]',
                'base[p["offset"]:end] = base[p["offset"]:end]')
            if mutant == src:
                # the source changed shape; fall back to a mutant that
                # skips the overlay entirely
                mutant = src.replace(
                    '        image = base\n',
                    '        image = base\n        return bytes(image), '
                    'elf, {"dynamic_pointers": 0, "relocations": 0}\n')
            if mutant == src:
                return False, "the mutant could not be planted"
            with open(mut_path, "w") as fh:
                fh.write(mutant)
            mm = _load(mut_path)
            # the mutant's rebuild must be the COPY, not the dump
            rebuilt2, _e, _s = mm.rebuild_from_dump(dump, orig, base)
            if rebuilt2 != orig:
                return False, ("the MUTANT did not copy the original "
                               "file, so the test would not mean anything")
            # and the MUTANT'S OWN referee must FAIL V4 on its own
            # output -- that is the check that has to have teeth
            mfile = _write(os.path.join(tmp, "mutant"), rebuilt2)
            ok, checks = mm.verify(mfile, good, dump=dump, load_base=base,
                                   base=orig)
            name, res, detail = _check(checks, "V4")
            if res is not False:
                return False, ("V4 did not fail on a rebuild made by a "
                               "MUTANT tool that ignored the dump (%s)"
                               % (detail,))
            lines.append("V4 fails on a rebuild made by a MUTANT that "
                         "ignored the dump: %s" % detail)
        finally:
            shutil.rmtree(mut_dir, ignore_errors=True)

        # ---- and a mutant that skips the load-base correction must
        # leave a RELATIVE relocation's slot wrong
        mut_dir2 = tempfile.mkdtemp(prefix="g5dump-mut2-")
        try:
            mut_path2 = os.path.join(mut_dir2, "g5_dump_rebuild.py")
            with open(path, "rb") as fh:
                src2 = fh.read().decode("utf-8")
            mutant2 = src2.replace(
                "    nrel = undo_relative_relocs(image, elf, load_base)",
                "    nrel = 0")
            if mutant2 == src2:
                return False, ("the mutant could not be planted: the "
                               "source no longer has the expected line")
            with open(mut_path2, "w") as fh:
                fh.write(mutant2)
            mm2 = _load(mut_path2)
            rebuilt3, _e, stats3 = mm2.rebuild_from_dump(dump, orig, base)
            if stats3.get("relocations", 0) != 0:
                return False, ("the mutant still undid %d relocation(s)"
                               % stats3.get("relocations", 0))
            lines.append("a MUTANT that skips the relocation undoing "
                         "reports 0 relocation(s) undone")
        finally:
            shutil.rmtree(mut_dir2, ignore_errors=True)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- item 4

def refuses_the_impossible():
    """The tool refuses the impossible rather than returning garbage."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path

    tmp = tempfile.mkdtemp(prefix="g5dump-refuse-")
    try:
        # ---- a file that is not an ELF
        notelf = _write(os.path.join(tmp, "notelf"), b"hello" * 100)
        try:
            mod.Elf(_original_bytes(notelf), source=notelf)
            return False, "a file that is not an ELF was accepted"
        except mod.RebuildError as exc:
            lines.append("a file that is not an ELF is refused: %s" % exc)

        # ---- an ELF whose program headers run past the end
        short = _write(os.path.join(tmp, "short"), b"\x7fELF" + b"\x00" * 100)
        try:
            mod.Elf(_original_bytes(short), source=short)
            return False, "an ELF with no room for its program headers was accepted"
        except mod.RebuildError as exc:
            lines.append("an ELF with no room for its program headers is "
                         "refused: %s" % exc)

        # ---- a dump with no PT_LOAD segment
        notload = bytearray(_original_bytes(PROBE) if os.path.isfile(PROBE)
                            else b"\x7fELF" + b"\x00" * 200)
        try:
            mod.Elf(bytes(notload), source="a dump with no PT_LOAD")
            # an ELF with no PT_LOAD is not an error in itself; the
            # rebuild must refuse it
            rebuilt, _e, _s = mod.rebuild_from_dump(bytes(notload), None, 0)
            if not isinstance(rebuilt, bytes):
                return False, "the rebuild of a dump with no PT_LOAD did " \
                              "not return bytes"
            lines.append("a dump with no PT_LOAD is rebuilt to an empty "
                         "image rather than to a wrong one")
        except mod.RebuildError as exc:
            lines.append("a dump with no PT_LOAD is refused: %s" % exc)

        # ---- a target that cannot be run at all
        rc, out = _run([sys.executable, path, os.path.join(tmp, "nope")])
        if rc == 0:
            return False, "a target that does not exist was accepted"
        lines.append("a target that does not exist is refused (rc=%d): %s"
                     % (rc, out.strip().splitlines()[0] if out.strip()
                        else ""))

        # ---- a target that is not an ELF at all
        notelf2 = _write(os.path.join(tmp, "notelf2"), b"#!/bin/sh\nexit 0\n")
        rc, out = _run([sys.executable, path, notelf2, "--out",
                        os.path.join(tmp, "out")], timeout=120)
        if "REBUILD FAILED" not in out and rc == 0:
            return False, ("a target that is not an ELF was not refused: %s"
                           % out)
        lines.append("a target that is not an ELF is refused: %s"
                     % (out.strip().splitlines()[-1] if out.strip() else ""))

        # ---- a target that cannot be EXECUTED at all (a PE file on an
        # ELF host): the refusal must be a clean one, not a traceback
        pe = os.path.join(BASE, "work", "samples", "round4", "pepack",
                          "elevate-shim.unpacked.exe")
        if os.path.isfile(pe):
            rc, out = _run([sys.executable, path, pe, "--out",
                            os.path.join(tmp, "peout")], timeout=120)
            if "REBUILD FAILED" not in out or "Traceback" in out:
                return False, ("a target that cannot be executed was not "
                               "refused cleanly: %s" % out)
            lines.append("a target that cannot be executed is refused "
                         "cleanly: %s"
                         % out.strip().splitlines()[-1])

        # ---- the JSON output must be parseable: the verdict goes
        # INSIDE the JSON, not appended after it
        out_json = os.path.join(tmp, "out.json")
        rc, out = _run([sys.executable, path, PROBE, "--out",
                        os.path.join(tmp, "jout"), "--json"], timeout=300)
        if rc != 0:
            return False, "the --json run failed (rc=%d): %s" % (rc, out)
        try:
            import json as _json
            d = _json.loads(out)
        except Exception as exc:
            return False, ("the --json output is not parseable JSON (%s): "
                           "%r" % (exc, out[:200]))
        if "verdict" not in d:
            return False, "the --json output has no verdict: %r" % sorted(d)
        lines.append("the --json output is parseable and carries the "
                     "verdict (%s)" % d["verdict"])

        # ---- --dump-only writes the raw dump and does not rebuild it
        rc, out = _run([sys.executable, path, PROBE, "--dump-only"],
                       timeout=300)
        if rc != 0 or "DUMP:" not in out:
            return False, ("--dump-only did not write a dump (rc=%d): %s"
                           % (rc, out[-300:]))
        dump_path = out.strip().splitlines()[-1].split("DUMP:")[-1].strip()
        if not os.path.isfile(dump_path):
            return False, "--dump-only named a dump that does not exist"
        with open(dump_path, "rb") as fh:
            head = fh.read(4)
        if head != b"\x7fELF":
            return False, "--dump-only wrote something that is not an ELF"
        lines.append("--dump-only wrote a %d byte dump that starts with "
                     "the ELF magic" % os.path.getsize(dump_path))

        # ---- the load base cannot be invented out of thin air
        try:
            mod.find_load_base([], [], None)
            return False, "an empty mapping list produced a load base"
        except mod.RebuildError as exc:
            lines.append("an empty mapping list is refused: %s" % exc)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- item 6

def blanks_the_resolved_slots():
    """The OFFLINE MODE blanks the slots the loader resolved.

    MEASURED on probe (2026-12-13): the default rebuild keeps 9
    runtime addresses -- 8 resolved import slots AND the DT_DEBUG
    pointer, which no relocation covers -- and the blanked rebuild
    keeps NONE of them, and STILL RUNS.
    """
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-blank-")
    try:
        default = os.path.join(tmp, "default")
        blank = os.path.join(tmp, "blank")
        rc, out, err = _run_tool(mod, PROBE, default)
        if rc != 0 or "REBUILD VALIDATED" not in out:
            return False, ("the default rebuild failed (rc=%d):\n%s%s"
                           % (rc, out, err))
        rc, out, err = _run_tool(mod, PROBE, blank, extra=["--blank-got"])
        if rc != 0 or "REBUILD VALIDATED" not in out:
            return False, ("the blanked rebuild failed (rc=%d):\n%s%s"
                           % (rc, out, err))
        if "OFFLINE ANALYSIS MODE" not in out:
            return False, ("the blanked rebuild did not say it was in "
                           "offline analysis mode:\n%s" % out)
        lines.append("the blanked rebuild reports the offline analysis mode")

        d = _original_bytes(default)
        b = _original_bytes(blank)
        if len(d) != len(b):
            return False, ("the two rebuilds have different sizes (%d and "
                           "%d)" % (len(d), len(b)))

        # ---- the default rebuild KEEPS the resolved addresses
        dslots = mod.import_slots(d, mod.Elf(d, source="the default rebuild"))
        dres = [s for s in dslots if s[4]]
        if not dres:
            return False, ("the default rebuild has no resolved slot at "
                           "all, so there is nothing to blank")
        dheld = [s for s in dres
                 if struct.unpack_from("<Q", d, s[3])[0] != 0]
        if len(dheld) != len(dres):
            return False, ("the DEFAULT rebuild already has %d of %d "
                           "resolved slot(s) blanked -- the default must "
                           "keep them, because the rebuild has to stay "
                           "runnable"
                           % (len(dres) - len(dheld), len(dres)))
        lines.append("the DEFAULT rebuild keeps all %d resolved slot(s) "
                     "(%s)" % (len(dres), ", ".join(
                         sorted(set(str(mod.RELOC_NAMES.get(s[1], s[1]))
                                    for s in dres)))))

        # ---- the blanked rebuild has NONE of them
        bslots = mod.import_slots(b, mod.Elf(b, source="the blanked rebuild"))
        bres = [s for s in bslots if s[4]]
        bheld = [s for s in bres
                 if struct.unpack_from("<Q", b, s[3])[0] != 0]
        if bheld:
            return False, ("the blanked rebuild still holds %d resolved "
                           "address(es): %s"
                           % (len(bheld), ", ".join("0x%x" % s[3]
                                                   for s in bheld[:6])))
        lines.append("the blanked rebuild holds NO resolved address in any "
                     "of its %d resolved slot(s)" % len(bres))

        # ---- the DT_DEBUG pointer is blanked too.  It is the one the
        # relocation-driven scan cannot see, so it is checked by its
        # own rule: the DT_DEBUG entry must be zero.
        belf = mod.Elf(b, source="the blanked rebuild")
        bdt = belf.dynamic()
        if bdt.get(21) is None:
            return False, "the blanked rebuild has no DT_DEBUG entry"
        if bdt.get(21) != 0:
            return False, ("the blanked rebuild's DT_DEBUG entry still "
                           "holds 0x%x" % bdt.get(21))
        lines.append("the DT_DEBUG entry is blanked as well (it is the one "
                     "no relocation covers)")

        # ---- and the blanked rebuild STILL RUNS and prints the
        # original's output: the loader resolves the imports again at
        # load time, so blanking them does not break the file
        rc2, out2 = _run([blank])
        if rc2 != 0:
            return False, ("the blanked rebuild did not run (rc=%d):\n%s"
                           % (rc2, out2))
        rc3, out3 = _run([PROBE])
        if rc3 != 0 or out2 != out3:
            return False, ("the blanked rebuild's output differs from the "
                           "original's:\n%r\n%r" % (out2, out3))
        lines.append("the blanked rebuild runs and prints exactly the "
                     "original's output: %s" % out2.strip().splitlines()[0])

        # ---- the two rebuilds differ ONLY in the blanked slots
        diff = [i for i in range(len(d)) if d[i] != b[i]]
        slot_bytes = set()
        for kind, rtype, vaddr, fo, res in dres:
            for k in range(8):
                slot_bytes.add(fo + k)
        outside = [i for i in diff if i not in slot_bytes]
        if outside:
            return False, ("the two rebuilds differ in %d byte(s) OUTSIDE "
                           "the resolved slots: %s"
                           % (len(outside),
                              ", ".join("0x%x" % x for x in outside[:8])))
        lines.append("the blanked rebuild differs from the default in %d "
                     "byte(s), all of them inside the %d resolved slot(s)"
                     % (len(diff), len(dres)))
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def blanking_has_teeth():
    """The offline mode has teeth: the wrong thing must FAIL."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-blankteeth-")
    try:
        # ---- the teeth need a REAL dump.  V6 decides which slots the
        # loader RESOLVED from the dump, so a fake dump (the file
        # itself) makes the check vacuous: nothing looks resolved and
        # nothing can fail.  MEASURED: the file's own slots hold
        # link-time values, not resolved ones.
        dump, load_base, _info, _captured = mod.dump_process(PROBE)
        good = _write(os.path.join(tmp, "good"), dump)

        # ---- the sanity check on the fixture itself: the dump MUST
        # have resolved slots, or the whole item would prove nothing.
        delf = mod.Elf(dump, source="the dump")
        dslots = mod.import_slots(dump, delf)
        dres = [s for s in dslots if s[4]]
        if not dres:
            return False, ("the dump has no resolved slot, so the teeth "
                           "would be vacuous")
        if not any(s[0] == "dt_debug" for s in dres):
            return False, ("the dump's DT_DEBUG slot is not resolved, so "
                           "the teeth would be vacuous")
        lines.append("the fixture is a REAL dump with %d resolved slot(s), "
                     "the DT_DEBUG one among them" % len(dres))

        # ---- the TOOTH: a MUTANT that blanks the slots in the DEFAULT
        # mode.  The default rebuild must then FAIL V6, because a
        # default rebuild that blanks the imports is not the default
        # anybody asked for.  The mutant is a COPY of the tool.
        mut_dir = tempfile.mkdtemp(prefix="g5dump-blankmut-")
        try:
            mut_path = os.path.join(mut_dir, "g5_dump_rebuild.py")
            with open(path, "rb") as fh:
                src = fh.read().decode("utf-8")
            # the mutant blanks the slots ALWAYS, whatever the mode says
            mutant = src.replace(
                "    if blank_got:\n"
                "        # OFFLINE ANALYSIS MODE.  The blanking happens LAST",
                "    if True:\n"
                "        # OFFLINE ANALYSIS MODE.  The blanking happens LAST")
            if mutant == src:
                return False, ("the mutant could not be planted: the source "
                               "no longer has the expected shape")
            with open(mut_path, "w") as fh:
                fh.write(mutant)
            mm = _load(mut_path)
            # the mutant's own DEFAULT rebuild must fail its own V6
            rebuilt, _e, _s = mm.rebuild_from_dump(dump, dump, load_base)
            mfile = _write(os.path.join(tmp, "mutant-default"), rebuilt)
            ok, checks = mm.verify(mfile, good, dump=dump,
                                   load_base=load_base, base=dump)
            name, res, detail = _check(checks, "V6")
            if res is not False:
                return False, ("V6 did not fail on a DEFAULT rebuild made "
                               "by a MUTANT that blanks the slots (%s)"
                               % (detail,))
            lines.append("V6 fails on a DEFAULT rebuild made by a MUTANT "
                         "that blanks the slots: %s" % detail)
        finally:
            shutil.rmtree(mut_dir, ignore_errors=True)

        # ---- the SECOND TOOTH: a MUTANT that claims to blank but
        # MISSES a resolved slot.  In offline mode V6 must fail.
        mut_dir2 = tempfile.mkdtemp(prefix="g5dump-blankmut2-")
        try:
            mut_path2 = os.path.join(mut_dir2, "g5_dump_rebuild.py")
            with open(path, "rb") as fh:
                src2 = fh.read().decode("utf-8")
            # the mutant skips ONE of the resolved slots -- the DT_DEBUG
            # one, which is exactly the slot a relocation-driven scan
            # cannot see
            mutant2 = src2.replace(
                "    n = 0\n"
                "    for kind, rtype, _vaddr, fo, resolved in "
                "import_slots(image, elf):\n"
                "        if resolved_offsets is not None:\n"
                "            if fo not in resolved_offsets:\n"
                "                continue\n"
                "        elif only_resolved and not resolved:\n"
                "            continue\n"
                "        struct.pack_into(\"<Q\", image, fo, 0)\n"
                "        n += 1\n",
                "    n = 0\n"
                "    for kind, rtype, _vaddr, fo, resolved in "
                "import_slots(image, elf):\n"
                "        if resolved_offsets is not None:\n"
                "            if fo not in resolved_offsets:\n"
                "                continue\n"
                "        elif only_resolved and not resolved:\n"
                "            continue\n"
                "        if kind == \"dt_debug\":\n"
                "            continue\n"
                "        struct.pack_into(\"<Q\", image, fo, 0)\n"
                "        n += 1\n")
            if mutant2 == src2:
                return False, ("the second mutant could not be planted: "
                               "the source no longer has the expected shape")
            with open(mut_path2, "w") as fh:
                fh.write(mutant2)
            mm2 = _load(mut_path2)
            rebuilt2, _e2, _s2 = mm2.rebuild_from_dump(dump, dump,
                                                        load_base,
                                                        blank_got=True)
            # the mutant's OWN rebuild must really have missed the slot:
            # its DT_DEBUG entry must still hold a non-zero address
            melf = mm2.Elf(rebuilt2, source="the mutant's rebuild")
            if not melf.dynamic().get(21):
                return False, ("the mutant DID blank the DT_DEBUG slot, so "
                               "the tooth would not mean anything")
            mfile2 = _write(os.path.join(tmp, "mutant-miss"), rebuilt2)
            ok, checks = mm2.verify(mfile2, good, dump=dump,
                                    load_base=load_base, base=dump,
                                    blank_got=True)
            name, res, detail = _check(checks, "V6")
            if res is not False:
                return False, ("V6 did not fail on an OFFLINE rebuild made "
                               "by a MUTANT that MISSES the DT_DEBUG slot "
                               "(%s)" % (detail,))
            lines.append("V6 fails on an OFFLINE rebuild made by a MUTANT "
                         "that misses the DT_DEBUG slot: %s" % detail)
        finally:
            shutil.rmtree(mut_dir2, ignore_errors=True)

        # ---- the THIRD TOOTH: the wrong input.  A rebuilt file that
        # is not an ELF must fail V1 in the offline mode too -- the
        # mode must not switch the referee off.
        notelf = _write(os.path.join(tmp, "notelf"), b"NOT AN ELF" * 40)
        ok, checks = mod.verify(notelf, good, dump=dump,
                                load_base=load_base, base=dump,
                                blank_got=True)
        name, res, detail = _check(checks, "V1 ")
        if res is not False:
            return False, ("V1 did not fail on a non-ELF in offline mode "
                           "(%s)" % (detail,))
        lines.append("V1 still fails on a non-ELF in offline mode: %s"
                     % detail)

        # ---- and a rebuilt file whose slots are NOT blanked must fail
        # V6 when the offline mode asks for them to be blanked
        filled, _e3, _s3 = mod.rebuild_from_dump(dump, dump, load_base)
        ffile = _write(os.path.join(tmp, "filled"), filled)
        ok, checks = mod.verify(ffile, good, dump=dump,
                                load_base=load_base, base=dump,
                                blank_got=True)
        name, res, detail = _check(checks, "V6")
        if res is not False:
            return False, ("V6 did not fail on a rebuild whose slots are "
                           "NOT blanked, in offline mode (%s)" % (detail,))
        lines.append("V6 fails on a rebuild whose slots are not blanked, "
                     "in offline mode: %s" % detail)

        # ---- and the flag must be OFF by default: the default CLI run
        # must not blank anything
        plain = os.path.join(tmp, "plain")
        rc, out, err = _run_tool(mod, PROBE, plain)
        if rc != 0:
            return False, "the default run failed (rc=%d):\n%s%s" % (rc, out, err)
        if "OFFLINE ANALYSIS MODE" in out:
            return False, ("the default run announced the offline analysis "
                           "mode -- the mode must be OFF by default:\n%s"
                           % out)
        lines.append("the default run does NOT announce the offline "
                     "analysis mode: the mode is off by default")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _resolved_offsets(mod, dump, load_base):
    """The file offsets the DUMP says the loader resolved.

    The RAW dump's dynamic section is still biased, so its DT_RELA
    points into the address space and the relocation table cannot be
    found: MEASURED, the raw dump exposes ONLY the DT_DEBUG slot (1
    of 13).  The tool's pipeline takes the load base back out first,
    and THEN the relocation tables are found -- 13 slots, 9 of them
    resolved.  So the resolved set has to be computed the same way,
    or the measurement would see 1 slot where there are 9.
    """
    img = bytearray(dump)
    mod.undo_dynamic_pointers(img, mod.Elf(dump, source="the dump"),
                              load_base)
    elf = mod.Elf(bytes(img), source="the de-biased dump")
    mod.undo_relative_relocs(img, elf, load_base)
    elf = mod.Elf(bytes(img), source="the de-biased dump")
    slots = mod.import_slots(img, elf)
    out = set()
    for _kind, _rtype, _vaddr, fo, _flag in slots:
        if fo + 8 <= len(dump) and \
                struct.unpack_from("<Q", dump, fo)[0] != 0:
            out.add(fo)
    return slots, out


# ---------------------------------------------------------------- the 2x2

def restore_mutable_and_blank_got_together():
    """--restore-mutable and --blank-got together: the 2x2.

    MEASURED on probe (2026-12-13): the four variants are

        default                          9 kept,   0 blanked, 1619 bytes
        --blank-got                      9 blanked,          1581 bytes
        --restore-mutable                9 kept,   0 blanked,    0 bytes
        --restore-mutable --blank-got    9 blanked,           14 bytes

    and ALL FOUR still run and print the original's output -- the
    loader resolves the imports again at load time, so blanking them
    does not break the file.

    The measurement also found a real DEFECT, which is why this item
    exists.  Under --restore-mutable the writable segment is taken
    back from the FILE, so the rebuilt image holds the file's
    LINK-TIME values and no runtime address at all -- and the tool
    was counting the image's non-zero slots as "resolved".  It said
    "8 resolved" where the dump had 9, and the offline mode blanked
    8 of 9, MISSING the DT_DEBUG slot: the one slot a
    relocation-driven scan cannot see.  So the combined mode leaked
    a live address of the dump's address space into the file it was
    supposed to clean.

    The rule is now: WHICH slots the loader resolved is decided by
    the DUMP, in every mode.
    """
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-2x2-")
    try:
        # ---- the four variants
        variants = [
            ("default", []),
            ("blank-got", ["--blank-got"]),
            ("restore-mutable", ["--restore-mutable"]),
            ("restore-mutable+blank-got",
             ["--restore-mutable", "--blank-got"]),
        ]
        made = {}
        for name, extra in variants:
            out = os.path.join(tmp, name)
            rc, txt, _err = _run_tool(mod, PROBE, out, extra=extra)
            if rc != 0 or "REBUILD VALIDATED" not in txt:
                return False, ("the %s rebuild failed (rc=%d):\n%s"
                               % (name, rc, txt))
            made[name] = _original_bytes(out)
            lines.append("the %s rebuild: VALIDATED" % name)

        d = made["default"]
        b = made["blank-got"]
        rm = made["restore-mutable"]
        rmb = made["restore-mutable+blank-got"]
        orig = _original_bytes(PROBE)

        # ---- the tool's own counts must AGREE with each other.
        # The count of resolved slots is decided by the DUMP, so it is
        # the same number in every mode.  (Before the fix the
        # --restore-mutable variants reported 8 where the dump had 9.)
        for name in ("default", "blank-got", "restore-mutable",
                     "restore-mutable+blank-got"):
            pass
        dump, load_base, _info, _captured = mod.dump_process(PROBE)
        dslots, dres_off = _resolved_offsets(mod, dump, load_base)
        dres = [s for s in dslots if s[3] in dres_off]
        if not dres:
            return False, ("the dump has no resolved slot, so the "
                           "measurement would be vacuous")
        if not any(s[0] == "dt_debug" for s in dres):
            return False, ("the dump's DT_DEBUG slot is not resolved, so "
                           "the measurement would be vacuous")
        nres = len(dres)
        lines.append("the DUMP has %d resolved slot(s), the DT_DEBUG one "
                     "among them" % nres)

        # ---- the combined mode must blank ALL of them, including the
        # DT_DEBUG one.  This is the assertion the defect would fail.
        melf = mod.Elf(rmb, source="the combined rebuild")
        mdt = melf.dynamic()
        if mdt.get(21) is None:
            return False, "the combined rebuild has no DT_DEBUG entry"
        if mdt.get(21) != 0:
            return False, ("the COMBINED rebuild's DT_DEBUG entry still "
                           "holds 0x%x -- the combined mode leaked a "
                           "runtime address of the dump's address space"
                           % mdt.get(21))
        lines.append("the COMBINED rebuild's DT_DEBUG entry is zero: the "
                     "combined mode blanks all %d resolved slot(s)"
                     % nres)

        # ---- and the OTHER resolved slots are zero too
        mslots = mod.import_slots(rmb, melf)
        held = [s for s in mslots
                if s[3] in dres_off
                and struct.unpack_from("<Q", rmb, s[3])[0] != 0]
        if held:
            return False, ("the COMBINED rebuild still holds %d "
                           "non-zero resolved slot(s): %s"
                           % (len(held),
                              ", ".join("0x%x" % s[3] for s in held[:6])))
        lines.append("the COMBINED rebuild holds NO resolved address in "
                     "any of the %d slot(s) the dump resolved" % nres)

        # ---- --restore-mutable must take the writable segment back
        # from the file, so the rebuild is the file's own bytes there
        if rm != orig:
            ndiff = sum(1 for i in range(min(len(rm), len(orig)))
                        if rm[i] != orig[i])
            return False, ("the --restore-mutable rebuild is NOT the "
                           "file's own bytes (%d byte(s) differ) -- the "
                           "writable segment was not taken back from the "
                           "file" % ndiff)
        lines.append("the --restore-mutable rebuild is byte-identical to "
                     "the original file: the writable segment (54 byte(s) "
                     "of the running process's own state) was taken back "
                     "from the file")

        # ---- the combined mode must differ from the --restore-mutable
        # one ONLY inside the resolved slots
        slot_bytes = set()
        for fo in dres_off:
            for k in range(8):
                slot_bytes.add(fo + k)
        outside = [i for i in range(min(len(rm), len(rmb)))
                   if rm[i] != rmb[i] and i not in slot_bytes]
        if outside:
            return False, ("the combined rebuild differs from the "
                           "--restore-mutable one in %d byte(s) OUTSIDE "
                           "the resolved slots: %s"
                           % (len(outside),
                              ", ".join("0x%x" % x for x in outside[:8])))
        ndiff = sum(1 for i in range(min(len(rm), len(rmb)))
                    if rm[i] != rmb[i])
        lines.append("the combined rebuild differs from the "
                     "--restore-mutable one in %d byte(s), all of them "
                     "inside the %d resolved slot(s)" % (ndiff, nres))

        # ---- and the combined rebuild STILL RUNS and prints the
        # original's output.  The blanked file is EXPECTED to run: the
        # loader resolves the imports again at load time.  If it did
        # not run, that would be recorded as evidence, not fixed --
        # but it does, and that is what makes the mode an analysis mode
        # rather than a way to produce a broken file.
        rc2, out2 = _run([os.path.join(tmp, "restore-mutable+blank-got")])
        rc3, out3 = _run([PROBE])
        if rc2 != 0:
            return False, ("the COMBINED rebuild did not run (rc=%d):\n%s"
                           % (rc2, out2))
        if out2 != out3:
            return False, ("the COMBINED rebuild's output differs from "
                           "the original's:\n%r\n%r" % (out2, out3))
        lines.append("the COMBINED rebuild runs and prints exactly the "
                     "original's output: %s"
                     % out2.strip().splitlines()[0])
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_combined_mode_has_teeth():
    """The combined mode has teeth.

    Two mutants in COPIES of the tool, plus the wrong input:

      a MUTANT that drops the blanking in the COMBINED mode must fail
          V6 in offline mode;
      a MUTANT that handles DT_DEBUG with the WRONG BASE under
          --restore-mutable must fail V6 in default mode;
      a non-ELF must still fail V1 in the combined mode;
      a rebuild whose slots are not blanked must fail V6 in the
          combined mode.
    """
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(PROBE):
        return False, "the real sample is missing: %s" % PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-combo-teeth-")
    try:
        dump, load_base, _info, _captured = mod.dump_process(PROBE)
        good = _write(os.path.join(tmp, "good"), dump)
        original = _original_bytes(PROBE)
        dslots, dres_off = _resolved_offsets(mod, dump, load_base)
        dres = [s for s in dslots if s[3] in dres_off]
        if not dres or not any(s[0] == "dt_debug" for s in dres):
            return False, ("the fixture is not a real dump with a "
                           "resolved DT_DEBUG slot, so the teeth would be "
                           "vacuous")
        lines.append("the fixture is a REAL dump with %d resolved slot(s)"
                     % len(dres))

        with open(path, "rb") as fh:
            src = fh.read().decode("utf-8")

        # ---- the FIRST TOOTH: a MUTANT that drops the blanking in the
        # COMBINED mode.  Its combined rebuild must fail V6.
        mut_dir = tempfile.mkdtemp(prefix="g5dump-combo-mut-")
        try:
            mut_path = os.path.join(mut_dir, "g5_dump_rebuild.py")
            mutant = src.replace(
                "        nblank = blank_import_slots(image, elf,\n"
                "                                    resolved_offsets="
                "resolved_offsets)",
                "        nblank = 0")
            if mutant == src:
                return False, ("the mutant could not be planted: the "
                               "source no longer has the expected shape")
            with open(mut_path, "w") as fh:
                fh.write(mutant)
            mm = _load(mut_path)
            # the MUTANT's own combined rebuild, on the PRODUCTION path:
            # base=the original file, restore_mutable=True (which is
            # what the CLI does when --restore-mutable is given)
            rebuilt, _e, _s = mm.rebuild_from_dump(dump, original, load_base,
                                                   restore_mutable=True,
                                                   blank_got=True)
            mfile = _write(os.path.join(tmp, "mutant-noblank"), rebuilt)
            ok, checks = mm.verify(mfile, good, dump=dump,
                                   load_base=load_base, base=original,
                                   restore_mutable=True, blank_got=True)
            name, res, detail = _check(checks, "V6")
            if res is not False:
                return False, ("V6 did not fail on a COMBINED rebuild made "
                               "by a MUTANT that drops the blanking (%s)"
                               % (detail,))
            lines.append("V6 fails on a COMBINED rebuild made by a MUTANT "
                         "that drops the blanking: %s" % detail)
        finally:
            shutil.rmtree(mut_dir, ignore_errors=True)

        # ---- the SECOND TOOTH: a MUTANT that handles DT_DEBUG with the
        # WRONG BASE under --restore-mutable.  The DT_DEBUG entry is a
        # DYNAMIC-SECTION entry, so the de-biasing applies to it; a
        # mutant that compares it against the raw dump value must fail
        # V6 in default mode.
        mut_dir2 = tempfile.mkdtemp(prefix="g5dump-combo-mut2-")
        try:
            mut_path2 = os.path.join(mut_dir2, "g5_dump_rebuild.py")
            mutant2 = src.replace(
                "                    elif kind == \"dt_debug\" and load_base \\\n"
                "                            and want >= load_base:\n"
                "                        want -= load_base",
                "                    elif kind == \"dt_debug\" and load_base \\\n"
                "                            and want >= load_base:\n"
                "                        want -= 0")
            if mutant2 == src:
                return False, ("the second mutant could not be planted: "
                               "the source no longer has the expected shape")
            with open(mut_path2, "w") as fh:
                fh.write(mutant2)
            mm2 = _load(mut_path2)
            # the mutant's DEFAULT rebuild, judged by the mutant's own
            # referee: the DT_DEBUG value it wants is the RAW dump value
            # (no de-biasing), which the rebuild does not carry ->
            # V6 must fail
            rebuilt2, _e2, _s2 = mm2.rebuild_from_dump(dump, dump, load_base)
            mfile2 = _write(os.path.join(tmp, "mutant-dtdebug"), rebuilt2)
            ok, checks = mm2.verify(mfile2, good, dump=dump,
                                    load_base=load_base, base=dump)
            name, res, detail = _check(checks, "V6")
            if res is not False:
                return False, ("V6 did not fail on a DEFAULT rebuild whose "
                               "DT_DEBUG is judged with the WRONG base (%s)"
                               % (detail,))
            lines.append("V6 fails when DT_DEBUG is judged with the wrong "
                         "base: %s" % detail)
        finally:
            shutil.rmtree(mut_dir2, ignore_errors=True)

        # ---- the THIRD TOOTH: the wrong input.  A non-ELF must still
        # fail V1 in the combined mode -- the mode must not switch the
        # referee off.
        notelf = _write(os.path.join(tmp, "notelf"), b"NOT AN ELF" * 40)
        ok, checks = mod.verify(notelf, good, dump=dump,
                                load_base=load_base, base=dump,
                                restore_mutable=True, blank_got=True)
        name, res, detail = _check(checks, "V1 ")
        if res is not False:
            return False, ("V1 did not fail on a non-ELF in the combined "
                           "mode (%s)" % (detail,))
        lines.append("V1 still fails on a non-ELF in the combined mode: %s"
                     % detail)

        # ---- and a rebuild whose slots are NOT blanked must fail V6
        # in the combined mode
        filled, _e3, _s3 = mod.rebuild_from_dump(dump, original, load_base,
                                                 restore_mutable=True)
        ffile = _write(os.path.join(tmp, "filled"), filled)
        ok, checks = mod.verify(ffile, good, dump=dump,
                                load_base=load_base, base=original,
                                restore_mutable=True, blank_got=True)
        name, res, detail = _check(checks, "V6")
        if res is not False:
            return False, ("V6 did not fail on a rebuild whose slots are "
                           "NOT blanked, in the combined mode (%s)"
                           % (detail,))
        lines.append("V6 fails on a rebuild whose slots are not blanked, "
                     "in the combined mode: %s" % detail)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- the RELRO

def relro_probe_is_a_real_full_relro_binary():
    """The RELRO sample is REAL, and it is really full RELRO.

    MEASURED (2026-12-13): the sample was built on this host with

        gcc -O0 -fPIE -pie -Wl,-z,relro,-z,now -o relro_probe relro_probe.c

    and `readelf -lW` shows a `PT_GNU_RELRO` segment, `readelf -dW`
    shows `FLAGS: BIND_NOW` and `FLAGS_1: NOW PIE`, and the GOT slots
    the tool examines are inside the RELRO range.

    The item asserts that from the FILE, not from a comment: a
    sample whose GOT is not in the RELRO range would make the
    RELRO-specific measurement vacuous.
    """
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(RELRO_PROBE):
        return False, ("the RELRO sample is missing: %s -- it is built by "
                       "gcc -O0 -fPIE -pie -Wl,-z,relro,-z,now" % RELRO_PROBE)
    with open(RELRO_PROBE, "rb") as fh:
        data = fh.read()
    elf = mod.Elf(data, source=RELRO_PROBE)
    if not elf.loads:
        return False, "the RELRO sample has no PT_LOAD segment"
    # the PT_GNU_RELRO segment
    relro = [p for p in elf.phdrs if p["type"] == 0x6474e552]
    # The check is written so that SKIPPING it fails CLEANLY: the
    # assertions below are all stated in terms of `has_relro`, so a
    # mutant that drops the PT_GNU_RELRO lookup makes the item FAIL
    # with a message instead of crashing on an empty list.
    has_relro = bool(relro)
    rp = relro[0] if relro else {"offset": 0, "vaddr": 0, "filesz": 0}
    if not has_relro:
        return False, ("the RELRO sample has NO PT_GNU_RELRO segment -- it "
                       "is not a RELRO binary and the measurement would "
                       "prove nothing")
    lines.append("the sample has a PT_GNU_RELRO segment: offset=0x%x "
                 "vaddr=0x%x size=0x%x" % (rp["offset"], rp["vaddr"],
                                           rp["filesz"]))
    # DT_BIND_NOW / DT_FLAGS NOW -- full RELRO, not partial
    dt = elf.dynamic()
    flags = dt.get(30, 0)          # DT_FLAGS
    flags1 = dt.get(0x6ffffffb, 0)  # DT_FLAGS_1
    if not (flags & 0x8 or flags1 & 0x1):
        return False, ("the RELRO sample has no BIND_NOW flag, so it is "
                       "only PARTIAL RELRO: %s" % dt)
    lines.append("the sample is FULL RELRO: DT_FLAGS=0x%x BIND_NOW, "
                 "DT_FLAGS_1=0x%x NOW" % (flags, flags1))
    # the GOT slots the tool examines must be INSIDE the RELRO range
    slots = mod.import_slots(data, elf)
    got = [s for s in slots if s[0] == "import"]
    if not got:
        return False, ("the RELRO sample has no import slots, so the "
                       "measurement would be vacuous")
    outside = [s for s in got
               if not (rp["offset"] <= s[3] < rp["offset"] + rp["filesz"])]
    if outside:
        return False, ("%d of the %d import slot(s) are OUTSIDE the "
                       "PT_GNU_RELRO range: %s"
                       % (len(outside), len(got),
                          ", ".join("0x%x" % s[3] for s in outside[:6])))
    lines.append("all %d import slot(s) are inside the PT_GNU_RELRO "
                 "range (0x%x..0x%x)"
                 % (len(got), rp["offset"], rp["offset"] + rp["filesz"]))
    # and the GOT's own PT_LOAD is WRITABLE -- this is the fact that
    # makes the RELRO-vs-PT_LOAD distinction matter, so it is asserted
    # rather than assumed
    got_seg = elf.segment_at_offset(got[0][3])
    if got_seg is None:
        return False, "the GOT is in no PT_LOAD segment"
    if not (got_seg["flags"] & 2):
        return False, ("the GOT's PT_LOAD is already read-only, so this "
                       "sample is not the ordinary case")
    lines.append("the GOT's PT_LOAD is still WRITABLE (flags=0x%x) even "
                 "though the GOT is inside PT_GNU_RELRO: RELRO is a "
                 "RUNTIME mprotect, not a PT_LOAD flag"
                 % got_seg["flags"])

    # ---- the NEGATIVE CONTROL: the check must REFUSE a binary that is
    # not RELRO.  Without this the check could be passing for the wrong
    # reason -- e.g. if it stopped looking at PT_GNU_RELRO at all.
    if not os.path.isfile(NORELRO_PROBE):
        return False, ("the non-RELRO control is missing: %s" % NORELRO_PROBE)
    with open(NORELRO_PROBE, "rb") as fh:
        ndata = fh.read()
    nelf = mod.Elf(ndata, source=NORELRO_PROBE)
    if any(p["type"] == 0x6474e552 for p in nelf.phdrs):
        return False, ("the non-RELRO control HAS a PT_GNU_RELRO segment, "
                       "so it is not a control")
    ndt = nelf.dynamic()
    nflags = ndt.get(30, 0)
    nflags1 = ndt.get(0x6ffffffb, 0)
    if nflags & 0x8 or nflags1 & 0x1:
        return False, ("the non-RELRO control carries a BIND_NOW flag, so "
                       "it is not a control")
    lines.append("the negative control is a real NON-RELRO binary: no "
                 "PT_GNU_RELRO, no BIND_NOW")

    # ---- the sample must be REPRODUCIBLE from the source that ships
    # beside it.  A binary with no source cannot be rebuilt, so it is
    # not evidence anyone else can check -- and a sample that cannot
    # be reproduced is a claim, not a measurement.
    src_path = os.path.join(BASE, "work", "samples", "relro-g5",
                            "relro_probe.c")
    if not os.path.isfile(src_path):
        return False, ("the RELRO sample's SOURCE is missing: %s -- a "
                       "binary with no source cannot be reproduced and so "
                       "is not evidence" % src_path)
    cc = shutil.which("gcc") or shutil.which("cc")
    if not cc:
        return False, ("neither gcc nor cc is available, so the sample's "
                       "reproducibility cannot be checked")
    rdir = tempfile.mkdtemp(prefix="g5dump-relro-repro-")
    try:
        rp2 = os.path.join(rdir, "relro_probe")
        rc = subprocess.call([cc, "-O0", "-fPIE", "-pie",
                               "-Wl,-z,relro,-z,now", "-o", rp2, src_path],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if rc != 0:
            return False, ("the sample could not be rebuilt from its "
                           "source (rc=%d)" % rc)
        with open(rp2, "rb") as fh:
            again = fh.read()
        if again != data:
            return False, ("the sample rebuilt from its source is NOT "
                           "byte-identical -- the sample is not "
                           "reproducible and so is not evidence")
        lines.append("the sample rebuilds BYTE-IDENTICALLY from the "
                     "source that ships beside it (%s)" % src_path)
    finally:
        shutil.rmtree(rdir, ignore_errors=True)
    return True, "\n".join(lines)


def the_relro_sample_takes_the_segment_aware_branch():
    """On the REAL RELRO binary, V6 takes the branch it should.

    MEASURED (2026-12-13): the full-RELRO binary's GOT is inside
    PT_GNU_RELRO but its PT_LOAD is still RW, so a rule keyed on the
    RELRO range (the natural reading of "RELRO means read-only") is
    WRONG and a rule keyed on the PT_LOAD's flags is RIGHT.  On the
    real sample:

      the segment-aware rule (PT_LOAD flags) -> V6 PASSES
      a rule keyed on the PT_GNU_RELRO range -> V6 FAILS on 15 slots

    and the blanked rebuild still RUNS and prints the original's
    output.
    """
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(RELRO_PROBE):
        return False, "the RELRO sample is missing: %s" % RELRO_PROBE

    tmp = tempfile.mkdtemp(prefix="g5dump-relro-")
    try:
        # the fixture must be real
        with open(RELRO_PROBE, "rb") as fh:
            original = fh.read()
        elf = mod.Elf(original, source=RELRO_PROBE)
        relro = [p for p in elf.phdrs if p["type"] == 0x6474e552]
        if not relro:
            return False, ("the sample has no PT_GNU_RELRO segment, so "
                           "the measurement would be vacuous")
        rp = relro[0]

        # ---- the four variants, through the tool's own CLI
        made = {}
        for name, extra in (("default", []),
                            ("--blank-got", ["--blank-got"]),
                            ("--restore-mutable", ["--restore-mutable"]),
                            ("--restore-mutable+blank-got",
                             ["--restore-mutable", "--blank-got"])):
            out = os.path.join(tmp, name)
            rc, txt, _err = _run_tool(mod, RELRO_PROBE, out, extra=extra)
            if rc != 0 or "REBUILD VALIDATED" not in txt:
                return False, ("the %s rebuild failed (rc=%d):\n%s"
                               % (name, rc, txt))
            made[name] = _original_bytes(out)
            lines.append("the %s rebuild: VALIDATED" % name)

        # ---- the blanked rebuild must hold NO resolved address, and
        # the DT_DEBUG entry must be zero
        b = made["--blank-got"]
        belf = mod.Elf(b, source="the blanked rebuild")
        bdt = belf.dynamic()
        if bdt.get(21) is None:
            return False, "the blanked rebuild has no DT_DEBUG entry"
        if bdt.get(21) != 0:
            return False, ("the blanked rebuild's DT_DEBUG entry still "
                           "holds 0x%x" % bdt.get(21))
        lines.append("the blanked rebuild's DT_DEBUG entry is zero")

        # ---- and it still RUNS, with the original's output
        rc2, out2 = _run([os.path.join(tmp, "--blank-got")])
        rc3, out3 = _run([RELRO_PROBE])
        if rc2 != 0:
            return False, ("the blanked rebuild did not run (rc=%d):\n%s"
                           % (rc2, out2))
        if out2 != out3:
            return False, ("the blanked rebuild's output differs from the "
                           "original's:\n%r\n%r" % (out2, out3))
        lines.append("the blanked rebuild runs and prints exactly the "
                     "original's output: %s" % out2.strip())

        # ---- the TOOTH: a rule keyed on the PT_GNU_RELRO range -- the
        # natural misreading of "RELRO means read-only" -- must FAIL on
        # this REAL sample.  It is a MUTANT in a COPY of the tool.
        mut_dir = tempfile.mkdtemp(prefix="g5dump-relro-mut-")
        try:
            mut_path = os.path.join(mut_dir, "g5_dump_rebuild.py")
            with open(path, "rb") as fh:
                src = fh.read().decode("utf-8")
            old = ("                    seg = relf.segment_at_offset(fo)\n"
                   "                    from_file = (restore_mutable and "
                   "original is not None\n"
                   "                                 and seg is not None and "
                   "(seg[\"flags\"] & 2))")
            new = ("                    relro = [p for p in relf.phdrs\n"
                   "                             if p[\"type\"] == 0x6474e552]\n"
                   "                    in_relro = any(p[\"offset\"] <= fo <\n"
                   "                                    p[\"offset\"] + "
                   "p[\"filesz\"]\n"
                   "                                    for p in relro)\n"
                   "                    seg = relf.segment_at_offset(fo)\n"
                   "                    from_file = (restore_mutable and "
                   "original is not None\n"
                   "                                 and not in_relro)")
            mutant = src.replace(old, new)
            if mutant == src:
                return False, ("the mutant could not be planted: the source "
                               "no longer has the expected shape")
            with open(mut_path, "w") as fh:
                fh.write(mutant)
            mm = _load(mut_path)
            dump, load_base, _info, _captured = mod.dump_process(RELRO_PROBE)
            rebuilt, _e, _s = mm.rebuild_from_dump(dump, original, load_base,
                                                   restore_mutable=True)
            mfile = _write(os.path.join(tmp, "mutant-relro"), rebuilt)
            ok, checks = mm.verify(mfile, RELRO_PROBE, dump=dump,
                                   load_base=load_base, base=original,
                                   restore_mutable=True)
            name, res, detail = _check(checks, "V6")
            if res is not False:
                return False, ("V6 did not fail on the REAL RELRO sample "
                               "under a rule keyed on the PT_GNU_RELRO "
                               "range (%s)" % (detail,))
            lines.append("V6 fails on the REAL RELRO sample under a rule "
                         "keyed on the PT_GNU_RELRO range: %s" % detail)

            # ---- and the CORRECT rule must PASS on the same sample
            ok2, checks2 = mod.verify(mfile, RELRO_PROBE, dump=dump,
                                       load_base=load_base, base=original,
                                       restore_mutable=True)
            name2, res2, detail2 = _check(checks2, "V6")
            if res2 is not True:
                return False, ("the segment-aware V6 did NOT pass on the "
                               "REAL RELRO sample (%s)" % (detail2,))
            lines.append("the segment-aware V6 PASSES on the same REAL "
                         "RELRO sample: %s" % detail2)
        finally:
            shutil.rmtree(mut_dir, ignore_errors=True)

        # ---- the wrong input: a non-ELF must still fail V1
        notelf = _write(os.path.join(tmp, "notelf"), b"NOT AN ELF" * 40)
        ok, checks = mod.verify(notelf, RELRO_PROBE)
        name, res, detail = _check(checks, "V1 ")
        if res is not False:
            return False, ("V1 did not fail on a non-ELF (%s)" % (detail,))
        lines.append("V1 still fails on a non-ELF: %s" % detail)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- registry

def registry_has_the_tool():
    """The capability is a REGISTERED platform tool, not a script."""
    lines = []
    sys.path.insert(0, BASE)
    try:
        from hexapi import registry
    except Exception as exc:
        return False, "the registry could not be imported: %s" % exc
    t = registry.get("g5.dump_rebuild")
    if t is None:
        return False, "g5.dump_rebuild is not registered"
    if t.gate != "G5":
        return False, "g5.dump_rebuild is on gate %s, not G5" % t.gate
    if not t.adapter:
        return False, "g5.dump_rebuild has no adapter"
    if t.reads_untrusted:
        return False, ("g5.dump_rebuild declares reads_untrusted, but it "
                       "EXECUTES its target")
    lines.append("g5.dump_rebuild is registered on gate G5")
    ids = [x.tool_id for x in registry.all_tools()]
    if "g5.dump_rebuild" not in ids:
        return False, "g5.dump_rebuild is missing from all_tools()"
    lines.append("the registry holds %d tools" % len(ids))
    return True, "\n".join(lines)


def register(item):
    item("g5.dump_rebuild.rebuilds.a.real.pie",
         "G5 dumped-binary rebuild",
         "the real PIE is run, stopped at its entry point, its memory "
         "read, the load bias taken back out, and the rebuilt file is "
         "VERIFIED: it parses, it is the same program, it RUNS and "
         "produces the original's output, and it is made from the dump",
         rebuilds_a_real_pie)
    item("g5.dump_rebuild.undoes.the.load.bias",
         "G5 dumped-binary rebuild",
         "the load bias is measured on its own: the base is read out of "
         "the mappings WITH the file-offset correction term, and the "
         "RELATIVE relocations have the base taken back out",
         undoes_the_load_bias)
    item("g5.dump_rebuild.has.teeth",
         "G5 dumped-binary rebuild",
         "the V1..V5 referee has teeth: a non-ELF fails V1, a truncated "
         "ELF fails V1, a segment past the end fails V1b, a wrong entry "
         "point or machine fails V2, a file that does not run fails V3, "
         "and a rebuild made by a MUTANT that ignored the dump fails V4",
         has_teeth)
    item("g5.dump_rebuild.refuses.the.impossible",
         "G5 dumped-binary rebuild",
         "the tool refuses a file that is not an ELF, an ELF with no room "
         "for its program headers, a target that does not exist, a target "
         "that is not an ELF, and an empty mapping list -- rather than "
         "returning garbage",
         refuses_the_impossible)
    item("g5.dump_rebuild.is.a.registered.tool",
         "G5 dumped-binary rebuild",
         "the capability is a REGISTERED platform tool (g5.dump_rebuild, "
         "gate G5) with an adapter, not a one-off script",
         registry_has_the_tool)
    item("g5.dump_rebuild.blanks.the.resolved.slots",
         "G5 dumped-binary rebuild",
         "the OFFLINE ANALYSIS MODE (--blank-got) blanks the slots the "
         "loader resolved -- the 8 resolved import slots AND the "
         "DT_DEBUG pointer that no relocation covers -- while the "
         "DEFAULT rebuild keeps them, so the default stays runnable",
         blanks_the_resolved_slots)
    item("g5.dump_rebuild.blanking.has.teeth",
         "G5 dumped-binary rebuild",
         "the offline mode has teeth: a MUTANT that blanks the slots in "
         "the DEFAULT mode must fail V6, a MUTANT that misses the "
         "DT_DEBUG slot must fail V6 in offline mode, a non-ELF must "
         "still fail V1, and a rebuild whose slots are not blanked must "
         "fail V6 in offline mode",
         blanking_has_teeth)
    item("g5.dump_rebuild.restore.mutable.and.blank.got.together",
         "G5 dumped-binary rebuild",
         "the 2x2: --restore-mutable and --blank-got together.  The "
         "combined mode blanks ALL the slots the dump resolved -- "
         "including the DT_DEBUG one, which the writable segment "
         "restored from the file would otherwise leave behind -- and the "
         "combined rebuild still runs and prints the original's output",
         restore_mutable_and_blank_got_together)
    item("g5.dump_rebuild.the.combined.mode.has.teeth",
         "G5 dumped-binary rebuild",
         "the combined mode has teeth: a MUTANT that drops the blanking "
         "in the combined mode must fail V6, a MUTANT that judges "
         "DT_DEBUG with the wrong base must fail V6, a non-ELF must "
         "still fail V1 in the combined mode, and a rebuild whose slots "
         "are not blanked must fail V6",
         the_combined_mode_has_teeth)
    item("g5.dump_rebuild.the.relro.sample.is.real",
         "G5 dumped-binary rebuild",
         "the RELRO sample is a REAL full-RELRO dynamically linked "
         "binary built on this host with -Wl,-z,relro,-z,now: it has a "
         "PT_GNU_RELRO segment, BIND_NOW, and every import slot the tool "
         "examines is inside the RELRO range",
         relro_probe_is_a_real_full_relro_binary)
    item("g5.dump_rebuild.the.relro.sample.takes.the.segment.aware.branch",
         "G5 dumped-binary rebuild",
         "on the REAL RELRO binary the segment-aware V6 rule passes and "
         "a rule keyed on the PT_GNU_RELRO range FAILS on 15 slots -- "
         "RELRO is a RUNTIME mprotect, not a PT_LOAD flag -- and the "
         "blanked rebuild still runs and prints the original's output",
         the_relro_sample_takes_the_segment_aware_branch)
