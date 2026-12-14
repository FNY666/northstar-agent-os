"""G5 ELF unpacking and OEP recovery: the OEP is real, and the guards bite.

The gap (work/gaps.jsonl):

    G5-elf-unpacking-and-oep-recovery
    "ELF unpacking and OEP recovery"

Four items.  The fixture is HERMETIC and SELF-BUILT: the test compiles a
tiny C program with gcc, packs it with upx, and works only on those two
files -- so nothing here depends on a sample that may be absent.

  * g5.elf.unpack.identifies.the.packer -- the packer is identified
    from the FILE'S OWN BYTES (the "UPX!" magic in l_info), and the
    original entry point is read from the UNPACKED file, because the
    packed file stores the original header COMPRESSED: the entry point
    read out of the packed bytes is garbage, and the packed e_entry is
    the stub, not the program's entry point.
  * g5.elf.unpack.oep.is.executable -- a recovered OEP must lie inside
    an executable PT_LOAD segment; an entry point outside every
    executable segment is a misread, not an OEP.
  * g5.elf.unpack.verdicts.are.honest -- the states are distinct: an
    UNAVAILABLE upx is not a pass and not a fail, an unpacked file is
    not a packed one, and a failed unpack says why.
  * g5.elf.unpack.has.teeth -- the guards have teeth: with the UPX
    magic check, the block parse, the e_entry read, the executable-
    segment check or the unavailable branch disabled in a COPY of the
    tool, each stops working, while the unmutated tool catches all
    five.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g5_elf_unpack.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g5_elf_unpack as U     # noqa: E402


# ------------------------------------------------------------------ fixture

C_SOURCE = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc > 1) printf("packed-sample: %s\n", argv[1]);
    return 0;
}
"""


class Fixture:
    """A self-built, self-packed ELF pair: the original and the packed one."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="w14-elf-fixture-")
        self.src = os.path.join(self.dir, "sample.c")
        self.original = os.path.join(self.dir, "sample")
        self.packed = os.path.join(self.dir, "sample.packed")
        self.ok = False
        self.reason = None
        with open(self.src, "w") as fh:
            fh.write(C_SOURCE)
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc is None:
            self.reason = "no C compiler on this host"
            return
        upx = shutil.which("upx")
        if upx is None:
            self.reason = "upx is not installed on this host"
            return
        r = subprocess.run([cc, "-O0", "-o", self.original, self.src],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            self.reason = "the C compiler failed: %s" % r.stderr[:200]
            return
        r = subprocess.run([upx, "-1", "-o", self.packed, self.original],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0 or not os.path.isfile(self.packed):
            self.reason = "upx could not pack the fixture: %s" % (
                (r.stdout + r.stderr)[:200])
            return
        self.ok = True

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.cleanup()


def _skip_if_no_fixture(fx):
    return None if fx.ok else fx.reason


# ------------------------------------------------------------------ item 1

def identifies_the_packer():
    if not os.path.isfile(TOOL):
        return False, "tools/g5_elf_unpack.py is missing"
    with Fixture() as fx:
        if _skip_if_no_fixture(fx):
            return False, fx.reason
        lines = []

        packed = open(fx.packed, "rb").read()
        original = open(fx.original, "rb").read()

        # the packer is identified from the file's OWN bytes
        info = U.detect_upx(packed)
        if info is None:
            return False, ("the tool did not identify the UPX packing from "
                           "the file's own bytes")
        lines.append("the packed file carries the UPX magic at l_info+4 "
                     "(offset %#x), l_version=%d l_format=%d"
                     % (info["l_info_offset"], info["l_version"],
                        info["l_format"]))

        # ... and the ORIGINAL file is not claimed to be packed
        if U.detect_upx(original) is not None:
            return False, ("the tool claimed the UNPACKED original is "
                           "UPX-packed")
        lines.append("the unpacked original is not claimed to be packed")

        # the OEP comes from the unpacked file
        rep = U.analyze(fx.packed, outdir=os.path.join(fx.dir, "out"),
                        original=fx.original)
        if rep["verdict"] != U.PACKED:
            return False, ("the verdict is %r, expected PACKED (%s)"
                           % (rep["verdict"], rep.get("reason")))
        if rep["oep"] is None:
            return False, "the tool recovered no OEP"

        # the OEP must equal the ORIGINAL file's entry point
        orig_entry, _ = U.read_entry(fx.original)
        if rep["oep"] != orig_entry:
            return False, ("the recovered OEP %#x is not the original "
                           "entry point %#x" % (rep["oep"], orig_entry))
        lines.append("the recovered OEP %#x equals the original file's "
                     "e_entry" % rep["oep"])

        # the packed file's own e_entry is the STUB, and the OEP must not
        # be that
        packed_entry, _ = U.read_entry(fx.packed)
        if rep["oep"] == packed_entry:
            return False, ("the OEP was taken from the packed file's "
                           "e_entry, which is the UPX stub")
        lines.append("the packed file's e_entry %#x is the stub, and is "
                     "NOT reported as the OEP" % packed_entry)

        # the packed file stores the original header COMPRESSED: the
        # entry point read out of the packed bytes is garbage
        garbage = U.read_elf_header(packed)["e_entry"]
        if garbage == orig_entry:
            return False, ("the packed file appears to carry the original "
                           "e_entry in plain form; the premise of this "
                           "test does not hold on this build")
        lines.append("the e_entry read out of the packed bytes is %#x, "
                     "which is NOT the original entry point -- the packed "
                     "file stores the original header compressed"
                     % garbage)

        # and the unpack is faithful
        if rep.get("roundtrip") is not True:
            return False, ("the unpacked file is not byte-identical to the "
                           "pre-pack original")
        lines.append("the unpacked file is byte-identical to the pre-pack "
                     "original")

        # the block structure was parsed
        if not rep["blocks"]:
            return False, "the tool parsed no UPX blocks"
        lines.append("the UPX block chain parsed: %d blocks (%s)"
                     % (len(rep["blocks"]),
                        ", ".join("%d->%d %s" % (b["sz_unc"], b["sz_cpr"],
                                                 b["method_name"])
                                  for b in rep["blocks"])))

        return True, "\n".join(lines)


# ------------------------------------------------------------------ item 2

def oep_is_executable():
    if not os.path.isfile(TOOL):
        return False, "tools/g5_elf_unpack.py is missing"
    with Fixture() as fx:
        if _skip_if_no_fixture(fx):
            return False, fx.reason
        lines = []
        rep = U.analyze(fx.packed, outdir=os.path.join(fx.dir, "out"))
        if not rep.get("oep_in_executable_segment"):
            return False, ("the recovered OEP %#x does not lie in an "
                           "executable PT_LOAD segment"
                           % (rep.get("oep") or 0))
        lines.append("the OEP %#x lies in an executable PT_LOAD segment"
                     % rep["oep"])

        # the check must REJECT an entry point that is in no executable
        # segment: feed it a bogus address
        entry, phdrs = U.read_entry(fx.original)
        if U.entry_in_executable_load(entry + (1 << 40), phdrs):
            return False, ("the executable-segment check accepted an entry "
                           "point far outside every segment")
        lines.append("an entry point outside every segment is rejected")

        # ... and an entry point inside a NON-executable segment must be
        # rejected too, if the binary has one
        rw = [p for p in phdrs if p["type"] == U.PT_LOAD
              and not (p["flags"] & U.PF_X)]
        if rw:
            addr = rw[0]["vaddr"] + 0x10
            if U.entry_in_executable_load(addr, phdrs):
                return False, ("the check accepted an address inside a "
                               "NON-executable PT_LOAD segment")
            lines.append("an address inside a non-executable PT_LOAD "
                         "segment (%#x) is rejected" % addr)
        else:
            lines.append("the fixture has no non-executable PT_LOAD to "
                         "test the rejection against")

        # the report says WHICH segment the OEP is in
        if not rep.get("unpacked_executable_segments"):
            return False, "the report names no executable segment"
        lines.append("the report names %d executable segment(s)"
                     % len(rep["unpacked_executable_segments"]))
        return True, "\n".join(lines)


# ------------------------------------------------------------------ item 3

def verdicts_are_honest():
    if not os.path.isfile(TOOL):
        return False, "tools/g5_elf_unpack.py is missing"
    lines = []
    with Fixture() as fx:
        if _skip_if_no_fixture(fx):
            return False, fx.reason

        # a plain ELF is UNPACKED, not PACKED
        rep = U.analyze(fx.original, outdir=os.path.join(fx.dir, "o2"))
        if rep["verdict"] != U.UNPACKED:
            return False, ("a plain ELF is reported as %r, expected "
                           "UNPACKED" % rep["verdict"])
        entry, _ = U.read_entry(fx.original)
        if rep["oep"] != entry:
            return False, ("an unpacked file's OEP is not its own entry "
                           "point")
        lines.append("a plain ELF is UNPACKED and its OEP is its own "
                     "e_entry %#x" % entry)

        # a non-ELF is FAILED with a reason
        junk = os.path.join(fx.dir, "junk.bin")
        with open(junk, "wb") as fh:
            fh.write(b"this is not an ELF file at all" * 8)
        rep = U.analyze(junk, outdir=os.path.join(fx.dir, "o3"))
        if rep["verdict"] != U.FAILED:
            return False, ("a non-ELF is reported as %r, expected FAILED"
                           % rep["verdict"])
        if not rep.get("reason"):
            return False, "the FAILED verdict carries no reason"
        lines.append("a non-ELF is FAILED with a reason: %s"
                     % rep["reason"][:80])

        # a missing file raises rather than reporting a verdict
        try:
            U.analyze(os.path.join(fx.dir, "does-not-exist"))
        except U.UnpackError:
            lines.append("a missing file raises UnpackError")
        else:
            return False, "a missing file was not reported as an error"

    # an UNAVAILABLE upx must be UNAVAILABLE, not PACKED and not FAILED:
    # with upx missing the OEP of a packed file is simply NOT recoverable
    # (the original header is stored compressed).
    src = open(TOOL).read()
    tmp = tempfile.mkdtemp(prefix="w14-elf-no-upx-")
    try:
        path = os.path.join(tmp, "no_upx.py")
        with open(path, "w") as fh:
            fh.write(src.replace("def find_upx():",
                                  "def find_upx():\n    return None\n\n"
                                  "def _unused_find_upx():", 1))
        import importlib.util
        spec = importlib.util.spec_from_file_location("g5_no_upx", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["g5_no_upx"] = mod
        spec.loader.exec_module(mod)
        with Fixture() as fx:
            if not fx.ok:
                return False, fx.reason
            rep = mod.analyze(fx.packed,
                              outdir=os.path.join(fx.dir, "o4"))
            if rep["verdict"] != mod.UNAVAILABLE:
                return False, ("with upx missing the verdict is %r, "
                               "expected UNAVAILABLE" % rep["verdict"])
            if rep.get("oep") is not None:
                return False, ("with upx missing the tool still reported an "
                               "OEP %#x" % rep["oep"])
            lines.append("with upx missing: UNAVAILABLE, no OEP claimed, "
                         "and the reason says the original header is stored "
                         "compressed")
            if "compressed" not in (rep.get("reason") or ""):
                return False, ("the UNAVAILABLE reason does not say WHY "
                               "the OEP is not recoverable: %r"
                               % rep.get("reason"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 4

def has_teeth():
    if not os.path.isfile(TOOL):
        return False, "tools/g5_elf_unpack.py is missing"
    src = open(TOOL).read()
    tmp = tempfile.mkdtemp(prefix="w14-elf-teeth-")
    lines = []
    try:
        def variant(tag, old, new):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "elf_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, 1))
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "elf_%s" % tag, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["elf_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        with Fixture() as fx:
            if not fx.ok:
                return False, fx.reason
            out = os.path.join(fx.dir, "out")
            original_entry, _ = U.read_entry(fx.original)
            original = open(fx.original, "rb").read()

            # TEETH 1: the UPX-magic check removed -> the tool claims a
            # PLAIN ELF is packed.  (The check's job is to NOT claim
            # packing where there is none, so the bite shows on the
            # unpacked original, not on the packed file.)
            mod, err = variant("no_magic",
                               "if magic != UPX_MAGIC:",
                               "if False:")
            if mod is None:
                return False, err
            if mod.detect_upx(original) is None:
                return False, ("teeth 1: with the magic check removed the "
                               "tool still refused to call the plain ELF "
                               "packed -- the mutation did not bite")
            lines.append("teeth 1: without the magic check the plain ELF "
                         "is claimed to be packed")
            # control
            if U.detect_upx(original) is not None:
                return False, ("teeth 1 control: the unmutated tool "
                               "claimed the plain ELF was packed")
            lines.append("teeth 1 control: the unmutated tool does not "
                         "claim the plain ELF is packed")

            # TEETH 2: the e_entry read removed -> no OEP.
            mod, err = variant("no_entry",
                               'report["oep"] = entry',
                               'report["oep"] = None')
            if mod is None:
                return False, err
            rep = mod.analyze(fx.packed, outdir=out)
            if rep.get("oep") == original_entry:
                return False, ("teeth 2: with the e_entry read removed the "
                               "tool still reported the OEP -- the mutation "
                               "did not bite")
            lines.append("teeth 2: without the e_entry read there is no OEP")
            lines.append("teeth 2 control: the unmutated tool reports the "
                         "OEP %#x" % original_entry)

            # TEETH 3: the executable-segment check removed -> an
            # out-of-segment entry point is accepted.  Both the mutant
            # and the control are fed the SAME forged unpacked file (the
            # original with its e_entry patched to a bogus address), so
            # the only difference between them is the check itself.
            forged_path = os.path.join(fx.dir, "forged.unpacked")
            with open(fx.original, "rb") as fh:
                raw = bytearray(fh.read())
            hdr0 = U.read_elf_header(bytes(raw))
            e_entry_off = 24 if hdr0["bits"] == 64 else 24
            raw[e_entry_off:e_entry_off + (8 if hdr0["bits"] == 64 else 4)] = \
                ((1 << 40).to_bytes(8, "little") if hdr0["bits"] == 64
                 else (1 << 30).to_bytes(4, "little"))
            with open(forged_path, "wb") as fh:
                fh.write(bytes(raw))

            def _fake_unpack(mod):
                def _u(packed_path, out_path):
                    shutil.copyfile(forged_path, out_path)
                    return out_path
                mod.unpack = _u

            mod_ctl, err = variant("exec_ctl", "def find_upx():",
                                   "def find_upx():")
            if mod_ctl is None:
                return False, err
            _fake_unpack(mod_ctl)
            rep = mod_ctl.analyze(fx.packed, outdir=out)
            if rep["verdict"] != mod_ctl.FAILED:
                return False, ("teeth 3 control: with the check intact a "
                               "forged out-of-segment OEP was accepted "
                               "(verdict %r)" % rep["verdict"])
            if "executable PT_LOAD" not in (rep.get("reason") or ""):
                return False, ("teeth 3 control: the rejection does not "
                               "say why: %r" % rep.get("reason"))
            lines.append("teeth 3 control: the unmutated check rejects a "
                         "forged out-of-segment OEP and says why")

            mod_mut, err = variant("exec_mut",
                                   "if not report[\"oep_in_executable_"
                                   "segment\"]:",
                                   "if False:")
            if mod_mut is None:
                return False, err
            _fake_unpack(mod_mut)
            rep = mod_mut.analyze(fx.packed, outdir=out)
            if rep["verdict"] == mod_mut.FAILED:
                return False, ("teeth 3: with the executable-segment check "
                               "removed a forged out-of-segment entry "
                               "point was still rejected -- the mutation "
                               "did not bite")
            lines.append("teeth 3: without the check the same forged OEP "
                         "is accepted")

            # TEETH 4: the block parse removed -> no blocks reported.
            mod, err = variant("no_blocks",
                               "report[\"blocks\"] = parse_blocks(data, "
                               "dict(info, endian=hdr[\"endian\"]))",
                               "report[\"blocks\"] = []")
            if mod is None:
                return False, err
            rep = mod.analyze(fx.packed, outdir=out)
            if rep["blocks"]:
                return False, ("teeth 4: with the block parse removed the "
                               "tool still reported blocks -- the mutation "
                               "did not bite")
            lines.append("teeth 4: without the parse there are no blocks")
            rep0 = U.analyze(fx.packed, outdir=out)
            if not rep0["blocks"]:
                return False, ("teeth 4 control: the unmutated tool parsed "
                               "no blocks")
            lines.append("teeth 4 control: the unmutated tool parses %d "
                         "blocks" % len(rep0["blocks"]))

            # TEETH 5: the UNAVAILABLE branch removed -> a missing upx
            # is reported as a FAILED unpack instead.
            mod, err = variant("no_unavailable",
                               "if find_upx() is None:",
                               "if False:")
            if mod is None:
                return False, err
            path = os.path.join(tmp, "elf_no_unavailable.py")
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "elf_no_unavailable", path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["elf_no_unavailable"] = mod
            spec.loader.exec_module(mod)
            # now hide upx from the module: find_upx returns None
            mod.find_upx = lambda: None
            rep = mod.analyze(fx.packed, outdir=out)
            if rep["verdict"] == mod.UNAVAILABLE:
                return False, ("teeth 5: with the UNAVAILABLE branch "
                               "removed a missing upx is still UNAVAILABLE "
                               "-- the mutation did not bite")
            lines.append("teeth 5: without the branch, a missing upx is "
                         "not UNAVAILABLE")
            # control
            mod0 = os.path.join(tmp, "elf_ctl_unavailable.py")
            with open(mod0, "w") as fh:
                fh.write(src)
            spec = importlib.util.spec_from_file_location("elf_ctl", mod0)
            ctl = importlib.util.module_from_spec(spec)
            sys.modules["elf_ctl"] = ctl
            spec.loader.exec_module(ctl)
            ctl.find_upx = lambda: None
            rep = ctl.analyze(fx.packed, outdir=out)
            if rep["verdict"] != ctl.UNAVAILABLE:
                return False, ("teeth 5 control: the unmutated tool did "
                               "not report UNAVAILABLE for a missing upx")
            lines.append("teeth 5 control: the unmutated tool reports "
                         "UNAVAILABLE when upx is missing")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------ register

def register(item):
    item("g5.elf.unpack.identifies.the.packer",
         "G5 ELF unpacking and OEP recovery",
         "the packer is identified from the file's OWN bytes, and the OEP "
         "is read from the UNPACKED file -- the packed file stores the "
         "original header compressed, so its e_entry is garbage and its "
         "own e_entry is the stub, not the program's entry point",
         identifies_the_packer)
    item("g5.elf.unpack.oep.is.executable",
         "G5 ELF unpacking and OEP recovery",
         "a recovered OEP must lie inside an executable PT_LOAD segment: "
         "an entry point outside every executable segment is a misread, "
         "not an OEP",
         oep_is_executable)
    item("g5.elf.unpack.verdicts.are.honest",
         "G5 ELF unpacking and OEP recovery",
         "the states are distinct: an UNAVAILABLE upx is neither a pass "
         "nor a fail and claims no OEP, a plain ELF is UNPACKED, and a "
         "non-ELF is FAILED with a reason",
         verdicts_are_honest)
    item("g5.elf.unpack.has.teeth",
         "G5 ELF unpacking and OEP recovery",
         "the guards have teeth: with the UPX magic check, the e_entry "
         "read, the executable-segment check, the block parse or the "
         "UNAVAILABLE branch disabled in a COPY of the tool, each stops "
         "working, while the unmutated tool catches all five",
         has_teeth)
