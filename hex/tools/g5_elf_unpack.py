#!/usr/bin/env python3
"""G5 -- ELF UNPACKING and OEP RECOVERY.

The gap (work/gaps.jsonl):

    G5-elf-unpacking-and-oep-recovery
    "ELF unpacking and OEP recovery"

WHAT THIS IS
------------
A packed ELF hides its original entry point.  An analyst who wants the
OEP (Original Entry Point) -- the address the program actually starts
at -- has to unpack the file first, because the packed bytes do not
contain the original entry point in readable form.

THE MEASURED FACT THIS TOOL IS BUILT ON
---------------------------------------
UPX stores the original ELF header COMPRESSED inside the packed file.
That is easy to get wrong: the packed file's first bytes LOOK like an
ELF header, and a reader that trusts them reads a garbage e_entry.

MEASURED on this host (aarch64, gcc 15.2, upx 4.2.4), a small PIE
built with `gcc -O0` and packed with `upx -1`:

  * the packed file's `l_info` sits at `e_phoff + e_phnum*e_phentsize`
    (offset 0xe8 for a 3-program-header file) and holds the magic
    "UPX!" at l_info+4;
  * the ORIGINAL e_entry is 0x680 (`readelf -h` on the unpacked file);
  * the packed file's stored header at offset 0x110 DIVERGES from the
    original header from byte 8 onward -- it is compressed data, not a
    header -- and the e_entry read out of it is `0xbec0590a00381323`,
    pure garbage;
  * the packed file's own e_entry is 0x309a4, the ADDRESS OF THE UPX
    STUB, not the program's entry point;
  * `upx -d` reproduces the original file BYTE-FOR-BYTE (`cmp` says
    identical), so the unpacked e_entry IS the original entry point.

So the file-level OEP is exactly recoverable -- but ONLY from the
unpacked file.  This tool therefore:

  1. identifies the packer from the file's OWN bytes (the "UPX!" magic
     in `l_info`), not from the file's name or extension;
  2. parses the UPX block structure (`p_info`, `b_info`) so the report
     says what the packer did;
  3. unpacks with `upx -d` into a directory of its own;
  4. reads the OEP from the UNPACKED ELF header and CHECKS that it lies
     inside an executable PT_LOAD segment -- an entry point outside
     every executable segment is a misread, not an OEP;
  5. verifies the unpacked file is a well-formed ELF and, when the
     pre-pack original is available, that unpacking is byte-identical
     to it.

THE VERDICT IS HONEST
---------------------
  PACKED       the file carries the UPX magic and was unpacked
  NOT_PACKED   the file is an ELF but carries no UPX magic
  UNPACKED     the file is an ELF with no packer magic; its e_entry is
               already its own entry point
  UNAVAILABLE  `upx` is not installed, so the OEP could not be
               recovered -- a statement about the host, NOT a failure
  FAILED       upx ran and refused; the reason is in the report

An UNAVAILABLE tool is not a pass and not a fail, and the report keeps
those in different fields so neither can be read as the other.

Usage:
  python3 g5_elf_unpack.py FILE [--outdir DIR] [--json out.json]
                                [--original PREPACKED]

The module is importable: `detect_upx()`, `parse_blocks()`, `unpack()`,
`read_entry()`, `analyze()`.
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

ELF_MAGIC = b"\x7fELF"
UPX_MAGIC = b"UPX!"

PACKED = "PACKED"
NOT_PACKED = "NOT_PACKED"
UNPACKED = "UNPACKED"
UNAVAILABLE = "UNAVAILABLE"
FAILED = "FAILED"

# method ids used by UPX (see upx src/packhead.cpp)
METHOD_NAMES = {2: "NRV2B", 3: "NRV2D", 4: "NRV2E", 14: "LZMA", 15: "ZSTD"}


class UnpackError(Exception):
    """The file could not be unpacked."""


# ------------------------------------------------------------------ ELF

def read_elf_header(data):
    """Parse the ELF header.  Returns a dict; raises UnpackError."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise UnpackError("not an ELF file")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise UnpackError("unknown ELF class %d" % ei_class)
    if ei_data not in (1, 2):
        raise UnpackError("unknown ELF data encoding %d" % ei_data)
    end = "<" if ei_data == 1 else ">"
    is64 = (ei_class == 2)
    if is64:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum) = struct.unpack_from(
            end + "HHIQQQIHHH", data, 16)
    else:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
         e_ehsize, e_phentsize, e_phnum) = struct.unpack_from(
            end + "HHIIIIIHHHH", data, 16)
    return dict(bits=64 if is64 else 32, endian="little" if ei_data == 1
                else "big", e_type=e_type, e_machine=e_machine,
                e_entry=e_entry, e_phoff=e_phoff, e_shoff=e_shoff,
                e_ehsize=e_ehsize, e_phentsize=e_phentsize,
                e_phnum=e_phnum)


def read_phdrs(data, hdr):
    """Parse the program headers.  Returns a list of dicts."""
    end = "<" if hdr["endian"] == "little" else ">"
    out = []
    off = hdr["e_phoff"]
    for i in range(hdr["e_phnum"]):
        base = off + i * hdr["e_phentsize"]
        if base + hdr["e_phentsize"] > len(data):
            break
        if hdr["bits"] == 64:
            (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz,
             p_memsz, p_align) = struct.unpack_from(
                end + "IIQQQQQQ", data, base)
        else:
            (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
             p_flags, p_align) = struct.unpack_from(
                end + "IIIIIIII", data, base)
        out.append(dict(index=i, type=p_type, flags=p_flags, offset=p_offset,
                        vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz,
                        align=p_align))
    return out


PT_LOAD = 1
PF_X = 0x1


def executable_loads(phdrs):
    """The PT_LOAD segments that carry the X flag."""
    return [p for p in phdrs
            if p["type"] == PT_LOAD and (p["flags"] & PF_X)]


def entry_in_executable_load(entry, phdrs):
    """True iff `entry` lies inside an executable PT_LOAD.

    An ELF entry point outside every executable segment is a misread.
    """
    for p in executable_loads(phdrs):
        if p["vaddr"] <= entry < p["vaddr"] + p["memsz"]:
            return True
    return False


def read_entry(path):
    """The entry point of the ELF at `path`, with the segments around it."""
    with open(path, "rb") as fh:
        data = fh.read()
    hdr = read_elf_header(data)
    phdrs = read_phdrs(data, hdr)
    return hdr["e_entry"], phdrs


# ------------------------------------------------------------------ UPX

def l_info_offset(hdr):
    """Where UPX's `l_info` sits: right after the program headers."""
    return hdr["e_phoff"] + hdr["e_phnum"] * hdr["e_phentsize"]


def detect_upx(data):
    """Identify the UPX packer from the file's OWN bytes.

    Returns None when the file is not UPX-packed, else a dict with the
    parsed `l_info` / `p_info` and the offset of the magic.
    """
    try:
        hdr = read_elf_header(data)
    except UnpackError:
        return None
    off = l_info_offset(hdr)
    if off + 12 > len(data):
        return None
    magic = data[off + 4:off + 8]
    if magic != UPX_MAGIC:
        return None
    end = "<" if hdr["endian"] == "little" else ">"
    l_checksum, l_magic, l_lsize, l_version, l_format = struct.unpack_from(
        end + "IIHBB", data, off)
    p_off = off + 12
    p_progid, p_filesize, p_blocksize = struct.unpack_from(
        end + "III", data, p_off)
    tail = data.rfind(UPX_MAGIC)
    return dict(l_info_offset=off, l_checksum=l_checksum,
                l_lsize=l_lsize, l_version=l_version, l_format=l_format,
                p_info_offset=p_off, p_progid=p_progid,
                p_filesize=p_filesize, p_blocksize=p_blocksize,
                tail_magic_offset=tail if tail >= 0 else None,
                packed_entry=hdr["e_entry"])


def parse_blocks(data, info):
    """Parse the `b_info` block chain that follows `p_info`.

    Each block is 12 bytes: sz_unc(4) sz_cpr(4) method(1) ftid(1)
    cto8(1) extra(1), followed by sz_cpr bytes of compressed data.
    """
    end = "<" if info.get("endian", "little") == "little" else ">"
    off = info["p_info_offset"] + 12
    blocks = []
    while off + 12 <= len(data):
        sz_unc, sz_cpr = struct.unpack_from(end + "II", data, off)
        method = data[off + 8]
        ftid = data[off + 9]
        cto8 = data[off + 10]
        extra = data[off + 11]
        if sz_unc == 0 and sz_cpr == 0:
            break
        if off + 12 + sz_cpr > len(data):
            break
        blocks.append(dict(index=len(blocks), offset=off, sz_unc=sz_unc,
                           sz_cpr=sz_cpr, method=method,
                           method_name=METHOD_NAMES.get(method, "method%d" % method),
                           ftid=ftid, cto8=cto8, extra=extra))
        off += 12 + sz_cpr
    return blocks


# ------------------------------------------------------------------ unpack

def find_upx():
    """The upx binary, or None."""
    return shutil.which("upx")


def unpack(packed_path, out_path):
    """Unpack `packed_path` into `out_path` with `upx -d`.

    Raises UnpackError when upx is missing or refuses.
    """
    upx = find_upx()
    if upx is None:
        raise UnpackError("upx is not installed: the OEP could not be "
                          "recovered")
    if os.path.exists(out_path):
        os.unlink(out_path)
    cmd = [upx, "-d", "-o", out_path, packed_path]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        raise UnpackError("upx timed out after 300s")
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0 or not os.path.exists(out_path):
        raise UnpackError("upx exited %d: %s" % (r.returncode,
                                                 out.strip()[:400]))
    return out_path


def files_equal(a, b):
    """Byte-identical comparison."""
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
    except OSError:
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca = fa.read(1 << 20)
            cb = fb.read(1 << 20)
            if ca != cb:
                return False
            if not ca:
                return True


# ------------------------------------------------------------------ report

def analyze(path, outdir=None, original=None):
    """Analyse the ELF at `path`.  Returns a report dict."""
    if not os.path.isfile(path):
        raise UnpackError("no such file: %s" % path)
    with open(path, "rb") as fh:
        data = fh.read()

    report = dict(path=path, size=len(data), verdict=None, oep=None,
                  oep_source=None, packed=False, unpacked_path=None,
                  reason=None, roundtrip=None, blocks=[])

    try:
        hdr = read_elf_header(data)
    except UnpackError as ex:
        report["verdict"] = FAILED
        report["reason"] = str(ex)
        return report

    report["elf"] = dict(bits=hdr["bits"], machine=hdr["e_machine"],
                         e_type=hdr["e_type"], e_entry=hdr["e_entry"])

    info = detect_upx(data)
    if info is None:
        # Not packed: its own entry point IS its entry point.
        report["verdict"] = UNPACKED
        report["oep"] = hdr["e_entry"]
        report["oep_source"] = "the file's own ELF header"
        phdrs = read_phdrs(data, hdr)
        report["oep_in_executable_segment"] = entry_in_executable_load(
            hdr["e_entry"], phdrs)
        return report

    report["packed"] = True
    report["upx"] = info
    report["blocks"] = parse_blocks(data, dict(info, endian=hdr["endian"]))
    report["packed_entry"] = hdr["e_entry"]
    report["packed_entry_is_stub"] = True

    if find_upx() is None:
        report["verdict"] = UNAVAILABLE
        report["reason"] = ("upx is not installed: the OEP of a packed ELF "
                            "is NOT recoverable from the packed bytes (the "
                            "original header is stored compressed), so it "
                            "was not recovered")
        return report

    tmpdir = outdir or tempfile.mkdtemp(prefix="g5-unpack-")
    os.makedirs(tmpdir, exist_ok=True)
    out_path = os.path.join(tmpdir, os.path.basename(path) + ".unpacked")
    try:
        unpack(path, out_path)
    except UnpackError as ex:
        report["verdict"] = FAILED
        report["reason"] = str(ex)
        return report

    report["unpacked_path"] = out_path
    try:
        entry, phdrs = read_entry(out_path)
    except UnpackError as ex:
        report["verdict"] = FAILED
        report["reason"] = ("the unpacked file is not a usable ELF: %s" % ex)
        return report

    report["oep"] = entry
    report["oep_source"] = "the unpacked ELF header (e_entry)"
    report["oep_in_executable_segment"] = entry_in_executable_load(entry,
                                                                   phdrs)
    report["unpacked_executable_segments"] = [
        dict(vaddr=p["vaddr"], memsz=p["memsz"], flags=p["flags"])
        for p in executable_loads(phdrs)]

    if not report["oep_in_executable_segment"]:
        report["verdict"] = FAILED
        report["reason"] = ("the recovered entry point %#x lies in no "
                            "executable PT_LOAD segment: it is a misread, "
                            "not an OEP" % entry)
        return report

    if original:
        report["roundtrip"] = files_equal(original, out_path)
        if not report["roundtrip"]:
            report["reason"] = ("the unpacked file differs from the "
                                "pre-pack original: the unpack is not "
                                "faithful")

    report["verdict"] = PACKED
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("file")
    ap.add_argument("--outdir", default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--original", default=None,
                    help="the pre-pack original, for a round-trip check")
    args = ap.parse_args(argv)

    try:
        report = analyze(args.file, outdir=args.outdir,
                          original=args.original)
    except UnpackError as ex:
        report = dict(path=args.file, verdict=FAILED, reason=str(ex))
        print("FAILED: %s" % ex, file=sys.stderr)
        return 1

    print("file:     %s" % report["path"])
    print("verdict:  %s" % report["verdict"])
    if report.get("oep") is not None:
        print("OEP:      %#x (%s)" % (report["oep"], report["oep_source"]))
    if report.get("packed_entry") is not None:
        print("packed e_entry: %#x (the UPX stub, not the program's)"
              % report["packed_entry"])
    if report.get("blocks"):
        print("blocks:   %d" % len(report["blocks"]))
        for b in report["blocks"]:
            print("  [%d] unc=%d cpr=%d method=%s" %
                  (b["index"], b["sz_unc"], b["sz_cpr"], b["method_name"]))
    if report.get("roundtrip") is not None:
        print("round-trip identical to the original: %s"
              % report["roundtrip"])
    if report.get("reason"):
        print("reason:   %s" % report["reason"])

    if args.json:
        d = os.path.dirname(os.path.abspath(args.json))
        if d:
            os.makedirs(d, exist_ok=True)
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        print("json:     %s" % args.json)

    return 0 if report["verdict"] in (PACKED, UNPACKED) else 1


if __name__ == "__main__":
    sys.exit(main())
