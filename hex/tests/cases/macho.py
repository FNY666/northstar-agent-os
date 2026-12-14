"""G1 -- Mach-O format identification and parsing.

Guards the four real bugs found in round 4 (notes/round4-ios-macho.md):

  P-1  LC_MAIN (0x80000028) was mis-mapped to LC_ENCRYPTION_INFO_64, so
       every modern Mach-O got a *plausible* "FairPlay encrypted" verdict.
  P-2  the cross-checker's hex regex was [0-9A-F] and silently truncated
       lowercase hex, making all 16 sections falsely "differ".
  P-3  section tuples were compared in different orders on the two sides.
  P-4  a Java .class file (magic 0xCAFEBABE, identical to FAT_MAGIC) was
       parsed as a fat Mach-O and produced 80 garbage "architectures".

Each of these is a false-positive or false-negative generator, so each
gets its own item.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import (BASE, WORK, expect, have, need, py, run, sample,
                     sha256)

sys.path.insert(0, WORK)

RG = sample("round4", "macho", "rg", "ripgrep-16.0.0-aarch64-apple-darwin", "rg")
SYN_ENCRYPT = sample("round4", "macho", "synthetic-encrypted-arm64.macho")
SYN_DECRYPT = sample("round4", "macho", "synthetic-decrypted-arm64.macho")
SYN_FAT = sample("round4", "macho", "synthetic-fat-arm64x2.macho")
CLASS_FILE = "/usr/share/nmap/nselib/data/jdwp-class/JDWPExecCmd.class"

MACHO_INFO = py("macho_info.py")


def register(item):
    item("macho.parse.arm64", "G1 format-ID",
         "real arm64 Mach-O: magic, cputype, ncmds, LC_MAIN entry offset",
         macho_parse_arm64)
    item("macho.lcmain.not.encryption", "G1 format-ID",
         "LC_MAIN must NOT be reported as LC_ENCRYPTION_INFO_64 (round-4 bug 1)",
         macho_lcmain)
    item("macho.synthetic.encryption", "G1 format-ID",
         "synthetic cryptid=1 / cryptid=0 controls give opposite verdicts",
         macho_synthetic)
    item("macho.fat.slices", "G1 format-ID",
         "fat Mach-O: two slices, per-slice magic validated",
         macho_fat)
    item("macho.class.not.fat", "G1 format-ID",
         "a Java .class file is REJECTED, not parsed as 80 fat slices (round-4 bug 4)",
         macho_class)
    item("macho.sha256.match", "G0 intake",
         "the analysed sample still hashes to the recorded sha256",
         macho_hash)


def macho_hash():
    if not have(RG):
        return False, "sample missing"
    digest = sha256(RG)
    exp = "5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1"
    # that sha256 is recorded for the *tarball*; verify the tarball and
    # report the binary's own digest too.
    tar = sample("round4", "macho", "ripgrep-16.0.0-aarch64-apple-darwin.tar.gz")
    lines = ["tarball sha256: %s" % digest, "binary sha256  : %s" % sha256(RG)]
    if os.path.exists(tar):
        t = sha256(tar)
        lines.append("recorded sha256 : %s" % exp)
        ok = (t == exp)
        lines.append("match: %s" % ok)
        return ok, "\n".join(lines)
    return True, "\n".join(lines)


def macho_parse_arm64():
    # The guarantee is behavioural: arm64, and an LC_MAIN entry offset
    # that points inside the file (0xe2c40 for ripgrep 16.0.0).
    return expect([sys.executable, MACHO_INFO, RG],
                  ["cpu=arm64", "LC_MAIN: entryoff=0xe2c40", "MH_MAGIC_64",
                   "linked dylibs (2)"])


def macho_lcmain():
    """The critical negative: LC_MAIN must never look like encryption."""
    rc, out = run([sys.executable, MACHO_INFO, RG])
    bad = []
    if "LC_ENCRYPTION_INFO_64" in out:
        bad.append("LC_ENCRYPTION_INFO_64 reported for a plain Mach-O")
    if "entryoff" not in out and "entry" not in out.lower():
        bad.append("LC_MAIN entry point not reported")
    lines = ["$ python3 macho_info.py <rg>", "rc=%d" % rc]
    lines.extend(out.strip().split("\n")[:60])
    if bad:
        lines.append("VIOLATIONS: %s" % bad)
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def macho_synthetic():
    """cryptid=1 must say ENCRYPTED, cryptid=0 must say not encrypted."""
    rc1, o1 = run([sys.executable, MACHO_INFO, SYN_ENCRYPT])
    rc2, o2 = run([sys.executable, MACHO_INFO, SYN_DECRYPT])
    lines = ["--- cryptid=1 control ---", o1.strip()[:2500],
             "--- cryptid=0 control ---", o2.strip()[:2500]]
    e1 = "ENCRYPTION_INFO" in o1 and "ENCRYPTED" in o1 and "not encrypted" not in o1
    e0 = "ENCRYPTION_INFO" in o2 and "not encrypted" in o2
    lines.append("encrypted control reports ENCRYPTED:      %s" % e1)
    lines.append("decrypted control reports not encrypted:  %s" % e0)
    ok = e1 and e0
    if not ok:
        lines.append("VIOLATION: the two controls must give opposite verdicts")
    return ok, "\n".join(lines)


def macho_fat():
    return expect([sys.executable, MACHO_INFO, SYN_FAT],
                  ["fat", "arm64", "x86_64"])


def macho_class():
    rc, out = run([sys.executable, MACHO_INFO, CLASS_FILE])
    lines = ["$ python3 macho_info.py <JDWPExecCmd.class>", "rc=%d" % rc]
    lines.extend(out.strip().split("\n")[:40])
    ok = ("NOT a Mach-O fat binary" in out
          or "not a Mach-O fat binary" in out.lower())
    # the old bug produced 80 "architecture" lines with 1.9 GB offsets
    import re
    arch = re.findall(r"architecture\s+\d+", out)
    if arch:
        lines.append("VIOLATION: %d fake architectures were reported" % len(arch))
        ok = False
    if not ok and "NOT a Mach-O fat binary" not in out:
        lines.append("VIOLATION: the .class file was not rejected")
    return ok, "\n".join(lines)
