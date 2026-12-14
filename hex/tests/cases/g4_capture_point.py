#!/usr/bin/env python3
"""G4 -- the capture point is derived from the FULL symbol table.

THE FAULT THIS CASE EXISTS FOR
------------------------------
MEASURED (2026-12-05, guest run 18): the agent hooked libcrypto.so's
`EVP_Cipher*` exports, at CORRECT offsets and CORRECT bases, and NOT ONE
of them fired -- while the application's AES-ECB decryption SUCCEEDED
(the guest's own driver log: `[driver] app verdict = true`,
`[driver] app key hex = 8d127684cbc37c17616d806cf50473cc`).

readelf on the guest's own `/system/lib/libjavacrypto.so` says why:

    EXPORTED: 435: 00008280  153 FUNC  GLOBAL DEFAULT  12 JNI_OnLoad
    EXPORTED: 437: 00040df4    0 NOTYPE GLOBAL DEFAULT  ABS _end

TWO exports.  And every EVP function it uses is IMPORTED, through a PLT
jump slot:

    0003fbac  00009007 R_386_JUMP_SLOT   00000000   EVP_CipherInit_ex
    0003fbb0  00009107 R_386_JUMP_SLOT   00000000   EVP_CipherUpdate
    0003fbb4  00008f07 R_386_JUMP_SLOT   00000000   EVP_CipherFinal_ex

But its FULL symbol table is still present, XZ-compressed, in
`.gnu_debugdata` (file offset 0x3ed68, size 0x1bec) -- and ALL 371 of
its functions are LOCAL:

    0x012410  _ZL30NativeCrypto_EVP_CipherInit_exP7_JNIEnvP7_jclass...
    0x0127d0  _ZL29NativeCrypto_EVP_CipherUpdateP7_JNIEnvP7_jclass...
    0x012bf0  _ZL31NativeCrypto_EVP_CipherFinal_exP7_JNIEnvP7_jclass...

> **A CAPTURE POINT DERIVED FROM EXPORTS CANNOT SEE A LOCAL SYMBOL.**
> 371 of 371 functions in the library that does the app's crypto were
> invisible to the tool.

And the ABI there is Java, not OpenSSL -- the key is a `jbyteArray` at
arg 4, so a hook at the right ADDRESS with the wrong ABI still
captures nothing.

THE CAPABILITY
--------------
A host-side tool that, for any library:

  1. reads the DYNAMIC symbols (exports + imports);
  2. reads the FULL symbol table from `.gnu_debugdata` when it has one,
     and from `.symtab` otherwise;
  3. lists the LOCAL functions an export-based capture point would
     MISS, RANKED so the capture point is in the first lines;
  4. names the symbols the library IMPORTS -- its fingerprint of what
     it does.

THE TOOL USES THE AUTHORITY
---------------------------
`readelf` and `objcopy`, never a hand-rolled ELF parser: this round's
hand-rolled parser returned ONE dynamic symbol for a file with 2221
(Fault 30).

THE FIXTURE
-----------
`tests/fixtures/libfixture.so` is a shared library whose only export
is `visible_export`, and which holds ONE LOCAL function,
`hidden_crypto_helper` -- the exact shape of the fault.  Its source is
`tests/fixtures/mkfix.c`.

THE TOOL HAD A FAULT OF ITS OWN, MEASURED THE SAME WAY
--------------------------------------------------------
The first implementation compared the two symbol tables by LENGTH and
kept the bigger one.  The stripped guest library's own `.symtab` has
**439** entries (434 of them UND/GLOBAL) and **ZERO** locals; its
`.gnu_debugdata` has only **394** entries but **371** of them are
LOCAL functions.  So the length comparison threw the locals away --
the tool reported 0 local functions for the very library it was built
for.  The comparison is now on the LOCAL functions, which is where a
capture point lives.

And a flat ADDRESS sort buried the answer: the library's locals are
numbered from low to high and the cipher entry points sit in the
middle, so the address sort plus a cap dropped exactly the functions
the tool exists to find.  The candidates are now RANKED, and the
capture point is the first line of the report.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(BASE, "work", "tools", "g4", "g4_capture_point.py")
FIXTURE = os.path.join(BASE, "tests", "fixtures", "libfixture.so")
FIXTURE_SRC = os.path.join(BASE, "tests", "fixtures", "mkfix.c")
# The guest's OWN library, pulled from the guest.  It is the measured
# fault, so it is the real proof.
GUEST_LIB = os.path.join(BASE, "work", "samples", "round4", "uncrackable",
                          "artifacts", "guest-libjavacrypto.so")


def register(item):
    item("g4.capture.point.from.the.full.symbol.table",
         "G4 dynamic analysis",
         "a host-side tool finds the capture point in a library by reading "
         "the FULL symbol table -- including the LOCAL functions in "
         ".gnu_debugdata that an EXPORT-based capture point cannot see -- "
         "and names the symbols the library IMPORTS; the MEASURED fault "
         "was a capture point derived from exports, which saw 0 of the "
         "371 local functions in the very library that does the app's "
         "crypto",
         capture_point_tool)
    item("g4.capture.point.finds.the.local.function",
         "G4 dynamic analysis",
         "the tool finds the LOCAL function in a library that exports "
         "something else -- the exact shape of the measured fault -- and "
         "the LOCAL function is RANKED ABOVE the noise, so it is the "
         "first line of the report",
         finds_local)
    item("g4.capture.point.survives.the.stripped.library",
         "G4 dynamic analysis",
         "the tool reads the guest's OWN stripped libjavacrypto.so, whose "
         "full symbol table survives only XZ-compressed in "
         ".gnu_debugdata, and surfaces the three Java-ABI cipher entry "
         "points that the export-based capture point could not see",
         survives_stripped)


# --------------------------------------------------------------------------
def _json(path):
    rc, out = run([sys.executable, TOOL, "--json", path], timeout=300)
    if rc != 0:
        return None, rc, out
    try:
        return json.loads(out), rc, out
    except ValueError as ex:
        return None, rc, "the tool did not print JSON: %s\n%s" % (ex, out[:2000])


# --------------------------------------------------------------------------
def capture_point_tool():
    skip = need(TOOL, FIXTURE, FIXTURE_SRC)
    if skip:
        return skip
    src = open(TOOL, errors="replace").read()
    lines = []
    for needle, why in (
            ("gnu_debugdata", "the compressed full symbol table"),
            ("RANKED_HINTS", "the ranking of the capture candidates"),
            ("JUMP_SLOT", "the PLT jump slots the library imports through"),
            ("readelf", "the authority for the ELF reading")):
        if needle not in src:
            return False, "the tool does not mention %s" % why
        lines.append("the tool handles %s" % why)

    rc, out = run([sys.executable, TOOL, "--help"], timeout=120)
    if rc != 0:
        return False, "the tool does not run:\n%s" % out[:1500]
    lines.append("the tool runs")

    # a missing library is an ERROR, not a silent empty report
    rc, out = run([sys.executable, TOOL, "--json",
                   os.path.join(BASE, "work", "tmp", "no-such-library.so")],
                  timeout=120)
    if "does not exist" not in out:
        return False, ("a missing library is not reported as an error -- "
                       "a tool that reports nothing on a missing file is a "
                       "tool that reports nothing:\n%s" % out[:1500])
    lines.append("a missing library is reported as an error")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def finds_local():
    skip = need(TOOL, FIXTURE)
    if skip:
        return skip
    reports, rc, out = _json(FIXTURE)
    if reports is None:
        return False, "the tool did not produce JSON:\n%s" % out[:2000]
    r = reports[0]
    lines = ["$ python3 g4_capture_point.py --json tests/fixtures/"
             "libfixture.so",
             "  exports: %d   local functions: %d   (from %s)"
             % (r["export_count"], r["local_functions"],
                r.get("symbol_source")),
             "  exported: %s" % ", ".join(r["exported_functions"])]

    if r["export_count"] != 1 or "visible_export" not in r["exported_functions"]:
        return False, ("the fixture should export exactly one function, "
                       "visible_export; got %s" % r["exported_functions"])
    if r["local_functions"] < 1:
        return False, ("the tool reports ZERO local functions for a "
                       "library that has one -- the exact fault the tool "
                       "was written for")
    names = [c["name"] for c in r["local_crypto_candidates"]]
    if "hidden_crypto_helper" not in names:
        return False, ("the tool does not find the LOCAL function "
                       "hidden_crypto_helper -- it found %s" % names)
    lines.append("the LOCAL function hidden_crypto_helper is found, and it "
                 "is NOT in the exports")
    if "hidden_crypto_helper" in r["exported_functions"]:
        return False, "the local function is reported as an export"

    # it must be RANKED: the capture point is the FIRST candidate
    if names[0] != "hidden_crypto_helper":
        return False, ("the capture point is not the FIRST candidate -- "
                       "the report is %s, so the answer is buried" % names)
    lines.append("the LOCAL function is the FIRST candidate -- the answer "
                 "is not buried")

    # the imports are named -- the library's fingerprint
    if not r["imported_crypto"] and not r["plt_slots"]:
        lines.append("(the fixture imports no crypto functions)")
    else:
        lines.append("the imported symbols are named")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def survives_stripped():
    skip = need(TOOL, GUEST_LIB)
    if skip:
        return skip
    reports, rc, out = _json(GUEST_LIB)
    if reports is None:
        return False, "the tool did not produce JSON:\n%s" % out[:2000]
    r = reports[0]
    lines = ["$ python3 g4_capture_point.py --json <the guest's own "
             "libjavacrypto.so>",
             "  exports: %d   local functions: %d   (from %s)"
             % (r["export_count"], r["local_functions"],
                r.get("symbol_source"))]

    if r.get("symbol_source") != ".gnu_debugdata":
        return False, ("the tool did not read the guest library's "
                       ".gnu_debugdata -- it read %s.  The guest library "
                       "is STRIPPED: its full symbol table survives ONLY "
                       "compressed." % r.get("symbol_source"))
    lines.append("the full symbol table was read from .gnu_debugdata")

    # MEASURED: 2 exports, 371 local functions
    if r["export_count"] != 2:
        return False, ("the guest library exports TWO symbols (JNI_OnLoad "
                       "and _end); the tool says %d" % r["export_count"])
    if r["local_functions"] < 300:
        return False, ("the guest library has 371 local functions; the "
                       "tool found %d" % r["local_functions"])
    lines.append("the tool sees %d local functions that an export-based "
                 "capture point could not see" % r["local_functions"])

    # the three Java-ABI cipher entry points, at their measured addresses
    wanted = {
        "0x12410": "NativeCrypto_EVP_CipherInit_ex",
        "0x127d0": "NativeCrypto_EVP_CipherUpdate",
        "0x12bf0": "NativeCrypto_EVP_CipherFinal_ex",
    }
    got = {c["vaddr"]: c["name"] for c in r["local_crypto_candidates"]}
    for vaddr, name in wanted.items():
        if vaddr not in got:
            return False, ("the capture point %s (%s) is NOT in the "
                           "report -- the tool found %s"
                           % (vaddr, name, sorted(got)[:10]))
        if name not in got[vaddr]:
            return False, ("the symbol at %s is %s, expected %s"
                           % (vaddr, got[vaddr], name))
    lines.append("the three Java-ABI cipher entry points are surfaced: "
                 + ", ".join("%s=%s" % (v, wanted[v]) for v in sorted(wanted)))

    # and they must be RANKED FIRST -- the capture point must be at the top
    top = [c["name"] for c in r["local_crypto_candidates"][:3]]
    if not all("Cipher" in n for n in top):
        return False, ("the cipher entry points are not the first three "
                       "candidates -- the report starts with %s" % top)
    lines.append("the cipher entry points are the FIRST three candidates")

    # the imports are the fingerprint: the library imports every EVP it uses
    imports = r["imported_crypto"]
    for n in ("EVP_CipherInit_ex", "EVP_CipherUpdate", "EVP_CipherFinal_ex"):
        if n not in imports:
            return False, ("the tool does not name the imported symbol %s "
                           "-- the library's imports are its fingerprint of "
                           "what it does" % n)
    slots = dict((n, o) for o, n in r["plt_slots"])
    for n, o in (("EVP_CipherInit_ex", "0x3fbac"),
                 ("EVP_CipherUpdate", "0x3fbb0"),
                 ("EVP_CipherFinal_ex", "0x3fbb4")):
        if slots.get(n) != o:
            return False, ("the PLT jump slot for %s is %s, measured 0x%s"
                           % (n, slots.get(n), o))
    lines.append("the imports and their PLT jump slots are named")
    return True, "\n".join(lines)


if __name__ == "__main__":
    ok = True
    for fn in (capture_point_tool, finds_local, survives_stripped):
        r = fn()
        print("--- %s: %s" % (fn.__name__, r[0] if isinstance(r, tuple) else r))
    sys.exit(0 if ok else 1)
