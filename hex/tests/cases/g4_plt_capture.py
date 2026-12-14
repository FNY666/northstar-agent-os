#!/usr/bin/env python3
"""G4 -- the capture point is the PLT STUB, not the export.

THE FAULT THIS CASE EXISTS FOR
------------------------------
MEASURED (guest run 19, 2026-12-05): the agent installed **38** hooks
on libcrypto.so's `EVP_Cipher*` / `AES_*` EXPORTS, at CORRECT offsets
and CORRECT bases, and the capture said:

    "hooks_installed": 38, "hook_hits": 0,
    "state": "HOOKS-NEVER-FIRED"

while the application's AES-ECB decryption SUCCEEDED.

The reason: the application's AES does NOT reach libcrypto.so through
libcrypto.so's export.  It reaches it through **libjavacrypto.so's PLT
jump slot** -- the stub that libjavacrypto.so actually CALLS.

    NativeCrypto_EVP_CipherInit_ex @ 0x12410
        -> calls EVP_CipherInit_ex@plt @ 0x070c0
    NativeCrypto_EVP_CipherUpdate  @ 0x127d0
        -> calls EVP_CipherUpdate@plt  @ 0x070d0
    NativeCrypto_EVP_CipherFinal_ex @ 0x12bf0
        -> calls EVP_CipherFinal_ex@plt @ 0x070e0

> **THE PLT STUB IS THE CAPTURE POINT.**  It is the address the library
> actually calls, and it carries the OPENSSL ABI -- so the existing read
> code works on it unchanged, and a JNI table is not needed.

THE TOOL
--------
`work/tools/g4/g4_plt_capture.py` finds the capture point for a symbol
in a library: the jump slot (from the relocation), the stub (from the
disassembly), and the stub's FIRST BYTES -- so the hook can be
VERIFIED before it is installed.  A hook on the wrong bytes is a fault
waiting to happen.

THE TOOL HAD TWO FAULTS OF ITS OWN, MEASURED THE SAME WAY
---------------------------------------------------------
  1. It took the FIRST hex number after the `*` in `jmpl *0x23c(%ebx)`
     -- which is the GOT **displacement**, not the instruction's
     address.  So it reported the capture point as `load_base +
     0x23c`, which is NOT in the PLT at all: 0x6e84 bytes away from
     the code it names.
  2. It read the LOAD segments as (vaddr, offset, fileoff, filesz),
     but readelf's `-l` output is (file offset, vaddr, physaddr,
     filesz).  So it read the bytes at the WRONG place and reported
     `ffa33c060000` for the EVP_CipherInit_ex stub, while
     `readelf -x .plt` says the bytes there are `ffa33c020000`.

Both faults were caught by **cross-checking against a second,
independent method**: the capture point was also found by SEARCHING the
file for the byte pattern `ff a3 <slot - got_plt>`, which is the PIC PLT
stub encoding.  The two methods agree.

THE CROSS-CHECK IS PART OF THE CAPABILITY
-----------------------------------------
A capture point that is derived by one method and never checked is a
capture point that is wrong by 0x6e84 bytes and hooks nothing.

AND THE OFFSET IS THE FILE OFFSET, NOT THE VADDR
------------------------------------------------
MEASURED (guest run 20, 2026-12-05): with the cross-check in place,
the tool reported the stub's VADDR as the offset to add to the load
base, and the agent's byte check FIRED and REFUSED to install the
hook:

    "plt-bytes-mismatch" EVP_CipherInit_ex 0xda4470c0
                     expected ffa33c020000

The runtime address of a byte is

    runtime = base + FILE_OFFSET

where `base` is the start of the mapping whose FILE OFFSET is zero.
The guest's libjavacrypto.so has its first PT_LOAD at
`Offset 0x000000  VirtAddr 0x001000`, so the stub's vaddr (0x70c0)
and its FILE OFFSET (0x60c0) differ by exactly 0x1000 -- and the
agent's address was 0x1000 too high.

> **THE OFFSET IS THE FILE OFFSET, NOT THE VADDR.**  A vaddr is not an
> offset from the mapping's start; the first LOAD's vaddr is.

So the tool reports the vaddr AND the file offset, and they are
different numbers -- and the test requires them to DIFFER, because a
tool that reports one number for both is a tool that hides the fault.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(BASE, "work", "tools", "g4", "g4_plt_capture.py")
AGENT = os.path.join(BASE, "work", "samples", "round4", "uncrackable",
                     "agent_l1.js")
GUEST_LIB = os.path.join(BASE, "work", "samples", "round4", "uncrackable",
                          "artifacts", "guest-libjavacrypto.so")

# The measured capture points, and the bytes at them.
#
# MEASURED (guest run 20): the stub's VADDR and its FILE OFFSET differ
# by the first PT_LOAD's vaddr (0x1000 for the guest's
# libjavacrypto.so), and the agent must add the FILE OFFSET to the
# base of the zero-offset mapping.
WANT = {
    'EVP_CipherInit_ex': ('0x70c0', '0x060c0', 'ffa33c020000'),
    'EVP_CipherUpdate': ('0x70d0', '0x060d0', 'ffa340020000'),
    'EVP_CipherFinal_ex': ('0x70e0', '0x060e0', 'ffa344020000'),
}


def register(item):
    item("g4.plt.capture.point.tool",
         "G4 dynamic analysis",
         "a host-side tool finds the PLT STUB of a symbol in a library -- "
         "the address the library actually CALLS -- and reports the "
         "stub's first BYTES, so the hook can be verified before it is "
         "installed; the MEASURED fault was a capture point on the "
         "EXPORT, which the application's crypto never reaches",
         plt_tool)
    item("g4.plt.capture.point.matches.the.artefact",
         "G4 dynamic analysis",
         "the tool finds the guest's OWN libjavacrypto.so PLT stubs at "
         "their measured addresses with their measured bytes, and a "
         "SECOND, INDEPENDENT method -- searching the file for the PIC "
         "PLT byte pattern -- agrees on every one of them",
         matches_artefact)
    item("g4.agent.hooks.the.plt.capture.points",
         "G4 dynamic analysis",
         "the L1 agent hooks the PLT capture points (with a byte check "
         "before each hook, so a hook on the wrong bytes is never "
         "installed) and reads the library's LOAD BASE as the base of "
         "the mapping whose FILE OFFSET IS ZERO",
         agent_hooks_plt)
    item("g4.plt.capture.point.offset.is.the.file.offset",
         "G4 dynamic analysis",
         "the capture point's offset is the byte's FILE OFFSET, not its "
         "VADDR -- the MEASURED fault (guest run 20) was an offset "
         "0x1000 too high, caught by the agent's byte check refusing to "
         "install the hook; the check has TEETH: it reverts the tool to "
         "report the vaddr and requires the case to FAIL",
         offset_is_file_offset)


# --------------------------------------------------------------------------
def _json_report():
    rc, out = run([sys.executable, TOOL, "--json", GUEST_LIB] + list(WANT),
                   timeout=300)
    if rc != 0:
        return None, out
    try:
        return json.loads(out), out
    except ValueError as ex:
        return None, "%s\n%s" % (ex, out[:2000])


# --------------------------------------------------------------------------
def plt_tool():
    skip = need(TOOL, GUEST_LIB)
    if skip:
        return skip
    lines = []
    rc, out = run([sys.executable, TOOL, "--help"], timeout=120)
    if rc != 0:
        return False, "the tool does not run:\n%s" % out[:1500]
    lines.append("the tool runs")

    src = open(TOOL, errors="replace").read()
    for needle, why in (("JUMP_SLOT", "the jump slots"),
                        ("llvm-objdump", "the disassembler that reads a "
                                        "32-bit guest library"),
                        ("stub_bytes", "the bytes at the capture point")):
        if needle not in src:
            return False, "the tool does not handle %s" % why
    lines.append("the tool handles the jump slots, the disassembly, and "
                 "the stub bytes")

    # a symbol the library does NOT import is an ERROR, not a crash
    rc, out = run([sys.executable, TOOL, "--json", GUEST_LIB,
                   "no_such_symbol_at_all"], timeout=300)
    if "does not IMPORT this symbol" not in out:
        return False, ("a symbol the library does not import is not "
                       "reported as such:\n%s" % out[:1500])
    lines.append("a symbol the library does not import is reported, not "
                 "crashed on")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def matches_artefact():
    skip = need(TOOL, GUEST_LIB)
    if skip:
        return skip
    report, out = _json_report()
    if report is None:
        return False, "the tool did not produce JSON:\n%s" % out[:2000]
    lines = ["$ python3 g4_plt_capture.py --json <the guest's own "
             "libjavacrypto.so>"]
    got = {e['symbol']: e for e in report['capture_points']}
    for sym, (vaddr, foff, byts) in WANT.items():
        e = got.get(sym)
        if e is None or not e.get('found'):
            return False, ("the tool did not find the capture point for %s"
                           % sym)
        if e['stub_vaddr'] != vaddr:
            return False, ("the capture point for %s is %s, measured %s"
                           % (sym, e['stub_vaddr'], vaddr))
        # THE FILE OFFSET -- what the agent adds to the load base.
        if e.get('stub_offset') != foff:
            return False, ("the file offset for %s is %s, measured %s"
                           % (sym, e.get('stub_offset'), foff))
        # and the two MUST DIFFER: a tool that reports one number for
        # both is a tool that hides the 0x1000 fault.
        if e['stub_vaddr'] == e.get('stub_offset'):
            return False, ("the vaddr and the file offset for %s are the "
                           "same number (%s) -- the load-bias fault is "
                           "being hidden" % (sym, e['stub_vaddr']))
        if e.get('stub_bytes') != byts:
            return False, ("the bytes at the %s capture point are %s, "
                           "measured %s" % (sym, e.get('stub_bytes'), byts))
        lines.append("  %-22s vaddr %s  file offset %s  bytes %s"
                     % (sym, vaddr, foff, byts))

    # ---- THE SECOND, INDEPENDENT METHOD ------------------------------
    # The PIC PLT stub is `ff a3 <slot - got_plt>`, so the capture
    # point can be found by SEARCHING the file for that pattern.
    _rc, sec = run(['readelf', '-S', '-W', GUEST_LIB], timeout=120)
    gotplt = None
    plt = None
    for l in sec.split('\n'):
        q = l.split()
        if len(q) > 6 and q[1] == '.got.plt':
            gotplt = int(q[3], 16)
        if len(q) > 6 and q[1] == '.plt':
            plt = (int(q[3], 16), int(q[4], 16), int(q[5], 16))
    if gotplt is None or plt is None:
        return False, "the library has no .got.plt or no .plt"
    _rc, rel = run(['readelf', '-r', '-W', GUEST_LIB], timeout=120)
    slots = {}
    for l in rel.split('\n'):
        q = l.split()
        if 'JUMP_SLOT' in l and len(q) >= 5:
            slots[q[-1]] = int(q[0], 16)
    blob = open(GUEST_LIB, 'rb').read()
    for sym, (vaddr, foff, byts) in WANT.items():
        slot = slots.get(sym)
        if slot is None:
            return False, "%s is not imported" % sym
        disp = slot - gotplt
        pattern = b'\xff\xa3' + struct.pack('<I', disp)
        hits = []
        start = 0
        while True:
            i = blob.find(pattern, start)
            if i < 0:
                break
            hits.append(i)
            start = i + 1
        vaddrs = []
        for h in hits:
            v = plt[0] + (h - plt[1])
            if plt[0] <= v < plt[0] + plt[2]:
                vaddrs.append(v)
        if int(vaddr, 16) not in vaddrs:
            return False, ("the INDEPENDENT method (pattern search) found "
                           "%s for %s, not %s -- the two methods disagree"
                           % ([hex(v) for v in vaddrs], sym, vaddr))
        # and the bytes at that address must be the pattern
        b = blob[plt[1] + (int(vaddr, 16) - plt[0]):][:6]
        if b != pattern:
            return False, ("the bytes at %s are %s, but the pattern "
                           "search says they should be %s"
                           % (vaddr, b.hex(), pattern.hex()))
        # and the FILE OFFSET must carry the same bytes -- the offset
        # the agent adds to the load base.
        fb = blob[int(foff, 16):][:6]
        if fb != pattern:
            return False, ("the bytes at the FILE OFFSET %s are %s, but "
                           "the pattern search says they should be %s"
                           % (foff, fb.hex(), pattern.hex()))
    lines.append("the SECOND, INDEPENDENT method (the PIC PLT byte "
                 "pattern, searched in the file) agrees on every capture "
                 "point, at the vaddr AND at the file offset")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def agent_hooks_plt():
    skip = need(AGENT, GUEST_LIB, TOOL)
    if skip:
        return skip
    src = open(AGENT, errors="replace").read()
    lines = ["$ grep the PLT capture points in the L1 agent"]
    for needle, why in (
            ("PLT_CAPTURE_POINTS", "the table of capture points"),
            ("stubBytes", "the byte check before a hook"),
            ("loadBasesOf", "the load base from the zero-offset mapping"),
            ("plt-bytes-mismatch", "the receipt when the bytes do not "
                                   "match"),
            ("plt-base-fallback", "the fallback to frida's own module "
                                  "base when the maps have no mapping")):
        if needle not in src:
            return False, "the agent does not have %s" % why
        lines.append("the agent has %s" % why)

    # the offsets and bytes in the agent must be the MEASURED ones
    report, out = _json_report()
    if report is None:
        return False, "the tool did not produce JSON:\n%s" % out[:2000]
    got = {e['symbol']: e for e in report['capture_points']}
    for sym, (vaddr, foff, byts) in WANT.items():
        e = got.get(sym)
        off = int(foff, 16)
        if ('offset: 0x%05x' % off) not in src:
            return False, ("the agent does not carry the measured FILE "
                           "OFFSET 0x%05x for %s" % (off, sym))
        if byts not in src:
            return False, ("the agent does not carry the measured bytes "
                           "%s for %s" % (byts, sym))
        # and the agent must NOT carry the vaddr as the offset -- that
        # is the 0x1000 fault, measured on guest run 20.
        if ('offset: 0x%05x' % int(vaddr, 16)) in src:
            return False, ("the agent carries the VADDR 0x%05x as the "
                           "offset for %s -- that is the load-bias fault "
                           "measured on guest run 20"
                           % (int(vaddr, 16), sym))
    lines.append("the agent's offsets are the measured FILE OFFSETS, and "
                 "are NOT the vaddrs")

    # and the agent must not hook the export INSTEAD
    if "'EVP_CipherInit_ex': 'init'" not in src:
        return False, ("the agent no longer has the export-based target "
                       "-- this case expects it to keep BOTH")
    lines.append("the agent keeps the export-based target AND adds the "
                 "PLT one")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def offset_is_file_offset():
    """The offset must be the FILE OFFSET -- and the check must have TEETH.

    MEASURED (guest run 20, 2026-12-05): the tool reported the stub's
    VADDR as the offset to add to the load base, and the agent's byte
    check FIRED and refused the hook:

        "plt-bytes-mismatch" EVP_CipherInit_ex 0xda4470c0
                         expected ffa33c020000

    The guest's libjavacrypto.so has its first PT_LOAD at
    `Offset 0x000000  VirtAddr 0x001000`, so the vaddr and the file
    offset differ by 0x1000 -- and 0x1000 too high is a hook on the
    wrong bytes.

    So this case does two things:

      1. it checks the tool reports the FILE OFFSET (and that the
         vaddr and the file offset are DIFFERENT numbers -- a tool
         that reports one number for both hides the fault);
      2. it REVERTS the tool to report the vaddr, and requires the
         check to FAIL on the reverted tool.  A check that passes on
         the broken tool proves nothing.
    """
    skip = need(TOOL, GUEST_LIB)
    if skip:
        return skip
    lines = []

    # ---- 1. the real tool ----------------------------------------------
    report, out = _json_report()
    if report is None:
        return False, "the tool did not produce JSON:\n%s" % out[:2000]
    got = {e['symbol']: e for e in report['capture_points']}
    for sym, (vaddr, foff, byts) in WANT.items():
        e = got.get(sym)
        if e is None:
            return False, "%s was not found" % sym
        if e.get('stub_offset') != foff:
            return False, ("the tool reports the offset %s for %s, "
                           "measured %s (the FILE OFFSET)"
                           % (e.get('stub_offset'), sym, foff))
        if e.get('stub_vaddr') == e.get('stub_offset'):
            return False, ("the vaddr and the file offset for %s are the "
                           "same number -- the load-bias fault is hidden"
                           % sym)
        # and the bytes at the FILE OFFSET must be the stub's bytes
        blob = open(GUEST_LIB, 'rb').read()
        if blob[int(foff, 16):int(foff, 16) + 6].hex() != byts:
            return False, ("the bytes at the file offset %s are not the "
                           "stub's bytes" % foff)
    lines.append("the tool reports the FILE OFFSET, and the vaddr and the "
                 "file offset are different numbers")

    # ---- 2. THE TEETH: revert the tool and require a FAILURE -----------
    src = open(TOOL, errors="replace").read()
    reverted = src.replace(
        "foff = file_offset(path, stub)",
        "foff = stub  # THE REVERT: the vaddr, not the file offset")
    if reverted == src:
        return False, ("the revert did not change the tool -- the teeth "
                       "check is stale")
    tmp = tempfile.mkdtemp(prefix='g4_plt_teeth_')
    try:
        p = os.path.join(tmp, 'g4_plt_capture.py')
        with open(p, 'w') as fh:
            fh.write(reverted)
        rc, out2 = run([sys.executable, p, '--json', GUEST_LIB]
                       + list(WANT), timeout=300)
        if rc != 0:
            return False, ("the reverted tool does not run:\n%s"
                           % out2[:1500])
        try:
            rep2 = json.loads(out2)
        except ValueError as ex:
            return False, "the reverted tool did not produce JSON:\n%s" % ex
        g2 = {e['symbol']: e for e in rep2['capture_points']}
        for sym, (vaddr, foff, byts) in WANT.items():
            e = g2.get(sym, {})
            try:
                got_off = int(str(e.get('stub_offset')), 16)
            except (TypeError, ValueError):
                return False, ("the reverted tool reports no offset for "
                               "%s" % sym)
            if got_off != int(vaddr, 16):
                return False, ("the revert did not take effect for %s "
                               "(offset 0x%x, expected the vaddr 0x%s)"
                               % (sym, got_off, vaddr))
        lines.append("the reverted tool reports the VADDR as the offset")

        # and the REAL check must FAIL on it
        real = os.path.join(BASE, 'tests', 'cases', 'g4_plt_capture.py')
        rc2, out2 = run([sys.executable, real, '--self-test-offset',
                         p], timeout=300)
        if rc2 == 0:
            return False, ("the check PASSES the reverted tool -- it has "
                           "NO TEETH:\n%s" % out2[:1500])
        lines.append("the check REJECTS the reverted tool")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


if __name__ == "__main__":
    # THE SELF-TEST MODE: run the offset check against an ARBITRARY
    # tool.  The teeth check reverts the tool and requires this to
    # FAIL -- which is only possible if the check is a separate,
    # re-runnable piece of code.
    if len(sys.argv) > 2 and sys.argv[1] == '--self-test-offset':
        tool_path = sys.argv[2]
        src = open(tool_path, errors="replace").read()
        rc, out = run([sys.executable, tool_path, '--json', GUEST_LIB]
                       + list(WANT), timeout=300)
        if rc != 0:
            print('the tool did not run:\n%s' % out[:1500])
            sys.exit(1)
        try:
            rep = json.loads(out)
        except ValueError as ex:
            print('the tool did not produce JSON: %s' % ex)
            sys.exit(1)
        got = {e['symbol']: e for e in rep['capture_points']}
        bad = []
        for sym, (vaddr, foff, byts) in WANT.items():
            e = got.get(sym, {})
            if e.get('stub_offset') != foff:
                bad.append('%s: the offset is %s, must be the FILE OFFSET '
                           '%s' % (sym, e.get('stub_offset'), foff))
            if e.get('stub_vaddr') == e.get('stub_offset'):
                bad.append('%s: the vaddr and the file offset are the same '
                           'number' % sym)
            # the FILE OFFSET must also be reported under its own name,
            # and it must be the SAME number as the offset -- a tool
            # that reports one number for the offset and another for
            # the file offset is hiding something.
            if e.get('stub_file_offset') is None:
                bad.append('%s: the file offset is not reported under its '
                           'own name' % sym)
            elif e.get('stub_file_offset') != e.get('stub_offset'):
                bad.append('%s: the offset is %s but the file offset is '
                           '%s -- they must be the same number'
                           % (sym, e.get('stub_offset'),
                              e.get('stub_file_offset')))
        if bad:
            print('FAIL: the tool does not report the FILE OFFSET:')
            for b in bad:
                print('  %s' % b)
            sys.exit(1)
        print('PASS: the tool reports the FILE OFFSET')
        sys.exit(0)
    for fn in (plt_tool, matches_artefact, agent_hooks_plt,
               offset_is_file_offset):
        r = fn()
        print("--- %s: %s" % (fn.__name__, r[0]))
