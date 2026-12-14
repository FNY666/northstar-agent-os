"""G5 -- PE packer detection, routing, and unpack validation.

Round 4 established the correct acceptance criterion for a PE unpack:
a correct UPX unpack is NOT byte-identical to the original (413 bytes
differ; the Authenticode signature is LOST).  Validation is V1..V5, never
a hash comparison.  This file locks that in.

The negative control matters as much as the positive one: the platform must
be able to say "not packed" as confidently as it says "packed".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import expect, have, need, py, run, sample

PACKED = sample("round4", "pepack", "elevate-shim.upx.exe")
UNPACKED = sample("round4", "pepack", "elevate-shim.unpacked.exe")
ORIGINAL = sample("elevate-shim.exe")

DETECT = py("pe_packer_detect.py")
VALIDATE = py("pe_unpack_validate.py")


def register(item):
    item("pe.packer.detect.upx", "G5 unpacking",
         "UPX-packed PE is detected and routed to UPX",
         pe_detect_upx)
    item("pe.packer.detect.negative", "G5 unpacking",
         "an unpacked PE is NOT reported as packed (negative control)",
         pe_detect_negative)
    item("pe.unpack.validate.v1v5", "G5 unpacking",
         "unpack passes V1-V5 (parse, .text identical, imports, entry, no packer)",
         pe_validate)
    item("pe.unpack.signature.loss", "G5 unpacking",
         "the Authenticode signature loss is REPORTED, not hidden",
         pe_signature_loss)


def pe_detect_upx():
    return expect([sys.executable, DETECT, PACKED],
                  ["family=UPX", "confidence=high", "UPX!", "ROUTE",
                   "upx -d"])


def pe_detect_negative():
    rc, out = run([sys.executable, DETECT, UNPACKED])
    lines = ["$ python3 pe_packer_detect.py <unpacked>", "rc=%d" % rc,
             "--- output ---"] + out.strip().split("\n")[:60]
    low = out.lower()
    bad = []
    if "family=none detected" not in low:
        bad.append("family is not 'none detected'")
    for w in (".upx0", ".upx1", "upx! signature", "family=upx"):
        if w in low:
            bad.append("packer signal present: %r" % w)
    if bad:
        lines.append("VIOLATION: unpacked PE was reported as packed: %s" % bad)
        return False, "\n".join(lines)
    lines.append("OK: family=none detected, no packer signal")
    return True, "\n".join(lines)


def pe_validate():
    """V1-V4 always; V5 only when --packed is given (V5 needs the packed
    file to compare the executable section size against)."""
    ok, det = expect([sys.executable, VALIDATE, ORIGINAL, UNPACKED,
                       "--packed", PACKED],
                      ["V1", "V2", "V3", "V4", "V5", "UNPACK VALIDATED"])
    return ok, det


def pe_signature_loss():
    """V6 is reported, not required -- but it must be VISIBLE."""
    rc, out = run([sys.executable, VALIDATE, ORIGINAL, UNPACKED])
    lines = ["$ python3 pe_unpack_validate.py <orig> <unpacked>", "rc=%d" % rc,
             "--- output ---"] + out.strip().split("\n")[-40:]
    low = out.lower()
    mentioned = any(w in low for w in ("authenticode", "signature", "security"))
    lines.append("signature loss mentioned: %s" % mentioned)
    if not mentioned:
        lines.append("VIOLATION: the dropped Authenticode signature is not reported")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
