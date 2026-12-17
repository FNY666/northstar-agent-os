"""HEX -- PWN HELPERS teeth (slice 40)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import pwn_helpers as ph  # noqa: E402


def pwn_teeth():
    ok = ph.fmt_positions("%7$s %12$x") == [
        {"pos": 7, "conv": "s"}, {"pos": 12, "conv": "x"}]
    ok = ok and ph.leave_offset(40, 0x401136)["rip_offset"] == 48
    out = ph.ssti_deleted_chars("{{config}}", ["config"])
    ok = ok and out["payload"] == "{{conconfigfig}}"
    ok = ok and ph.pcapng_check(b"\x0a\x0d\x0d\x0a....", 100, 60) == {
        "pcapng": True, "size_ok": False, "resume_from": 60}
    stats = ph.dht_stats([{"src": "1.1.1.1", "type": "get_peers"},
                          {"src": "1.1.1.1", "type": "ping"}])
    ok = ok and stats["by_src"] == {"1.1.1.1": 2}
    ok = ok and ph.rsa_verify(3233, 61, 53)["valid"]
    ok = ok and not ph.rsa_verify(3233, 61, 59)["valid"]
    ok = ok and len(ph.ocr_chunks(10_000_000)) == 3
    ok = ok and ph.exact_mismatch_switch(3)["switch"]
    return ok, "pwn helpers ok"


def register(item):
    item("hex.pwn.helpers.teeth", "HEX pwn helpers",
         "fmt positions, leave offset, SSTI deleted-char rebuild, "
         "pcapng resume, DHT stats, RSA verify, OCR chunks, "
         "exact-mismatch switch", pwn_teeth)
