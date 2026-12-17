"""HEX -- EVIDENCE LEDGER teeth (slice 38)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import evidence_ledger as el  # noqa: E402


def ledger_teeth():
    ledger = el.EvidenceLedger()
    ledger.append("read_challenge", "c1", ts=100)
    ledger.append("start_instance", "c1", ts=101)
    ok = ledger.guard_submit("c1", "flag{a}", now=102)["allowed"]
    dup = ledger.guard_submit("c1", "flag{a}", now=103)
    ok = ok and not dup["allowed"] and dup["reason"] == "duplicate submit"
    expired = ledger.guard_submit("c2", "flag{b}",
                                  instance_expires_at=50, now=100)
    ok = ok and not expired["allowed"] and \
        expired["reason"] == "instance expired"
    ok = ok and ledger.verify()
    ledger.entries[0]["detail"] = "tampered"
    ok = ok and not ledger.verify()
    return ok, "entries=%d" % len(ledger.entries)


def register(item):
    item("hex.evidence.ledger.teeth", "HEX evidence ledger",
         "append-only hash chain, duplicate and expired submit refused "
         "by ledger", ledger_teeth)
