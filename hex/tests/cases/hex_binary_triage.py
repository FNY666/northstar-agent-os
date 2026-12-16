"""HEX -- BINARY TRIAGE teeth (slice 34)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import binary_triage as bt  # noqa: E402


def triage_teeth():
    sample = b"\x7fELF" + b"strcpy system http://example.com/x " * 4
    out = bt.triage(sample)
    ok = "strcpy" in out["sink_hits"] and out["urls"]
    ok = ok and not out["packed_likely"]
    packed = bt.triage(bytes(range(256)) * 40)
    ok = ok and packed["entropy"] > 7.9
    ranked = bt.rank_functions([
        {"name": "main", "calls": ["printf"], "size": 100},
        {"name": "parse", "calls": ["strcpy", "gets"], "size": 3000}])
    ok = ok and ranked[0]["name"] == "parse" and ranked[0]["score"] == 7
    return ok, "entropy=%.2f" % out["entropy"]


def register(item):
    item("hex.binary.triage.teeth", "HEX binary triage",
         "entropy/packing, sink strings, function ranking without "
         "executing sample", triage_teeth)
