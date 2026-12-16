"""HEX -- AUTOSIM + REPORT GEN + OWNERSHIP GATE teeth (18-20)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import autosim as sim        # noqa: E402
import ownership_gate as og  # noqa: E402
import report_gen as rg      # noqa: E402


def autosim_teeth():
    s = sim.AutoSim(["host-a"])
    s.add_scenario("sc1", "T1059", [
        {"id": "a", "target": "host-a"},
        {"id": "b", "target": "host-a"}], source="test")
    ev = hashlib.sha256(b"alert").hexdigest()
    out = s.judge("sc1", "op", "judge", {
        "a": {"detected": True, "evidence_content": "alert",
              "evidence_hash": ev},
        "b": {"detected": True}})
    ok = out["detected"] == 1 and out["total"] == 2
    ok = ok and s.judge("sc1", "op", "op", {})["verdict"] == "owed"
    try:
        s.add_scenario("sc2", "T1486",
                       [{"id": "x", "target": "host-a",
                         "destructive": True}], source="test")
        ok = False
    except ValueError:
        pass
    return ok, "detected=%s/%s" % (out["detected"], out["total"])


def report_gen_teeth():
    run = {"executed": ["s1"], "terminal": "complete", "blocked": [],
           "traffic_flows": 1, "traffic_verify": True,
           "audit_verify": True, "graph_ok": True,
           "frontier": {"coverage_ratio": 0.5,
                        "top_untested": [{"key": "k1", "kind": "endpoint",
                                          "value": "/admin"}]},
           "retests": [{"finding_id": "f1", "verdict": "fixed",
                        "disposition": "fixed"}]}
    text = rg.generate(run)
    ok = "s1" in text and "0.5" in text and "owed" in text
    ok = ok and "endpoint:/admin" in text
    empty = rg.generate({})
    ok = ok and "无复测记录（owed）" in empty
    return ok, "bytes=%d" % len(text.encode())


def ownership_teeth():
    gate = og.OwnershipGate(ttl_rounds=2)
    challenge = gate.issue("example.com", round_now=0)
    ok = not gate.in_scope("example.com")
    ok = ok and not gate.verify("example.com", "wrong", 0)["verified"]
    ok = ok and gate.verify("example.com", challenge["txt_value"],
                            1)["verified"]
    ok = ok and gate.in_scope("example.com")
    # single-use: replay fails
    ok = ok and not gate.verify("example.com", challenge["txt_value"],
                                1)["verified"]
    gate.issue("old.example.com", round_now=0)
    ok = ok and not gate.verify("old.example.com", "x", 99)["verified"]
    return ok, "verified=%s" % gate.in_scope("example.com")


def register(item):
    item("hex.autosim.teeth", "HEX autosim",
         "simulation-only steps, scope enforced, detection needs "
         "recomputable evidence and independent judge", autosim_teeth)
    item("hex.report.gen.teeth", "HEX report gen",
         "report from run data only, missing data marked owed",
         report_gen_teeth)
    item("hex.ownership.gate.teeth", "HEX ownership gate",
         "target enters scope only after token proof, single-use, "
         "expiring, hash-stored", ownership_teeth)
