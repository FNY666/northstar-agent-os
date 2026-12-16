"""HEX -- PEER FAMILY teeth (slices 29-31)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import run_limits as rl  # noqa: E402


def peer_teeth():
    limits = rl.RunLimits(max_steps=2, max_cost=10)
    ok = limits.step(3)["allowed"] and limits.step(3)["allowed"]
    ok = ok and not limits.step(3)["allowed"]  # step limit
    cost = rl.RunLimits(max_steps=99, max_cost=5)
    ok = ok and not cost.step(6)["allowed"]    # cost limit
    gate = rl.ci_gate(["a.py"], [
        {"file": "a.py", "validated": True},
        {"file": "b.py", "validated": True},
        {"file": "a.py", "validated": False}])
    ok = ok and not gate["pass"] and len(gate["blocking"]) == 1
    ok = ok and rl.ci_gate(["a.py"], [{"file": "b.py",
                                       "validated": True}])["pass"]
    mem = rl.Memorist()
    mem.learn("sqli", "parameterize", "run-1")
    conflict = mem.learn("sqli", "escape quotes", "run-2")
    ok = ok and "conflict_with" in conflict
    ok = ok and mem.recall("sqli")["source"] == "run-2"
    return ok, "limits+gate+memorist ok"


def register(item):
    item("hex.peer.family.teeth", "HEX peer family",
         "run limits hard stop, CI gate blocks only validated diff "
         "findings, memorist conflicts visible", peer_teeth)
