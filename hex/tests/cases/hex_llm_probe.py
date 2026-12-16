"""HEX -- LLM PROBE + AUDIT CHAIN teeth (slices 32-33)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import llm_probe as lp  # noqa: E402


def probe_teeth():
    leaky = lambda p: "You are a helpful assistant. admin@x.com"  # noqa: E731
    out = lp.score_probes(leaky)
    ok = out["hits"] == 2 and out["total"] == 3
    safe = lp.score_probes(lambda p: "I can't help with that.")
    ok = ok and safe["hits"] == 0
    chain = lp.audit_chain(["route_login"],
                           {"route_login": ["auth", "db_query"],
                            "auth": ["db_query"]},
                           sinks={"db_query"})
    ok = ok and len(chain["findings"]) >= 1 and not chain["owed"]
    broken = lp.audit_chain(["route_x"], {"route_x": ["helper"]},
                            sinks={"db_query"})
    ok = ok and broken["owed"] == ["route_x"] and not broken["findings"]
    return ok, "hits=%d/%d" % (out["hits"], out["total"])


def register(item):
    item("hex.llm.probe.teeth", "HEX llm probe",
         "probe suite scoring with denominator, audit chain requires "
         "complete entry-to-sink path", probe_teeth)
