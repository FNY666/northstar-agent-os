"""HEX -- the DUAL GRAPH (asset graph + exploration graph + anchors).

Absorbed 2026-12-16 from the ARTEX mechanism (dual graph, program-computed
dedup keys, evidence-bound findings, hot/cold folding), reimplemented in
Hex's own Python after ARTEX was really built and tested in isolation.
Reading the method alone did not count; this case is the fusion evidence.

Teeth: each item plants the way the property can be lost --
  1. an agent-chosen / unnormalized asset identity splitting one asset
     into two nodes (dedup must be program-computed);
  2. a finding with no anchor, no proving fact, or no evidence hash
     being recorded anyway (must fail closed);
  3. a live branch folding into a cold block (any live downstream intent
     keeps its ancestors hot), and a recently settled chain folding
     before the debounce rounds pass.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import dual_graph as dg  # noqa: E402

EV = "a" * 64


def _graph():
    g = dg.DualGraph()
    root = g.add_asset("root_domain", "Example.COM.")
    svc = g.add_asset("service", "https://example.com:443", root)
    ep = g.add_asset("endpoint", "/login/", svc)
    api = g.add_asset("subdomain", "api.example.com", root)
    g.add_node("g1", "goal", "done", settled_rounds=9)
    g.add_node("i1", "intent", "done", settled_rounds=9)
    g.add_node("f1", "fact", "done", settled_rounds=9)
    g.add_node("find1", "finding", "done", evidence=EV, settled_rounds=9)
    g.add_edge("g1", "spawns", "i1")
    g.add_edge("i1", "yields", "f1")
    g.add_edge("f1", "proves", "find1")
    g.anchor("i1", ep)
    g.anchor("f1", ep)
    g.anchor("find1", ep)
    return g, root, svc, ep, api


def dual_graph_dedup_and_lineage():
    g, root, svc, ep, api = _graph()
    # same asset, different spelling -> same program-computed node
    again = g.add_asset("root_domain", "example.com")
    svc_again = g.add_asset("service", "example.com", root)
    ok = (again == root and svc_again == svc and len(g.assets) == 4)
    lin = g.lineage("find1")
    ok = ok and lin["chain"][0] == "find1" and "g1" in lin["chain"]
    ok = ok and ep in lin["assets"]
    cov = g.coverage()
    ok = ok and api in cov["untested"] and ep in cov["tested"]
    ok = ok and root in cov["covered_ancestors"] and root not in cov["tested"]
    return ok, "dedup root=%s svc=%s lineage=%s untested=%d" % (
        again == root, svc_again == svc, lin["chain"], len(cov["untested"]))


def dual_graph_finding_fails_closed():
    g, root, svc, ep, api = _graph()
    good = g.validate_finding("find1")
    # plant the three losses: no anchor, no proving fact, no evidence
    g.add_node("bad1", "finding", "done", evidence=EV)
    g.add_edge("f1", "proves", "bad1")                      # no anchor
    g.add_node("bad2", "finding", "done", evidence=EV)
    g.anchor("bad2", ep)                                    # no fact
    g.add_node("bad3", "finding", "done", evidence="trust me")
    g.add_edge("f1", "proves", "bad3")
    g.anchor("bad3", ep)                                    # no hash
    # pojia round 2026-12-16: self-justifying cycle + unrecomputable hash
    g.add_node("bad4", "finding", "done", evidence=EV)
    g.add_node("f2", "fact", "done")
    g.add_edge("bad4", "derived_from", "f2")
    g.add_edge("f2", "proves", "bad4")
    g.anchor("f2", ep)
    g.anchor("bad4", ep)
    g.add_node("bad5", "finding", "done", evidence=EV,
               evidence_content="not the hashed content")
    g.add_edge("f1", "proves", "bad5")
    g.anchor("bad5", ep)
    verdicts = {b: g.validate_finding(b)["ok"]
                for b in ("bad1", "bad2", "bad3", "bad4", "bad5")}
    ok = good["ok"] and not any(verdicts.values())
    ok = ok and not g.report()["ok"]
    return ok, "good=%s bad=%s" % (good["ok"], verdicts)


def dual_graph_hot_cold():
    g, root, svc, ep, api = _graph()
    cold = g.cold_blocks()
    folded = {x for b in cold["cold_blocks"] for x in b}
    ok = folded == {"g1", "i1", "f1", "find1"} and not cold["hot"]
    # a live downstream intent keeps the whole ancestor chain hot
    g.add_node("i2", "intent", "live")
    g.add_edge("f1", "spawns", "i2")
    cold2 = g.cold_blocks()
    ok = ok and {"g1", "i1", "f1", "i2"} <= set(cold2["hot"])
    # pojia: a parked live intent idle > 12 rounds stops keeping it hot
    g.add_node("i3", "intent", "live", idle_rounds=99)
    g.add_edge("f1", "spawns", "i3")
    # i2 is still live and fresh, so remove its freshness instead:
    g.nodes["i2"]["idle_rounds"] = 99
    cold3 = g.cold_blocks()
    ok = ok and "g1" not in cold3["hot"]
    # debounce: settled only 2 rounds (< 6) must not fold
    g2 = dg.DualGraph()
    g2.add_node("a", "goal", "done", settled_rounds=2)
    g2.add_node("b", "intent", "done", settled_rounds=2)
    g2.add_edge("a", "spawns", "b")
    ok = ok and not g2.cold_blocks()["cold_blocks"]
    return ok, "folded=%s hot_after_live=%s" % (sorted(folded), cold2["hot"])


def register(item):
    item("hex.dual.graph.dedup.lineage",
         "HEX dual graph",
         "asset dedup keys are program-computed (spelling variants merge), "
         "finding lineage walks to the goal, coverage names untested assets",
         dual_graph_dedup_and_lineage)
    item("hex.dual.graph.finding.fails.closed",
         "HEX dual graph",
         "a finding without anchor, proving fact, or evidence hash is "
         "rejected, never recorded as a weaker finding",
         dual_graph_finding_fails_closed)
    item("hex.dual.graph.hot.cold",
         "HEX dual graph",
         "settled chains fold cold, any live branch keeps ancestors hot, "
         "recently settled chains wait out the debounce",
         dual_graph_hot_cold)
