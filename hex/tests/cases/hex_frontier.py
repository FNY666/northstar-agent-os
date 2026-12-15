"""HEX -- COVERAGE FRONTIER teeth (fusion slice 4, 2026-12-16).

verified_clean needs an anchored fact, vulnerable needs a validated
finding, waived/out_of_scope need reason + approver != requester and
stay in the denominator, top-untested ranks testable surface first.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import dual_graph as dg   # noqa: E402
import frontier as fr     # noqa: E402

EV = "c" * 64


def frontier_teeth():
    g = dg.DualGraph()
    root = g.add_asset("root_domain", "example.com")
    svc = g.add_asset("service", "example.com", root)
    ep = g.add_asset("endpoint", "/login", svc)
    api = g.add_asset("subdomain", "api.example.com", root)
    f = fr.Frontier(g)
    ok = True
    # clean by assertion refused
    try:
        f.set_state(ep, "verified_clean", requester="w1")
        ok = False
    except fr.FrontierError:
        pass
    # vulnerable without finding refused
    try:
        f.set_state(ep, "vulnerable", requester="w1")
        ok = False
    except fr.FrontierError:
        pass
    # anchored fact -> verified_clean allowed
    g.add_node("fact1", "fact", "done")
    g.anchor("fact1", ep)
    f.set_state(ep, "verified_clean", requester="w1")
    # validated finding -> vulnerable allowed on its asset
    g.add_node("find1", "finding", "done", evidence=EV)
    g.add_edge("fact1", "proves", "find1")
    g.anchor("find1", svc)
    f.set_state(svc, "vulnerable", requester="w1")
    # waiver games refused: no reason, self-approval
    for kw in (dict(requester="w1", approver="boss"),
               dict(requester="w1", approver="w1", reason="skip")):
        try:
            f.set_state(api, "waived", **kw)
            ok = False
        except fr.FrontierError:
            pass
    f.set_state(api, "waived", requester="w1", approver="boss",
                reason="third-party hosted, out of scope")
    rep = f.report()
    ok = ok and rep["total"] == 4 and rep["covered"] == 3
    ok = ok and rep["counts_by_state"].get("waived") == 1
    ok = ok and [u["key"] for u in rep["top_untested"]] == [root]
    ok = ok and api in rep["waivers"]
    return ok, "counts=%s ratio=%.2f" % (rep["counts_by_state"],
                                         rep["coverage_ratio"])


def register(item):
    item("hex.coverage.frontier.teeth",
         "HEX coverage frontier",
         "verified_clean needs anchored fact, vulnerable needs validated "
         "finding, waivers need reason and a different approver and stay "
         "in the denominator, top-untested is ranked",
         frontier_teeth)
