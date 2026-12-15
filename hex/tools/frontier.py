#!/usr/bin/env python3
"""HEX -- the COVERAGE FRONTIER: what is still untested, ranked.

Absorption note (2026-12-16, fusion slice 4): mechanism learned from
ARTEX's coverage frontier (agent/coverage_frontier.go in BaaRai/ARTEX,
AGPL-3.0) -- assets carry a frontier state (untested / running /
verified_clean / vulnerable / out_of_scope / waived) and the planner is
fed the top uncovered assets instead of wandering.  Original Hex
implementation on top of tools/dual_graph.py; no ARTEX code copied.

THE FAULTS THIS REFUSES
-----------------------
  1. "CLEAN" BY ASSERTION.  verified_clean requires an anchored fact on
     that exact asset; an agent saying "looks fine" changes nothing.
  2. "VULNERABLE" WITHOUT A FINDING.  The vulnerable state requires a
     finding that passes dual_graph validation (anchor + proving fact
     + evidence hash) anchored to that asset.
  3. QUIET WAIVERS.  waived / out_of_scope require a reason and an
     approver different from the requester; waived assets stay listed
     in the report, they do not disappear from the denominator.
  4. FRONTIER AMNESIA.  The report always shows counts by state and
     the top-N untested assets, so "coverage" is a number with a
     denominator, not a vibe.
"""
import json
import sys

STATES = {"untested", "running", "verified_clean", "vulnerable",
          "out_of_scope", "waived"}


class FrontierError(ValueError):
    pass


class Frontier:
    def __init__(self, graph):
        self.graph = graph
        self.state = {k: "untested" for k in graph.assets}
        self.waivers = {}

    def _anchored_kinds(self, asset_key):
        kinds = []
        for node_id, keys in self.graph.anchors.items():
            if asset_key in keys:
                kinds.append((node_id, self.graph.nodes[node_id]["kind"]))
        return kinds

    def set_state(self, asset_key, state, requester="", approver="",
                  reason=""):
        if asset_key not in self.graph.assets:
            raise FrontierError("asset not in graph: %s" % asset_key)
        if state not in STATES:
            raise FrontierError("unknown frontier state: %r" % (state,))
        if state == "verified_clean":
            if not any(k == "fact" for _, k in self._anchored_kinds(asset_key)):
                raise FrontierError(
                    "verified_clean requires an anchored fact on the asset")
        if state == "vulnerable":
            ok = False
            for node_id, kind in self._anchored_kinds(asset_key):
                if kind == "finding" and \
                        self.graph.validate_finding(node_id)["ok"]:
                    ok = True
            if not ok:
                raise FrontierError(
                    "vulnerable requires a validated finding on the asset")
        if state in ("waived", "out_of_scope"):
            if not reason:
                raise FrontierError("%s requires a reason" % state)
            if not approver or approver == requester:
                raise FrontierError(
                    "%s requires an approver != requester" % state)
            self.waivers[asset_key] = {"state": state, "reason": reason,
                                        "requester": requester,
                                        "approver": approver}
        self.state[asset_key] = state
        return state

    def report(self, top_n=10):
        counts = {}
        for st in self.state.values():
            counts[st] = counts.get(st, 0) + 1
        # rank untested: endpoints/services first (testable surface),
        # then shallower assets; deterministic by key as tiebreak.
        rank = {"endpoint": 0, "service": 1, "app": 2, "component": 3,
                "subdomain": 4, "ip": 5, "sample": 6, "root_domain": 7}
        untested = [k for k, st in self.state.items() if st == "untested"]
        untested.sort(key=lambda k: (
            rank.get(self.graph.assets[k]["kind"], 9), k))
        total = len(self.state)
        covered = total - counts.get("untested", 0) - counts.get("running", 0)
        return {"total": total, "counts_by_state": counts,
                "covered": covered,
                "coverage_ratio": (covered / total) if total else 0.0,
                "top_untested": [
                    {"key": k, "kind": self.graph.assets[k]["kind"],
                     "value": self.graph.assets[k]["value"]}
                    for k in untested[:top_n]],
                "waivers": self.waivers}


def main(argv):
    if len(argv) < 2:
        print("usage: frontier.py graph.json", file=sys.stderr)
        return 2
    sys.path.insert(0, __file__.rsplit("/", 1)[0])
    from dual_graph import DualGraph
    with open(argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
    graph = DualGraph.load(data)
    frontier = Frontier(graph)
    print(json.dumps(frontier.report(), ensure_ascii=False, indent=1,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
