#!/usr/bin/env python3
"""HEX -- dual graph: asset graph + exploration graph + anchors.

Absorption note (2026-12-16): mechanism learned from ARTEX (BaaRai/ARTEX,
AGPL-3.0) / WSARTEX design docs -- dual graph, program-computed dedup keys,
evidence-bound findings, hot/cold folding of settled exploration chains.
This is an original Hex implementation in Python; no ARTEX code is copied.
ARTEX was really installed/tested in isolation before this fusion
(evidence + guard packages and the coldgraph tests pass; see the fusion
report).  Reading the method alone was NOT counted as absorption.

WHAT THIS FIXES IN HEX
----------------------
Hex had gates, ledgers and per-sample tools, but no queryable answer to
"which conclusion was derived from which facts, and on which asset was it
tested?"  Findings could exist without an asset, without a proving fact,
and without evidence -- a statement floating free of the thing it claims
about.  This module makes that state unrepresentable:

  * ASSET GRAPH -- shared truth about targets.  Node kinds: root_domain,
    subdomain, ip, service, app, endpoint, sample, component.  The dedup
    key is computed BY THE PROGRAM from (kind, normalized value, parent
    key); an agent submitting the same asset twice gets the same node.
    Agents never choose keys.
  * EXPLORATION GRAPH -- per-task progression chain.  Node kinds: goal, intent, fact,
    finding, hint.  Edges: spawns / derived_from / yields / proves,
    always parent -> child.
  * ANCHORS -- exploration node -> asset node.  A finding with no anchor,
    no proving fact, or no valid evidence hash is REJECTED (fail closed),
    not recorded as a weaker finding.
  * LINEAGE -- finding -> proving facts -> intents -> goal, walkable.
  * COVERAGE -- which assets have anchored exploration and which do not.
  * HOT/COLD -- a settled chain with no live downstream intent folds into
    a cold block (context compression); any live branch keeps its whole
    ancestor chain hot.  Debounce: a chain must be settled for >= R
    rounds before it may fold.

Deterministic, zero dependencies, no network.  CLI:

    python3 tools/dual_graph.py graph.json [--finding ID]

graph.json: {"assets": [...], "exploration": [...], "edges": [...],
             "anchors": [...]}  -- see load() for the exact shape.
"""
import hashlib
import json
import re
import sys

ASSET_KINDS = {"root_domain", "subdomain", "ip", "service", "app",
               "endpoint", "sample", "component"}
EXPLORATION_KINDS = {"goal", "intent", "fact", "finding", "hint"}
EDGE_RELS = {"spawns", "derived_from", "yields", "proves"}
LIVE_STATES = {"live", "paused", "running", "open"}
SETTLED_STATES = {"done", "blocked", "exhausted", "stopped", "settled"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class DualGraphError(ValueError):
    pass


def _normalize(kind, value):
    v = str(value).strip()
    if kind in ("root_domain", "subdomain"):
        v = v.lower().rstrip(".")
        if "://" in v:
            v = v.split("://", 1)[1].split("/", 1)[0]
        v = v.split(":", 1)[0]
    elif kind == "service":
        v = v.lower()
        for scheme, port in (("http://", ":80"), ("https://", ":443")):
            if v.startswith(scheme):
                v = v[len(scheme):]
                if v.endswith(port):
                    v = v[: -len(port)]
    elif kind == "endpoint":
        v = v.rstrip("/") or "/"
    return v


def asset_key(kind, value, parent_key=""):
    """Program-computed dedup key.  Agents submit raw values only."""
    if kind not in ASSET_KINDS:
        raise DualGraphError("unknown asset kind: %r" % (kind,))
    raw = "%s|%s|%s" % (kind, _normalize(kind, value), parent_key or "")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class DualGraph:
    def __init__(self):
        self.assets = {}        # key -> {key, kind, value, parent}
        self.nodes = {}         # id -> {id, kind, state, evidence, settled_rounds}
        self.edges = []         # {from, rel, to}
        self.anchors = {}       # exploration id -> set(asset key)

    # ---------------------------------------------------------- assets
    def add_asset(self, kind, value, parent_key=""):
        if parent_key and parent_key not in self.assets:
            raise DualGraphError("parent asset not in graph: %s" % parent_key)
        key = asset_key(kind, value, parent_key)
        if key not in self.assets:
            self.assets[key] = {"key": key, "kind": kind,
                                "value": _normalize(kind, value),
                                "parent": parent_key or None}
        return key

    # ----------------------------------------------------- exploration
    def add_node(self, node_id, kind, state="live", evidence="",
                 settled_rounds=0, idle_rounds=0, evidence_content=None):
        if kind not in EXPLORATION_KINDS:
            raise DualGraphError("unknown exploration kind: %r" % (kind,))
        if node_id in self.nodes:
            raise DualGraphError("duplicate exploration id: %s" % node_id)
        self.nodes[node_id] = {"id": node_id, "kind": kind, "state": state,
                               "evidence": evidence or "",
                               "settled_rounds": int(settled_rounds),
                               "idle_rounds": int(idle_rounds),
                               "evidence_content": evidence_content}
        return node_id

    def add_edge(self, frm, rel, to):
        if rel not in EDGE_RELS:
            raise DualGraphError("unknown edge rel: %r" % (rel,))
        for n in (frm, to):
            if n not in self.nodes:
                raise DualGraphError("edge endpoint not in graph: %s" % n)
        self.edges.append({"from": frm, "rel": rel, "to": to})

    def anchor(self, node_id, asset):
        if node_id not in self.nodes:
            raise DualGraphError("anchor source not in graph: %s" % node_id)
        if asset not in self.assets:
            raise DualGraphError("anchor target not in graph: %s" % asset)
        self.anchors.setdefault(node_id, set()).add(asset)

    # --------------------------------------------------------- finding
    def validate_finding(self, node_id):
        """Fail closed: a finding needs anchor + proving fact + evidence."""
        node = self.nodes.get(node_id)
        if node is None or node["kind"] != "finding":
            raise DualGraphError("not a finding: %s" % node_id)
        problems = []
        if not self.anchors.get(node_id):
            problems.append("no anchor: finding is not bound to any asset")
        proving = [e["from"] for e in self.edges
                   if e["to"] == node_id and e["rel"] == "proves"
                   and self.nodes[e["from"]]["kind"] == "fact"]
        if not proving:
            problems.append("no proving fact")
        elif not any(self.anchors.get(f) for f in proving):
            problems.append("proving fact is not anchored to any asset")
        if self._proof_has_cycle(node_id):
            problems.append("proof subgraph has a cycle (self-justifying)")
        if not _SHA256.match(node["evidence"] or ""):
            problems.append("evidence is not a sha256 hash")
        elif node.get("evidence_content") is not None:
            digest = hashlib.sha256(
                str(node["evidence_content"]).encode("utf-8")).hexdigest()
            if digest != node["evidence"]:
                problems.append("evidence hash does not recompute "
                                "from the anchored content")
        return {"finding": node_id, "ok": not problems,
                "problems": problems, "proving_facts": sorted(proving),
                "anchors": sorted(self.anchors.get(node_id, ()))}

    def _proof_has_cycle(self, node_id):
        parents = {}
        for e in self.edges:
            parents.setdefault(e["to"], []).append(e["from"])
        stack, visiting, done = [(node_id, iter(parents.get(node_id, ())))], {node_id}, set()
        while stack:
            cur, it = stack[-1]
            advanced = False
            for nxt in it:
                if nxt in visiting:
                    return True
                if nxt not in done:
                    visiting.add(nxt)
                    stack.append((nxt, iter(parents.get(nxt, ()))))
                    advanced = True
                    break
            if not advanced:
                visiting.discard(cur)
                done.add(cur)
                stack.pop()
        return False

    def lineage(self, node_id):
        """Walk parents (proves/derived_from/yields/spawns) to the goal."""
        if node_id not in self.nodes:
            raise DualGraphError("node not in graph: %s" % node_id)
        seen, order, frontier = set(), [], [node_id]
        while frontier:
            cur = frontier.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            order.append(cur)
            for e in self.edges:
                if e["to"] == cur and e["from"] not in seen:
                    frontier.append(e["from"])
        return {"node": node_id, "chain": order,
                "kinds": {n: self.nodes[n]["kind"] for n in order},
                "assets": sorted({a for n in order
                                  for a in self.anchors.get(n, ())})}

    # -------------------------------------------------------- coverage
    def coverage(self):
        tested, covered = set(), set()
        for node_id, keys in self.anchors.items():
            if self.nodes[node_id]["kind"] in ("intent", "fact", "finding"):
                for key in keys:
                    tested.add(key)
                    # ancestors are exercised but NOT directly tested;
                    # keep the two labels distinct so coverage cannot be
                    # inflated by testing one leaf.  Siblings stay out.
                    cur = self.assets[key]["parent"]
                    while cur:
                        covered.add(cur)
                        cur = self.assets[cur]["parent"]
        covered -= tested
        return {"assets": len(self.assets),
                "tested": sorted(tested),
                "covered_ancestors": sorted(covered),
                "untested": sorted(set(self.assets) - tested - covered)}

    # -------------------------------------------------------- hot/cold
    def cold_blocks(self, debounce_rounds=6, min_block=2):
        """Settled chains with no live downstream intent may fold.

        A node is HOT if it is a live intent or has a live intent
        downstream.  Cold nodes settled for < debounce_rounds stay hot
        (recently cooled is not yet foldable).  Remaining cold nodes are
        grouped by connectivity; groups smaller than min_block stay
        unfolded singletons.
        """
        children = {}
        for e in self.edges:
            children.setdefault(e["from"], []).append(e["to"])

        def has_live_downstream(start):
            stack, seen = [start], set()
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                n = self.nodes[cur]
                if (n["kind"] == "intent" and n["state"] in LIVE_STATES
                        and n.get("idle_rounds", 0) <= 12):
                    return True
                stack.extend(children.get(cur, ()))
            return False

        cold = []
        for node_id, n in self.nodes.items():
            if has_live_downstream(node_id):
                continue
            if n["settled_rounds"] < debounce_rounds:
                continue
            cold.append(node_id)
        cold_set = set(cold)
        neighbours = {n: set() for n in cold}
        for e in self.edges:
            if e["from"] in cold_set and e["to"] in cold_set:
                neighbours[e["from"]].add(e["to"])
                neighbours[e["to"]].add(e["from"])
        blocks, seen = [], set()
        for n in sorted(cold):
            if n in seen:
                continue
            comp, stack = [], [n]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                comp.append(cur)
                stack.extend(neighbours[cur])
            if len(comp) >= min_block:
                blocks.append(sorted(comp))
        return {"cold_blocks": blocks,
                "hot": sorted(set(self.nodes) - cold_set),
                "unfolded_cold": sorted(
                    cold_set - {x for b in blocks for x in b})}

    # ------------------------------------------------------------ load
    @classmethod
    def load(cls, data):
        g = cls()
        key_by_ref = {}
        for a in data.get("assets", []):
            parent = key_by_ref.get(a.get("parent", ""), a.get("parent", ""))
            key = g.add_asset(a["kind"], a["value"], parent or "")
            if a.get("ref"):
                key_by_ref[a["ref"]] = key
        for n in data.get("exploration", []):
            g.add_node(n["id"], n["kind"], n.get("state", "live"),
                       n.get("evidence", ""), n.get("settled_rounds", 0),
                       n.get("idle_rounds", 0), n.get("evidence_content"))
        for e in data.get("edges", []):
            g.add_edge(e["from"], e["rel"], e["to"])
        for a in data.get("anchors", []):
            g.anchor(a["node"], key_by_ref.get(a["asset"], a["asset"]))
        return g

    def report(self):
        findings = [self.validate_finding(n) for n, v in
                    sorted(self.nodes.items()) if v["kind"] == "finding"]
        return {"assets": len(self.assets), "nodes": len(self.nodes),
                "edges": len(self.edges), "findings": findings,
                "coverage": self.coverage(),
                "cold": self.cold_blocks(),
                "ok": all(f["ok"] for f in findings)}


def main(argv):
    if len(argv) < 2:
        print(__doc__.split("CLI:")[1].strip(), file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        graph = DualGraph.load(json.load(fh))
    if "--finding" in argv:
        fid = argv[argv.index("--finding") + 1]
        out = {"validation": graph.validate_finding(fid),
               "lineage": graph.lineage(fid)}
    else:
        out = graph.report()
    print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
    return 0 if out.get("ok", out.get("validation", {}).get("ok")) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
