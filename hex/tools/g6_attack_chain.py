#!/usr/bin/env python3
"""G6 -- the UNIFIED ATTACK-CHAIN GRAPH.

The gap (work/gaps.jsonl):

    G6-unified-attack-chain-graph
    "Unified attack-chain graph: fixed node/edge types, every scanner
     writes findings into the same graph, chaining rules run on it"

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
The platform has many scanners and they do not talk to each other.  The
secret hunt finds a credential.  The crypto CBOM finds a crypto
primitive.  The symbolic engine finds a taint flow into a SQL sink.
The manifest audit finds an exported component.  Each of them writes its
own file, in its own shape, with its own idea of what a "finding" is.

So a reader has to stitch the chain together by hand:

    "the exported component -- is it reachable by the exported Intent
     filter?  does it read the credential the secret hunt found?  does the
     credential reach the crypto primitive?"

A hand-stitched chain is not a finding.  It is a story, and the story is
as good as the reader's memory on the day it is written.

So there is ONE GRAPH, with FIXED node and edge types, every scanner
writes into it, and CHAINING RULES run on it.

THE NODE AND EDGE TYPES
-----------------------
A node is one of exactly four kinds:

    ASSET       a thing in the sample: a file, a component, a secret
    CAPABILITY  a thing the sample CAN do: a crypto primitive, a
                dangerous API, an exported entry point
    BEHAVIOUR   a thing that HAPPENS: a taint flow, a call, an
                assignment
    FINDING     a scanner's claim, with its verdict

An edge is one of exactly five kinds:

    CONTAINS    an asset contains a capability
    REACHES     an asset or capability reaches a behaviour
    FLOWS       data flows from one node to another (taint)
    ENABLES     a capability enables a behaviour
    TRIGGERS    an entry point triggers a capability

Both sets are CLOSED: an unknown node kind or edge kind is an ERROR,
not a silently-accepted new type.  A graph whose vocabulary drifts is
not a graph, it is a pile.

THE RULES
---------
A chain is a PATH through the graph.  Two rules run on it, and both are
deterministic:

  R1  ENTRY POINT -> DANGEROUS CAPABILITY
      A chain that starts at an EXPORTED entry point and reaches a
      dangerous capability is an ATTACK CHAIN.  It is reportable.

  R2  DATA FLOW INTO A DANGEROUS CAPABILITY
      A chain where tainted data FLOWS into a dangerous capability is an
      ATTACK CHAIN.  It is reportable.

Both rules need every edge on the path to be present in the graph.  A
rule does not INFER a missing edge: if the graph has no edge from the
entry point to the dangerous capability, there is no chain, however
plausible the story.

WHAT THE TOOL DOES NOT DO
-------------------------
It does not decide that a chain is exploitable.  It reports that the
CHAIN EXISTS in the evidence, and it names the edges it walked.  The
exploitability claim belongs to a human or to a separate, explicit
check -- not to the graph builder.

Usage:
    python3 g6_attack_chain.py --findings findings.json \
        [--findings more.json ...] [--json out.json]
"""
import argparse
import json
import os
import sys

# ------------------------------------------------------------- the vocabulary

NODE_KINDS = ("ASSET", "CAPABILITY", "BEHAVIOUR", "FINDING")
EDGE_KINDS = ("CONTAINS", "REACHES", "FLOWS", "ENABLES", "TRIGGERS")

# The capabilities that make a chain dangerous.  Fixed list, so the
# rule is a rule and not a judgement.
DANGEROUS_CAPABILITIES = (
    "EXECUTE_COMMAND",
    "SQL_EXECUTE",
    "DESERIALIZE",
    "WRITE_FILE",
    "LOAD_URL",
    "CRYPTO_WEAK",
    "READ_EXTERNAL_STORAGE",
)

# An entry point that an OUTSIDE actor can reach.
EXTERNAL_ENTRY_CAPABILITIES = (
    "EXPORTED_COMPONENT",
    "EXPORTED_INTENT_FILTER",
)


class GraphError(Exception):
    """The graph is malformed: an unknown type, or a broken edge."""


# ------------------------------------------------------------- the graph

class Graph:
    """The unified graph: fixed node kinds, fixed edge kinds."""

    def __init__(self):
        self.nodes = {}          # id -> node dict
        self.edges = []          # list of edge dicts

    # -- construction ------------------------------------------------

    def add_node(self, node_id, kind, **attrs):
        """Add (or update) a node.  The kind must be one of the four."""
        if kind not in NODE_KINDS:
            raise GraphError("unknown node kind %r -- the vocabulary is "
                             "closed: %s" % (kind, ", ".join(NODE_KINDS)))
        node = self.nodes.get(node_id)
        if node is None:
            node = {"id": node_id, "kind": kind}
            self.nodes[node_id] = node
        elif node["kind"] != kind:
            raise GraphError("node %r is already a %s and cannot become a "
                             "%s" % (node_id, node["kind"], kind))
        for key, val in attrs.items():
            node[key] = val
        return node

    def add_edge(self, src, dst, kind, **attrs):
        """Add an edge.  Both ends must exist; the kind must be known."""
        if kind not in EDGE_KINDS:
            raise GraphError("unknown edge kind %r -- the vocabulary is "
                             "closed: %s" % (kind, ", ".join(EDGE_KINDS)))
        for end in (src, dst):
            if end not in self.nodes:
                raise GraphError("edge %r -> %r names a node that does not "
                                 "exist" % (src, dst))
        edge = {"src": src, "dst": dst, "kind": kind}
        for key, val in attrs.items():
            edge[key] = val
        self.edges.append(edge)
        return edge

    # -- queries -----------------------------------------------------

    def out_edges(self, node_id):
        return [e for e in self.edges if e["src"] == node_id]

    def nodes_of_kind(self, kind):
        return [n for n in self.nodes.values() if n["kind"] == kind]

    def edges_of_kind(self, kind):
        return [e for e in self.edges if e["kind"] == kind]


# ------------------------------------------------------------- the writer
#
# Every scanner writes findings into the same graph.  The shape is
# fixed:
#
#   {
#     "scanner": "g2.secret_hunt",
#     "findings": [
#       {"id": "S1", "node": "SECRET:vendorsecretkey", "kind": "ASSET",
#        "caps": ["READ_EXTERNAL_STORAGE"],
#        "edges": [["ASSET:foo", "CONTAINS", "SECRET:vendorsecretkey"]],
#        "verdict": "REPRODUCED"}
#     ]
#   }
#
# `node` is the node the finding is ABOUT; `caps` are the capabilities
# the finding grants it; `edges` are the edges the finding contributes.
# A scanner that names an unknown node kind or edge kind is REJECTED --
# the vocabulary is closed, and a scanner cannot quietly invent a type.

def _node_kind_and_capability(node_id):
    """Derive a node's KIND (and CAPABILITY) from its id.

    The id is "<KIND>:<name>", and the KIND is the fixed vocabulary.
    So "CAPABILITY:SQL_EXECUTE" is a CAPABILITY whose capability is
    SQL_EXECUTE, and "ASSET:source" is an ASSET.

    Returns (kind, capability_or_None).  A node id with no prefix is a
    FINDING -- the kind a scanner's claim lands in by default.
    """
    head, sep, tail = node_id.partition(":")
    if sep and head in NODE_KINDS:
        if head == "CAPABILITY" and tail:
            return head, tail
        return head, None
    return "FINDING", None


def write_findings(graph, scanner, findings, strict=True):
    """Write one scanner's findings into the graph.

    Returns (written, errors).  With strict=False the bad findings are
    skipped and recorded; with strict=True the first bad finding raises
    GraphError, so a scanner cannot half-write.
    """
    written = 0
    errors = []
    for finding in findings or []:
        try:
            node_id = finding.get("node")
            kind = finding.get("kind")
            if not node_id:
                raise GraphError("finding %r names no node"
                                 % finding.get("id"))
            # The node's KIND comes from the finding when it gives one,
            # and otherwise from the id's prefix -- so a scanner that
            # forgets to say is still in the fixed vocabulary, not in a
            # vocabulary of its own.
            if kind is None:
                kind, derived = _node_kind_and_capability(node_id)
            else:
                _, derived = _node_kind_and_capability(node_id)
            # The CAPABILITY attribute is what the rules match on, so it
            # is taken from the finding.  A node named
            # "CAPABILITY:SQL_EXECUTE" declares the capability
            # SQL_EXECUTE -- that is the fixed vocabulary the rules use.
            capability = finding.get("capability")
            if capability is None and derived:
                capability = derived
            attrs = {
                "finding_id": finding.get("id"),
                "scanner": scanner,
                "verdict": finding.get("verdict"),
                "evidence": finding.get("evidence"),
            }
            if capability is not None:
                attrs["capability"] = capability
            # `tainted` marks a source of untrusted data.  It is a
            # property of the NODE, not of the finding, so it is
            # copied onto the node -- and the rules walk back to it.
            if finding.get("tainted"):
                attrs["tainted"] = True
            # `is_credential` marks the asset as a credential.  The
            # rules ask the question; the scanner supplies the answer.
            if finding.get("is_credential"):
                attrs["is_credential"] = True
            node = graph.add_node(node_id, kind, **attrs)
            for cap in finding.get("caps", []) or []:
                cap_id = cap if ":" in cap else "CAPABILITY:%s" % cap
                cap_kind, cap_attr = _node_kind_and_capability(cap_id)
                graph.add_node(cap_id, cap_kind,
                               capability=cap_attr or cap,
                               scanner=scanner)
                graph.add_edge(node_id, cap_id, "CONTAINS",
                               scanner=scanner)
            for edge in finding.get("edges", []) or []:
                if len(edge) != 3:
                    raise GraphError("edge %r is not (src, kind, dst)"
                                     % (edge,))
                src, ekind, dst = edge
                # An edge may name a node another scanner contributes.
                # The endpoint is CREATED (in the fixed vocabulary, from
                # its id) if it does not exist yet, so a scanner's edges
                # can cross into another's nodes -- which is the whole
                # point of ONE graph.
                for end in (src, dst):
                    if end not in graph.nodes:
                        end_kind, end_cap = _node_kind_and_capability(end)
                        graph.add_node(end, end_kind, scanner=scanner,
                                       capability=end_cap)
                graph.add_edge(src, dst, ekind, scanner=scanner)
            written += 1
        except GraphError as exc:
            if strict:
                raise
            errors.append(str(exc))
    return written, errors


# ------------------------------------------------------------- the rules

def find_chains(graph, max_depth=8):
    """Run the chaining rules over the graph.

    R1: an EXTERNAL entry point REACHES a dangerous capability.
    R2: tainted data FLOWS into a dangerous capability.

    A rule walks only edges that ARE IN THE GRAPH.  It never infers a
    missing edge, and it never asserts a chain it cannot walk.
    """
    chains = []

    # -- R1: entry point -> dangerous capability ---------------------
    entries = [n for n in graph.nodes.values()
               if n.get("capability") in EXTERNAL_ENTRY_CAPABILITIES]
    dangerous = set(DANGEROUS_CAPABILITIES)
    danger_nodes = [n for n in graph.nodes.values()
                    if n.get("capability") in dangerous]
    for entry in entries:
        for path in _walk(graph, entry["id"], danger_nodes, max_depth):
            chains.append({
                "rule": "R1",
                "start": entry["id"],
                "end": path[-1]["dst"],
                "edges": path,
                "capability": graph.nodes[path[-1]["dst"]].get("capability"),
                "scanners": _chain_scanners(path, graph),
            })

    # -- R2: tainted data FLOWS into a dangerous capability ----------
    flow_edges = graph.edges_of_kind("FLOWS")
    for edge in flow_edges:
        target = graph.nodes.get(edge["dst"])
        if target is None:
            continue
        if target.get("capability") not in dangerous:
            continue
        # the flow must come from somewhere: walk BACK to a tainted
        # source node, and the flow edge itself is on the path
        source = _walk_back(graph, edge["src"], max_depth)
        if source is None:
            continue
        chains.append({
            "rule": "R2",
            "start": source["source"],
            "end": edge["dst"],
            "edges": source["edges"] + [edge],
            "capability": target.get("capability"),
            "scanners": _chain_scanners(source["edges"] + [edge], graph),
        })

    # -- R3: an exported component EXPOSES a credential ---------------
    # The exported component CONTAINS the credential.  The chain is:
    # the exported-component capability TRIGGERS the component, and the
    # component CONTAINS the asset, and the asset is a credential.
    for edge in graph.edges_of_kind("TRIGGERS"):
        entry_cap = graph.nodes.get(edge["src"])
        component = graph.nodes.get(edge["dst"])
        if entry_cap is None or component is None:
            continue
        if entry_cap.get("capability") not in EXTERNAL_ENTRY_CAPABILITIES:
            continue
        for inner in graph.out_edges(component["id"]):
            if inner["kind"] != "CONTAINS":
                continue
            asset = graph.nodes.get(inner["dst"])
            if asset is None:
                continue
            if not asset.get("is_credential"):
                continue
            chains.append({
                "rule": "R3",
                "start": edge["src"],
                "end": inner["dst"],
                "edges": [edge, inner],
                "capability": "EXPORTED_CREDENTIAL",
                "scanners": _chain_scanners([edge, inner], graph),
            })
    return chains


def _walk(graph, start_id, targets, max_depth):
    """Every simple path from start_id to a node in targets."""
    target_ids = set(n["id"] for n in targets)
    results = []
    seen_paths = set()

    def rec(node_id, path, visited):
        if len(path) > max_depth:
            return
        for edge in graph.out_edges(node_id):
            if edge["dst"] in visited:
                continue
            new_path = path + [edge]
            if edge["dst"] in target_ids:
                key = tuple(e["src"] + "->" + e["dst"] + ":" + e["kind"]
                            for e in new_path)
                if key not in seen_paths:
                    seen_paths.add(key)
                    results.append(new_path)
            rec(edge["dst"], new_path, visited | {edge["dst"]})

    rec(start_id, [], {start_id})
    return results


def _walk_back(graph, node_id, max_depth):
    """Walk BACK from a node to a tainted source.

    A source is a node with `tainted` set truthy.  The walk follows
    incoming FLOWS edges.  Returns {"source": id, "edges": [...]}.
    """
    incoming = {}
    for edge in graph.edges:
        incoming.setdefault(edge["dst"], []).append(edge)

    best = None

    def rec(cur, path, visited):
        nonlocal best
        if len(path) > max_depth:
            return
        node = graph.nodes.get(cur)
        if node is not None and node.get("tainted"):
            if best is None or len(path) < len(best["edges"]):
                best = {"source": cur, "edges": list(path)}
            return
        for edge in incoming.get(cur, []):
            if edge["kind"] != "FLOWS":
                continue
            if edge["src"] in visited:
                continue
            rec(edge["src"], [edge] + path, visited | {edge["src"]})

    rec(node_id, [], {node_id})
    return best


def _scanners(path):
    """The scanners that contributed to a chain.

    The NODES on the path count too, not only the edges: the scanner
    that found the credential is part of the chain even though it
    contributed the node rather than an edge.  Without that, a chain
    that crosses two scanners would name only the one that drew the
    edge, and the reader would not see that the second scanner had a
    hand in it.
    """
    out = []
    for edge in path:
        s = edge.get("scanner")
        if s and s not in out:
            out.append(s)
    return out


def _chain_scanners(path, graph):
    """The scanners of the edges AND of the nodes on the path."""
    out = list(_scanners(path))
    for edge in path:
        for end in (edge.get("src"), edge.get("dst")):
            node = graph.nodes.get(end)
            if not node:
                continue
            s = node.get("scanner")
            if s and s not in out:
                out.append(s)
    return out


# ------------------------------------------------------------- the report

def build_graph(scanner_inputs):
    """Build the graph from a list of {scanner, findings} records."""
    graph = Graph()
    written = 0
    errors = []
    for record in scanner_inputs:
        scanner = record.get("scanner") or "unknown"
        n, errs = write_findings(graph, scanner, record.get("findings"),
                                  strict=False)
        written += n
        errors.extend(errs)
    return graph, written, errors


def build_report(scanner_inputs):
    """The full report: the graph, the chains, the counts."""
    graph, written, errors = build_graph(scanner_inputs)
    chains = find_chains(graph)
    by_rule = {}
    for chain in chains:
        by_rule.setdefault(chain["rule"], []).append(chain)
    return {
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "node_kinds": dict((k, len(graph.nodes_of_kind(k)))
                           for k in NODE_KINDS),
        "edge_kinds": dict((k, len(graph.edges_of_kind(k)))
                           for k in EDGE_KINDS),
        "findings_written": written,
        "rejected_findings": errors,
        "chains": chains,
        "chain_count": len(chains),
        "chains_by_rule": dict((k, len(v)) for k, v in by_rule.items()),
        "scanners": sorted(set(n.get("scanner") for n in graph.nodes.values()
                               if n.get("scanner"))),
        "ok": written > 0 and len(chains) > 0,
    }


def format_report(report):
    out = []
    out.append("UNIFIED ATTACK-CHAIN GRAPH")
    out.append("  scanners : %s" % ", ".join(report["scanners"]))
    out.append("  findings : %d written, %d rejected"
               % (report["findings_written"],
                  len(report["rejected_findings"])))
    out.append("  nodes    : %d %s" % (report["nodes"],
                                       report["node_kinds"]))
    out.append("  edges    : %d %s" % (report["edges"],
                                       report["edge_kinds"]))
    out.append("  CHAINS   : %d %s" % (report["chain_count"],
                                       report["chains_by_rule"]))
    for err in report["rejected_findings"]:
        out.append("    REJECTED: %s" % err)
    for chain in report["chains"]:
        out.append("  [%s] %s -> %s (%s)"
                   % (chain["rule"], chain["start"], chain["end"],
                      chain["capability"]))
        for edge in chain["edges"]:
            out.append("      %s --%s--> %s"
                       % (edge["src"], edge["kind"], edge["dst"]))
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G6 unified attack-chain graph: fixed node and edge "
                    "types, every scanner writes into the same graph, "
                    "chaining rules run on it.")
    ap.add_argument("--findings", action="append", required=True,
                    help="a JSON file of scanner findings; repeatable")
    ap.add_argument("--json", default=None,
                    help="write the report as JSON here")
    args = ap.parse_args(argv)

    scanner_inputs = []
    for path in args.findings:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
        if isinstance(payload, dict):
            scanner_inputs.append(payload)
        else:
            scanner_inputs.append({"scanner": os.path.basename(path),
                                   "findings": payload})
    report = build_report(scanner_inputs)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
