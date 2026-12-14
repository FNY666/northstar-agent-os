"""G6 -- the UNIFIED ATTACK-CHAIN GRAPH.

The gap (work/gaps.jsonl):

    G6-unified-attack-chain-graph
    "Unified attack-chain graph: fixed node/edge types, every scanner
     writes findings into the same graph, chaining rules run on it"

WHAT IS GUARDED
---------------
  * the node and edge vocabularies are CLOSED -- an unknown kind is an
    error, not a silently accepted new type;
  * every scanner writes into the SAME graph;
  * the chaining rules run on it, and a chain is only reported when
    every edge on the path is actually IN the graph.

Three items:

  g6.attack.chain.graph.verdict     -- the graph holds the findings and
                                        the rules find the chains
  g6.attack.chain.graph.has.teeth    -- the graph FAILS when the
                                        property it claims to check is
                                        removed
  g6.attack.chain.graph.is.a.gate.step -- the graph is a REGISTERED tool
                                        the API can dispatch

THE TEETH
---------
  1. THE VOCABULARY IS NOT CLOSED.  Reverted: an unknown node kind is
     accepted, so a scanner can invent a type.
  2. A MISSING EDGE IS INFERRED.  Reverted: the rule connects an entry
     point to a dangerous capability that the graph never linked.
  3. THE TAINT SOURCE IS NOT REQUIRED.  Reverted: a flow into a
     dangerous capability is a chain even with no tainted source.
  4. EVERY SCANNER WRITES ITS OWN GRAPH.  Reverted: the scanners'
     findings never meet.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
import inspect
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import BASE, work, skipped                  # noqa: E402
import g6_attack_chain as ac                            # noqa: E402


HERE = os.path.dirname(os.path.abspath(__file__))
TOOL_PATH = os.path.join(BASE, "tools", "g6_attack_chain.py")


def _scanner_inputs():
    """Three scanners' findings, as they would arrive separately.

    The chain the rules must find:

        EXPORTED_COMPONENT  --TRIGGERS-->  COMPONENT:exported-activity
        --REACHES-->  BEHAVIOUR:tainted-input
        --FLOWS-->     CAPABILITY:SQL_EXECUTE

    and the second chain, a taint flow with no entry point:

        ASSET:source  --FLOWS-->  CAPABILITY:EXECUTE_COMMAND
    """
    return [
        {
            "scanner": "g2.manifest_audit",
            "findings": [
                {"id": "M1", "node": "CAPABILITY:EXPORTED_COMPONENT",
                 "kind": "CAPABILITY", "caps": [],
                 "evidence": "the activity is exported",
                 "verdict": "REPRODUCED"},
                {"id": "M2", "node": "COMPONENT:exported-activity",
                 "kind": "ASSET", "caps": [],
                 "edges": [["CAPABILITY:EXPORTED_COMPONENT", "TRIGGERS",
                            "COMPONENT:exported-activity"]],
                 "verdict": "REPRODUCED"},
            ],
        },
        {
            "scanner": "g3.symbolic_engine",
            "findings": [
                {"id": "S1", "node": "BEHAVIOUR:tainted-input",
                 "kind": "BEHAVIOUR", "caps": [],
                 "edges": [["COMPONENT:exported-activity", "REACHES",
                            "BEHAVIOUR:tainted-input"]],
                 "verdict": "VULNERABLE"},
                {"id": "S2", "node": "CAPABILITY:SQL_EXECUTE",
                 "kind": "CAPABILITY", "caps": [],
                 "edges": [["BEHAVIOUR:tainted-input", "FLOWS",
                            "CAPABILITY:SQL_EXECUTE"]],
                 "verdict": "VULNERABLE"},
            ],
        },
        {
            "scanner": "g2.secret_hunt",
            "findings": [
                {"id": "H1", "node": "ASSET:source",
                 "kind": "ASSET", "caps": [], "tainted": True,
                 "edges": [["ASSET:source", "FLOWS",
                            "CAPABILITY:EXECUTE_COMMAND"]],
                 "verdict": "REPRODUCED"},
                {"id": "H2", "node": "CAPABILITY:EXECUTE_COMMAND",
                 "kind": "CAPABILITY", "caps": [],
                 "verdict": "REPRODUCED"},
            ],
        },
    ]


def register(item):
    item("g6.attack.chain.graph.verdict",
         "G6 attack chain",
         "the unified graph holds every scanner's findings under one fixed "
         "vocabulary, and the chaining rules find the chains that are "
         "actually walked in the graph",
         graph_verdict)
    item("g6.attack.chain.graph.has.teeth",
         "G6 attack chain",
         "the unified graph FAILS when the property it claims to check is "
         "removed: an open vocabulary, an inferred edge, a taint source "
         "not required, scanners that never meet",
         graph_has_teeth)
    item("g6.attack.chain.graph.is.a.gate.step",
         "G6 attack chain",
         "the unified attack-chain graph is a REGISTERED tool the API can "
         "dispatch",
         graph_is_a_gate_step)
    item("g6.attack.chain.graph.on.the.real.diva.sample",
         "G6 attack chain",
         "the bridge turns the REAL DIVA scanner output into the graph, and "
         "the graph finds the exported-credential chains the manifest audit "
         "and the secret hunt found SEPARATELY",
         graph_on_the_real_sample)


# --------------------------------------------------------------- item 1

def graph_verdict():
    """The graph holds the findings and the rules find the chains."""
    lines = []
    inputs = _scanner_inputs()
    report = ac.build_report(inputs)
    lines.append("the graph: %d nodes %s" % (report["nodes"],
                                              report["node_kinds"]))
    lines.append("the edges: %d %s" % (report["edges"],
                                        report["edge_kinds"]))
    lines.append("the scanners: %s" % report["scanners"])

    # -- every scanner wrote into the SAME graph ----------------------
    if sorted(report["scanners"]) != ["g2.manifest_audit",
                                      "g2.secret_hunt",
                                      "g3.symbolic_engine"]:
        lines.append("FAIL: the scanners are %s" % report["scanners"])
        return False, "\n".join(lines)
    if report["findings_written"] != 6:
        lines.append("FAIL: %d findings written, expected 6"
                     % report["findings_written"])
        return False, "\n".join(lines)
    lines.append("all three scanners wrote into the one graph: %d findings"
                 % report["findings_written"])

    # -- the vocabulary is closed --------------------------------------
    if sorted(report["node_kinds"]) != sorted(ac.NODE_KINDS):
        lines.append("FAIL: the node vocabulary is %s" % report["node_kinds"])
        return False, "\n".join(lines)
    if sorted(report["edge_kinds"]) != sorted(ac.EDGE_KINDS):
        lines.append("FAIL: the edge vocabulary is %s" % report["edge_kinds"])
        return False, "\n".join(lines)
    lines.append("the node and edge vocabularies are the fixed four and "
                 "five")

    # -- the rules found the chains -----------------------------------
    chains = report["chains"]
    lines.append("the chains: %d %s" % (report["chain_count"],
                                        report["chains_by_rule"]))
    if not report["chains_by_rule"].get("R1"):
        lines.append("FAIL: rule R1 (entry point -> dangerous capability) "
                     "found nothing")
        return False, "\n".join(lines)
    if not report["chains_by_rule"].get("R2"):
        lines.append("FAIL: rule R2 (tainted flow into a dangerous "
                     "capability) found nothing")
        return False, "\n".join(lines)

    # R1's chain must start at the exported component and end at the SQL
    # capability, and every edge on it must be a real edge.
    r1 = [c for c in chains if c["rule"] == "R1"]
    ends = set(c["capability"] for c in r1)
    if "SQL_EXECUTE" not in ends:
        lines.append("FAIL: R1's chains end at %s, expected SQL_EXECUTE"
                     % ends)
        return False, "\n".join(lines)
    starts = set(c["start"] for c in r1)
    if "CAPABILITY:EXPORTED_COMPONENT" not in starts:
        lines.append("FAIL: R1's chains start at %s" % starts)
        return False, "\n".join(lines)
    lines.append("R1: the exported component reaches SQL_EXECUTE")

    # R2's chain must start at the tainted source.
    r2 = [c for c in chains if c["rule"] == "R2"]
    r2_sources = set(c["start"] for c in r2)
    if "ASSET:source" not in r2_sources:
        lines.append("FAIL: R2's chains start at %s" % r2_sources)
        return False, "\n".join(lines)
    lines.append("R2: the tainted source flows into EXECUTE_COMMAND")

    # -- a chain names the scanners whose edges it walked --------------
    all_scanners = set()
    for chain in chains:
        all_scanners.update(chain["scanners"])
    if "g2.manifest_audit" not in all_scanners or \
            "g3.symbolic_engine" not in all_scanners:
        lines.append("FAIL: the chain does not name the scanners it "
                     "crossed: %s" % sorted(all_scanners))
        return False, "\n".join(lines)
    lines.append("a chain names every scanner it crossed: %s"
                 % sorted(all_scanners))

    # -- the rules do not INFER a missing edge ------------------------
    # Remove the REACHES edge and R1 must find nothing: the graph has
    # no path, so there is no chain.
    trimmed = [
        {"scanner": rec["scanner"],
         "findings": [dict(f, edges=[e for e in f.get("edges", [])
                                     if not (e[1] == "REACHES")])
                      for f in rec["findings"]]}
        for rec in inputs
    ]
    trimmed_report = ac.build_report(trimmed)
    if trimmed_report["chains_by_rule"].get("R1"):
        lines.append("FAIL: R1 still found a chain with the REACHES edge "
                     "removed: %s" % trimmed_report["chains_by_rule"])
        return False, "\n".join(lines)
    lines.append("with the REACHES edge removed, R1 finds no chain -- the "
                 "rule does not infer the missing edge")
    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def _mutate(src, old, new):
    if old not in src:
        return None
    return src.replace(old, new, 1)


def _load_from_source(source, tmp):
    path = os.path.join(tmp, "mutant-%d.py" % os.getpid())
    with open(path, "w") as fh:
        fh.write(source)
    name = "g6_attack_chain_mutant_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def graph_has_teeth():
    """Each property of the graph must be able to be lost."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g6-chain-teeth-")
    try:
        inputs = _scanner_inputs()
        base = ac.build_report(inputs)
        if not base["chains_by_rule"].get("R1") or \
                not base["chains_by_rule"].get("R2"):
            lines.append("FAIL: the baseline is wrong: %s"
                         % base["chains_by_rule"])
            return False, "\n".join(lines)
        lines.append("the baseline chains: %s" % base["chains_by_rule"])

        live = open(TOOL_PATH, encoding="utf-8").read()

        # -- teeth 1: THE VOCABULARY IS NOT CLOSED ----------------------
        broken = _mutate(live,
                         '        if kind not in NODE_KINDS:\n'
                         '            raise GraphError("unknown node kind '
                         '%r -- the vocabulary is "\n'
                         '                             "closed: %s" % (kind, '
                         '", ".join(NODE_KINDS)))\n',
                         '        if False:\n'
                         '            pass\n')
        if broken is None:
            lines.append("FAIL: teeth 1 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m1 = _load_from_source(broken, tmp)
        try:
            m1.Graph().add_node("X", "SOMETHING_NEW")
        except Exception:
            lines.append("FAIL: teeth 1 -- the mutation did not take: an "
                         "unknown node kind is still rejected")
            return False, "\n".join(lines)
        lines.append("teeth 1: with the vocabulary open, an unknown node "
                     "kind is accepted")

        # -- teeth 2: A MISSING EDGE IS INFERRED ------------------------
        # The rule connects an entry point to a dangerous capability that
        # the graph never linked.
        broken = _mutate(live,
                         '    for entry in entries:\n'
                         '        for path in _walk(graph, entry["id"], '
                         'danger_nodes, max_depth):\n'
                         '            chains.append({\n',
                         '    for entry in entries:\n'
                         '        for dn in danger_nodes:\n'
                         '            path = [{"src": entry["id"], '
                         '"dst": dn["id"], "kind": "REACHES",\n'
                         '                      "scanner": "inferred"}]\n'
                         '            chains.append({\n')
        if broken is None:
            lines.append("FAIL: teeth 2 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m2 = _load_from_source(broken, tmp)
        trimmed = [
            {"scanner": rec["scanner"],
             "findings": [dict(f, edges=[e for e in f.get("edges", [])
                                         if not (e[1] == "REACHES")])
                          for f in rec["findings"]]}
            for rec in inputs
        ]
        r2 = m2.build_report(trimmed)
        if not r2["chains_by_rule"].get("R1"):
            lines.append("FAIL: teeth 2 -- the mutation did not take: R1 "
                         "still finds nothing")
            return False, "\n".join(lines)
        lines.append("teeth 2: with the missing edge inferred, R1 reports "
                     "a chain the graph does not contain")

        # -- teeth 3: THE TAINT SOURCE IS NOT REQUIRED -----------------
        broken = _mutate(live,
                         '        source = _walk_back(graph, edge["src"], '
                         'max_depth)\n'
                         '        if source is None:\n'
                         '            continue\n',
                         '        source = {"source": edge["src"], '
                         '"edges": []}\n')
        if broken is None:
            lines.append("FAIL: teeth 3 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m3 = _load_from_source(broken, tmp)
        no_taint = [
            {"scanner": rec["scanner"],
             "findings": [dict(f, tainted=False)
                          for f in rec["findings"]]}
            for rec in inputs
        ]
        r3 = m3.build_report(no_taint)
        if not r3["chains_by_rule"].get("R2"):
            lines.append("FAIL: teeth 3 -- the mutation did not take: R2 "
                         "still finds nothing")
            return False, "\n".join(lines)
        lines.append("teeth 3: with the taint source not required, a flow "
                     "with NO tainted source is reported as a chain")

        # -- teeth 4: EVERY SCANNER WRITES ITS OWN GRAPH ----------------
        broken = _mutate(live,
                         '    for record in scanner_inputs:\n'
                         '        scanner = record.get("scanner") or '
                         '"unknown"\n'
                         '        n, errs = write_findings(graph, scanner, '
                         'record.get("findings"),\n'
                         '                                  strict=False)\n'
                         '        written += n\n'
                         '        errors.extend(errs)\n',
                         '    for record in scanner_inputs:\n'
                         '        scanner = record.get("scanner") or '
                         '"unknown"\n'
                         '        own = Graph()\n'
                         '        n, errs = write_findings(own, scanner, '
                         'record.get("findings"),\n'
                         '                                  strict=False)\n'
                         '        written += n\n'
                         '        errors.extend(errs)\n'
                         '    graph = Graph()\n')
        if broken is None:
            lines.append("FAIL: teeth 4 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m4 = _load_from_source(broken, tmp)
        r4 = m4.build_report(inputs)
        if r4["chain_count"]:
            lines.append("FAIL: teeth 4 -- the mutation did not take: %d "
                         "chains still found" % r4["chain_count"])
            return False, "\n".join(lines)
        lines.append("teeth 4: with every scanner writing its own graph, "
                     "the scanners never meet and NO chain is found")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 3

def graph_is_a_gate_step():
    """The graph must be a REGISTERED tool the API can dispatch."""
    lines = []
    sys.path.insert(0, BASE)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g6.attack_chain")
    if tool is None:
        return False, ("the attack-chain graph is not a registered tool: "
                       "g6.attack_chain is not in the registry")
    lines.append("the tool is registered: %s (gate %s)"
                 % (tool.tool_id, tool.gate))
    if tool.gate != "G6":
        lines.append("FAIL: the tool's gate is %r, expected G6" % tool.gate)
        return False, "\n".join(lines)
    if tool.adapter is None:
        lines.append("FAIL: the tool has no adapter, so the API cannot "
                     "dispatch it")
        return False, "\n".join(lines)
    lines.append("the tool has an adapter, so the API can dispatch it")

    src = inspect.getsource(tool.adapter)
    if "shell=True" in src:
        lines.append("FAIL: the adapter uses shell=True")
        return False, "\n".join(lines)
    lines.append("the adapter builds a bounded argv and uses no shell")

    tmp = tempfile.mkdtemp(prefix="g6-chain-api-")
    try:
        for i, rec in enumerate(_scanner_inputs()):
            with open(os.path.join(tmp, "s%d.json" % i), "w") as fh:
                json.dump(rec, fh)
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        paths = [os.path.join(tmp, "s%d.json" % i) for i in range(3)]
        res = tool.adapter(tool, {"findings": paths},
                           {"path": tmp}, outdir)
        lines.append("the adapter returned: %s" % res.get("summary"))
        receipt = os.path.join(outdir, "g6-attack-chain.json")
        if not os.path.isfile(receipt):
            lines.append("FAIL: the adapter wrote no receipt at %s"
                         % receipt)
            return False, "\n".join(lines)
        with open(receipt) as fh:
            model = json.load(fh)
        lines.append("the receipt: %d nodes, %d chains %s"
                     % (model.get("nodes"), model.get("chain_count"),
                        model.get("chains_by_rule")))
        if not model.get("chain_count"):
            lines.append("FAIL: the receipt found no chains")
            return False, "\n".join(lines)
        if len(model.get("scanners", [])) != 3:
            lines.append("FAIL: the receipt's scanners are %s"
                         % model.get("scanners"))
            return False, "\n".join(lines)
        lines.append("the receipt carries the graph, the chains and every "
                     "scanner that wrote into it")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 4

DIVA = os.path.join(work("samples", "round4", "diva"))
DIVA_SOURCES = os.path.join(DIVA, "gates", "sources")
DIVA_MANIFEST = os.path.join(DIVA, "diva-android", "app", "src", "main",
                              "AndroidManifest.xml")
DIVA_RES = os.path.join(DIVA, "diva-android", "app", "src", "main", "res")


def graph_on_the_real_sample():
    """The bridge over the REAL DIVA sample.

    The manifest audit finds the exported APICreds activities.  The
    secret hunt finds the API key in their source.  Neither scanner
    knows about the other, so neither reports the chain -- the exported
    activity EXPOSES the credential.  The graph finds it, because both
    findings are in ONE graph.
    """
    lines = []
    if not os.path.isdir(DIVA_SOURCES):
        return skipped("the DIVA sources tree is not present at %s"
                       % DIVA_SOURCES)
    if not os.path.isfile(DIVA_MANIFEST):
        return skipped("the DIVA manifest is not present at %s"
                       % DIVA_MANIFEST)
    import g6_scanner_bridge as sb                     # noqa: E402

    # -- the bridge finds the exported components --------------------
    entries = sb.manifest_entries(DIVA_MANIFEST)
    names = sorted(e["name"].rsplit(".", 1)[-1] for e in entries)
    lines.append("the exported, unguarded components: %s" % names)
    if "APICredsActivity" not in names:
        lines.append("FAIL: the bridge did not find the exported "
                     "APICredsActivity")
        return False, "\n".join(lines)

    # -- the secret hunt finds the API key in that activity ------------
    secrets = sb.secret_assets(DIVA_SOURCES)
    keys = [s for s in secrets
            if s["file"].endswith("APICredsActivity.java")]
    if not keys:
        lines.append("FAIL: the bridge found no credential in "
                     "APICredsActivity.java")
        return False, "\n".join(lines)
    lines.append("the credential in APICredsActivity.java: %r"
                 % keys[0]["value"][:60])

    # -- the graph finds the chain the two scanners missed -------------
    records = sb.bridge(DIVA_MANIFEST, DIVA_SOURCES)
    report = ac.build_report(records)
    lines.append("the graph: %d nodes %d edges, chains %s"
                 % (report["nodes"], report["edges"],
                    report["chains_by_rule"]))
    if not report["chains_by_rule"].get("R3"):
        lines.append("FAIL: no exported-credential chain was found: %s"
                     % report["chains_by_rule"])
        return False, "\n".join(lines)
    r3 = [c for c in report["chains"] if c["rule"] == "R3"]
    hit = [c for c in r3
           if "APICredsActivity" in c["end"]]
    if not hit:
        lines.append("FAIL: no R3 chain reaches the APICredsActivity "
                     "credential: %s" % [c["end"] for c in r3])
        return False, "\n".join(lines)
    lines.append("the exported APICredsActivity EXPOSES its credential: "
                 "%s" % hit[0]["end"][:80])

    # the chain names BOTH scanners -- that is the whole point
    scanners = set(hit[0]["scanners"])
    if not scanners >= {"g2.manifest_audit", "g2.secret_hunt"}:
        lines.append("FAIL: the chain names %s, expected both the manifest "
                     "audit and the secret hunt" % sorted(scanners))
        return False, "\n".join(lines)
    lines.append("the chain names both scanners: %s" % sorted(scanners))

    # -- the two scanners ALONE do not report the chain ----------------
    manifest_only = ac.build_report([r for r in records
                                     if r["scanner"] == "g2.manifest_audit"])
    secret_only = ac.build_report([r for r in records
                                   if r["scanner"] == "g2.secret_hunt"])
    if manifest_only["chain_count"] or secret_only["chain_count"]:
        lines.append("FAIL: a scanner alone already reports the chain "
                     "(%d / %d)" % (manifest_only["chain_count"],
                                    secret_only["chain_count"]))
        return False, "\n".join(lines)
    lines.append("neither scanner alone reports the chain (%d / %d) -- the "
                 "graph is what finds it"
                 % (manifest_only["chain_count"], secret_only["chain_count"]))
    return True, "\n".join(lines)
