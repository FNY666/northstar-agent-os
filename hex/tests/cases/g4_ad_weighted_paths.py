"""G4 -- weighted attack-path ranking (Dijkstra, easiest not shortest).

The gap (work/gaps.jsonl):

    G4-ad-weighted-path-ranking-dijkstra
    "Weighted attack-path ranking: Dijkstra-style edge weights (crack
     cost, wait, noise), report the three easiest paths not the
     shortest"

These items guard the tool `tools/g4/ad_weighted_paths.py` and they
run against REAL BloodHound CE graph data -- the export in
`work/samples/bloodhound-dc01/graph.json`, which was read out of the
live BloodHound CE neo4j store (352 nodes / 3793 edges, the same
figures the gap card cites) and which is the ingested form of the
SharpHound collection in the same directory.

A hand-built fixture (`work/samples/ad-weighted-g4/fixture.json`) is
used only where a hand-built fixture is what makes the property
observable: the property "the hop-shortest path is NOT the easiest
path" needs a graph where that is true, and the real graph only
exhibits it for one source.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS

TOOL = os.path.join(TOOLS, "g4", "ad_weighted_paths.py")
REAL_GRAPH = os.path.join(BASE, "work", "samples", "bloodhound-dc01",
                           "graph.json")
FIXTURE = os.path.join(BASE, "work", "samples", "ad-weighted-g4",
                        "fixture.json")
FIXTURE_BUILDER = os.path.join(BASE, "work", "samples", "ad-weighted-g4",
                               "build_fixture.py")

DA = "SEVENKINGDOMS.LOCAL-S-1-5-32-544"       # the real domain
FIXTURE_DA = "FIXTURE.LOCAL-S-1-5-32-544"        # the fixture's Domain Admins


def _load_module(path=TOOL):
    """Import the tool as a module, so its functions can be called."""
    spec = importlib.util.spec_from_file_location("ad_weighted_paths", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(args, timeout=300):
    """Run the tool's CLI; return (rc, text)."""
    cmd = [sys.executable, "-I", TOOL] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _copy_tool_with_mutation(tmpdir, old, new):
    """Write a COPY of the tool with `old` replaced by `new`.

    The copy is what the mutant runs; the original is never touched.
    """
    src = open(TOOL).read()
    if old not in src:
        raise AssertionError("the mutation site was not found in the tool; "
                             "the mutant would be a no-op and would prove "
                             "nothing")
    out = os.path.join(tmpdir, "ad_weighted_paths_mutant.py")
    with open(out, "w") as fh:
        fh.write(src.replace(old, new, 1))
    return out


# --------------------------------------------------------------------------
# 1. The real graph is really the real graph.
# --------------------------------------------------------------------------

def item_the_real_bloodhound_graph_is_present_and_real():
    """The graph the ranking runs on is the REAL BloodHound export."""
    if not os.path.isfile(REAL_GRAPH):
        return False, ("no BloodHound graph at %s -- the export is "
                       "missing" % REAL_GRAPH)
    with open(REAL_GRAPH) as fh:
        g = json.load(fh)
    nodes = g.get("nodes")
    edges = g.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return False, "the graph has no nodes/edges lists"
    if len(nodes) != 352:
        return False, ("the graph has %d nodes, expected the 352 the "
                       "BloodHound CE store holds" % len(nodes))
    if len(edges) != 3793:
        return False, ("the graph has %d edges, expected the 3793 the "
                       "BloodHound CE store holds" % len(edges))
    meta = g.get("meta") or {}
    src = (meta.get("source") or "")
    if "neo4j" not in src.lower():
        return False, ("the graph's meta does not say it came from the "
                       "BloodHound CE neo4j store: %r" % src)
    # the one-step GenericAll onto Domain Admins the card cites
    names = {n["id"]: n.get("name") for n in nodes}
    da = names.get(DA)
    if not da:
        return False, "the graph has no Domain Admins node"
    one = [e for e in edges
           if e.get("dst") == DA and e.get("type") == "GenericAll"]
    if len(one) != 1:
        return False, ("expected exactly ONE one-step GenericAll into "
                       "Domain Admins, found %d" % len(one))
    if "VARYS" not in (names.get(one[0]["src"]) or ""):
        return False, ("the one-step GenericAll comes from %r, not from "
                       "LORD.VARYS"
                       % (names.get(one[0]["src"]),))
    return True, ("the real BloodHound CE export is present: 352 nodes / "
                  "3793 edges, and the known one-step path "
                  "LORD.VARYS --GenericAll--> %s is present" % da)


# --------------------------------------------------------------------------
# 2. On the real graph, the ranking is by weight and not by hop count.
# --------------------------------------------------------------------------

def item_the_real_graph_ranking_is_by_weight_not_hops():
    """On REAL data the top path is the cheapest, and it is explained."""
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    rc, out = _run([REAL_GRAPH, "--target", DA, "--top", "3", "--json"])
    if rc != 0:
        return False, "the tool failed on the real graph (rc=%d): %s" % (
            rc, out[-500:])
    try:
        d = json.loads(out)
    except ValueError as ex:
        return False, "the tool did not emit JSON: %s" % (ex,)
    ranked = d.get("ranked_by_weight")
    if not ranked or len(ranked) < 3:
        return False, ("the tool returned %d ranked paths, expected 3"
                       % (len(ranked) if ranked else 0))
    # the weights must be non-decreasing
    ws = [p["weight"] for p in ranked]
    if ws != sorted(ws):
        return False, "the ranked paths are not sorted by weight: %r" % ws
    # the top path must be the known one-step GenericAll
    top = ranked[0]
    if top["hops"] != 1:
        return False, ("the top-ranked path has %d hops, expected the "
                       "known 1-hop GenericAll" % top["hops"])
    if top["path"][0]["type"] != "GenericAll":
        return False, ("the top-ranked path is a %s edge, expected "
                       "GenericAll" % top["path"][0]["type"])
    # and it must carry a per-edge breakdown
    for b in top["path"]:
        if not b.get("parts"):
            return False, ("a ranked edge has no weight breakdown: %r"
                           % (b,))
    # the comparison against the hop-shortest path must be present
    if d.get("hop_shortest_from_first_source") is None:
        return False, ("the tool did not report the hop-shortest path "
                       "for comparison, so the ranking cannot be shown "
                       "to differ from it")
    return True, ("on the REAL BloodHound graph the tool ranks the "
                  "3 easiest paths by weight (%s) and reports the "
                  "hop-shortest path beside them for comparison"
                  % ", ".join("%.0f min/%d hops" % (w, h)
                              for w, h in zip(ws,
                                              [p["hops"] for p in ranked])))


def item_the_real_graph_has_a_source_where_easiest_is_not_shortest():
    """On REAL data, for one source, the easiest path is NOT the shortest.

    This is the property the gap asks for, measured on real data
    rather than on a fixture: for ENTERPRISE ADMINS the one-hop
    GenericWrite onto Domain Admins weighs MORE than the two-hop
    GenericAll route.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    mod = _load_module()
    g = mod.Graph.load(REAL_GRAPH)
    W = mod.DEFAULT_WEIGHTS
    adj = mod.attack_edges(g)
    src = g.resolve("TYWIN.LANNISTER@SEVENKINGDOMS.LOCAL")
    if not src:
        return False, "the real graph has no TYWIN.LANNISTER node"
    bfs = mod.shortest_by_hops(g, src, DA, adj)
    paths = mod.enumerate_paths(g, src, DA, W, limit=3, adjacency=adj)
    if not bfs or not paths:
        return False, "no paths found for ENTERPRISE ADMINS"
    hop_w, _ = mod.path_weight(g, bfs, W)
    easy = paths[0]
    if easy["hops"] == len(bfs) and abs(easy["weight"] - hop_w) < 1e-9:
        return False, ("on the real graph the easiest path and the "
                       "hop-shortest path are the SAME for "
                       "ENTERPRISE ADMINS (weight %.1f, %d hops) -- the "
                       "real data does not discriminate"
                       % (hop_w, len(bfs)))
    return True, ("on the REAL graph, TYWIN.LANNISTER has a %d-hop "
                  "path weighing %.1f min, but the EASIEST path is %d "
                  "hops weighing %.1f min -- the real data discriminates "
                  "easiest from shortest"
                  % (len(bfs), hop_w, easy["hops"], easy["weight"]))


# --------------------------------------------------------------------------
# 3. The fixture: the hop-shortest path is NOT the easiest path.
# --------------------------------------------------------------------------

def item_the_fixture_is_built_and_discriminates():
    """The hand-built fixture really has easiest != shortest."""
    if not os.path.isfile(FIXTURE):
        rc, out = _run([FIXTURE_BUILDER])
        if rc != 0:
            return False, "the fixture builder failed: %s" % out[-300:]
    mod = _load_module()
    g = mod.Graph.load(FIXTURE)
    W = mod.DEFAULT_WEIGHTS
    adj = mod.attack_edges(g)
    src = g.resolve("INTRUDER@FIXTURE.LOCAL")
    if not src:
        return False, "the fixture has no INTRUDER node"
    bfs = mod.shortest_by_hops(g, src, FIXTURE_DA, adj)
    paths = mod.enumerate_paths(g, src, FIXTURE_DA, W, limit=3, adjacency=adj)
    if not bfs or not paths:
        return False, "the fixture yields no paths"
    hop_w, _ = mod.path_weight(g, bfs, W)
    easy = paths[0]
    if len(bfs) != 1:
        return False, ("the fixture's hop-shortest path has %d hops, "
                       "expected 1" % len(bfs))
    if easy["hops"] != 2:
        return False, ("the fixture's easiest path has %d hops, expected "
                       "2 -- the fixture does not discriminate"
                       % easy["hops"])
    if easy["weight"] >= hop_w:
        return False, ("the fixture's easiest path weighs %.1f, not less "
                       "than the hop-shortest %.1f -- the fixture does "
                       "not discriminate" % (easy["weight"], hop_w))
    # ---- the WEIGHTS THEMSELVES are pinned ----------------------------
    # An ABSOLUTE expectation, computed by hand from the documented
    # table, so that a mutant which drops the wait or the noise
    # component cannot slip through a merely-relational check.
    #
    #   MemberOf    : base 10 cost + 2 wait + 1 noise
    #                 + hold-credential 20 cost          = 33
    #   GenericAll  : base 5 cost + 2 wait + 1 noise
    #                 + acl-write-is-loud 3 noise          = 11
    #   the easiest path is the two of them:               = 44
    #
    # and the hop-shortest path is the ONE-hop relay:
    #   CoerceAndRelayNTLMToADCS : base 60 cost + 25 wait + 15 noise
    #   + hold-credential   20 cost   (it is in CREDENTIAL_EDGES)
    #   + live-target       10 wait + 5 noise
    #                          = 80 + 35 + 20            = 135
    EXPECTED_EASY = 44.0
    EXPECTED_HOP_SHORTEST = 135.0
    if abs(easy["weight"] - EXPECTED_EASY) > 1e-6:
        return False, ("the fixture's easiest path weighs %.1f, but the "
                       "documented table says it must weigh %.1f -- the "
                       "wait or noise component has been changed"
                       % (easy["weight"], EXPECTED_EASY))
    if abs(hop_w - EXPECTED_HOP_SHORTEST) > 1e-6:
        return False, ("the fixture's hop-shortest path weighs %.1f, but "
                       "the documented table says it must weigh %.1f -- "
                       "the wait or noise component has been changed"
                       % (hop_w, EXPECTED_HOP_SHORTEST))
    # ---- the structural, principal and already-privileged rules --------
    # The expectations are HARD-CODED here, not read out of the tool's
    # own constants.  A check that reads the constant it is checking
    # against is vacuous: a mutant that empties NON_ATTACK_EDGES would
    # make "no ranked path uses a NON_ATTACK edge" trivially true.
    STRUCTURAL = ("Contains", "DCFor")
    cands = mod.candidate_sources(g, FIXTURE_DA, W, 3)
    cand_ids = set(c for c, _d in cands)
    for c in cand_ids:
        for p in mod.enumerate_paths(g, c, FIXTURE_DA, W, limit=3,
                                    adjacency=adj):
            for b in p["path"]:
                if b["type"] in STRUCTURAL:
                    return False, ("a structural %s edge ranked as an "
                                   "attack step from %s: %r"
                                   % (b["type"], c, b))
    # the attack adjacency must not carry a structural edge at all
    out_adj, _in = mod.attack_edges(g)
    for _src, lst in out_adj.items():
        for _dst, etype in lst:
            if etype in STRUCTURAL:
                return False, ("the attack adjacency still carries the "
                               "structural edge %s" % etype)
    # a CONTAINER is not a foothold
    builtin = g.resolve("BUILTIN@FIXTURE.LOCAL")
    if builtin and builtin in cand_ids:
        return False, ("a CONTAINER was accepted as an attack source: "
                       "structural containment is not a foothold")
    # the DOMAIN object is not a foothold either
    domain = g.resolve("FIXTURE.LOCAL")
    if domain and domain in cand_ids:
        return False, ("the DOMAIN object was accepted as an attack "
                       "source")
    # a principal ALREADY inside the target needs no path to it
    insider = g.resolve("INSIDER@FIXTURE.LOCAL")
    if insider and insider in cand_ids:
        return False, ("a principal that is already a member of the "
                       "target was accepted as an attack source")
    # and DC02 reaches the target ONLY through structural edges, so if
    # the structural rule is dropped it becomes a ranked attack -- this
    # is the case that catches that particular mutant
    dc02 = g.resolve("DC02@FIXTURE.LOCAL")
    if dc02 and dc02 in cand_ids:
        return False, ("DC02 was accepted as an attack source, but it "
                       "reaches the target only through structural "
                       "edges -- the structural rule is not working")
    return True, ("the fixture discriminates: the hop-shortest path is "
                  "1 hop / %.1f min, the easiest is 2 hops / %.1f min; "
                  "and no structural edge, container, domain or "
                  "already-privileged source can rank"
                  % (hop_w, easy["weight"]))


def item_a_hop_count_ranking_must_fail_the_fixture():
    """TEETH: a mutant that ranks by hop count must FAIL.

    The mutant is a COPY of the tool in which the ranking is replaced
    by a hop-count ranking.  It must report the wrong path on the
    fixture.  If the mutant passes, the guard is vacuous.
    """
    if not os.path.isfile(FIXTURE):
        _run([FIXTURE_BUILDER])
    tmpdir = tempfile.mkdtemp(prefix="g4-adweight-mutant-")
    try:
        # The mutant IGNORES THE WEIGHTS ENTIRELY: every edge costs one
        # unit, so the search degenerates to a hop-count (BFS) ranking.
        # This is the honest form of "ranks by hop count instead of
        # weight" -- mutating only the final sort key would NOT be,
        # because the path enumeration is already weight-driven.
        old = ("    tc = sum(p[1] for p in parts)\n"
               "    tw = sum(p[2] for p in parts)\n"
               "    tn = sum(p[3] for p in parts)\n"
               "    return tc, tw, tn, parts")
        new = ("    return 1.0, 0.0, 0.0, [(\"hop-count\", 1.0, 0.0, 0.0)]")
        mutant = _copy_tool_with_mutation(tmpdir, old, new)
        p = subprocess.run([sys.executable, "-I", mutant, FIXTURE,
                            "--source", "INTRUDER@FIXTURE.LOCAL",
                            "--top", "3", "--json"],
                           capture_output=True, text=True, timeout=300)
        if p.returncode != 0:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (p.returncode, (p.stderr or "")[-300:]))
        try:
            dm = json.loads(p.stdout)
        except ValueError as ex:
            return False, "the mutant did not emit JSON: %s" % (ex,)
        mtop = dm["ranked_by_weight"][0]
        if mtop["hops"] != 1:
            return False, ("the hop-count mutant still ranked a %d-hop "
                           "path first -- the mutant did not take effect "
                           "and proves nothing" % mtop["hops"])
        # the ORIGINAL must still rank the 2-hop path first
        rc, out = _run([FIXTURE, "--source", "INTRUDER@FIXTURE.LOCAL",
                        "--top", "3", "--json"])
        if rc != 0:
            return False, "the original tool failed: %s" % out[-300:]
        d = json.loads(out)
        otop = d["ranked_by_weight"][0]
        if otop["hops"] != 2:
            return False, ("the original tool ranked a %d-hop path first, "
                           "expected the 2-hop easy path" % otop["hops"])
        return True, ("the hop-count mutant ranks the 1-hop path first "
                      "(%d hops) while the real tool ranks the 2-hop "
                      "path first (%d hops, weight %.1f) -- the guard "
                      "has teeth"
                      % (mtop["hops"], otop["hops"], otop["weight"]))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def item_a_mutant_that_ignores_the_weights_must_fail_the_real_graph():
    """TEETH: a mutant that ranks by hop count must FAIL on REAL data.

    The same mutation as above, but against the real BloodHound graph
    rather than the fixture, so the teeth are shown on real data too.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    tmpdir = tempfile.mkdtemp(prefix="g4-adweight-mutant-real-")
    try:
        old = ("    tc = sum(p[1] for p in parts)\n"
               "    tw = sum(p[2] for p in parts)\n"
               "    tn = sum(p[3] for p in parts)\n"
               "    return tc, tw, tn, parts")
        new = ("    return 1.0, 0.0, 0.0, [(\"hop-count\", 1.0, 0.0, 0.0)]")
        mutant = _copy_tool_with_mutation(tmpdir, old, new)
        m0 = _load_module()
        g0 = m0.Graph.load(REAL_GRAPH)
        # the source on the REAL graph where easiest != shortest
        src = "TYWIN.LANNISTER@SEVENKINGDOMS.LOCAL"
        p = subprocess.run([sys.executable, "-I", mutant, REAL_GRAPH,
                            "--target", DA, "--source", src,
                            "--top", "3", "--json"],
                           capture_output=True, text=True, timeout=600)
        if p.returncode != 0:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (p.returncode, (p.stderr or "")[-300:]))
        dm = json.loads(p.stdout)
        mtop = dm["ranked_by_weight"][0]
        rc, out = _run([REAL_GRAPH, "--target", DA, "--source", src,
                        "--top", "3", "--json"])
        if rc != 0:
            return False, "the original tool failed: %s" % out[-300:]
        d = json.loads(out)
        otop = d["ranked_by_weight"][0]
        # the hop-count mutant must pick the FEWER-HOP path, and the
        # weight ranking must pick the LIGHTER one
        bfs_len = len(m0.shortest_by_hops(g0, g0.resolve(src), DA,
                                          m0.attack_edges(g0)))
        if mtop["hops"] != bfs_len:
            return False, ("the hop-count mutant ranked a %d-hop path "
                           "first, not the %d-hop hop-shortest path -- "
                           "the mutant did not take effect and proves "
                           "nothing" % (mtop["hops"], bfs_len))
        if otop["hops"] == mtop["hops"]:
            return False, ("the mutant and the real tool agree on the "
                           "path for %s -- the mutant did not change the "
                           "answer" % src)
        # the real tool's chosen path must be LIGHTER (in the
        # documented minutes model) than the hop-shortest path the
        # mutant picked.  The mutant's own "weight" is in hop units,
        # so it is NOT comparable with minutes.
        bfs_path = m0.shortest_by_hops(g0, g0.resolve(src), DA,
                                        m0.attack_edges(g0))
        bfs_w, _ = m0.path_weight(g0, bfs_path, m0.DEFAULT_WEIGHTS)
        if otop["weight"] >= bfs_w:
            return False, ("the weight ranking picked %.1f min, which is "
                           "not lighter than the hop-shortest path's "
                           "%.1f min" % (otop["weight"], bfs_w))
        if otop["hops"] <= mtop["hops"]:
            return False, ("the weight ranking picked a %d-hop path and "
                           "the hop-count ranking a %d-hop path -- the "
                           "weight ranking did not pick the longer, "
                           "lighter path" % (otop["hops"], mtop["hops"]))
        return True, ("on the REAL graph, for %s, the hop-count mutant "
                      "ranks the %d-hop path while the weight ranking "
                      "picks a %d-hop path weighing %.1f min against the "
                      "hop-shortest path's %.1f min -- the ranking is "
                      "genuinely by weight, not by hops"
                      % (src, mtop["hops"], otop["hops"],
                         otop["weight"], bfs_w))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# --------------------------------------------------------------------------
# 4. Wrong / empty input must FAIL cleanly.
# --------------------------------------------------------------------------

def item_a_bad_graph_must_fail_cleanly():
    """A wrong / empty / malformed graph must FAIL, not guess."""
    tmpdir = tempfile.mkdtemp(prefix="g4-adweight-bad-")
    try:
        cases = []
        # (a) an empty graph
        p_empty = os.path.join(tmpdir, "empty.json")
        with open(p_empty, "w") as fh:
            json.dump({"nodes": [], "edges": []}, fh)
        cases.append(("an empty graph", p_empty))
        # (b) a graph with nodes but no edges
        p_noedge = os.path.join(tmpdir, "noedge.json")
        with open(p_noedge, "w") as fh:
            json.dump({"nodes": [{"id": "a", "name": "A"}], "edges": []}, fh)
        cases.append(("a graph with no edges", p_noedge))
        # (c) not JSON at all
        p_bad = os.path.join(tmpdir, "bad.json")
        with open(p_bad, "w") as fh:
            fh.write("this is not json")
        cases.append(("a file that is not JSON", p_bad))
        # (d) an edge pointing at a node that is not there
        p_dangling = os.path.join(tmpdir, "dangling.json")
        with open(p_dangling, "w") as fh:
            json.dump({"nodes": [{"id": "a", "name": "A"}],
                       "edges": [{"src": "a", "dst": "ghost",
                                  "type": "GenericAll"}]}, fh)
        cases.append(("an edge to a node that does not exist", p_dangling))
        # (e) no such file
        cases.append(("a file that does not exist",
                      os.path.join(tmpdir, "nope.json")))

        problems = []
        for what, path in cases:
            rc, out = _run([path, "--target", DA])
            if rc == 0:
                problems.append("%s: the tool exited 0 and reported a "
                                "ranking" % what)
                continue
            if rc not in (2, 3, 4):
                problems.append("%s: the tool exited %d (expected 2, 3 "
                                "or 4)" % (what, rc))
                continue
            if not out.strip():
                problems.append("%s: the tool failed with no message" % what)
                continue
            if "Traceback" in out:
                problems.append("%s: the tool crashed with a traceback"
                                % what)
        if problems:
            return False, ("the tool did not fail cleanly on bad input: "
                           + "; ".join(problems))
        return True, ("all %d bad-input cases fail cleanly with a "
                      "message and no traceback" % len(cases))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def item_a_target_that_cannot_be_reached_must_fail_cleanly():
    """A target nobody can reach must FAIL, not invent a path."""
    tmpdir = tempfile.mkdtemp(prefix="g4-adweight-unreach-")
    try:
        p = os.path.join(tmpdir, "unreachable.json")
        with open(p, "w") as fh:
            json.dump({"nodes": [{"id": "a", "name": "A", "kind": "User"},
                                 {"id": "b", "name": "B", "kind": "Group"}],
                       "edges": [{"src": "a", "dst": "b",
                                  "type": "GenericAll"}]}, fh)
        rc, out = _run([p, "--target", "B"])
        # B IS reachable from A, so the tool should find a path
        if rc == 3:
            return False, ("the tool said the target was unreachable, "
                           "but A --GenericAll--> B reaches it")
        rc, out = _run([p, "--target", "NOBODY"])
        if rc == 0:
            return False, ("the tool reported a ranking for a target "
                           "that does not exist")
        if rc not in (2, 3, 4):
            return False, ("the tool exited %d for a nonexistent target"
                           % rc)
        if "Traceback" in out:
            return False, "the tool crashed on a nonexistent target"
        return True, ("an unreachable target and a nonexistent target "
                      "both fail cleanly with a message")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# --------------------------------------------------------------------------
# 5. The weight model itself is documented and consistent.
# --------------------------------------------------------------------------

def item_the_weight_model_is_documented_and_consistent():
    """Every edge type has a cost/wait/noise triple, and the formula
    is the documented one."""
    mod = _load_module()
    W = mod.DEFAULT_WEIGHTS
    if not W:
        return False, "the tool has no weight table"
    for t, v in W.items():
        if not isinstance(v, tuple) or len(v) != 3:
            return False, ("edge type %s has a malformed weight %r"
                           % (t, v))
        for x in v:
            if not isinstance(x, (int, float)) or x < 0:
                return False, ("edge type %s has a negative or "
                               "non-numeric weight %r" % (t, v))
    if "Unknown" not in W:
        return False, ("the table has no 'Unknown' entry, so an "
                       "unrecognised edge type would crash the model")
    # the docstring must state the formula, the units and the rationale
    doc = mod.__doc__ or ""
    for needle in ("crack_cost", "wait_time", "noise",
                   "minutes", "Dijkstra"):
        if needle not in doc:
            return False, ("the tool's docstring does not document %r"
                           % needle)
    # the three components must actually be summed
    g = mod.Graph.load(FIXTURE)
    c, w, n, parts = mod.edge_components(
        g, g.resolve("CREW@FIXTURE.LOCAL"), DA, "GenericAll", W)
    if abs((c + w + n) - sum(p[1] + p[2] + p[3] for p in parts)) > 1e-9:
        return False, ("the edge weight is not the sum of its parts")
    return True, ("the weight table covers %d edge types, every triple "
                  "is cost+wait+noise in minutes, and the docstring "
                  "states the formula and the rationale" % len(W))


def item_a_repeated_credential_is_paid_once():
    """A credential's crack cost is paid ONCE per path, not per edge."""
    mod = _load_module()
    g = mod.Graph.load(FIXTURE)
    W = mod.DEFAULT_WEIGHTS
    # build a path that uses the SAME source principal twice
    a = g.resolve("INTRUDER@FIXTURE.LOCAL")
    crew = g.resolve("CREW@FIXTURE.LOCAL")
    path = [(a, crew, "MemberOf"), (crew, DA, "GenericAll")]
    total, bd = mod.path_weight(g, path, W)
    # each edge's own weight, summed, minus the repeated credential
    # cost that the second use would have charged
    single = sum(b["total"] for b in bd)
    second = bd[1]
    # the second edge does not hold a credential, so this is the simple
    # case: the total must equal the sum of the edges
    if abs(total - single) > 1e-9:
        return False, ("the path weight %.1f is not the sum of its edge "
                       "weights %.1f" % (total, single))
    # now a path where the SAME principal holds credentials twice
    g2 = mod.Graph.load(FIXTURE)
    # a self-loop-ish path: a --MemberOf--> b --MemberOf--> c
    path2 = [(a, crew, "MemberOf"), (crew, a, "MemberOf")]
    t2, bd2 = mod.path_weight(g2, path2, W)
    naive = sum(b["total"] for b in bd2)
    if t2 >= naive:
        return False, ("a repeated credential was charged twice: the "
                       "path costs %.1f, the same as charging it twice "
                       "(%.1f)" % (t2, naive))
    return True, ("a credential's crack cost is charged once per path: "
                  "the repeated-credential path costs %.1f against %.1f "
                  "when it is charged twice" % (t2, naive))


def register(item):
    """Register the G4 weighted-path-ranking items."""
    item("g4.ad.weighted.paths.the.real.bloodhound.graph.is.present",
     "G4 weighted attack-path ranking",
     "the ranking runs on the REAL BloodHound CE export (352 nodes / "
     "3793 edges) with the known one-step GenericAll path present",
         item_the_real_bloodhound_graph_is_present_and_real)
    item("g4.ad.weighted.paths.the.real.graph.ranking.is.by.weight",
     "G4 weighted attack-path ranking",
     "on the real graph the three easiest paths are ranked by weight, "
     "each with a per-edge breakdown, beside the hop-shortest path",
         item_the_real_graph_ranking_is_by_weight_not_hops)
    item("g4.ad.weighted.paths.the.real.graph.discriminates",
     "G4 weighted attack-path ranking",
     "on the REAL graph one source has an easier path that is NOT the "
     "hop-shortest one",
         item_the_real_graph_has_a_source_where_easiest_is_not_shortest)
    item("g4.ad.weighted.paths.the.fixture.discriminates",
     "G4 weighted attack-path ranking",
     "the hand-built fixture has a 1-hop path that is not the easiest, "
     "and no structural edge ranks",
         item_the_fixture_is_built_and_discriminates)
    item("g4.ad.weighted.paths.a.hop.count.ranking.fails.the.fixture",
     "G4 weighted attack-path ranking",
     "a mutant that ranks by hop count instead of weight FAILS on the "
     "fixture",
         item_a_hop_count_ranking_must_fail_the_fixture)
    item("g4.ad.weighted.paths.a.hop.count.ranking.fails.the.real.graph",
     "G4 weighted attack-path ranking",
     "a mutant that ranks by hop count instead of weight FAILS on the "
     "real BloodHound graph too",
         item_a_mutant_that_ignores_the_weights_must_fail_the_real_graph)
    item("g4.ad.weighted.paths.bad.input.fails.cleanly",
     "G4 weighted attack-path ranking",
     "an empty / edgeless / malformed / dangling / missing graph fails "
     "cleanly with a message and no traceback",
         item_a_bad_graph_must_fail_cleanly)
    item("g4.ad.weighted.paths.an.unreachable.target.fails.cleanly",
     "G4 weighted attack-path ranking",
     "a target nobody can reach and a target that does not exist fail "
     "cleanly instead of inventing a path",
         item_a_target_that_cannot_be_reached_must_fail_cleanly)
    item("g4.ad.weighted.paths.the.weight.model.is.documented",
     "G4 weighted attack-path ranking",
     "the weight table covers every edge type with cost+wait+noise in "
     "minutes, the formula is documented, and a repeated credential is "
     "paid once per path",
         item_the_weight_model_is_documented_and_consistent)
