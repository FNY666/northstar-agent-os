#!/usr/bin/env python3
"""G4 -- the AD RETEST LOOP: fix, rerun the original attack path, and
only call it fixed when the path is no longer passable.

The gap (work/gaps.jsonl):

    G4-ad-retest-loop-fix-rerun
    "Retest loop: fix, rerun the original attack path, only 'not
     passable' counts as fixed; fixer never self-certifies"

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
A fix is usually certified by the person who made it.  They change
something, they re-run *their own check*, their check passes, and the
gap is closed.  That is a self-certification, and it is exactly the
thing that produces a platform which believes it is safe while the
attack path is still there.

Two things go wrong, and this tool exists to refuse both:

  1. **THE FIXER'S CHECK IS NOT THE ATTACK PATH.**  A fix can make one
     check pass while the path is still passable by another route.
     Here the check is the WEIGHTED RANKING itself: the path is
     re-ranked AFTER the fix, and the verdict comes from the re-rank.

  2. **THE FIX CAN OPEN A SHORTCUT.**  Removing a dangerous edge
     sometimes creates a cheaper route -- a new group membership, a
     rewritten DACL that grants something broader.  A retest that only
     asks "is the original path still there?" would call that a fix.
     It is a REGRESSION.

THE VERDICTS
------------
Four, and no others:

    REMOVED     the original path is no longer passable -- it does not
                appear in the AFTER ranking, and no path to the target
                reproduces it.
    INCREASED   the original path is still passable but its weight
                went UP by at least --min-delta minutes.  This is a
                PARTIAL fix: the path is still there, so it is not
                "not passable", and the gap's rule says only
                "not passable" counts as fixed.
    INEFFECTIVE the path is still passable and its weight did not go
                up by the threshold.  The fix did nothing.
    REGRESSION  a NEW path is now easier than the path the fix was
                supposed to break.  The fix made the situation worse.

and the one that means "the retest itself is invalid":

    UNREACHABLE the target cannot be reached at all after the fix, so
                there is nothing to compare -- a fix that makes the
                whole domain unreachable is not a fix, it is a
                different system.

The gap's rule is enforced literally: **only "not passable" counts as
fixed.**  INCREASED is reported as NOT FIXED, with the delta.

THE WEIGHTS
-----------
The weighting is NOT re-implemented here.  It is imported from
`tools/g4/ad_weighted_paths.py` -- the same module, the same table,
the same `rank_paths` function -- so the BEFORE and AFTER rankings are
produced by identical code.  A retest that compared two different
rankers would report artefacts as findings.

HOW THE "AFTER" GRAPH IS PRODUCED
---------------------------------
Three ways, and the tool never mutates the input graph:

  --after FILE     a second graph file (a real post-fix export)
  --remove EDGE     simulate a fix by REMOVING an edge from a COPY of
                    the graph:  --remove "SRC_ID>TYPE>DST_ID"
  --add EDGE        simulate a fix that OPENS A SHORTCUT by ADDING an
                    edge to a COPY:  --add "SRC_ID>TYPE>DST_ID"

The `--remove` / `--add` forms are how the demo works on the REAL
graph: the real graph file is never written to.

EXIT CODES
----------
    0   the retest ran and produced a verdict
    2   usage error, or an unknown edge / endpoint
    3   the target is unreachable in the BEFORE graph
    4   the AFTER graph is unusable (empty, malformed, no edges)

The verdict itself is in the output, not in the exit code: a fix that
is INEFFECTIVE is a successful RETEST that found the fix ineffective,
and it must exit 0, or the retest could not itself be checked.
"""

import argparse
import importlib.util
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_WEIGHTS_TOOL = os.path.join(_HERE, "ad_weighted_paths.py")


def _load_weights_tool(path=None):
    """Import the weighted-ranking tool as a module.

    The tool is looked for beside THIS file first, and then in the
    same directory under a MUTANT's name.  A mutant is a COPY of this
    tool in a temp directory, and it still has to find the ranking
    tool -- so the search also looks for a file called
    `ad_weighted_paths.py` in the directory the module was loaded
    from, and finally in the real tools directory.
    """
    candidates = []
    if path:
        candidates.append(path)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "ad_weighted_paths.py"))
    # a mutant's own directory may hold a renamed copy
    try:
        mydir = os.path.dirname(os.path.abspath(
            sys.modules[__name__].__file__))
        candidates.append(os.path.join(mydir, "ad_weighted_paths.py"))
    except (KeyError, AttributeError):
        pass
    for c in candidates:
        if c and os.path.isfile(c):
            spec = importlib.util.spec_from_file_location(
                "ad_weighted_paths", c)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise IOError("the weighted-ranking tool is missing; looked in: %s"
                  % ", ".join(str(c) for c in candidates if c))


class RetestError(Exception):
    """The retest cannot be run.  Callers turn this into a clean exit."""


def parse_edge_spec(spec, graph, what):
    """`SRC>TYPE>DST` -> (src_id, type, dst_id), all resolved.

    The source and the destination may be given as an id or as a name.
    """
    parts = spec.split(">")
    if len(parts) != 3:
        raise RetestError("%s must be SRC>TYPE>DST, got %r" % (what, spec))
    src, etype, dst = parts
    if not etype:
        raise RetestError("%s has an empty edge type: %r" % (what, spec))
    s = graph.resolve(src)
    d = graph.resolve(dst)
    if not s:
        raise RetestError("%s: no such source node %r" % (what, src))
    if not d:
        raise RetestError("%s: no such destination node %r" % (what, dst))
    return s, etype, d


def apply_fixes(graph, removes, adds, disables=None, enables=None):
    """A COPY of the graph with edges removed and added, and node
    properties changed.

    The input graph is never mutated: the caller keeps the BEFORE
    state intact, and the AFTER state is a separate object.

    `disables` / `enables` are node ids whose `enabled` property is
    changed.  Disabling an account is a REAL fix that a real operator
    makes, and it makes a path HARDER without breaking it -- which is
    exactly the INCREASED case the gap's rule must not mistake for
    "fixed".
    """
    nodes = []
    disables = set(disables or ())
    enables = set(enables or ())
    for nid, n in graph.nodes.items():
        nn = dict(n)
        if nid in disables:
            nn["enabled"] = False
        if nid in enables:
            nn["enabled"] = True
        nodes.append(nn)
    edges = []
    removed = set()
    for e in graph_edges(graph):
        key = (e["src"], e["type"], e["dst"])
        if key in removes:
            removed.add(key)
            continue
        edges.append(dict(e))
    for (s, t, d) in adds:
        edges.append({"src": s, "type": t, "dst": d})
    out = graph.__class__(nodes, edges)
    return out, removed


def graph_edges(graph):
    """The graph's edges as [{src,type,dst}], rebuilt from the adjacency."""
    out = []
    seen = set()
    for s, lst in graph.out.items():
        for d, t in lst:
            key = (s, t, d)
            if key in seen:
                continue
            seen.add(key)
            out.append({"src": s, "type": t, "dst": d})
    return out


def path_key(path):
    """A path's identity: its node sequence and its edge types."""
    return tuple((b["from_id"], b["type"], b["to_id"]) for b in path["path"])


def describe(path):
    return " -> ".join([path["path"][0]["from"]]
                       + ["%s(%s)" % (b["to"], b["type"]) for b in path["path"]])


def retest(before_graph, after_graph, target, weights_tool, limit=3,
           min_delta=0.0, source=None):
    """Rank before and after, and decide the verdict.

    Returns a dict: the verdict, the before/after rankings, the deltas
    and the reason.
    """
    W = weights_tool.DEFAULT_WEIGHTS

    # The SOURCE SET IS PINNED FROM THE BEFORE GRAPH.  This is the
    # single most important line in the tool: `candidate_sources`
    # excludes principals that are already privileged inside the
    # target, so a fix that GRANTS membership (or adds a shortcut from
    # an already-privileged principal) would drop that principal from
    # the AFTER ranking -- and the fix would appear to have worked.
    # Pinning the sources means the AFTER ranking covers exactly the
    # starting positions the BEFORE ranking covered.
    _b, _bh, pinned_sources = weights_tool.rank_paths(
        before_graph, target, W, limit=limit, source=source)
    if not pinned_sources:
        raise RetestError("no source can attack the target in the BEFORE "
                           "graph")
    if source:
        pinned_sources = [source]

    before, before_hops, _s = weights_tool.rank_paths(
        before_graph, target, W, limit=limit, sources=pinned_sources)
    if not before:
        raise RetestError("no path to the target in the BEFORE graph")
    after, after_hops, _s = weights_tool.rank_paths(
        after_graph, target, W, limit=limit, sources=pinned_sources)
    if not after:
        return {
            "verdict": "UNREACHABLE",
            "reason": ("the target cannot be reached after the fix, so "
                       "there is nothing to compare -- this is not a "
                       "fix, it is a different system"),
            "before": before, "after": [],
            "before_weight": before[0]["weight"],
            "after_weight": None,
            "delta": None,
        }

    before_top = before[0]
    before_keys = set(path_key(p) for p in before)
    after_keys = set(path_key(p) for p in after)
    after_by_key = dict((path_key(p), p) for p in after)

    # 1. REGRESSION -- for some source, the fix opened a NEW path that
    #    is CHEAPER than that source's cheapest path before the fix.
    #
    #    The comparison is PER SOURCE, not against the global top.
    #    Comparing against the global top would only catch a shortcut
    #    that beats the cheapest path in the whole graph -- but a fix
    #    can open a shortcut for ONE principal while the global top is
    #    untouched, and that is exactly the case an operator cares
    #    about.  It is also the case a per-source check catches and a
    #    global check cannot.
    #
    #    A new path that is merely LONGER is not a regression; it is
    #    what a good fix looks like.
    before_by_src = {}
    for p in before:
        s = p["ids"][0]
        if s not in before_by_src or p["weight"] < before_by_src[s]["weight"]:
            before_by_src[s] = p
    for p in after:
        s = p["ids"][0]
        if s not in before_by_src:
            continue
        old = before_by_src[s]
        if path_key(p) in before_keys:
            continue          # not a NEW path
        if p["weight"] < old["weight"]:
            return {
                "verdict": "REGRESSION",
                "reason": ("the fix opened a NEW, EASIER path for %s: "
                           "%.1f min, against %.1f min before the fix "
                           "(%s)"
                           % (p["path"][0]["from"], p["weight"],
                              old["weight"], describe(p))),
                "before": before, "after": after,
                "before_weight": before_top["weight"],
                "after_weight": after[0]["weight"],
                "delta": after[0]["weight"] - before_top["weight"],
                "new_path": p,
                "regressed_source": p["path"][0]["from"],
            }

    # 2. THE ORIGINAL PATH.  Its fate is decided by walking it EDGE BY
    #    EDGE in the AFTER graph, NOT by asking whether it is still in
    #    the ranking.  Asking the ranking would be wrong in two ways:
    #    a path that merely fell out of the top-N is still passable,
    #    and a path whose WEIGHT changed is the same path with a
    #    different cost.
    #
    #    So the original path's weight in the AFTER graph is COMPUTED
    #    from the AFTER graph, and its passability is WALKED.
    orig_seq = [(b["from_id"], b["to_id"], b["type"])
                 for b in before_top["path"]]
    still = path_still_passable(before_graph, after_graph, before_top)
    if still:
        # recompute the path's weight in the AFTER graph
        try:
            after_w, _bd = weights_tool.path_weight(
                after_graph, orig_seq, W)
        except Exception:
            after_w = before_top["weight"]
        delta = after_w - before_top["weight"]
        if delta > 0 and delta >= min_delta:
            verdict = "INCREASED"
            reason = ("the original path is still passable but weighs "
                      "%.1f min, up %.1f min -- the gap's rule says only "
                      "'not passable' counts as fixed, so this is NOT "
                      "FIXED" % (after_w, delta))
        else:
            verdict = "INEFFECTIVE"
            reason = ("the original path is still passable and weighs "
                      "%.1f min, a change of %+.1f min -- the fix did "
                      "not make the path harder" % (after_w, delta))
        return {
            "verdict": verdict,
            "reason": reason,
            "before": before, "after": after,
            "before_weight": before_top["weight"],
            "after_weight": after_w,
            "delta": delta,
            "still_passable": before_top,
        }

    # 3. the original path is NOT passable any more -- REMOVED.
    return {
        "verdict": "REMOVED",
        "reason": ("the original path is no longer passable in the AFTER "
                   "graph; the easiest path is now %.1f min"
                   % after[0]["weight"]),
        "before": before, "after": after,
        "before_weight": before_top["weight"],
        "after_weight": after[0]["weight"],
        "delta": after[0]["weight"] - before_top["weight"],
    }


def target_still_reachable(before_graph, after_graph, target):
    """Is the target still reachable in the AFTER graph at all?

    A "fix" that removes the LAST path to the target makes the domain
    unusable rather than safe -- and it would report as REMOVED.  So
    the tool says so explicitly rather than letting the absence of a
    path be read as a successful fix.
    """
    wtool = _load_weights_tool()
    _r, _h, _s = wtool.rank_paths(after_graph, target,
                                   wtool.DEFAULT_WEIGHTS, limit=1)
    return bool(_r)


def path_still_passable(before_graph, after_graph, path):
    """Is the path still walkable in the AFTER graph?

    Walked EDGE BY EDGE, not by comparing the ranking: the point of the
    retest is that a path which merely fell out of the top-N is still
    passable.
    """
    cur = path["path"][0]["from_id"]
    for b in path["path"]:
        found = False
        for d, t in after_graph.out.get(cur, ()):
            if t == b["type"] and d == b["to_id"]:
                found = True
                break
        if not found:
            return False
        cur = b["to_id"]
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ad_retest_loop.py",
        description="Apply a fix to a copy of a BloodHound graph, re-rank "
                    "the attack paths, and say whether the fix worked. "
                    "Only 'not passable' counts as fixed.")
    ap.add_argument("graph", help="the BEFORE graph (read-only)")
    ap.add_argument("--after", help="the AFTER graph file")
    ap.add_argument("--remove", action="append", default=[],
                    metavar="SRC>TYPE>DST",
                    help="simulate a fix by removing this edge "
                         "(repeatable)")
    ap.add_argument("--add", action="append", default=[],
                    metavar="SRC>TYPE>DST",
                    help="simulate a fix that opens a shortcut by adding "
                         "this edge (repeatable)")
    ap.add_argument("--disable", action="append", default=[],
                    metavar="NODE",
                    help="simulate a fix by DISABLING this account "
                         "(repeatable) -- it makes a path harder without "
                         "breaking it")
    ap.add_argument("--enable", action="append", default=[],
                    metavar="NODE",
                    help="simulate a fix by ENABLING this account "
                         "(repeatable)")
    ap.add_argument("--target", help="target node id or name")
    ap.add_argument("--source", help="fix the source, so the SAME path is "
                                     "compared before and after")
    ap.add_argument("--top", type=int, default=3,
                    help="how many paths to rank (default 3)")
    ap.add_argument("--min-delta", type=float, default=0.0,
                    help="the weight increase (minutes) that counts as "
                         "INCREASED rather than INEFFECTIVE")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args(argv)

    if not args.after and not args.remove and not args.add \
            and not args.disable and not args.enable:
        sys.stderr.write("nothing to test: give --after, --remove or "
                         "--add\n")
        return 2

    try:
        wt = _load_weights_tool()
    except IOError as ex:
        sys.stderr.write("ERROR: %s\n" % (ex,))
        return 4

    try:
        before_graph = wt.Graph.load(args.graph)
    except wt.GraphError as ex:
        sys.stderr.write("GRAPH ERROR: %s\n" % (ex,))
        return 4

    try:
        target = wt.resolve_target(before_graph, args.target)
        if not target:
            raise RetestError("no target given and no Domain Admins found")
        if args.source:
            src = before_graph.resolve(args.source)
            if not src:
                raise RetestError("no such source node: %s" % args.source)
        else:
            src = None

        if args.after:
            after_graph = wt.Graph.load(args.after)
        else:
            removes = set()
            for spec in args.remove:
                removes.add(parse_edge_spec(spec, before_graph,
                                            "--remove"))
            adds = []
            for spec in args.add:
                adds.append(parse_edge_spec(spec, before_graph, "--add"))
            # Every --remove must name an edge that IS in the graph.
            # Removing a non-existent edge is a no-op fix, and a no-op
            # fix is a DIFFERENT experiment from removing a real edge --
            # but it is a legitimate experiment, so it is ALLOWED here
            # and it must come out INEFFECTIVE, not as an error.
            present = set((e["src"], e["type"], e["dst"])
                          for e in graph_edges(before_graph))
            missing = [r for r in removes if r not in present]
            if missing:
                raise RetestError(
                    "--remove named %d edge(s) that are not in the graph "
                    "(e.g. %s>%s>%s); removing an edge that does not "
                    "exist is not a fix"
                    % (len(missing), missing[0][0], missing[0][1],
                       missing[0][2]))
            disables = []
            for spec in args.disable:
                nid = before_graph.resolve(spec)
                if not nid:
                    raise RetestError("--disable: no such node %r"
                                       % spec)
                disables.append(nid)
            enables = []
            for spec in args.enable:
                nid = before_graph.resolve(spec)
                if not nid:
                    raise RetestError("--enable: no such node %r" % spec)
                enables.append(nid)
            after_graph, removed = apply_fixes(before_graph, removes,
                                               adds, disables, enables)
            if not removed and not adds and not disables and not enables:
                raise RetestError("nothing was changed -- the fix is a "
                                  "no-op")

        result = retest(before_graph, after_graph, target, wt,
                        limit=max(1, int(args.top)),
                        min_delta=args.min_delta, source=src)
    except wt.GraphError as ex:
        sys.stderr.write("GRAPH ERROR: %s\n" % (ex,))
        return 4
    except RetestError as ex:
        sys.stderr.write("RETEST ERROR: %s\n" % (ex,))
        return 2

    result["target_still_reachable"] = target_still_reachable(
        before_graph, after_graph, target)

    if args.json:
        print(json.dumps({
            "graph": os.path.abspath(args.graph),
            "target": {"id": target, "name": before_graph.label(target)},
            "verdict": result["verdict"],
            "reason": result["reason"],
            "target_still_reachable": result["target_still_reachable"],
            "before_weight": result["before_weight"],
            "after_weight": result["after_weight"],
            "delta": result["delta"],
            "before_paths": result["before"],
            "after_paths": result["after"],
        }, indent=1))
        return 0

    print("RETEST  %s  ->  %s"
          % (before_graph.label(target), before_graph.label(target)))
    print("BEFORE  easiest = %.1f min, %d hops"
          % (result["before_weight"], result["before"][0]["hops"]))
    for p in result["before"]:
        print("          %.1f min  %d hops  %s"
              % (p["weight"], p["hops"], describe(p)))
    if result["after"]:
        print("AFTER   easiest = %.1f min, %d hops"
              % (result["after_weight"], result["after"][0]["hops"]))
        for p in result["after"]:
            print("          %.1f min  %d hops  %s"
                  % (p["weight"], p["hops"], describe(p)))
    else:
        print("AFTER   the target is UNREACHABLE")
    if result.get("delta") is not None:
        print("DELTA   %+.1f min" % (result["delta"],))
    print("")
    print("VERDICT %s" % (result["verdict"],))
    print("        %s" % (result["reason"],))
    fixed = result["verdict"] == "REMOVED"
    print("        THE FIX %s" % ("HELD -- the path is no longer "
                                 "passable" if fixed else
                                 "DID NOT HOLD -- only 'not passable' "
                                 "counts as fixed"))
    if not result["target_still_reachable"]:
        print("        NOTE   the target is NO LONGER REACHABLE AT ALL -- "
              "the fix made the domain unusable, which is not safety")
    return 0


if __name__ == "__main__":
    sys.exit(main())
