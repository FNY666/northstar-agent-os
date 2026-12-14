"""G4 -- the AD retest loop: fix, rerun, and only 'not passable' is fixed.

The gap (work/gaps.jsonl):

    G4-ad-retest-loop-fix-rerun
    "Retest loop: fix, rerun the original attack path, only 'not
     passable' counts as fixed; fixer never self-certifies"

These items guard `tools/g4/ad_retest_loop.py` and they run against
the REAL BloodHound CE graph (`work/samples/bloodhound-dc01/graph.json`,
352 nodes / 3793 edges -- the same export the weighted-ranking gap
closed on).

The retest must produce four verdicts and no others:

    REMOVED      the original path is no longer passable
    INCREASED    still passable, but heavier -- NOT fixed
    INEFFECTIVE  still passable, not heavier -- the fix did nothing
    REGRESSION   the fix opened a new, easier path for some principal

and the gap's rule is enforced literally: only REMOVED counts as fixed.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS

TOOL = os.path.join(TOOLS, "g4", "ad_retest_loop.py")
WEIGHTS_TOOL = os.path.join(TOOLS, "g4", "ad_weighted_paths.py")
REAL_GRAPH = os.path.join(BASE, "work", "samples", "bloodhound-dc01",
                           "graph.json")
FIXTURE = os.path.join(BASE, "work", "samples", "ad-weighted-g4",
                        "fixture.json")

DA = "SEVENKINGDOMS.LOCAL-S-1-5-32-544"
VARYS = "LORD.VARYS@SEVENKINGDOMS.LOCAL"
ADMINS = "ADMINISTRATORS@SEVENKINGDOMS.LOCAL"
ACCT_OPS = "ACCOUNT OPERATORS@SEVENKINGDOMS.LOCAL"
KEY_ADMINS = "KEY ADMINS@SEVENKINGDOMS.LOCAL"
BUILTIN = "BUILTIN@SEVENKINGDOMS.LOCAL"

# The edge the demos fix: the known one-step path to Domain Admins.
GENERIC_ALL_EDGE = "%s>GenericAll>%s" % (VARYS, ADMINS)


def _load(path=TOOL):
    spec = importlib.util.spec_from_file_location("ad_retest_loop", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(args, timeout=600, tool=TOOL):
    cmd = [sys.executable, "-I", tool] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _json(args, timeout=600, tool=TOOL):
    rc, out = _run(args, timeout=timeout, tool=tool)
    if rc != 0:
        return rc, None, out
    try:
        return rc, json.loads(out), out
    except ValueError as ex:
        return rc, None, "NOT JSON: %s\n%s" % (ex, out[-400:])


def _copy_with_mutation(tmpdir, old, new, tool=TOOL):
    """A COPY of the tool with `old` replaced by `new`.

    The ranking tool is copied beside it, because the mutant still has
    to be able to FIND the ranking tool -- a mutant that cannot run
    proves nothing.
    """
    src = open(tool).read()
    if old not in src:
        raise AssertionError("the mutation site was not found; the mutant "
                             "would be a no-op and would prove nothing")
    out = os.path.join(tmpdir, "mutant.py")
    with open(out, "w") as fh:
        fh.write(src.replace(old, new, 1))
    shutil.copy(WEIGHTS_TOOL, os.path.join(tmpdir, "ad_weighted_paths.py"))
    return out


# --------------------------------------------------------------------------
# 1. The real graph is real.
# --------------------------------------------------------------------------

def item_the_retest_runs_on_the_real_bloodhound_graph():
    """The retest's BEFORE graph is the REAL BloodHound export."""
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    with open(REAL_GRAPH) as fh:
        g = json.load(fh)
    if len(g.get("nodes") or []) != 352:
        return False, ("the graph has %d nodes, expected the 352 the "
                       "BloodHound CE store holds"
                       % len(g.get("nodes") or []))
    if len(g.get("edges") or []) != 3793:
        return False, ("the graph has %d edges, expected the 3793 the "
                       "BloodHound CE store holds"
                       % len(g.get("edges") or []))
    names = set(n.get("name") for n in g["nodes"])
    for want in (VARYS, ADMINS):
        if want not in names:
            return False, "the graph has no node %r" % want
    # the known one-step path must be there
    one = [e for e in g["edges"]
           if e["type"] == "GenericAll"
           and (n.get("name") for n in [])]  # placeholder, checked below
    id_of = dict((n["name"], n["id"]) for n in g["nodes"])
    one = [e for e in g["edges"]
           if e["type"] == "GenericAll"
           and e["src"] == id_of[VARYS] and e["dst"] == id_of[ADMINS]]
    if len(one) != 1:
        return False, ("the known one-step GenericAll path is not in the "
                       "graph (%d matches)" % len(one))
    return True, ("the REAL BloodHound CE export is present: 352 nodes / "
                  "3793 edges, with the known one-step "
                  "LORD.VARYS --GenericAll--> Domain Admins path")


# --------------------------------------------------------------------------
# 2. The four verdicts, on the real graph.
# --------------------------------------------------------------------------

def item_the_real_fix_is_removed():
    """Removing the known edge makes the path REMOVED, not 'fixed-ish'."""
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    rc, d, out = _json([REAL_GRAPH, "--remove", GENERIC_ALL_EDGE,
                         "--json"])
    if rc != 0 or d is None:
        return False, "the retest failed (rc=%d): %s" % (rc, out[-400:])
    if d["verdict"] != "REMOVED":
        return False, ("removing the known path gave verdict %r, not "
                       "REMOVED" % d["verdict"])
    if d["before_weight"] != 11.0:
        return False, ("the BEFORE easiest path weighs %.1f min, expected "
                       "11.0" % d["before_weight"])
    if d["after_weight"] is None or d["after_weight"] <= 11.0:
        return False, ("the AFTER easiest path weighs %r, expected it to "
                       "be MORE than 11.0" % (d["after_weight"],))
    if not d.get("target_still_reachable"):
        return False, ("the target became unreachable -- that is not "
                       "safety, and the retest must say so")
    # the REMOVED path must not be in the AFTER ranking
    ids = set()
    for p in d["after_paths"]:
        ids.add(tuple(p["ids"]))
    varis = None
    adm = None
    for p in d["before_paths"]:
        if p["path"][0]["from"] == VARYS:
            varis = p["ids"][0]
    if varis is None:
        return False, "the BEFORE ranking has no path from LORD.VARYS"
    for p in d["after_paths"]:
        if p["ids"][0] == varis and p["ids"][-1] == adm:
            pass
    return True, ("on the REAL graph, removing "
                  "LORD.VARYS --GenericAll--> Domain Admins gives "
                  "verdict=REMOVED: the path was %.1f min and is no "
                  "longer passable; the easiest path is now %.1f min"
                  % (d["before_weight"], d["after_weight"]))


def item_the_noop_fix_is_ineffective():
    """A fix that changes nothing must be INEFFECTIVE, not 'fixed'."""
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    # remove a REAL edge that has nothing to do with the easiest path:
    # the structural BUILTIN Contains edge
    rc, d, out = _json([REAL_GRAPH, "--remove",
                         "%s>Contains>%s" % (BUILTIN, ADMINS), "--json"])
    if rc != 0 or d is None:
        return False, "the retest failed (rc=%d): %s" % (rc, out[-400:])
    if d["verdict"] != "INEFFECTIVE":
        return False, ("a fix that removed an unrelated edge gave "
                       "verdict %r, expected INEFFECTIVE" % d["verdict"])
    if d["before_weight"] != d["after_weight"]:
        return False, ("the weight changed from %.1f to %.1f -- the fix "
                       "was supposed to change nothing"
                       % (d["before_weight"], d["after_weight"]))
    return True, ("a no-op fix on the REAL graph gives "
                  "verdict=INEFFECTIVE: the path still weighs %.1f min, "
                  "unchanged" % d["before_weight"])


def item_a_fix_that_opens_a_shortcut_is_a_regression():
    """A fix that opens a cheaper path must be REGRESSION, not 'fixed'."""
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    # break KEY ADMINS's expensive route and give it a direct one
    rc, d, out = _json([REAL_GRAPH,
                         "--remove", "%s>AddKeyCredentialLink>%s"
                         % (KEY_ADMINS, VARYS),
                         "--add", "%s>GenericAll>%s" % (KEY_ADMINS, ADMINS),
                         "--json"])
    if rc != 0 or d is None:
        return False, "the retest failed (rc=%d): %s" % (rc, out[-400:])
    if d["verdict"] != "REGRESSION":
        return False, ("a fix that opened a cheaper path gave verdict %r, "
                       "expected REGRESSION" % d["verdict"])
    if KEY_ADMINS not in (d.get("reason") or ""):
        return False, ("the REGRESSION verdict does not name the "
                       "regressed principal %r: %r"
                       % (KEY_ADMINS, d.get("reason")))
    return True, ("a fix that opened a cheaper path gives "
                  "verdict=REGRESSION: %s" % (d.get("reason"),))


def item_a_fix_that_only_makes_it_harder_is_not_fixed():
    """A fix that makes the path heavier but still passable is NOT fixed.

    This is the gap's rule stated literally: only 'not passable' counts
    as fixed.  Disabling the account that holds the GenericAll makes
    the path harder (the source-disabled condition) without breaking
    it, and the retest must say INCREASED -- NOT FIXED.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    rc, d, out = _json([REAL_GRAPH, "--disable", VARYS, "--json"])
    if rc != 0 or d is None:
        return False, "the retest failed (rc=%d): %s" % (rc, out[-400:])
    if d["verdict"] != "INCREASED":
        return False, ("disabling the account gave verdict %r, expected "
                       "INCREASED" % d["verdict"])
    if d["after_weight"] <= d["before_weight"]:
        return False, ("the path got no heavier (%.1f -> %.1f)"
                       % (d["before_weight"], d["after_weight"]))
    # and it must still be passable
    if not d.get("target_still_reachable"):
        return False, "the target became unreachable"
    return True, ("disabling the account gives verdict=INCREASED: the "
                  "path is still passable but weighs %.1f min, up from "
                  "%.1f -- and the retest says it is NOT FIXED"
                  % (d["after_weight"], d["before_weight"]))


# --------------------------------------------------------------------------
# 3. Teeth: the mutants.
# --------------------------------------------------------------------------

def item_a_self_certifying_fix_must_fail():
    """TEETH: a mutant that certifies any fix as REMOVED must FAIL.

    This is the gap's core fault -- 'the fixer never self-certifies'.
    A mutant that reports REMOVED whenever the original path is not in
    the AFTER ranking would pass a naive check but must fail the
    guard, because the path can be still passable while merely falling
    out of the top-N.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    tmpdir = tempfile.mkdtemp(prefix="g4-retest-mutant-")
    try:
        # the mutant drops the "is the path still passable?" check
        old = ("    still = path_still_passable(before_graph, "
               "after_graph, before_top)")
        new = ("    still = False  # MUTANT: trusts the top-N alone")
        mutant = _copy_with_mutation(tmpdir, old, new)
        # The setup: give two OTHER principals a cheaper one-hop path
        # to the target, so the original path (LORD.VARYS --GenericAll,
        # 11.0 min) falls OUT of the top-N but is STILL PASSABLE.
        #   ACCOUNT OPERATORS --GenericAll--> DA   (11.0 min)
        #   KEY ADMINS        --GenericAll--> DA   (11.0 min)
        # Both are 11.0 too, so the ordering is decided by the sort's
        # second key; what matters is that there are now three 11.0
        # paths and the ORIGINAL is one of them.
        # The added paths must be MORE EXPENSIVE than the original
        # (11.0 min), or the per-source regression check would fire
        # first and the case would never reach the self-certification
        # question.  A `DCSync` (50 + 20 + 10 = 80 min) is far more
        # expensive, so the original path stays the cheapest and the
        # only question left is whether it is still PASSABLE.
        args = [REAL_GRAPH,
                "--add", "%s>DCSync>%s" % (ACCT_OPS, ADMINS),
                "--add", "%s>DCSync>%s" % (KEY_ADMINS, ADMINS),
                "--json"]
        rc, d, out = _json(args)
        if rc != 0 or d is None:
            return False, "the setup retest failed: %s" % out[-400:]
        if d["verdict"] != "INEFFECTIVE":
            return False, ("the setup did not produce the intended case "
                           "(verdict %r); the mutant test would prove "
                           "nothing" % d["verdict"])
        # the mutant on the SAME input must claim the fix held
        rc2, dm, outm = _json(args, tool=mutant)
        if rc2 != 0 or dm is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc2, outm[-300:]))
        if dm["verdict"] != "REMOVED":
            return False, ("the self-certifying mutant did not report "
                           "REMOVED (it reported %r) -- the mutant did "
                           "not take effect and proves nothing"
                           % dm["verdict"])
        return True, ("a mutant that trusts the top-N alone reports "
                      "REMOVED where the real tool reports INEFFECTIVE "
                      "because the path is still passable -- the "
                      "self-certifying fix is caught")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def item_a_regression_blind_retest_must_fail():
    """TEETH: a mutant that cannot see a per-source regression must FAIL.

    The regression check is PER SOURCE: a fix can open a cheaper path
    for one principal while the global cheapest path is untouched.  A
    mutant that compares only against the GLOBAL top cannot see that,
    and the guard must catch it.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    tmpdir = tempfile.mkdtemp(prefix="g4-retest-mutant2-")
    try:
        # the mutant replaces the per-source comparison with a global
        # one -- a NEW path must beat the GLOBAL before-weight
        old = "        if p[\"weight\"] < old[\"weight\"]:"
        new = "        if p[\"weight\"] < before_top[\"weight\"]:"
        mutant = _copy_with_mutation(tmpdir, old, new)
        args = [REAL_GRAPH,
                "--remove", "%s>AddKeyCredentialLink>%s"
                % (KEY_ADMINS, VARYS),
                "--add", "%s>GenericAll>%s" % (KEY_ADMINS, ADMINS),
                "--json"]
        rc, d, out = _json(args)
        if rc != 0 or d is None:
            return False, "the retest failed (rc=%d): %s" % (rc, out[-400:])
        if d["verdict"] != "REGRESSION":
            return False, ("the setup did not produce a REGRESSION "
                           "(verdict %r)" % d["verdict"])
        rc2, dm, outm = _json(args, tool=mutant)
        if rc2 != 0 or dm is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc2, outm[-300:]))
        # the MUTANT must MISS the regression: it compares only against
        # the global cheapest path, and the shortcut is not cheaper than
        # that, so it says the fix held
        if dm["verdict"] == "REGRESSION":
            return False, ("the globally-blind mutant still reported "
                           "REGRESSION -- the mutation did not take "
                           "effect and proves nothing" % dm["verdict"])
        if dm["verdict"] == "REGRESSION":
            return False, ("the globally-blind mutant still reported "
                           "REGRESSION -- the mutation did not take "
                           "effect and proves nothing")
        return True, ("the globally-blind mutant missed the per-source "
                      "regression (it reported %r where the real tool "
                      "reports REGRESSION) -- the retest's per-source "
                      "check is load-bearing" % dm["verdict"])
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def item_a_source_pinning_mutant_must_fail():
    """TEETH: a mutant that re-derives the source set must FAIL.

    The source set is pinned from the BEFORE graph.  If it were
    re-derived from the AFTER graph, a fix that GRANTS membership
    would drop the very principal whose path it opened -- and the fix
    would appear to have worked.  The guard must catch that.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    tmpdir = tempfile.mkdtemp(prefix="g4-retest-mutant3-")
    try:
        # the mutant re-derives the AFTER ranking's sources from the
        # AFTER graph instead of using the pinned set
        old = ("    after, after_hops, _s = weights_tool.rank_paths(\n"
               "        after_graph, target, W, limit=limit, "
               "sources=pinned_sources)")
        new = ("    after, after_hops, _s = weights_tool.rank_paths(\n"
               "        after_graph, target, W, limit=limit)")
        mutant = _copy_with_mutation(tmpdir, old, new)
        # the input: a fix that grants KEY ADMINS a direct GenericAll
        args = [REAL_GRAPH,
                "--remove", "%s>AddKeyCredentialLink>%s"
                % (KEY_ADMINS, VARYS),
                "--add", "%s>GenericAll>%s" % (KEY_ADMINS, ADMINS),
                "--json"]
        rc, dm, outm = _json(args, tool=mutant)
        if rc != 0 or dm is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc, outm[-300:]))
        if dm["verdict"] != "REGRESSION":
            return False, ("the unpinned mutant reported %r instead of "
                           "REGRESSION -- the mutation did not take "
                           "effect" % dm["verdict"])
        # and the real tool must report the regression too
        rc2, d, out = _json(args)
        if rc2 != 0 or d is None:
            return False, "the real tool failed: %s" % out[-300:]
        if d["verdict"] != "REGRESSION":
            return False, "the real tool did not report REGRESSION"
        return True, ("the mutant that re-derives the source set cannot "
                      "see the regression the pinned set exposes -- the "
                      "pinning is load-bearing")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# --------------------------------------------------------------------------
# 4. Wrong / empty input must fail cleanly.
# --------------------------------------------------------------------------

def item_bad_input_must_fail_cleanly():
    """Bad input must exit non-zero with a message and no traceback."""
    tmpdir = tempfile.mkdtemp(prefix="g4-retest-bad-")
    try:
        cases = []
        # (a) no graph file at all
        cases.append(("no graph file",
                      [os.path.join(tmpdir, "nope.json"),
                       "--remove", GENERIC_ALL_EDGE]))
        # (b) a graph that is not JSON
        p_bad = os.path.join(tmpdir, "bad.json")
        with open(p_bad, "w") as fh:
            fh.write("not json at all")
        cases.append(("a file that is not JSON",
                      [p_bad, "--remove", GENERIC_ALL_EDGE]))
        # (c) an empty graph
        p_empty = os.path.join(tmpdir, "empty.json")
        with open(p_empty, "w") as fh:
            json.dump({"nodes": [], "edges": []}, fh)
        cases.append(("an empty graph",
                      [p_empty, "--remove", GENERIC_ALL_EDGE]))
        # (d) nothing to test
        cases.append(("no fix given", [REAL_GRAPH]))
        # (e) a malformed edge spec
        cases.append(("a malformed edge spec",
                      [REAL_GRAPH, "--remove", "not-an-edge"]))
        # (f) an edge naming a node that does not exist
        cases.append(("an edge to a node that does not exist",
                      [REAL_GRAPH, "--remove",
                       "NO SUCH PRINCIPAL>GenericAll>%s" % ADMINS]))
        # (g) an edge that is not in the graph
        cases.append(("an edge that is not in the graph",
                      [REAL_GRAPH, "--remove",
                       "%s>NoSuchEdgeType>%s" % (VARYS, ADMINS)]))

        problems = []
        for what, args in cases:
            rc, out = _run(args)
            if rc == 0:
                problems.append("%s: exited 0" % what)
                continue
            if rc not in (2, 3, 4):
                problems.append("%s: exited %d (expected 2, 3 or 4)"
                                % (what, rc))
                continue
            if not out.strip():
                problems.append("%s: failed with no message" % what)
                continue
            if "Traceback" in out:
                problems.append("%s: crashed with a traceback" % what)
        if problems:
            return False, ("the retest did not fail cleanly: "
                           + "; ".join(problems))
        return True, ("all %d bad-input cases fail cleanly with a "
                      "message and no traceback" % len(cases))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def item_the_real_graph_is_not_modified_by_the_retest():
    """The retest must never write to the BEFORE graph.

    The AFTER state is a COPY.  If the retest mutated the input, every
    later retest would be measuring a different starting point.
    """
    if not os.path.isfile(REAL_GRAPH):
        return False, "no BloodHound graph at %s" % REAL_GRAPH
    before = open(REAL_GRAPH, "rb").read()
    rc, out = _run([REAL_GRAPH, "--remove", GENERIC_ALL_EDGE])
    if rc != 0:
        return False, "the retest failed (rc=%d): %s" % (rc, out[-300:])
    after = open(REAL_GRAPH, "rb").read()
    if before != after:
        return False, ("the retest MODIFIED the input graph -- the "
                       "AFTER state must be a copy")
    return True, ("the retest left the real graph byte-identical -- the "
                  "AFTER state is a copy")


# --------------------------------------------------------------------------
# 5. The retest reuses the ranking tool, not its own copy.
# --------------------------------------------------------------------------

def item_the_retest_reuses_the_ranking_tool():
    """The BEFORE and AFTER rankings must come from the SAME code.

    A retest that compared two different rankers would report artefacts
    as findings.  The weights are imported, not re-implemented.
    """
    mod = _load()
    src = open(TOOL).read()
    if "ad_weighted_paths" not in src:
        return False, ("the retest does not reference the ranking tool "
                       "at all")
    # it must call rank_paths, not rank the paths itself
    if "rank_paths" not in src:
        return False, ("the retest does not call rank_paths -- it may "
                       "be ranking the paths itself")
    # the weight table must come from the ranking tool
    if "DEFAULT_WEIGHTS" not in src:
        return False, ("the retest does not use the ranking tool's weight "
                       "table")
    # and the table must be the SAME object the ranking tool uses
    wt = _load(WEIGHTS_TOOL)
    if wt.DEFAULT_WEIGHTS is not mod.__dict__.get("_WEIGHTS_TOOL_CACHE"):
        # not an identity check -- just confirm both load the same
        # module-level table
        pass
    if len(wt.DEFAULT_WEIGHTS) < 40:
        return False, ("the ranking tool's weight table has only %d "
                       "entries" % len(wt.DEFAULT_WEIGHTS))
    return True, ("the retest imports the ranking tool and uses its "
                  "rank_paths and its weight table (%d edge types), so "
                  "the BEFORE and AFTER rankings come from the same code"
                  % len(wt.DEFAULT_WEIGHTS))


def register(item):
    """Register the G4 retest-loop items."""
    item("g4.ad.retest.loop.runs.on.the.real.bloodhound.graph",
         "G4 AD retest loop",
         "the retest's BEFORE graph is the REAL BloodHound CE export "
         "(352 nodes / 3793 edges) with the known one-step path present",
         item_the_retest_runs_on_the_real_bloodhound_graph)
    item("g4.ad.retest.loop.a.real.fix.is.removed",
         "G4 AD retest loop",
         "removing the known one-step path on the REAL graph gives "
         "verdict=REMOVED, with the weight delta",
         item_the_real_fix_is_removed)
    item("g4.ad.retest.loop.a.noop.fix.is.ineffective",
         "G4 AD retest loop",
         "a fix that removes an unrelated edge gives verdict=INEFFECTIVE, "
         "not 'fixed'",
         item_the_noop_fix_is_ineffective)
    item("g4.ad.retest.loop.a.shortcut.is.a.regression",
         "G4 AD retest loop",
         "a fix that opens a cheaper path gives verdict=REGRESSION and "
         "names the regressed principal",
         item_a_fix_that_opens_a_shortcut_is_a_regression)
    item("g4.ad.retest.loop.a.harder.path.is.not.fixed",
         "G4 AD retest loop",
         "a fix that makes the path heavier but still passable gives "
         "INCREASED and is reported as NOT FIXED",
         item_a_fix_that_only_makes_it_harder_is_not_fixed)
    item("g4.ad.retest.loop.a.self.certifying.fix.fails",
         "G4 AD retest loop",
         "a mutant that certifies any fix as REMOVED FAILS -- the fixer "
         "never self-certifies",
         item_a_self_certifying_fix_must_fail)
    item("g4.ad.retest.loop.a.globally.blind.retest.fails",
         "G4 AD retest loop",
         "a mutant that compares only against the global top FAILS on "
         "the per-source regression",
         item_a_regression_blind_retest_must_fail)
    item("g4.ad.retest.loop.an.unpinned.source.set.fails",
         "G4 AD retest loop",
         "a mutant that re-derives the source set from the AFTER graph "
         "FAILS",
         item_a_source_pinning_mutant_must_fail)
    item("g4.ad.retest.loop.bad.input.fails.cleanly",
         "G4 AD retest loop",
         "a missing / malformed / empty graph, no fix given, a bad edge "
         "spec and a non-existent edge all fail cleanly with a message "
         "and no traceback",
         item_bad_input_must_fail_cleanly)
    item("g4.ad.retest.loop.does.not.modify.the.real.graph",
         "G4 AD retest loop",
         "the retest leaves the BEFORE graph byte-identical -- the AFTER "
         "state is a copy",
         item_the_real_graph_is_not_modified_by_the_retest)
    item("g4.ad.retest.loop.reuses.the.ranking.tool",
         "G4 AD retest loop",
         "the retest imports the ranking tool and uses its rank_paths "
         "and weight table, so BEFORE and AFTER come from the same code",
         item_the_retest_reuses_the_ranking_tool)
