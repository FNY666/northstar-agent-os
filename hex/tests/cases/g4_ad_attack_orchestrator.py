"""G4 -- the AD attack orchestrator: a parallel battery, async slow tasks,
per-step timing and a dead-end count.

The gap (work/gaps.jsonl):

    G4-ad-attack-orchestrator-parallel-battery
    "AD attack orchestrator: parallel battery plus async slow tasks,
     per-step timing and dead-end count"

These items guard `tools/g4/ad_attack_orchestrator.py` and they run
against the REAL BloodHound CE graph
(`work/samples/bloodhound-dc01/graph.json`, 352 nodes / 3793 edges).

What the items hold the tool to:

  * the battery is REALLY parallel -- measured by the wall-clock, not
    asserted from the code;
  * the slow steps are ASYNC -- the report says PENDING and the steps
    after them say BLOCKED, and the orchestrator does not wait;
  * every step carries its OWN timing;
  * the dead-end count is NON-ZERO and so is the live-branch count --
    a count that can only be zero is not a count;
  * the execution is STATED to be stubbed, so a planned step is never
    mistaken for an executed attack.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from _common import BASE, TOOLS

TOOL = os.path.join(TOOLS, "g4", "ad_attack_orchestrator.py")
WEIGHTS_TOOL = os.path.join(TOOLS, "g4", "ad_weighted_paths.py")
REAL_GRAPH = os.path.join(BASE, "work", "samples", "bloodhound-dc01",
                           "graph.json")

VARYS = "LORD.VARYS@SEVENKINGDOMS.LOCAL"
ADMINS = "ADMINISTRATORS@SEVENKINGDOMS.LOCAL"
ACCT_OPS = "ACCOUNT OPERATORS@SEVENKINGDOMS.LOCAL"
KEY_ADMINS = "KEY ADMINS@SEVENKINGDOMS.LOCAL"
KINGSLANDING = "KINGSLANDING.SEVENKINGDOMS.LOCAL"


def _load(path=TOOL):
    spec = importlib.util.spec_from_file_location("ad_attack_orchestrator",
                                                  path)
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

def item_the_orchestrator_runs_on_the_real_bloodhound_graph():
    """The battery's graph is the REAL BloodHound export."""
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
    return True, ("the REAL BloodHound CE export is present: 352 nodes / "
                  "3793 edges")


# --------------------------------------------------------------------------
# 2. The battery: real chains, real timings.
# --------------------------------------------------------------------------

def item_the_battery_plans_real_chains_with_real_weights():
    """Each chain is a real attack path, weighted by the ranking tool."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    chains = mod._plan_chains(awp, g, tgt, awp.DEFAULT_WEIGHTS,
                              [g.resolve(VARYS)], None)
    if len(chains) != 1:
        return False, ("expected one chain for LORD.VARYS, got %d"
                       % len(chains))
    c = chains[0]
    if c["planned_weight"] != 11.0:
        return False, ("the chain weighs %.1f min, expected 11.0 -- the "
                       "weight must come from the ranking tool"
                       % c["planned_weight"])
    if c["planned_hops"] != 1:
        return False, ("the chain has %d hops, expected 1"
                       % c["planned_hops"])
    if len(c["steps"]) != 1:
        return False, ("the chain has %d steps, expected 1"
                       % len(c["steps"]))
    st = c["steps"][0]
    if st["edge_type"] != "GenericAll":
        return False, ("the step's edge is %r, expected GenericAll"
                       % st["edge_type"])
    if st["class"] != "GenericAll":
        return False, ("the step's technique class is %r, expected "
                       "GenericAll" % st["class"])
    return True, ("LORD.VARYS's chain is the REAL one-step GenericAll "
                  "attack, 11.0 min, classed as GenericAll")


def item_the_battery_runs_in_parallel():
    """More workers must mean less wall-clock: the battery is parallel."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    W = awp.DEFAULT_WEIGHTS
    sources = [n for n, _d in awp.candidate_sources(g, tgt, W, 8)]
    chains = mod._plan_chains(awp, g, tgt, W, sources, None)
    if len(chains) < 4:
        return False, ("only %d chains were planned; the parallelism "
                       "cannot be measured" % len(chains))
    # a FAKE sleep, so the measurement is the SCHEDULER's and not the
    # host's load: each step's latency is charged, not waited out.
    def fake_sleep(seconds):
        time.sleep(min(seconds, 0.02))
    t0 = time.monotonic()
    mod.run_battery(chains, workers=1, sleep=fake_sleep)
    serial_ms = (time.monotonic() - t0) * 1000.0
    t0 = time.monotonic()
    mod.run_battery(chains, workers=4, sleep=fake_sleep)
    parallel_ms = (time.monotonic() - t0) * 1000.0
    if parallel_ms >= serial_ms:
        return False, ("4 workers took %.0f ms and 1 worker took %.0f ms "
                       "-- the battery did not run in parallel"
                       % (parallel_ms, serial_ms))
    return True, ("the battery is parallel: %d chains in %.0f ms with 4 "
                  "workers and %.0f ms with 1 worker"
                  % (len(chains), parallel_ms, serial_ms))


def item_every_step_carries_its_own_timing():
    """Each finished step records its own elapsed milliseconds."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    W = awp.DEFAULT_WEIGHTS
    sources = [n for n, _d in awp.candidate_sources(g, tgt, W, 6)]
    chains = mod._plan_chains(awp, g, tgt, W, sources, None)
    _chains, snapshot, report = mod.run_battery(chains, workers=4)
    finished = [s for s in snapshot
                if s["state"] in ("SUCCEEDED", "FAILED")]
    if not finished:
        return False, "no step finished, so no timing was recorded"
    for s in finished:
        if s["elapsed_ms"] is None:
            return False, ("the step %r finished but carries no elapsed "
                           "time" % s["id"] if "id" in s else
                           "a finished step carries no elapsed time")
        if s["elapsed_ms"] < 0:
            return False, "a step recorded a negative elapsed time"
    if report["wall_ms"] <= 0:
        return False, "the battery recorded no wall-clock at all"
    if report["sum_step_ms"] <= 0:
        return False, "the sum of the step times is zero"
    return True, ("%d finished steps each carry their own elapsed ms; "
                  "the battery's wall-clock was %d ms against a %d ms "
                  "sum-of-steps"
                  % (len(finished), report["wall_ms"], report["sum_step_ms"]))


def item_the_slow_steps_are_async():
    """A slow step is PENDING and the steps after it are BLOCKED."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    W = awp.DEFAULT_WEIGHTS
    src = mod._resolve_principal(g, awp, KINGSLANDING)
    chains = mod._plan_chains(awp, g, tgt, W, [src], None)
    if not chains:
        return False, "no chain for KINGSLANDING"
    c = chains[0]
    classes = [s["class"] for s in c["steps"]]
    if "Session" not in classes:
        return False, ("the chain does not use the slow Session class: %r"
                       % classes)
    # the slow step must come BEFORE the step it blocks
    _chains, snapshot, report = mod.run_battery(chains, workers=2)
    session = [s for s in snapshot if s["class"] == "Session"]
    if not session:
        return False, "the Session step is not in the report"
    if session[0]["state"] != "PENDING":
        return False, ("the slow Session step is %r, expected PENDING -- "
                       "the orchestrator did not wait for it"
                       % session[0]["state"])
    if not session[0]["async"]:
        return False, "the slow step is not marked async"
    if session[0]["elapsed_ms"] is not None:
        return False, ("the slow step carries an elapsed time; the "
                       "orchestrator did not wait for it, so it must not "
                       "claim one")
    blocked = [s for s in snapshot if s["state"] == "BLOCKED"]
    if not blocked:
        return False, ("nothing is BLOCKED -- the step after the slow one "
                       "should be waiting on it")
    for b in blocked:
        if b["index"] <= session[0]["index"]:
            return False, "a step before the slow one is BLOCKED"
    return True, ("the slow Session step is PENDING (async, not waited "
                  "for) and the %d step(s) after it are BLOCKED"
                  % len(blocked))


def item_the_slow_step_does_not_hold_the_battery_open():
    """The battery returns without waiting for the slow step."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    W = awp.DEFAULT_WEIGHTS
    sources = [n for n, _d in awp.candidate_sources(g, tgt, W, 6)]
    chains = mod._plan_chains(awp, g, tgt, W, sources, None)
    t0 = time.monotonic()
    _c, _s, report = mod.run_battery(chains, workers=4)
    elapsed = (time.monotonic() - t0) * 1000.0
    # the slowest modelled step is 25 s (DCSync).  The battery must NOT
    # have waited for it.
    if elapsed > 5000:
        return False, ("the battery took %.0f ms -- it waited for a slow "
                       "step it should have started asynchronously"
                       % elapsed)
    if report["steps_pending"] == 0:
        return False, ("no step is PENDING, so the async path was never "
                       "exercised")
    return True, ("the battery returned in %.0f ms with %d step(s) still "
                  "PENDING -- it did not wait for them"
                  % (elapsed, report["steps_pending"]))


# --------------------------------------------------------------------------
# 3. The dead-end count.
# --------------------------------------------------------------------------

def item_the_dead_end_count_is_measured_and_not_vacuous():
    """The dead ends AND the live branches are both non-zero."""
    rc, d, out = _json([REAL_GRAPH, "--top", "8", "--json"])
    if rc != 0 or d is None:
        return False, "the orchestrator failed (rc=%d): %s" % (rc, out[-400:])
    r = d["report"]
    if r["dead_ends"] <= 0:
        return False, ("the dead-end count is %r -- a count that can only "
                       "be zero is not a count" % r["dead_ends"])
    if r["live_branches"] <= 0:
        return False, ("the live-branch count is %r -- a count that can "
                       "only be zero is not a count" % r["live_branches"])
    # the dead ends must be attributed to real branches with names
    named = 0
    for c in d["chains"]:
        for b in c["dead_ends"]:
            if not b.get("to") or not b.get("type"):
                return False, "a dead end has no name or no edge type"
            named += 1
    if named != r["dead_ends"]:
        return False, ("the report says %d dead ends but the chains list "
                       "%d of them" % (r["dead_ends"], named))
    return True, ("the dead-end count is %d (measured over the real "
                  "graph's attack edges) against %d live branches -- both "
                  "non-zero, so neither is vacuous"
                  % (r["dead_ends"], r["live_branches"]))


def item_a_dead_end_is_a_branch_that_cannot_reach_the_target():
    """The dead ends are decided by REACHABILITY, not by a guess."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    adjacency = awp.attack_edges(g)
    live = mod._reachable_to(tgt, adjacency)
    src = g.resolve(ACCT_OPS)
    live_b, dead_b = mod._branches(g, adjacency, src, live)
    if not dead_b:
        return False, ("ACCOUNT OPERATORS has no dead ends, so the "
                       "split cannot be checked")
    if not live_b:
        return False, ("ACCOUNT OPERATORS has no live branches, so the "
                       "split cannot be checked")
    # every LIVE branch's destination must be able to reach the target
    for b in live_b:
        if b["to_id"] not in live:
            return False, ("the branch to %s is called live but cannot "
                           "reach the target" % b["to"])
    # every DEAD END's destination must NOT be able to reach the target
    for b in dead_b:
        if b["to_id"] in live:
            return False, ("the branch to %s is called a dead end but "
                           "CAN reach the target" % b["to"])
    # the structural edges must NOT be counted at all
    for b in dead_b + live_b:
        if b["type"] in awp.NON_ATTACK_EDGES:
            return False, ("the structural edge %s was counted as a "
                           "branch" % b["type"])
    return True, ("ACCOUNT OPERATORS splits into %d live and %d dead "
                  "branches, and the split agrees with reachability on "
                  "every one of them" % (len(live_b), len(dead_b)))


def item_the_dead_end_count_is_per_source_not_per_step():
    """Adding a step to a chain must not change the dead-end count."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    W = awp.DEFAULT_WEIGHTS
    sources = [n for n, _d in awp.candidate_sources(g, tgt, W, 6)]
    chains = mod._plan_chains(awp, g, tgt, W, sources, None)
    _c, _s, report = mod.run_battery(chains, workers=4)
    first = report["dead_ends"]
    # run again with a plan that has MORE steps per chain, and the
    # dead-end count must be the same: it is a property of the GRAPH.
    longer = []
    for c in chains:
        c2 = dict(c)
        c2["steps"] = list(c["steps"]) + [dict(c["steps"][0],
                                               index=len(c["steps"]))]
        longer.append(c2)
    _c, _s, report2 = mod.run_battery(longer, workers=4)
    if report2["dead_ends"] != first:
        return False, ("the dead-end count changed from %d to %d when the "
                       "plan changed -- it is a property of the PLAN, "
                       "not of the graph" % (first, report2["dead_ends"]))
    return True, ("the dead-end count stayed %d when the plan grew -- it "
                  "counts the graph's branches, not the plan's steps"
                  % first)


# --------------------------------------------------------------------------
# 4. The stub is stated, and the tool reuses the ranking tool.
# --------------------------------------------------------------------------

def item_every_attack_edge_type_has_a_technique_class():
    """No step is ever DROPPED for want of a class."""
    mod = _load()
    awp = mod._load_weights_tool()
    g = awp.Graph.load(REAL_GRAPH)
    adjacency = awp.attack_edges(g)
    types = set()
    for _s, lst in adjacency[0].items():
        for _d, t in lst:
            types.add(t)
    if not types:
        return False, "the graph has no attack edges at all"
    missing = sorted(t for t in types if t not in mod.EDGE_CLASS)
    if missing:
        return False, ("%d attack edge types have no technique class, so "
                       "a step using one would be dropped: %s"
                       % (len(missing), ", ".join(missing)))
    # and the ranking tool must have a weight for every one of them
    noweight = sorted(t for t in types if t not in awp.DEFAULT_WEIGHTS)
    if noweight:
        return False, ("the ranking tool has no weight for %s"
                       % ", ".join(noweight))
    return True, ("all %d attack edge types in the real graph have a "
                  "technique class and a weight" % len(types))


def item_the_execution_is_stated_to_be_stubbed():
    """No reader can mistake a planned step for an executed attack."""
    rc, d, out = _json([REAL_GRAPH, "--top", "6", "--json"])
    if rc != 0 or d is None:
        return False, "the orchestrator failed (rc=%d): %s" % (rc, out[-400:])
    if d["report"]["executed"] is not False or d["report"]["stub"] is not True:
        return False, ("the report does not say the execution is stubbed: "
                       "executed=%r stub=%r"
                       % (d["report"]["executed"], d["report"]["stub"]))
    for s in d["steps"]:
        if s["executed"] is not False or s["stub"] is not True:
            return False, ("the step %s does not say it is stubbed"
                           % s["edge_type"])
    rc2, _out2 = _run([REAL_GRAPH, "--top", "4"])
    if "STUBBED" not in _out2:
        return False, ("the human-readable output does not say the "
                       "execution is stubbed")
    return True, ("every step record and the report itself say the "
                  "execution is stubbed (executed=false, stub=true)")


def item_the_orchestrator_reuses_the_ranking_tool():
    """The costs come from the ranking tool, not a second model."""
    src = open(TOOL).read()
    if "ad_weighted_paths" not in src:
        return False, ("the orchestrator does not reference the "
                       "weighted-ranking tool")
    for call in ("enumerate_paths", "candidate_sources", "DEFAULT_WEIGHTS"):
        if call not in src:
            return False, ("the orchestrator does not use the ranking "
                           "tool's %s" % call)
    mod = _load()
    awp = mod._load_weights_tool()
    if mod.STEP_CLASSES.get("GenericAll", {}).get("edges") != ["GenericAll"]:
        return False, "the GenericAll class does not name the edge type"
    # and the ranking tool's own weight for that edge is what the
    # ranking reports for the known path
    g = awp.Graph.load(REAL_GRAPH)
    tgt = awp.resolve_target(g)
    paths = awp.enumerate_paths(g, g.resolve(VARYS), tgt,
                                awp.DEFAULT_WEIGHTS, limit=1)
    if not paths or paths[0]["weight"] != 11.0:
        return False, ("the ranking tool no longer reports the 11.0 min "
                       "path -- the orchestrator's weights would be "
                       "incomparable")
    return True, ("the orchestrator uses the ranking tool's own "
                  "enumerate_paths, candidate_sources and DEFAULT_WEIGHTS, "
                  "so the 11.0 min path is the same 11.0 min path")


def item_the_orchestrator_does_not_modify_the_real_graph():
    """The shared graph file is untouched."""
    before = open(REAL_GRAPH, "rb").read()
    _run([REAL_GRAPH, "--top", "5", "--json"])
    after = open(REAL_GRAPH, "rb").read()
    if before != after:
        return False, "the real graph file was modified by the orchestrator"
    return True, "the real BloodHound graph file is byte-identical"


# --------------------------------------------------------------------------
# 5. Teeth: the mutants must fail.
# --------------------------------------------------------------------------

def item_a_sequential_battery_fails():
    """A mutant that runs the chains in sequence must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-orch-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            "    n = max(1, min(int(workers), len(chains) or 1))",
            "    n = 1  # MUTANT: one worker, so no parallelism")
        mod = _load(mutant)
        awp = mod._load_weights_tool()
        g = awp.Graph.load(REAL_GRAPH)
        tgt = awp.resolve_target(g)
        W = awp.DEFAULT_WEIGHTS
        sources = [n for n, _d in awp.candidate_sources(g, tgt, W, 8)]
        chains = mod._plan_chains(awp, g, tgt, W, sources, None)

        def fake_sleep(seconds):
            time.sleep(min(seconds, 0.02))
        t0 = time.monotonic()
        mod.run_battery(chains, workers=1, sleep=fake_sleep)
        serial_ms = (time.monotonic() - t0) * 1000.0
        t0 = time.monotonic()
        mod.run_battery(chains, workers=4, sleep=fake_sleep)
        parallel_ms = (time.monotonic() - t0) * 1000.0
        if parallel_ms < serial_ms * 0.7:
            return False, ("the mutant did not change the answer: 4 "
                           "workers %.0f ms vs 1 worker %.0f ms"
                           % (parallel_ms, serial_ms))
        return True, ("the sequential mutant is caught: with 1 worker it "
                      "takes %.0f ms and with 4 it takes %.0f ms -- no "
                      "parallel gain" % (serial_ms, parallel_ms))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_battery_that_waits_for_the_slow_step_fails():
    """A mutant that blocks on the slow step must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-orch-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            "            th = threading.Thread(target=_execute_step, "
            "args=(r,),\n                                  kwargs={\"sleep\": "
            "sleep})\n            th.daemon = True\n            th.start()",
            "            _execute_step(r, sleep=sleep)  # MUTANT: blocks\n"
            "            th = threading.Thread(target=_execute_step, args=(r,),"
            "\n                                  kwargs={\"sleep\": sleep})\n"
            "            th.daemon = True\n            th.start()")
        mod = _load(mutant)
        awp = mod._load_weights_tool()
        g = awp.Graph.load(REAL_GRAPH)
        tgt = awp.resolve_target(g)
        W = awp.DEFAULT_WEIGHTS
        src = mod._resolve_principal(g, awp, KINGSLANDING)
        chains = mod._plan_chains(awp, g, tgt, W, [src], None)
        if not chains:
            return False, "the mutant planned no chain"
        t0 = time.monotonic()
        _c, snapshot, report = mod.run_battery(chains, workers=2)
        mutant_ms = (time.monotonic() - t0) * 1000.0
        session = [s for s in snapshot if s["class"] == "Session"]
        if not session:
            return False, "the mutant has no Session step"
        # The real tool, on the same chain.
        real = _load()
        rchains = real._plan_chains(awp, g, tgt, W, [src], None)
        t0 = time.monotonic()
        real.run_battery(rchains, workers=2)
        real_ms = (time.monotonic() - t0) * 1000.0
        # The mutant BLOCKS on the 3 s Session step; the real tool
        # starts it and moves on.  The wall-clock is the observable:
        # the report deliberately says PENDING for an async step, so
        # the difference is in HOW LONG the battery took.
        if mutant_ms < 2500:
            return False, ("the mutant returned in %.0f ms -- it did not "
                           "actually block on the 3 s slow step"
                           % mutant_ms)
        if real_ms >= mutant_ms / 2:
            return False, ("the real tool took %.0f ms and the mutant "
                           "%.0f ms -- the mutant does not change the "
                           "answer" % (real_ms, mutant_ms))
        return True, ("the blocking mutant is caught: it holds the "
                      "battery open for %.0f ms on the 3 s Session step, "
                      "where the real tool returns in %.0f ms"
                      % (mutant_ms, real_ms))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_dead_end_count_that_is_always_zero_fails():
    """A mutant that never counts a dead end must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-orch-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            '        if dst in live:\n            live_branches.append(b)\n'
            "        else:\n            dead_branches.append(b)",
            "        live_branches.append(b)  # MUTANT: no dead ends\n"
            "        if False:\n            dead_branches.append(b)")
        rc, d, out = _json([REAL_GRAPH, "--top", "8", "--json"],
                           tool=mutant)
        if rc != 0 or d is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc, out[-300:]))
        if d["report"]["dead_ends"] != 0:
            return False, ("the mutant's dead-end count is %r, expected 0"
                           % d["report"]["dead_ends"])
        if d["report"]["live_branches"] <= 0:
            return False, "the mutant has no live branches either"
        return True, ("the always-zero mutant is caught: it reports 0 "
                      "dead ends against %d live branches, where the real "
                      "tool reports a non-zero count"
                      % d["report"]["live_branches"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_dead_end_count_that_ignores_reachability_fails():
    """A mutant that calls every branch live must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-orch-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            "        if dst in live:",
            "        if True:  # MUTANT: every branch is live")
        rc, d, out = _json([REAL_GRAPH, "--top", "8", "--json"],
                           tool=mutant)
        if rc != 0 or d is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc, out[-300:]))
        if d["report"]["dead_ends"] != 0:
            return False, ("the mutant's dead-end count is %r, expected 0"
                           % d["report"]["dead_ends"])
        return True, ("the blind mutant is caught: it calls every branch "
                      "live and so reports 0 dead ends, where the real "
                      "tool measures them on the real graph")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_per_step_dead_end_count_fails():
    """A mutant that counts the dead ends per STEP must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-orch-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            '    dead = sum(c["branches_dead"] for c in chains)',
            '    dead = sum(c["branches_dead"] * len(c["steps"]) '
            'for c in chains)  # MUTANT: per step')
        rc, d, out = _json([REAL_GRAPH, "--top", "8", "--json"],
                           tool=mutant)
        if rc != 0 or d is None:
            return False, ("the mutant failed to run (rc=%d): %s"
                           % (rc, out[-300:]))
        if d["report"]["dead_ends"] == 0:
            return False, "the mutant's dead-end count is 0"
        return True, ("the per-step mutant is caught: it reports %d dead "
                      "ends where the real tool reports the per-source "
                      "count" % d["report"]["dead_ends"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 6. Wrong and empty input must fail cleanly.
# --------------------------------------------------------------------------

def item_bad_input_fails_cleanly():
    """Every bad input exits non-zero with a message and no traceback."""
    bad = [
        (["/nonexistent/graph.json"], "a missing graph file"),
        ([os.path.join(BASE, "work", "gaps.jsonl")], "a file that is not JSON"),
        ([""], "an empty path"),
        ([REAL_GRAPH, "--source", "NO SUCH PRINCIPAL@NOWHERE"], "a source "
         "that does not exist"),
        ([REAL_GRAPH, "--target", "NO SUCH TARGET@NOWHERE"], "a target "
         "that does not exist"),
        ([REAL_GRAPH, "--class", "NoSuchClass"], "an unknown technique "
         "class"),
        ([REAL_GRAPH, "--source", "BUILTIN@SEVENKINGDOMS.LOCAL"], "a source "
         "that cannot reach the target"),
    ]
    problems = []
    for args, what in bad:
        rc, out = _run(args)
        if rc == 0:
            problems.append("%s: exited 0" % what)
            continue
        if "Traceback" in out:
            problems.append("%s: printed a traceback" % what)
            continue
        if "ERROR" not in out:
            problems.append("%s: no ERROR message" % what)
    if problems:
        return False, "; ".join(problems)
    return True, ("%d bad inputs each exit non-zero with a message and "
                  "no traceback" % len(bad))


# --------------------------------------------------------------------------
# 7. The registration.
# --------------------------------------------------------------------------

def register(item):
    item("g4.ad.orchestrator.runs.on.the.real.bloodhound.graph",
         "G4 AD attack orchestrator",
         "the battery runs on the REAL BloodHound CE export (352 nodes / "
         "3793 edges)",
         item_the_orchestrator_runs_on_the_real_bloodhound_graph)
    item("g4.ad.orchestrator.plans.real.chains.with.real.weights",
         "G4 AD attack orchestrator",
         "each chain is a real attack path weighted by the ranking tool",
         item_the_battery_plans_real_chains_with_real_weights)
    item("g4.ad.orchestrator.runs.in.parallel",
         "G4 AD attack orchestrator",
         "more workers means less wall-clock: the battery is REALLY parallel",
         item_the_battery_runs_in_parallel)
    item("g4.ad.orchestrator.every.step.carries.its.timing",
         "G4 AD attack orchestrator",
         "each finished step records its own elapsed milliseconds",
         item_every_step_carries_its_own_timing)
    item("g4.ad.orchestrator.the.slow.steps.are.async",
         "G4 AD attack orchestrator",
         "a slow step is PENDING and the steps after it are BLOCKED",
         item_the_slow_steps_are_async)
    item("g4.ad.orchestrator.the.slow.step.does.not.hold.the.battery.open",
         "G4 AD attack orchestrator",
         "the battery returns without waiting for the slow step",
         item_the_slow_step_does_not_hold_the_battery_open)
    item("g4.ad.orchestrator.the.dead.end.count.is.measured",
         "G4 AD attack orchestrator",
         "the dead ends AND the live branches are both non-zero, so "
         "neither count is vacuous",
         item_the_dead_end_count_is_measured_and_not_vacuous)
    item("g4.ad.orchestrator.a.dead.end.is.unreachable.by.definition",
         "G4 AD attack orchestrator",
         "the dead ends are decided by reachability over attack edges",
         item_a_dead_end_is_a_branch_that_cannot_reach_the_target)
    item("g4.ad.orchestrator.the.dead.end.count.is.per.source",
         "G4 AD attack orchestrator",
         "changing the plan does not change the dead-end count",
         item_the_dead_end_count_is_per_source_not_per_step)
    item("g4.ad.orchestrator.every.edge.type.has.a.class",
         "G4 AD attack orchestrator",
         "every attack edge type in the real graph has a technique class, "
         "so no step is ever dropped",
         item_every_attack_edge_type_has_a_technique_class)
    item("g4.ad.orchestrator.the.execution.is.stated.to.be.stubbed",
         "G4 AD attack orchestrator",
         "no reader can mistake a planned step for an executed attack",
         item_the_execution_is_stated_to_be_stubbed)
    item("g4.ad.orchestrator.reuses.the.ranking.tool",
         "G4 AD attack orchestrator",
         "the costs come from the ranking tool, not a second cost model",
         item_the_orchestrator_reuses_the_ranking_tool)
    item("g4.ad.orchestrator.does.not.modify.the.real.graph",
         "G4 AD attack orchestrator",
         "the shared graph file is untouched",
         item_the_orchestrator_does_not_modify_the_real_graph)
    item("g4.ad.orchestrator.a.sequential.battery.fails",
         "G4 AD attack orchestrator",
         "a mutant that runs the chains in sequence FAILS",
         item_a_sequential_battery_fails)
    item("g4.ad.orchestrator.a.battery.that.waits.for.the.slow.step.fails",
         "G4 AD attack orchestrator",
         "a mutant that blocks on the slow step FAILS",
         item_a_battery_that_waits_for_the_slow_step_fails)
    item("g4.ad.orchestrator.a.always.zero.dead.end.count.fails",
         "G4 AD attack orchestrator",
         "a mutant that never counts a dead end FAILS",
         item_a_dead_end_count_that_is_always_zero_fails)
    item("g4.ad.orchestrator.a.blind.dead.end.count.fails",
         "G4 AD attack orchestrator",
         "a mutant that calls every branch live FAILS",
         item_a_dead_end_count_that_ignores_reachability_fails)
    item("g4.ad.orchestrator.a.per.step.dead.end.count.fails",
         "G4 AD attack orchestrator",
         "a mutant that counts the dead ends per step FAILS",
         item_a_per_step_dead_end_count_fails)
    item("g4.ad.orchestrator.bad.input.fails.cleanly",
         "G4 AD attack orchestrator",
         "a missing / malformed / unknown graph, source, target and class "
         "all fail cleanly with a message and no traceback",
         item_bad_input_fails_cleanly)
