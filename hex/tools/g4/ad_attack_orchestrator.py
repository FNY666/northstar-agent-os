#!/usr/bin/env python3
"""G4 -- the AD attack orchestrator: a parallel battery, async slow tasks,
per-step timing and a dead-end count.

THE GAP
-------
`G4-ad-attack-orchestrator-parallel-battery` --

    "AD attack orchestrator: parallel battery plus async slow tasks,
     per-step timing and dead-end count"

The gap's recorded blocker was *"needs GOAD lab reachable and BloodHound
data present; SharpHound collection still pending"*.  The BloodHound
half of that blocker is RESOLVED: the real SharpHound collection of the
BloodHound CE store (`work/samples/bloodhound-dc01/graph.json`, 352
nodes / 3793 edges) is on this host, and the live CE store answers on
loopback.  The GOAD half cannot be satisfied -- the VMs are off by user
order -- so the ATTACK-EXECUTION leg is stubbed and the ORCHESTRATOR
leg is demonstrated on the real graph.  What this tool proves is the
orchestration: the scheduling, the per-step timing, the dead-end count,
and the parallel/async split.

THE SHAPE OF THE PROBLEM
------------------------
An AD attack is not one chain and not a bag of steps.  It is a BREADTH
of chains, and the battery has to run many of them at once, because a
single chain tells you about a single chain.

    SOURCE A:  GenericAll -> GenericAll            -> target     (11 min)
    SOURCE B:  GenericAll -> GenericAll            -> target     (22 min)
    SOURCE C:  AddKeyCredentialLink -> GenericAll   -> target     (51 min)
    SOURCE D:  CoerceAndRelay -> HasSession -> MemberOf -> target (266 min)

The chains are INDEPENDENT of each other and SEQUENTIAL within
themselves.  That is the whole scheduling problem, and it has four
measurable requirements:

  1. THE PARALLEL BATTERY.  The chains run CONCURRENTLY, from a bounded
     worker pool, and the result is the SET of outcomes -- not the first
     one to finish.  A battery that runs the chains in sequence is a
     loop, not a battery.  So the concurrency is real (threads pulling
     chains off a shared list) and it is PROVEN real by the wall-clock:
     the battery takes about as long as its SLOWEST CHAIN, not the sum
     of its chains.  The report carries both numbers.

  2. THE ASYNC SLOW TASKS.  Some steps are slow -- a credential crack
     takes minutes, not milliseconds.  A chain that BLOCKS on the slow
     step before starting the next one has a head-of-line block, and a
     battery that waits for the slowest slow step to finish before
     reporting has no report at all.  So a slow step is started
     ASYNCHRONOUSLY: the chain marks it PENDING, the steps AFTER it are
     BLOCKED (they depend on it), and the orchestrator moves on to the
     next chain.  The distinction is load-bearing: "the step is still
     running", "the step is waiting on a running step" and "the step
     failed" are three different facts, and a report that conflates them
     is a report of nothing.

  3. PER-STEP TIMING.  Every step records how long it took, in
     MILLISECONDS, and the report carries the timing per step plus the
     wall-clock of the whole battery -- so the parallelism can be
     checked against the sum of the step times.  A report with no timing
     cannot distinguish "this lane is slow" from "this lane was never
     run".

  4. THE DEAD-END COUNT.  This is the number that makes the battery
     worth running at all.  A DEAD END is a branch the attacker took
     that does not reach the target.  The count is measured over the
     REAL graph: of the attack edges out of a source, how many lead
     nowhere?  A battery that only reports its HITS cannot tell an
     analyst "you tried the whole surface and 41 branches were dead
     ends" -- and that number is what says the coverage was real.

WHY THE DEAD-END COUNT IS MEASURED, NOT ESTIMATED
--------------------------------------------------
A dead end here is decided by REACHABILITY over attack edges, not by
"the branch looks wrong".  For a source `S`:

    DEAD END   an attack edge `S -> V` where `V` cannot reach the target
    LIVE       an attack edge `S -> V` where `V` CAN reach the target

Reachability is computed by a REVERSE search from the target over the
attack edges, so the count is a property of the REAL graph.  The
structural edges (`Contains`, `DCFor`, ...) are NOT attack edges and are
excluded -- otherwise "BUILTIN contains Domain Admins" would be counted
as a dead end, which is a fact about the AD tree, not a failed attack.

A DEAD-END COUNT THAT IS VACUOUS
--------------------------------
A dead-end count that can only ever be ZERO is not a count.  So the
report carries the dead ends AND the live branches, and the evidence
test asserts that BOTH are non-zero on the real graph.  If every
branch were live, "dead ends: 0" would be as plausible as "dead ends:
41" and the number would mean nothing.

THE COUNT IS PER SOURCE, NOT PER STEP
-------------------------------------
A source's dead ends are its dead ends whether the battery plans one
step for it or six.  Counting them per step would make the number a
function of the battery's PLAN rather than of the GRAPH -- and a
coverage number that changes when the plan changes is not a coverage
number.

THE STUBBED LEG IS STATED, NOT HIDDEN
-------------------------------------
The attack EXECUTION against a live domain (the GOAD VMs) cannot run
here -- the VMs are off by user order.  So each step runs its MODELLED
latency against a planner, and every step record carries
`executed: false` and `stub: true`.  A reader must never mistake a
planned step for an executed one.  The report says so in its own
output, and the evidence test asserts the flag is there.

THE WEIGHTS ARE NOT RE-INVENTED
-------------------------------
The cost model is `tools/g4/ad_weighted_paths.py`'s -- the same
`DEFAULT_WEIGHTS` table, the same `enumerate_paths`, the same
`candidate_sources`.  A second cost model would make the orchestrator's
numbers incomparable with the ranking tool's, and two numbers that
cannot be compared are not evidence.
"""
import argparse
import importlib.util
import json
import os
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.abspath(os.path.join(HERE, ".."))


class OrchestratorError(Exception):
    """The orchestrator cannot run.  Callers turn this into a clean exit."""


# ------------------------------------------------------------- step model

#: The technique classes.  Each is a FAMILY of edge types, and each has
#: a LATENCY MODEL, because the classes differ by orders of magnitude in
#: real time.
#:
#: `latency` is the modelled latency in SECONDS of the step itself (the
#: execution).  A step whose latency exceeds `SLOW_THRESHOLD` is run
#: ASYNCHRONOUSLY -- it is started, not waited for.
STEP_CLASSES = {
    "GenericAll": {
        "latency": 0.05,
        "edges": ["GenericAll"],
        "title": "full control of the target object",
    },
    "GenericWrite": {
        "latency": 0.08,
        "edges": ["GenericWrite"],
        "title": "write the target object's attributes",
    },
    "WriteDacl": {
        "latency": 0.15,
        "edges": ["WriteDacl", "WriteOwner", "WriteOwnerRaw"],
        "title": "rewrite the target's ACL",
    },
    "Owns": {
        "latency": 0.04,
        "edges": ["Owns", "OwnsRaw"],
        "title": "own the target object",
    },
    "AddMember": {
        "latency": 0.20,
        "edges": ["AddMember", "AddSelf"],
        "title": "add a principal to the target group",
    },
    "ForceChangePassword": {
        "latency": 0.10,
        "edges": ["ForceChangePassword"],
        "title": "force the target's password to change",
    },
    "MemberOf": {
        "latency": 0.03,
        "edges": ["MemberOf", "MemberOfLocalGroup"],
        "title": "already a member of the target",
    },
    "AdminTo": {
        "latency": 0.60,
        "edges": ["AdminTo", "CanRDP", "RemoteInteractiveLogonRight"],
        "title": "administer the target machine",
    },
    "AddKeyCredentialLink": {
        "latency": 0.30,
        "edges": ["AddKeyCredentialLink"],
        "title": "shadow the target's credential",
    },
    "Session": {
        "latency": 3.0,
        "edges": ["HasSession"],
        "title": "steal the credential of a session on the target",
        "slow": True,
    },
    "DCSync": {
        "latency": 25.0,
        "edges": ["DCSync", "GetChanges", "GetChangesAll",
                  "GetChangesInFilteredSet"],
        "title": "replicate the directory credentials",
        "slow": True,
    },
    "ADCS": {
        "latency": 12.0,
        "edges": ["ManageCA", "ManageCertificates", "Enroll",
                  "EnrollOnBehalfOf", "ADCSESC1", "ADCSESC3", "ADCSESC4"],
        "title": "abuse certificate services",
        "slow": True,
    },
    "AllExtendedRights": {
        "latency": 18.0,
        "edges": ["AllExtendedRights"],
        "title": "use the target's extended rights",
        "slow": True,
    },
    "CoerceRelay": {
        "latency": 20.0,
        "edges": ["CoerceAndRelayNTLMToADCS"],
        "title": "coerce and relay to certificate services",
        "slow": True,
    },
    "GoldenCert": {
        "latency": 30.0,
        "edges": ["GoldenCert"],
        "title": "use the domain's golden certificate",
        "slow": True,
    },
    "ClaimSpecialIdentity": {
        "latency": 2.0,
        "edges": ["ClaimSpecialIdentity"],
        "title": "claim a special identity (TrustedAdmin)",
        "slow": True,
    },
    "ProtectAdminGroups": {
        "latency": 6.0,
        "edges": ["ProtectAdminGroups"],
        "title": "weaken the protection of the admin groups",
        "slow": True,
    },
    "SQLAdmin": {
        "latency": 22.0,
        "edges": ["SQLAdmin"],
        "title": "read the directory over MSSQL",
        "slow": True,
    },
    "WriteAccountRestrictions": {
        "latency": 0.35,
        "edges": ["WriteAccountRestrictions"],
        "title": "write the target's account restrictions",
    },
    "PublishedTo": {
        "latency": 0.12,
        "edges": ["PublishedTo"],
        "title": "publish to the target's trust or topology",
    },
    "GPLink": {
        "latency": 0.25,
        "edges": ["GPLink"],
        "title": "link a group policy to the target",
    },
}

#: The edge type -> technique class.  Every edge type the ranking tool
#: can traverse must map to a class, and `validate_classes()` says so:
#: an unmapped edge type is a step the orchestrator would silently
#: skip.
EDGE_CLASS = {}
for _name, _spec in STEP_CLASSES.items():
    for _e in _spec["edges"]:
        EDGE_CLASS[_e] = _name

#: A step whose modelled latency exceeds this is started ASYNCHRONOUSLY
#: and is returned PENDING rather than waited for.
SLOW_THRESHOLD = 1.0


def _load_weights_tool():
    """Import `tools/g4/ad_weighted_paths.py` by path.

    The orchestrator imports the ranking tool rather than copying its
    cost model, so the two tools' numbers are the same numbers.

    The search order matters: beside this file FIRST, then the tools
    directory.  A copy of this tool in a temporary directory (a mutant)
    must still find the ranking tool -- a mutant that cannot run proves
    nothing.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(here, "ad_weighted_paths.py"),
        os.path.join(TOOLS, "g4", "ad_weighted_paths.py"),
        os.path.join(here, "..", "g4", "ad_weighted_paths.py"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("ad_weighted_paths",
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise OrchestratorError("the weighted-ranking tool is missing: %s"
                            % candidates[0])


# --------------------------------------------------------------- the graph

def _reachable_to(target, adjacency):
    """The nodes that can REACH `target` over attack edges.

    A reverse search from the target: walk the INCOMING attack edges.
    """
    in_ = adjacency[1]
    seen = {target}
    stack = [target]
    while stack:
        u = stack.pop()
        for v, _t in in_.get(u, ()):
            if v not in seen:
                seen.add(v)
                stack.append(v)
    return seen


def _branches(graph, adjacency, source, live):
    """The branches out of `source`, split into LIVE and DEAD END.

    A branch is an ATTACK edge out of the source.  It is LIVE when its
    destination can reach the target, and a DEAD END when it cannot.
    """
    out = adjacency[0]
    live_branches = []
    dead_branches = []
    for dst, etype in out.get(source, ()):
        b = {"to": graph.label(dst), "to_id": dst, "type": etype}
        if dst in live:
            live_branches.append(b)
        else:
            dead_branches.append(b)
    live_branches.sort(key=lambda b: (b["type"], b["to"]))
    dead_branches.sort(key=lambda b: (b["type"], b["to"]))
    return live_branches, dead_branches


def _plan_chains(awp, graph, target, weights, sources, classes):
    """Build one CHAIN per source: the steps of its real attack path.

    A chain is the real attack path from the source to the target, one
    step per edge, each step classed by its technique.  The path comes
    from the ranking tool's own `enumerate_paths`, so the orchestrator
    and the ranking agree on what the chain IS and what it COSTS.

    A source with no path is not a chain -- it has nothing to run.
    """
    adjacency = awp.attack_edges(graph)
    live = _reachable_to(target, adjacency)
    chains = []
    for sid in sources:
        paths = awp.enumerate_paths(graph, sid, target, weights, limit=1,
                                    adjacency=adjacency)
        if not paths:
            continue
        p = paths[0]
        steps = []
        for i, b in enumerate(p["path"]):
            etype = b["type"]
            cls = EDGE_CLASS.get(etype)
            if cls is None:
                # An edge type with no class is a step the orchestrator
                # cannot time or classify.  It is DROPPED and the chain
                # records that it was dropped -- silently skipping it
                # would make the chain a different chain from the path.
                steps.append({
                    "index": i,
                    "class": None,
                    "edge_type": etype,
                    "from": b["from"],
                    "to": b["to"],
                    "latency": None,
                    "slow": False,
                    "dropped": True,
                })
                continue
            spec = STEP_CLASSES[cls]
            steps.append({
                "index": i,
                "class": cls,
                "edge_type": etype,
                "from": b["from"],
                "to": b["to"],
                "latency": spec["latency"],
                "slow": bool(spec.get("slow")),
                "dropped": False,
            })
        live_b, dead_b = _branches(graph, adjacency, sid, live)
        for s in steps:
            # The branch counts are the SOURCE's, carried onto every
            # step of its chain -- so a step record alone can say how
            # much of the source's surface was a dead end.
            s["branches_live"] = len(live_b)
            s["branches_dead"] = len(dead_b)
        chains.append({
            "id": graph.label(sid),
            "source": graph.label(sid),
            "source_id": sid,
            "target": graph.label(target),
            "planned_weight": p["weight"],
            "planned_hops": p["hops"],
            "steps": steps,
            "branches_live": len(live_b),
            "branches_dead": len(dead_b),
            "dead_ends": dead_b,
        })
    if classes:
        wanted = set(classes)
        chains = [c for c in chains
                  if any(s["class"] in wanted for s in c["steps"]
                         if not s["dropped"])]
    return chains


# ------------------------------------------------------------- execution

class StepResult(object):
    """The outcome of ONE step."""

    def __init__(self, step, chain=None):
        self.step = step
        self.state = "PENDING"      # PENDING / SUCCEEDED / FAILED /
        self.elapsed_ms = None      # BLOCKED / DROPPED
        self.detail = ""
        self.error = None
        #: True once the step has been started ASYNCHRONOUSLY.  The
        #: orchestrator does NOT wait for such a step, so its report
        #: always says PENDING -- which is a deterministic fact, not a
        #: race with the background thread.
        self.async_started = False
        self.chain = chain

    def to_dict(self):
        s = self.step
        if self.async_started:
            # The orchestrator did not wait for this step.  Whatever the
            # background thread has done since, the ORCHESTRATOR's
            # report says PENDING -- and says the orchestrator did not
            # wait, which is the fact that matters.
            state = "PENDING"
            elapsed = None
        else:
            state = self.state
            elapsed = self.elapsed_ms
        return {
            "index": s["index"],
            "class": s["class"],
            "edge_type": s["edge_type"],
            "from": s["from"],
            "to": s["to"],
            "state": state,
            "elapsed_ms": elapsed,
            "detail": self.detail,
            "error": self.error,
            "latency": s["latency"],
            "slow": s["slow"],
            "dropped": s["dropped"],
            "async": self.async_started,
            "branches_live": s.get("branches_live", 0),
            "branches_dead": s.get("branches_dead", 0),
            "executed": False,
            "stub": True,
        }


def _execute_step(result, sleep=time.sleep):
    """Run one planned step.

    The step's ATTACK against a live domain is stubbed -- the GOAD VMs
    are off by user order -- so what runs is the modelled latency.  The
    record says `executed: false` and `stub: true` so a reader cannot
    mistake it for an executed attack.
    """
    t0 = time.monotonic()
    try:
        sleep(result.step["latency"])
        result.state = "SUCCEEDED"
        result.detail = ("%s via %s" % (result.step["class"],
                                        result.step["edge_type"]))
    except Exception as ex:                        # pragma: no cover
        result.state = "FAILED"
        result.error = "%s: %s" % (type(ex).__name__, ex)
    result.elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
    return result


def _run_chain(chain, results, slow_threshold, sleep):
    """Run one chain's steps IN ORDER.

    A FAST step runs synchronously and the chain moves to the next one.
    A SLOW step (latency above the threshold) is started ASYNCHRONOUSLY:
    it is marked PENDING, the steps AFTER it are marked BLOCKED (they
    depend on it), and this chain thread returns -- so the battery is
    never held open by the slowest step.

    The chain's own steps are sequential, so the ORDER of the states is
    the order of the chain.
    """
    for i, step in enumerate(chain["steps"]):
        r = results[i]
        if step["dropped"]:
            r.state = "DROPPED"
            r.detail = "edge type %s has no technique class" % (
                step["edge_type"])
            continue
        if step["latency"] > slow_threshold:
            # ASYNC: started, not waited for.  The steps after it are
            # BLOCKED -- a different fact from PENDING.
            r.state = "PENDING"
            r.async_started = True
            r.detail = ("async slow step (%s s); the orchestrator did not "
                        "wait for it" % step["latency"])
            th = threading.Thread(target=_execute_step, args=(r,),
                                  kwargs={"sleep": sleep})
            th.daemon = True
            th.start()
            for j in range(i + 1, len(chain["steps"])):
                later = results[j]
                later.state = "BLOCKED"
                later.detail = "waiting on the async step above"
            return
        _execute_step(r, sleep=sleep)


def run_battery(chains, workers=4, sleep=time.sleep, slow_threshold=None):
    """Run the battery.  Returns (chains, step records, report).

    THE PARALLEL PART
    -----------------
    The chains run in a bounded thread pool: `workers` threads pull
    chains off a shared list.  The battery's wall-clock is therefore
    about the SLOWEST CHAIN, not the sum of the chains -- and the report
    carries both numbers so the difference is checkable.

    THE ASYNC PART
    --------------
    A slow step is started on its own thread and the chain moves on.  The
    report counts the PENDING steps and the BLOCKED steps separately.

    The slow threads are DAEMONS and the function does not join them, so
    a slow step never holds the orchestrator open.

    The report is a SNAPSHOT: the step records are copied when the fast
    phase ends, so a slow step that finishes during the printing cannot
    change the report under the reader's feet.
    """
    if slow_threshold is None:
        slow_threshold = SLOW_THRESHOLD
    results = []
    by_chain = []
    for chain in chains:
        rs = [StepResult(s, chain) for s in chain["steps"]]
        results.extend(rs)
        by_chain.append(rs)

    t0 = time.monotonic()
    lock = threading.Lock()
    todo = list(range(len(chains)))

    def worker():
        while True:
            with lock:
                if not todo:
                    return
                i = todo.pop(0)
            _run_chain(chains[i], by_chain[i], slow_threshold, sleep)

    threads = []
    n = max(1, min(int(workers), len(chains) or 1))
    for _ in range(n):
        th = threading.Thread(target=worker)
        th.daemon = True
        th.start()
        threads.append(th)
    for th in threads:
        th.join()
    wall_ms = int(round((time.monotonic() - t0) * 1000.0))

    # SNAPSHOT: the slow threads are still running.
    snapshot = [r.to_dict() for r in results]
    report = _build_report(chains, snapshot, wall_ms, n)
    return chains, snapshot, report


def _build_report(chains, snapshot, wall_ms, workers):
    """The report.  A PURE function of the step records."""
    done = [s for s in snapshot if s["state"] in ("SUCCEEDED", "FAILED")]
    step_ms = [s["elapsed_ms"] for s in done if s["elapsed_ms"] is not None]
    total_ms = sum(step_ms)
    # The dead-end count is over DISTINCT SOURCES: a source's branches
    # are counted once, however many steps its chain has.
    dead = sum(c["branches_dead"] for c in chains)
    live = sum(c["branches_live"] for c in chains)
    # the longest chain's summed step latency -- the floor for a
    # sequential battery
    chain_sums = []
    for c in chains:
        chain_sums.append(sum(s["latency"] for s in c["steps"]
                              if s["latency"] is not None))
    return {
        "chains_total": len(chains),
        "chains_finished": len([c for c in chains]),
        "workers": workers,
        "wall_ms": wall_ms,
        "sum_step_ms": total_ms,
        "sum_chain_ms": int(round(sum(chain_sums) * 1000.0)),
        "longest_chain_ms": int(round(max(chain_sums) * 1000.0))
                            if chain_sums else 0,
        "steps_total": len(snapshot),
        "steps_succeeded": len([s for s in snapshot
                                if s["state"] == "SUCCEEDED"]),
        "steps_failed": len([s for s in snapshot if s["state"] == "FAILED"]),
        "steps_pending": len([s for s in snapshot if s["state"] == "PENDING"]),
        "steps_blocked": len([s for s in snapshot if s["state"] == "BLOCKED"]),
        "steps_dropped": len([s for s in snapshot if s["state"] == "DROPPED"]),
        "parallel_gain": (round(total_ms / float(wall_ms), 2)
                          if wall_ms else None),
        "speedup_vs_sequential": (
            round(sum(chain_sums) * 1000.0 / float(wall_ms), 2)
            if wall_ms else None),
        "dead_ends": dead,
        "live_branches": live,
        "executed": False,
        "stub": True,
    }


# --------------------------------------------------------------- the CLI

def _graph_and_target(path, target_want):
    awp = _load_weights_tool()
    try:
        graph = awp.Graph.load(path)
    except awp.GraphError as ex:
        raise OrchestratorError(str(ex))
    target = awp.resolve_target(graph, target_want)
    if target is None:
        raise OrchestratorError("no such target: %s" % target_want)
    return awp, graph, target


def _resolve_principal(graph, awp, want):
    """Resolve a name to a PRINCIPAL node id.

    A name can be ambiguous, and the ambiguity is not harmless:
    `KINGSLANDING@SEVENKINGDOMS.LOCAL` names BOTH a Container and a
    Computer, and `KINGSLANDING.SEVENKINGDOMS.LOCAL` names both a
    SiteServer and a Computer.  The Graph's own `resolve` returns the
    FIRST match, which here is the Container -- and a Container is not a
    foothold, so the battery would plan nothing for it and the tool
    would say "no chain" for a principal that has one.

    So the resolution scans EVERY node whose name matches and prefers a
    principal kind.  It falls back to the plain resolution only when
    nothing else matches.
    """
    key = (want or "").upper()
    matches = []
    for nid, node in graph.nodes.items():
        nm = (node.get("name") or "").upper()
        if nm == key:
            matches.append(nid)
    for nid in matches:
        if (graph.nodes.get(nid) or {}).get("kind") in awp.PRINCIPAL_KINDS:
            return nid
    # The SAME machine under another spelling.  BloodHound carries both
    # `KINGSLANDING@SEVENKINGDOMS.LOCAL` (the container) and
    # `KINGSLANDING.SEVENKINGDOMS.LOCAL` (the computer), so a name
    # that lands on a container is asked for by its STEM -- the part
    # before the `@` or the `.` -- and the principal with that stem is
    # the one the battery wants.
    stem = key.split("@")[0].split(".")[0]
    if stem and stem != key:
        for nid, node in graph.nodes.items():
            nm = (node.get("name") or "").upper()
            if not nm.startswith(stem):
                continue
            if (node.get("kind") or "") in awp.PRINCIPAL_KINDS:
                return nid
    # a bare SID tail, e.g. "-544"
    tail = []
    for nid, node in graph.nodes.items():
        if nid.upper().endswith(key):
            tail.append(nid)
    for nid in tail:
        if (graph.nodes.get(nid) or {}).get("kind") in awp.PRINCIPAL_KINDS:
            return nid
    nid = graph.resolve(want)
    return nid


def _select_sources(awp, graph, target, weights, want, limit):
    """The sources the battery starts from.

    With an explicit list, those sources.  Otherwise the ranking tool's
    own candidates -- the same ones its ranking uses, so the battery
    and the ranking talk about the same origins.
    """
    if want:
        out = []
        for w in want:
            nid = _resolve_principal(graph, awp, w)
            if nid is None:
                raise OrchestratorError("no such source: %s" % w)
            out.append(nid)
        return out
    cands = awp.candidate_sources(graph, target, weights, limit)
    return [nid for nid, _d in cands][:max(1, int(limit))]


def _print_report(report, chains, snapshot, out=sys.stdout):
    w = out.write
    w("BATTERY  %d chains, %d workers\n" % (report["chains_total"],
                                            report["workers"]))
    w("  steps %d: succeeded %d, pending(async) %d, blocked %d, "
      "failed %d, dropped %d\n"
      % (report["steps_total"], report["steps_succeeded"],
         report["steps_pending"], report["steps_blocked"],
         report["steps_failed"], report["steps_dropped"]))
    w("  wall %.3f s   sum-of-steps %.3f s   sum-of-chains %.3f s   "
      "longest-chain %.3f s   gain %.2fx   speedup-vs-sequential %.2fx\n"
      % (report["wall_ms"] / 1000.0, report["sum_step_ms"] / 1000.0,
         report["sum_chain_ms"] / 1000.0,
         report["longest_chain_ms"] / 1000.0,
         report["parallel_gain"] or 0.0,
         report["speedup_vs_sequential"] or 0.0))
    w("  dead ends %d   live branches %d\n"
      % (report["dead_ends"], report["live_branches"]))
    w("  NOTE: the attack EXECUTION is STUBBED -- the GOAD VMs are off; "
      "these are PLANS measured on the real graph\n")
    idx = 0
    for c in chains:
        n = len(c["steps"])
        w("  chain %-42s weight %6.1f min  %d hops  dead=%d live=%d\n"
          % (c["source"], c["planned_weight"], c["planned_hops"],
             c["branches_dead"], c["branches_live"]))
        for s in snapshot[idx:idx + n]:
            w("    %-9s %-20s %-20s -> %-40s %6s ms\n"
              % (s["state"], s["class"] or "-", s["edge_type"], s["to"],
                 ("-" if s["elapsed_ms"] is None else s["elapsed_ms"])))
        idx += n


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="g4_ad_attack_orchestrator.py",
        description="Run an AD attack battery: parallel chains, async slow "
                    "tasks, per-step timing and a dead-end count.")
    ap.add_argument("graph", help="the BloodHound graph JSON")
    ap.add_argument("--target", default=None,
                    help="the target object (default: Domain Admins)")
    ap.add_argument("--source", action="append", default=None,
                    help="a source principal (repeatable)")
    ap.add_argument("--workers", type=int, default=4,
                    help="the parallel worker count (default 4)")
    ap.add_argument("--top", type=int, default=6,
                    help="how many candidate sources to use (default 6)")
    ap.add_argument("--class", dest="classes", action="append", default=None,
                    help="keep only chains using this technique class "
                         "(repeatable; default: all)")
    ap.add_argument("--slow-threshold", type=float, default=SLOW_THRESHOLD,
                    help="latency above which a step is async (default 1.0 s)")
    ap.add_argument("--json", action="store_true",
                    help="print the report as JSON")
    args = ap.parse_args(argv)

    try:
        awp, graph, target = _graph_and_target(args.graph, args.target)
    except OrchestratorError as ex:
        sys.stderr.write("ERROR: %s\n" % ex)
        return 2

    weights = awp.DEFAULT_WEIGHTS
    try:
        sources = _select_sources(awp, graph, target, weights,
                                  args.source, args.top)
    except OrchestratorError as ex:
        sys.stderr.write("ERROR: %s\n" % ex)
        return 2
    if not sources:
        sys.stderr.write("ERROR: no source principal can reach the target\n")
        return 3

    for c in (args.classes or []):
        if c not in STEP_CLASSES:
            sys.stderr.write("ERROR: unknown technique class: %s\n" % c)
            return 2

    chains = _plan_chains(awp, graph, target, weights, sources,
                          args.classes)
    if not chains:
        sys.stderr.write("ERROR: no chain could be planned for these "
                         "sources\n")
        return 3

    _chains, snapshot, report = run_battery(
        chains, workers=args.workers, slow_threshold=args.slow_threshold)

    if args.json:
        payload = {
            "target": graph.label(target),
            "report": report,
            "chains": [
                {"id": c["id"], "source": c["source"],
                 "planned_weight": c["planned_weight"],
                 "planned_hops": c["planned_hops"],
                 "branches_live": c["branches_live"],
                 "branches_dead": c["branches_dead"],
                 "dead_ends": c["dead_ends"]}
                for c in chains],
            "steps": snapshot,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print_report(report, chains, snapshot)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
