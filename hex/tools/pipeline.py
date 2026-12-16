#!/usr/bin/env python3
"""HEX -- PIPELINE: the fusion slices wired into one run.

Fusion slice 9 (2026-12-16): dual graph + planner + approval gate +
traffic recorder + trace search + coverage frontier + retester +
graph view, executed as a single case-driven run instead of eight
separate modules.  A step only executes when its precondition facts
exist AND the approval gate allows its argv; every executed step
records trace + traffic; findings must validate in the dual graph;
the run ends with a frontier report, a retest verdict per finding,
and a star-map page.  Any gate denial blocks the step (never runs
it) and is reported, not hidden.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import approval_gate as ag      # noqa: E402
import dual_graph as dg         # noqa: E402
import frontier as fr           # noqa: E402
import graph_view as gv         # noqa: E402
import planner as pl            # noqa: E402
import retester as rt           # noqa: E402
import trace_search as ts       # noqa: E402
import traffic_recorder as tr   # noqa: E402


def run_case(case):
    graph = dg.DualGraph.load(case["graph"])
    planner = pl.Planner(case.get("task_id", "task"))
    for step in case.get("steps", []):
        planner.add_step(step["id"], step["title"],
                         step.get("requires", []), step.get("produces", []))
    gate = ag.ApprovalGate(case.get("allowlist", []),
                           case.get("scope", []))
    traces = ts.TraceStore()
    traffic = tr.TrafficRecorder()
    executed, blocked = [], []
    by_id = {s["id"]: s for s in case.get("steps", [])}
    guard = 0
    while guard < 100:
        guard += 1
        step = planner.dispatch_next()
        if step is None:
            break
        spec = by_id[step["id"]]
        decision = gate.decide(spec.get("requester", "worker"),
                               spec["argv"], spec.get("target"),
                               spec.get("approval_id"),
                               round_now=guard)
        if decision["decision"] != "allow":
            planner.settle(step["id"], "blocked")
            blocked.append({"step": step["id"],
                            "decision": decision["decision"],
                            "reasons": decision["reasons"]})
            traces.record(step["id"], "gate",
                          "blocked: %s" % decision["decision"])
            continue
        planner.settle(step["id"], "done")
        executed.append(step["id"])
        traces.record(step["id"], "tool",
                      "%s -> %s" % (" ".join(spec["argv"]),
                                    spec.get("output", "")))
        flow = spec.get("flow")
        if flow:
            traffic.record(asset_key=spec.get("target"), **flow)
    frontier = fr.Frontier(graph)
    for key, state, kw in case.get("coverage", []):
        frontier.set_state(key, state, **kw)
    retests = []
    for spec in case.get("retests", []):
        finding = rt.Finding(spec["finding_id"], spec["finder_id"],
                             spec["evidence_hash"],
                             env_fingerprint=spec.get("env_fingerprint", ""),
                             trigger=spec.get("trigger", ""))
        entry = rt.retest(finding, spec["retester_id"], spec["verdict"],
                          spec.get("new_evidence_hash", ""),
                          evidence_content=spec.get("evidence_content"),
                          negative_control=spec.get("negative_control"),
                          comparable_env=spec.get("comparable_env", False),
                          trigger_still_works=spec.get(
                              "trigger_still_works"),
                          blocked_reason=spec.get("blocked_reason", ""),
                          env_fingerprint=spec.get("env_fingerprint", ""))
        entry["finding_id"] = spec["finding_id"]
        entry["disposition"] = finding.disposition
        retests.append(entry)
    return {"terminal": planner.terminal_reason(),
            "executed": executed, "blocked": blocked,
            "graph_ok": graph.report()["ok"],
            "frontier": frontier.report(),
            "traffic_verify": tr.TrafficRecorder.verify_export(
                traffic.export()),
            "traffic_flows": len(traffic.flows),
            "audit_verify": gate.verify_audit(),
            "retests": retests,
            "star_map_bytes": len(gv.render_html(graph).encode("utf-8"))}


def main(argv):
    if len(argv) < 2:
        print("usage: pipeline.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        print(json.dumps(run_case(json.load(fh)), ensure_ascii=False,
                         indent=1, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
