#!/usr/bin/env python3
"""HEX -- WORKER POOL: bounded parallel execution behind the gate.

Fusion slice 10 (2026-12-16): ARTEX runs workers in parallel; Hex was
serial-only.  This pool runs independent steps concurrently with a
hard bound, but every step still passes the approval gate before it
executes, results are collected deterministically (sorted by step id,
never completion order), and a denied step is reported blocked, not
run.  Parallelism changes speed, never authority.
"""
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import approval_gate as ag  # noqa: E402


def run_pool(steps, allowlist, scope, max_workers=3, executor=None):
    """steps: [{id, argv, target, requester}]; executor(step)->output."""
    if max_workers < 1:
        raise ValueError("max_workers must be >= 1")
    gate = ag.ApprovalGate(allowlist, scope)
    approved, blocked = [], []
    for step in steps:
        decision = gate.decide(step.get("requester", "worker"),
                               step["argv"], step.get("target"))
        if decision["decision"] == "allow":
            approved.append(step)
        else:
            blocked.append({"step": step["id"],
                            "decision": decision["decision"],
                            "reasons": decision["reasons"]})
    run = executor or (lambda s: "ok:%s" % s["id"])
    results = {}
    if approved:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(run, s): s["id"] for s in approved}
            for fut, step_id in futures.items():
                try:
                    results[step_id] = {"status": "done",
                                        "output": fut.result()}
                except Exception as exc:  # worker failure is data
                    results[step_id] = {"status": "failed",
                                        "output": str(exc)}
    return {"results": [dict(id=k, **results[k]) for k in sorted(results)],
            "blocked": sorted(blocked, key=lambda b: b["step"]),
            "audit_verify": gate.verify_audit(),
            "max_workers": max_workers}


def main(argv):
    if len(argv) < 2:
        print("usage: worker_pool.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    print(json.dumps(run_pool(case["steps"], case.get("allowlist", []),
                              case.get("scope", []),
                              case.get("max_workers", 3)),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
