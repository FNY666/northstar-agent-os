#!/usr/bin/env python3
"""HEX -- REFLECTOR: post-run analysis that proposes, never executes.

Fusion slice 13 (2026-12-16): mechanism from PentAGI's reflector /
adviser roles -- after a run, a separate role reads what was blocked,
failed, or left untested and ranks next steps.  Original Hex
implementation.  The reflector has no execution path: it returns
proposals with reasons, and every proposal still has to pass planner
preconditions and the approval gate like any other step.
"""
import json
import sys


def reflect(run):
    proposals = []
    for blocked in run.get("blocked", []):
        proposals.append({
            "kind": "unblock", "step": blocked["step"],
            "reason": "gate decision %s: %s" % (
                blocked["decision"], "; ".join(blocked.get("reasons", []))),
            "action": "request approval or narrow scope, then re-dispatch",
            "priority": 3})
    frontier = run.get("frontier", {})
    for key in frontier.get("top_untested", []):
        proposals.append({
            "kind": "cover", "step": key,
            "reason": "asset untested, coverage ratio %s" % frontier.get(
                "ratio"),
            "action": "dispatch a probe step anchored to this asset",
            "priority": 2})
    for retest in run.get("retests", []):
        if retest.get("verdict") == "inconclusive":
            proposals.append({
                "kind": "retest", "step": retest.get("finding_id", ""),
                "reason": "retest inconclusive: %s" % "; ".join(
                    retest.get("reasons", [])),
                "action": "supply missing evidence and retest",
                "priority": 2})
    if not run.get("executed"):
        proposals.append({
            "kind": "diagnose", "step": "",
            "reason": "nothing executed; terminal=%s" % run.get("terminal"),
            "action": "check preconditions and allowlist before retry",
            "priority": 1})
    proposals.sort(key=lambda p: (-p["priority"], p["kind"], p["step"]))
    return {"proposals": proposals, "executes": False}


def main(argv):
    if len(argv) < 2:
        print("usage: reflector.py run.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        print(json.dumps(reflect(json.load(fh)), ensure_ascii=False,
                         indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
