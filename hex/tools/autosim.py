#!/usr/bin/env python3
"""HEX -- AUTOSIM: safe adversary simulation scenarios.

Fusion slice 18 (2026-12-16): AutoSim/BAS mechanism -- run adversary
techniques as safe simulations against controls and score detection,
without real exploitation.  Original Hex implementation.  A scenario
only plans when every step is simulation-safe (no destructive argv,
target in scope); detection verdict requires evidence per step and a
judge different from the operator; undetected steps stay in the
denominator.
"""
import hashlib
import json
import sys


def _hash(obj):
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class AutoSim:
    def __init__(self, scope):
        self.scope = set(scope)
        self.scenarios = {}

    def add_scenario(self, sid, technique, steps, source):
        for step in steps:
            if step.get("destructive"):
                raise ValueError("simulation step must not be destructive")
            if step["target"] not in self.scope:
                raise ValueError("step target outside scope")
        body = {"id": sid, "technique": technique, "steps": steps,
                "source": source}
        body["hash"] = _hash(body)
        self.scenarios[sid] = body
        return dict(body)

    def judge(self, sid, operator, judge, results):
        if not operator or not judge or operator == judge:
            return {"verdict": "owed", "reason": "judge must differ"}
        scenario = self.scenarios[sid]
        detected = 0
        for step in scenario["steps"]:
            result = results.get(step["id"], {})
            evidence = result.get("evidence_content")
            if result.get("detected") and evidence and \
                    hashlib.sha256(evidence.encode()).hexdigest() == \
                    result.get("evidence_hash"):
                detected += 1
        total = len(scenario["steps"])
        return {"verdict": "detected" if detected == total else "partial",
                "detected": detected, "total": total,
                "ratio": detected / total if total else 0}


def main(argv):
    if len(argv) < 2:
        print("usage: autosim.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    sim = AutoSim(case["scope"])
    sim.add_scenario(case["id"], case["technique"], case["steps"],
                     case["source"])
    print(json.dumps(sim.judge(case["id"], case["operator"],
                               case["judge"], case["results"]),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
