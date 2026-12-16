#!/usr/bin/env python3
"""HEX -- RUN LIMITS + CI GATE + MEMORIST (Strix/Shannon/PentAGI).

Fusion slices 29-31 (2026-12-16): mechanisms from the Plumb-peer
family (mirrors studied as text only; original implementation) --
Shannon-style run limits (steps/time/cost budget, hard stop),
Strix-style CI gate (diff-scoped findings block merge only when
validated), PentAGI-style memorist (compress run facts into durable
lessons with provenance, conflicts kept visible).
"""
import hashlib
import json
import sys
import time


class RunLimits:
    def __init__(self, max_steps=100, max_seconds=3600, max_cost=0):
        self.max_steps, self.max_seconds, self.max_cost = \
            max_steps, max_seconds, max_cost
        self.steps, self.cost = 0, 0.0
        self.started = time.monotonic()

    def step(self, cost=0.0):
        self.steps += 1
        self.cost += cost
        if self.steps > self.max_steps:
            return {"allowed": False, "reason": "step limit"}
        if time.monotonic() - self.started > self.max_seconds:
            return {"allowed": False, "reason": "time limit"}
        if self.max_cost and self.cost > self.max_cost:
            return {"allowed": False, "reason": "cost limit"}
        return {"allowed": True, "steps": self.steps, "cost": self.cost}


def ci_gate(changed_files, findings):
    """Block only on validated findings touching changed files."""
    changed = set(changed_files)
    blocking = [f for f in findings
                if f.get("validated") and f.get("file") in changed]
    return {"pass": not blocking, "blocking": blocking,
            "scoped_out": len(findings) - len(blocking)}


class Memorist:
    def __init__(self):
        self.lessons = {}

    def learn(self, key, lesson, source):
        entry = {"lesson": lesson, "source": source,
                 "hash": hashlib.sha256(
                     (key + lesson).encode()).hexdigest()}
        existing = self.lessons.get(key)
        if existing and existing["lesson"] != lesson:
            entry["conflict_with"] = existing["hash"]
        self.lessons[key] = entry
        return dict(entry)

    def recall(self, key):
        return self.lessons.get(key)


def main(argv):
    print(json.dumps({"mode": "library"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
