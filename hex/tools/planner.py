#!/usr/bin/env python3
"""HEX -- the PLANNER TODOLIST: serial intent dispatch across wakeups.

Absorption note (2026-12-16, fusion slice 5): mechanism learned from
ARTEX/WSARTEX planner design -- the planner wakes as a fresh session
each round but holds a per-task todolist that survives wakeups; each
round it dispatches only the next step whose preconditions (facts)
already exist, so a multi-step chain advances in order without repeats
or skipped prerequisites.  Original Hex implementation; no ARTEX code
copied.  Serial by design: one intent in flight, matching Hex's
single-main-loop posture.

THE FAULTS THIS REFUSES
-----------------------
  1. DISPATCH BEFORE PRECONDITIONS.  A step whose required facts do
     not exist yet is never dispatched, however eager the planner is.
  2. DUPLICATE DISPATCH.  A step already dispatched (in flight) or
     done is never dispatched again; wakeup amnesia cannot re-run it.
  3. PARALLEL DRIFT.  At most one step is in flight; the next dispatch
     waits for the current step to settle (done/blocked).
  4. SILENT CHAIN DEATH.  When no step can advance, the planner returns
     an explicit terminal reason naming the missing facts, instead of
     just stopping.
  5. STATE LOSS ACROSS WAKEUPS.  The todolist serializes to JSON and
     restores exactly, including in-flight and settled steps.
"""
import json
import sys

STEP_STATES = {"pending", "in_flight", "done", "blocked"}


class PlannerError(ValueError):
    pass


class Planner:
    def __init__(self, task_id):
        self.task_id = task_id
        self.steps = {}   # id -> {id, title, requires, produces, state}
        self.facts = set()
        self.order = []

    def add_step(self, step_id, title, requires=(), produces=()):
        if step_id in self.steps:
            raise PlannerError("duplicate step: %s" % step_id)
        self.steps[step_id] = {"id": step_id, "title": title,
                               "requires": list(requires),
                               "produces": list(produces),
                               "state": "pending"}
        self.order.append(step_id)
        return step_id

    def add_fact(self, fact):
        self.facts.add(fact)

    def _in_flight(self):
        return [s for s in self.steps.values() if s["state"] == "in_flight"]

    def dispatch_next(self):
        """Dispatch the first pending step whose facts all exist.

        Returns the step, or None with terminal_reason() explaining why.
        """
        if self._in_flight():
            return None
        for step_id in self.order:
            step = self.steps[step_id]
            if step["state"] != "pending":
                continue
            if all(r in self.facts for r in step["requires"]):
                step["state"] = "in_flight"
                return dict(step)
        return None

    def settle(self, step_id, outcome="done"):
        step = self.steps.get(step_id)
        if step is None or step["state"] != "in_flight":
            raise PlannerError("step not in flight: %s" % step_id)
        if outcome not in ("done", "blocked"):
            raise PlannerError("unknown outcome: %r" % (outcome,))
        step["state"] = outcome
        if outcome == "done":
            self.facts.update(step["produces"])
        return dict(step)

    def terminal_reason(self):
        pending = [self.steps[i] for i in self.order
                   if self.steps[i]["state"] == "pending"]
        if self._in_flight():
            return "waiting: step %s in flight" % self._in_flight()[0]["id"]
        if not pending:
            blocked = [i for i in self.order
                       if self.steps[i]["state"] == "blocked"]
            return ("complete" if not blocked else
                    "complete with blocked steps: %s" % ",".join(blocked))
        missing = {}
        for step in pending:
            miss = [r for r in step["requires"] if r not in self.facts]
            if miss:
                missing[step["id"]] = miss
        return "stalled: missing facts %s" % json.dumps(missing,
                                                         sort_keys=True)

    def to_json(self):
        return json.dumps({"task_id": self.task_id, "order": self.order,
                           "steps": self.steps,
                           "facts": sorted(self.facts)},
                          ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, text):
        data = json.loads(text)
        p = cls(data["task_id"])
        p.order = list(data["order"])
        p.steps = {k: dict(v) for k, v in data["steps"].items()}
        p.facts = set(data["facts"])
        return p


def main(argv):
    if len(argv) < 2:
        print("usage: planner.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    p = Planner(case["task_id"])
    for s in case.get("steps", []):
        p.add_step(s["id"], s["title"], s.get("requires", ()),
                   s.get("produces", ()))
    for fact in case.get("facts", []):
        p.add_fact(fact)
    out = []
    while True:
        step = p.dispatch_next()
        if step is None:
            break
        out.append(step["id"])
        p.settle(step["id"], "done")
    print(json.dumps({"dispatched": out, "terminal": p.terminal_reason(),
                      "facts": sorted(p.facts)},
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
