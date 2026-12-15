"""HEX -- PLANNER TODOLIST teeth (fusion slice 5, 2026-12-16).

No dispatch before preconditions, no duplicate dispatch, one in
flight, explicit terminal reason, JSON round-trip across wakeups.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import planner as pl  # noqa: E402


def planner_teeth():
    p = pl.Planner("task-1")
    p.add_step("s1", "find injection point", produces=["injectable"])
    p.add_step("s2", "extract creds", requires=["injectable"],
               produces=["creds"])
    p.add_step("s3", "lateral move", requires=["creds", "host-alive"],
               produces=["shell"])
    # first dispatch is s1; while in flight nothing else dispatches
    first = p.dispatch_next()
    ok = first["id"] == "s1" and p.dispatch_next() is None
    ok = ok and "in flight" in p.terminal_reason()
    p.settle("s1", "done")
    # s2 now dispatchable (fact exists); s3 still blocked on host-alive
    second = p.dispatch_next()
    ok = ok and second["id"] == "s2"
    p.settle("s2", "done")
    # no duplicate dispatch of done steps; s3 stalls with named missing fact
    ok = ok and p.dispatch_next() is None
    reason = p.terminal_reason()
    ok = ok and "stalled" in reason and "host-alive" in reason
    # wakeup: serialize, restore, state identical, chain can finish
    p2 = pl.Planner.from_json(p.to_json())
    ok = ok and p2.steps["s1"]["state"] == "done"
    ok = ok and p2.dispatch_next() is None
    p2.add_fact("host-alive")
    third = p2.dispatch_next()
    ok = ok and third["id"] == "s3"
    p2.settle("s3", "done")
    ok = ok and p2.terminal_reason() == "complete"
    ok = ok and "shell" in p2.facts
    return ok, "terminal=%s facts=%s" % (p2.terminal_reason(),
                                         sorted(p2.facts))


def register(item):
    item("hex.planner.todolist.teeth",
         "HEX planner todolist",
         "serial dispatch only when precondition facts exist, no "
         "duplicates, one in flight, stalled chain names missing "
         "facts, todolist survives wakeup via JSON round-trip",
         planner_teeth)
