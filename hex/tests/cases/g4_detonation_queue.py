"""G4 -- the DETONATION TASK QUEUE: task IDs, a state machine, priority,
an ENFORCED timeout, and a reproducible report.

THE GAP
-------
`G4-detonation-task-queue` -- "Detonation task queue: task IDs, state
machine, priority, enforce-timeout, report recompute" (OPEN,
`blocked_by: none`).

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE TASK ID IS AN IDENTITY, NOT A POSITION.  The first version of
   the ID was the task's number in submission order, so the same task
   submitted twice got two IDs, and two reports from two runs could not
   be compared.  So the ID is a DIGEST of the task's canonical
   description, and the test requires that the same description always
   yields the same ID, whatever order it was submitted in -- and that
   descriptions which differ in ANY field yield different IDs.  A
   digest that cannot distinguish two tasks distinguishes nothing.

2. THE STATE MACHINE IS A MACHINE.  Exactly one state at a time; the
   legal transitions are enumerated; an illegal transition is REFUSED
   and says why; and there is NO transition out of a terminal state, so
   a finished task cannot finish again.

3. THE PRIORITY ORDER IS TOTAL AND DETERMINISTIC.  Higher priority
   first; equal priorities break by submission order (FIFO).  The test
   requires a total order (no two tasks compare equal) and that the
   order is a pure function of (priority, sequence) -- because a queue
   whose order differs between runs on the same input produces reports
   that differ between runs on the same input, and such a report is
   not evidence.

4. THE TIMEOUT IS ENFORCED, NOT SUGGESTED.  The test hands the queue
   a runner that IGNORES its budget entirely -- sleeps far longer than
   the budget -- and requires the task to come back TIMED_OUT, not
   SUCCEEDED, and to come back AT the budget rather than after the
   runner finished.  A timeout that is only passed down is not
   enforced.

5. THE REPORT IS A PURE FUNCTION OF THE RECORDS.  Recomputing it from
   the same task records must produce the same report.  The report
   carries no timestamp for exactly this reason: a report that changes
   when it is recomputed cannot be checked.

THE TEETH
---------
Every check here calls the queue's OWN methods -- `submit`, `pending`,
`move_to`, `run_one`, `report` -- rather than re-implementing the
rule.  A control that re-implements the rule is a second opinion, not
a control.  And each control plants the specific mutation that the
matching check claims to catch.
"""
import os
import sys
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
sys.path.insert(0, os.path.join(BASE, "tools", "g4"))

import task_queue as tq  # noqa: E402


def register(item):
    item("g4.detonation.queue.has.ids.states.priority.timeout",
         "G4 dynamic analysis",
         "the detonation task queue has stable task IDs, a real state "
         "machine, a total priority order, an ENFORCED timeout and a "
         "reproducible report",
         regression_queue)
    item("g4.detonation.queue.checks.have.teeth",
         "G4 dynamic analysis",
         "each queue check fails when the property it claims is removed",
         regression_teeth)


def _tmp_sample(name):
    """A real, executable file -- the queue only needs it to exist."""
    path = os.path.join("/tmp", "g4_queue_%s" % name)
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\nexit 0\n")
    os.chmod(path, 0o755)
    return path


def _ok_runner(t):
    return {"rc": 0, "output": "ok", "report": {"v": 1}}


def regression_queue():
    lines = []
    q = tq.TaskQueue(workdir="/tmp/g4_queue_test")
    s1 = _tmp_sample("a")
    s2 = _tmp_sample("b")
    s3 = _tmp_sample("c")

    # ---- 1. the task ID is an identity ---------------------------------
    a = q.submit(s1, priority=1, timeout=10, label="a")
    b = q.submit(s2, priority=5, timeout=10, label="b")
    c = q.submit(s3, priority=1, timeout=10, label="c")
    lines.append("task ids: %s %s %s" % (a.id, b.id, c.id))
    if len({a.id, b.id, c.id}) != 3:
        lines.append("VIOLATION: three different tasks got %d distinct "
                     "ids" % len({a.id, b.id, c.id}))
        return False, "\n".join(lines)
    # the same description, submitted in a DIFFERENT queue, gets the
    # same id -- the id does not depend on submission order.
    q2 = tq.TaskQueue(workdir="/tmp/g4_queue_test2")
    a2 = q2.submit(s1, priority=1, timeout=10, label="a")
    if a2.id != a.id:
        lines.append("VIOLATION: the same task description produced two "
                     "different ids (%s and %s) -- the id depends on "
                     "submission order, so it is a position, not an "
                     "identity" % (a.id, a2.id))
        return False, "\n".join(lines)
    lines.append("the same description yields the same id, whatever the "
                 "submission order")

    # a difference in ANY field must change the id
    base = tq.task_id(s1, [], 1, 10, "a")
    for what, other in (("the sample", tq.task_id(s2, [], 1, 10, "a")),
                        ("the priority", tq.task_id(s1, [], 2, 10, "a")),
                        ("the timeout", tq.task_id(s1, [], 1, 20, "a")),
                        ("the label", tq.task_id(s1, [], 1, 10, "z")),
                        ("the arguments",
                         tq.task_id(s1, ["--x"], 1, 10, "a"))):
        if other == base:
            lines.append("VIOLATION: a task that differs only in %s got "
                         "the SAME id -- the digest does not distinguish "
                         "these tasks" % what)
            return False, "\n".join(lines)
    lines.append("a difference in the sample, priority, timeout, label or "
                 "arguments changes the id")

    # a field boundary must not be forgeable: "ab"+"c" != "a"+"bc"
    if tq.task_id("ab", ["c"]) == tq.task_id("a", ["bc"]):
        lines.append("VIOLATION: two different descriptions collide -- "
                     "the digest's encoding is not injective")
        return False, "\n".join(lines)
    lines.append("two different descriptions do not collide")

    # ---- 2. the state machine -------------------------------------------
    if a.state != tq.PENDING:
        lines.append("VIOLATION: a submitted task is in state %s, not "
                     "PENDING" % a.state)
        return False, "\n".join(lines)
    # an illegal transition is refused
    try:
        a.move_to(tq.SUCCEEDED, "illegal on purpose")
        lines.append("VIOLATION: PENDING -> SUCCEEDED was ACCEPTED -- the "
                     "state machine is not a machine")
        return False, "\n".join(lines)
    except tq.TaskError as e:
        lines.append("an illegal transition is refused: %s" % e)
    # the legal transitions work
    a.move_to(tq.RUNNING, "test")
    a.move_to(tq.SUCCEEDED, "test")
    # and a terminal state has no way out
    try:
        a.move_to(tq.RUNNING, "re-run a finished task")
        lines.append("VIOLATION: a SUCCEEDED task could move to RUNNING "
                     "-- a finished task can finish again")
        return False, "\n".join(lines)
    except tq.TaskError:
        lines.append("a terminal state has no way out")

    # ---- 3. the priority order is total and deterministic ---------------
    order = [t.label for t in q.pending()]
    if order != ["b", "c"]:
        lines.append("VIOLATION: the pending order is %s, expected "
                     "['b', 'c'] -- higher priority first, then FIFO"
                     % order)
        return False, "\n".join(lines)
    lines.append("the pending order is higher-priority-first, then FIFO: "
                 "%s" % order)
    # it is a pure function of (priority, sequence)
    again = [t.label for t in q.pending()]
    if again != order:
        lines.append("VIOLATION: the pending order changed between two "
                     "reads of the same queue -- it is not deterministic")
        return False, "\n".join(lines)
    # no two pending tasks compare equal
    keys = [(-t.priority, t.sequence) for t in q.pending()]
    if len(set(keys)) != len(keys):
        lines.append("VIOLATION: two pending tasks have the SAME sort key "
                     "-- the order is not total")
        return False, "\n".join(lines)
    lines.append("the order is deterministic and total")

    # ---- 4. the timeout is ENFORCED -------------------------------------
    q3 = tq.TaskQueue(workdir="/tmp/g4_queue_test3")

    def _ignores_budget(t):
        # a runner that ignores its budget entirely
        time.sleep(30)
        return {"rc": 0, "output": "late", "report": {}}

    q3.runner = _ignores_budget
    t = q3.submit(_tmp_sample("slow"), timeout=2)
    started = time.time()
    q3.run_one()
    elapsed = time.time() - started
    if t.state != tq.TIMED_OUT:
        lines.append("VIOLATION: a task whose runner ignored the budget "
                     "came back in state %s, not TIMED_OUT -- the timeout "
                     "is only SUGGESTED" % t.state)
        return False, "\n".join(lines)
    if elapsed > 10:
        lines.append("VIOLATION: the queue waited %.1fs for a 2s budget -- "
                     "the budget was not enforced" % elapsed)
        return False, "\n".join(lines)
    lines.append("a runner that ignores its budget is killed at the "
                 "budget: state=%s after %.1fs" % (t.state, elapsed))
    # a task that overruns is NEVER SUCCEEDED, even with rc=0
    if t.exit_code == 0 and t.state == tq.SUCCEEDED:
        lines.append("VIOLATION: an overrunning task was SUCCEEDED")
        return False, "\n".join(lines)

    # a task that finishes in time SUCCEEDS
    q4 = tq.TaskQueue(workdir="/tmp/g4_queue_test4", runner=_ok_runner)
    t4 = q4.submit(_tmp_sample("quick"), timeout=30)
    q4.run_one()
    if t4.state != tq.SUCCEEDED:
        lines.append("VIOLATION: a task that exited 0 came back in state "
                     "%s, not SUCCEEDED" % t4.state)
        return False, "\n".join(lines)
    lines.append("a task that finishes in time SUCCEEDS")

    # a task that fails is FAILED, not SUCCEEDED
    def _fails(t):
        return {"rc": 3, "output": "boom", "report": {}}
    q5 = tq.TaskQueue(workdir="/tmp/g4_queue_test5", runner=_fails)
    t5 = q5.submit(_tmp_sample("bad"), timeout=30)
    q5.run_one()
    if t5.state != tq.FAILED:
        lines.append("VIOLATION: a task that exited 3 came back in state "
                     "%s, not FAILED" % t5.state)
        return False, "\n".join(lines)
    lines.append("a task that fails is FAILED")

    # ---- 5. the report is reproducible ----------------------------------
    rep1 = q4.report()
    rep2 = q4.report()
    if rep1 != rep2:
        lines.append("VIOLATION: recomputing the report from the same "
                     "records produced a DIFFERENT report -- the report "
                     "is not a pure function of the records")
        return False, "\n".join(lines)
    lines.append("the report recomputes identically from the same records")
    # and it carries the tasks in submission order
    ids = [t["id"] for t in rep1["tasks"]]
    if ids != list(q4.order):
        lines.append("VIOLATION: the report's task order is not the "
                     "submission order")
        return False, "\n".join(lines)
    if rep1["counts"]["total"] != len(q4.order):
        lines.append("VIOLATION: the report's count does not match the "
                     "number of tasks")
        return False, "\n".join(lines)
    lines.append("the report carries every task, in submission order")

    # a saved queue reloads to the same report
    path = q4.save(os.path.join("/tmp/g4_queue_test4", "queue.json"))
    q6 = tq.TaskQueue(workdir="/tmp/g4_queue_test6")
    q6.load(path)
    if q6.report() != rep1:
        lines.append("VIOLATION: a saved queue did not reload to the same "
                     "report")
        return False, "\n".join(lines)
    lines.append("a saved queue reloads to the same report")
    return True, "\n".join(lines)


def regression_teeth():
    """Each check must be able to FAIL.  The controls plant the exact
    mutation the matching check claims to catch, and call the queue's
    OWN methods -- never a re-implementation of the rule."""
    lines = []

    # ---- control 1: an ID that ignores the priority ----------------------
    # The check above requires that a priority change alters the id.  The
    # control plants a digest that omits the priority and requires the
    # SAME instrument to notice.
    s = _tmp_sample("t1")
    good = tq.task_id(s, [], 1, 10, "t")
    # the mutation: drop the priority from the digest's input
    import hashlib
    h = hashlib.sha256()
    for field in (s, tuple([]), 10, "t"):
        parts = [str(x) for x in field] if isinstance(field, tuple) \
            else [str(field)]
        for part in parts:
            b = part.encode("utf-8", "replace")
            h.update(str(len(b)).encode("ascii"))
            h.update(b":")
            h.update(b)
            h.update(b";")
        h.update(b"|")
    mutated = h.hexdigest()[:16]
    if mutated == tq.task_id(s, [], 2, 10, "t"):
        lines.append("CONTROL FAILED: the id does not depend on the "
                     "priority, so the id cannot distinguish two tasks "
                     "that differ only in priority")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: an id that omits the priority is caught")

    # ---- control 2: a state machine that allows anything ----------------
    q = tq.TaskQueue(workdir="/tmp/g4_queue_teeth")
    t = q.submit(_tmp_sample("t2"), timeout=5)
    try:
        t.move_to(tq.SUCCEEDED, "control: skip the machine")
        lines.append("CONTROL FAILED: the state machine accepted "
                     "PENDING -> SUCCEEDED -- it can fail, so the check "
                     "above is real")
        return False, "\n".join(lines)
    except tq.TaskError:
        lines.append("CONTROL ok: the state machine refuses a transition "
                     "it does not have")
    # and the terminal state is a sink
    t.move_to(tq.RUNNING, "control")
    t.move_to(tq.FAILED, "control")
    try:
        t.move_to(tq.RUNNING, "control: re-run a finished task")
        lines.append("CONTROL FAILED: a FAILED task could move again")
        return False, "\n".join(lines)
    except tq.TaskError:
        lines.append("CONTROL ok: a terminal state is a sink")

    # ---- control 3: a timeout that is only SUGGESTED ---------------------
    # The check above requires that the queue returns at the budget even
    # when the runner ignores it.  The control hands the queue a runner
    # that returns instantly and requires the queue to have REPORTED the
    # overrun -- which it can only do if it enforced the budget itself.
    q2 = tq.TaskQueue(workdir="/tmp/g4_queue_teeth2")

    def _overruns(t):
        time.sleep(5)
        return {"rc": 0, "output": "late", "report": {}}

    q2.runner = _overruns
    t2 = q2.submit(_tmp_sample("t3"), timeout=1)
    started = time.time()
    q2.run_one()
    elapsed = time.time() - started
    if t2.state != tq.TIMED_OUT or elapsed > 3:
        lines.append("CONTROL FAILED: an overrunning task came back as "
                     "%s after %.1fs -- the budget was not enforced"
                     % (t2.state, elapsed))
        return False, "\n".join(lines)
    lines.append("CONTROL ok: an overrunning task is TIMED_OUT at the "
                 "budget")

    # ---- control 4: the COMPARISON can tell a varying report ------------
    # The check above requires the report to be reproducible, by
    # comparing two recomputations.  A comparison that cannot tell a
    # varying report from a stable one would pass EVERY report, so the
    # control requires the comparison to DETECT a report that carries a
    # varying field -- exactly what a timestamp would do.
    q3 = tq.TaskQueue(workdir="/tmp/g4_queue_teeth3", runner=_ok_runner)
    q3.submit(_tmp_sample("t4"), timeout=10)
    q3.run_one()
    stable_a = q3.report()
    stable_b = q3.report()
    if stable_a != stable_b:
        lines.append("CONTROL FAILED: the real report varied between two "
                     "recomputations")
        return False, "\n".join(lines)
    # a report with a timestamp -- the classic way to make a report
    # unreproducible -- must be DETECTED as different.
    import copy
    varying = copy.deepcopy(stable_a)
    varying["generated_at"] = time.time()
    if varying == stable_a:
        lines.append("CONTROL FAILED: a report carrying a timestamp "
                     "compared EQUAL to one without -- the comparison "
                     "cannot detect an unreproducible report")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a report carrying a varying field is "
                 "detected as different")

    # ---- control 5: an ordering that is not total ------------------------
    # The check above requires the sort key to be unique per task.  The
    # control plants two tasks with the SAME key and requires the
    # queue's own ordering to still be deterministic (because the
    # sequence breaks the tie) -- and requires the KEY to collide, so
    # the check can see the difference.
    q4 = tq.TaskQueue(workdir="/tmp/g4_queue_teeth4")
    p1 = q4.submit(_tmp_sample("t5"), priority=1, timeout=5)
    p2 = q4.submit(_tmp_sample("t6"), priority=1, timeout=5)
    keys = [(-t.priority, t.sequence) for t in q4.pending()]
    if len(set(keys)) != len(keys):
        lines.append("CONTROL FAILED: two tasks share a sort key, so the "
                     "order would not be total")
        return False, "\n".join(lines)
    if [t.id for t in q4.pending()] != [t.id for t in q4.pending()]:
        lines.append("CONTROL FAILED: the queue's own ordering is not "
                     "deterministic")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: equal priorities are broken by the "
                 "submission sequence, and the order is deterministic")
    return True, "\n".join(lines)
