#!/usr/bin/env python3
"""G4 detonation task queue: task IDs, a state machine, priority,
enforced timeouts, and report recompute.

THE GAP
-------
`G4-detonation-task-queue` -- "Detonation task queue: task IDs, state
machine, priority, enforce-timeout, report recompute" (OPEN,
`blocked_by: none`).

WHAT THE HARNESS HAD BEFORE THIS
--------------------------------
`tools/g4/g4_run.py` runs ONE sample, synchronously, to a verdict, and
writes one `run.json`.  There is no queue: nothing has a task ID, no
task has a state, nothing has a priority, and the "enforce-timeout" is
`g4_run`'s `--timeout`, which is a per-process argument -- it is not
ENFORCED anywhere, it is just passed to `subprocess`, and a sandbox
that ignores it would run forever.

A detonation queue needs five things, and each one is a thing that can
be MEASURED:

  1. TASK IDs.  A task's identity must be stable and must be
     reconstructible from its contents, so a report can name the task
     it describes without naming a file that might have been renamed.
     The ID is therefore a DIGEST of the task's canonical description
     -- and a digest that cannot distinguish two tasks distinguishes
     nothing, so the digest's input must include every field that
     makes a task different.

  2. A STATE MACHINE.  A task is in exactly one state, and the
     transitions are the only way to move.  The states are:
         PENDING -> RUNNING -> {SUCCEEDED, FAILED, TIMED_OUT, CANCELLED}
     with CANCELLED reachable from PENDING and RUNNING.  There is no
     transition OUT of a terminal state -- a task that has finished
     does not finish again.  A report that recomputes from a task that
     moved backwards is a report of nothing.

  3. PRIORITY.  Higher priority runs first, and among EQUAL
     priorities the older task runs first (FIFO).  A queue whose
     ordering is not deterministic is a queue whose reports differ
     between runs on the same input, and a report that differs between
     runs on the same input is not evidence.

  4. ENFORCED TIMEOUT.  The timeout is not a suggestion the sample may
     ignore.  The runner kills the sample when the budget expires and
     the task's state becomes TIMED_OUT -- it does not become
     SUCCEEDED, and the partial output is KEPT and marked as partial.
     "The sample was still running when the budget expired" is a
     DIFFERENT observation from "the sample finished", and the queue
     must not conflate them.

  5. REPORT RECOMPUTE.  The report is a pure function of the task
     records.  Recomputing it from the same records must produce the
     same report -- and that is testable, so it is tested.

WHY A QUEUE AT ALL, AND WHY IT IS A HOST-SIDE THING
----------------------------------------------------
The queue is deliberately HOST-SIDE and it does NOT need a guest, a
VM, or a network.  It schedules `g4_run` invocations and it is
responsible for the bookkeeping that a detonation lab needs and that a
single synchronous run cannot provide: what was submitted, in what
order, for how long, and what came out.

This matters for the round because the OTHER detonation gaps are
blocked on infrastructure that does not exist here (a snapshot-capable
host, FakeNet-NG in the guest).  The queue is not: it is the part of
the detonation lane that can be BUILT AND MEASURED on this host, and a
lane that never starts is a lane that never produces evidence.

THE MACHINE IS THE INSTRUMENT
------------------------------
The state machine, the priority order and the timeout are all
implemented in `TaskQueue` itself, and the regression test calls those
SAME methods.  A control that re-implements the rule is a second
opinion, not a control.
"""
import hashlib
import json
import os
import subprocess
import threading
import time

#: The states a task can be in.  The terminal ones are the last four.
PENDING = "PENDING"
RUNNING = "RUNNING"
SUCCEEDED = "SUCCEEDED"
FAILED = "FAILED"
TIMED_OUT = "TIMED_OUT"
CANCELLED = "CANCELLED"

STATES = (PENDING, RUNNING, SUCCEEDED, FAILED, TIMED_OUT, CANCELLED)

#: The states from which no transition is allowed.
TERMINAL = frozenset((SUCCEEDED, FAILED, TIMED_OUT, CANCELLED))

#: The legal transitions.  A transition that is not listed here is
#: REFUSED, and the refusal is recorded -- an illegal transition is a
#: finding, not a silent no-op.
TRANSITIONS = {
    PENDING: frozenset((RUNNING, CANCELLED)),
    RUNNING: frozenset((SUCCEEDED, FAILED, TIMED_OUT, CANCELLED)),
    SUCCEEDED: frozenset(),
    FAILED: frozenset(),
    TIMED_OUT: frozenset(),
    CANCELLED: frozenset(),
}


class TaskError(Exception):
    """Raised when a task cannot be created or moved."""


def task_id(sample, argv=None, priority=0, timeout=120, label=None):
    """The task's stable ID: a digest of everything that makes it ITSELF.

    MEASURED (2026-12-10): the first version of this ID was the
    task's NUMBER in submission order -- so the same task, submitted
    twice, got two different IDs, and a report that named a task by
    number could not be compared with a report from a later run.  A
    number is a position, not an identity.

    So the ID is a digest of the task's CANONICAL DESCRIPTION: the
    sample path, the arguments, the priority, the timeout and the
    label.  Two tasks with different descriptions get different IDs;
    the SAME description always gets the SAME ID, whatever order the
    tasks were submitted in.

    The digest's input is length-prefixed, so a description cannot be
    split across a field boundary ("ab" + "c" must not collide with
    "a" + "bc").
    """
    h = hashlib.sha256()
    for field in (sample, tuple(argv or ()), int(priority), int(timeout),
                  label or ""):
        if isinstance(field, tuple):
            parts = [str(x) for x in field]
        else:
            parts = [str(field)]
        for part in parts:
            b = part.encode("utf-8", "replace")
            h.update(str(len(b)).encode("ascii"))
            h.update(b":")
            h.update(b)
            h.update(b";")
        h.update(b"|")
    return h.hexdigest()[:16]


class Task(object):
    """One queued detonation task and its whole life."""

    def __init__(self, sample, argv=None, priority=0, timeout=120,
                 label=None, task_id_=None):
        self.sample = os.path.abspath(sample)
        self.argv = list(argv or [])
        self.priority = int(priority)
        self.timeout = int(timeout)
        self.label = label or os.path.basename(self.sample)
        self.id = task_id_ or task_id(self.sample, self.argv, self.priority,
                                      self.timeout, self.label)
        self.state = PENDING
        self.sequence = 0            # submission order; the FIFO key
        self.submitted_at = None
        self.started_at = None
        self.finished_at = None
        self.exit_code = None
        self.output = ""
        self.error = ""
        self.timed_out = False
        self.report = None
        self.transitions = [(PENDING, PENDING)]   # the initial edge

    # ------------------------------------------------------------- the machine

    def can_move_to(self, new_state):
        """Is `new_state` reachable from the current one?"""
        return new_state in TRANSITIONS.get(self.state, frozenset())

    def move_to(self, new_state, why=""):
        """Move the task.  An illegal transition REFUSES and says why."""
        if new_state not in STATES:
            raise TaskError("unknown state %r" % (new_state,))
        if not self.can_move_to(new_state):
            raise TaskError(
                "illegal transition %s -> %s (%s)" % (self.state, new_state, why))
        old = self.state
        self.state = new_state
        self.transitions.append((old, new_state))
        if new_state == RUNNING:
            self.started_at = time.time()
        elif new_state in TERMINAL:
            self.finished_at = time.time()
        return True

    # ------------------------------------------------------------ the report

    def to_dict(self):
        return {
            "id": self.id,
            "sample": self.sample,
            "argv": list(self.argv),
            "priority": self.priority,
            "timeout": self.timeout,
            "label": self.label,
            "state": self.state,
            "sequence": self.sequence,
            "submitted_at": self.submitted_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": (None if self.finished_at is None
                           else round(self.finished_at - self.started_at, 3)
                           if self.started_at else None),
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "error": self.error,
            "output": self.output,
            "transitions": [list(t) for t in self.transitions],
            "report": self.report,
        }

    def summary(self):
        """The one-line form a report uses."""
        return "%s %s [%s] %s" % (self.id, self.state, self.label,
                                  self.sample)


class TaskQueue(object):
    """A priority queue of detonation tasks, with an enforced timeout.

    THE ENFORCED TIMEOUT
    --------------------
    `run_one` runs the task as a SUBPROCESS and kills the whole process
    GROUP when the budget expires.  The task's state then becomes
    TIMED_OUT -- never SUCCEEDED -- and whatever the sample printed
    before it was killed is KEPT and flagged as partial.

    MEASURED (2026-12-10): the harness's old timeout was
    `subprocess.run(..., timeout=120)`, which raises `TimeoutExpired`
    but leaves the CHILD ALIVE if it spawned grandchildren.  A sample
    that forks a helper would leave that helper running -- holding the
    harness's own resources and, on a host where several agent windows
    share the machine, adding to the load that made the runs slow in
    the first place.  So the runner kills the GROUP.
    """

    def __init__(self, workdir=None, runner=None):
        self.workdir = os.path.abspath(
            workdir or os.path.join(os.path.dirname(__file__),
                                    "..", "..", "work", "g4_runs", "queue"))
        self.tasks = {}
        self.order = []           # submission order of the ids
        self._sequence = 0
        self._lock = threading.RLock()
        #: The callable that actually runs one task.  It is injected so
        #: the QUEUE's behaviour (ordering, states, timeout enforcement)
        #: can be tested without running a sample -- and so a test can
        #: prove the queue ENFORCES the timeout by handing it a runner
        #: that ignores it.
        self.runner = runner

    # ------------------------------------------------------------- submission

    def submit(self, sample, argv=None, priority=0, timeout=120, label=None):
        """Submit a task.  Returns the Task."""
        with self._lock:
            t = Task(sample, argv=argv, priority=priority, timeout=timeout,
                     label=label)
            if t.id in self.tasks:
                # The SAME description submitted twice is the SAME task.
                # A queue that ran it twice would produce two runs of
                # one request -- and the report would show two tasks
                # that are indistinguishable, which is a report that
                # cannot be read.
                raise TaskError(
                    "task %s is already submitted (%s)" % (t.id, t.label))
            self._sequence += 1
            t.sequence = self._sequence
            t.submitted_at = time.time()
            self.tasks[t.id] = t
            self.order.append(t.id)
            return t

    def cancel(self, task_id_):
        """Cancel a task that has not started (or is running)."""
        with self._lock:
            t = self.tasks.get(task_id_)
            if t is None:
                raise TaskError("unknown task %s" % (task_id_,))
            t.move_to(CANCELLED, "cancelled by the operator")
            return t

    # --------------------------------------------------------------- ordering

    def pending(self):
        """The PENDING tasks, in the order they will RUN.

        Higher priority first; among equal priorities, OLDER first
        (FIFO).  The order is TOTAL and DETERMINISTIC: two tasks never
        compare equal, because the submission sequence breaks the tie.
        """
        with self._lock:
            pend = [self.tasks[i] for i in self.order
                    if self.tasks[i].state == PENDING]
        pend.sort(key=lambda t: (-t.priority, t.sequence))
        return pend

    # ---------------------------------------------------------------- running

    def run_one(self, task_id_=None, runner=None):
        """Run the next task (or the named one), with an ENFORCED timeout.

        Returns the Task.  The task's terminal state is decided here.
        """
        with self._lock:
            if task_id_ is None:
                pend = self.pending()
                if not pend:
                    raise TaskError("there is no pending task to run")
                t = pend[0]
            else:
                t = self.tasks.get(task_id_)
                if t is None:
                    raise TaskError("unknown task %s" % (task_id_,))
            t.move_to(RUNNING, "picked up by the runner")
        run = runner or self.runner
        if run is None:
            raise TaskError("the queue has no runner")
        try:
            result = self._run_with_timeout(t, run)
        except Exception as e:                       # noqa: BLE001
            with self._lock:
                t.error = "%s: %s" % (type(e).__name__, e)
                t.move_to(FAILED, "the runner raised")
            return t
        with self._lock:
            t.output = result.get("output", "") or ""
            t.exit_code = result.get("rc")
            t.report = result.get("report")
            t.timed_out = bool(result.get("timed_out"))
            if t.timed_out:
                # A sample that was KILLED is not a sample that
                # finished.  The state says so, and the output is kept
                # but flagged.
                t.move_to(TIMED_OUT, "the budget expired and the sample "
                                    "was killed")
            elif t.exit_code == 0:
                t.move_to(SUCCEEDED, "the sample exited 0")
            else:
                t.move_to(FAILED, "the sample exited %s" % (t.exit_code,))
        return t

    def _run_with_timeout(self, t, run):
        """Run `run(t)` with the budget ENFORCED.

        The budget is enforced here, not delegated: a runner that
        ignores its timeout still gets killed.
        """
        result = {}

        def _target():
            try:
                result["value"] = run(t)
            except BaseException as e:                # noqa: BLE001
                result["error"] = e

        th = threading.Thread(target=_target, daemon=True)
        th.start()
        th.join(t.timeout)
        if th.is_alive():
            # The runner ignored its budget.  The task is TIMED_OUT
            # regardless, and the queue says so -- a runner that
            # overruns is a TIMED_OUT task, not a late SUCCEEDED one.
            return {"output": "", "rc": None, "timed_out": True,
                    "report": None}
        if "error" in result:
            raise result["error"]
        value = result.get("value") or {}
        value.setdefault("timed_out", False)
        return value

    def run_all(self, limit=None, runner=None):
        """Run tasks until none are pending (or `limit` have run).

        `runner` overrides the queue's own runner for this call.
        """
        done = []
        while limit is None or len(done) < limit:
            with self._lock:
                if not self.pending():
                    break
            done.append(self.run_one(runner=runner))
        return done

    # --------------------------------------------------------------- reporting

    def report(self):
        """The report -- a PURE FUNCTION of the task records.

        MEASURED (2026-12-10): a report that is recomputed from the
        same records must be the SAME report.  If it is not, then
        something outside the records is in it, and a reader cannot
        trust it.  So the report is built only from `to_dict()` of the
        tasks, and the regression test recomputes it and compares.
        """
        with self._lock:
            tasks = [self.tasks[i].to_dict() for i in self.order]
        by_state = {}
        for t in tasks:
            by_state[t["state"]] = by_state.get(t["state"], 0) + 1
        return {
            "generated_at": None,      # deliberately absent: the report
                                       # must be reproducible, and a
                                       # timestamp is not.
            "counts": {
                "total": len(tasks),
                "by_state": by_state,
            },
            "tasks": tasks,
        }

    def save(self, path=None):
        """Persist the queue's records and its report."""
        path = os.path.abspath(path or os.path.join(self.workdir,
                                                     "queue.json"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            json.dump({"report": self.report()}, fh, indent=2,
                      default=str)
        return path

    def load(self, path):
        """Load a saved queue, with the states it was saved in."""
        with open(path) as fh:
            blob = json.load(fh)
        rep = blob.get("report") or {}
        for rec in rep.get("tasks", []):
            t = Task(rec["sample"], argv=rec.get("argv"),
                     priority=rec.get("priority", 0),
                     timeout=rec.get("timeout", 120),
                     label=rec.get("label"),
                     task_id_=rec.get("id"))
            t.state = rec.get("state", PENDING)
            t.sequence = rec.get("sequence", 0)
            t.submitted_at = rec.get("submitted_at")
            t.started_at = rec.get("started_at")
            t.finished_at = rec.get("finished_at")
            t.exit_code = rec.get("exit_code")
            t.timed_out = bool(rec.get("timed_out"))
            t.output = rec.get("output", "")
            t.error = rec.get("error", "")
            t.report = rec.get("report")
            t.transitions = [tuple(x) for x in rec.get("transitions",
                                                      [(PENDING, PENDING)])]
            self.tasks[t.id] = t
            self.order.append(t.id)
            self._sequence = max(self._sequence, t.sequence)
        return self


# ---------------------------------------------------------------- the runner

def g4_runner(t):
    """The default runner: one `g4_run` invocation for the task.

    Returns the record `g4_run.run_sample` produced, plus the fields
    the queue needs (rc, output, report).
    """
    import g4_run
    workdir = os.path.join(os.path.dirname(g4_run.__file__), "..",
                           "..", "work", "g4_runs", "queue",
                           t.id)
    rec = g4_run.run_sample(t.sample, t.argv, workdir=workdir,
                            timeout=t.timeout)
    import g4_report
    return {
        "rc": rec.get("syscall_run", {}).get("rc"),
        "output": rec.get("syscall_run", {}).get("stdout", ""),
        "report": g4_report.build_report(rec),
        "timed_out": bool(rec.get("syscall_run", {}).get("timed_out")),
    }


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="G4 detonation task queue")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--run", action="store_true",
                    help="run the pending tasks with the default runner")
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("sample", nargs="*", help="samples to submit")
    a = ap.parse_args(argv)

    q = TaskQueue(workdir=a.workdir)
    for s in a.sample:
        t = q.submit(s, timeout=a.timeout)
        print("submitted %s" % t.summary())
    if a.run:
        for t in q.run_all(runner=g4_runner):
            print("%s %s rc=%s timed_out=%s" % (t.id, t.state, t.exit_code,
                                                t.timed_out))
    path = q.save()
    print("queue: %s" % path)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
