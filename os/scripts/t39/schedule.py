#!/usr/bin/env python3
"""Task 39: deterministic baton scheduler for the Task 34 controller.

- Actors are real t34.Controller.run() calls on their own SQLite connections.
- Exactly ONE actor thread runs at any moment. The others are parked on an Event.
- An actor pauses only at named hook points inside run() (subclass overrides; t34.py is not edited):
    after_reads  : after _fence and _check_warrant (read phase done, transaction open)
    after_write  : after _consume (warrant UPDATE done, write lock held)
- busy timeout is 0 in this harness, so no SQLite call ever waits. Every schedule is therefore a
  pure function of its order. There is no sleep, no polling, and no thread race.
- A watchdog Event timeout only fails loudly on a stuck actor. It never decides an outcome.

Module under test is chosen by env T39_T34 (directory containing t34.py), so the same harness runs
against the original t34.py and against the M9 mutant copy.
"""
import itertools
import os
import shutil
import sqlite3
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
T34_DIR = os.environ.get("T39_T34", os.path.join(HERE, "..", "t34"))
sys.path.insert(0, os.path.abspath(T34_DIR))
import t34  # noqa: E402

WATCHDOG = 60.0  # seconds; only converts a hang into a loud failure
WORLDS = "/var/tmp/t39x"
_ORIG_CONN = t34._conn


def _conn_nowait(path):
    c = sqlite3.connect(path, isolation_level=None, timeout=0, check_same_thread=False)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


class Actor:
    def __init__(self, name, fn):
        self.name = name
        self.fn = fn
        self.go = threading.Event()
        self.back = threading.Event()
        self.done = False
        self.outcome = None
        self.points = []
        self.thread = threading.Thread(target=self._main, daemon=True)
        self.thread.start()

    def _main(self):
        self.go.wait()
        self.go.clear()
        try:
            r = self.fn(self)
            self.outcome = ("OK", r.get("status"))
        except t34.Reject as e:
            self.outcome = ("REJECT", e.code)
        except sqlite3.OperationalError as e:
            self.outcome = ("SQLITE_ERROR", str(e))
        except Exception as e:  # any other exception is recorded, never swallowed
            self.outcome = ("ERROR", type(e).__name__ + ": " + str(e))
        self.done = True
        self.back.set()

    def point(self, name):  # called on the actor thread
        self.points.append(name)
        self.back.set()
        if not self.go.wait(WATCHDOG):
            raise RuntimeError("actor " + self.name + " not resumed (watchdog)")
        self.go.clear()

    def resume(self):  # called on the scheduler thread
        if self.done:
            return
        self.back.clear()
        self.go.set()
        if not self.back.wait(WATCHDOG):
            raise RuntimeError("actor " + self.name + " stuck (watchdog)")


class HookedController(t34.Controller):
    _actor = None
    points = ("after_reads", "after_write")

    def _check_warrant(self, wid, eid, ehash):
        row = super()._check_warrant(wid, eid, ehash)
        if "after_reads" in self.points:
            self._actor.point("after_reads")
        return row

    def _consume(self, wid):
        super()._consume(wid)
        if "after_write" in self.points:
            self._actor.point("after_write")


def new_world(tag):
    os.makedirs(WORLDS, exist_ok=True)
    d = tempfile.mkdtemp(prefix=tag + "_", dir=WORLDS)
    old = t34._conn
    t34._conn = _conn_nowait
    try:
        info = t34.bootstrap(d, with_witness=False)
        for wid, eid, ehash in (("W1", "E1", "H1"), ("W2", "E1", "H1"), ("W3", "E1", "H1")):
            info["ctl"].issue(wid, eid, ehash)
    finally:
        t34._conn = old
    info["ctl"].c.close()
    return d


def run_schedule(names, order, points=("after_reads",), tag="sch"):
    """names: actor name -> warrant id (all warrants target effect E1 with hash H1).
    order: sequence of actor names; each entry resumes that actor one step.
    After `order` is exhausted, unfinished actors are resumed in name order until done.
    Returns a dict with per-actor outcome, stage points, and the final store/resource state."""
    d = new_world(tag)
    store = os.path.join(d, "store.db")
    respath = os.path.join(d, "resource.db")

    def make_fn(wid):
        def fn(actor):
            res = t34.Resource(respath, dedupe=True)
            ctl = HookedController(store, res, None, 1)
            ctl.points = points
            ctl._actor = actor
            return ctl.run(wid, "E1", "H1")
        return fn

    old = t34._conn
    t34._conn = _conn_nowait
    try:
        actors = {n: Actor(n, make_fn(w)) for n, w in names.items()}
        for n in order:
            actors[n].resume()
        for n in sorted(actors):
            guard = 0
            while not actors[n].done:
                actors[n].resume()
                guard += 1
                if guard > 10:
                    raise RuntimeError("actor " + n + " did not finish")
        for a in actors.values():
            a.thread.join(WATCHDOG)
        res = t34.Resource(respath, dedupe=True)
        counts = res.counts("E1")
        c = sqlite3.connect(store)
        warrants = dict(c.execute("SELECT warrant_id, state FROM warrants").fetchall())
        eff = c.execute("SELECT state FROM effects WHERE effect_id='E1'").fetchall()
        c.close()
    finally:
        t34._conn = old
    if not os.environ.get("T39_KEEP"):
        shutil.rmtree(d, ignore_errors=True)
    return {
        "outcomes": {n: list(a.outcome) for n, a in actors.items()},
        "points": {n: list(a.points) for n, a in actors.items()},
        "applied": counts["applied"],
        "warrants": warrants,
        "effect": eff[0][0] if eff else None,
    }


def summarize(outcome):
    if outcome[0] == "OK":
        return outcome[1]  # e.g. DONE
    return outcome[0] + ":" + (outcome[1] if isinstance(outcome[1], str) else str(outcome[1]))


def interleavings(names, points):
    """All distinct orderings of the actors' steps. Each actor has len(points)+1 steps."""
    steps = []
    for n in names:
        steps += [n] * (len(points) + 1)
    seen = set()
    for perm in itertools.permutations(range(len(steps))):
        seq = tuple(steps[i] for i in perm)
        if seq not in seen:
            seen.add(seq)
            yield seq
