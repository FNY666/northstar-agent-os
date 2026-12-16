#!/usr/bin/env python3
"""Task 37: RESOURCE_STALE_TOKEN rejection, fixed. Deterministic, no sleep, no threads.

Paths under test (t34.py, Task 37 change):
A. Pre-flight path: the resource is fenced past this generation before the call.
   Required: zero side effect (warrant stays ISSUED, no effect row, no resource-side record).
B. Clean control: no fence. The same call succeeds.
C. Race path: the pre-flight passes, then the resource is fenced (forced by overriding the
   pre-flight in a subclass). Required: explicit atomic record. Warrant CONSUMED, effect ABORTED
   with the reason, resource-side STALE record, applied 0, rejection raised (not a status dict).
   This path is NOT zero side effect, by design.
D. After the race path: a retry of the same effect is refused (EFFECT_ABORTED); recovery does not
   resend an ABORTED effect.
"""
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "t34"))
import t34  # noqa: E402

ROOT = "/var/tmp/t37x"
FILES = ("store.db", "witness.db", "resource.db")


def snapshot(d):
    h = hashlib.sha256()
    for name in FILES:
        c = sqlite3.connect(os.path.join(d, name))
        for line in c.iterdump():
            h.update(line.encode() + b"\n")
        c.close()
    return h.hexdigest()


def q(d, name, sql, args=()):
    c = sqlite3.connect(os.path.join(d, name))
    rows = c.execute(sql, args).fetchall()
    c.close()
    return rows


def world():
    os.makedirs(ROOT, exist_ok=True)
    d = tempfile.mkdtemp(prefix="t37_", dir=ROOT)
    info = t34.bootstrap(d)
    return d, info


class RaceController(t34.Controller):
    """Forces the race path: the pre-flight is skipped, so the fence is only seen at send time."""

    def _resource_preflight(self):
        return None


class T37_A_PreflightZeroSideEffect(unittest.TestCase):
    def test_rejection_leaves_no_trace(self):
        d, info = world()
        t34.Controller(info["store"], info["resource"], info["witness"], 1).issue("W1", "E1", "H1")
        info["resource"].fence(5)  # a newer owner fenced the resource
        before = snapshot(d)
        ctl = t34.Controller(info["store"], info["resource"], info["witness"], 1)
        with self.assertRaises(t34.Reject) as cm:
            ctl.run("W1", "E1", "H1")
        self.assertEqual(cm.exception.code, "RESOURCE_STALE_TOKEN")
        self.assertEqual(snapshot(d), before, "pre-flight rejection changed state")
        self.assertEqual(q(d, "store.db", "SELECT state FROM warrants WHERE warrant_id='W1'"), [("ISSUED",)])
        self.assertEqual(q(d, "store.db", "SELECT COUNT(*) FROM effects"), [(0,)])
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM arrivals"), [(0,)])
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM applied"), [(0,)])
        self.assertEqual(ctl.sends, {})  # never reached the resource

    def test_warrant_is_not_burned_by_the_rejection(self):
        # W1 was issued in gen 1. A gen-5 owner must not use it (WARRANT_STALE_GEN is correct), and it
        # stays ISSUED, not CONSUMED. The gen-5 owner re-issues a fresh warrant and executes it.
        d, info = world()
        t34.Controller(info["store"], info["resource"], info["witness"], 1).issue("W1", "E1", "H1")
        info["resource"].fence(5)
        with self.assertRaises(t34.Reject):
            t34.Controller(info["store"], info["resource"], info["witness"], 1).run("W1", "E1", "H1")
        c = sqlite3.connect(os.path.join(d, "store.db"), isolation_level=None)
        c.execute("UPDATE fence SET gen=5 WHERE id=1")
        c.close()
        ctl5 = t34.Controller(info["store"], info["resource"], info["witness"], 5)
        with self.assertRaises(t34.Reject) as cm:
            ctl5.run("W1", "E1", "H1")
        self.assertEqual(cm.exception.code, "WARRANT_STALE_GEN")
        self.assertEqual(q(d, "store.db", "SELECT state FROM warrants WHERE warrant_id='W1'"), [("ISSUED",)])
        ctl5.issue("W5", "E1", "H1")
        out = ctl5.run("W5", "E1", "H1")
        self.assertEqual(out["status"], "DONE")
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM applied"), [(1,)])


class T37_B_CleanControl(unittest.TestCase):
    def test_no_fence_the_same_call_succeeds(self):
        d, info = world()
        ctl = t34.Controller(info["store"], info["resource"], info["witness"], 1)
        ctl.issue("W1", "E1", "H1")
        out = ctl.run("W1", "E1", "H1")
        self.assertEqual(out["status"], "DONE")
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM applied"), [(1,)])
        self.assertEqual(q(d, "store.db", "SELECT state FROM warrants WHERE warrant_id='W1'"), [("CONSUMED",)])


class T37_C_RacePathExplicitRecord(unittest.TestCase):
    def test_race_is_recorded_atomically_and_raised(self):
        d, info = world()
        base = t34.Controller(info["store"], info["resource"], info["witness"], 1)
        base.issue("W1", "E1", "H1")
        info["resource"].fence(5)
        ctl = RaceController(info["store"], info["resource"], info["witness"], 1)
        with self.assertRaises(t34.Reject) as cm:
            ctl.run("W1", "E1", "H1")
        self.assertEqual(cm.exception.code, "RESOURCE_STALE_TOKEN")  # raised, not a status dict
        self.assertEqual(q(d, "store.db", "SELECT state FROM warrants WHERE warrant_id='W1'"), [("CONSUMED",)])
        self.assertEqual(
            q(d, "store.db", "SELECT state, result FROM effects WHERE effect_id='E1'"),
            [("ABORTED", "REJECTED_BY_RESOURCE_FENCE")],
        )
        self.assertEqual(q(d, "resource.db", "SELECT outcome FROM arrivals"), [("STALE",)])
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM applied"), [(0,)])


class T37_D_AfterRaceNoResend(unittest.TestCase):
    def test_retry_refused_and_recovery_does_not_resend(self):
        d, info = world()
        base = t34.Controller(info["store"], info["resource"], info["witness"], 1)
        base.issue("W1", "E1", "H1")
        base.issue("W2", "E1", "H1")
        info["resource"].fence(5)
        with self.assertRaises(t34.Reject):
            RaceController(info["store"], info["resource"], info["witness"], 1).run("W1", "E1", "H1")
        with self.assertRaises(t34.Reject) as cm:
            base.run("W2", "E1", "H1")
        self.assertEqual(cm.exception.code, "EFFECT_ABORTED")
        rec = base.recover()
        self.assertEqual(rec, [])  # ABORTED is terminal; recovery does not touch it
        self.assertEqual(base.sends, {})
        self.assertEqual(q(d, "resource.db", "SELECT COUNT(*) FROM applied"), [(0,)])


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2)
    sys.exit(0 if res.result.wasSuccessful() else 1)
