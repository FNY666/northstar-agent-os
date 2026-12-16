#!/usr/bin/env python3
"""Task 40 acceptance tests T40-01..08 for the structured contention error and safe recovery in t34.py.

Deterministic: no sleep, no timing. Contention is created by holding a real SQLite write lock with a
second connection. Controllers use a zero-timeout connection, so BUSY is returned immediately.
Simulation boundary (T40-06 only): the commit *report* is simulated by a connection proxy. SQLite's
real state is not faked: the proxy either really commits or really rolls back before it raises, and
reconcile() reads the real database afterwards.
Test worlds live under /var/tmp (ext4), not the FUSE workspace.
"""
import os
import sqlite3
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t34  # noqa: E402

ROOT = "/var/tmp/t40x/worlds"
RESULTS = {}


def world(name):
    os.makedirs(ROOT, exist_ok=True)
    d = tempfile.mkdtemp(prefix=name + "_", dir=ROOT)
    return t34.bootstrap(d, with_witness=True, dedupe=True)


def nowait(path):
    c = sqlite3.connect(path, isolation_level=None, timeout=0)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def holder(path):
    """A second connection holding a RESERVED write lock. Readers still work; writers get BUSY."""
    h = nowait(path)
    h.execute("BEGIN IMMEDIATE")
    return h


def release(h):
    if h.in_transaction:
        h.execute("ROLLBACK")
    h.close()


def read_state(path, wid, eid):
    c = nowait(path)
    try:
        w = c.execute("SELECT state FROM warrants WHERE warrant_id=?", (wid,)).fetchone()
        e = c.execute("SELECT state FROM effects WHERE effect_id=?", (eid,)).fetchone()
    finally:
        c.close()
    return (w[0] if w else None, e[0] if e else None)


def ctl_with_nowait(w):
    ctl = w["ctl"]
    ctl.c.close()
    ctl.c = nowait(w["store"])
    return ctl


class T40_01_LockContentionStructured(unittest.TestCase):
    def test_contention_returns_structured_reject_not_traceback(self):
        w = world("t40_01")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        h = holder(w["store"])
        try:
            with self.assertRaises(t34.Reject) as cm:  # no sqlite3 exception may escape
                ctl.run("W1", "E1", "H1")
        finally:
            release(h)
        r = cm.exception
        self.assertEqual(r.code, "RESOURCE_BUSY")
        self.assertEqual(r.detail["confirmed"], "NOT_COMMITTED")
        self.assertEqual(r.detail["sqlite_errorname"], "SQLITE_BUSY")
        self.assertEqual(r.detail["attempts"], 3)
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))  # nothing committed
        self.assertEqual(ctl.sends, {})
        RESULTS["T40_01"] = {"code": r.code, "detail": r.detail}


class T40_02_RetryRevalidates(unittest.TestCase):
    def test_retry_after_release_completes_once(self):
        w = world("t40_02")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        h = holder(w["store"])
        calls = []

        def on_retry(phase, attempt):
            calls.append((phase, attempt))
            if attempt == 1:
                release(h)  # the lock is released after the first BUSY

        out = ctl.run("W1", "E1", "H1", on_retry=on_retry)
        self.assertEqual(out["status"], "DONE")
        self.assertEqual(calls, [("consume", 1)])
        self.assertEqual(t34.Resource(w["store"].replace("store.db", "resource.db")).counts("E1")["applied"], 1)
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("CONSUMED", "DONE"))

    def test_revocation_during_retry_rejects_stale_execution(self):
        w = world("t40_02b")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        h = holder(w["store"])

        def on_retry(phase, attempt):
            release(h)
            # Another controller takes over while this one is waiting: generation moves past ctl.gen.
            t34.takeover(w["store"], w["witness"], w["resource"])

        with self.assertRaises(t34.Reject) as cm:
            ctl.run("W1", "E1", "H1", on_retry=on_retry)
        self.assertEqual(cm.exception.code, "FENCED")
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))  # no consume, no effect
        self.assertEqual(ctl.sends, {})
        self.assertEqual(w["resource"].counts("E1")["applied"], 0)


class T40_03_DuplicateConsumption(unittest.TestCase):
    def test_duplicate_consumption_is_consume_conflict_and_not_retried(self):
        # Decision recorded in REPORT: the code string stays WARRANT_ALREADY_CONSUMED (frozen in G2 and the
        # differential). Its class is CONSUME_CONFLICT. Lock contention is never mapped to this class.
        w = world("t40_03")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        self.assertEqual(ctl.run("W1", "E1", "H1")["status"], "DONE")
        retries = []
        ctl2 = ctl_with_nowait(w)
        ctl2.gen = ctl.gen
        with self.assertRaises(t34.Reject) as cm:
            ctl2.run("W1", "E1", "H1", on_retry=lambda p, a: retries.append(a))
        self.assertEqual(cm.exception.code, "WARRANT_ALREADY_CONSUMED")
        self.assertEqual(retries, [])  # conflict is not retried
        self.assertEqual(w["resource"].counts("E1")["applied"], 1)


class T40_04_PreCommitExceptionNoPartialMutation(unittest.TestCase):
    def test_exception_after_consume_rolls_back_and_propagates(self):
        w = world("t40_04")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")

        class Boom(RuntimeError):
            pass

        orig = ctl._consume

        def consume_then_fail(wid):
            orig(wid)  # the UPDATE happens inside the open transaction
            raise Boom("injected pre-commit failure")

        ctl._consume = consume_then_fail
        with self.assertRaises(Boom):  # original error evidence is not swallowed or converted
            ctl.run("W1", "E1", "H1")
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))  # rolled back, no effect row
        self.assertEqual(ctl.sends, {})


class CommitProxy:
    """Simulated commit *report* at the connection boundary. mode:
    'lost_not_committed': real ROLLBACK, then raise (SQLite ended the transaction without commit).
    'lost_committed'   : real COMMIT, then raise (the commit is real but the report is lost)."""

    def __init__(self, real, mode):
        self._r = real
        self._mode = mode
        self.injected = 0

    @property
    def in_transaction(self):
        return self._r.in_transaction

    def execute(self, sql, *a):
        if sql == "COMMIT" and self._mode and self.injected == 0:
            self.injected += 1
            self._r.execute("ROLLBACK" if self._mode == "lost_not_committed" else "COMMIT")
            raise sqlite3.OperationalError("disk I/O error")  # not contention: no retry class applies
        return self._r.execute(sql, *a)

    def close(self):
        self._r.close()


class T40_06_UncertainCommit(unittest.TestCase):
    def _run_with_lost_commit(self, mode, name):
        w = world(name)
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        ctl.c = CommitProxy(ctl.c, mode)
        with self.assertRaises(t34.Reject) as cm:
            ctl.run("W1", "E1", "H1")
        return w, ctl, cm.exception

    def test_lost_report_without_commit_goes_unknown_then_reconciles_not_committed(self):
        w, ctl, r = self._run_with_lost_commit("lost_not_committed", "t40_06a")
        self.assertEqual(r.code, "UNKNOWN")
        self.assertTrue(r.detail["reconcile_required"])
        self.assertEqual(r.detail["stage"], "COMMIT")
        self.assertEqual(ctl.sends, {})  # no send happened
        rec = t34.reconcile(w["store"], "W1", "E1")
        self.assertEqual(rec["verdict"], "NOT_COMMITTED")
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))

    def test_lost_report_with_commit_goes_unknown_and_no_duplicate_on_reconcile(self):
        w, ctl, r = self._run_with_lost_commit("lost_committed", "t40_06b")
        self.assertEqual(r.code, "UNKNOWN")
        rec = t34.reconcile(w["store"], "W1", "E1")
        self.assertEqual(rec["verdict"], "COMMITTED")
        # Automatic duplicate is refused: a new attempt sees the consumed warrant, and nothing is sent.
        ctl2 = ctl_with_nowait(w)
        ctl2.gen = ctl.gen
        with self.assertRaises(t34.Reject) as cm:
            ctl2.run("W1", "E1", "H1")
        self.assertIn(cm.exception.code, ("WARRANT_ALREADY_CONSUMED", "EFFECT_IN_PROGRESS"))
        self.assertEqual(w["resource"].counts("E1")["applied"], 0)


class T40_07_BoundedContention(unittest.TestCase):
    def test_sustained_contention_gives_up_after_fixed_attempts(self):
        w = world("t40_07")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        h = holder(w["store"])
        calls = []
        try:
            with self.assertRaises(t34.Reject) as cm:
                ctl.run("W1", "E1", "H1", on_retry=lambda p, a: calls.append(a))
        finally:
            release(h)
        self.assertEqual(cm.exception.code, "RESOURCE_BUSY")
        self.assertEqual(cm.exception.detail["attempts"], 3)  # 1 + 2 retries
        self.assertEqual(calls, [1, 2])
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))


class T40_08_NonContentionNotRetryable(unittest.TestCase):
    def test_classifier_contention_is_only_busy_and_locked(self):
        self.assertTrue(t34.is_contention(sqlite3.OperationalError("database is locked")))
        self.assertTrue(t34.is_contention(sqlite3.OperationalError("database table is locked")))
        self.assertFalse(t34.is_contention(sqlite3.OperationalError("attempt to write a readonly database")))
        self.assertFalse(t34.is_contention(sqlite3.OperationalError("disk I/O error")))
        self.assertFalse(t34.is_contention(sqlite3.IntegrityError("UNIQUE constraint failed")))
        self.assertFalse(t34.is_contention(RuntimeError("database is locked")))

    def test_non_contention_sqlite_error_is_aborted_once(self):
        w = world("t40_08")
        ctl = ctl_with_nowait(w)
        ctl.issue("W1", "E1", "H1")
        orig = ctl._consume

        def consume_io_error(wid):
            orig(wid)
            raise sqlite3.OperationalError("disk I/O error")

        ctl._consume = consume_io_error
        calls = []
        with self.assertRaises(t34.Reject) as cm:
            ctl.run("W1", "E1", "H1", on_retry=lambda p, a: calls.append(a))
        self.assertEqual(cm.exception.code, "TRANSACTION_ABORTED")
        self.assertEqual(cm.exception.detail["attempts"], 1)
        self.assertEqual(cm.exception.detail["confirmed"], "ROLLED_BACK")
        self.assertEqual(calls, [])  # never retried
        self.assertEqual(read_state(w["store"], "W1", "E1"), ("ISSUED", None))


class T40_05_UnavailableFailClosed(unittest.TestCase):
    def test_reconcile_inconsistent_state_is_authority_unavailable(self):
        w = world("t40_05")
        # No warrant exists: reconcile cannot confirm a safe state, so it fails closed.
        with self.assertRaises(t34.Reject) as cm:
            t34.reconcile(w["store"], "W9", "E9")
        self.assertEqual(cm.exception.code, "AUTHORITY_UNAVAILABLE")


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2)
    out = os.environ.get("T40_EVIDENCE")
    if out:
        import json
        with open(out, "w") as f:
            json.dump({"results": RESULTS, "failures": len(res.result.failures),
                       "errors": len(res.result.errors), "run": res.result.testsRun},
                      f, indent=1, sort_keys=True, default=str)
    sys.exit(0 if res.result.wasSuccessful() else 1)
