#!/usr/bin/env python3
"""Task 38 acceptance tests T38-01..10. Deterministic: no sleep, no wall clock, no retries.

Real process crashes and races use worker.py (one OS process per call). Fixed interleavings use
step generators on two connections with busy timeout 0, so contention is an immediate, reproducible
outcome. Race tests with real processes assert invariants that hold for any schedule.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rsv  # noqa: E402
import enumerate_t38  # noqa: E402

ROOT = "/var/tmp/t38x"
WORKER = os.path.join(HERE, "worker.py")
EVIDENCE = {}


def fresh():
    os.makedirs(ROOT, exist_ok=True)
    d = tempfile.mkdtemp(prefix="w_", dir=ROOT)
    p = os.path.join(d, "world.db")
    rsv.init(p)
    return p


def conn(p, timeout=0):
    return rsv.open_db(p, timeout=timeout)


def rows(p, sql, args=()):
    c = conn(p)
    r = c.execute(sql, args).fetchall()
    c.close()
    return r


def worker(p, args, env=None):
    e = dict(os.environ)
    e.pop("T38_CRASH", None)
    e.pop("T38_TIMEOUT", None)
    e.update(env or {})
    proc = subprocess.run([sys.executable, WORKER, p] + args, capture_output=True, text=True, env=e, timeout=120)
    out = proc.stdout.strip()
    return proc.returncode, (json.loads(out) if out else None)


class T38_01_NormalConsumeOnce(unittest.TestCase):
    def test_reserve_consume_exactly_one_mutation(self):
        p = fresh()
        c = conn(p)
        self.assertEqual(rsv.reserve(c, "r1", "E1", "H1", 1, 10), ("RESERVED", None))
        self.assertEqual(rsv.consume(c, "r1", 3), ("CONSUMED", None))
        self.assertEqual(rsv.consume(c, "r1", 4), ("REPLAY", None))  # no new mutation
        self.assertEqual(rows(p, "SELECT eid,payload,rid FROM mutations"), [("E1", "H1", "r1")])
        # A second reservation for the same effect cannot produce a second mutation.
        self.assertEqual(rsv.reserve(c, "r2", "E1", "H1", 1, 10), ("RESERVED", None))
        self.assertEqual(rsv.consume(c, "r2", 3), ("REJECTED", "MUTATION_EXISTS"))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])
        self.assertEqual(rsv.violations(c), [])


class T38_02_StaleReserveRejected(unittest.TestCase):
    def test_stale_token_reservation_rejected_without_side_effect(self):
        p = fresh()
        c = conn(p)
        self.assertEqual(rsv.advance_epoch(c, 2)[0], "ADVANCED")
        before = rsv.snapshot_hash(p)
        self.assertEqual(rsv.reserve(c, "r1", "E1", "H1", 1, 10), ("REJECTED", "STALE_TOKEN"))
        self.assertEqual(rsv.snapshot_hash(p), before)
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM reservations"), [(0,)])
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(0,)])


class T38_03_EpochAdvanceBeforeConsume(unittest.TestCase):
    def test_advance_invalidates_and_consume_is_refused(self):
        p = fresh()
        c = conn(p)
        rsv.reserve(c, "r1", "E1", "H1", 1, 10)
        self.assertEqual(rsv.advance_epoch(c, 2), ("ADVANCED", 1))
        before = rsv.snapshot_hash(p)
        self.assertEqual(rsv.consume(c, "r1", 3), ("REJECTED", "INVALIDATED"))
        self.assertEqual(rsv.snapshot_hash(p), before)

    def test_consume_reverifies_fence_when_invalidation_is_missing(self):
        # Defence in depth: the epoch moved, but the invalidation step did not run.
        # The consume itself must still refuse, because it re-checks the fence inside its transaction.
        p = fresh()
        c = conn(p)
        rsv.reserve(c, "r1", "E1", "H1", 1, 10)
        c.execute("UPDATE epoch SET value=2 WHERE id=1")  # raw bump, bypasses invalidation
        before = rsv.snapshot_hash(p)
        self.assertEqual(rsv.consume(c, "r1", 3), ("REJECTED", "STALE_TOKEN"))
        self.assertEqual(rsv.snapshot_hash(p), before)
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(0,)])


class T38_04_TwoProcessesRace(unittest.TestCase):
    def test_at_most_one_success_across_real_processes(self):
        rounds = 5
        for _ in range(rounds):
            p = fresh()
            c = conn(p)
            rsv.reserve(c, "r1", "E1", "H1", 1, 10)
            c.close()
            env = dict(os.environ, T38_TIMEOUT="10")
            procs = [
                subprocess.Popen([sys.executable, WORKER, p, "consume", "r1", "3"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                for _ in range(2)
            ]
            outs = []
            for pr in procs:
                so, se = pr.communicate(timeout=120)
                self.assertEqual(pr.returncode, 0, se)
                outs.append(tuple(json.loads(so.strip())))
            consumed = [o for o in outs if o == ("CONSUMED", None)]
            self.assertEqual(len(consumed), 1, outs)
            self.assertTrue(all(o in (("CONSUMED", None), ("REPLAY", None)) for o in outs), outs)
            self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])
            self.assertEqual(rsv.violations(conn(p)), [])


class T38_05_RevocationBetweenCheckAndMutation(unittest.TestCase):
    def test_revocation_inside_the_window_cannot_violate(self):
        p = fresh()
        setup = conn(p)
        rsv.reserve(setup, "r1", "E1", "H1", 1, 10)
        setup.close()
        X = conn(p)
        Y = conn(p)
        gx = rsv._consume_gen(X, "r1", 3)
        self.assertEqual(next(gx), "begun")
        self.assertEqual(next(gx), "read")  # fence checked, transaction holds the write lock
        # Revocation attempts inside the window are refused by the lock, not interleaved.
        self.assertEqual(rsv.advance_epoch(Y, 2), ("REJECTED", "CONTENTION"))
        self.assertEqual(rsv.release(Y, "r1"), ("REJECTED", "CONTENTION"))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(0,)])  # nothing written yet
        with self.assertRaises(StopIteration) as cm:
            next(gx)  # 'written'
            next(gx)  # commit
        self.assertEqual(cm.exception.value, ("CONSUMED", None))
        # After the window, revocation finds a CONSUMED reservation and leaves it alone.
        self.assertEqual(rsv.advance_epoch(Y, 2), ("ADVANCED", 0))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])
        self.assertEqual(rows(p, "SELECT epoch_at_consume FROM reservations WHERE rid='r1'"), [(1,)])
        self.assertEqual(rsv.violations(conn(p)), [])


class T38_06_CrashBeforeCommit(unittest.TestCase):
    def test_crash_inside_boundary_leaves_no_partial_mutation(self):
        p = fresh()
        c = conn(p)
        rsv.reserve(c, "r1", "E1", "H1", 1, 10)
        c.close()
        before = rsv.snapshot_hash(p)
        rc, out = worker(p, ["consume", "r1", "3"], env={"T38_CRASH": "before_commit"})
        self.assertEqual(rc, 77)
        self.assertIsNone(out)
        self.assertEqual(rsv.snapshot_hash(p), before, "partial state survived the crash")
        self.assertEqual(rows(p, "SELECT state FROM reservations WHERE rid='r1'"), [("RESERVED",)])
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(0,)])
        # Recovery: the next attempt consumes exactly once.
        rc, out = worker(p, ["consume", "r1", "3"])
        self.assertEqual((rc, out), (0, ["CONSUMED", None]))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])


class T38_07_CommitThenLostAck(unittest.TestCase):
    def test_lost_ack_recovers_idempotently(self):
        p = fresh()
        c = conn(p)
        rsv.reserve(c, "r1", "E1", "H1", 1, 10)
        c.close()
        rc, out = worker(p, ["consume", "r1", "3"], env={"T38_CRASH": "after_commit"})
        self.assertEqual(rc, 78)
        self.assertIsNone(out)  # the caller never received the ACK
        self.assertEqual(rows(p, "SELECT state FROM reservations WHERE rid='r1'"), [("CONSUMED",)])
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])
        rc, out = worker(p, ["consume", "r1", "4"])  # retry after the lost ACK
        self.assertEqual((rc, out), (0, ["REPLAY", None]))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(1,)])
        self.assertEqual(rsv.violations(conn(p)), [])


class T38_08_ExpiryAndSafeReclaim(unittest.TestCase):
    def test_expired_and_released_reservations_are_safely_reclaimed(self):
        p = fresh()
        c = conn(p)
        rsv.reserve(c, "r1", "E1", "H1", 1, 5)
        rsv.reserve(c, "r2", "E2", "H2", 1, 5)
        before = rsv.snapshot_hash(p)
        self.assertEqual(rsv.consume(c, "r1", 6), ("REJECTED", "EXPIRED"))
        self.assertEqual(rsv.reclaim(c, "r1", 3), ("REJECTED", "NOT_RECLAIMABLE"))
        self.assertEqual(rsv.snapshot_hash(p), before)
        self.assertEqual(rsv.reclaim(c, "r1", 6), ("RELEASED", "EXPIRED"))
        self.assertEqual(rsv.reclaim(c, "r1", 7), ("REJECTED", "NOT_RECLAIMABLE"))
        self.assertEqual(rsv.consume(c, "r1", 7), ("REJECTED", "RELEASED"))
        self.assertEqual(rsv.release(c, "r2"), ("RELEASED", None))
        self.assertEqual(rsv.consume(c, "r2", 3), ("REJECTED", "RELEASED"))
        self.assertEqual(rows(p, "SELECT COUNT(*) FROM mutations"), [(0,)])
        self.assertEqual(rsv.violations(c), [])


class T38_09_OldControllerRejected(unittest.TestCase):
    def test_revived_old_controller_cannot_reserve_or_consume(self):
        p = fresh()
        old = conn(p)
        rsv.reserve(old, "r1", "E1", "H1", 1, 10)           # old controller, token 1
        new = conn(p)
        self.assertEqual(rsv.advance_epoch(new, 2), ("ADVANCED", 1))  # takeover fences the old token
        before = rsv.snapshot_hash(p)
        self.assertEqual(rsv.consume(old, "r1", 3), ("REJECTED", "INVALIDATED"))
        self.assertEqual(rsv.reserve(old, "r3", "E1", "H1", 1, 10), ("REJECTED", "STALE_TOKEN"))
        self.assertEqual(rsv.snapshot_hash(p), before)
        # The new owner works normally, and the effect is mutated only once.
        self.assertEqual(rsv.reserve(new, "r2", "E1", "H1", 2, 10), ("RESERVED", None))
        self.assertEqual(rsv.consume(new, "r2", 3), ("CONSUMED", None))
        self.assertEqual(rows(p, "SELECT eid,rid FROM mutations"), [("E1", "r2")])


class T38_10_M9StableDetection(unittest.TestCase):
    """Fixed interleaving on two connections. Claim the write lock at BEGIN (design), not at first write.
    Schedule: X begin, X read, Y begin, Y read, X write, X commit, Y write, Y commit.
    Expected (design): X consumes, Y is refused with CONTENTION. The M9 variant (BEGIN DEFERRED) gives a
    different outcome under the same schedule. This shows only that the interleaving is reproducible."""

    SCHEDULE = ["X", "X", "Y", "Y", "X", "X", "Y", "Y"]
    EXPECTED = {"X": ("CONSUMED", None), "Y": ("REJECTED", "CONTENTION")}

    def run_schedule(self, mode=None):
        # mode=None uses the module's own BEGIN_MODE (what production code runs). Only the variant test forces a mode.
        saved = rsv.BEGIN_MODE
        if mode is not None:
            rsv.BEGIN_MODE = mode
        try:
            p = fresh()
            c = conn(p)
            rsv.reserve(c, "r1", "E1", "H1", 1, 10)
            c.close()
            X = conn(p)
            Y = conn(p)
            gens = {"X": rsv._consume_gen(X, "r1", 3), "Y": rsv._consume_gen(Y, "r1", 3)}
            out = {}
            for who in self.SCHEDULE:
                if who in out:
                    continue
                try:
                    next(gens[who])
                except StopIteration as s:
                    out[who] = s.value
            return out
        finally:
            rsv.BEGIN_MODE = saved

    def test_design_outcome_reproduced_30_of_30(self):
        self.assertEqual(rsv.BEGIN_MODE, "IMMEDIATE", "production BEGIN_MODE must claim the write lock at BEGIN")
        results = [self.run_schedule() for _ in range(30)]
        matches = sum(1 for r in results if r == self.EXPECTED)
        EVIDENCE["M9_design_outcomes"] = {"matches": matches, "runs": 30, "expected": self.EXPECTED}
        self.assertEqual(matches, 30, results[:3])

    def test_m9_variant_outcome_is_different_and_stable(self):
        results = [self.run_schedule("DEFERRED") for _ in range(30)]
        differs = sum(1 for r in results if r != self.EXPECTED)
        EVIDENCE["M9_variant_outcomes"] = {"differs": differs, "runs": 30, "observed": results[0]}
        self.assertEqual(differs, 30)


class T38_11_ExhaustiveNoUnauthorisedMutation(unittest.TestCase):
    def test_all_sequences_length_3(self):
        s = enumerate_t38.enumerate_all(3)
        EVIDENCE["enumeration_len3"] = s
        self.assertEqual(s["I1_violations"], 0)
        self.assertEqual(s["I2_side_effect_on_reject"], 0)
        self.assertEqual(s["unexpected_errors"], 0)
        self.assertGreater(s["consumed_events"], 0)
        self.assertGreater(s["crash_raised"], 0)


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2)
    out = os.environ.get("T38_EVIDENCE")
    if out:
        with open(out, "w") as f:
            json.dump({"tests_run": res.result.testsRun, "failures": len(res.result.failures),
                       "errors": len(res.result.errors), "skipped": len(res.result.skipped),
                       "evidence": EVIDENCE}, f, indent=1, sort_keys=True, default=str)
    sys.exit(0 if res.result.wasSuccessful() else 1)
