#!/usr/bin/env python3
"""G2 ten rejection reasons: differential tests.

For each reason there are two worlds built from the same steps:
- defect world: the single condition that should trigger the reason is present.
  Assert: exact reason code raised, AND the full state hash (store, witness, resource) is unchanged.
- clean world: the condition is absent. Assert: the same action succeeds
  (and writes, where a write is expected). This shows the reason is specific, not a blanket refusal.
Deterministic: no sleep, no threads, no randomness.
"""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import g2_model as G  # noqa: E402

ROOT = "/var/tmp/g2x"
RESULTS = []
COVERED = {}


def fresh():
    os.makedirs(ROOT, exist_ok=True)
    d = tempfile.mkdtemp(prefix="g2_", dir=ROOT)
    G.init(d)
    G.issue(d, 1, "W1", "E1", "H1")
    return d


def _noop(d, defect):
    pass


CASES = []


def case(code, setup, action, writes=True):
    CASES.append((code, setup, action, writes))


# 1 FENCED: the controller generation is stale (store moved on).
def s_fenced(d, defect):
    if defect:
        G.takeover(d)


case("FENCED", s_fenced, lambda d, defect: G.execute(d, 1, "W1", "E1", "H1"))

# 2 WARRANT_BAD_MAC: warrant MAC does not verify.
def s_badmac(d, defect):
    if defect:
        G.tamper_mac(d, "W1")


case("WARRANT_BAD_MAC", s_badmac, lambda d, defect: G.execute(d, 1, "W1", "E1", "H1"))

# 3 WARRANT_EFFECT_MISMATCH: warrant is bound to E1, request names E2.
case(
    "WARRANT_EFFECT_MISMATCH",
    _noop,
    lambda d, defect: G.execute(d, 1, "W1", "E2" if defect else "E1", "H1"),
)


# 4 WARRANT_STALE_GEN: warrant was issued in gen 1, executed in gen 2.
def s_stale(d, defect):
    if defect:
        G.takeover(d)


case(
    "WARRANT_STALE_GEN",
    s_stale,
    lambda d, defect: G.execute(d, 2 if defect else 1, "W1", "E1", "H1"),
)


# 5 WARRANT_ALREADY_CONSUMED: the same warrant is presented a second time.
def s_consumed(d, defect):
    if defect:
        G.execute(d, 1, "W1", "E1", "H1")


case("WARRANT_ALREADY_CONSUMED", s_consumed, lambda d, defect: G.execute(d, 1, "W1", "E1", "H1"))


# 6 EFFECT_HASH_MISMATCH: E1 was executed with H1, a second warrant binds E1 to H2.
def s_hash(d, defect):
    G.issue(d, 1, "W2", "E1", "H2")
    if defect:
        G.execute(d, 1, "W1", "E1", "H1")


case("EFFECT_HASH_MISMATCH", s_hash, lambda d, defect: G.execute(d, 1, "W2", "E1", "H2"))


# 7 EFFECT_UNKNOWN_RECONCILE_FIRST: effect is UNKNOWN (state seeded; the fault path is Task 34).
def s_unknown(d, defect):
    G.issue(d, 1, "W2", "E1", "H1")
    if defect:
        G.seed_effect(d, "E1", "H1", "UNKNOWN")


case("EFFECT_UNKNOWN_RECONCILE_FIRST", s_unknown, lambda d, defect: G.execute(d, 1, "W2", "E1", "H1"))


# 8 EFFECT_ABORTED: terminal state.
def s_aborted(d, defect):
    G.issue(d, 1, "W2", "E1", "H1")
    if defect:
        G.seed_effect(d, "E1", "H1", "ABORTED")


case("EFFECT_ABORTED", s_aborted, lambda d, defect: G.execute(d, 1, "W2", "E1", "H1"))


# 9 RESOURCE_STALE_TOKEN: the resource was fenced ahead by a newer owner whose store this controller cannot see.
def s_res(d, defect):
    if defect:
        G.res_fence(d, 5)


case("RESOURCE_STALE_TOKEN", s_res, lambda d, defect: G.execute(d, 1, "W1", "E1", "H1"))


# 10 WITNESS_BEHIND_LOCAL: the witness was rolled back below the local store (open path, read-only).
def s_wit(d, defect):
    G.takeover(d)  # store gen 2, witness gen 2
    if defect:
        G.set_witness(d, 1)


case("WITNESS_BEHIND_LOCAL", s_wit, lambda d, defect: G.open_controller(d, 2), writes=False)


# Extra (not counted in the ten): warrant unknown.
def s_unk(d, defect):
    if not defect:
        G.issue(d, 1, "W9", "E9", "H9")


case("WARRANT_UNKNOWN", s_unk, lambda d, defect: G.execute(d, 1, "W9", "E9", "H9"))


# Extra (not counted in the ten): effect in progress (seeded SENT).
def s_prog(d, defect):
    G.issue(d, 1, "W2", "E1", "H1")
    if defect:
        G.seed_effect(d, "E1", "H1", "SENT")


case("EFFECT_IN_PROGRESS", s_prog, lambda d, defect: G.execute(d, 1, "W2", "E1", "H1"))


class A_G2Differential(unittest.TestCase):
    def test_all_cases(self):
        for code, setup, action, writes in CASES:
            for defect in (True, False):
                label = f"{code}/{'defect' if defect else 'clean'}"
                with self.subTest(case=label):
                    d = fresh()
                    setup(d, defect)
                    before = G.snapshot(d)
                    if defect:
                        with self.assertRaises(G.Reject) as cm:
                            action(d, True)
                        self.assertEqual(cm.exception.code, code)
                        after = G.snapshot(d)
                        self.assertEqual(after, before, "rejection changed state")
                        COVERED[code] = COVERED.get(code, 0) + 1
                        RESULTS.append({"reason": code, "world": "defect", "raised": cm.exception.code,
                                        "state_hash_unchanged": after == before, "verdict": "PASS"})
                    else:
                        out = action(d, False)
                        after = G.snapshot(d)
                        if writes:
                            self.assertNotEqual(after, before, "clean action did not write")
                        RESULTS.append({"reason": code, "world": "clean", "accepted": True,
                                        "result": out if isinstance(out, dict) else str(out),
                                        "state_changed": after != before, "verdict": "PASS"})


class B_G2Coverage(unittest.TestCase):
    def test_each_of_ten_has_a_defect_test(self):
        for code in G.TEN:
            self.assertGreaterEqual(COVERED.get(code, 0), 1, code)

    def test_no_code_outside_the_declared_set(self):
        for code in COVERED:
            self.assertIn(code, G.TEN + G.EXTRA)


class C_G2NoDoubleEffect(unittest.TestCase):
    def test_rejected_second_attempts_never_apply(self):
        d = fresh()
        G.execute(d, 1, "W1", "E1", "H1")
        for _ in range(3):
            with self.assertRaises(G.Reject):
                G.execute(d, 1, "W1", "E1", "H1")
        self.assertEqual(G.applied_count(d, "E1"), 1)


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=1)
    ev = {
        "tests_run": res.result.testsRun,
        "failures": len(res.result.failures),
        "errors": len(res.result.errors),
        "skipped": len(res.result.skipped),
        "ten": G.TEN,
        "extra": G.EXTRA,
        "covered_defect_runs": COVERED,
        "cases": RESULTS,
    }
    out = os.environ.get("G2_EVIDENCE")
    if out:
        with open(out, "w") as f:
            json.dump(ev, f, indent=1, sort_keys=True, ensure_ascii=False)
    sys.exit(0 if res.result.wasSuccessful() else 1)
