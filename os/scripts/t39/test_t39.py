#!/usr/bin/env python3
"""Task 39: root cause and deterministic replay of the Task 34 M9 survivor (BEGIN IMMEDIATE -> DEFERRED).

Run against the original code:   python3 test_t39.py
Run against the M9 mutant:       T39_T34=/var/tmp/t39/m9 python3 test_t39.py
The test file never changes between the two runs. Only the module directory does.

Oracle (holder-commit): the transaction that takes the write lock at BEGIN (the first actor
resumed in the schedule) must commit when no other transaction has committed first. This is what
BEGIN IMMEDIATE is for. A concurrent transaction must not be able to make the holder's COMMIT fail.
Safety (at most one success, applied <= 1) is checked separately. M9 is expected to pass it.
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import schedule as S  # noqa: E402

t34 = S.t34
EVIDENCE = {}
NAMES = {"X": "W1", "Y": "W2"}
FIXED_ORDER = ["X", "Y", "X", "Y"]  # holder X reads; competitor Y reads; X writes and commits; Y finishes


def holder_done(r, holder):
    return r["outcomes"][holder] == ["OK", "DONE"]


class T39_03_Determinism(unittest.TestCase):
    def test_fixed_schedule_outcome_is_identical_across_30_runs(self):
        seen = set()
        for i in range(30):
            r = S.run_schedule(NAMES, FIXED_ORDER, points=("after_reads",), tag="t39_03")
            seen.add(json.dumps({k: S.summarize(v) for k, v in r["outcomes"].items()}, sort_keys=True)
                     + json.dumps(r["points"], sort_keys=True) + str(r["applied"]))
        EVIDENCE["T39_03_distinct_outcomes_over_30_runs"] = len(seen)
        self.assertEqual(len(seen), 1, seen)


class T39_04_CorrectImplementationFixedSchedule(unittest.TestCase):
    def test_holder_commits_and_competitor_is_refused_30_of_30(self):
        ok = 0
        rows = []
        for i in range(30):
            r = S.run_schedule(NAMES, FIXED_ORDER, points=("after_reads",), tag="t39_04")
            competitor_refused_before_read = (
                # Task 40: contention is now the structured RESOURCE_BUSY reject (was an uncaught
                # SQLITE_ERROR). The refusal is unchanged: no read by the competitor, no mutation.
                list(r["outcomes"]["Y"]) == ["REJECT", "RESOURCE_BUSY"] and r["points"]["Y"] == []
            )
            if holder_done(r, "X") and r["applied"] == 1 and competitor_refused_before_read:
                ok += 1
            rows.append({"X": S.summarize(r["outcomes"]["X"]), "Y": S.summarize(r["outcomes"]["Y"]),
                         "applied": r["applied"], "points": r["points"]})
        EVIDENCE["T39_04_fixed_schedule_rows_first"] = rows[0]
        EVIDENCE["T39_04_pass_count"] = ok
        self.assertEqual(ok, 30)


class T39_05_M9CounterexampleDetection(unittest.TestCase):
    def test_fixed_counterexample_holder_commit_30_of_30(self):
        holder_ok = 0
        rows = []
        for i in range(30):
            r = S.run_schedule(NAMES, FIXED_ORDER, points=("after_reads",), tag="t39_05")
            if holder_done(r, "X"):
                holder_ok += 1
            rows.append({"X": S.summarize(r["outcomes"]["X"]), "Y": S.summarize(r["outcomes"]["Y"]),
                         "applied": r["applied"]})
        EVIDENCE["T39_05_fixed_counterexample_rows_first"] = rows[0]
        EVIDENCE["T39_05_holder_committed_count"] = holder_ok
        self.assertEqual(holder_ok, 30, "holder aborted by a concurrent reader: " + json.dumps(rows[0]))

    def test_all_interleavings_three_actors_holder_commit(self):
        names = {"A": "W1", "B": "W2", "C": "W3"}
        points = ("after_reads", "after_write")
        total = 0
        holder_viol = []
        for order in S.interleavings(list(names), points):
            total += 1
            # The first actor in the schedule takes the lock first, so it is the holder.
            holder = order[0]
            r = S.run_schedule(names, list(order), points=points, tag="t39_05x")
            if not holder_done(r, holder):
                holder_viol.append({"order": "".join(order), "holder": holder,
                                    "outcomes": {k: S.summarize(v) for k, v in r["outcomes"].items()}})
        EVIDENCE["T39_05_interleavings_total"] = total
        EVIDENCE["T39_05_holder_commit_violations"] = len(holder_viol)
        EVIDENCE["T39_05_holder_commit_violation_examples"] = holder_viol[:3]
        self.assertEqual(total, 1680)
        self.assertEqual(len(holder_viol), 0, "examples: " + json.dumps(holder_viol[:2]))


class T39_05s_SafetyAllInterleavings(unittest.TestCase):
    """Separate from the holder oracle. At most one success and at most one applied mutation."""

    def test_safety_three_actors_all_interleavings(self):
        names = {"A": "W1", "B": "W2", "C": "W3"}
        points = ("after_reads", "after_write")
        total = 0
        viol = []
        for order in S.interleavings(list(names), points):
            total += 1
            r = S.run_schedule(names, list(order), points=points, tag="t39_safe")
            successes = sum(1 for v in r["outcomes"].values() if v == ["OK", "DONE"])
            if successes > 1 or r["applied"] > 1 or (successes == 1 and r["applied"] != 1):
                viol.append({"order": "".join(order), "outcomes": r["outcomes"], "applied": r["applied"]})
        EVIDENCE["T39_05s_safety_interleavings_total"] = total
        EVIDENCE["T39_05s_safety_violations"] = len(viol)
        self.assertEqual(len(viol), 0, json.dumps(viol[:2]))


class T39_06_LegalPathsProductionTimeout(unittest.TestCase):
    """Legal, non-overlapping paths with the production busy timeout (60 s) and the original _conn.
    No contention is created, so the timeout is never reached. The check: no spurious rejection and
    no unexpected error on legal sequential work, with the module under test as configured."""

    def test_legal_sequential_flow(self):
        d = S.new_world("t39_06")  # uses the no-wait connection for setup only
        store = os.path.join(d, "store.db")
        res = t34.Resource(os.path.join(d, "resource.db"), dedupe=True)
        ctl = t34.Controller(store, res, None, 1)
        out = {}
        out["W1"] = ctl.run("W1", "E1", "H1")["status"]  # DONE
        out["W2_same_effect"] = ctl.run("W2", "E1", "H1")["status"]  # EXISTING_DONE, no send
        ctl.issue("W4", "E2", "H2")
        out["W4_new_effect"] = ctl.run("W4", "E2", "H2")["status"]  # DONE
        try:
            ctl.run("W1", "E1", "H1")
            out["W1_replay"] = "NO_REJECT"
        except t34.Reject as e:
            out["W1_replay"] = e.code
        EVIDENCE["T39_06_legal_flow"] = out
        self.assertEqual(out["W1"], "DONE")
        self.assertEqual(out["W2_same_effect"], "EXISTING_DONE")
        self.assertEqual(out["W4_new_effect"], "DONE")
        self.assertEqual(out["W1_replay"], "WARRANT_ALREADY_CONSUMED")
        self.assertEqual(res.counts("E1")["applied"], 1)
        self.assertEqual(res.counts("E2")["applied"], 1)


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2)
    EVIDENCE["module_under_test"] = os.path.abspath(S.T34_DIR)
    out = os.environ.get("T39_EVIDENCE")
    if out:
        with open(out, "w") as f:
            json.dump({"tests_run": res.result.testsRun, "failures": len(res.result.failures),
                       "errors": len(res.result.errors), "skipped": len(res.result.skipped),
                       "evidence": EVIDENCE}, f, indent=1, sort_keys=True, default=str)
    sys.exit(0 if res.result.wasSuccessful() else 1)
