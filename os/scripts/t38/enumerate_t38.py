#!/usr/bin/env python3
"""Task 38: exhaustive enumeration of operation sequences over one reservation ledger.

Every protocol operation is one SQLite transaction. Sequential execution of transactions is
exactly the set of serialisations, so enumerating all sequences of length N covers the
transaction-level interleavings of the model (single-thread; no timing involved).

After EVERY operation the script checks:
  I1 invariants (rsv.violations) hold: no unauthorised, stale, expired, duplicate or partial mutation.
  I2 a REJECTED or crashed operation leaves the whole file byte-identical (state hash unchanged).
Each CRASH operation raises inside the atomic boundary, so it must roll back completely.
"""
import itertools
import json
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rsv  # noqa: E402

OPS = ["R1", "R2", "R3", "ADV2", "ADV3", "C1", "C2", "C3", "REL1", "CRASH1", "TICK", "RECL1"]


class Boom(RuntimeError):
    pass


def _state_hash(c):
    import hashlib

    h = hashlib.sha256()
    for line in c.iterdump():
        h.update(line.encode() + b"\n")
    return h.hexdigest()


def run_seq(seq, stats):
    c = sqlite3.connect(":memory:", isolation_level=None)
    c.execute("PRAGMA foreign_keys=OFF")
    for s in rsv.SCHEMA:
        c.execute(s)
    c.execute("INSERT INTO epoch(id,value) VALUES(1,1)")
    now = 3
    for op in seq:
        before = _state_hash(c)
        outcome = None
        raised = False
        try:
            if op == "R1":
                outcome = rsv.reserve(c, "r1", "E1", "H1", 1, 5)
            elif op == "R2":
                outcome = rsv.reserve(c, "r2", "E1", "H1", 2, 5)
            elif op == "R3":
                outcome = rsv.reserve(c, "r3", "E2", "H2", 1, 5)
            elif op == "ADV2":
                outcome = rsv.advance_epoch(c, 2)
            elif op == "ADV3":
                outcome = rsv.advance_epoch(c, 3)
            elif op == "C1":
                outcome = rsv.consume(c, "r1", now)
            elif op == "C2":
                outcome = rsv.consume(c, "r2", now)
            elif op == "C3":
                outcome = rsv.consume(c, "r3", now)
            elif op == "REL1":
                outcome = rsv.release(c, "r1")
            elif op == "RECL1":
                outcome = rsv.reclaim(c, "r1", now)
            elif op == "TICK":
                now = 7
                outcome = ("TICKED", now)
            elif op == "CRASH1":
                def boom(point):
                    raise Boom(point)

                try:
                    outcome = rsv.consume(c, "r1", now, hook=boom)
                except Boom:
                    raised = True
                    stats["crash_raised"] += 1
        except Exception as e:  # any unexpected storage error is recorded, never ignored
            stats["unexpected_errors"] += 1
            outcome = ("ERROR", type(e).__name__)
        stats["ops"] += 1
        if outcome and outcome[0] == "CONSUMED":
            stats["consumed_events"] += 1
        if raised or (outcome and outcome[0] in ("REJECTED", "ERROR")):
            if _state_hash(c) != before:
                stats["I2_side_effect_on_reject"] += 1
            else:
                stats["rejected_or_crashed_no_change"] += 1
        v = rsv.violations(c)
        if v:
            stats["I1_violations"] += len(v)
            stats["violation_labels"].update(v)
            c.close()
            return False
    c.close()
    return True


def enumerate_all(length):
    stats = {
        "length": length,
        "sequences": 0,
        "ops": 0,
        "consumed_events": 0,
        "crash_raised": 0,
        "rejected_or_crashed_no_change": 0,
        "I1_violations": 0,
        "I2_side_effect_on_reject": 0,
        "unexpected_errors": 0,
        "violation_labels": {},
    }
    from collections import Counter

    labels = Counter()
    stats["violation_labels"] = labels
    for seq in itertools.product(OPS, repeat=length):
        stats["sequences"] += 1
        run_seq(seq, stats)
    stats["violation_labels"] = dict(labels)
    stats["unexpected_errors"] = stats["unexpected_errors"]
    return stats


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    out = sys.argv[2] if len(sys.argv) > 2 else None
    s = enumerate_all(n)
    print(json.dumps(s, sort_keys=True))
    if out:
        with open(out, "w") as f:
            json.dump(s, f, indent=1, sort_keys=True)
