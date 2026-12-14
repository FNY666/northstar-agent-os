"""v13.8 -- the self-improvement loop: the gap tracker.

The rule the tracker enforces:

> A gap is only closed by a **measured** capability plus a **test**, not by
> a note.

So the tracker's contract is mechanical, and the test checks it:

  * every gap record is machine-readable JSONL;
  * a gap marked CLOSED names a test that **actually exists** in the
    suite -- a gap whose test was renamed or deleted reverts to OPEN;
  * an OPEN gap is visible and ranked, so the next capability is chosen by
    measurement rather than by taste.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, work

GAPS = work("gaps.jsonl")
TRACKER = work("gap_tracker.py")
SEED = work("seed_gaps.py")
CASES = os.path.join(BASE, "tests", "cases")


def register(item):
    item("v13.gap.records", "v13.8 self-improvement",
         "the gap log exists and every record is well-formed JSONL",
         gap_records)
    item("v13.gap.closure.needs.test", "v13.8 self-improvement",
         "a CLOSED gap must name a test that exists in the suite",
         gap_closure)
    item("v13.gap.ranking", "v13.8 self-improvement",
         "the tracker ranks the open gaps and reports the counts",
         gap_ranking)


def _records():
    if not os.path.exists(GAPS):
        return None
    recs = []
    bad = []
    for i, line in enumerate(open(GAPS, errors="replace"), 1):
        line = line.strip()
        if not line:
            continue
        try:
            recs.append(json.loads(line))
        except ValueError as e:
            bad.append("line %d: %s" % (i, e))
    return recs, bad


def _test_names():
    names = set()
    for fn in sorted(os.listdir(CASES)):
        if not fn.endswith(".py"):
            continue
        src = open(os.path.join(CASES, fn), errors="replace").read()
        for m in re.finditer(r'item\(\s*"([^"]+)"', src):
            names.add(m.group(1))
    return names


def gap_records():
    r = _records()
    if r is None:
        return False, "missing %s" % GAPS
    recs, bad = r
    lines = ["gaps: %d   malformed lines: %d" % (len(recs), len(bad))]
    lines.extend(bad[:10])
    required = ("id", "gate", "missing", "status")
    missing_fields = []
    for g in recs:
        for f in required:
            if f not in g:
                missing_fields.append("%s lacks %r" % (g.get("id", "?"), f))
    lines.append("records missing a required field: %d" % len(missing_fields))
    lines.extend(missing_fields[:10])
    ok = (not bad) and (not missing_fields) and len(recs) > 0
    return ok, "\n".join(lines)


def gap_closure():
    r = _records()
    if r is None:
        return False, "missing %s" % GAPS
    recs, _ = r
    known = _test_names()
    lines = ["known tests: %d" % len(known)]
    bad = []
    nclosed = 0
    for g in recs:
        cb = g.get("closed_by", "")
        if not cb:
            continue
        nclosed += 1
        if cb not in known:
            bad.append("%s claims closed_by=%r which is not a registered test"
                       % (g.get("id"), cb))
    lines.append("gaps claiming CLOSED: %d   invalid: %d" % (nclosed, len(bad)))
    lines.extend(bad[:15])
    return (not bad), "\n".join(lines)


def gap_ranking():
    if not os.path.exists(TRACKER):
        return False, "missing %s" % TRACKER
    rc, out = run([sys.executable, TRACKER, "list"], timeout=600)
    lines = ["$ python3 gap_tracker.py list", "rc=%d" % rc] + \
        out.strip().split("\n")[:50]
    ok = ("gaps," in out) and ("open" in out) and ("closed-and-verified" in out)
    if not ok:
        lines.append("VIOLATION: the tracker did not report its counts")
    return ok, "\n".join(lines)
