#!/usr/bin/env python3
"""Task 36: differential test, G3 (Task 34 two-layer SQLite model) vs G2 (Task 35 ten-reason model).

Assumption (stated in the report): the workspace has no G3 definition. G3 is taken as the Task 34
two-layer transaction model, and G2 as the Task 35 ten-reason model.

Each case runs the same scenario on both implementations through one adapter interface.
Compared per case and world:
  D1 decision: the same reason code, or ACCEPT in the clean world.
  D2 side effect: the state hash of store, witness and resource files is unchanged on reject.
Adapters only translate calls. No rule of either model is changed here.
The differential is a report: it exits 0 and records every agreement and divergence.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "t34"))
sys.path.insert(0, os.path.join(HERE, "..", "g2"))
import t34  # noqa: E402
import g2_model as G2  # noqa: E402

ROOT = "/var/tmp/g3g2x"
FILES = ("store.db", "witness.db", "resource.db")


def snapshot(d):
    h = hashlib.sha256()
    for name in FILES:
        c = sqlite3.connect(os.path.join(d, name))
        for line in c.iterdump():
            h.update(line.encode() + b"\n")
        c.close()
    return h.hexdigest()


def _sql(d, name, sql, args=()):
    c = sqlite3.connect(os.path.join(d, name), isolation_level=None, timeout=60)
    c.execute(sql, args)
    c.close()


class G3Adapter:
    """Task 34 two-layer model (t34.py)."""

    name = "G3_T34"

    def __init__(self, d):
        self.d = d
        info = t34.bootstrap(d)  # creates store.db, witness.db, resource.db, gen 1
        self.store = info["store"]
        self.wit = info["witness"]
        self.res = info["resource"]

    def _rej(self, fn):
        try:
            return fn()
        except t34.Reject as r:
            return ("REJECT", r.code)

    def issue(self, gen, wid, eid, h):
        return self._rej(lambda: (t34.Controller(self.store, self.res, self.wit, gen).issue(wid, eid, h), ("ACCEPT", None))[1])

    def run(self, gen, wid, eid, h):
        # Task 37: t34 raises RESOURCE_STALE_TOKEN natively. No status-dict translation is needed.
        return self._rej(lambda: ("ACCEPT", t34.Controller(self.store, self.res, self.wit, gen).run(wid, eid, h)))

    def takeover(self):
        t34.takeover(self.store, self.wit, self.res)

    def tamper(self, wid):
        _sql(self.d, "store.db", "UPDATE warrants SET mac='0' || substr(mac,2) WHERE warrant_id=?", (wid,))

    def seed(self, eid, h, state):
        _sql(self.d, "store.db",
             "INSERT INTO effects(effect_id,effect_hash,state,warrant_id,gen,result) VALUES(?,?,?,'WSEED',1,NULL)",
             (eid, h, state))

    def res_fence(self, token):
        self.res.fence(token)

    def set_witness(self, gen):
        _sql(self.d, "witness.db", "UPDATE hw SET gen=? WHERE id=1", (gen,))

    def open(self, gen):
        return self._rej(lambda: (t34.open_controller(self.store, self.wit, self.res, gen), ("ACCEPT", None))[1])


class G2Adapter:
    """Task 35 ten-reason model (g2_model.py)."""

    name = "G2_T35"

    def __init__(self, d):
        self.d = d
        G2.init(d)

    def _rej(self, fn):
        try:
            return fn()
        except G2.Reject as r:
            return ("REJECT", r.code)

    def issue(self, gen, wid, eid, h):
        return self._rej(lambda: (G2.issue(self.d, gen, wid, eid, h), ("ACCEPT", None))[1])

    def run(self, gen, wid, eid, h):
        return self._rej(lambda: ("ACCEPT", G2.execute(self.d, gen, wid, eid, h)))

    def takeover(self):
        G2.takeover(self.d)

    def tamper(self, wid):
        G2.tamper_mac(self.d, wid)

    def seed(self, eid, h, state):
        G2.seed_effect(self.d, eid, h, state)

    def res_fence(self, token):
        G2.res_fence(self.d, token)

    def set_witness(self, gen):
        G2.set_witness(self.d, gen)

    def open(self, gen):
        return self._rej(lambda: ("ACCEPT", G2.open_controller(self.d, gen)))


ADAPTERS = [G3Adapter, G2Adapter]


# ---- shared scenario base --------------------------------------------------------------
def base(a):
    a.issue(1, "W1", "E1", "H1")


def s_base(a, defect):
    base(a)


def s_fenced(a, defect):
    base(a)
    if defect:
        a.takeover()


def s_badmac(a, defect):
    base(a)
    if defect:
        a.tamper("W1")


def s_stale(a, defect):
    base(a)
    if defect:
        a.takeover()


def s_consumed(a, defect):
    base(a)
    if defect:
        a.run(1, "W1", "E1", "H1")


def s_hash(a, defect):
    base(a)
    a.issue(1, "W2", "E1", "H2")
    if defect:
        a.run(1, "W1", "E1", "H1")


def s_unknown(a, defect):
    base(a)
    a.issue(1, "W2", "E1", "H1")
    if defect:
        a.seed("E1", "H1", "UNKNOWN")


def s_aborted(a, defect):
    base(a)
    a.issue(1, "W2", "E1", "H1")
    if defect:
        a.seed("E1", "H1", "ABORTED")


def s_inprog(a, defect):
    base(a)
    a.issue(1, "W2", "E1", "H1")
    if defect:
        a.seed("E1", "H1", "SENT")


def s_res(a, defect):
    base(a)
    if defect:
        a.res_fence(5)


def s_wit(a, defect):
    base(a)
    a.takeover()
    if defect:
        a.set_witness(1)


def s_unk(a, defect):
    base(a)
    if not defect:
        a.issue(1, "W9", "E9", "H9")


# (code, setup, action(adapter, defect) -> (outcome, writes_expected_in_clean))
CASES = [
    ("FENCED", s_fenced, lambda a, df: a.run(1, "W1", "E1", "H1"), True),
    ("WARRANT_BAD_MAC", s_badmac, lambda a, df: a.run(1, "W1", "E1", "H1"), True),
    ("WARRANT_EFFECT_MISMATCH", s_base, lambda a, df: a.run(1, "W1", "E2" if df else "E1", "H1"), True),
    ("WARRANT_STALE_GEN", s_stale, lambda a, df: a.run(2 if df else 1, "W1", "E1", "H1"), True),
    ("WARRANT_ALREADY_CONSUMED", s_consumed, lambda a, df: a.run(1, "W1", "E1", "H1"), True),
    ("EFFECT_HASH_MISMATCH", s_hash, lambda a, df: a.run(1, "W2", "E1", "H2"), True),
    ("EFFECT_UNKNOWN_RECONCILE_FIRST", s_unknown, lambda a, df: a.run(1, "W2", "E1", "H1"), True),
    ("EFFECT_ABORTED", s_aborted, lambda a, df: a.run(1, "W2", "E1", "H1"), True),
    ("RESOURCE_STALE_TOKEN", s_res, lambda a, df: a.run(1, "W1", "E1", "H1"), True),
    ("WITNESS_BEHIND_LOCAL", s_wit, lambda a, df: a.open(2), False),
    ("WARRANT_UNKNOWN", s_unk, lambda a, df: a.run(1, "W9", "E9", "H9"), True),
    ("EFFECT_IN_PROGRESS", s_inprog, lambda a, df: a.run(1, "W2", "E1", "H1"), True),
]


def run_one(adapter_cls, setup, action, defect, tag):
    d = tempfile.mkdtemp(prefix=f"{tag}_", dir=ROOT)
    a = adapter_cls(d)
    setup(a, defect)
    before = snapshot(d)
    outcome = action(a, defect)
    after = snapshot(d)
    return {"outcome": outcome, "state_changed": after != before}


def main():
    os.makedirs(ROOT, exist_ok=True)
    rows = []
    agree = 0
    diverge = []
    for code, setup, action, writes in CASES:
        for defect in (True, False):
            world = "defect" if defect else "clean"
            per = {}
            for cls in ADAPTERS:
                per[cls.name] = run_one(cls, setup, action, defect, f"{code}_{world}_{cls.name}")
            if defect:
                expected = ("REJECT", code)
            else:
                expected = ("ACCEPT", None)
            row = {"reason": code, "world": world, "expected": list(expected), "models": {}}
            ok = True
            for name, r in per.items():
                decision_ok = (r["outcome"][0] == expected[0]) and (not defect or r["outcome"][1] == code)
                side_ok = (not defect) or (not r["state_changed"]) if defect else True
                row["models"][name] = {
                    "outcome": list(r["outcome"][:2]) if r["outcome"][0] == "REJECT" else ["ACCEPT", None],
                    "decision_matches_spec": decision_ok,
                    "state_changed": r["state_changed"],
                    "side_effect_free": side_ok if defect else None,
                }
                ok = ok and decision_ok and side_ok
            row["agree"] = ok
            if ok:
                agree += 1
            else:
                diverge.append(f"{code}/{world}")
            rows.append(row)
    summary = {
        "assumption": "G3 = Task 34 two-layer model (t34.py); G2 = Task 35 ten-reason model (g2_model.py)",
        "cases_total": len(rows),
        "agree": agree,
        "diverge": diverge,
        "rows": rows,
    }
    out = os.environ.get("G3G2_EVIDENCE")
    if out:
        with open(out, "w") as f:
            json.dump(summary, f, indent=1, sort_keys=True, ensure_ascii=False)
    print(json.dumps({"cases_total": summary["cases_total"], "agree": agree, "diverge": diverge}))
    for r in rows:
        flags = {k: (v["decision_matches_spec"], v["side_effect_free"], v["state_changed"]) for k, v in r["models"].items()}
        print(f'{r["reason"]:32s} {r["world"]:6s} agree={r["agree"]} {flags}')
    shutil.rmtree(ROOT, ignore_errors=True)


if __name__ == "__main__":
    main()
