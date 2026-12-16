#!/usr/bin/env python3
"""G2 ten rejection reasons: local offline model (Python stdlib sqlite3).

Not a G2 PASS. Scope and labels are stated in the README Task 35 section.
- Three local SQLite files stand in for controller store, witness, and simulated resource.
- Every rejection is decided BEFORE the first write in its transaction, so a rejection
  leaves all three files unchanged. The test suite verifies this with a state hash.
- The MAC key is a test key. It is not a credential.
- No real provider is called.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3

KEY = b"g2-local-model-test-key-not-a-credential"

# The ten rejection reasons (counted in G2).
TEN = [
    "FENCED",
    "WARRANT_BAD_MAC",
    "WARRANT_EFFECT_MISMATCH",
    "WARRANT_STALE_GEN",
    "WARRANT_ALREADY_CONSUMED",
    "EFFECT_HASH_MISMATCH",
    "EFFECT_UNKNOWN_RECONCILE_FIRST",
    "EFFECT_ABORTED",
    "RESOURCE_STALE_TOKEN",
    "WITNESS_BEHIND_LOCAL",
]
# Extra fail-closed codes. They are tested but not counted in the ten.
EXTRA = ["WARRANT_UNKNOWN", "EFFECT_IN_PROGRESS"]


class Reject(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _db(d: str, name: str) -> sqlite3.Connection:
    c = sqlite3.connect(os.path.join(d, name), isolation_level=None, timeout=60)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    return c


def wmac(wid: str, eid: str, ehash: str, gen: int) -> str:
    return hmac.new(KEY, f"{wid}|{eid}|{ehash}|{gen}".encode(), hashlib.sha256).hexdigest()


def _gen(c: sqlite3.Connection) -> int:
    return c.execute("SELECT gen FROM fence WHERE id=1").fetchone()[0]


def _res_max(r: sqlite3.Connection) -> int:
    return r.execute("SELECT max_tok FROM tok WHERE id=1").fetchone()[0]


def _wit_gen(w: sqlite3.Connection) -> int:
    return w.execute("SELECT gen FROM hw WHERE id=1").fetchone()[0]


def init(d: str) -> None:
    os.makedirs(d, exist_ok=True)
    c = _db(d, "store.db")
    c.execute("CREATE TABLE IF NOT EXISTS fence(id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER NOT NULL)")
    c.execute("INSERT OR IGNORE INTO fence(id,gen) VALUES(1,1)")
    c.execute(
        "CREATE TABLE IF NOT EXISTS warrants(wid TEXT PRIMARY KEY, eid TEXT NOT NULL, ehash TEXT NOT NULL,"
        " issued_gen INTEGER NOT NULL, mac TEXT NOT NULL,"
        " state TEXT NOT NULL CHECK(state IN ('ISSUED','CONSUMED')))"
    )
    c.execute(
        "CREATE TABLE IF NOT EXISTS effects(eid TEXT PRIMARY KEY, ehash TEXT NOT NULL,"
        " state TEXT NOT NULL CHECK(state IN ('INTENT','SENT','DONE','UNKNOWN','ABORTED')), result TEXT)"
    )
    c.close()
    w = _db(d, "witness.db")
    w.execute("CREATE TABLE IF NOT EXISTS hw(id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER NOT NULL)")
    w.execute("INSERT OR IGNORE INTO hw(id,gen) VALUES(1,1)")
    w.close()
    r = _db(d, "resource.db")
    r.execute("CREATE TABLE IF NOT EXISTS tok(id INTEGER PRIMARY KEY CHECK(id=1), max_tok INTEGER NOT NULL)")
    r.execute("INSERT OR IGNORE INTO tok(id,max_tok) VALUES(1,1)")
    r.execute(
        "CREATE TABLE IF NOT EXISTS applied(seq INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,"
        " payload TEXT NOT NULL, token INTEGER NOT NULL)"
    )
    r.close()


def issue(d: str, gen: int, wid: str, eid: str, ehash: str) -> None:
    s = _db(d, "store.db")
    s.execute("BEGIN IMMEDIATE")
    try:
        if _gen(s) != gen:
            raise Reject("FENCED")
        s.execute(
            "INSERT INTO warrants(wid,eid,ehash,issued_gen,mac,state) VALUES(?,?,?,?,?,'ISSUED')",
            (wid, eid, ehash, gen, wmac(wid, eid, ehash, gen)),
        )
        s.execute("COMMIT")
    except BaseException:
        if s.in_transaction:
            s.execute("ROLLBACK")
        raise
    finally:
        s.close()


def takeover(d: str) -> int:
    s = _db(d, "store.db")
    w = _db(d, "witness.db")
    r = _db(d, "resource.db")
    try:
        s.execute("BEGIN IMMEDIATE")
        local = _gen(s)
        wv = _wit_gen(w)
        rv = _res_max(r)
        target = max(local, wv, rv) + 1
        s.execute("UPDATE fence SET gen=? WHERE id=1", (target,))
        s.execute("COMMIT")
        w.execute("UPDATE hw SET gen=? WHERE id=1", (target,))
        r.execute("UPDATE tok SET max_tok=? WHERE id=1", (max(rv, target),))
        return target
    finally:
        s.close()
        w.close()
        r.close()


def open_controller(d: str, gen: int) -> int:
    """Read-only. Writes nothing, so a rejection here has no side effect."""
    s = _db(d, "store.db")
    w = _db(d, "witness.db")
    try:
        local = _gen(s)
        wv = _wit_gen(w)
    finally:
        s.close()
        w.close()
    if wv < local:
        raise Reject("WITNESS_BEHIND_LOCAL")
    if gen != local:
        raise Reject("FENCED")
    return local


def execute(d: str, gen: int, wid: str, eid: str, ehash: str) -> dict:
    """Single-use consumption of a warrant and one effect send. All rejections precede any write."""
    s = _db(d, "store.db")
    s.execute("BEGIN IMMEDIATE")
    try:
        if _gen(s) != gen:
            raise Reject("FENCED")
        row = s.execute(
            "SELECT eid,ehash,issued_gen,mac,state FROM warrants WHERE wid=?", (wid,)
        ).fetchone()
        if row is None:
            raise Reject("WARRANT_UNKNOWN")
        weid, wh, wg, wm, wst = row
        if not hmac.compare_digest(wm, wmac(wid, weid, wh, wg)):
            raise Reject("WARRANT_BAD_MAC")
        if wg != gen:
            raise Reject("WARRANT_STALE_GEN")
        if (weid, wh) != (eid, ehash):
            raise Reject("WARRANT_EFFECT_MISMATCH")
        if wst != "ISSUED":
            raise Reject("WARRANT_ALREADY_CONSUMED")
        e = s.execute("SELECT ehash,state,result FROM effects WHERE eid=?", (eid,)).fetchone()
        if e is not None:
            if e[0] != ehash:
                raise Reject("EFFECT_HASH_MISMATCH")
            if e[1] == "UNKNOWN":
                raise Reject("EFFECT_UNKNOWN_RECONCILE_FIRST")
            if e[1] == "ABORTED":
                raise Reject("EFFECT_ABORTED")
            if e[1] in ("INTENT", "SENT"):
                raise Reject("EFFECT_IN_PROGRESS")
            if e[1] == "DONE":
                s.execute("UPDATE warrants SET state='CONSUMED' WHERE wid=?", (wid,))
                s.execute("COMMIT")
                return {"status": "EXISTING_DONE", "result": e[2]}
        r = _db(d, "resource.db")
        try:
            # Read-only pre-flight. A resource that was fenced ahead of this token rejects here.
            if gen < _res_max(r):
                raise Reject("RESOURCE_STALE_TOKEN")
        finally:
            r.close()
        # Every check has passed. Writes start here.
        s.execute("UPDATE warrants SET state='CONSUMED' WHERE wid=?", (wid,))
        s.execute("INSERT INTO effects(eid,ehash,state,result) VALUES(?,?,'INTENT',NULL)", (eid, ehash))
        s.execute("UPDATE effects SET state='SENT' WHERE eid=?", (eid,))
        r = _db(d, "resource.db")
        try:
            r.execute("BEGIN IMMEDIATE")
            n = r.execute("SELECT COUNT(*) FROM applied WHERE key=?", (eid,)).fetchone()[0] + 1
            result = f"applied:{eid}:{n}"
            r.execute("INSERT INTO applied(key,payload,token) VALUES(?,?,?)", (eid, ehash, gen))
            r.execute("COMMIT")
        finally:
            r.close()
        s.execute("UPDATE effects SET state='DONE', result=? WHERE eid=?", (result, eid))
        s.execute("COMMIT")
        return {"status": "DONE", "result": result}
    except BaseException:
        if s.in_transaction:
            s.execute("ROLLBACK")
        raise
    finally:
        s.close()


# ---- test seeding helpers (not controller paths) ------------------------------------------
def tamper_mac(d: str, wid: str) -> None:
    c = _db(d, "store.db")
    c.execute("UPDATE warrants SET mac='0' || substr(mac,2) WHERE wid=?", (wid,))
    c.close()


def seed_effect(d: str, eid: str, ehash: str, state: str) -> None:
    c = _db(d, "store.db")
    c.execute("INSERT INTO effects(eid,ehash,state,result) VALUES(?,?,?,NULL)", (eid, ehash, state))
    c.close()


def set_witness(d: str, gen: int) -> None:
    c = _db(d, "witness.db")
    c.execute("UPDATE hw SET gen=? WHERE id=1", (gen,))
    c.close()


def res_fence(d: str, token: int) -> None:
    c = _db(d, "resource.db")
    c.execute("UPDATE tok SET max_tok=? WHERE id=1 AND max_tok<?", (token, token))
    c.close()


def snapshot(d: str) -> str:
    """Hash of the full logical content of all three files."""
    h = hashlib.sha256()
    for name in ("store.db", "witness.db", "resource.db"):
        c = sqlite3.connect(os.path.join(d, name))
        for line in c.iterdump():
            h.update(line.encode() + b"\n")
        c.close()
    return h.hexdigest()


def applied_count(d: str, eid: str) -> int:
    c = _db(d, "resource.db")
    n = c.execute("SELECT COUNT(*) FROM applied WHERE key=?", (eid,)).fetchone()[0]
    c.close()
    return n
