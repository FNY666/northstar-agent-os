#!/usr/bin/env python3
"""Task 38: resource-side reservation and atomic consumption (model).

Protocol: RESERVED -> CONSUMED | RELEASED | INVALIDATED.
- A reservation is not execution authority. Consumption is the only transition that writes a
  protected local mutation, and it re-verifies the fence inside the same transaction.
- The consumption record, the reservation state change, and the protected mutation are written in
  ONE SQLite transaction (BEGIN IMMEDIATE ... COMMIT). Nothing is checked outside the boundary and
  then executed later.
- Rejections are decided before the first write, so they leave the file unchanged.

Scope of atomicity (stated, not generalised): it holds only when the reservation ledger and the
protected mutation live in the same SQLite file. An external resource without a transactional
reservation primitive is outside this model (BLOCKED, see README Task 38).

Clock: `now` and `expires` are integers passed by the caller. No wall clock, no randomness.
"""
import sqlite3

BEGIN_MODE = "IMMEDIATE"  # fault variant M9 sets this to "DEFERRED" in a scratch copy only

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS epoch(id INTEGER PRIMARY KEY CHECK(id=1), value INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS reservations(rid TEXT PRIMARY KEY, eid TEXT NOT NULL, ehash TEXT NOT NULL,"
    " token INTEGER NOT NULL, expires INTEGER NOT NULL,"
    " state TEXT NOT NULL CHECK(state IN ('RESERVED','CONSUMED','RELEASED','INVALIDATED')),"
    " epoch_at_consume INTEGER, consumed_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS mutations(eid TEXT PRIMARY KEY, payload TEXT NOT NULL, rid TEXT NOT NULL)",
]


def open_db(path: str, timeout: float = 0) -> sqlite3.Connection:
    c = sqlite3.connect(path, isolation_level=None, timeout=timeout)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    return c


def init(path: str, epoch: int = 1) -> None:
    c = open_db(path, timeout=30)
    for s in SCHEMA:
        c.execute(s)
    c.execute("INSERT OR IGNORE INTO epoch(id,value) VALUES(1,?)", (epoch,))
    c.close()


def _epoch(c: sqlite3.Connection) -> int:
    return c.execute("SELECT value FROM epoch WHERE id=1").fetchone()[0]


def _rb(c: sqlite3.Connection) -> None:
    if c.in_transaction:
        c.execute("ROLLBACK")


def _rej(code: str):
    return ("REJECTED", code)


def drive(g):
    """Run a step generator to completion and return its outcome."""
    try:
        while True:
            next(g)
    except StopIteration as s:
        return s.value


def reserve(c, rid, eid, ehash, token, expires):
    try:
        c.execute(f"BEGIN {BEGIN_MODE}")
    except sqlite3.OperationalError:
        return _rej("CONTENTION")
    try:
        if token < _epoch(c):
            _rb(c)
            return _rej("STALE_TOKEN")
        row = c.execute("SELECT eid,ehash,token,state FROM reservations WHERE rid=?", (rid,)).fetchone()
        if row is not None:
            _rb(c)
            return ("RESERVED", "REPLAY") if row == (eid, ehash, token, "RESERVED") else _rej("DUPLICATE_RID")
        c.execute(
            "INSERT INTO reservations(rid,eid,ehash,token,expires,state,epoch_at_consume,consumed_at)"
            " VALUES(?,?,?,?,?,'RESERVED',NULL,NULL)",
            (rid, eid, ehash, token, expires),
        )
        c.execute("COMMIT")
        return ("RESERVED", None)
    except sqlite3.OperationalError:
        _rb(c)
        return _rej("CONTENTION")
    except BaseException:
        _rb(c)
        raise


def _consume_gen(c, rid, now, hook=None):
    """Step generator: yields 'begun', 'read', 'written', then commits. Returns the outcome.
    The yields let a test drive two connections through a fixed, deterministic schedule."""
    try:
        c.execute(f"BEGIN {BEGIN_MODE}")
    except sqlite3.OperationalError:
        return _rej("CONTENTION")
    try:
        yield "begun"
        row = c.execute(
            "SELECT eid,ehash,token,expires,state FROM reservations WHERE rid=?", (rid,)
        ).fetchone()
        if row is None:
            _rb(c)
            return _rej("UNKNOWN_RESERVATION")
        eid, ehash, token, expires, state = row
        if state == "CONSUMED":
            m = c.execute("SELECT rid FROM mutations WHERE eid=?", (eid,)).fetchone()
            _rb(c)
            return ("REPLAY", None) if m and m[0] == rid else _rej("INCONSISTENT")
        if state != "RESERVED":
            _rb(c)
            return _rej(state)  # RELEASED or INVALIDATED
        epoch = _epoch(c)
        if token < epoch:  # fence re-verified inside the atomic boundary
            _rb(c)
            return _rej("STALE_TOKEN")
        if now > expires:
            _rb(c)
            return _rej("EXPIRED")
        yield "read"
        if c.execute("SELECT 1 FROM mutations WHERE eid=?", (eid,)).fetchone():
            _rb(c)
            return _rej("MUTATION_EXISTS")
        c.execute("INSERT INTO mutations(eid,payload,rid) VALUES(?,?,?)", (eid, ehash, rid))
        c.execute(
            "UPDATE reservations SET state='CONSUMED', epoch_at_consume=?, consumed_at=? WHERE rid=?",
            (epoch, now, rid),
        )
        yield "written"
        if hook is not None:
            hook("before_commit")  # fault-injection point, inside the atomic boundary
        c.execute("COMMIT")
        return ("CONSUMED", None)
    except sqlite3.OperationalError:
        _rb(c)
        return _rej("CONTENTION")
    except BaseException:
        _rb(c)
        raise


def consume(c, rid, now, hook=None):
    return drive(_consume_gen(c, rid, now, hook))


def advance_epoch(c, new):
    """Raise the fence and invalidate every RESERVED reservation below it, in one transaction."""
    try:
        c.execute(f"BEGIN {BEGIN_MODE}")
    except sqlite3.OperationalError:
        return _rej("CONTENTION")
    try:
        if new <= _epoch(c):
            _rb(c)
            return _rej("NOT_ADVANCING")
        c.execute("UPDATE epoch SET value=? WHERE id=1", (new,))
        n = c.execute(
            "UPDATE reservations SET state='INVALIDATED' WHERE state='RESERVED' AND token<?", (new,)
        ).rowcount
        c.execute("COMMIT")
        return ("ADVANCED", n)
    except sqlite3.OperationalError:
        _rb(c)
        return _rej("CONTENTION")
    except BaseException:
        _rb(c)
        raise


def release(c, rid):
    try:
        c.execute(f"BEGIN {BEGIN_MODE}")
    except sqlite3.OperationalError:
        return _rej("CONTENTION")
    try:
        row = c.execute("SELECT state FROM reservations WHERE rid=?", (rid,)).fetchone()
        if row is None or row[0] != "RESERVED":
            _rb(c)
            return _rej("NOT_RESERVED")
        c.execute("UPDATE reservations SET state='RELEASED' WHERE rid=?", (rid,))
        c.execute("COMMIT")
        return ("RELEASED", None)
    except sqlite3.OperationalError:
        _rb(c)
        return _rej("CONTENTION")
    except BaseException:
        _rb(c)
        raise


def reclaim(c, rid, now):
    """Safe reclaim of an expired reservation. Writes only the state, never a mutation."""
    try:
        c.execute(f"BEGIN {BEGIN_MODE}")
    except sqlite3.OperationalError:
        return _rej("CONTENTION")
    try:
        row = c.execute("SELECT state, expires FROM reservations WHERE rid=?", (rid,)).fetchone()
        if row is None or row[0] != "RESERVED" or now <= row[1]:
            _rb(c)
            return _rej("NOT_RECLAIMABLE")
        c.execute("UPDATE reservations SET state='RELEASED' WHERE rid=?", (rid,))
        c.execute("COMMIT")
        return ("RELEASED", "EXPIRED")
    except sqlite3.OperationalError:
        _rb(c)
        return _rej("CONTENTION")
    except BaseException:
        _rb(c)
        raise


def violations(c):
    """Invariant check over the whole file. Returns a list of violation labels (empty = clean)."""
    v = []
    for eid, n in c.execute("SELECT eid, COUNT(*) FROM mutations GROUP BY eid"):
        if n > 1:
            v.append("DUPLICATE_MUTATION")
    rows = c.execute(
        "SELECT m.eid, m.rid, r.state, r.token, r.epoch_at_consume, r.consumed_at, r.expires"
        " FROM mutations m LEFT JOIN reservations r ON r.rid=m.rid"
    ).fetchall()
    for eid, rid, state, token, epc, cat, exp in rows:
        if state != "CONSUMED":
            v.append("UNAUTHORIZED_MUTATION")
        elif epc is None or token < epc:
            v.append("STALE_AUTHORIZATION")
        elif cat is None or cat > exp:
            v.append("EXPIRED_AUTHORIZATION")
    for (rid,) in c.execute(
        "SELECT r.rid FROM reservations r LEFT JOIN mutations m ON m.rid=r.rid"
        " WHERE r.state='CONSUMED' AND m.rid IS NULL"
    ):
        v.append("CONSUMED_WITHOUT_MUTATION")
    return v


def snapshot_hash(path: str) -> str:
    import hashlib

    h = hashlib.sha256()
    c = sqlite3.connect(path)
    for line in c.iterdump():
        h.update(line.encode() + b"\n")
    c.close()
    return h.hexdigest()
