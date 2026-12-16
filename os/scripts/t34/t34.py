#!/usr/bin/env python3
"""Task 34 local model: warrant single-use, effect idempotency, recovery fencing.

Scope and labels (see the README Task 34 section for the full statement):
- LOCAL_MODEL. Local SQLite (Python stdlib sqlite3) is the controller's transaction store.
- The resource is a SIMULATED external system with its own SQLite file. It is not a real provider.
- The witness is a separate SQLite file that stores only a generation high-water mark. It is on
  the same host, so it is not an independent fault domain (Task 33 boundary).
- The schema is provisional. It is not frozen, and this module does not declare any gate PASS.
- The MAC key below is a test key. It is not a credential.

Layers:
1. Warrant single-use: consumption is one UPDATE ... WHERE state='ISSUED' inside BEGIN IMMEDIATE.
2. Effect idempotency: effects are keyed by effect_id and bound to effect_hash. An effect is
   INTENT (warrant consumed, no send yet) -> SENT (send about to happen) -> DONE | UNKNOWN.
   UNKNOWN is never resent. ABORTED is terminal for that effect_id.
3. Recovery fencing: every local write checks fence.gen == controller.gen in the same transaction.
   The resource stores the highest fencing token it has accepted and rejects lower tokens.
   Takeover fences the local DB, the witness and the resource, in that order.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3

LOCAL_KEY = b"t34-local-model-test-key-not-a-credential"
EXIT_INJECTED = 77


class Reject(Exception):
    def __init__(self, code: str, **detail):
        super().__init__(code)
        self.code = code
        self.detail = detail  # structured evidence (phase, stage, attempts, sqlite error); may be empty


class AckLost(Exception):
    """The resource call did not return an ACK. `applied` is the resource's real state."""

    def __init__(self, applied: bool):
        super().__init__("ACK_LOST")
        self.applied = applied


def _conn(path: str) -> sqlite3.Connection:
    c = sqlite3.connect(path, isolation_level=None, timeout=60)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def _begin(c: sqlite3.Connection) -> None:
    c.execute("BEGIN IMMEDIATE")


def _rollback(c: sqlite3.Connection) -> None:
    if c.in_transaction:
        c.execute("ROLLBACK")


SQLITE_BUSY_PRIMARY = 5  # SQLITE_BUSY
SQLITE_LOCKED_PRIMARY = 6  # SQLITE_LOCKED


def is_contention(e: BaseException) -> bool:
    """True only for lock contention (SQLITE_BUSY / SQLITE_LOCKED). Every other error is not retryable.
    The message fallback is used only when the driver does not expose an error code."""
    if not isinstance(e, sqlite3.OperationalError):
        return False
    code = getattr(e, "sqlite_errorcode", None)
    if code is not None:
        return (code & 0xFF) in (SQLITE_BUSY_PRIMARY, SQLITE_LOCKED_PRIMARY)
    return str(e) in ("database is locked", "database table is locked")


def _err_detail(e) -> dict:
    if e is None:
        return {}
    return {
        "sqlite_errorname": getattr(e, "sqlite_errorname", None),
        "sqlite_errorcode": getattr(e, "sqlite_errorcode", None),
        "cause": repr(e),
    }


class _TxnFault(Exception):
    """Internal. Carries the phase and the stage where a transaction failed."""

    def __init__(self, phase: str, stage: str, cause):
        super().__init__(stage)
        self.phase, self.stage, self.cause = phase, stage, cause


class _Busy(_TxnFault):
    """Lock contention. The transaction is confirmed NOT committed (never started or rolled back)."""


class _Aborted(_TxnFault):
    """Non-contention SQLite error. The transaction is confirmed rolled back."""


class _Unknown(_TxnFault):
    """COMMIT raised and SQLite ended the transaction without confirming the result. Reconcile first."""


class _Unavailable(_TxnFault):
    """The transaction state cannot be confirmed (rollback failed or left the transaction open)."""


def _rollback_confirmed(c: sqlite3.Connection, phase: str) -> None:
    if not c.in_transaction:
        return
    try:
        c.execute("ROLLBACK")
    except sqlite3.Error as e:
        raise _Unavailable(phase, "ROLLBACK", e)
    if c.in_transaction:
        raise _Unavailable(phase, "ROLLBACK_STILL_OPEN", None)


def _scalar(c: sqlite3.Connection, sql: str, args=()):
    return c.execute(sql, args).fetchone()[0]


def warrant_mac(wid: str, eid: str, ehash: str, gen: int) -> str:
    return hmac.new(LOCAL_KEY, f"{wid}|{eid}|{ehash}|{gen}".encode(), hashlib.sha256).hexdigest()


SCHEMA = [
    "CREATE TABLE IF NOT EXISTS fence(id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS warrants(warrant_id TEXT PRIMARY KEY, effect_id TEXT NOT NULL,"
    " effect_hash TEXT NOT NULL, issued_gen INTEGER NOT NULL, mac TEXT NOT NULL,"
    " state TEXT NOT NULL CHECK(state IN ('ISSUED','CONSUMED')), consumed_gen INTEGER)",
    "CREATE TABLE IF NOT EXISTS effects(effect_id TEXT PRIMARY KEY, effect_hash TEXT NOT NULL,"
    " state TEXT NOT NULL CHECK(state IN ('INTENT','SENT','DONE','UNKNOWN','ABORTED')),"
    " warrant_id TEXT NOT NULL, gen INTEGER NOT NULL, result TEXT)",
]


def init_store(path: str) -> None:
    c = _conn(path)
    for s in SCHEMA:
        c.execute(s)
    c.execute("INSERT OR IGNORE INTO fence(id,gen) VALUES(1,0)")
    c.close()


def store_gen(c: sqlite3.Connection) -> int:
    return _scalar(c, "SELECT gen FROM fence WHERE id=1")


class Witness:
    """Separate SQLite file holding only the generation high-water mark."""

    def __init__(self, path: str):
        self.c = _conn(path)
        self.c.execute("CREATE TABLE IF NOT EXISTS hw(id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER NOT NULL)")
        self.c.execute("INSERT OR IGNORE INTO hw(id,gen) VALUES(1,0)")

    def get(self) -> int:
        return _scalar(self.c, "SELECT gen FROM hw WHERE id=1")

    def set(self, gen: int) -> None:
        self.c.execute("UPDATE hw SET gen=? WHERE id=1", (gen,))


class Resource:
    """Simulated external system. Its own SQLite file, separate from the controller's store.

    apply() is the only mutation. It rejects tokens lower than the highest accepted token.
    `dedupe=True` returns the stored result for a repeated idempotency key with the same payload.
    `dedupe=False` is a control: a repeated key applies again.
    Fault modes (test only):
      request_lost         the call never arrives; nothing recorded or applied
      crash_before_commit  the call arrives and is recorded, but the mutation is not committed
      ack_lost             the mutation is committed, but the ACK is lost
      crash_after_commit   the mutation is committed, then the process dies (os._exit)
    """

    def __init__(self, path: str, dedupe: bool = True):
        self.c = _conn(path)
        self.dedupe = dedupe
        self.c.execute("CREATE TABLE IF NOT EXISTS tok(id INTEGER PRIMARY KEY CHECK(id=1), max_tok INTEGER NOT NULL)")
        self.c.execute(
            "CREATE TABLE IF NOT EXISTS arrivals(seq INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,"
            " token INTEGER NOT NULL, outcome TEXT NOT NULL)"
        )
        self.c.execute(
            "CREATE TABLE IF NOT EXISTS applied(seq INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,"
            " payload TEXT NOT NULL, result TEXT NOT NULL)"
        )
        self.c.execute("INSERT OR IGNORE INTO tok(id,max_tok) VALUES(1,0)")

    def max_token(self) -> int:
        return _scalar(self.c, "SELECT max_tok FROM tok WHERE id=1")

    def fence(self, token: int) -> None:
        """Raise the accepted token. It only moves up."""
        _begin(self.c)
        if token > self.max_token():
            self.c.execute("UPDATE tok SET max_tok=? WHERE id=1", (token,))
        self.c.execute("COMMIT")

    def apply(self, key: str, payload: str, token: int, fault: str | None = None) -> str:
        c = self.c
        _begin(c)
        if token < self.max_token():
            c.execute("INSERT INTO arrivals(key,token,outcome) VALUES(?,?,'STALE')", (key, token))
            c.execute("COMMIT")
            raise Reject("RESOURCE_STALE_TOKEN")
        if fault == "request_lost":
            _rollback(c)
            raise AckLost(False)
        c.execute("INSERT INTO arrivals(key,token,outcome) VALUES(?,?,'RECEIVED')", (key, token))
        if fault == "crash_before_commit":
            c.execute("COMMIT")
            raise AckLost(False)
        row = c.execute("SELECT payload, result FROM applied WHERE key=? ORDER BY seq LIMIT 1", (key,)).fetchone()
        if self.dedupe and row is not None:
            if row[0] != payload:
                c.execute("COMMIT")
                raise Reject("IDEM_PAYLOAD_CONFLICT")
            c.execute("COMMIT")
            return row[1]
        n = _scalar(c, "SELECT COUNT(*) FROM applied WHERE key=?", (key,)) + 1
        result = f"applied:{key}:{n}"
        c.execute("INSERT INTO applied(key,payload,result) VALUES(?,?,?)", (key, payload, result))
        c.execute("COMMIT")
        if fault == "ack_lost":
            raise AckLost(True)
        if fault == "crash_after_commit":
            os._exit(EXIT_INJECTED)
        return result

    def lookup(self, key: str):
        """Read-only. Returns the applied result for the key, or None."""
        row = self.c.execute("SELECT result FROM applied WHERE key=? ORDER BY seq LIMIT 1", (key,)).fetchone()
        return None if row is None else row[0]

    def counts(self, key: str) -> dict:
        return {
            "received": _scalar(self.c, "SELECT COUNT(*) FROM arrivals WHERE key=? AND outcome='RECEIVED'", (key,)),
            "stale": _scalar(self.c, "SELECT COUNT(*) FROM arrivals WHERE key=? AND outcome='STALE'", (key,)),
            "applied": _scalar(self.c, "SELECT COUNT(*) FROM applied WHERE key=?", (key,)),
        }


class Controller:
    def __init__(self, store_path: str, res: Resource, wit: Witness | None, gen: int, crash: str | None = None):
        self.c = _conn(store_path)
        self.res = res
        self.wit = wit
        self.gen = gen
        self.crash = crash
        self.sends: dict[str, int] = {}

    # ---- helpers -------------------------------------------------------------
    def _crash_at(self, point: str) -> None:
        if self.crash == point:
            os._exit(EXIT_INJECTED)

    def _fence(self) -> None:
        if store_gen(self.c) != self.gen:
            raise Reject("FENCED")

    def _check_warrant(self, wid: str, eid: str, ehash: str):
        row = self.c.execute(
            "SELECT effect_id, effect_hash, issued_gen, mac, state FROM warrants WHERE warrant_id=?", (wid,)
        ).fetchone()
        if row is None:
            raise Reject("WARRANT_UNKNOWN")
        w_eid, w_hash, w_gen, w_mac, _ = row
        if not hmac.compare_digest(w_mac, warrant_mac(wid, w_eid, w_hash, w_gen)):
            raise Reject("WARRANT_BAD_MAC")
        if (w_eid, w_hash) != (eid, ehash):
            raise Reject("WARRANT_EFFECT_MISMATCH")
        if w_gen != self.gen:
            raise Reject("WARRANT_STALE_GEN")
        return row

    def _consume(self, wid: str) -> None:
        cur = self.c.execute(
            "UPDATE warrants SET state='CONSUMED', consumed_gen=? WHERE warrant_id=? AND state='ISSUED'",
            (self.gen, wid),
        )
        if cur.rowcount != 1:
            raise Reject("WARRANT_ALREADY_CONSUMED")

    def _txn(self, phase: str, body):
        """One atomic transaction: BEGIN IMMEDIATE, body, COMMIT. Every failure is classified.
        - BEGIN or statement contention: rolled back (or never started) -> _Busy
        - COMMIT contention with the transaction still open: rolled back -> _Busy
        - any other error with the transaction still open: rolled back -> _Aborted
        - COMMIT error with SQLite having ended the transaction: outcome not confirmed -> _Unknown
        - rollback impossible or incomplete: _Unavailable (fail closed)
        Reject raised by body is rolled back and re-raised unchanged."""
        c = self.c
        try:
            _begin(c)
        except sqlite3.OperationalError as e:
            if is_contention(e):
                raise _Busy(phase, "BEGIN", e)
            raise _Aborted(phase, "BEGIN", e)
        try:
            out = body()
        except BaseException as e:
            _rollback_confirmed(c, phase)
            if isinstance(e, sqlite3.OperationalError):
                if is_contention(e):
                    raise _Busy(phase, "STATEMENT", e) from e
                raise _Aborted(phase, "STATEMENT", e) from e
            raise
        try:
            c.execute("COMMIT")
        except sqlite3.OperationalError as e:
            if c.in_transaction:
                _rollback_confirmed(c, phase)
                if is_contention(e):
                    raise _Busy(phase, "COMMIT", e) from e
                raise _Aborted(phase, "COMMIT", e) from e
            raise _Unknown(phase, "COMMIT", e) from e
        return out

    def _with_retry(self, phase: str, body, retries: int = 2, on_retry=None):
        """Bounded retry of contention only. Each attempt is a fresh transaction whose body re-verifies
        the fence, the warrant and the effect state. Other failures are never retried."""
        attempt = 0
        while True:
            attempt += 1
            try:
                return self._txn(phase, body)
            except _Busy as b:
                if attempt > retries:
                    raise Reject("RESOURCE_BUSY", phase=phase, stage=b.stage, attempts=attempt,
                                 confirmed="NOT_COMMITTED", **_err_detail(b.cause))
                if on_retry is not None:
                    on_retry(phase, attempt)
            except _Aborted as a:
                raise Reject("TRANSACTION_ABORTED", phase=phase, stage=a.stage, attempts=attempt,
                             confirmed="ROLLED_BACK", **_err_detail(a.cause))
            except _Unknown as u:
                raise Reject("UNKNOWN", phase=phase, stage=u.stage, attempts=attempt,
                             confirmed="NOT_CONFIRMED", reconcile_required=True, **_err_detail(u.cause))
            except _Unavailable as v:
                raise Reject("AUTHORITY_UNAVAILABLE", phase=phase, stage=v.stage, attempts=attempt,
                             **_err_detail(v.cause))

    def _advance_body(self, eid: str) -> None:
        self._fence()
        cur = self.c.execute(
            "UPDATE effects SET state='SENT', gen=? WHERE effect_id=? AND state='INTENT'", (self.gen, eid)
        )
        if cur.rowcount != 1:
            raise Reject("STATE_CHANGED")

    def _advance_to_sent(self, eid: str, busy_retries: int = 2, on_retry=None) -> None:
        self._with_retry("advance", lambda: self._advance_body(eid), busy_retries, on_retry)

    def _finish(self, eid: str, state: str, result, busy_retries: int = 2) -> None:
        """Write DONE or UNKNOWN for a SENT effect. Fenced: a stale controller cannot write."""
        def body():
            self._fence()
            cur = self.c.execute(
                "UPDATE effects SET state=?, result=? WHERE effect_id=? AND state IN ('SENT','UNKNOWN') AND gen=?",
                (state, result, eid, self.gen),
            )
            if cur.rowcount != 1:
                raise Reject("LATE_WRITE_REJECTED")
        self._with_retry("finish", body, busy_retries)

    def _resource_preflight(self) -> None:
        """Read-only check against the resource high-water mark. Writes nothing."""
        if self.gen < self.res.max_token():
            raise Reject("RESOURCE_STALE_TOKEN")

    def _send(self, eid: str, ehash: str, fault: str | None = None) -> dict:
        self.sends[eid] = self.sends.get(eid, 0) + 1
        try:
            result = self.res.apply(eid, ehash, self.gen, fault=fault)
        except AckLost:
            self._finish(eid, "UNKNOWN", None)
            return {"status": "UNKNOWN", "send": True}
        except sqlite3.Error as e:
            # The resource's outcome is not confirmed by this controller. The effect is marked UNKNOWN,
            # and it is never resent. Reconcile against the resource before any retry.
            try:
                self._finish(eid, "UNKNOWN", None)
            except Reject as f:
                f.detail["resource_error"] = repr(e)
                raise
            raise Reject("UNKNOWN", phase="send", stage="RESOURCE_APPLY", attempts=1,
                         confirmed="NOT_CONFIRMED", reconcile_required=True, **_err_detail(e))
        except Reject as r:
            if r.code == "RESOURCE_STALE_TOKEN":
                # Task 37, race path: the resource was fenced after the pre-flight, so the warrant
                # and the INTENT/SENT rows are already committed. The reason is recorded atomically
                # on the effect (SENT -> ABORTED, fenced write), then the rejection is raised.
                # The warrant stays CONSUMED. This path is an explicit record, not zero side effect.
                self._finish(eid, "ABORTED", "REJECTED_BY_RESOURCE_FENCE")
                raise
            raise
        self._finish(eid, "DONE", result)
        return {"status": "DONE", "result": result}

    # ---- public operations ---------------------------------------------------
    def issue(self, wid: str, eid: str, ehash: str) -> None:
        _begin(self.c)
        try:
            self._fence()
            if self.c.execute("SELECT 1 FROM warrants WHERE warrant_id=?", (wid,)).fetchone():
                raise Reject("WARRANT_EXISTS")
            self.c.execute(
                "INSERT INTO warrants(warrant_id,effect_id,effect_hash,issued_gen,mac,state) VALUES(?,?,?,?,?,'ISSUED')",
                (wid, eid, ehash, self.gen, warrant_mac(wid, eid, ehash, self.gen)),
            )
            self.c.execute("COMMIT")
        except Exception:
            _rollback(self.c)
            raise

    def run(self, wid: str, eid: str, ehash: str, fault: str | None = None,
            busy_retries: int = 2, on_retry=None) -> dict:
        """Execute one warrant. Contention is retried a bounded number of times; each retry re-verifies
        fence, warrant and effect state. Other failures return a structured Reject with evidence."""
        def consume_body():
            self._fence()
            self._check_warrant(wid, eid, ehash)
            e = self.c.execute("SELECT effect_hash, state, result FROM effects WHERE effect_id=?", (eid,)).fetchone()
            if e is not None:
                if e[0] != ehash:
                    raise Reject("EFFECT_HASH_MISMATCH")
                if e[1] == "DONE":
                    self._consume(wid)
                    return {"status": "EXISTING_DONE", "result": e[2]}
                if e[1] == "UNKNOWN":
                    raise Reject("EFFECT_UNKNOWN_RECONCILE_FIRST")
                if e[1] == "ABORTED":
                    raise Reject("EFFECT_ABORTED")
                raise Reject("EFFECT_IN_PROGRESS")
            # Task 37: read-only pre-flight before any write. A resource already fenced past this
            # generation rejects here, so the rejection leaves no consumed warrant, no effect row,
            # and no resource-side record.
            self._resource_preflight()
            self._consume(wid)
            self.c.execute(
                "INSERT INTO effects(effect_id,effect_hash,state,warrant_id,gen,result) VALUES(?,?,'INTENT',?,?,NULL)",
                (eid, ehash, wid, self.gen),
            )
            return None

        early = self._with_retry("consume", consume_body, busy_retries, on_retry)
        if early is not None:
            return early
        self._crash_at("after_consume")
        self._advance_to_sent(eid, busy_retries, on_retry)
        self._crash_at("after_sent")
        return self._send(eid, ehash, fault)

    def recover(self) -> list:
        """Recover all unfinished effects of this generation. Never resends UNKNOWN."""
        _begin(self.c)
        try:
            self._fence()
            rows = self.c.execute(
                "SELECT effect_id, effect_hash, state FROM effects WHERE state IN ('INTENT','SENT','UNKNOWN')"
                " ORDER BY effect_id"
            ).fetchall()
            self.c.execute("COMMIT")
        except Exception:
            _rollback(self.c)
            raise
        out = []
        for eid, ehash, st in rows:
            if st == "INTENT":
                # Consumed but never sent: send exactly once with this generation's token.
                self._advance_to_sent(eid)
                out.append((eid, self._send(eid, ehash)))
                continue
            applied = self.res.lookup(eid)
            if applied is not None:
                self._finish_any(eid, "DONE", applied)
                out.append((eid, {"status": "DONE_FROM_RESOURCE"}))
            elif st == "SENT":
                self._finish_any(eid, "UNKNOWN", None)
                out.append((eid, {"status": "UNKNOWN_NOT_RESENT"}))
            else:
                out.append((eid, {"status": "UNKNOWN_KEPT_NOT_RESENT"}))
        return out

    def _finish_any(self, eid: str, state: str, result) -> None:
        _begin(self.c)
        try:
            self._fence()
            cur = self.c.execute(
                "UPDATE effects SET state=?, result=?, gen=? WHERE effect_id=? AND state IN ('SENT','UNKNOWN')",
                (state, result, self.gen, eid),
            )
            if cur.rowcount != 1:
                raise Reject("STATE_CHANGED")
            self.c.execute("COMMIT")
        except Exception:
            _rollback(self.c)
            raise

    def resolve_absent(self, eid: str) -> dict:
        """Operator action on an UNKNOWN effect. Aborts it only if the fenced resource shows no
        application. ABORTED is terminal for this effect_id. A new attempt needs a new effect_id."""
        _begin(self.c)
        try:
            self._fence()
            row = self.c.execute("SELECT state FROM effects WHERE effect_id=?", (eid,)).fetchone()
            if row is None or row[0] != "UNKNOWN":
                raise Reject("NOT_UNKNOWN")
            self.c.execute("COMMIT")
        except Exception:
            _rollback(self.c)
            raise
        applied = self.res.lookup(eid)
        if applied is not None:
            self._finish_any(eid, "DONE", applied)
            return {"status": "DONE_FROM_RESOURCE"}
        self._finish_any(eid, "ABORTED", None)
        return {"status": "ABORTED_NOT_APPLIED"}

    def status(self) -> dict:
        eff = [dict(zip(["effect_id", "effect_hash", "state", "warrant_id", "gen", "result"], r))
               for r in self.c.execute("SELECT effect_id,effect_hash,state,warrant_id,gen,result FROM effects ORDER BY effect_id")]
        war = [dict(zip(["warrant_id", "effect_id", "issued_gen", "state", "consumed_gen"], r))
               for r in self.c.execute("SELECT warrant_id,effect_id,issued_gen,state,consumed_gen FROM warrants ORDER BY warrant_id")]
        return {"gen": store_gen(self.c), "effects": eff, "warrants": war}


def reconcile(store_path: str, wid: str, eid: str) -> dict:
    """Read-only resolution after an UNKNOWN commit. Opening the store lets SQLite complete any hot-journal
    rollback first, so the state read here is the state SQLite keeps. Returns COMMITTED or NOT_COMMITTED.
    Anything else, or any read failure, is AUTHORITY_UNAVAILABLE (fail closed)."""
    try:
        c = _conn(store_path)
    except sqlite3.Error as ex:
        raise Reject("AUTHORITY_UNAVAILABLE", stage="RECONCILE_OPEN", **_err_detail(ex))
    try:
        w = c.execute("SELECT state FROM warrants WHERE warrant_id=?", (wid,)).fetchone()
        e = c.execute("SELECT state FROM effects WHERE effect_id=?", (eid,)).fetchone()
    except sqlite3.Error as ex:
        raise Reject("AUTHORITY_UNAVAILABLE", stage="RECONCILE_READ", **_err_detail(ex))
    finally:
        c.close()
    if w is not None and w[0] == "CONSUMED" and e is not None:
        return {"verdict": "COMMITTED", "warrant": w[0], "effect": e[0]}
    if w is not None and w[0] == "ISSUED" and e is None:
        return {"verdict": "NOT_COMMITTED", "warrant": w[0], "effect": None}
    raise Reject("AUTHORITY_UNAVAILABLE", stage="RECONCILE_INCONSISTENT",
                 warrant=(w[0] if w else None), effect=(e[0] if e else None))


def open_controller(store_path: str, wit: Witness | None, res: Resource, gen: int, crash: str | None = None) -> Controller:
    """Open an existing controller generation. Fails closed on any disagreement with the witness."""
    c = _conn(store_path)
    local = store_gen(c)
    c.close()
    if wit is not None:
        w = wit.get()
        if w > local:
            raise Reject("ROLLBACK_SUSPECTED")  # the local store is behind the witness
        if w < local:
            raise Reject("WITNESS_BEHIND_LOCAL")  # the witness is behind the local store
    if gen != local:
        raise Reject("FENCED")
    return Controller(store_path, res, wit, gen, crash)


def takeover(store_path: str, wit: Witness | None, res: Resource, crash: str | None = None) -> Controller:
    """New generation = max(local, witness, resource high-water) + 1. Fails closed if the witness is
    behind the local store. Fences the local store, the witness and the resource."""
    c = _conn(store_path)
    _begin(c)
    try:
        local = store_gen(c)
        w = wit.get() if wit is not None else None
        if w is not None and w < local:
            raise Reject("WITNESS_BEHIND_LOCAL")
        target = max(local, w or 0, res.max_token()) + 1
        cur = c.execute("UPDATE fence SET gen=? WHERE id=1 AND gen=?", (target, local))
        if cur.rowcount != 1:
            raise Reject("TAKEOVER_RACE")
        c.execute("COMMIT")
    except Exception:
        _rollback(c)
        raise
    finally:
        c.close()
    if wit is not None:
        wit.set(target)
    res.fence(target)
    return Controller(store_path, res, wit, target, crash)


def bootstrap(dirpath: str, with_witness: bool = True, dedupe: bool = True) -> dict:
    """Create a world directory with store, witness and resource, then take generation 1."""
    os.makedirs(dirpath, exist_ok=True)
    store = os.path.join(dirpath, "store.db")
    init_store(store)
    wit = Witness(os.path.join(dirpath, "witness.db")) if with_witness else None
    res = Resource(os.path.join(dirpath, "resource.db"), dedupe=dedupe)
    ctl = takeover(store, wit, res)
    return {"store": store, "witness": wit, "resource": res, "ctl": ctl}
