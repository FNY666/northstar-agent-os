"""Durable case/job store for the Hex workbench API.

Design rules (from codex-hex-workbench.md):

  * SQLite is the authority for cases, jobs, evidence and activity.  The
    browser is a cache and a working view, not the only copy.
  * Every record is schema-versioned, so a client can tell what shape it
    is looking at.
  * Activity is append-only.  A state change is never an UPDATE of an
    activity row; it is a new row.

The schema is created on first open and migrated forward with
`SCHEMA_VERSION`.  There is no downgrade path: a database written by a newer
version is refused rather than silently misread.

Thread safety: the HTTP server is threaded, so every write goes through
`_tx()` which opens its own connection under a file lock.  SQLite's own
locking is not enough here because the worker thread writes from a
different process (the worker is a separate process by design -- see
worker.py), so a filesystem lock is the only thing both agree on.
"""
import contextlib
import calendar
import fcntl
import hashlib
import json
import os
import sqlite3
import time

SCHEMA_VERSION = 1

# ---------------------------------------------------------------- states
#
# The five job states named in the design doc.  A job is "dispatched" only
# once it is `queued`; it is "running" only once a worker has claimed it;
# it is "complete" only at a terminal state with result references.
JOB_QUEUED = "queued"
JOB_RUNNING = "running"
JOB_SUCCEEDED = "succeeded"
JOB_FAILED = "failed"
JOB_CANCELLED = "cancelled"

JOB_TERMINAL = (JOB_SUCCEEDED, JOB_FAILED, JOB_CANCELLED)
JOB_STATES = (JOB_QUEUED, JOB_RUNNING) + JOB_TERMINAL

# Case lifecycle.  A case is `open` while the analyst works it and `closed`
# when it is done.  Closed cases are still readable forever.
CASE_OPEN = "open"
CASE_CLOSED = "closed"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    id            TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    title         TEXT NOT NULL,
    status        TEXT NOT NULL,
    notes         TEXT NOT NULL DEFAULT '',
    target_path   TEXT,
    target_sha256 TEXT,
    target_name   TEXT,
    version       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    closed_at     TEXT
);

CREATE TABLE IF NOT EXISTS walkthrough (
    case_id    TEXT NOT NULL,
    item_id    TEXT NOT NULL,
    answer     TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT 'unknown',
    version    INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (case_id, item_id)
);

CREATE TABLE IF NOT EXISTS jobs (
    id            TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    request_id    TEXT NOT NULL,
    case_id       TEXT NOT NULL,
    tool_id       TEXT NOT NULL,
    params        TEXT NOT NULL DEFAULT '{}',
    state         TEXT NOT NULL,
    authorization TEXT NOT NULL DEFAULT '',
    result        TEXT,
    error         TEXT,
    artifacts     TEXT NOT NULL DEFAULT '[]',
    worker_id     TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    started_at    TEXT,
    finished_at   TEXT,
    claimed_at    TEXT
);

-- The idempotency guarantee lives here: one request_id may produce at most
-- one job.  The UNIQUE constraint is the enforcement; the API reads it back
-- to answer a duplicate submit with the original job.
CREATE UNIQUE INDEX IF NOT EXISTS jobs_request_id ON jobs(request_id);

CREATE INDEX IF NOT EXISTS jobs_case ON jobs(case_id);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state);
CREATE INDEX IF NOT EXISTS jobs_created ON jobs(created_at);

CREATE TABLE IF NOT EXISTS activity (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT,
    kind        TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'unknown',
    detail      TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS activity_case ON activity(case_id, seq);
CREATE INDEX IF NOT EXISTS activity_created ON activity(created_at);
"""


def utcnow():
    """Timestamp format used everywhere: ISO-8601 UTC, second precision."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256_text(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def measure_sha256(path):
    """The SHA-256 of the FILE at `path`, or None when it cannot be read.

    A DIRECTORY has no single digest: a tree's digest is a digest OF a
    tree, and the platform does not define one.  So a directory target
    measures to None, and the case records no digest rather than a
    fabricated one.
    """
    if not path:
        return None
    try:
        if not os.path.isfile(path):
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _age_seconds(ts):
    """Age in seconds of an ISO-8601 UTC timestamp, or None if unparseable.

    The timestamp is UTC, so it is converted with calendar.timegm rather
    than time.mktime -- mktime would read it as LOCAL time and report an
    age that is wrong by the host's UTC offset.
    """
    if not ts:
        return None
    try:
        then = calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None
    age = round(time.time() - then, 1)
    return age if age >= 0 else None


class StoreError(Exception):
    pass


class TargetDigestMismatch(StoreError):
    """The caller claimed a target digest the server cannot stand behind.

    Raised by `Store.create_case` when the request body's `sha256`
    contradicts the digest the server MEASURED from the target file (or
    when the server cannot read the target at all).  The case is NOT
    created: fail-closed, a digest is never stored that the server did
    not compute.
    """


class Store:
    """The durable store.  One instance per process; safe across threads."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.lock_path = self.path + ".lock"
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._init_db()

    # ------------------------------------------------------------ plumbing

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30.0,
                               isolation_level=None)  # autocommit; we manage tx
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self):
        with self._file_lock():
            conn = self._connect()
            try:
                conn.executescript(SCHEMA)
                row = conn.execute(
                    "SELECT value FROM meta WHERE key='schema_version'"
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                        (str(SCHEMA_VERSION),))
                else:
                    found = int(row["value"])
                    if found > SCHEMA_VERSION:
                        raise StoreError(
                            "database schema version %d is newer than this "
                            "build (%d); refusing to read it"
                            % (found, SCHEMA_VERSION))
                    if found < SCHEMA_VERSION:
                        self._migrate(conn, found)
            finally:
                conn.close()

    def _migrate(self, conn, from_version):
        """Forward migrations.  Each step is idempotent and recorded."""
        if from_version < 1:
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) "
                "VALUES('schema_version', '1')")

    @contextlib.contextmanager
    def _file_lock(self):
        """Cross-process advisory lock.

        The worker is a separate process, so SQLite's own locking cannot be
        the only thing ordering the two writers.  The lock file is the
        shared rendezvous point.
        """
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def _tx(self):
        """Run a transaction under the file lock."""
        with self._file_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

    # ------------------------------------------------------------- health

    def writable(self):
        """True if the database file can actually be written right now.

        Health must report storage readiness independently of API liveness:
        an API that is up but cannot persist is NOT a working API.
        """
        try:
            with self._tx() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES('probe', ?)",
                    (utcnow(),))
            return True
        except Exception:
            return False

    def schema_version(self):
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            return int(row["value"]) if row else None
        finally:
            conn.close()

    # -------------------------------------------------------------- cases

    def create_case(self, title, notes="", target=None, case_id=None,
                    actor="api", status=CASE_OPEN):
        """Create a durable case.  Returns the case record.

        THE TARGET'S DIGEST IS MEASURED, NOT CLAIMED.

        MEASURED 2026-12-13 (round 13): the case's `sha256` was read
        straight out of the request body and stored as if the server had
        computed it.  But the server HAS the ground truth -- the target
        file is on the same disk the caller just named -- so a caller
        could record the digest of DIFFERENT bytes than the file every
        tool would analyse, and the platform would serve that fabrication
        back through `GET /api/cases/<id>` and stamp it on the job
        receipt.  The walkthrough item `G0.intake.hashed` defines this
        field as "sha256sum of the exact bytes analysed" and warns that
        "a target that changes underneath the notes invalidates every
        gate that cites it" -- so the value the gates cite has to be the
        measurement, not the assertion.

        So the server MEASURES the digest, and:
          * a caller-supplied digest that AGREES with the measurement is
            accepted (the caller is told the truth, not punished for
            saying it);
          * a caller-supplied digest that CONTRADICTS the measurement is
            REFUSED -- `TargetDigestMismatch` -- rather than stored;
          * a caller-supplied digest for a path the server cannot read
            is REFUSED too, because the server cannot vouch for it.

        The store raises `TargetDigestMismatch`; the API turns it into a
        400.  Fail-closed: a digest is never stored that the server did
        not measure.
        """
        title = (title or "untitled").strip()[:200] or "untitled"
        cid = case_id or self._new_case_id(title)
        now = utcnow()
        target_path = target_sha256 = target_name = None
        if target:
            target_path = str(target.get("path") or "") or None
            claimed = str(target.get("sha256") or "") or None
            target_name = str(target.get("name") or "") or None
            if claimed:
                measured = measure_sha256(target_path)
                if measured is None:
                    raise TargetDigestMismatch(
                        "the claimed sha256 %r cannot be checked: the "
                        "server cannot read the target %r, so it cannot "
                        "vouch for the digest"
                        % (claimed, target_path))
                if measured.lower() != claimed.lower():
                    raise TargetDigestMismatch(
                        "the claimed sha256 %r does not match the target %r, "
                        "whose sha256 is %r" % (claimed, target_path,
                                                measured))
            # What the case records is the MEASUREMENT.  When the caller
            # claimed no digest, the server measures one anyway: the
            # field the gates cite must be the server's own.
            target_sha256 = measure_sha256(target_path) or claimed
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO cases(id, schema_version, title, status, notes,"
                " target_path, target_sha256, target_name, version,"
                " created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,1,?,?)",
                (cid, SCHEMA_VERSION, title, status, notes,
                 target_path, target_sha256, target_name, now, now))
            self._activity(conn, cid, "case.created", actor,
                            {"title": title})
        return self.get_case(cid)

    def _new_case_id(self, title):
        """Readable, stable, collision-free case id.

        The suffix must not be derived from the title and the second
        timestamp alone: two cases with the SAME title created in the same
        second would then collide on the primary key, and the second
        create would fail with an opaque UNIQUE violation.  A monotonic
        counter makes the id unique within a store, and the timestamp keeps
        it unique across stores.
        """
        slug = "".join(c.lower() if c.isalnum() else "-"
                       for c in title).strip("-")
        slug = "-".join(s for s in slug.split("-") if s)[:48] or "case"
        with self._file_lock():
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT value FROM meta WHERE key='case_seq'"
                ).fetchone()
                seq = (int(row["value"]) if row else 0) + 1
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) "
                    "VALUES('case_seq', ?)", (str(seq),))
            finally:
                conn.close()
        stamp = _sha256_text("%s|%s|%d" % (title, utcnow(), seq))[:8]
        return "%s-%s" % (slug, stamp)

    def get_case(self, case_id):
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM cases WHERE id=?",
                               (case_id,)).fetchone()
            return _case_row(row) if row else None
        finally:
            conn.close()

    def list_cases(self, limit=100, offset=0, status=None):
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM cases WHERE status=? "
                    "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                    (status, limit, offset)).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cases ORDER BY created_at DESC, id DESC "
                    "LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            return [_case_row(r) for r in rows]
        finally:
            conn.close()

    def update_case(self, case_id, title=None, notes=None, status=None,
                    actor="api", expected_version=None):
        """Update mutable case fields.

        Returns (case, conflict).  `conflict` is True when the caller's
        `expected_version` did not match the stored version -- a
        LOST UPDATE, not a crash.

        This is what makes the offline-reconciliation rule enforceable: a
        client that edits a case while the API is down records the version
        it last saw, and on reconnect the server refuses to silently
        overwrite a change it did not see.  The conflict is reported; it is
        the CLIENT's job to surface it for the analyst to resolve.  The
        server never picks a winner on its own.
        """
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id=?",
                               (case_id,)).fetchone()
            if row is None:
                return None, False
            if expected_version is not None \
                    and int(expected_version) != int(row["version"]):
                # Report the conflict and change NOTHING.
                return _case_row(row), True
            now = utcnow()
            fields, vals = [], []
            if title is not None:
                fields.append("title=?")
                vals.append(str(title)[:200])
            if notes is not None:
                fields.append("notes=?")
                vals.append(str(notes))
            if status is not None:
                if status not in (CASE_OPEN, CASE_CLOSED):
                    raise ValueError("bad case status: %r" % status)
                fields.append("status=?")
                vals.append(status)
                fields.append("closed_at=?")
                vals.append(now if status == CASE_CLOSED else None)
            fields.append("version=version+1")
            fields.append("updated_at=?")
            vals.append(now)
            vals.append(case_id)
            conn.execute("UPDATE cases SET %s WHERE id=?"
                         % ", ".join(fields), vals)
            self._activity(conn, case_id, "case.updated", actor,
                           {"fields": [f.split("=")[0] for f in fields
                                       if f != "version=version+1"]})
        return self.get_case(case_id), False

    # -------------------------------------------------------- walkthrough

    def set_walkthrough(self, case_id, item_id, answer, actor="api"):
        """Record one walkthrough answer.  Append-only in the sense that
        each change produces a NEW activity row; the answer itself is
        upserted so the latest value is the current one."""
        if not self.get_case(case_id):
            raise KeyError(case_id)
        now = utcnow()
        with self._tx() as conn:
            prev = conn.execute(
                "SELECT answer, version FROM walkthrough "
                "WHERE case_id=? AND item_id=?", (case_id, item_id)).fetchone()
            conn.execute(
                "INSERT INTO walkthrough(case_id, item_id, answer, updated_at,"
                " actor, version) VALUES(?,?,?,?,?,1)"
                " ON CONFLICT(case_id, item_id) DO UPDATE SET"
                " answer=excluded.answer, updated_at=excluded.updated_at,"
                " actor=excluded.actor, version=walkthrough.version+1",
                (case_id, item_id, str(answer), now, actor))
            self._activity(conn, case_id, "walkthrough.updated", actor,
                           {"item_id": item_id, "from": (prev["answer"]
                                                         if prev else None),
                            "to": str(answer)})
        return self.get_walkthrough(case_id)

    def get_walkthrough(self, case_id):
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM walkthrough WHERE case_id=? ORDER BY item_id",
                (case_id,)).fetchall()
            return [_walk_row(r) for r in rows]
        finally:
            conn.close()

    # --------------------------------------------------------------- jobs

    def submit_job(self, request_id, case_id, tool_id, params=None,
                   authorization="", actor="api"):
        """Submit a job.  Idempotent on request_id.

        Returns (job, created).  `created` is False when request_id was
        already seen -- in that case the ORIGINAL job is returned and no
        second job exists.  This is the guarantee the design doc calls for:
        "a duplicate request ID must not launch a second job".
        """
        if not request_id:
            raise ValueError("request_id is required")
        params = params or {}
        now = utcnow()
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT * FROM jobs WHERE request_id=?", (request_id,)).fetchone()
            if existing is not None:
                return _job_row(existing), False
            jid = "job-%s" % _sha256_text(request_id + now + tool_id)[:16]
            conn.execute(
                "INSERT INTO jobs(id, schema_version, request_id, case_id,"
                " tool_id, params, state, authorization, artifacts,"
                " created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (jid, SCHEMA_VERSION, request_id, case_id, tool_id,
                 json.dumps(params, sort_keys=True), JOB_QUEUED,
                 str(authorization), "[]", now, now))
            self._activity(conn, case_id, "job.queued", actor,
                           {"job_id": jid, "tool_id": tool_id,
                            "request_id": request_id})
            row = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (jid,)).fetchone()
            return _job_row(row), True

    def get_job(self, job_id):
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (job_id,)).fetchone()
            return _job_row(row) if row else None
        finally:
            conn.close()

    def get_job_by_request(self, request_id):
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM jobs WHERE request_id=?",
                               (request_id,)).fetchone()
            return _job_row(row) if row else None
        finally:
            conn.close()

    def list_jobs(self, case_id=None, state=None, limit=100, offset=0):
        conn = self._connect()
        try:
            where, vals = [], []
            if case_id:
                where.append("case_id=?")
                vals.append(case_id)
            if state:
                where.append("state=?")
                vals.append(state)
            clause = ("WHERE " + " AND ".join(where)) if where else ""
            vals.extend([limit, offset])
            rows = conn.execute(
                "SELECT * FROM jobs %s ORDER BY created_at DESC, id DESC "
                "LIMIT ? OFFSET ?" % clause, vals).fetchall()
            return [_job_row(r) for r in rows]
        finally:
            conn.close()

    def queue_state(self):
        """Job counts by state, plus the oldest queued job's age.

        This is the third independent fact in `/api/health`: the API can
        be reachable and the worker can be up while the queue is backed
        up or draining.  A UI needs all three separately -- "the API is
        down", "the worker is down" and "the queue is deep" are three
        different problems with three different fixes.
        """
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT state, COUNT(*) AS n FROM jobs GROUP BY state"
            ).fetchall()
            counts = {r["state"]: int(r["n"]) for r in rows}
            for st in (JOB_QUEUED, JOB_RUNNING, JOB_SUCCEEDED, JOB_FAILED,
                       JOB_CANCELLED):
                counts.setdefault(st, 0)
            oldest = conn.execute(
                "SELECT created_at FROM jobs WHERE state=? "
                "ORDER BY created_at ASC LIMIT 1", (JOB_QUEUED,)).fetchone()
            oldest_age = None
            if oldest:
                oldest_age = _age_seconds(oldest["created_at"])
            return {
                "queued": counts[JOB_QUEUED],
                "running": counts[JOB_RUNNING],
                "succeeded": counts[JOB_SUCCEEDED],
                "failed": counts[JOB_FAILED],
                "cancelled": counts[JOB_CANCELLED],
                "total": sum(counts.values()),
                "oldest_queued_age_s": oldest_age,
            }
        finally:
            conn.close()

    def claim_job(self, worker_id):
        """Atomically claim the oldest queued job.

        Returns the job, or None when the queue is empty.  The claim is a
        single UPDATE guarded by the state, so two workers cannot both take
        the same job: whoever flips `queued` to `running` first owns it.
        """
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE state=? ORDER BY created_at ASC,"
                " id ASC LIMIT 1", (JOB_QUEUED,)).fetchone()
            if row is None:
                return None
            cur = conn.execute(
                "UPDATE jobs SET state=?, worker_id=?, claimed_at=?,"
                " started_at=?, updated_at=? WHERE id=? AND state=?",
                (JOB_RUNNING, worker_id, now, now, now, row["id"], JOB_QUEUED))
            if cur.rowcount != 1:
                return None
            self._activity(conn, row["case_id"], "job.running", worker_id,
                           {"job_id": row["id"], "tool_id": row["tool_id"]})
            out = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (row["id"],)).fetchone()
            return _job_row(out)

    def finish_job(self, job_id, state, result=None, error=None,
                   artifacts=None):
        """Move a job to a terminal state.  Only a terminal state is
        accepted here -- a worker cannot 'finish' a job into `queued`."""
        if state not in JOB_TERMINAL:
            raise ValueError("finish_job needs a terminal state, got %r" % state)
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (job_id,)).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE jobs SET state=?, result=?, error=?, artifacts=?,"
                " finished_at=?, updated_at=? WHERE id=?",
                (state,
                 json.dumps(result, sort_keys=True) if result is not None else None,
                 str(error) if error else None,
                 json.dumps(artifacts or [], sort_keys=True),
                 now, now, job_id))
            self._activity(conn, row["case_id"], "job.%s" % state,
                           row["worker_id"] or "worker",
                           {"job_id": job_id, "error": error,
                            "artifacts": len(artifacts or [])})
            out = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (job_id,)).fetchone()
            return _job_row(out)

    def cancel_job(self, job_id, actor="api", reason=""):
        """Cancel a queued or running job.  A terminal job cannot be
        cancelled -- its outcome already happened."""
        now = utcnow()
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (job_id,)).fetchone()
            if row is None:
                return None
            if row["state"] in JOB_TERMINAL:
                return _job_row(row)
            conn.execute(
                "UPDATE jobs SET state=?, error=?, finished_at=?, updated_at=?"
                " WHERE id=?",
                (JOB_CANCELLED, reason or "cancelled by %s" % actor, now, now,
                 job_id))
            self._activity(conn, row["case_id"], "job.cancelled", actor,
                           {"job_id": job_id, "reason": reason})
            out = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (job_id,)).fetchone()
            return _job_row(out)

    # ----------------------------------------------------------- activity

    def _activity(self, conn, case_id, kind, actor, detail):
        conn.execute(
            "INSERT INTO activity(case_id, kind, actor, detail, created_at)"
            " VALUES(?,?,?,?,?)",
            (case_id, kind, str(actor), json.dumps(detail, sort_keys=True,
                                                   default=str), utcnow()))

    def add_activity(self, kind, actor="api", detail=None, case_id=None):
        with self._tx() as conn:
            self._activity(conn, case_id, kind, actor, detail or {})
        return True

    def list_activity(self, case_id=None, limit=100, offset=0, since_seq=None):
        conn = self._connect()
        try:
            where, vals = [], []
            if case_id:
                where.append("case_id=?")
                vals.append(case_id)
            if since_seq is not None:
                where.append("seq>?")
                vals.append(since_seq)
            clause = ("WHERE " + " AND ".join(where)) if where else ""
            vals.extend([limit, offset])
            rows = conn.execute(
                "SELECT * FROM activity %s ORDER BY seq DESC LIMIT ? OFFSET ?"
                % clause, vals).fetchall()
            return [_activity_row(r) for r in rows]
        finally:
            conn.close()


# ------------------------------------------------------------- row mappers


def _case_row(r):
    return {
        "schema_version": r["schema_version"],
        "id": r["id"],
        "title": r["title"],
        "status": r["status"],
        "notes": r["notes"],
        "target": {
            "path": r["target_path"],
            "sha256": r["target_sha256"],
            "name": r["target_name"],
        } if r["target_path"] or r["target_sha256"] else None,
        "version": r["version"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "closed_at": r["closed_at"],
    }


def _walk_row(r):
    return {
        "case_id": r["case_id"],
        "item_id": r["item_id"],
        "answer": r["answer"],
        "updated_at": r["updated_at"],
        "actor": r["actor"],
        "version": r["version"],
    }


def _job_row(r):
    try:
        params = json.loads(r["params"])
    except Exception:
        params = {}
    try:
        artifacts = json.loads(r["artifacts"])
    except Exception:
        artifacts = []
    result = None
    if r["result"]:
        try:
            result = json.loads(r["result"])
        except Exception:
            result = {"raw": r["result"]}
    return {
        "schema_version": r["schema_version"],
        "id": r["id"],
        "request_id": r["request_id"],
        "case_id": r["case_id"],
        "tool_id": r["tool_id"],
        "params": params,
        "state": r["state"],
        "authorization": r["authorization"],
        "result": result,
        "error": r["error"],
        "artifacts": artifacts,
        "worker_id": r["worker_id"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
        "started_at": r["started_at"],
        "finished_at": r["finished_at"],
        "claimed_at": r["claimed_at"],
    }


def _activity_row(r):
    try:
        detail = json.loads(r["detail"])
    except Exception:
        detail = {"raw": r["detail"]}
    return {
        "seq": r["seq"],
        "case_id": r["case_id"],
        "kind": r["kind"],
        "actor": r["actor"],
        "detail": detail,
        "created_at": r["created_at"],
    }
