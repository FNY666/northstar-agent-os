"""SQLite-backed process table for the kernel.

The table is the source of truth for kernel pids, states and exit codes.  It is
deliberately boring: one row per process, one append-only event row per
transition.  WAL mode lets ``ps`` read while the scheduler writes; every
mutation is a short ``BEGIN IMMEDIATE`` transaction guarded by an RLock in the
process.

The kernel pid is a SQLite AUTOINCREMENT integer.  It is never reused, even
after rows are archived, which is what makes a stale log or receipt
unambiguous.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Mapping

from .kernel_contract import (
    IsolationPolicy,
    KernelContractError,
    ProcessRecord,
    ProcessSpec,
    ResourceLimits,
    STATES,
    TERMINAL_STATES,
)

SCHEMA = "northstar.kernel.table.v1"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS processes (
    pid INTEGER PRIMARY KEY AUTOINCREMENT,
    state TEXT NOT NULL,
    argv_json TEXT NOT NULL,
    cwd TEXT NOT NULL,
    timeout_seconds REAL NOT NULL,
    priority INTEGER NOT NULL,
    labels_json TEXT NOT NULL,
    resources_json TEXT,
    isolation_json TEXT,
    os_pid INTEGER,
    exit_code INTEGER,
    error TEXT NOT NULL DEFAULT '',
    log_path TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    started_at REAL,
    ended_at REAL,
    timed_out INTEGER NOT NULL DEFAULT 0,
    cgroup_path TEXT NOT NULL DEFAULT '',
    memory_peak_bytes INTEGER,
    cpu_usage_usec INTEGER,
    pids_peak INTEGER
);
CREATE INDEX IF NOT EXISTS processes_state ON processes(state);
CREATE INDEX IF NOT EXISTS processes_queue ON processes(state, priority, pid);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS events_pid ON events(pid, id);
"""


class KernelStateError(RuntimeError):
    """A requested transition is not legal for the current state."""


class ProcessTable:
    """Persistent process table.

    The connection is opened lazily on first use and closed by :meth:`close`.
    A table object is safe for one process with multiple threads; it is not a
    cross-host database.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._ensure()

    # -- lifecycle ---------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(str(self.path), timeout=10.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            self._conn = conn
        return self._conn

    def _ensure(self) -> None:
        with self._lock:
            conn = self._connect()
            conn.executescript(_SCHEMA_SQL)
            # Take the write lock before inspecting columns so two concurrent
            # `submit`/`ps` openers cannot both decide to add the same column.
            conn.execute("BEGIN IMMEDIATE")
            try:
                columns = {row["name"] for row in conn.execute("PRAGMA table_info(processes)")}
                for name, declaration in (
                    ("resources_json", "TEXT"),
                    ("isolation_json", "TEXT"),
                    ("cgroup_path", "TEXT NOT NULL DEFAULT ''"),
                    ("memory_peak_bytes", "INTEGER"),
                    ("cpu_usage_usec", "INTEGER"),
                    ("pids_peak", "INTEGER"),
                ):
                    if name not in columns:
                        conn.execute(f"ALTER TABLE processes ADD COLUMN {name} {declaration}")
                conn.execute(
                    "INSERT OR IGNORE INTO meta(key, value) VALUES('schema', ?)",
                    (SCHEMA,),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "ProcessTable":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _now(now: float | None) -> float:
        if now is None:
            return time.time()
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise KernelContractError("now must be a number")
        return float(now)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ProcessRecord:
        resources = None
        if row["resources_json"]:
            resources = ResourceLimits(**json.loads(row["resources_json"]))
        isolation = None
        if row["isolation_json"]:
            try:
                isolation = IsolationPolicy(**json.loads(row["isolation_json"]))
            except (TypeError, ValueError, json.JSONDecodeError) as error:
                raise KernelStateError(f"stored isolation policy is invalid: {error}") from error
        spec = ProcessSpec(
            argv=tuple(json.loads(row["argv_json"])),
            cwd=row["cwd"],
            timeout_seconds=float(row["timeout_seconds"]),
            priority=int(row["priority"]),
            labels=json.loads(row["labels_json"]),
            resources=resources,
            isolation=isolation,
        )
        return ProcessRecord(
            pid=int(row["pid"]),
            spec=spec,
            state=row["state"],
            os_pid=row["os_pid"],
            exit_code=row["exit_code"],
            error=row["error"],
            log_path=row["log_path"],
            created_at=float(row["created_at"]),
            started_at=row["started_at"],
            ended_at=row["ended_at"],
            timed_out=bool(row["timed_out"]),
            cgroup_path=row["cgroup_path"] or "",
            memory_peak_bytes=row["memory_peak_bytes"],
            cpu_usage_usec=row["cpu_usage_usec"],
            pids_peak=row["pids_peak"],
        )

    def _event(self, conn: sqlite3.Connection, pid: int, kind: str, detail: Mapping[str, Any], now: float) -> None:
        conn.execute(
            "INSERT INTO events(pid, kind, detail_json, at) VALUES(?,?,?,?)",
            (pid, kind, json.dumps(dict(detail), sort_keys=True, ensure_ascii=False), now),
        )

    # -- mutations ---------------------------------------------------------
    def add(self, spec: ProcessSpec, *, log_path: str = "", now: float | None = None) -> ProcessRecord:
        if not isinstance(spec, ProcessSpec):
            raise KernelContractError("spec must be a ProcessSpec")
        at = self._now(now)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    "INSERT INTO processes(state, argv_json, cwd, timeout_seconds, priority, labels_json, resources_json, isolation_json, log_path, created_at) "
                    "VALUES('queued',?,?,?,?,?,?,?,?,?)",
                    (
                        json.dumps(list(spec.argv), ensure_ascii=False),
                        spec.cwd,
                        spec.timeout_seconds,
                        spec.priority,
                        json.dumps(dict(sorted(spec.labels.items())), ensure_ascii=False),
                        None if spec.resources is None else json.dumps(spec.resources.as_dict(), sort_keys=True),
                        None if spec.isolation is None else json.dumps(spec.isolation.as_dict(), sort_keys=True),
                        log_path,
                        at,
                    ),
                )
                pid = int(cursor.lastrowid)
                self._event(conn, pid, "submitted", {"priority": spec.priority}, at)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            record = self.get(pid)
            assert record is not None
            return record

    def mark_running(self, pid: int, os_pid: int, *, now: float | None = None) -> ProcessRecord:
        at = self._now(now)
        if isinstance(os_pid, bool) or not isinstance(os_pid, int) or os_pid <= 0:
            raise KernelContractError("os_pid must be a positive integer")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    "UPDATE processes SET state='running', os_pid=?, started_at=? WHERE pid=? AND state='queued'",
                    (os_pid, at, pid),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    raise KernelStateError("process is not queued")
                self._event(conn, pid, "started", {"os_pid": os_pid}, at)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            record = self.get(pid)
            assert record is not None
            return record

    def mark_start_failure(self, pid: int, error: str, *, now: float | None = None) -> ProcessRecord:
        """Record a queued process that could not be launched.

        ``exit_code`` stays NULL: the kernel never invented a child that did
        not exist, and a NULL exit code is the honest representation.
        """
        at = self._now(now)
        if not isinstance(error, str) or not error:
            raise KernelContractError("error must be a non-empty string")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    "UPDATE processes SET state='failed', error=?, ended_at=? WHERE pid=? AND state='queued'",
                    (error[:2000], at, pid),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    raise KernelStateError("process is not queued")
                self._event(conn, pid, "start-failed", {"error": error[:200]}, at)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            record = self.get(pid)
            assert record is not None
            return record

    def set_log_path(self, pid: int, log_path: str) -> None:
        if not isinstance(log_path, str) or not log_path or "\x00" in log_path:
            raise KernelContractError("log_path is invalid")
        with self._lock:
            conn = self._connect()
            cursor = conn.execute("UPDATE processes SET log_path=? WHERE pid=?", (log_path, pid))
            conn.commit()
        if cursor.rowcount != 1:
            raise KeyError(f"unknown kernel pid {pid}")

    def set_resource_usage(
        self,
        pid: int,
        *,
        cgroup_path: str,
        memory_peak_bytes: int | None = None,
        cpu_usage_usec: int | None = None,
        pids_peak: int | None = None,
    ) -> None:
        """Persist cgroup placement and the last observed resource counters."""
        if not isinstance(cgroup_path, str) or "\x00" in cgroup_path:
            raise KernelContractError("cgroup_path is invalid")
        counters = {
            "memory_peak_bytes": memory_peak_bytes,
            "cpu_usage_usec": cpu_usage_usec,
            "pids_peak": pids_peak,
        }
        for name, value in counters.items():
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                raise KernelContractError(f"{name} must be a non-negative integer or None")
        with self._lock:
            conn = self._connect()
            cursor = conn.execute(
                "UPDATE processes SET cgroup_path=?, memory_peak_bytes=?, cpu_usage_usec=?, pids_peak=? WHERE pid=?",
                (cgroup_path, memory_peak_bytes, cpu_usage_usec, pids_peak, pid),
            )
            conn.commit()
        if cursor.rowcount != 1:
            raise KeyError(f"unknown kernel pid {pid}")

    def add_event(
        self,
        pid: int,
        kind: str,
        detail: Mapping[str, Any] | None = None,
        *,
        now: float | None = None,
    ) -> None:
        if not isinstance(kind, str) or not kind or len(kind) > 64:
            raise KernelContractError("event kind is invalid")
        at = self._now(now)
        with self._lock:
            conn = self._connect()
            self._event(conn, pid, kind, detail or {}, at)
            conn.commit()

    def mark_terminal(
        self,
        pid: int,
        state: str,
        *,
        exit_code: int | None = None,
        error: str = "",
        timed_out: bool = False,
        now: float | None = None,
    ) -> ProcessRecord:
        if state not in TERMINAL_STATES:
            raise KernelContractError("terminal state is invalid")
        at = self._now(now)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    "UPDATE processes SET state=?, exit_code=?, error=?, timed_out=?, ended_at=? "
                    "WHERE pid=? AND state='running'",
                    (state, exit_code, error[:2000], 1 if timed_out else 0, at, pid),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    raise KernelStateError("process is not running")
                self._event(
                    conn,
                    pid,
                    "finished",
                    {"state": state, "exit_code": exit_code, "timed_out": bool(timed_out)},
                    at,
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            record = self.get(pid)
            assert record is not None
            return record

    def mark_lost(self, pid: int, *, error: str = "kernel lost track of the process", now: float | None = None) -> ProcessRecord:
        at = self._now(now)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cursor = conn.execute(
                    "UPDATE processes SET state='lost', error=?, ended_at=? WHERE pid=? AND state='running'",
                    (error[:2000], at, pid),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    raise KernelStateError("process is not running")
                self._event(conn, pid, "lost", {"error": error[:200]}, at)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            record = self.get(pid)
            assert record is not None
            return record

    def recover_orphans(self, *, now: float | None = None) -> list[ProcessRecord]:
        """Mark every ``running`` row as lost.

        Caller must hold the kernel singleton lock.  A new kernel cannot
        reattach to children it did not spawn, and pretending a dead child is
        still running would be the exact silent-success failure the runtime
        forbids.  No automatic restart is performed.
        """
        at = self._now(now)
        recovered: list[ProcessRecord] = []
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                rows = conn.execute("SELECT pid FROM processes WHERE state='running' ORDER BY pid").fetchall()
                for row in rows:
                    pid = int(row["pid"])
                    conn.execute(
                        "UPDATE processes SET state='lost', error=?, ended_at=? WHERE pid=? AND state='running'",
                        ("kernel restarted; child cannot be reattached", at, pid),
                    )
                    self._event(conn, pid, "lost", {"reason": "kernel_restart"}, at)
                    record = self.get(pid)
                    if record is not None:
                        recovered.append(record)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return recovered

    # -- reads -------------------------------------------------------------
    def get(self, pid: int) -> ProcessRecord | None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise KernelContractError("pid must be a positive integer")
        with self._lock:
            row = self._connect().execute("SELECT * FROM processes WHERE pid=?", (pid,)).fetchone()
        return None if row is None else self._row_to_record(row)

    def require(self, pid: int) -> ProcessRecord:
        record = self.get(pid)
        if record is None:
            raise KeyError(f"unknown kernel pid {pid}")
        return record

    def list(self, *, states: Iterable[str] | None = None, limit: int = 200) -> list[ProcessRecord]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0 or limit > 10_000:
            raise KernelContractError("limit is invalid")
        query = "SELECT * FROM processes"
        params: list[Any] = []
        if states is not None:
            wanted = tuple(states)
            if not wanted or any(state not in STATES for state in wanted):
                raise KernelContractError("states are invalid")
            query += " WHERE state IN (" + ",".join("?" for _ in wanted) + ")"
            params.extend(wanted)
        query += " ORDER BY pid DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._connect().execute(query, params).fetchall()
        return [self._row_to_record(row) for row in rows]

    def queued(self, *, limit: int = 200) -> list[ProcessRecord]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise KernelContractError("limit is invalid")
        with self._lock:
            rows = self._connect().execute(
                "SELECT * FROM processes WHERE state='queued' ORDER BY priority ASC, pid ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def running(self) -> list[ProcessRecord]:
        with self._lock:
            rows = self._connect().execute(
                "SELECT * FROM processes WHERE state='running' ORDER BY pid ASC"
            ).fetchall()
        return [self._row_to_record(row) for row in rows]

    def counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._connect().execute(
                "SELECT state, COUNT(*) AS n FROM processes GROUP BY state"
            ).fetchall()
        counts = {state: 0 for state in STATES}
        for row in rows:
            counts[str(row["state"])] = int(row["n"])
        return counts

    def events(self, pid: int | None = None, *, limit: int = 500) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise KernelContractError("limit is invalid")
        query = "SELECT * FROM events"
        params: list[Any] = []
        if pid is not None:
            query += " WHERE pid=?"
            params.append(pid)
        query += " ORDER BY id ASC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._connect().execute(query, params).fetchall()
        return [
            {
                "id": int(row["id"]),
                "pid": int(row["pid"]),
                "kind": str(row["kind"]),
                "detail": json.loads(row["detail_json"]),
                "at": float(row["at"]),
            }
            for row in rows
        ]

    def set_meta(self, key: str, value: str) -> None:
        if not isinstance(key, str) or not key or len(key) > 128:
            raise KernelContractError("meta key is invalid")
        if not isinstance(value, str) or len(value) > 4096:
            raise KernelContractError("meta value is invalid")
        with self._lock:
            conn = self._connect()
            conn.execute(
                "INSERT INTO meta(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            conn.commit()

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._connect().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return default if row is None else str(row["value"])
