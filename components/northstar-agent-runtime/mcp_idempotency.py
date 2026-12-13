"""Server-side reference idempotency ledger for MCP ``tools/call``.

This module is a **receiver-side reference implementation**, not a client
feature and not a production exactly-once service.  The Northstar client can
send a stable effect key on one of two wire carriers (``params._meta`` by
default, or the SEP-3182 draft's top-level ``params.idempotencyKey``), but it
cannot make a server deduplicate.  A server that wants to honour the contract
needs to reserve the key *before* dispatch, retain the first result, and reject
a second payload under the same key.

The ledger deliberately keeps the application-level semantics narrow:

* the key identifies an intended operation, not merely its bytes; the caller
  must supply an authenticated ``scope`` (tenant/principal/workspace) and a
  stable ``tool`` name;
* the arguments are canonicalised and fingerprinted; the same key with a
  different fingerprint is a conflict, never a replay;
* a duplicate while the first call is still running is ``in_flight``; a
  completed call replays its stored JSON result;
* a handler that fails after it may have caused an external effect should
  call :meth:`IdempotencyLedger.mark_outcome_unknown`, which blocks automatic
  replay until an operator reconciles the downstream state;
* expiry is a bounded retention window, not a promise of permanent
  deduplication.  Once a record expires the same key can start a new
  operation, exactly like a payment provider whose idempotency window ended.
  An ``in_progress`` record is never evicted automatically: a handler that
  runs longer than the TTL must not be raced by a second execution.  The
  server must resolve it with ``abandon()`` (known pre-effect failure) or
  ``mark_outcome_unknown()`` (ambiguous outcome) instead.

Storage is SQLite with ``BEGIN IMMEDIATE`` around the claim, so concurrent
writers serialize and only one of them can insert the in-progress row.  A
single file is shared by all workers that use the same path; a multi-instance
deployment must put that file on a filesystem with working SQLite locking, or
replace the ledger with its database's equivalent.  SQLite is used here
because it makes the reference runnable with the standard library; it is not a
claim that a local file is a suitable production store for every deployment.

The module is intentionally not imported by :mod:`mcp_client`.  It is a
reference for MCP server authors and the fixture used by the end-to-end tests.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


#: A new claim was inserted; the caller must execute the handler once.
IDEMPOTENCY_NEW = "new"
#: The same key and fingerprint already completed; return the stored result.
IDEMPOTENCY_REPLAY = "replay"
#: The same key and fingerprint is currently being executed elsewhere.
IDEMPOTENCY_IN_FLIGHT = "in_flight"
#: The key is already bound to a different canonical payload.
IDEMPOTENCY_CONFLICT = "conflict"
#: The first attempt's external outcome could not be established.
IDEMPOTENCY_OUTCOME_UNKNOWN = "outcome_unknown"

IDEMPOTENCY_DECISIONS = frozenset(
    {
        IDEMPOTENCY_NEW,
        IDEMPOTENCY_REPLAY,
        IDEMPOTENCY_IN_FLIGHT,
        IDEMPOTENCY_CONFLICT,
        IDEMPOTENCY_OUTCOME_UNKNOWN,
    }
)

DEFAULT_TTL_SECONDS = 24 * 60 * 60
MIN_TTL_SECONDS = 1
MAX_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_KEY_CHARS = 256
MAX_SCOPE_CHARS = 512
MAX_TOOL_CHARS = 256
MAX_ARGUMENTS_BYTES = 1_000_000
MAX_RESULT_BYTES = 1_000_000
MAX_JSON_DEPTH = 64
DEFAULT_BUSY_TIMEOUT_MS = 5_000

_STATUS_IN_PROGRESS = "in_progress"
_STATUS_COMPLETED = "completed"
_STATUS_OUTCOME_UNKNOWN = "outcome_unknown"


class IdempotencyError(ValueError):
    """Invalid input, a corrupt ledger row, or an illegal state transition."""


def _validated_text(value: Any, *, name: str, max_chars: int) -> str:
    if not isinstance(value, str):
        raise IdempotencyError(f"{name} must be a string")
    if not value or not value.strip():
        raise IdempotencyError(f"{name} must be a non-empty string")
    if len(value) > max_chars:
        raise IdempotencyError(f"{name} exceeds {max_chars} characters")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise IdempotencyError(f"{name} is not valid UTF-8") from error
    if len(encoded) > max_chars * 4:
        raise IdempotencyError(f"{name} is too large")
    for character in value:
        codepoint = ord(character)
        if codepoint < 0x20 or codepoint == 0x7F:
            raise IdempotencyError(f"{name} must not contain control characters")
    return value


def _validate_json_value(value: Any, *, depth: int = 0) -> None:
    """Reject values that cannot be represented unambiguously as JSON."""
    if depth > MAX_JSON_DEPTH:
        raise IdempotencyError(f"JSON value is nested deeper than {MAX_JSON_DEPTH} levels")
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise IdempotencyError("JSON numbers must be finite")
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_value(item, depth=depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise IdempotencyError("JSON object keys must be strings")
            _validate_json_value(item, depth=depth + 1)
        return
    raise IdempotencyError(
        f"value of type {type(value).__name__} is not JSON-serializable"
    )


def canonical_arguments_json(arguments: Mapping[str, Any]) -> str:
    """Return deterministic compact JSON for one ``arguments`` object.

    Recursive key sorting makes ``{"a": 1, "b": 2}`` and
    ``{"b": 2, "a": 1}`` the same fingerprint.  Values are not coerced:
    ``1``, ``1.0`` and ``"1"`` remain different payloads.  Callers that deal
    with money should normalise to integer minor units before calling this
    function, as the design note in the repository recommends.
    """
    if not isinstance(arguments, Mapping):
        raise IdempotencyError("arguments must be a JSON object")
    _validate_json_value(arguments)
    try:
        encoded = json.dumps(
            dict(arguments),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise IdempotencyError(f"arguments are not valid JSON: {error}") from error
    if len(encoded.encode("utf-8")) > MAX_ARGUMENTS_BYTES:
        raise IdempotencyError(
            f"arguments exceed the {MAX_ARGUMENTS_BYTES}-byte reference limit"
        )
    return encoded


def canonical_arguments_digest(arguments: Mapping[str, Any]) -> str:
    """SHA-256 of :func:`canonical_arguments_json`."""
    encoded = canonical_arguments_json(arguments)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _canonical_result_json(result: Any) -> str:
    _validate_json_value(result)
    try:
        encoded = json.dumps(
            result,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as error:
        raise IdempotencyError(f"result is not valid JSON: {error}") from error
    if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
        raise IdempotencyError(
            f"result exceeds the {MAX_RESULT_BYTES}-byte reference limit"
        )
    return encoded


@dataclass(frozen=True)
class IdempotencyClaim:
    """The outcome of one atomic reservation attempt."""

    decision: str
    scope: str
    tool: str
    key: str
    fingerprint: str
    claim_id: str
    result: Any | None = None
    expires_at: int | None = None

    @property
    def should_execute(self) -> bool:
        return self.decision == IDEMPOTENCY_NEW


class IdempotencyLedger:
    """A small SQLite-backed reference ledger for MCP tool dispatch."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_result_bytes: int = MAX_RESULT_BYTES,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
            raise IdempotencyError("ttl_seconds must be an integer")
        if not MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS:
            raise IdempotencyError(
                f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
            )
        if not isinstance(max_result_bytes, int) or isinstance(max_result_bytes, bool):
            raise IdempotencyError("max_result_bytes must be an integer")
        if not 1 <= max_result_bytes <= MAX_RESULT_BYTES:
            raise IdempotencyError(
                f"max_result_bytes must be between 1 and {MAX_RESULT_BYTES}"
            )
        if not isinstance(busy_timeout_ms, int) or isinstance(busy_timeout_ms, bool):
            raise IdempotencyError("busy_timeout_ms must be an integer")
        if not 1 <= busy_timeout_ms <= 60_000:
            raise IdempotencyError("busy_timeout_ms must be between 1 and 60000")

        path_text = os.fspath(path)
        if not isinstance(path_text, str) or not path_text:
            raise IdempotencyError("path must be a non-empty filesystem path")
        if path_text == ":memory:":
            raise IdempotencyError(
                "an in-memory SQLite database cannot be shared by the per-call "
                "connections this ledger uses; use a durable file"
            )
        self.path = str(Path(path_text).expanduser().resolve())
        if Path(self.path).is_dir():
            raise IdempotencyError("path must name a SQLite file, not a directory")
        parent = Path(self.path).parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.ttl_seconds = ttl_seconds
        self.max_result_bytes = max_result_bytes
        self.busy_timeout_ms = busy_timeout_ms
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS mcp_idempotency_records (
                        scope TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        idem_key TEXT NOT NULL,
                        claim_id TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        status TEXT NOT NULL CHECK (
                            status IN ('in_progress', 'completed', 'outcome_unknown')
                        ),
                        result_json TEXT,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (scope, tool, idem_key)
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_mcp_idem_expires_at
                    ON mcp_idempotency_records (expires_at)
                    """
                )
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        if os.name == "posix":
            os.chmod(self.path, 0o600)

    def _claim(
        self,
        *,
        decision: str,
        scope: str,
        tool: str,
        key: str,
        fingerprint: str,
        claim_id: str,
        result: Any | None = None,
        expires_at: int | None = None,
    ) -> IdempotencyClaim:
        return IdempotencyClaim(
            decision=decision,
            scope=scope,
            tool=tool,
            key=key,
            fingerprint=fingerprint,
            claim_id=claim_id,
            result=result,
            expires_at=expires_at,
        )

    def _now(self, now: int | None) -> int:
        if now is None:
            return int(time.time())
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise IdempotencyError("now must be a non-negative integer")
        return now

    def reserve(
        self,
        *,
        scope: str,
        tool: str,
        key: str,
        arguments: Mapping[str, Any],
        now: int | None = None,
    ) -> IdempotencyClaim:
        """Atomically claim, replay, or reject one ``(scope, tool, key)``.

        The caller must execute the handler only when
        ``claim.should_execute`` is true.  Every other decision is final for
        that request; in particular, ``in_flight`` is not a licence to race
        the first handler.
        """
        scope = _validated_text(scope, name="scope", max_chars=MAX_SCOPE_CHARS)
        tool = _validated_text(tool, name="tool", max_chars=MAX_TOOL_CHARS)
        key = _validated_text(key, name="key", max_chars=MAX_KEY_CHARS)
        fingerprint = canonical_arguments_digest(arguments)
        current_time = self._now(now)
        expires_at = current_time + self.ttl_seconds

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    DELETE FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND expires_at <= ? AND status != 'in_progress'
                    """,
                    (scope, tool, key, current_time),
                )
                row = connection.execute(
                    """
                    SELECT claim_id, fingerprint, status, result_json, expires_at
                      FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                    """,
                    (scope, tool, key),
                ).fetchone()
                if row is None:
                    claim_id = secrets.token_hex(16)
                    connection.execute(
                        """
                        INSERT INTO mcp_idempotency_records (
                            scope, tool, idem_key, claim_id, fingerprint, status,
                            result_json, created_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
                        """,
                        (
                            scope,
                            tool,
                            key,
                            claim_id,
                            fingerprint,
                            _STATUS_IN_PROGRESS,
                            current_time,
                            expires_at,
                        ),
                    )
                    connection.commit()
                    return self._claim(
                        decision=IDEMPOTENCY_NEW,
                        scope=scope,
                        tool=tool,
                        key=key,
                        fingerprint=fingerprint,
                        claim_id=claim_id,
                        expires_at=expires_at,
                    )

                if row["fingerprint"] != fingerprint:
                    connection.commit()
                    return self._claim(
                        decision=IDEMPOTENCY_CONFLICT,
                        scope=scope,
                        tool=tool,
                        key=key,
                        fingerprint=fingerprint,
                        claim_id=str(row["claim_id"]),
                        expires_at=int(row["expires_at"]),
                    )
                if row["status"] == _STATUS_COMPLETED:
                    result = self._decode_result(row["result_json"])
                    connection.commit()
                    return self._claim(
                        decision=IDEMPOTENCY_REPLAY,
                        scope=scope,
                        tool=tool,
                        key=key,
                        fingerprint=fingerprint,
                        claim_id=str(row["claim_id"]),
                        result=result,
                        expires_at=int(row["expires_at"]),
                    )
                if row["status"] == _STATUS_OUTCOME_UNKNOWN:
                    connection.commit()
                    return self._claim(
                        decision=IDEMPOTENCY_OUTCOME_UNKNOWN,
                        scope=scope,
                        tool=tool,
                        key=key,
                        fingerprint=fingerprint,
                        claim_id=str(row["claim_id"]),
                        expires_at=int(row["expires_at"]),
                    )
                connection.commit()
                return self._claim(
                    decision=IDEMPOTENCY_IN_FLIGHT,
                    scope=scope,
                    tool=tool,
                    key=key,
                    fingerprint=fingerprint,
                    claim_id=str(row["claim_id"]),
                    expires_at=int(row["expires_at"]),
                )
            except BaseException:
                connection.rollback()
                raise

    def complete(
        self,
        claim: IdempotencyClaim,
        result: Any,
        *,
        now: int | None = None,
    ) -> None:
        """Store the first result, idempotently for the same claim.

        If the process crashes after the external effect but before this call,
        the row stays ``in_progress`` and a retry is rejected as in-flight;
        that is the safe direction.  If this method itself is retried after a
        successful commit, the stored result is compared and returned without
        changing it.
        """
        self._validate_claim(claim)
        if claim.decision != IDEMPOTENCY_NEW:
            raise IdempotencyError("complete() requires a new claim")
        result_json = self._encode_result(result)
        current_time = self._now(now)
        expires_at = current_time + self.ttl_seconds

        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT claim_id, fingerprint, status, result_json
                      FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                    """,
                    (claim.scope, claim.tool, claim.key),
                ).fetchone()
                if row is None:
                    raise IdempotencyError("cannot complete a claim whose record disappeared")
                if row["claim_id"] != claim.claim_id:
                    raise IdempotencyError(
                        "cannot complete a stale claim; a newer reservation owns this key"
                    )
                if row["fingerprint"] != claim.fingerprint:
                    raise IdempotencyError("cannot complete a claim with a changed fingerprint")
                if row["status"] == _STATUS_COMPLETED:
                    if row["result_json"] != result_json:
                        raise IdempotencyError(
                            "cannot replace a completed result with a different result"
                        )
                    connection.commit()
                    return
                if row["status"] != _STATUS_IN_PROGRESS:
                    raise IdempotencyError(
                        f"cannot complete a claim in status {row['status']!r}"
                    )
                connection.execute(
                    """
                    UPDATE mcp_idempotency_records
                       SET status = ?, result_json = ?, expires_at = ?
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND claim_id = ? AND fingerprint = ? AND status = ?
                    """,
                    (
                        _STATUS_COMPLETED,
                        result_json,
                        expires_at,
                        claim.scope,
                        claim.tool,
                        claim.key,
                        claim.claim_id,
                        claim.fingerprint,
                        _STATUS_IN_PROGRESS,
                    ),
                )
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def abandon(self, claim: IdempotencyClaim) -> bool:
        """Release an in-progress claim after a deterministic pre-effect failure.

        Do **not** call this after an external mutation whose outcome is
        unknown; use :meth:`mark_outcome_unknown` instead.  Releasing such a
        claim would invite the duplicate effect the ledger exists to prevent.
        """
        self._validate_claim(claim)
        if claim.decision != IDEMPOTENCY_NEW:
            raise IdempotencyError("abandon() requires a new claim")
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT claim_id, status FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND fingerprint = ?
                    """,
                    (claim.scope, claim.tool, claim.key, claim.fingerprint),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return False
                if row["claim_id"] != claim.claim_id:
                    raise IdempotencyError(
                        "cannot abandon a stale claim; a newer reservation owns this key"
                    )
                if row["status"] != _STATUS_IN_PROGRESS:
                    raise IdempotencyError(
                        f"cannot abandon a claim in status {row['status']!r}"
                    )
                connection.execute(
                    """
                    DELETE FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND claim_id = ? AND fingerprint = ? AND status = ?
                    """,
                    (
                        claim.scope,
                        claim.tool,
                        claim.key,
                        claim.claim_id,
                        claim.fingerprint,
                        _STATUS_IN_PROGRESS,
                    ),
                )
                connection.commit()
                return True
            except BaseException:
                connection.rollback()
                raise

    def mark_outcome_unknown(
        self,
        claim: IdempotencyClaim,
        *,
        now: int | None = None,
    ) -> None:
        """Retain a claim whose external effect may have happened.

        A later request with the same key and payload receives
        ``outcome_unknown`` instead of a replay or a fresh execution.  The
        server must reconcile the downstream state and then either call
        :meth:`resolve_outcome_unknown` with the known result or deliberately
        expire/delete the record.

        A restarted worker can pass the ``in_flight`` claim returned by
        :meth:`reserve` for the same key and payload; this is the recovery
        path that prevents an orphaned in-progress row from becoming a
        permanent denial of service.  A ``new`` claim is accepted too, for the
        case where the handler failed after dispatch but before it could call
        this method.
        """
        self._validate_claim(claim)
        if claim.decision not in (IDEMPOTENCY_NEW, IDEMPOTENCY_IN_FLIGHT):
            raise IdempotencyError(
                "mark_outcome_unknown() requires a new or in_flight claim"
            )
        current_time = self._now(now)
        expires_at = current_time + self.ttl_seconds
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT claim_id, status FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND fingerprint = ?
                    """,
                    (claim.scope, claim.tool, claim.key, claim.fingerprint),
                ).fetchone()
                if row is None:
                    raise IdempotencyError("cannot mark a missing claim as unknown")
                if row["claim_id"] != claim.claim_id:
                    raise IdempotencyError(
                        "cannot mark a stale claim as unknown; a newer reservation owns this key"
                    )
                if row["status"] == _STATUS_OUTCOME_UNKNOWN:
                    connection.commit()
                    return
                if row["status"] != _STATUS_IN_PROGRESS:
                    raise IdempotencyError(
                        f"cannot mark a claim in status {row['status']!r} as unknown"
                    )
                connection.execute(
                    """
                    UPDATE mcp_idempotency_records
                       SET status = ?, result_json = NULL, expires_at = ?
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND claim_id = ? AND fingerprint = ? AND status = ?
                    """,
                    (
                        _STATUS_OUTCOME_UNKNOWN,
                        expires_at,
                        claim.scope,
                        claim.tool,
                        claim.key,
                        claim.claim_id,
                        claim.fingerprint,
                        _STATUS_IN_PROGRESS,
                    ),
                )
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def resolve_outcome_unknown(
        self,
        claim: IdempotencyClaim,
        result: Any,
        *,
        now: int | None = None,
    ) -> None:
        """Store the result established by downstream reconciliation.

        This is the closing half of :meth:`mark_outcome_unknown`.  It accepts
        only an ``outcome_unknown`` claim, verifies the same ``claim_id`` (so
        a stale reconciliation cannot overwrite a newer reservation), and
        turns the record into a normal replayable ``completed`` result.
        Calling it again with the same result is idempotent; a different
        result is rejected.
        """
        self._validate_claim(claim)
        if claim.decision != IDEMPOTENCY_OUTCOME_UNKNOWN:
            raise IdempotencyError(
                "resolve_outcome_unknown() requires an outcome_unknown claim"
            )
        result_json = self._encode_result(result)
        current_time = self._now(now)
        expires_at = current_time + self.ttl_seconds
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT claim_id, fingerprint, status, result_json
                     FROM mcp_idempotency_records
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                    """,
                    (claim.scope, claim.tool, claim.key),
                ).fetchone()
                if row is None:
                    raise IdempotencyError(
                        "cannot resolve a claim whose record disappeared"
                    )
                if row["claim_id"] != claim.claim_id:
                    raise IdempotencyError(
                        "cannot resolve a stale claim; a newer reservation owns this key"
                    )
                if row["fingerprint"] != claim.fingerprint:
                    raise IdempotencyError(
                        "cannot resolve a claim with a changed fingerprint"
                    )
                if row["status"] == _STATUS_COMPLETED:
                    if row["result_json"] != result_json:
                        raise IdempotencyError(
                            "cannot replace a completed result with a different result"
                        )
                    connection.commit()
                    return
                if row["status"] != _STATUS_OUTCOME_UNKNOWN:
                    raise IdempotencyError(
                        f"cannot resolve a claim in status {row['status']!r}"
                    )
                connection.execute(
                    """
                    UPDATE mcp_idempotency_records
                       SET status = ?, result_json = ?, expires_at = ?
                     WHERE scope = ? AND tool = ? AND idem_key = ?
                       AND claim_id = ? AND status = ?
                    """,
                    (
                        _STATUS_COMPLETED,
                        result_json,
                        expires_at,
                        claim.scope,
                        claim.tool,
                        claim.key,
                        claim.claim_id,
                        _STATUS_OUTCOME_UNKNOWN,
                    ),
                )
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def purge_expired(self, *, now: int | None = None) -> int:
        """Delete expired **terminal** records and return the number removed.

        An expired ``in_progress`` row is deliberately retained: deleting it
        would let a second request start the same operation while the first
        handler may still be running.  Resolve such a row explicitly with
        :meth:`abandon` or :meth:`mark_outcome_unknown`.
        """
        current_time = self._now(now)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    "DELETE FROM mcp_idempotency_records "
                    "WHERE expires_at <= ? AND status != 'in_progress'",
                    (current_time,),
                )
                connection.commit()
                return int(cursor.rowcount)
            except BaseException:
                connection.rollback()
                raise

    def _encode_result(self, result: Any) -> str:
        encoded = _canonical_result_json(result)
        if len(encoded.encode("utf-8")) > self.max_result_bytes:
            raise IdempotencyError(
                f"result exceeds the configured {self.max_result_bytes}-byte limit"
            )
        return encoded

    @staticmethod
    def _decode_result(raw: Any) -> Any:
        if not isinstance(raw, str):
            raise IdempotencyError("completed record has no JSON result")
        try:
            return json.loads(raw)
        except (TypeError, ValueError) as error:
            raise IdempotencyError("completed record has a corrupt JSON result") from error

    @staticmethod
    def _validate_claim(claim: IdempotencyClaim) -> None:
        if not isinstance(claim, IdempotencyClaim):
            raise IdempotencyError("claim must be an IdempotencyClaim")
        if claim.decision not in IDEMPOTENCY_DECISIONS:
            raise IdempotencyError("claim has an unknown decision")
        _validated_text(claim.scope, name="scope", max_chars=MAX_SCOPE_CHARS)
        _validated_text(claim.tool, name="tool", max_chars=MAX_TOOL_CHARS)
        _validated_text(claim.key, name="key", max_chars=MAX_KEY_CHARS)
        if not isinstance(claim.fingerprint, str) or len(claim.fingerprint) != 64:
            raise IdempotencyError("claim has an invalid fingerprint")
        if (
            not isinstance(claim.claim_id, str)
            or len(claim.claim_id) != 32
            or any(character not in "0123456789abcdef" for character in claim.claim_id)
        ):
            raise IdempotencyError("claim has an invalid claim_id")


__all__ = [
    "DEFAULT_BUSY_TIMEOUT_MS",
    "DEFAULT_TTL_SECONDS",
    "IDEMPOTENCY_CONFLICT",
    "IDEMPOTENCY_DECISIONS",
    "IDEMPOTENCY_IN_FLIGHT",
    "IDEMPOTENCY_NEW",
    "IDEMPOTENCY_OUTCOME_UNKNOWN",
    "IDEMPOTENCY_REPLAY",
    "IdempotencyClaim",
    "IdempotencyError",
    "IdempotencyLedger",
    "MAX_ARGUMENTS_BYTES",
    "MAX_JSON_DEPTH",
    "MAX_KEY_CHARS",
    "MAX_RESULT_BYTES",
    "MAX_SCOPE_CHARS",
    "MAX_TOOL_CHARS",
    "MAX_TTL_SECONDS",
    "MIN_TTL_SECONDS",
    "canonical_arguments_digest",
    "canonical_arguments_json",
]
