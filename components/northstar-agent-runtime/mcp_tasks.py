"""MCP Tasks extension (``io.modelcontextprotocol/tasks``) client primitives.

The 2026-07-28 revision moved long-running work out of the core protocol and into
this extension (SEP-2663).  A server may answer ``tools/call`` with
``resultType: "task"`` instead of a final tool result; the client then polls
``tasks/get``, supplies mid-flight answers with ``tasks/update``, and may ask the
server to stop with ``tasks/cancel``.  There is deliberately no ``tasks/result``
and no ``tasks/list`` in this generation.

This module owns only the wire contract and the durable handle record.  The
client owns the policy: when to opt in, how long to wait, which approver answers
``input_required``, and what a terminal task means for the model.  Keeping the
two apart matters because a task handle is durable while an approval is not: a
process restart may resume polling, but it must not resume a human's consent.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

#: The extension identifier a client puts in per-request capabilities.
TASKS_EXTENSION = "io.modelcontextprotocol/tasks"

#: The discriminator on ``CreateTaskResult``; ordinary results use ``complete``.
RESULT_TASK = "task"

TASK_STATUSES = frozenset(
    {"working", "input_required", "completed", "failed", "cancelled"}
)
TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})

DEFAULT_POLL_INTERVAL_MS = 1_000
MIN_POLL_INTERVAL_MS = 10
MAX_POLL_INTERVAL_MS = 30_000

DEFAULT_POLL_TIMEOUT_MS = 300_000
MIN_POLL_TIMEOUT_MS = 100
MAX_POLL_TIMEOUT_MS = 3_600_000

DEFAULT_MAX_POLLS = 600
MAX_MAX_POLLS = 10_000

MAX_TASK_ID_CHARS = 512
MAX_TIMESTAMP_CHARS = 64
MAX_STATUS_MESSAGE_CHARS = 4_000
MAX_ERROR_MESSAGE_CHARS = 4_000

_HANDLE_STORE_VERSION = 1
_HANDLE_FILE_NAME = "handles.json"


class TaskError(ValueError):
    """A task result that violates the extension schema.

    Messages name the offending field, never its value: task IDs and server
    error text are untrusted input, and an exception that echoes them is an
    instruction channel with a stack trace attached.
    """


def task_extension_capability() -> dict[str, Any]:
    """The ``extensions`` map a client declares when it opts into Tasks."""
    return {TASKS_EXTENSION: {}}


def _require_mapping(value: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TaskError(f"{field_name} must be an object")
    return value


def _require_string(
    value: Any, field_name: str, *, max_chars: int, allow_empty: bool = False
) -> str:
    if not isinstance(value, str):
        raise TaskError(f"{field_name} must be a string")
    if not allow_empty and not value:
        raise TaskError(f"{field_name} must not be empty")
    if len(value) > max_chars:
        raise TaskError(f"{field_name} is longer than {max_chars} characters")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise TaskError(f"{field_name} contains a control character")
    return value


def _require_int(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    allow_none: bool = False,
) -> int | None:
    if value is None and allow_none:
        return None
    if type(value) is not int:
        raise TaskError(f"{field_name} must be an integer")
    if value < minimum:
        raise TaskError(f"{field_name} must be >= {minimum}")
    return value


def _optional_poll_interval(value: Any) -> int:
    if value is None:
        return DEFAULT_POLL_INTERVAL_MS
    parsed = _require_int(value, "pollIntervalMs")
    if parsed is None:  # pragma: no cover - allow_none is False, kept for type narrowing
        return DEFAULT_POLL_INTERVAL_MS
    return min(max(parsed, MIN_POLL_INTERVAL_MS), MAX_POLL_INTERVAL_MS)


@dataclass(frozen=True)
class TaskState:
    """One validated task snapshot from ``CreateTaskResult`` or ``tasks/get``."""

    task_id: str
    status: str
    created_at: str
    last_updated_at: str
    ttl_ms: int | None
    poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
    status_message: str = ""
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    input_requests: dict[str, Any] = field(default_factory=dict)

    @property
    def terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES

    @classmethod
    def from_create_result(cls, result: Mapping[str, Any]) -> "TaskState":
        """Validate a ``resultType: "task"`` answer to an ordinary request."""
        return _parse(result, expected_result_type=RESULT_TASK, create=True)

    @classmethod
    def from_poll_result(cls, result: Mapping[str, Any]) -> "TaskState":
        """Validate a ``tasks/get`` answer (``resultType="complete"``)."""
        return _parse(result, expected_result_type="complete", create=False)

    @classmethod
    def from_notification(cls, params: Mapping[str, Any]) -> "TaskState":
        """Validate a ``notifications/tasks`` payload.

        The notification carries the same ``DetailedTask`` object as
        ``tasks/get`` but has no JSON-RPC ``resultType`` envelope.  Keeping
        the parser here means the client cannot accidentally accept a
        notification that would fail the polling schema.
        """
        return _parse(params, expected_result_type=None, create=False)

    @classmethod
    def from_handle(cls, record: Mapping[str, Any]) -> "TaskState":
        """Rebuild a polling cursor from a persisted handle.

        A handle records only the identity needed to ask the server again; it
        deliberately does not record the last result, error or input request.
        Those are re-read from the server, which is the authority on its own
        task state.
        """
        task_id = _require_string(
            record.get("task_id"),
            "task_id",
            max_chars=MAX_TASK_ID_CHARS,
        )
        if "ttl_ms" not in record:
            raise TaskError("ttl_ms is required")
        ttl_ms = record.get("ttl_ms")
        parsed_ttl = _require_int(ttl_ms, "ttl_ms", allow_none=True)
        now = _iso_now()
        return cls(
            task_id=task_id,
            status="working",
            created_at=now,
            last_updated_at=now,
            ttl_ms=parsed_ttl,
        )


def _parse(
    result: Mapping[str, Any],
    *,
    expected_result_type: str | None,
    create: bool,
) -> TaskState:
    if not isinstance(result, Mapping):
        raise TaskError("task result must be an object")
    if expected_result_type is not None and result.get("resultType") != expected_result_type:
        raise TaskError(f"resultType must be {expected_result_type!r}")
    task_id = _require_string(
        result.get("taskId"), "taskId", max_chars=MAX_TASK_ID_CHARS
    )
    status = result.get("status")
    if not isinstance(status, str) or status not in TASK_STATUSES:
        raise TaskError("status is not one of the five Tasks extension states")
    created_at = _require_string(
        result.get("createdAt"), "createdAt", max_chars=MAX_TIMESTAMP_CHARS
    )
    last_updated_at = _require_string(
        result.get("lastUpdatedAt"),
        "lastUpdatedAt",
        max_chars=MAX_TIMESTAMP_CHARS,
    )
    if "ttlMs" not in result:
        raise TaskError("ttlMs is required (it may be null)")
    ttl_ms = _require_int(result.get("ttlMs"), "ttlMs", allow_none=True)
    poll_interval_ms = _optional_poll_interval(result.get("pollIntervalMs"))
    if "statusMessage" in result:
        status_message = _require_string(
            result.get("statusMessage"),
            "statusMessage",
            max_chars=MAX_STATUS_MESSAGE_CHARS,
            allow_empty=True,
        )
    else:
        status_message = ""

    has_result = "result" in result
    has_error = "error" in result
    has_input = "inputRequests" in result
    if status == "completed":
        if not has_result:
            raise TaskError("completed task is missing result")
        completed = dict(_require_mapping(result.get("result"), "result"))
        if has_error or has_input:
            raise TaskError("completed task carries a field belonging to another state")
        return TaskState(
            task_id=task_id,
            status=status,
            created_at=created_at,
            last_updated_at=last_updated_at,
            ttl_ms=ttl_ms,
            poll_interval_ms=poll_interval_ms,
            status_message=status_message,
            result=completed,
        )
    if status == "failed":
        if not has_error:
            raise TaskError("failed task is missing error")
        raw_error = _require_mapping(result.get("error"), "error")
        code = raw_error.get("code")
        if type(code) is not int:
            raise TaskError("error.code must be an integer")
        message = _require_string(
            raw_error.get("message", ""),
            "error.message",
            max_chars=MAX_ERROR_MESSAGE_CHARS,
            allow_empty=True,
        )
        if has_result or has_input:
            raise TaskError("failed task carries a field belonging to another state")
        return TaskState(
            task_id=task_id,
            status=status,
            created_at=created_at,
            last_updated_at=last_updated_at,
            ttl_ms=ttl_ms,
            poll_interval_ms=poll_interval_ms,
            status_message=status_message,
            error={"code": code, "message": message},
        )
    if status == "input_required":
        if not has_input:
            raise TaskError("input_required task is missing inputRequests")
        requests = dict(_require_mapping(result.get("inputRequests"), "inputRequests"))
        if has_result or has_error:
            raise TaskError(
                "input_required task carries a field belonging to another state"
            )
        return TaskState(
            task_id=task_id,
            status=status,
            created_at=created_at,
            last_updated_at=last_updated_at,
            ttl_ms=ttl_ms,
            poll_interval_ms=poll_interval_ms,
            status_message=status_message,
            input_requests=requests,
        )
    if has_result or has_error or has_input:
        raise TaskError(f"{status} task carries a field belonging to another state")
    return TaskState(
        task_id=task_id,
        status=status,
        created_at=created_at,
        last_updated_at=last_updated_at,
        ttl_ms=ttl_ms,
        poll_interval_ms=poll_interval_ms,
        status_message=status_message,
    )


def _iso_now() -> str:
    """A schema-shaped timestamp for a handle rebuilt locally.

    The client never uses this value for policy: ``ttlMs`` is checked against
    the handle's own recorded expiry, and the server's timestamps replace these
    on the first poll.
    """
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def task_handle_key(server: str, tool: str, idempotency_key: str) -> str:
    """Hash the (server, tool, idempotency key) triple into a store key.

    The raw idempotency key is content-bound and may still describe private
    arguments, so the durable store never writes it down.  SHA-256 is enough
    for lookup; this is not a password hash and is not treated as one.
    """
    material = "\x00".join((server, tool, idempotency_key)).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def default_task_store_path() -> Path:
    """``$XDG_STATE_HOME/northstar/mcp-tasks`` with the same rules as OAuth."""
    base = os.environ.get("XDG_STATE_HOME", "").strip()
    candidate = Path(base).expanduser() if base else None
    root = (
        candidate
        if candidate is not None and candidate.is_absolute()
        else Path.home() / ".local" / "state"
    )
    return root / "northstar" / "mcp-tasks"


class TaskHandleStore:
    """A 0600, atomically replaced JSON map of resumable task handles.

    Only non-terminal tasks are stored.  A terminal task is deleted before its
    result is returned to the caller, so a later retry with the same
    idempotency key starts a new request rather than polling a finished handle
    forever.  A task that times out or whose poll fails stays in the store:
    that is exactly the crash-resume case this class exists for.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory).expanduser()
        self.path = self.directory / _HANDLE_FILE_NAME
        self._lock = threading.Lock()

    # -- storage ---------------------------------------------------------

    def _check_directory(self) -> None:
        """Reject a store directory that other users can read or replace.

        The file mode alone is not enough: a group-readable directory leaks the
        handle names, and a symlinked directory lets the store write outside the
        path the operator chose.  A missing directory is fine; it is created
        0700 on first write.
        """
        try:
            info = self.directory.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            raise TaskError("task handle store directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise TaskError("task handle store directory is not a directory")
        if info.st_mode & 0o077:
            raise TaskError("task handle store directory permissions must be 0700")

    def _load(self) -> dict[str, Any]:
        self._check_directory()
        if not self.path.exists():
            return {"version": _HANDLE_STORE_VERSION, "handles": {}}
        info = self.path.lstat()
        if self.path.is_symlink() or not self.path.is_file():
            raise TaskError("task handle store is not a regular file")
        if info.st_mode & 0o077:
            raise TaskError("task handle store permissions must be 0600")
        try:
            raw = self.path.read_text(encoding="utf-8")
            document = json.loads(raw)
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise TaskError("task handle store is unreadable") from error
        if not isinstance(document, dict):
            raise TaskError("task handle store must be an object")
        if document.get("version") != _HANDLE_STORE_VERSION:
            raise TaskError("task handle store version is unsupported")
        handles = document.get("handles")
        if not isinstance(handles, dict):
            raise TaskError("task handle store has no handles map")
        return document

    def _write(self, document: Mapping[str, Any]) -> None:
        self._check_directory()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        # mkdir(exist_ok=True) accepts an existing directory; re-check after it
        # so a directory created by another process is held to the same rule.
        self._check_directory()
        try:
            self.directory.chmod(0o700)
        except OSError:
            pass
        payload = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2)
        descriptor, temporary = tempfile.mkstemp(
            dir=str(self.directory), prefix=".handles-", suffix=".tmp"
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(payload + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            directory_fd = os.open(str(self.directory), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    # -- records ---------------------------------------------------------

    def get(self, server: str, tool: str, idempotency_key: str) -> dict[str, Any] | None:
        key = task_handle_key(server, tool, idempotency_key)
        with self._lock:
            document = self._load()
            record = document["handles"].get(key)
            if record is None:
                return None
            if not isinstance(record, dict):
                raise TaskError("task handle record is malformed")
            if record.get("server") != server or record.get("tool") != tool:
                raise TaskError("task handle record does not match its key")
            if "expires_at" not in record:
                raise TaskError("task handle expiry is missing")
            expires_at = record.get("expires_at")
            if expires_at is not None:
                if type(expires_at) not in (int, float):
                    raise TaskError("task handle expiry is malformed")
                if time.time() >= float(expires_at):
                    del document["handles"][key]
                    self._write(document)
                    return None
            return dict(record)

    def put(
        self,
        server: str,
        tool: str,
        idempotency_key: str,
        task: TaskState,
    ) -> bool:
        """Store a resumable handle and report whether a restart could use it."""
        if task.terminal:
            self.delete(server, tool, idempotency_key)
            return False
        if task.ttl_ms is not None and task.ttl_ms <= 0:
            # A zero TTL means "do not retain me"; polling in this process is
            # still allowed, but there is nothing a restart could resume.
            return False
        key = task_handle_key(server, tool, idempotency_key)
        now = time.time()
        expires_at = None if task.ttl_ms is None else now + task.ttl_ms / 1000
        record = {
            "server": server,
            "tool": tool,
            "task_id": task.task_id,
            "ttl_ms": task.ttl_ms,
            "created_at": now,
            "updated_at": now,
            "expires_at": expires_at,
        }
        with self._lock:
            document = self._load()
            document["handles"][key] = record
            self._write(document)
        return True

    def delete(self, server: str, tool: str, idempotency_key: str) -> None:
        key = task_handle_key(server, tool, idempotency_key)
        with self._lock:
            document = self._load()
            if key not in document["handles"]:
                return
            del document["handles"][key]
            self._write(document)
