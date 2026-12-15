"""Append-only local event history and checkpoint support for durable runs.

Large payloads (at or above ``blob_store.CLAIM_CHECK_THRESHOLD_BYTES``) are
never embedded in the JSONL history: ``EventStore`` diverts them into the
content-addressed blob area next to the event file and records only the
``blob_ref`` on the event. Use :meth:`EventStore.read_blob` to fetch a
payload on demand during fold/replay; a missing or corrupt blob is
fail-closed, never silent.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from blob_store import BlobStore
from durable_contract import (
    EventContract,
    RunContract,
    StepContract,
    assert_transition,
    can_transition,
)

try:  # POSIX only; without it the append is thread-serial, not process-serial
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None  # type: ignore[assignment]

CHECKPOINT_SCHEMA_VERSION = "northstar.checkpoint.v1"
_CHECKPOINT_FIELDS = {"schema_version", "run_id", "sequence", "state", "state_digest"}
_RUN_EVENT_PREFIX = "run."
_STEP_EVENT_PREFIX = "step."

#: Suffix of the sidecar lock file that serializes appends to one history.
#: The lock is taken on the SIDECAR, never on the history itself: a reader
#: of the history is never blocked by a writer, and the history's inode is
#: never replaced under a reader.
EVENT_LOCK_SUFFIX = ".lock"


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical_json(value)).hexdigest()


def _read_lines(path: Path) -> tuple[list[EventContract], str | None, str | None]:
    """Read the whole events of a history, tolerating a torn TAIL.

    A line that does not parse is either a torn tail (the writer was
    interrupted mid-write, or a reader caught the write in flight) or
    corruption.  The two are told apart by the FILE'S OWN TERMINATION:
    an append writes one whole line terminated by a newline, so a final
    line with NO terminating newline is the remains of a write that did
    not finish.  Only the last line can be such a remains -- anything
    else is corruption and fails closed.

    The final line is then classified further, because it is either of
    two things and they need OPPOSITE repairs:

    - a **fragment** (it does not parse): the write did not finish.  It
      is not an event, so the repair DROPS it.
    - a **whole event that lost its newline** (it parses): the event is
      entirely present; only the terminator was lost.  The repair KEEPS
      it and restores the newline, because dropping it would lose a
      whole event that was successfully written.

    The reader never blocks on a writer -- the writer's lock is on the
    sidecar file, not on the history -- so a reader can legitimately
    catch a write half-done.  Reporting that as corruption would be a
    false alarm about a history that is perfectly fine once the writer
    finishes.  This mirrors ``ledger_concurrency.ConcurrentLedger``,
    which skips a torn tail on read and repairs it on the next append.

    The tail is returned alongside the events so the caller (which
    holds the lock) can repair it before appending.  The two return
    values are the fragment to drop and the event to keep; they are
    never both set.
    """
    if not path.exists():
        return [], None, None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError("event history could not be read") from error
    if not text:
        return [], None, None
    # The file ends with a newline exactly when the last write finished.
    terminated = text.endswith("\n")
    lines = text.split("\n")
    if terminated:
        # The split leaves a trailing "" for the final newline.
        lines.pop()
    events: list[EventContract] = []
    for index, line in enumerate(lines):
        is_last = index == len(lines) - 1
        if not line.strip():
            raise ValueError(f"event history contains blank line {index + 1}")
        try:
            value = json.loads(line)
            parsed = EventContract.from_dict(value)
        except (json.JSONDecodeError, TypeError, ValueError) as error:
            if is_last and not terminated:
                # A torn fragment: the write did not finish.  It is not
                # an event and not corruption; the next append drops it.
                return events, line, None
            raise ValueError(
                f"event history contains an invalid event at line {index + 1}"
            ) from error
        if is_last and not terminated:
            # A whole event that lost its newline: keep it, and let the
            # next append restore the terminator.
            return events + [parsed], None, line
        events.append(parsed)
    return events, None, None


def _repair_torn_tail(path: Path, fragment: str | None, unterminated: str | None) -> None:
    """Repair the tail of a history so the next append starts clean.

    The caller holds the append lock, so no writer is in flight and the
    tail cannot grow.

    - a **fragment** (the write did not finish) is truncated away.  It
      is not an event and not a crash.  Without this the next event
      would be appended ON TOP of the fragment and the two would MERGE
      into a line that is neither event, wedging the history
      permanently: every later read would fail closed, with no repair
      path.
    - a **whole event that lost its newline** keeps its bytes and gets
      its terminator back, so the next append starts on a fresh line.

    Either way the file ends with a newline, which is what makes the
    next read able to tell a torn tail from corruption at all.
    """
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ValueError("event history could not be read") from error
    head, _, _tail = raw.rpartition(b"\n")
    if fragment is not None:
        # Drop the fragment and keep everything before it.
        body = head + b"\n" if head else b""
    else:
        # Keep the unterminated event and restore its terminator.
        body = raw if raw.endswith(b"\n") else raw + b"\n"
    try:
        with path.open("wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as error:
        raise ValueError("event history could not be repaired") from error


def _stream_identity(events: list[EventContract]) -> dict[str, str] | None:
    if not events:
        return None
    first = events[0]
    identity = {
        "task_id": first.task_id,
        "thread_id": first.thread_id,
        "run_id": first.run_id,
        "trace_id": first.trace_id,
    }
    for event in events[1:]:
        for field, expected in identity.items():
            if getattr(event, field) != expected:
                raise ValueError(f"event {field} does not match event stream")
    return identity


def _apply_event(
    event: EventContract,
    *,
    identity: dict[str, str] | None,
    state: dict[str, Any],
) -> None:
    if identity is not None:
        for field, expected in identity.items():
            if getattr(event, field) != expected:
                raise ValueError(f"event {field} does not match event stream")

    if event.event_type == "checkpoint.created":
        if state["status"] not in {"running", "waiting"}:
            raise ValueError("checkpoint requires an active run")
        return

    if event.event_type == "run.fenced":
        # Fencing tripwire: written by the new legitimate holder after a
        # lease takeover. It carries no state transition on purpose — the
        # new epoch's derived status must not be perturbed by the record of
        # the old epoch's fencing. May appear in any run status.
        return

    if event.event_type.startswith("tool."):
        # Tool-effect ledger events (see tool_ledger.py and
        # durable_contract._EVENT_STATUS_BY_TYPE). State-neutral: they record
        # the started/completed/failed lifecycle of individual tool effects
        # inside a step without perturbing the run/step lifecycle. The
        # ledger reads the last tool.* event per tool_call_id; the store does
        # not interpret tool ordering.
        if event.step_id == "__run__":
            raise ValueError("tool lifecycle events require a real step_id")
        return

    if event.event_type.startswith(_RUN_EVENT_PREFIX):
        if event.step_id != "__run__":
            raise ValueError("run lifecycle events must use the __run__ step")
        current = state["status"]
        if current == "planned" and event.event_type == "run.created":
            if event.sequence != 1:
                raise ValueError("run.created must be the first event")
        else:
            assert_transition(current, event.status)
        state["status"] = event.status
        return

    if event.event_type.startswith(_STEP_EVENT_PREFIX):
        if event.step_id == "__run__":
            raise ValueError("step lifecycle events require a real step_id")
        current = state["steps"].get(event.step_id, {}).get("status", "planned")
        if event.event_type == "step.planned":
            if current != "planned":
                raise ValueError("step.planned may only create a planned step")
        else:
            assert_transition(current, event.status)
        state["steps"][event.step_id] = {
            "status": event.status,
            "sequence": event.sequence,
        }
        return

    raise ValueError("event type is not supported")


def _derive(events: list[EventContract]) -> dict[str, Any]:
    if not events:
        raise ValueError("run has no event history")
    identity = _stream_identity(events)
    assert identity is not None
    state: dict[str, Any] = {
        **identity,
        "status": "planned",
        "sequence": 0,
        "steps": {},
    }
    expected_sequence = 1
    for event in events:
        if event.sequence != expected_sequence:
            raise ValueError("event sequence is not contiguous")
        _apply_event(event, identity=identity, state=state)
        state["sequence"] = event.sequence
        expected_sequence += 1
    return state


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("checkpoint could not be read") from error
    if not isinstance(value, dict):
        raise ValueError("checkpoint must be an object")
    return value


def _with_identity(
    event: EventContract, *, sequence: int, event_id: str
) -> EventContract:
    """A copy of ``event`` carrying a given sequence and event id.

    The event's identity is stamped by the store rather than by the
    caller, so a caller that cannot know the next sequence (because
    another writer may commit first) is not forced to guess one.
    """
    value = event.to_dict()
    value["sequence"] = sequence
    value["event_id"] = event_id
    return EventContract.from_dict(value)


class _EventFileLock:
    """Serialize appends to one event history on this host.

    The lock file (``<history path>.lock``) is opened — never renamed and
    never deleted.  Deleting or renaming it would reopen the
    inode-replacement race the lock exists to close: two writers could then
    hold locks on different inodes while believing they serialize the same
    history.  The lock file is never written, so there is nothing to
    corrupt; if a holder crashes, the kernel releases its ``flock`` and the
    next contender proceeds.

    Two layers, held only for the duration of the critical section (never
    across an action, a heartbeat interval, or any caller code):

    - ``threading.Lock``: always held — serializes threads of this process.
    - ``fcntl.flock(LOCK_EX)``: held only where ``fcntl`` exists (POSIX) —
      serializes cooperating processes on the same host.  Where ``fcntl``
      is unavailable the append degrades honestly to thread-serial; see
      :meth:`EventStore.cross_process_serialized`.
    """

    def __init__(self, history_path: Path):
        self._lock_path = Path(str(history_path) + EVENT_LOCK_SUFFIX)
        self._thread_lock = threading.Lock()
        self._fd: int | None = None

    def __enter__(self) -> "_EventFileLock":
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._thread_lock.acquire()
        try:
            self._fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            self._thread_lock.release()
            raise
        if fcntl is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX)
            except OSError:
                os.close(self._fd)
                self._fd = None
                self._thread_lock.release()
                raise
        return self

    def __exit__(self, *exc: Any) -> bool:
        try:
            if fcntl is not None and self._fd is not None:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None
            self._thread_lock.release()
        return False


class EventStore:
    """Persist one durable run's validated, append-only event history."""

    def __init__(self, path: str | Path):
        self._path = Path(path).absolute()
        self._checkpoint_path = self._path.with_name(
            self._path.name + ".checkpoint.json"
        )
        self._blob_store = BlobStore(
            self._path.with_name(self._path.name + ".blobs")
        )
        self._file_lock = _EventFileLock(self._path)

    def _events(self) -> list[EventContract]:
        events, _fragment, _unterminated = _read_lines(self._path)
        _derive(events) if events else None
        return events

    def _events_locked(self) -> list[EventContract]:
        """The events of this history, repairing a torn tail first.

        The caller holds the append lock, so no writer is in flight and a
        torn trailing fragment cannot grow.  The fragment is dropped here
        so the append that follows starts from a clean end of file --
        otherwise the next event would be appended onto the fragment and
        the two would MERGE into a line that is neither event, wedging
        the history permanently.

        The reader path does NOT repair: it is lock-free by design, and
        it reports the tail as absent rather than as corruption.
        """
        events, fragment, unterminated = _read_lines(self._path)
        if fragment is not None or unterminated is not None:
            _repair_torn_tail(self._path, fragment, unterminated)
        _derive(events) if events else None
        return events

    @property
    def path(self) -> Path:
        """Absolute path of the JSONL event history file."""
        return self._path

    @property
    def cross_process_serialized(self) -> bool:
        """Whether appends to this history are serialized across processes.

        True on POSIX (``fcntl.flock`` on the ``<history>.lock`` sidecar).
        False where ``fcntl`` is unavailable: the critical section is then
        only serialized across threads of this process, and two processes
        racing an append can still both believe they committed.  Never
        silently stronger than this — check it before relying on the
        append across processes.
        """
        return fcntl is not None

    @property
    def blob_store(self) -> BlobStore:
        """Content-addressed blob area next to the event history file.

        Large payloads diverted by claim-check live here under their
        ``sha256`` digest; the events themselves carry only ``blob_ref``.
        """
        return self._blob_store

    def read_blob(self, event: EventContract) -> bytes | None:
        """Fetch an event's out-of-band payload, or ``None``.

        Returns ``None`` when the event carries no ``blob_ref`` (small
        payloads were never stored out-of-band — only their digest is on
        record). When a ``blob_ref`` is present the blob is fetched and
        hash-verified; a missing or corrupt blob raises ``ValueError``
        naming the event and the ref instead of silently returning
        nothing.
        """
        if not isinstance(event, EventContract):
            raise ValueError("event must be an EventContract")
        ref = event.blob_ref
        if ref is None:
            return None
        try:
            return self._blob_store.get(ref)
        except ValueError as error:
            raise ValueError(
                f"event {event.event_id} references an unreadable blob: {error}"
            ) from error

    def next_sequence(self, run_id: str) -> int:
        """The sequence the NEXT event of this stream must carry.

        Read under the same lock an append takes, so the answer is the
        sequence the next append will actually get.  A caller that
        derives the sequence from an UNLOCKED read (``len(events) + 1``)
        can compute a stale sequence when another writer commits in
        between, and its own append is then refused -- a spurious
        rejection, not a corrupted history.  Prefer
        :meth:`append_next` when the caller has no reason to pin the
        sequence itself.
        """
        with self._file_lock:
            return len(self._events_locked()) + 1

    def append_next(self, event: EventContract) -> EventContract:
        """Append an event, deriving its sequence and event id.

        The sequence and the event id are derived INSIDE the append's
        critical section, so they are never stale: a caller that cannot
        know the next sequence (because another writer may commit first)
        is not forced to guess one and then be refused for guessing.

        The returned event is the one that was persisted, which carries a
        different sequence and event id than the caller's draft.
        """
        if not isinstance(event, EventContract):
            raise ValueError("event must be an EventContract")
        with self._file_lock:
            events = self._events_locked()
            identity = _stream_identity(events)
            if identity is not None:
                for field, expected in identity.items():
                    if getattr(event, field) != expected:
                        raise ValueError(
                            f"event {field} does not match event stream"
                        )
            next_sequence = len(events) + 1
            next_event_id = f"event-{next_sequence:06d}"
            for existing in events:
                if existing.idempotency_key == event.idempotency_key:
                    # Compare the draft against the persisted event with
                    # the DERIVED fields stamped out, so a repeat of the
                    # same decision is recognised as the same event
                    # rather than as a conflict on the placeholder.
                    stamped = _with_identity(
                        event,
                        sequence=existing.sequence,
                        event_id=existing.event_id,
                    )
                    if existing.canonical_json() == stamped.canonical_json():
                        return existing
                    raise ValueError(
                        "idempotency key conflicts with existing event"
                    )
            # The DRAFT's event id is a placeholder: the store derives the
            # real one.  A stale draft id (a caller that read the history
            # before another writer committed) must therefore NOT be read
            # as a conflict -- refusing it would discard a legitimate
            # event in exactly the race the derived id exists to survive.
            #
            # What must be unique is the DERIVED id.  It is derived from
            # the sequence, which is unique among the events, but the ids
            # of already-persisted events were chosen by their callers and
            # may collide with the derived one.  A collision is refused
            # rather than papered over: writing it would put two events
            # with the same id into the history.
            if any(existing.event_id == next_event_id for existing in events):
                raise ValueError("derived event id conflicts with existing event")
            stamped = _with_identity(
                event, sequence=next_sequence, event_id=next_event_id
            )
            return self._append_locked(stamped, events)

    def append_event(self, event: EventContract) -> EventContract:
        if not isinstance(event, EventContract):
            raise ValueError("event must be an EventContract")
        # The whole read-decide-write is ONE critical section.  Without it
        # two writers both read a history of length N, both compute
        # sequence N+1, and both append it: the history then holds two
        # events with the same sequence, and EVERY later read of it fails
        # closed ("event sequence is not contiguous") with no repair path.
        # The lock is taken on a sidecar, so a reader is never blocked.
        with self._file_lock:
            events = self._events_locked()
            identity = _stream_identity(events)
            if identity is not None:
                for field, expected in identity.items():
                    if getattr(event, field) != expected:
                        raise ValueError(f"event {field} does not match event stream")

            for existing in events:
                if existing.idempotency_key == event.idempotency_key:
                    if existing.canonical_json() == event.canonical_json():
                        return existing
                    raise ValueError("idempotency key conflicts with existing event")
                if existing.event_id == event.event_id:
                    raise ValueError("event_id conflicts with existing event")

            expected_sequence = len(events) + 1
            if event.sequence != expected_sequence:
                raise ValueError("event sequence must be the next contiguous sequence")
            return self._append_locked(event, events)

    def _append_locked(
        self, event: EventContract, events: list[EventContract]
    ) -> EventContract:
        """Write one event to the history.  The caller holds the lock.

        The event is validated against the history it will extend BEFORE
        it is written, so a rejected event never lands and a landed event
        never breaks the stream.
        """
        candidate = events + [event]
        _derive(candidate)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        line = _canonical_json(event.to_dict()) + b"\n"
        try:
            with self._path.open("ab") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as error:
            raise ValueError("event could not be appended") from error
        return event

    def read_history(self, run_id: str) -> list[EventContract]:
        events = self._events()
        if events and events[0].run_id != run_id:
            raise ValueError("requested run_id does not match event history")
        return events

    def derive_state(self, run_id: str) -> dict[str, Any]:
        events = self.read_history(run_id)
        return _derive(events)

    def replay(self, run_id: str) -> dict[str, Any]:
        return self.derive_state(run_id)

    def create_checkpoint(self, run_id: str) -> dict[str, Any]:
        """Checkpoint the current state of a run.

        The state is derived and the checkpoint is written INSIDE the
        append lock, so the checkpoint can never be STALE: a checkpoint
        whose sequence is older than the history it describes is
        worthless by the store's own rule (``restore`` refuses a
        checkpoint that is not equal to the replayed history), and it
        would leave the file on disk describing a history that no longer
        exists.

        The write itself is atomic (temp file, fsync, rename), so a
        reader never sees a half-written checkpoint.
        """
        with self._file_lock:
            state = self.derive_state(run_id)
            checkpoint = {
                "schema_version": CHECKPOINT_SCHEMA_VERSION,
                "run_id": run_id,
                "sequence": state["sequence"],
                "state": state,
                "state_digest": _digest(state),
            }
            self._checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(
                prefix=self._checkpoint_path.name + ".",
                dir=str(self._checkpoint_path.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(checkpoint, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self._checkpoint_path)
            except OSError as error:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise ValueError("checkpoint could not be persisted") from error
            return checkpoint

    def _validate_checkpoint(
        self, run_id: str, checkpoint: Any, current: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(checkpoint, dict):
            raise ValueError("checkpoint must be an object")
        if set(checkpoint) != _CHECKPOINT_FIELDS:
            raise ValueError("checkpoint has unknown or missing fields")
        if checkpoint["schema_version"] != CHECKPOINT_SCHEMA_VERSION:
            raise ValueError("checkpoint schema_version is invalid")
        if checkpoint["run_id"] != run_id:
            raise ValueError("checkpoint run_id does not match")
        sequence = checkpoint["sequence"]
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence <= 0:
            raise ValueError("checkpoint sequence is invalid")
        state = checkpoint["state"]
        if not isinstance(state, dict):
            raise ValueError("checkpoint state is invalid")
        if state.get("run_id") != run_id:
            raise ValueError("checkpoint state run_id does not match")
        if checkpoint["state_digest"] != _digest(state):
            raise ValueError("checkpoint state digest is invalid")
        if sequence != current["sequence"]:
            raise ValueError("checkpoint is stale relative to event history")
        if state != current:
            raise ValueError("checkpoint state does not match event history")
        return state

    def restore(
        self, run_id: str, *, checkpoint: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        current = self.derive_state(run_id)
        if checkpoint is None:
            if not self._checkpoint_path.exists():
                raise ValueError("no checkpoint exists for run")
            checkpoint = _read_json_object(self._checkpoint_path)
        return self._validate_checkpoint(run_id, checkpoint, current)
