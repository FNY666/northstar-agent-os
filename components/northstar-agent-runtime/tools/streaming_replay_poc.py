"""Concept proof: streaming NDJSON verification and deterministic state fold.

This module intentionally keeps no complete event list in memory. It validates
每一行的 UTF-8、JSON envelope、duplicate keys and hash chain before folding the
event into a small mutable state accumulator. Snapshot mode still folds the
prefix from the authoritative log, compares its digest with the snapshot, and
then folds the tail from the verified snapshot state.

It is a proof of the streaming shape, not yet a replacement for ReplayEngine:
the production engine still owns the canonical public API and broader policy
compatibility contract.
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from tools.deterministic_kernel import (
    EVENT_SCHEMA,
    EventIntegrityError,
    KernelError,
    KernelState,
    _digest,
    _safe_text,
)
from tools.kernel_replay import ReplayResult
from tools.kernel_snapshot import KernelSnapshot, SnapshotError, snapshot_from_dict, state_digest

_EVENT_FIELDS = {"schema", "run_id", "sequence", "kind", "payload", "previous_digest", "digest"}
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MAX_EVENT_BYTES = 256 * 1024


class StreamingReplayError(EventIntegrityError):
    """A streaming verifier rejected an event or snapshot boundary.

    ``reason`` is a stable machine-readable category. The exception remains an
    ``EventIntegrityError`` so existing failure-closed callers keep one catch
    path while audit code can distinguish parser failures.
    """

    def __init__(self, message: str, *, reason: str = "integrity_error"):
        super().__init__(message)
        self.reason = reason


class _DuplicateJSONKey(ValueError):
    """Internal marker preventing duplicate-key classification by message text."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJSONKey(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _text(value: Any, field: str) -> str:
    try:
        return _safe_text(value, field)
    except KernelError as exc:
        raise StreamingReplayError(f"invalid event field: {field}") from exc


def _validate_envelope(event: Any, line_number: int, expected_sequence: int, previous: str) -> dict[str, Any]:
    if (
        not isinstance(event, dict)
        or set(event) != _EVENT_FIELDS
        or event.get("schema") != EVENT_SCHEMA
        or not isinstance(event.get("payload"), dict)
    ):
        raise StreamingReplayError(
            f"invalid event schema at line {line_number}",
            reason="invalid_envelope",
        )
    run_id = event.get("run_id")
    kind = event.get("kind")
    sequence = event.get("sequence")
    previous_digest = event.get("previous_digest")
    digest = event.get("digest")
    if (
        not isinstance(run_id, str) or not run_id or "\x00" in run_id or "\n" in run_id
        or not isinstance(kind, str) or not kind or "\x00" in kind or "\n" in kind
        or isinstance(sequence, bool) or not isinstance(sequence, int)
        or sequence != expected_sequence
        or not isinstance(previous_digest, str)
        or (previous_digest != "" and not _DIGEST_RE.fullmatch(previous_digest))
        or not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest)
        or previous_digest != previous
    ):
        raise StreamingReplayError(
            f"invalid event envelope at line {line_number}",
            reason="invalid_envelope",
        )
    body = {key: value for key, value in event.items() if key != "digest"}
    try:
        expected_digest = _digest(body)
    except KernelError as exc:
        raise StreamingReplayError(
            f"event is not canonical JSON at line {line_number}",
            reason="non_canonical_json",
        ) from exc
    if digest != expected_digest:
        raise StreamingReplayError(
            f"event digest mismatch at line {line_number}",
            reason="digest_mismatch",
        )
    return event


def iter_verified_events(event_path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield verified events one at a time without retaining the event list."""
    previous = ""
    expected_sequence = 1
    path = Path(event_path)
    try:
        stream = path.open("rb")
    except OSError as exc:
        raise StreamingReplayError("event history could not be opened") from exc
    with stream:
        for line_number, raw_line in enumerate(stream, 1):
            if not raw_line or raw_line in (b"\n", b"\r\n"):
                raise StreamingReplayError(
                    f"invalid event line {line_number}",
                    reason="empty_line",
                )
            if len(raw_line.rstrip(b"\r\n")) > _MAX_EVENT_BYTES:
                raise StreamingReplayError(
                    f"event line exceeds limit at line {line_number}",
                    reason="line_too_large",
                )
            try:
                line = raw_line.decode("utf-8")
                event = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
            except UnicodeDecodeError as exc:
                raise StreamingReplayError(
                    f"invalid UTF-8 at line {line_number}",
                    reason="invalid_utf8",
                ) from exc
            except _DuplicateJSONKey as exc:
                raise StreamingReplayError(
                    f"duplicate JSON key at line {line_number}",
                    reason="duplicate_json_key",
                ) from exc
            except json.JSONDecodeError as exc:
                raise StreamingReplayError(
                    f"invalid JSON syntax at line {line_number}",
                    reason="json_syntax_error",
                ) from exc
            except ValueError as exc:
                raise StreamingReplayError(
                    f"invalid JSON value at line {line_number}",
                    reason="json_value_error",
                ) from exc
            verified = _validate_envelope(event, line_number, expected_sequence, previous)
            yield verified
            previous = verified["digest"]
            expected_sequence += 1


@dataclass
class _Accumulator:
    run_id: str
    status: str = "running"
    sequence: int = 0
    steps: dict[str, str] | None = None
    results: dict[str, Any] | None = None
    plan_digests: dict[str, str] | None = None

    def __post_init__(self) -> None:
        self.steps = {} if self.steps is None else self.steps
        self.results = {} if self.results is None else self.results
        self.plan_digests = {} if self.plan_digests is None else self.plan_digests

    @classmethod
    def from_state(cls, state: KernelState) -> "_Accumulator":
        return cls(state.run_id, state.status, state.sequence, dict(state.steps),
                    dict(state.completed_results), dict(state.plan_digests))

    def state(self) -> KernelState:
        return KernelState(self.run_id, self.status, self.sequence, dict(self.steps or {}),
                           dict(self.results or {}), dict(self.plan_digests or {}))

    def apply(self, event: Mapping[str, Any]) -> None:
        if event["run_id"] != self.run_id or event["sequence"] != self.sequence + 1:
            raise StreamingReplayError("streaming replay sequence does not continue")
        payload = event["payload"]
        kind = event["kind"]
        steps = self.steps if self.steps is not None else {}
        results = self.results if self.results is not None else {}
        plans = self.plan_digests if self.plan_digests is not None else {}
        if kind == "run.created":
            if event["sequence"] != 1 or steps:
                raise StreamingReplayError("invalid run.created placement")
            _text(payload.get("input_digest"), "input_digest")
        elif kind == "step.planned":
            step_id = _text(payload.get("step_id"), "step_id")
            _text(payload.get("action_key"), "action_key")
            plan_digest = _text(payload.get("plan_digest"), "plan_digest")
            if step_id in steps:
                raise StreamingReplayError("step planned twice")
            steps[step_id] = "planned"
            plans[step_id] = plan_digest
        elif kind == "step.started":
            step_id = _text(payload.get("step_id"), "step_id")
            _text(payload.get("action_key"), "action_key")
            plan_digest = _text(payload.get("plan_digest"), "plan_digest")
            evidence_digest = _text(payload.get("evidence_digest"), "evidence_digest")
            if steps.get(step_id) != "planned" or plans.get(step_id) != plan_digest or not evidence_digest:
                raise StreamingReplayError("step started binding is invalid")
            steps[step_id] = "started"
        elif kind == "step.completed":
            step_id = _text(payload.get("step_id"), "step_id")
            _text(payload.get("action_key"), "action_key")
            plan_digest = _text(payload.get("plan_digest"), "plan_digest")
            evidence_digest = _text(payload.get("evidence_digest"), "evidence_digest")
            if steps.get(step_id) != "started" or plans.get(step_id) != plan_digest or not evidence_digest:
                raise StreamingReplayError("step completed binding is invalid")
            if "result" not in payload or "result_digest" not in payload:
                raise StreamingReplayError("step completed result binding is incomplete")
            try:
                expected = _digest(payload["result"])
            except KernelError as exc:
                raise StreamingReplayError("step completed result is not canonical JSON") from exc
            if payload["result_digest"] != expected:
                raise StreamingReplayError("step completed result digest mismatch")
            results[step_id] = payload["result"]
            steps[step_id] = "completed"
        elif kind == "step.failed":
            step_id = _text(payload.get("step_id"), "step_id")
            _text(payload.get("action_key"), "action_key")
            _text(payload.get("error_type"), "error_type")
            if steps.get(step_id) != "started":
                raise StreamingReplayError("step failed without start")
            steps[step_id] = "failed"
        else:
            raise StreamingReplayError(f"unsupported event kind: {kind}")
        self.sequence = event["sequence"]

    def result(self, last_digest: str) -> ReplayResult:
        state = self.state()
        recovery = tuple(sorted(step_id for step_id, value in state.steps.items() if value == "started"))
        return ReplayResult(state, state.sequence, last_digest, state_digest(state), recovery)


def _result_from_accumulator(accumulator: _Accumulator, last_digest: str) -> ReplayResult:
    return accumulator.result(last_digest)


def streaming_full_replay(event_path: str | Path, run_id: str) -> ReplayResult:
    accumulator: _Accumulator | None = None
    last_digest = ""
    for event in iter_verified_events(event_path):
        if accumulator is None:
            if event["run_id"] != run_id:
                raise StreamingReplayError("run has no matching event history")
            accumulator = _Accumulator(run_id)
        accumulator.apply(event)
        last_digest = event["digest"]
    if accumulator is None:
        raise StreamingReplayError("run has no matching event history")
    return _result_from_accumulator(accumulator, last_digest)


def streaming_replay_from_snapshot(
    event_path: str | Path,
    run_id: str,
    snapshot: KernelSnapshot | Mapping[str, Any],
) -> ReplayResult:
    try:
        verified = snapshot if isinstance(snapshot, KernelSnapshot) else snapshot_from_dict(snapshot)
    except SnapshotError:
        raise
    if verified.run_id != run_id:
        raise StreamingReplayError("snapshot run_id does not match replay request")
    prefix: _Accumulator | None = None
    tail: _Accumulator | None = None
    last_digest = ""
    for event in iter_verified_events(event_path):
        if prefix is None:
            if event["run_id"] != run_id:
                raise StreamingReplayError("run has no matching event history")
            prefix = _Accumulator(run_id)
        if event["sequence"] <= verified.sequence:
            prefix.apply(event)
            last_digest = event["digest"]
            if event["sequence"] == verified.sequence:
                if event["digest"] != verified.last_event_digest:
                    raise StreamingReplayError("snapshot anchor does not match event history")
                if state_digest(prefix.state()) != verified.state_digest:
                    raise StreamingReplayError("snapshot state does not match event-log prefix")
                tail = _Accumulator.from_state(verified.state)
        else:
            if tail is None:
                raise StreamingReplayError("snapshot sequence is outside event history")
            tail.apply(event)
            last_digest = event["digest"]
    if prefix is None or tail is None:
        raise StreamingReplayError("snapshot sequence is outside event history")
    return _result_from_accumulator(tail, last_digest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event_log", type=Path)
    parser.add_argument("run_id")
    parser.add_argument("--snapshot", type=Path, help="canonical snapshot JSON for streaming tail replay")
    args = parser.parse_args()
    if args.snapshot is None:
        result = streaming_full_replay(args.event_log, args.run_id)
    else:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
        result = streaming_replay_from_snapshot(args.event_log, args.run_id, snapshot)
    print(json.dumps({
        "last_sequence": result.last_sequence,
        "last_event_digest": result.last_event_digest,
        "state_digest": result.state_digest,
        "recovery_required_steps": list(result.recovery_required_steps),
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
