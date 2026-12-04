"""Pure canonical state and snapshot functions for the deterministic kernel.

This Phase A module performs no file I/O and has no clock or randomness. Event
history remains the source of truth; snapshots are verified indexes over a
state and an exact event-log anchor.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from tools.deterministic_kernel import KernelError, KernelState

STATE_SCHEMA = "northstar.kernel-state.v1"
SNAPSHOT_SCHEMA = "northstar.kernel-snapshot.v1"
_SHA256_PREFIX = "sha256:"
_SHA256_LENGTH = len(_SHA256_PREFIX) + 64
_STATE_FIELDS = {"schema", "run_id", "status", "sequence", "steps", "completed_results", "plan_digests"}
_SNAPSHOT_FIELDS = {
    "schema", "run_id", "sequence", "last_event_digest", "state",
    "state_digest", "snapshot_digest",
}


class SnapshotError(KernelError):
    """Base class for invalid state or snapshot data."""


class SnapshotCorrupt(SnapshotError):
    """A snapshot or embedded state failed strict validation."""


class SnapshotStale(SnapshotError):
    """A snapshot anchor is not usable for the requested event history."""


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SnapshotCorrupt("value is not canonical JSON") from exc


def _digest(value: Any) -> str:
    return _SHA256_PREFIX + hashlib.sha256(_canonical(value)).hexdigest()


def _digest_text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_LENGTH
        or not value.startswith(_SHA256_PREFIX)
        or any(char not in "0123456789abcdef" for char in value[len(_SHA256_PREFIX):])
    ):
        raise SnapshotCorrupt(f"{field} must be sha256: plus 64 lowercase hex characters")
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\n" in value:
        raise SnapshotCorrupt(f"{field} must be a non-empty single-line string")
    return value


def _positive_or_zero_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SnapshotCorrupt(f"{field} must be a non-negative integer")
    return value


def _sorted_string_map(value: Any, field: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise SnapshotCorrupt(f"{field} must be an object")
    result: dict[str, str] = {}
    for key, item in value.items():
        key = _text(key, f"{field} key")
        result[key] = _text(item, f"{field}[{key!r}]")
    return {key: result[key] for key in sorted(result)}


def _sorted_result_map(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise SnapshotCorrupt(f"{field} must be an object")
    result: dict[str, Any] = {}
    for key, item in value.items():
        key = _text(key, f"{field} key")
        # Canonicalization is also the bounded type/NaN check. A copy prevents
        # callers from mutating a parsed snapshot through a nested object.
        try:
            result[key] = json.loads(_canonical(item).decode("utf-8"))
        except (SnapshotCorrupt, json.JSONDecodeError) as exc:
            raise SnapshotCorrupt(f"{field}[{key!r}] is not a JSON value") from exc
    return {key: result[key] for key in sorted(result)}


def state_to_dict(state: KernelState) -> dict[str, Any]:
    """Return the only canonical JSON shape permitted for kernel state."""
    if not isinstance(state, KernelState):
        raise SnapshotCorrupt("state must be a KernelState")
    result = {
        "schema": STATE_SCHEMA,
        "run_id": _text(state.run_id, "run_id"),
        "status": _text(state.status, "status"),
        "sequence": _positive_or_zero_int(state.sequence, "sequence"),
        "steps": _sorted_string_map(state.steps, "steps"),
        "completed_results": _sorted_result_map(state.completed_results, "completed_results"),
        "plan_digests": _sorted_string_map(state.plan_digests, "plan_digests"),
    }
    if set(result) != _STATE_FIELDS:
        raise SnapshotCorrupt("state has unknown or missing fields")
    return result


def canonical_state_bytes(state: KernelState) -> bytes:
    """Serialize state deterministically without timestamps or randomness."""
    return _canonical(state_to_dict(state))


def state_digest(state: KernelState) -> str:
    """Digest the canonical state envelope."""
    return _digest(state_to_dict(state))


@dataclass(frozen=True)
class KernelSnapshot:
    run_id: str
    sequence: int
    last_event_digest: str
    state: KernelState
    state_digest: str
    snapshot_digest: str

    def as_dict(self) -> dict[str, Any]:
        body = snapshot_body(
            self.run_id,
            self.sequence,
            self.last_event_digest,
            self.state,
            self.state_digest,
        )
        return {**body, "snapshot_digest": self.snapshot_digest}


def snapshot_body(
    run_id: str,
    sequence: int,
    last_event_digest: str,
    state: KernelState,
    expected_state_digest: str | None = None,
) -> dict[str, Any]:
    """Build the digest-covered snapshot envelope without its own digest."""
    run_id = _text(run_id, "run_id")
    sequence = _positive_or_zero_int(sequence, "sequence")
    last_event_digest = _digest_text(last_event_digest, "last_event_digest")
    state_value = state_to_dict(state)
    if state_value["run_id"] != run_id:
        raise SnapshotStale("snapshot run_id does not match state run_id")
    if state_value["sequence"] != sequence:
        raise SnapshotStale("snapshot sequence does not match state sequence")
    actual_state_digest = _digest(state_value)
    if expected_state_digest is not None and expected_state_digest != actual_state_digest:
        raise SnapshotCorrupt("state_digest does not match canonical state")
    return {
        "schema": SNAPSHOT_SCHEMA,
        "run_id": run_id,
        "sequence": sequence,
        "last_event_digest": last_event_digest,
        "state": state_value,
        "state_digest": actual_state_digest,
    }


def build_snapshot(run_id: str, state: KernelState, last_event_digest: str) -> KernelSnapshot:
    """Construct a verified immutable snapshot from a trusted folded state."""
    body = snapshot_body(run_id, state.sequence, last_event_digest, state)
    snapshot_digest = _digest(body)
    return KernelSnapshot(
        run_id=body["run_id"],
        sequence=body["sequence"],
        last_event_digest=body["last_event_digest"],
        state=state_from_dict(body["state"]),
        state_digest=body["state_digest"],
        snapshot_digest=snapshot_digest,
    )


def state_from_dict(raw: Mapping[str, Any]) -> KernelState:
    """Strictly parse canonical state data into an immutable kernel state."""
    if not isinstance(raw, Mapping) or set(raw) != _STATE_FIELDS:
        raise SnapshotCorrupt("state has unknown or missing fields")
    if raw["schema"] != STATE_SCHEMA:
        raise SnapshotCorrupt("state schema is invalid")
    steps = _sorted_string_map(raw["steps"], "steps")
    plan_digests = _sorted_string_map(raw["plan_digests"], "plan_digests")
    results = _sorted_result_map(raw["completed_results"], "completed_results")
    if set(steps) != set(plan_digests):
        raise SnapshotCorrupt("steps and plan_digests keys do not match")
    if not set(results).issubset(set(steps)):
        raise SnapshotCorrupt("completed_results contains an unknown step")
    state = KernelState(
        run_id=_text(raw["run_id"], "run_id"),
        status=_text(raw["status"], "status"),
        sequence=_positive_or_zero_int(raw["sequence"], "sequence"),
        steps=steps,
        completed_results=results,
        plan_digests=plan_digests,
    )
    if state_to_dict(state) != dict(raw):
        raise SnapshotCorrupt("state is not in canonical form")
    return state


def snapshot_from_dict(raw: Mapping[str, Any]) -> KernelSnapshot:
    """Strictly verify a snapshot envelope and return an immutable object."""
    if not isinstance(raw, Mapping) or set(raw) != _SNAPSHOT_FIELDS:
        raise SnapshotCorrupt("snapshot has unknown or missing fields")
    if raw["schema"] != SNAPSHOT_SCHEMA:
        raise SnapshotCorrupt("snapshot schema is invalid")
    run_id = _text(raw["run_id"], "run_id")
    sequence = _positive_or_zero_int(raw["sequence"], "sequence")
    last_event_digest = _digest_text(raw["last_event_digest"], "last_event_digest")
    state = state_from_dict(raw["state"])
    body = snapshot_body(run_id, sequence, last_event_digest, state, raw["state_digest"])
    if raw["snapshot_digest"] != _digest(body):
        raise SnapshotCorrupt("snapshot_digest does not match snapshot body")
    return KernelSnapshot(
        run_id=run_id,
        sequence=sequence,
        last_event_digest=last_event_digest,
        state=state,
        state_digest=body["state_digest"],
        snapshot_digest=raw["snapshot_digest"],
    )


def canonical_snapshot_bytes(snapshot: KernelSnapshot) -> bytes:
    """Serialize a verified snapshot deterministically."""
    return _canonical(snapshot_from_dict(snapshot.as_dict()).as_dict())


__all__ = [
    "KernelSnapshot",
    "SNAPSHOT_SCHEMA",
    "STATE_SCHEMA",
    "SnapshotCorrupt",
    "SnapshotError",
    "SnapshotStale",
    "build_snapshot",
    "canonical_snapshot_bytes",
    "canonical_state_bytes",
    "snapshot_body",
    "snapshot_from_dict",
    "state_digest",
    "state_from_dict",
    "state_to_dict",
]
