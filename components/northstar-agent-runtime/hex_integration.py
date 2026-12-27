"""Hex v1 dual-run adapters, durable alerts, and supervision readout."""
from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

SCHEMA_VERSION = "northstar.kernel.hex.alert.v1"
SUPERVISION_SCHEMA_VERSION = "northstar.kernel.hex.supervision.v1"
DEFAULT_STATUS_MAX_AGE_SECONDS = 300
ALERT_STATES = frozenset({"open", "acknowledged", "resolved"})
_TRANSITIONS = {"open": "acknowledged", "acknowledged": "resolved"}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class HexAlertStore:
    """Append-only alert and operator-state journal for Hex mismatches."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        status_path: str | os.PathLike[str] | None = None,
        status_max_age_seconds: int = DEFAULT_STATUS_MAX_AGE_SECONDS,
    ):
        if isinstance(status_max_age_seconds, bool) or not isinstance(status_max_age_seconds, int) or status_max_age_seconds <= 0:
            raise ValueError("status_max_age_seconds must be a positive integer")
        self.path = Path(path).absolute()
        self.status_path = None if status_path is None else Path(status_path).absolute()
        self.status_max_age_seconds = status_max_age_seconds
        if self.status_path is not None:
            try:
                self.write_status(self.status_path, max_age_seconds=self.status_max_age_seconds)
            except (OSError, ValueError):
                # A supervision surface is best effort and never changes primary setup.
                pass

    def _append(self, record: Mapping[str, Any]) -> dict[str, Any]:
        value = dict(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("ab") as stream:
            stream.write(_canonical(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        if self.status_path is not None:
            try:
                self.write_status(self.status_path, max_age_seconds=self.status_max_age_seconds)
            except (OSError, ValueError):
                # Supervision publication must not alter the primary or journal result.
                pass
        return value

    def record(self, mismatch: Mapping[str, Any], *, path: str) -> dict[str, Any]:
        if not isinstance(mismatch, Mapping):
            raise ValueError("mismatch must be an object")
        alert = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "alert",
            "alert_id": "hex-alert-" + uuid.uuid4().hex,
            "occurred_at": int(time.time()),
            "path": path,
            "request_id": mismatch.get("request_id", ""),
            "kind": mismatch.get("kind", "corrupt_response"),
            "primary": mismatch.get("primary"),
            "shadow": mismatch.get("shadow"),
            "status": "open",
        }
        if not isinstance(alert["request_id"], str) or not alert["request_id"]:
            raise ValueError("mismatch request_id is invalid")
        return self._append(alert)

    def _records(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        if not self.path.exists():
            return records
        for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                raise ValueError(f"alert journal contains blank line {line_number}")
            value = json.loads(line)
            if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
                raise ValueError(f"alert journal contains invalid record at line {line_number}")
            if value.get("record_type") not in {"alert", "state_transition"}:
                raise ValueError(f"alert journal contains unknown record at line {line_number}")
            records.append(value)
        return records

    def _current_alert(self, alert_id: str) -> dict[str, Any]:
        alerts = {record["alert_id"]: dict(record) for record in self._records() if record["record_type"] == "alert"}
        if alert_id not in alerts:
            raise ValueError("alert_id is not known")
        for record in self._records():
            if record["record_type"] == "state_transition" and record["alert_id"] == alert_id:
                alerts[alert_id]["status"] = record["status"]
                alerts[alert_id]["last_transition_at"] = record["occurred_at"]
                alerts[alert_id]["last_operator_id"] = record["operator_id"]
        return alerts[alert_id]

    def transition(
        self,
        alert_id: str,
        action: str,
        *,
        operator_id: str,
        note: str = "",
        occurred_at: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(alert_id, str) or not alert_id:
            raise ValueError("alert_id is invalid")
        if action not in {"acknowledge", "resolve"}:
            raise ValueError("action must be acknowledge or resolve")
        if not isinstance(operator_id, str) or not operator_id:
            raise ValueError("operator_id is invalid")
        current = self._current_alert(alert_id)
        expected_action = {"open": "acknowledge", "acknowledged": "resolve"}.get(current["status"])
        if action != expected_action:
            raise ValueError(f"invalid alert transition from {current['status']}")
        next_status = _TRANSITIONS[current["status"]]
        transition = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "state_transition",
            "alert_id": alert_id,
            "path": current["path"],
            "request_id": current["request_id"],
            "occurred_at": int(time.time()) if occurred_at is None else occurred_at,
            "action": action,
            "status": next_status,
            "operator_id": operator_id,
            "note": note,
        }
        return self._append(transition)

    def acknowledge(self, alert_id: str, *, operator_id: str, note: str = "", occurred_at: int | None = None) -> dict[str, Any]:
        return self.transition(alert_id, "acknowledge", operator_id=operator_id, note=note, occurred_at=occurred_at)

    def resolve(self, alert_id: str, *, operator_id: str, note: str = "", occurred_at: int | None = None) -> dict[str, Any]:
        return self.transition(alert_id, "resolve", operator_id=operator_id, note=note, occurred_at=occurred_at)

    def readout(self, *, now: int | None = None) -> dict[str, Any]:
        alerts: dict[str, dict[str, Any]] = {}
        for record in self._records():
            if record["record_type"] == "alert":
                alerts[record["alert_id"]] = dict(record)
            elif record["alert_id"] in alerts:
                alerts[record["alert_id"]]["status"] = record["status"]
                alerts[record["alert_id"]]["last_transition_at"] = record["occurred_at"]
                alerts[record["alert_id"]]["last_operator_id"] = record["operator_id"]
        ordered = sorted(alerts.values(), key=lambda item: (item["occurred_at"], item["alert_id"]))
        latest = ordered[-1] if ordered else None
        current_time = int(time.time()) if now is None else now
        age = None if latest is None else max(0, current_time - latest["occurred_at"])
        by_path: dict[str, dict[str, int]] = {}
        for alert in ordered:
            bucket = by_path.setdefault(alert["path"], {"total": 0, "open": 0, "acknowledged": 0, "resolved": 0})
            bucket["total"] += 1
            bucket[alert["status"]] += 1
        return {
            "schema_version": SCHEMA_VERSION,
            "alert_count": len(ordered),
            "latest_alert": latest,
            "per_path": by_path,
            "freshness": {"latest_occurred_at": None if latest is None else latest["occurred_at"], "age_seconds": age, "state": "none" if age is None else ("fresh" if age <= 300 else "stale")},
            "alerts": ordered,
        }

    def write_status(
        self,
        path: str | os.PathLike[str],
        *,
        generated_at: int | None = None,
        max_age_seconds: int = DEFAULT_STATUS_MAX_AGE_SECONDS,
    ) -> dict[str, Any]:
        """Atomically publish a dashboard-pollable supervision status file."""
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be a positive integer")
        generated = int(time.time()) if generated_at is None else generated_at
        if isinstance(generated, bool) or not isinstance(generated, int) or generated < 0:
            raise ValueError("generated_at must be a non-negative integer")
        status = {
            "schema_version": SUPERVISION_SCHEMA_VERSION,
            "generated_at": generated,
            "max_age_seconds": max_age_seconds,
            "status": self.readout(now=generated),
        }
        destination = Path(path).absolute()
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=destination.name + ".", dir=str(destination.parent))
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(_canonical(status) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
        except OSError as error:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise ValueError("supervision status could not be published") from error
        return status

    @staticmethod
    def read_status(
        path: str | os.PathLike[str],
        *,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Read a published status file and recompute its freshness."""
        try:
            status = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("supervision status could not be read") from error
        if not isinstance(status, dict) or status.get("schema_version") != SUPERVISION_SCHEMA_VERSION:
            raise ValueError("supervision status schema is invalid")
        generated = status.get("generated_at")
        max_age = status.get("max_age_seconds")
        if isinstance(generated, bool) or not isinstance(generated, int) or generated < 0:
            raise ValueError("supervision generated_at is invalid")
        if isinstance(max_age, bool) or not isinstance(max_age, int) or max_age <= 0:
            raise ValueError("supervision max_age_seconds is invalid")
        readout = status.get("status")
        if not isinstance(readout, dict) or readout.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("supervision readout schema is invalid")
        required_readout_fields = {"alert_count", "latest_alert", "per_path", "freshness", "alerts"}
        if not required_readout_fields.issubset(readout):
            raise ValueError("supervision readout is incomplete")
        alert_count = readout["alert_count"]
        if isinstance(alert_count, bool) or not isinstance(alert_count, int) or alert_count < 0:
            raise ValueError("supervision alert_count is invalid")
        if not isinstance(readout["per_path"], dict) or not isinstance(readout["alerts"], list):
            raise ValueError("supervision readout collections are invalid")
        age = max(0, (int(time.time()) if now is None else now) - generated)
        status["freshness"] = {
            "generated_at": generated,
            "age_seconds": age,
            "max_age_seconds": max_age,
            "state": "fresh" if age <= max_age else "stale",
        }
        return status


def run_hex_shadow(
    request: Mapping[str, Any],
    primary: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    shadow: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    *,
    mismatch_log: list[dict[str, Any]],
    alert_store: HexAlertStore,
    path: str,
) -> dict[str, Any]:
    """Run the existing v1 dual-run and durably persist newly observed alerts."""
    from northstar_kernel.hex_contract import shadow_dual_run

    before = len(mismatch_log)
    response = shadow_dual_run(request, primary, shadow, mismatch_log=mismatch_log)
    for mismatch in mismatch_log[before:]:
        alert_store.record(mismatch, path=path)
    return response


__all__ = [
    "ALERT_STATES",
    "DEFAULT_STATUS_MAX_AGE_SECONDS",
    "HexAlertStore",
    "SCHEMA_VERSION",
    "SUPERVISION_SCHEMA_VERSION",
    "run_hex_shadow",
]
