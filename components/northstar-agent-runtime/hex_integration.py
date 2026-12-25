"""Hex v1 dual-run adapters and durable mismatch alert readout."""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

SCHEMA_VERSION = "northstar.kernel.hex.alert.v1"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class HexAlertStore:
    """Small append-only alert journal for Hex shadow mismatches."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path).absolute()

    def record(self, mismatch: Mapping[str, Any], *, path: str) -> dict[str, Any]:
        if not isinstance(mismatch, Mapping):
            raise ValueError("mismatch must be an object")
        alert = {
            "schema_version": SCHEMA_VERSION,
            "alert_id": "hex-alert-" + uuid.uuid4().hex,
            "occurred_at": int(time.time()),
            "path": path,
            "request_id": mismatch.get("request_id", ""),
            "kind": mismatch.get("kind", "corrupt_response"),
            "primary": mismatch.get("primary"),
            "shadow": mismatch.get("shadow"),
        }
        if not isinstance(alert["request_id"], str) or not alert["request_id"]:
            raise ValueError("mismatch request_id is invalid")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = _canonical(alert) + b"\n"
        with self.path.open("ab") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        return alert

    def readout(self) -> dict[str, Any]:
        alerts: list[dict[str, Any]] = []
        if self.path.exists():
            for line_number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    raise ValueError(f"alert journal contains blank line {line_number}")
                value = json.loads(line)
                if not isinstance(value, dict) or value.get("schema_version") != SCHEMA_VERSION:
                    raise ValueError(f"alert journal contains invalid record at line {line_number}")
                alerts.append(value)
        return {"schema_version": SCHEMA_VERSION, "alert_count": len(alerts), "alerts": alerts}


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


__all__ = ["HexAlertStore", "SCHEMA_VERSION", "run_hex_shadow"]
