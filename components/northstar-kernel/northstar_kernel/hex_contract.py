"""Northstar/Hex v1 transport contract and non-invasive shadow runner.

The primary result is returned unchanged. A shadow failure or mismatch is
recorded for diagnostics and never becomes a primary-path decision.
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping

CONTRACT_NAME = "northstar.kernel.hex.v1"
CONTRACT_VERSION = 1
ERROR_CODES = frozenset(
    {
        "invalid_request",
        "version_mismatch",
        "invalid_caller",
        "permission_denied",
        "not_found",
        "invalid_state",
        "root_protected",
        "capacity_exceeded",
        "identifier_exhausted",
        "queue_full",
        "invalid_capability",
        "budget_exceeded",
        "killed",
        "timed_out",
        "corrupt_response",
    }
)
FAULTS = frozenset({"kill", "timeout", "corrupt_response"})
_REQUEST_FIELDS = frozenset({"version", "request_id", "operation", "payload", "payload_sha"})
_RESPONSE_FIELDS = frozenset({"version", "request_id", "ok", "result", "error"})


class HexContractError(ValueError):
    """A request/response violates the versioned wire contract."""


class ShadowFault(RuntimeError):
    """A fault injected into the shadow path only."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ShadowMismatch:
    request_id: str
    kind: str
    primary: Mapping[str, Any] | None
    shadow: Mapping[str, Any] | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "contract": CONTRACT_NAME,
            "version": CONTRACT_VERSION,
            "request_id": self.request_id,
            "kind": self.kind,
            "primary": None if self.primary is None else dict(self.primary),
            "shadow": None if self.shadow is None else dict(self.shadow),
        }


def canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise HexContractError(f"value is not canonical JSON: {error}") from error


def _payload_sha(payload: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(payload)).hexdigest()


def make_request(request_id: str, operation: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(request_id, str) or not request_id:
        raise HexContractError("request_id must be a non-empty string")
    if not isinstance(operation, str) or not operation:
        raise HexContractError("operation must be a non-empty string")
    if not isinstance(payload, Mapping):
        raise HexContractError("payload must be an object")
    payload = dict(payload)
    return {
        "version": CONTRACT_VERSION,
        "request_id": request_id,
        "operation": operation,
        "payload": payload,
        "payload_sha": _payload_sha(payload),
    }


def validate_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _REQUEST_FIELDS:
        raise HexContractError("request fields are invalid")
    if value["version"] != CONTRACT_VERSION:
        raise HexContractError("version_mismatch")
    if not isinstance(value["request_id"], str) or not value["request_id"]:
        raise HexContractError("request_id is invalid")
    if not isinstance(value["operation"], str) or not value["operation"]:
        raise HexContractError("operation is invalid")
    if not isinstance(value["payload"], Mapping):
        raise HexContractError("payload is invalid")
    expected = _payload_sha(value["payload"])
    if value["payload_sha"] != expected:
        raise HexContractError("invalid_request")
    return dict(value)


def make_response(request: Mapping[str, Any], *, result: Any = None, error: str | None = None) -> dict[str, Any]:
    request = validate_request(request)
    if (error is None) == (result is None):
        raise HexContractError("response must contain exactly one of result or error")
    if error is not None and error not in ERROR_CODES:
        raise HexContractError("unknown error code")
    return {
        "version": CONTRACT_VERSION,
        "request_id": request["request_id"],
        "ok": error is None,
        "result": result,
        "error": error,
    }


def validate_response(value: Any, request: Mapping[str, Any]) -> dict[str, Any]:
    request = validate_request(request)
    if not isinstance(value, Mapping) or set(value) != _RESPONSE_FIELDS:
        raise HexContractError("corrupt_response")
    if value["version"] != CONTRACT_VERSION or value["request_id"] != request["request_id"]:
        raise HexContractError("corrupt_response")
    if not isinstance(value["ok"], bool):
        raise HexContractError("corrupt_response")
    error = value["error"]
    if value["ok"]:
        if error is not None or value["result"] is None:
            raise HexContractError("corrupt_response")
    else:
        if error not in ERROR_CODES or value["result"] is not None:
            raise HexContractError("corrupt_response")
    return dict(value)


def shadow_dual_run(
    request: Mapping[str, Any],
    primary: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    shadow: Callable[[Mapping[str, Any]], Mapping[str, Any]],
    *,
    mismatch_log: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run primary first, then shadow; shadow cannot alter the primary result."""
    request = validate_request(request)
    primary_response = validate_response(primary(request), request)
    try:
        shadow_response = validate_response(shadow(request), request)
    except ShadowFault as fault:
        mismatch_log.append(ShadowMismatch(request["request_id"], fault.code, primary_response, None).as_dict())
        return primary_response
    except Exception:
        mismatch_log.append(ShadowMismatch(request["request_id"], "corrupt_response", primary_response, None).as_dict())
        return primary_response
    if shadow_response != primary_response:
        mismatch_log.append(ShadowMismatch(request["request_id"], "response_mismatch", primary_response, shadow_response).as_dict())
    return primary_response


def inject_fault(response: Mapping[str, Any], fault: str) -> dict[str, Any]:
    """Inject a shadow-only fault; production primary responses are untouched."""
    if fault not in FAULTS:
        raise ValueError(f"unsupported fault: {fault}")
    if fault == "kill":
        raise ShadowFault("killed")
    if fault == "timeout":
        raise ShadowFault("timed_out")
    corrupted = copy.deepcopy(dict(response))
    corrupted["request_id"] = "corrupt-request-id"
    return corrupted


__all__ = [
    "CONTRACT_NAME",
    "CONTRACT_VERSION",
    "ERROR_CODES",
    "FAULTS",
    "HexContractError",
    "ShadowFault",
    "ShadowMismatch",
    "canonical_json",
    "inject_fault",
    "make_request",
    "make_response",
    "shadow_dual_run",
    "validate_request",
    "validate_response",
]
