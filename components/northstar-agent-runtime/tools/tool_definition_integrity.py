"""Failure-closed integrity pinning for MCP/tool definitions.

A tool description, input schema, output schema, and annotations are part of
an agent's executable authority surface. This module hashes the complete
normalized JSON definition and refuses to treat an unseen or changed
definition as trusted until an explicit approval updates the pin.

This is an integrity/quarantine primitive, not a complete authorization
system. Callers must still enforce capability, resource, tenant, and parameter
policy before executing a tool.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping


PIN_REGISTRY_SCHEMA = "northstar.tool-definition-pins.v1"
_DEFINITION_MAX_BYTES = 256 * 1024
_NAME_MAX_LENGTH = 128


class ToolDefinitionIntegrityError(ValueError):
    """Raised when a definition or pin registry is malformed."""


class ToolDefinitionQuarantined(ToolDefinitionIntegrityError):
    """Raised when a definition is unseen or differs from its approved pin."""


def _canonical(value: Any) -> bytes:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolDefinitionIntegrityError("value is not canonical JSON") from exc
    if len(encoded) > _DEFINITION_MAX_BYTES:
        raise ToolDefinitionIntegrityError("tool definition exceeds size limit")
    return encoded


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


def _non_empty_text(value: Any, field: str, *, max_length: int = _NAME_MAX_LENGTH) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ToolDefinitionIntegrityError(f"{field} must be a non-empty bounded string")
    if any(ord(char) < 0x20 or char in "\r\n\x00" for char in value):
        raise ToolDefinitionIntegrityError(f"{field} contains a control character")
    return value


def normalize_definition(definition: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and return a detached, canonicalizable tool definition.

    Unknown extension fields are retained and therefore covered by the hash.
    This is intentional: silently dropping annotations or vendor fields would
    make a definition change invisible to the integrity pin.
    """
    if not isinstance(definition, Mapping):
        raise ToolDefinitionIntegrityError("tool definition must be an object")
    normalized = dict(definition)
    name = _non_empty_text(normalized.get("name"), "definition.name")
    input_schema = normalized.get("inputSchema")
    if not isinstance(input_schema, Mapping):
        raise ToolDefinitionIntegrityError("definition.inputSchema must be an object")
    if "outputSchema" in normalized and not isinstance(normalized["outputSchema"], Mapping):
        raise ToolDefinitionIntegrityError("definition.outputSchema must be an object")
    # Force validation now, not later during registry serialization. The name
    # is read explicitly so a malformed mapping cannot hide it in a custom
    # Mapping implementation.
    normalized["name"] = name
    _canonical(normalized)
    return normalized


def definition_digest(definition: Mapping[str, Any]) -> str:
    """Return the sha256 digest of the complete normalized definition."""
    return _digest(normalize_definition(definition))


def _digest_text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != len("sha256:") + 64
        or not value.startswith("sha256:")
        or any(char not in "0123456789abcdef" for char in value[7:])
    ):
        raise ToolDefinitionIntegrityError(f"{field} must be a lowercase sha256 digest")
    return value


@dataclass(frozen=True)
class PinCheck:
    server_id: str
    tool_name: str
    observed_digest: str
    expected_digest: str | None
    status: str  # trusted | unbound | changed
    ok: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "observed_digest": self.observed_digest,
            "expected_digest": self.expected_digest,
            "status": self.status,
            "ok": self.ok,
        }


@dataclass(frozen=True)
class ToolDefinitionPin:
    server_id: str
    tool_name: str
    digest: str
    approval_id: str
    approver: str

    def as_dict(self) -> dict[str, str]:
        return {
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "digest": self.digest,
            "approval_id": self.approval_id,
            "approver": self.approver,
        }


class ToolDefinitionPinRegistry:
    """In-memory registry with explicit, auditable pin changes.

    Persistence is deliberately left to the caller so it can use the
    deployment's append-only/atomic storage. ``as_dict``/``from_dict`` are
    strict serialization boundaries; a malformed or tampered registry fails
    closed instead of becoming an empty allow-list.
    """

    def __init__(self, pins: Mapping[tuple[str, str], ToolDefinitionPin] | None = None):
        self._pins: dict[tuple[str, str], ToolDefinitionPin] = dict(pins or {})
        for key, pin in self._pins.items():
            if key != (pin.server_id, pin.tool_name):
                raise ToolDefinitionIntegrityError("pin key does not match pin identity")
            self._validate_pin(pin)

    @staticmethod
    def _identity(server_id: Any, tool_name: Any) -> tuple[str, str]:
        return (
            _non_empty_text(server_id, "server_id"),
            _non_empty_text(tool_name, "tool_name"),
        )

    @staticmethod
    def _validate_pin(pin: ToolDefinitionPin) -> None:
        ToolDefinitionPinRegistry._identity(pin.server_id, pin.tool_name)
        _digest_text(pin.digest, "pin.digest")
        _non_empty_text(pin.approval_id, "pin.approval_id", max_length=256)
        _non_empty_text(pin.approver, "pin.approver", max_length=256)

    def check(self, server_id: str, definition: Mapping[str, Any]) -> PinCheck:
        """Check a definition without changing registry state."""
        server, tool = self._identity(server_id, normalize_definition(definition)["name"])
        observed = definition_digest(definition)
        pin = self._pins.get((server, tool))
        if pin is None:
            return PinCheck(server, tool, observed, None, "unbound", False)
        if pin.digest != observed:
            return PinCheck(server, tool, observed, pin.digest, "changed", False)
        return PinCheck(server, tool, observed, pin.digest, "trusted", True)

    def require_trusted(self, server_id: str, definition: Mapping[str, Any]) -> PinCheck:
        """Return a trusted check or raise quarantine error."""
        check = self.check(server_id, definition)
        if not check.ok:
            if check.status == "unbound":
                raise ToolDefinitionQuarantined(
                    f"tool definition is unbound: {check.server_id}/{check.tool_name}"
                )
            raise ToolDefinitionQuarantined(
                f"tool definition changed: {check.server_id}/{check.tool_name}; "
                f"expected {check.expected_digest}, observed {check.observed_digest}"
            )
        return check

    def approve(
        self,
        server_id: str,
        definition: Mapping[str, Any],
        *,
        approval_id: str,
        approver: str,
        expected_previous_digest: str | None = None,
    ) -> ToolDefinitionPin:
        """Explicitly bind or replace a pin; never mutate silently.

        ``expected_previous_digest`` is mandatory when replacing an existing
        pin, preventing an approval based on a stale definition from clobbering
        a concurrent change.
        """
        normalized = normalize_definition(definition)
        server, tool = self._identity(server_id, normalized["name"])
        approval_id = _non_empty_text(approval_id, "approval_id", max_length=256)
        approver = _non_empty_text(approver, "approver", max_length=256)
        digest = _digest(normalized)
        existing = self._pins.get((server, tool))
        if existing is not None:
            if expected_previous_digest is None:
                raise ToolDefinitionIntegrityError(
                    "replacing an existing pin requires expected_previous_digest"
                )
            _digest_text(expected_previous_digest, "expected_previous_digest")
            if existing.digest != expected_previous_digest:
                raise ToolDefinitionIntegrityError("previous pin does not match approval expectation")
        elif expected_previous_digest is not None:
            raise ToolDefinitionIntegrityError("no existing pin matches expected_previous_digest")
        pin = ToolDefinitionPin(server, tool, digest, approval_id, approver)
        self._pins[(server, tool)] = pin
        return pin

    def as_dict(self) -> dict[str, Any]:
        pins = [pin.as_dict() for _, pin in sorted(self._pins.items())]
        body = {"schema": PIN_REGISTRY_SCHEMA, "pins": pins}
        return body

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ToolDefinitionPinRegistry":
        if not isinstance(raw, Mapping) or set(raw) != {"schema", "pins"}:
            raise ToolDefinitionIntegrityError("pin registry has unknown or missing fields")
        if raw["schema"] != PIN_REGISTRY_SCHEMA or not isinstance(raw["pins"], list):
            raise ToolDefinitionIntegrityError("pin registry schema is invalid")
        pins: dict[tuple[str, str], ToolDefinitionPin] = {}
        for item in raw["pins"]:
            if not isinstance(item, Mapping) or set(item) != {
                "server_id", "tool_name", "digest", "approval_id", "approver"
            }:
                raise ToolDefinitionIntegrityError("pin entry has unknown or missing fields")
            pin = ToolDefinitionPin(
                server_id=item["server_id"],
                tool_name=item["tool_name"],
                digest=item["digest"],
                approval_id=item["approval_id"],
                approver=item["approver"],
            )
            cls._validate_pin(pin)
            key = (pin.server_id, pin.tool_name)
            if key in pins:
                raise ToolDefinitionIntegrityError("duplicate server/tool pin")
            pins[key] = pin
        return cls(pins)


__all__ = [
    "PIN_REGISTRY_SCHEMA",
    "PinCheck",
    "ToolDefinitionIntegrityError",
    "ToolDefinitionPin",
    "ToolDefinitionPinRegistry",
    "ToolDefinitionQuarantined",
    "definition_digest",
    "normalize_definition",
]
