"""Signed, single-use approvals for explicit durable-resume execution.

A durable journal can prove that a tool call was *planned* or *authorized*
before a crash, but it cannot prove that an operator wants that call executed
now.  This module supplies the missing, narrow capability: a host-issued token
that binds one approval to one run, step, call, tool name and exact argument
digest.  The runtime verifies it again immediately before the effect starts,
after hooks have had their chance to rewrite the payload, so the digest in the
token is the digest of the bytes the handler will actually receive.

The token is deliberately not a general permission grant.  It does not bypass
the permission engine, hooks, schema checks or ceilings; it only satisfies the
extra resume gate for a mutating ``authorize`` or an ambiguous ``retry``.  A
token is consumed by appending a session record before the effect starts, so a
successful replay of the same token is refused even if the handler failed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Mapping

APPROVAL_SCHEMA = "northstar.resume-approval.v1"
TOKEN_PREFIX = "nrv1"
MAX_TOKEN_CHARS = 16_384
MAX_APPROVAL_LIFETIME_SECONDS = 7 * 24 * 60 * 60
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")


class ResumeApprovalError(ValueError):
    """The resume approval is missing, malformed, expired, or already used."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(value: str, *, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ResumeApprovalError(f"{label} is missing")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError) as error:
        raise ResumeApprovalError(f"{label} is not base64url") from error


def _secret_bytes(secret: str | bytes | bytearray) -> bytes:
    if isinstance(secret, str):
        raw = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray)):
        raw = bytes(secret)
    else:
        raise ResumeApprovalError("approval secret must be text or bytes")
    if len(raw) < 16:
        raise ResumeApprovalError("approval secret must be at least 16 bytes")
    return raw


def _require_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ResumeApprovalError(f"{label} is not a valid identifier")
    return value


def _require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise ResumeApprovalError(f"{label} is not a sha256 digest")
    return value


def _require_time(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ResumeApprovalError(f"{label} must be a non-negative integer")
    return value


@dataclass(frozen=True)
class ResumeApproval:
    """One operator approval, already verified and safe to attach to a decision."""

    approval_id: str
    approver_id: str
    run_id: str
    step_id: str
    call_id: str
    tool_name: str
    input_digest: str
    expires_at: int
    allow_ambiguous_retry: bool = False
    decision: str = "approved"

    def __post_init__(self) -> None:
        _require_id(self.approval_id, "approval_id")
        _require_id(self.approver_id, "approver_id")
        _require_id(self.run_id, "run_id")
        if not isinstance(self.step_id, str) or not self.step_id.startswith("tool:"):
            raise ResumeApprovalError("step_id must name a tool step")
        _require_id(self.call_id, "call_id")
        _require_id(self.tool_name, "tool_name")
        _require_digest(self.input_digest, "input_digest")
        _require_time(self.expires_at, "expires_at")
        if not isinstance(self.allow_ambiguous_retry, bool):
            raise ResumeApprovalError("allow_ambiguous_retry must be a boolean")
        if self.decision != "approved":
            raise ResumeApprovalError("approval decision must be approved")

    def unsigned(self) -> dict[str, Any]:
        return {
            "schema": APPROVAL_SCHEMA,
            "approval_id": self.approval_id,
            "approver_id": self.approver_id,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "call_id": self.call_id,
            "tool_name": self.tool_name,
            "input_digest": self.input_digest,
            "expires_at": self.expires_at,
            "allow_ambiguous_retry": self.allow_ambiguous_retry,
            "decision": self.decision,
        }

    def as_dict(self) -> dict[str, Any]:
        """Audit projection: never include the signature or token bytes."""
        return {
            **self.unsigned(),
            "approval_digest": approval_digest(self),
        }

    def matches(
        self,
        *,
        run_id: str,
        step_id: str,
        call_id: str,
        tool_name: str,
    ) -> bool:
        return (
            self.run_id == run_id
            and self.step_id == step_id
            and self.call_id == call_id
            and self.tool_name == tool_name
        )


def approval_digest(approval: ResumeApproval) -> str:
    """Content digest of the unsigned approval, used only for audit records."""
    return "sha256:" + hashlib.sha256(_canonical_json(approval.unsigned())).hexdigest()


def sign_resume_approval(
    approval: ResumeApproval,
    secret: str | bytes | bytearray,
    *,
    now: int | None = None,
) -> str:
    """Return ``nrv1.<payload>.<signature>`` for one approval.

    Signing is a host action.  The runtime never signs a token from model
    output; it only verifies tokens supplied in configuration.
    """
    key = _secret_bytes(secret)
    current = int(time.time()) if now is None else _require_time(now, "now")
    if approval.expires_at <= current:
        raise ResumeApprovalError("approval is already expired")
    if approval.expires_at - current > MAX_APPROVAL_LIFETIME_SECONDS:
        raise ResumeApprovalError("approval lifetime exceeds the configured maximum")
    payload = _b64encode(_canonical_json(approval.unsigned()))
    signature = hmac.new(
        key, payload.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{TOKEN_PREFIX}.{payload}.{_b64encode(signature)}"


def verify_resume_approval(
    token: str,
    secret: str | bytes | bytearray,
    *,
    now: int | None = None,
    expected_run_id: str | None = None,
    expected_step_id: str | None = None,
    expected_call_id: str | None = None,
    expected_tool_name: str | None = None,
) -> ResumeApproval:
    """Verify signature, schema, expiry and optional call identity.

    Signature verification happens before JSON is interpreted.  Any malformed,
    expired, mismatched or unapproved token raises
    :class:`ResumeApprovalError`; callers must treat that as a refusal, never
    as "no approval supplied".
    """
    if not isinstance(token, str) or not token:
        raise ResumeApprovalError("approval token is missing")
    if len(token) > MAX_TOKEN_CHARS:
        raise ResumeApprovalError("approval token is too large")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise ResumeApprovalError("approval token has an unsupported format")
    payload_text, signature_text = parts[1], parts[2]
    signature = _b64decode(signature_text, label="approval signature")
    expected = hmac.new(
        _secret_bytes(secret), payload_text.encode("ascii"), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(signature, expected):
        raise ResumeApprovalError("approval signature does not verify")
    try:
        raw = json.loads(_b64decode(payload_text, label="approval payload"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ResumeApprovalError("approval payload is not JSON") from error
    if not isinstance(raw, Mapping):
        raise ResumeApprovalError("approval payload is not an object")
    if raw.get("schema") != APPROVAL_SCHEMA:
        raise ResumeApprovalError("approval schema is unsupported")
    approval = ResumeApproval(
        approval_id=raw.get("approval_id"),
        approver_id=raw.get("approver_id"),
        run_id=raw.get("run_id"),
        step_id=raw.get("step_id"),
        call_id=raw.get("call_id"),
        tool_name=raw.get("tool_name"),
        input_digest=raw.get("input_digest"),
        expires_at=raw.get("expires_at"),
        allow_ambiguous_retry=raw.get("allow_ambiguous_retry", False),
        decision=raw.get("decision"),
    )
    current = int(time.time()) if now is None else _require_time(now, "now")
    if current >= approval.expires_at:
        raise ResumeApprovalError("approval is expired")
    if approval.expires_at - current > MAX_APPROVAL_LIFETIME_SECONDS:
        raise ResumeApprovalError("approval lifetime exceeds the configured maximum")
    if expected_run_id is not None and approval.run_id != expected_run_id:
        raise ResumeApprovalError("approval names a different run")
    if expected_step_id is not None and approval.step_id != expected_step_id:
        raise ResumeApprovalError("approval names a different step")
    if expected_call_id is not None and approval.call_id != expected_call_id:
        raise ResumeApprovalError("approval names a different call")
    if expected_tool_name is not None and approval.tool_name != expected_tool_name:
        raise ResumeApprovalError("approval names a different tool")
    return approval


__all__ = [
    "APPROVAL_SCHEMA",
    "MAX_APPROVAL_LIFETIME_SECONDS",
    "MAX_TOKEN_CHARS",
    "ResumeApproval",
    "ResumeApprovalError",
    "approval_digest",
    "sign_resume_approval",
    "verify_resume_approval",
]
