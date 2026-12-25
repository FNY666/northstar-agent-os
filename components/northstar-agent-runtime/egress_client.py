"""Agent-side client for the egress sidecar.

The only network the agent may touch: a Unix-socket request to the sidecar
daemon, which owns every credential and every outbound connection. This
client never opens a raw socket to the internet -- it cannot; it only speaks
the sidecar's JSON-lines protocol over ``AF_UNIX``.

Typical use::

    client = EgressClient("/var/run/northstar-egress/egress.sock")
    result = client.request(
        agent_id="main", run_id="run-1",
        host="rekor.sigstore.dev", port=443,
        method="POST", path="/api/v1/log/entries",
        headers={"content-type": "application/json"}, body=b"{}",
        call_id="call-9", arguments={...},
        card=card.as_dict(), approval_receipt=receipt.as_dict(),
    )
    if result.status == "ok":
        ...  # result.body, result.http_status, result.receipt
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from retry_contract import IdempotencyKeyError, resolve_idempotency_key

#: The socket must live under the sidecar's private runtime directory.
#: "Do not expose the socket over TCP" (same rule as the codex sidecar).
SOCKET_ROOT = PurePosixPath("/var/run/northstar-egress")
SOCKET_NAME = "egress.sock"

MIN_TIMEOUT_MS = 1_000
MAX_TIMEOUT_MS = 120_000
MAX_RESPONSE_BYTES = 5_000_000
MAX_JSON_DEPTH = 128
MAX_REQUEST_BODY_BYTES = 1_048_576
EGRESS_STATUSES: frozenset[str] = frozenset(
    {"ok", "denied", "rejected", "error", "transport_unavailable", "protocol_error"}
)


def _strict_json_loads(raw: str) -> Any:
    """Parse sidecar output without ambiguous keys or non-standard numbers."""
    depth = 0
    in_string = False
    escaped = False
    for character in raw:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(f"JSON depth limit exceeded ({MAX_JSON_DEPTH} containers)")
        elif character in "]}":
            depth -= 1

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str):
        raise ValueError(f"non-standard JSON constant {value}")

    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)


def _safe_remote_text(value: Any) -> str:
    """Keep sidecar diagnostics from becoming a direct model input channel."""
    from defensive_agent import sanitize_for_model

    safe, assessment = sanitize_for_model(str(value))
    if assessment.decision.value == "block":
        rule_ids = ",".join(item.rule_id for item in assessment.findings[:8]) or "unknown"
        return f"[blocked by defensive agent; rules={rule_ids}]"
    return safe


class EgressClientError(ValueError):
    """A client-side configuration error. Fails before any socket opens."""


class EgressClientProtocolError(RuntimeError):
    """The sidecar peer violated the one-response JSONL framing contract."""


@dataclass(frozen=True)
class EgressResult:
    """One completed sidecar round-trip. Never raises for expected conditions."""

    request_id: str
    status: str  # ok | denied | rejected | error | transport_unavailable | protocol_error
    http_status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    truncated: bool = False
    deny_code: str = ""
    reason: str = ""
    errors: tuple[str, ...] = ()
    receipt: dict[str, Any] | None = None
    latency_ms: int = 0
    lease_id: str = ""


def _egress_hex_result(result: EgressResult) -> dict[str, Any]:
    """Stable semantic result used for primary/shadow comparison."""
    return {
        "request_id": result.request_id,
        "status": result.status,
        "http_status": result.http_status,
        "headers": dict(result.headers),
        "body_b64": base64.b64encode(result.body).decode("ascii"),
        "truncated": result.truncated,
        "deny_code": result.deny_code,
        "reason": result.reason,
        "errors": list(result.errors),
    }


def validate_socket_path(value: str | os.PathLike[str]) -> tuple[bool, tuple[str, ...]]:
    text = os.fspath(value)
    path = PurePosixPath(text)
    if not text.startswith(str(SOCKET_ROOT) + "/"):
        return False, ("egress socket must be below the private sidecar runtime directory",)
    if path.name != SOCKET_NAME:
        return False, (f"socket filename must be {SOCKET_NAME}",)
    return True, ()


class EgressClient:
    """One-connection-per-request Unix socket client for the egress sidecar."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        *,
        timeout_ms: int = 30_000,
        connect_timeout_s: float = 5.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        text = os.fspath(socket_path)
        ok, errors = validate_socket_path(text)
        if not ok:
            raise EgressClientError("refusing to build an egress client: " + "; ".join(errors))
        if not MIN_TIMEOUT_MS <= int(timeout_ms) <= MAX_TIMEOUT_MS:
            raise EgressClientError(f"timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int):
            raise EgressClientError("max_response_bytes must be an integer")
        if not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
            raise EgressClientError(
                f"max_response_bytes must be between 1 and {MAX_RESPONSE_BYTES}"
            )
        self.socket_path = text
        self.timeout_ms = int(timeout_ms)
        self.connect_timeout_s = float(connect_timeout_s)
        self.max_response_bytes = max_response_bytes
        self._leases: dict[tuple[str, str, str], str] = {}
        self._lease_lock = threading.Lock()

    def new_request_id(self) -> str:
        return f"egress-{secrets.token_hex(8)}"

    def request(
        self,
        *,
        agent_id: str,
        run_id: str,
        host: str,
        port: int,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        timeout_ms: int | None = None,
        call_id: str = "",
        arguments: dict[str, Any] | None = None,
        card: dict[str, Any] | None = None,
        approval_receipt: dict[str, Any] | None = None,
        request_id: str | None = None,
        session_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> EgressResult:
        """Send one egress request through the sidecar. Never raises for an
        expected condition (denial, rejection, transport failure)."""
        rid = request_id or self.new_request_id()
        started = time.monotonic()
        validation_errors = self._validate_request_inputs(
            rid=rid,
            agent_id=agent_id,
            run_id=run_id,
            host=host,
            port=port,
            method=method,
            path=path,
            headers=headers,
            body=body,
            timeout_ms=timeout_ms,
            call_id=call_id,
            arguments=arguments,
            card=card,
            approval_receipt=approval_receipt,
            session_id=session_id,
            idempotency_key=idempotency_key,
        )
        if validation_errors:
            return self._failure(rid if isinstance(rid, str) else "", "rejected", "; ".join(validation_errors), started)
        effective_timeout = self.timeout_ms if timeout_ms is None else timeout_ms
        wire: dict[str, Any] = {
            "request_id": rid,
            "agent_id": agent_id,
            "run_id": run_id,
            "host": host,
            "port": port,
            "method": method,
            "path": path,
            "headers": dict(headers or {}),
            "body_b64": base64.b64encode(body or b"").decode("ascii"),
            "timeout_ms": effective_timeout,
            "call_id": call_id,
            "arguments": dict(arguments or {}),
        }
        effective_session = session_id or run_id
        lease_key = (run_id, effective_session, f"{host}:{port}")
        wire["session_id"] = effective_session
        with self._lease_lock:
            known_lease = self._leases.get(lease_key)
        if known_lease:
            wire["lease_id"] = known_lease
        if card is not None:
            wire["card"] = card
        if approval_receipt is not None:
            wire["approval_receipt"] = approval_receipt
        if idempotency_key is not None:
            # The key is validated here so a malformed one never reaches the
            # socket, and it is sent as a wire field rather than a header:
            # the sidecar owns the upstream header.
            wire["idempotency_key"] = idempotency_key
        try:
            line = self._round_trip(wire)
        except EgressClientProtocolError as error:
            return self._failure(rid, "protocol_error", str(error), started)
        except FileNotFoundError as error:
            return self._failure(rid, "transport_unavailable", f"egress socket is not present: {error}", started)
        except (TimeoutError, socket.timeout) as error:
            return self._failure(rid, "transport_unavailable", f"sidecar did not answer in time: {error}", started)
        except OSError as error:
            return self._failure(rid, "transport_unavailable", f"egress transport failed: {error}", started)
        latency_ms = int((time.monotonic() - started) * 1000)
        try:
            payload = _strict_json_loads(line)
        except (TypeError, ValueError) as error:
            return self._failure(rid, "protocol_error", f"sidecar returned non-JSON: {error}", started)
        except RecursionError:
            return self._failure(rid, "protocol_error", "sidecar response exceeds the parser depth limit", started)
        if not isinstance(payload, dict) or payload.get("request_id") != rid:
            return self._failure(rid, "protocol_error", "sidecar response did not match the request", started)
        status = payload.get("status")
        if not isinstance(status, str) or status not in EGRESS_STATUSES:
            return self._failure(rid, "protocol_error", "sidecar response contained an unknown status", started)
        http_status = payload.get("http_status")
        if http_status is not None and (isinstance(http_status, bool) or not isinstance(http_status, int)):
            return self._failure(rid, "protocol_error", "sidecar http_status must be an integer", started)
        headers_out = payload.get("headers", {})
        if not isinstance(headers_out, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in headers_out.items()
        ):
            return self._failure(rid, "protocol_error", "sidecar headers must be a string mapping", started)
        errors_out = payload.get("errors", ())
        if errors_out is None:
            errors_out = ()
        if not isinstance(errors_out, (list, tuple)) or any(not isinstance(item, str) for item in errors_out):
            return self._failure(rid, "protocol_error", "sidecar errors must be a list of strings", started)
        truncated = payload.get("truncated", False)
        if not isinstance(truncated, bool):
            return self._failure(rid, "protocol_error", "sidecar truncated must be a boolean", started)
        for field_name in ("reason", "error", "deny_code"):
            field_value = payload.get(field_name)
            if field_value is not None and not isinstance(field_value, str):
                return self._failure(rid, "protocol_error", f"sidecar {field_name} must be a string", started)
        lease_id = payload.get("lease_id", "")
        if not isinstance(lease_id, str):
            return self._failure(rid, "protocol_error", "sidecar lease_id must be a string", started)
        if lease_id:
            with self._lease_lock:
                self._leases[lease_key] = lease_id
        body_bytes = b""
        raw_body = payload.get("body_b64", "")
        if isinstance(raw_body, str) and raw_body:
            try:
                body_bytes = base64.b64decode(raw_body, validate=True)
            except (binascii.Error, ValueError):
                return self._failure(rid, "protocol_error", "sidecar returned invalid body_b64", started)
        return EgressResult(
            request_id=rid,
            status=status,
            http_status=http_status,
            headers=dict(headers_out),
            body=body_bytes,
            truncated=truncated,
            deny_code=str(payload.get("deny_code", "") or ""),
            reason=(
                _safe_remote_text(payload.get("reason", "") or payload.get("error", ""))
                if payload.get("reason", "") or payload.get("error", "")
                else ""
            ),
            errors=tuple(_safe_remote_text(item) for item in errors_out),
            receipt=payload.get("receipt") if isinstance(payload.get("receipt"), dict) else None,
            latency_ms=latency_ms,
            lease_id=lease_id,
        )

    def request_hex(
        self,
        *,
        shadow: Any,
        alert_store: Any,
        mismatch_log: list[dict[str, Any]] | None = None,
        **request_kwargs: Any,
    ) -> EgressResult:
        """Run this real egress sidecar path through Hex v1 with a shadow."""
        from hex_integration import run_hex_shadow
        from northstar_kernel.hex_contract import make_request, make_response

        mismatches = mismatch_log if mismatch_log is not None else []
        request_id = request_kwargs.get("request_id") or "egress-hex-" + secrets.token_hex(8)
        request_kwargs["request_id"] = request_id
        payload = {
            key: value for key, value in request_kwargs.items()
            if key not in {"card", "approval_receipt"}
        }
        if isinstance(payload.get("body"), bytes):
            payload["body"] = base64.b64encode(payload["body"]).decode("ascii")
        request = make_request(request_id, "egress.request", payload)
        primary_result: EgressResult | None = None

        def primary(_envelope: dict[str, Any]) -> dict[str, Any]:
            nonlocal primary_result
            primary_result = self.request(**request_kwargs)
            return make_response(_envelope, result=_egress_hex_result(primary_result))

        def shadow_call(envelope: dict[str, Any]) -> dict[str, Any]:
            return make_response(envelope, result=shadow(envelope))

        response = run_hex_shadow(
            request, primary, shadow_call, mismatch_log=mismatches,
            alert_store=alert_store, path="EgressClient.request_hex",
        )
        if primary_result is None:
            raise RuntimeError("Hex primary did not execute")
        if response["result"] != _egress_hex_result(primary_result):
            raise RuntimeError("Hex primary response does not match egress result")
        return primary_result

    @staticmethod
    def _validate_request_inputs(**values: Any) -> tuple[str, ...]:
        errors: list[str] = []
        for field_name in ("rid", "agent_id", "run_id", "host", "method", "path", "call_id"):
            value = values[field_name]
            if not isinstance(value, str) or (field_name != "call_id" and not value.strip()):
                errors.append(f"{field_name} must be a string" + ("" if field_name == "call_id" else " and non-empty"))
        session_id = values.get("session_id")
        if session_id is not None and (not isinstance(session_id, str) or not session_id.strip()):
            errors.append("session_id must be a non-empty string")
        idempotency_key = values.get("idempotency_key")
        if idempotency_key is not None:
            try:
                resolve_idempotency_key(idempotency_key)
            except IdempotencyKeyError as exc:
                errors.append(str(exc))
        port = values["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
            errors.append("port must be an integer between 1 and 65535")
        timeout_ms = values["timeout_ms"]
        if timeout_ms is not None and (
            isinstance(timeout_ms, bool)
            or not isinstance(timeout_ms, int)
            or not MIN_TIMEOUT_MS <= timeout_ms <= MAX_TIMEOUT_MS
        ):
            errors.append(f"timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}")
        body = values["body"]
        if not isinstance(body, bytes):
            errors.append("body must be bytes")
        elif len(body) > MAX_REQUEST_BODY_BYTES:
            errors.append(f"body exceeds {MAX_REQUEST_BODY_BYTES} bytes")
        headers = values["headers"]
        if headers is not None and (
            not isinstance(headers, dict)
            or any(not isinstance(key, str) or not isinstance(value, str) for key, value in headers.items())
        ):
            errors.append("headers must be a string mapping")
        for field_name in ("arguments", "card", "approval_receipt"):
            value = values[field_name]
            if value is not None and not isinstance(value, dict):
                errors.append(f"{field_name} must be an object")
        return tuple(errors)

    def _failure(self, rid: str, status: str, message: str, started: float) -> EgressResult:
        return EgressResult(
            request_id=rid,
            status=status,
            errors=(message,),
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    def _round_trip(self, wire: dict[str, Any]) -> str:
        data = (json.dumps(wire, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.connect_timeout_s)
            sock.connect(self.socket_path)
            sock.sendall(data)
            # One request occupies one connection. Signal that no more request
            # bytes will follow, then require the peer to close after its reply.
            try:
                sock.shutdown(socket.SHUT_WR)
            except (AttributeError, OSError):  # pragma: no cover - peer already gone / test seam
                pass
            # Recompute remaining time for every read: socket timeouts alone
            # are per-operation and a slow drip must not extend this deadline.
            read_deadline = time.monotonic() + self.timeout_ms / 1000.0 + 10.0
            chunks: list[bytes] = []
            total = 0
            saw_newline = False
            while total <= self.max_response_bytes:
                remaining = read_deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout("egress response read deadline exceeded")
                sock.settimeout(remaining)
                chunk = sock.recv(min(65536, self.max_response_bytes + 1 - total))
                if not chunk:
                    break
                if saw_newline:
                    raise EgressClientProtocolError("sidecar sent bytes after the response line")
                if total + len(chunk) > self.max_response_bytes:
                    raise EgressClientProtocolError("sidecar response exceeded the byte cap")
                newline = chunk.find(b"\n")
                if newline >= 0:
                    if newline != len(chunk) - 1:
                        raise EgressClientProtocolError("sidecar sent bytes after the response line")
                    saw_newline = True
                chunks.append(chunk)
                total += len(chunk)
            if not chunks:
                raise EgressClientProtocolError("sidecar closed the connection without a response")
            if not saw_newline:
                raise EgressClientProtocolError("sidecar response is missing its terminating newline")
            try:
                return b"".join(chunks)[:-1].decode("utf-8", "strict")
            except UnicodeDecodeError as error:
                raise EgressClientProtocolError("sidecar response is not valid UTF-8") from error
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def probe(self) -> EgressResult:
        """Health check: a deliberately invalid request; the sidecar must
        answer ``rejected`` (proving it is alive) rather than time out."""
        return self.request(
            agent_id="probe",
            run_id="probe",
            host="",
            port=0,
            method="",
            path="",
            timeout_ms=MIN_TIMEOUT_MS,
        )
