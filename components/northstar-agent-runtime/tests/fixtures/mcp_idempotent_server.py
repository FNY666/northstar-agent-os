#!/usr/bin/env python3
"""Modern MCP stdio fixture that actually honours an idempotency key.

This is the receiver half of the end-to-end test: the Northstar client sends
``params.idempotencyKey`` (the explicit SEP-3182 draft carrier) or
``params._meta["io.northstar/idempotency-key"]``, and this server reserves the
key in :mod:`mcp_idempotency` **before** dispatching ``create_note``.  A second
call with the same key and body replays the stored result and does not append a
second effect.  A second call with the same key and a different body is
rejected as a payload conflict.

Environment:

- ``MCP_IDEMPOTENCY_DB`` (required): SQLite file used by the ledger.
- ``MCP_IDEMPOTENCY_EFFECT_FILE``: append one JSON line per committed note.
- ``MCP_IDEMPOTENCY_WIRE``: append every inbound method/params as JSON.
- ``MCP_IDEMPOTENCY_TTL_SECONDS``: retention window, default 86400.

The fixture speaks only the modern generation (``server/discover`` with
2026-07-28, no initialize handshake), which is the generation on which the
client is allowed to attach an effect key.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_idempotency import (  # noqa: E402
    IDEMPOTENCY_CONFLICT,
    IDEMPOTENCY_IN_FLIGHT,
    IDEMPOTENCY_NEW,
    IDEMPOTENCY_OUTCOME_UNKNOWN,
    IDEMPOTENCY_REPLAY,
    IdempotencyError,
    IdempotencyLedger,
)

MODERN_VERSION = "2026-07-28"
META_KEY = "io.northstar/idempotency-key"
SCOPE = "fixture-tenant/fixture-user/fixture-workspace"


def emit(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def respond(message_id: Any, result: Any = None, error: dict[str, Any] | None = None) -> None:
    if message_id is None:
        return
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": message_id}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result
    emit(body)


def tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def append_json_line(path: str | None, payload: dict[str, Any]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def extract_key(params: dict[str, Any]) -> str:
    key = params.get("idempotencyKey")
    if isinstance(key, str) and key:
        return key
    meta = params.get("_meta")
    if isinstance(meta, dict):
        key = meta.get(META_KEY)
        if isinstance(key, str) and key:
            return key
    return ""


def create_note(
    ledger: IdempotencyLedger,
    params: dict[str, Any],
    effect_file: str | None,
) -> dict[str, Any]:
    arguments = params.get("arguments")
    if not isinstance(arguments, dict):
        return tool_result("arguments must be an object", is_error=True)
    body = arguments.get("body")
    if not isinstance(body, str) or not body:
        return tool_result("body must be a non-empty string", is_error=True)
    key = extract_key(params)
    if not key:
        return tool_result(
            "idempotencyKey is required; this fixture refuses to guess a deduplication key",
            is_error=True,
        )
    try:
        claim = ledger.reserve(
            scope=SCOPE,
            tool="create_note",
            key=key,
            arguments=arguments,
        )
    except IdempotencyError as error:
        return tool_result(f"IDEMPOTENCY_LEDGER_ERROR: {error}", is_error=True)

    if claim.decision == IDEMPOTENCY_REPLAY:
        result = dict(claim.result) if isinstance(claim.result, dict) else {}
        result["replayed"] = True
        return tool_result(json.dumps(result, ensure_ascii=False, sort_keys=True))
    if claim.decision == IDEMPOTENCY_IN_FLIGHT:
        return tool_result("IDEMPOTENCY_IN_FLIGHT: retry after the first call completes", is_error=True)
    if claim.decision == IDEMPOTENCY_CONFLICT:
        return tool_result(
            "IDEMPOTENCY_PAYLOAD_MISMATCH: the key is bound to different arguments",
            is_error=True,
        )
    if claim.decision == IDEMPOTENCY_OUTCOME_UNKNOWN:
        return tool_result(
            "IDEMPOTENCY_OUTCOME_UNKNOWN: reconcile the downstream note before retrying",
            is_error=True,
        )
    if claim.decision != IDEMPOTENCY_NEW:  # pragma: no cover - exhaustive guard
        return tool_result(f"unexpected idempotency decision {claim.decision!r}", is_error=True)

    result = {"note_id": "note-" + uuid.uuid4().hex, "body": body, "replayed": False}
    # Record the external effect before completing the receipt.  A crash in
    # this window leaves an in_progress row, which fails closed; a crash after
    # complete leaves a replayable receipt.  This is a fixture, not a
    # transactional outbox, but the ordering makes the test's effect count
    # meaningful.
    append_json_line(effect_file, {"note_id": result["note_id"], "body": body, "key": key})
    try:
        ledger.complete(claim, result)
    except IdempotencyError as error:
        return tool_result(f"IDEMPOTENCY_LEDGER_ERROR: {error}", is_error=True)
    return tool_result(json.dumps(result, ensure_ascii=False, sort_keys=True))


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "create_note",
            "description": "Create one note; repeated keys replay the first note.",
            "inputSchema": {
                "type": "object",
                "properties": {"body": {"type": "string"}},
                "required": ["body"],
            },
            "annotations": {"idempotentHint": True, "readOnlyHint": False},
        }
    ]


def main() -> int:
    database = os.environ.get("MCP_IDEMPOTENCY_DB")
    if not database:
        sys.stderr.write("MCP_IDEMPOTENCY_DB is required\n")
        return 2
    try:
        ttl = int(os.environ.get("MCP_IDEMPOTENCY_TTL_SECONDS", "86400"))
        ledger = IdempotencyLedger(database, ttl_seconds=ttl)
    except (ValueError, OSError) as error:
        sys.stderr.write(f"cannot open idempotency ledger: {error}\n")
        return 2
    effect_file = os.environ.get("MCP_IDEMPOTENCY_EFFECT_FILE")
    wire_file = os.environ.get("MCP_IDEMPOTENCY_WIRE")

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            respond(None, error={"code": -32700, "message": "parse error"})
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        message_id = message.get("id")
        params = message.get("params")
        if not isinstance(params, dict):
            params = {}
        append_json_line(
            wire_file,
            {"method": method, "id": message_id, "params": params},
        )
        if method == "notifications/initialized":
            continue
        if method == "server/discover":
            respond(
                message_id,
                {
                    "supportedVersions": [MODERN_VERSION],
                    "serverInfo": {"name": "idempotent-note-fixture", "version": "1"},
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )
        elif method == "initialize":
            # A modern-only server refuses the legacy handshake; the client's
            # auto probe must settle on the modern generation via discover.
            respond(
                message_id,
                error={
                    "code": -32022,
                    "message": "modern-only fixture; use server/discover",
                    "data": {"supported": [MODERN_VERSION]},
                },
            )
        elif method == "tools/list":
            respond(message_id, {"tools": tool_definitions()})
        elif method == "tools/call":
            name = params.get("name")
            if name == "create_note":
                respond(message_id, create_note(ledger, params, effect_file))
            else:
                respond(
                    message_id,
                    tool_result(f"unknown tool {name!r}", is_error=True),
                )
        elif method == "notifications/cancelled":
            continue
        else:
            respond(
                message_id,
                error={"code": -32601, "message": f"method not found {method!r}"},
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
