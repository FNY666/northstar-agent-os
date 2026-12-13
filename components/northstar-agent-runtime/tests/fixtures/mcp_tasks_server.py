#!/usr/bin/env python3
"""Modern (2026-07-28) MCP server exercising the Tasks extension.

The server is deliberately stateful inside one process: task ids are minted by
``tools/call`` and ``tasks/get`` advances a small state machine.  Tests point
``TASKS_WIRE`` at a file to assert on the actual methods the client sent, and
``TASKS_MODE`` at one of the failure shapes the client must refuse.

Modes:
  ``normal`` (default) - every tool behaves as documented below.
  ``bad-create``       - ``tools/call`` returns a task without ``createdAt``.
  ``poll-error``       - ``tasks/get`` answers with JSON-RPC error -32603.
  ``repeat-input``     - ``tasks/update`` is acknowledged but the same input
                         request is returned forever.
  ``bad-update``       - ``tasks/update`` acknowledges without ``resultType``.
"""

from __future__ import annotations

import json
import os
import sys

MAX_LINE_BYTES = 262_144
SUPPORTED = ["2026-07-28"]
TASKS_EXTENSION = "io.modelcontextprotocol/tasks"


def emit(message: dict) -> None:
    payload = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
    if len(payload.encode("utf-8")) + 1 > MAX_LINE_BYTES:
        emit(
            {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {"code": -32602, "message": "line too long"},
            }
        )
        return
    sys.stdout.write(payload + "\n")
    sys.stdout.flush()


def respond(message_id, result=None, error=None) -> None:
    if message_id is None:
        return
    body = {"jsonrpc": "2.0", "id": message_id}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result
    emit(body)


def error(message_id, code, message) -> None:
    respond(message_id, error={"code": code, "message": message})


def now() -> str:
    import time

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def tool_definitions() -> list[dict]:
    return [
        {
            "name": "slow",
            "description": "Returns a task that completes after two polls.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "approve",
            "description": "Returns a task that needs one elicitation answer.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "fail",
            "description": "Returns a task that fails.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "cancel",
            "description": "Returns a task that only stops on tasks/cancel.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "immediate",
            "description": "Returns a task that is already complete.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "malformed",
            "description": "Returns a task with a missing required field.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "poll_error",
            "description": "Returns a task whose polls fail.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "repeat",
            "description": "Returns the same input request forever.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "cancelled",
            "description": "Returns a task that is already cancelled.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "empty_input",
            "description": "Asks for input without supplying any input requests.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "zero_ttl",
            "description": "Completes after one poll but asks not to be retained.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


def task_result(
    task: dict,
    *,
    result_type: str = "complete",
    include_result: bool = True,
) -> dict:
    body = {
        "resultType": result_type,
        "taskId": task["taskId"],
        "status": task["status"],
        "createdAt": task["createdAt"],
        "lastUpdatedAt": task.get("lastUpdatedAt", task["createdAt"]),
        "ttlMs": task["ttlMs"],
        "pollIntervalMs": task["pollIntervalMs"],
    }
    if task.get("statusMessage"):
        body["statusMessage"] = task["statusMessage"]
    if include_result and task["status"] == "completed":
        body["result"] = task.get("result") or {}
    if include_result and task["status"] == "failed":
        body["error"] = task.get("error") or {"code": -32603, "message": "failed"}
    if include_result and task["status"] == "input_required":
        body["inputRequests"] = task.get("inputRequests") or {}
    return body


def main() -> int:
    mode = os.environ.get("TASKS_MODE", "normal")
    wire_path = os.environ.get("TASKS_WIRE")
    state_path = os.environ.get("TASKS_STATE")
    tasks: dict[str, dict] = {}
    next_id = 0
    if state_path and os.path.exists(state_path):
        try:
            saved = json.loads(open(state_path, encoding="utf-8").read())
            if isinstance(saved, dict):
                tasks = {
                    str(key): value
                    for key, value in (saved.get("tasks") or {}).items()
                    if isinstance(value, dict)
                }
                next_id = int(saved.get("next_id") or 0)
        except (OSError, ValueError, TypeError):
            tasks, next_id = {}, 0

    def save_state() -> None:
        if not state_path:
            return
        with open(state_path, "w", encoding="utf-8") as handle:
            json.dump(
                {"next_id": next_id, "tasks": tasks},
                handle,
                ensure_ascii=False,
                separators=(",", ":"),
            )

    def new_task(tool: str) -> dict:
        nonlocal next_id
        next_id += 1
        task = {
            "taskId": f"task-{next_id}",
            "status": "working",
            "createdAt": now(),
            "lastUpdatedAt": now(),
            "ttlMs": 60_000,
            "pollIntervalMs": 10,
            "polls": 0,
            "tool": tool,
            "updates": [],
        }
        tasks[task["taskId"]] = task
        save_state()
        return task

    while True:
        line = sys.stdin.readline()
        if not line:
            return 0
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        method = message.get("method")
        message_id = message.get("id")
        params = message.get("params") or {}
        if wire_path:
            with open(wire_path, "a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        {"method": method, "params": params},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )
        if method == "server/discover":
            respond(
                message_id,
                {
                    "supportedVersions": SUPPORTED,
                    "serverInfo": {"name": "tasks-fixture", "version": "1"},
                    "capabilities": {
                        "tools": {},
                        "extensions": {TASKS_EXTENSION: {}},
                    },
                },
            )
            continue
        if method == "tools/list":
            respond(message_id, {"tools": tool_definitions()})
            continue
        if method == "tools/call":
            name = params.get("name")
            if mode == "bad-create" and name == "malformed":
                respond(
                    message_id,
                    {
                        "resultType": "task",
                        "taskId": "task-bad",
                        "status": "working",
                        "lastUpdatedAt": now(),
                        "ttlMs": 60_000,
                    },
                )
                continue
            task = new_task(str(name))
            if name == "slow":
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "approve":
                task["status"] = "input_required"
                task["inputRequests"] = {
                    "confirm": {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "form",
                            "message": "Approve this task?",
                            "requestedSchema": {
                                "type": "object",
                                "properties": {"ok": {"type": "boolean"}},
                                "required": ["ok"],
                            },
                        },
                    }
                }
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "fail":
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "cancel":
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "immediate":
                task["status"] = "completed"
                task["result"] = {
                    "content": [{"type": "text", "text": "immediate done"}]
                }
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "malformed":
                respond(
                    message_id,
                    {
                        "resultType": "task",
                        "taskId": "task-malformed",
                        "status": "working",
                        "ttlMs": 60_000,
                    },
                )
                continue
            if name == "poll_error":
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "repeat":
                task["status"] = "input_required"
                task["inputRequests"] = {
                    "again": {
                        "method": "elicitation/create",
                        "params": {
                            "mode": "form",
                            "message": "Answer again",
                            "requestedSchema": {
                                "type": "object",
                                "properties": {"ok": {"type": "boolean"}},
                            },
                        },
                    }
                }
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "cancelled":
                task["status"] = "cancelled"
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "empty_input":
                task["status"] = "input_required"
                task["inputRequests"] = {}
                respond(message_id, task_result(task, result_type="task"))
                continue
            if name == "zero_ttl":
                task["ttlMs"] = 0
                respond(message_id, task_result(task, result_type="task"))
                continue
            respond(
                message_id,
                {
                    "resultType": "complete",
                    "content": [{"type": "text", "text": "unknown tool"}],
                    "isError": True,
                },
            )
            continue
        if method == "tasks/get":
            task = tasks.get(str(params.get("taskId") or ""))
            if task is None:
                error(message_id, -32602, "unknown task")
                continue
            if mode == "poll-error" and task["tool"] == "poll_error":
                error(message_id, -32603, "poll backend unavailable")
                continue
            task["polls"] += 1
            task["lastUpdatedAt"] = now()
            if task["tool"] == "slow" and task["polls"] >= 2:
                task["status"] = "completed"
                task["result"] = {
                    "content": [{"type": "text", "text": "slow done"}],
                    "structuredContent": {"value": 7},
                }
            if task["tool"] == "fail" and task["polls"] >= 1:
                task["status"] = "failed"
                task["error"] = {"code": -32000, "message": "boom"}
            if task["tool"] == "approve" and task["updates"]:
                task["status"] = "completed"
                task["result"] = {
                    "content": [
                        {
                            "type": "text",
                            "text": "approved:"
                            + json.dumps(task["updates"], ensure_ascii=False),
                        }
                    ]
                }
            if task["tool"] == "zero_ttl" and task["polls"] >= 1:
                task["status"] = "completed"
                task["result"] = {
                    "content": [{"type": "text", "text": "zero ttl done"}]
                }
            if task["tool"] == "repeat" and task["updates"]:
                # Keep the same input request, which is the shape a client must
                # not answer twice.
                pass
            save_state()
            respond(message_id, task_result(task))
            continue
        if method == "tasks/update":
            task = tasks.get(str(params.get("taskId") or ""))
            if task is None:
                error(message_id, -32602, "unknown task")
                continue
            task["updates"].append(params.get("inputResponses") or {})
            save_state()
            respond(
                message_id,
                {} if mode == "bad-update" else {"resultType": "complete"},
            )
            continue
        if method == "tasks/cancel":
            task = tasks.get(str(params.get("taskId") or ""))
            if task is None:
                error(message_id, -32602, "unknown task")
                continue
            task["status"] = "cancelled"
            task["lastUpdatedAt"] = now()
            save_state()
            respond(message_id, {"resultType": "complete"})
            continue
        error(message_id, -32601, "method not found")


if __name__ == "__main__":
    raise SystemExit(main())
