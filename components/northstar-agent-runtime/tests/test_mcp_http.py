"""Modern Streamable HTTP transport tests.

These tests use a loopback HTTP fixture, not a mocked socket, so they prove
the exact wire shape required by the 2026-07-28 revision: POST-only requests,
both accepted content types, mirrored protocol/method/name headers, SSE final
responses, and ``Mcp-Param-*`` values extracted from ``x-mcp-header``.
"""
from __future__ import annotations

import contextlib
import io
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

from cli import USAGE_ERROR, _connect_mcp_clients, main
from mcp_client import McpError, McpHttpClient
from mcp_http import (
    HttpEndpoint,
    HttpTransportError,
    encode_mcp_header_value,
    extract_x_mcp_header_values,
    mirror_headers,
    parse_sse_data,
    validate_x_mcp_headers,
)


def _tool(name: str, schema: dict[str, Any], description: str = "") -> dict[str, Any]:
    return {
        "name": name,
        "description": description or name,
        "inputSchema": schema,
    }


def _wait_for(predicate: Any, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


class _MCPHTTPHandler(BaseHTTPRequestHandler):
    server_version = "northstar-test/1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _record(self, body: dict[str, Any]) -> None:
        self.server.requests.append(  # type: ignore[attr-defined]
            {
                "headers": {key.lower(): value for key, value in self.headers.items()},
                "body": body,
            }
        )

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: int, code: int, message: str, request_id: Any) -> None:
        self._json(
            status,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": message},
            },
        )

    def _tools(self) -> list[dict[str, Any]]:
        override = getattr(self.server, "tools_override", None)  # type: ignore[attr-defined]
        if override is not None:
            return override
        tools = [
            _tool("echo", {"type": "object", "properties": {"text": {"type": "string"}}}),
            _tool(
                "regional",
                {
                    "type": "object",
                    "properties": {
                        "region": {"type": "string", "x-mcp-header": "Region"},
                        "count": {"type": "integer", "x-mcp-header": "Count"},
                    },
                    "required": ["region"],
                },
            ),
            _tool(
                "bad_header",
                {
                    "type": "object",
                    "properties": {
                        "items": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "x": {"type": "string", "x-mcp-header": "X"}
                                },
                            },
                        }
                    },
                },
            ),
        ]
        if getattr(self.server, "tasks_enabled", False):  # type: ignore[attr-defined]
            tools.append(
                _tool("slow_task", {"type": "object", "properties": {}})
            )
        return tools

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._json(404, {"error": "not the MCP endpoint"})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad json"})
            return
        if not isinstance(body, dict):
            self._json(400, {"error": "bad body"})
            return
        self._record(body)
        method = body.get("method")
        request_id = body.get("id")
        if method == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if method == "server/discover":
            capabilities: dict[str, Any] = {}
            if getattr(self.server, "list_changed", True):  # type: ignore[attr-defined]
                capabilities["tools"] = {"listChanged": True}
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "complete",
                        "supportedVersions": getattr(
                            self.server, "supported_versions", ["2026-07-28"]
                        ),  # type: ignore[attr-defined]
                        "capabilities": capabilities,
                        "_meta": {
                            "io.modelcontextprotocol/serverInfo": {
                                "name": "northstar-test",
                                "version": "1",
                            }
                        },
                    },
                },
            )
            return
        if method == "subscriptions/listen":
            self._subscription(request_id, body)
            return
        if method == "tools/list":
            if self.server.redirect:  # type: ignore[attr-defined]
                self.send_response(302)
                self.send_header("Location", "/other")
                self.end_headers()
                return
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": {"tools": self._tools()}})
            return
        if method == "tasks/get":
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "complete",
                        "taskId": "task-1",
                        "status": "completed",
                        "createdAt": "2026-12-15T00:00:00Z",
                        "lastUpdatedAt": "2026-12-15T00:00:02Z",
                        "ttlMs": 60000,
                        "result": {
                            "content": [{"type": "text", "text": "task-done"}]
                        },
                    },
                },
            )
            return
        if method != "tools/call":
            self._error(404, -32601, "method not found", request_id)
            return
        params = body.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name == "slow_task" and getattr(self.server, "tasks_enabled", False):  # type: ignore[attr-defined]
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "task",
                        "taskId": "task-1",
                        "status": "working",
                        "createdAt": "2026-12-15T00:00:00Z",
                        "lastUpdatedAt": "2026-12-15T00:00:00Z",
                        "ttlMs": 60000,
                        "pollIntervalMs": 1000,
                    },
                },
            )
            return
        if self.server.fail_500:  # type: ignore[attr-defined]
            self._json(500, {"error": "upstream exploded"})
            return
        if self.server.malformed and name == "echo":  # type: ignore[attr-defined]
            self._json(200, {"not": "a json-rpc response"})
            return
        if self.server.bad_sse and name == "echo":  # type: ignore[attr-defined]
            data = b"\xff"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if name == "echo":
            result = {"content": [{"type": "text", "text": f"echo:{arguments.get('text', '')}"}]}
            if self.server.sse:  # type: ignore[attr-defined]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                progress = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {"progressToken": "p", "progress": 1},
                    },
                    separators=(",", ":"),
                )
                final = json.dumps(
                    {"jsonrpc": "2.0", "id": request_id, "result": result},
                    separators=(",", ":"),
                )
                self.wfile.write(f": keepalive\n\ndata: {progress}\n\ndata: {final}\n\n".encode("utf-8"))
                self.wfile.flush()
                return
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
            return
        if name == "regional":
            region = self.headers.get("Mcp-Param-Region", "")
            count = self.headers.get("Mcp-Param-Count", "")
            if region.startswith("=?base64?"):
                import base64

                encoded = region[len("=?base64?") : -len("?=")]
                region = base64.b64decode(encoded).decode("utf-8")
            if region != arguments.get("region") or count != str(arguments.get("count", "")):
                self._error(400, -32020, "header mismatch", request_id)
                return
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"content": [{"type": "text", "text": f"region:{region}:{count}"}]},
                },
            )
            return
        self._error(404, -32601, "tool not found", request_id)

    def _write_sse(self, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.wfile.write(b"data: " + data + b"\n\n")
        self.wfile.flush()

    def _subscription(self, request_id: Any, body: dict[str, Any]) -> None:
        """Open one long-lived SSE stream with a controllable test lifecycle."""
        params = body.get("params") or {}
        notifications = params.get("notifications") or {}
        task_ids = notifications.get("taskIds")
        if isinstance(task_ids, list):
            self._task_subscription(request_id, task_ids)
            return
        mode = getattr(self.server, "subscription_mode", "hold")  # type: ignore[attr-defined]
        if mode == "error":
            self._error(400, -32601, "subscriptions/listen is not supported", request_id)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        subscription_id = request_id + 1 if mode == "bad_ack" else request_id
        notifications: dict[str, Any] = (
            {} if mode == "decline" else {"toolsListChanged": True}
        )
        try:
            self._write_sse(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/subscriptionId": subscription_id
                        },
                        "notifications": notifications,
                    },
                }
            )
            if mode in {"bad_ack", "decline", "drop"}:
                return
            if mode == "notify":
                self.server.subscription_notify.wait(2)  # type: ignore[attr-defined]
                self._write_sse(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/subscriptionId": request_id
                            }
                        },
                    }
                )
            self.server.subscription_release.wait(3)  # type: ignore[attr-defined]
            if getattr(self.server, "subscription_complete", False):  # type: ignore[attr-defined]
                self._write_sse(
                    {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {
                            "resultType": "complete",
                            "_meta": {
                                "io.modelcontextprotocol/subscriptionId": request_id
                            },
                        },
                    }
                )
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.server.subscription_closed.set()  # type: ignore[attr-defined]

    def _task_subscription(self, request_id: Any, task_ids: list[Any]) -> None:
        """Accept or decline one task id, then optionally push a terminal state."""
        mode = getattr(self.server, "task_subscription_mode", "hold")  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        accepted = [] if mode == "decline" else task_ids
        try:
            self._write_sse(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/subscriptionId": request_id
                        },
                        "notifications": {"taskIds": accepted},
                    },
                }
            )
            if mode == "decline":
                return
            if mode == "complete":
                self._write_sse(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/tasks",
                        "params": {
                            "_meta": {
                                "io.modelcontextprotocol/subscriptionId": request_id
                            },
                            "taskId": "task-1",
                            "status": "completed",
                            "createdAt": "2026-12-15T00:00:00Z",
                            "lastUpdatedAt": "2026-12-15T00:00:01Z",
                            "ttlMs": 60000,
                            "result": {
                                "content": [{"type": "text", "text": "task-done"}]
                            },
                        },
                    }
                )
                return
            self.server.subscription_release.wait(3)  # type: ignore[attr-defined]
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


class HttpEndpointTests(unittest.TestCase):
    def test_loopback_http_is_explicitly_allowed(self):
        endpoint = HttpEndpoint.parse("http://127.0.0.1:8123/mcp")
        self.assertEqual(endpoint.scheme, "http")
        self.assertEqual(endpoint.port, 8123)
        self.assertEqual(endpoint.request_target, "/mcp")

    def test_remote_plain_http_is_refused(self):
        with self.assertRaises(HttpTransportError):
            HttpEndpoint.parse("http://example.com/mcp")

    def test_private_and_metadata_addresses_are_refused(self):
        for url in (
            "http://192.168.1.10/mcp",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1/mcp",
            "http://[::1]/mcp",
        ):
            with self.subTest(url=url), self.assertRaises(HttpTransportError):
                HttpEndpoint.parse(url, allow_loopback_http=False)

    def test_a_hostname_resolving_to_loopback_is_not_a_development_endpoint(self):
        def resolver(*_args: Any, **_kwargs: Any) -> list[Any]:
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("127.0.0.1", 443),
                )
            ]

        with self.assertRaises(HttpTransportError):
            HttpEndpoint.parse("https://evil.example/mcp", resolver=resolver)

    def test_userinfo_fragment_and_non_http_schemes_are_refused(self):
        for url in (
            "https://user:pass@example.com/mcp",
            "https://example.com/mcp#fragment",
            "file:///etc/passwd",
            "ftp://example.com/mcp",
        ):
            with self.subTest(url=url), self.assertRaises(HttpTransportError):
                HttpEndpoint.parse(url)

    def test_header_encoding_uses_the_spec_sentinel(self):
        self.assertEqual(encode_mcp_header_value("us-west1"), "us-west1")
        self.assertEqual(encode_mcp_header_value(" padded "), "=?base64?IHBhZGRlZCA=?=")
        self.assertEqual(encode_mcp_header_value("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?=")
        self.assertEqual(encode_mcp_header_value("=?base64?literal?="), "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=")

    def test_x_mcp_header_schema_and_extraction(self):
        schema = {
            "type": "object",
            "properties": {
                "region": {"type": "string", "x-mcp-header": "Region"},
                "nested": {
                    "type": "object",
                    "properties": {"count": {"type": "integer", "x-mcp-header": "Count"}},
                },
            },
        }
        self.assertEqual(
            extract_x_mcp_header_values(schema, {"region": "us", "nested": {"count": 3}}),
            {"Mcp-Param-Region": "us", "Mcp-Param-Count": "3"},
        )
        self.assertEqual(extract_x_mcp_header_values(schema, {"region": None}), {})

    def test_x_mcp_header_rejects_arrays_and_composition(self):
        for schema in (
            {
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "items": {"type": "string", "x-mcp-header": "X"},
                    }
                },
            },
            {
                "type": "object",
                "properties": {
                    "choice": {
                        "oneOf": [{"type": "string", "x-mcp-header": "X"}],
                    }
                },
            },
            {"type": "object", "properties": {"x": {"type": "number", "x-mcp-header": "X"}}},
            {"type": "object", "properties": {"x": {"type": "string", "x-mcp-header": "bad name"}}},
        ):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                validate_x_mcp_headers(schema)

    def test_x_mcp_header_rejects_annotations_outside_the_properties_chain(self):
        for schema in (
            {
                "type": "object",
                "additionalProperties": {
                    "type": "string",
                    "x-mcp-header": "X",
                },
            },
            {
                "type": "object",
                "$defs": {
                    "thing": {
                        "type": "string",
                        "x-mcp-header": "X",
                    }
                },
            },
        ):
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                validate_x_mcp_headers(schema)

    def test_mirror_headers_requires_a_tool_name(self):
        with self.assertRaises(HttpTransportError):
            mirror_headers("tools/call", {"arguments": {}}, protocol_version="2026-07-28")

    def test_tasks_requests_route_by_task_id(self):
        for method in ("tasks/get", "tasks/update", "tasks/cancel"):
            with self.subTest(method=method):
                headers = mirror_headers(
                    method,
                    {"taskId": "task-abc"},
                    protocol_version="2026-07-28",
                )
                self.assertEqual(headers["Mcp-Method"], method)
                self.assertEqual(headers["Mcp-Name"], "task-abc")
        with self.assertRaises(HttpTransportError):
            mirror_headers(
                "tasks/get", {"taskId": ""}, protocol_version="2026-07-28"
            )

    def test_sse_parser_ignores_comments_and_joins_data(self):
        body = b": keepalive\n\ndata: {\"jsonrpc\":\"2.0\"}\n\ndata: line1\ndata: line2\n\n"
        self.assertEqual(parse_sse_data(body), ['{"jsonrpc":"2.0"}', "line1\nline2"])


class McpHttpClientTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MCPHTTPHandler)
        self.server.requests = []  # type: ignore[attr-defined]
        self.server.sse = False  # type: ignore[attr-defined]
        self.server.fail_500 = False  # type: ignore[attr-defined]
        self.server.redirect = False  # type: ignore[attr-defined]
        self.server.malformed = False  # type: ignore[attr-defined]
        self.server.bad_sse = False  # type: ignore[attr-defined]
        self.server.list_changed = True  # type: ignore[attr-defined]
        self.server.supported_versions = ["2026-07-28"]  # type: ignore[attr-defined]
        self.server.subscription_mode = "hold"  # type: ignore[attr-defined]
        self.server.subscription_notify = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_release = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_closed = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_complete = False  # type: ignore[attr-defined]
        self.server.tasks_enabled = False  # type: ignore[attr-defined]
        self.server.task_subscription_mode = "hold"  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        self.client = McpHttpClient(
            "demo",
            self.url,
            network="allowed",
            timeout_ms=1000,
            idempotency_header=True,
        )
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.client.close)
        self.addCleanup(self.server.subscription_release.set)  # type: ignore[attr-defined]

    def _connect(self) -> None:
        self.client.connect()

    def _task_client(self) -> McpHttpClient:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        client = McpHttpClient(
            "tasks",
            self.url,
            network="allowed",
            timeout_ms=1000,
            allow_tasks=True,
            task_store_path=directory.name,
            task_poll_timeout_ms=5000,
            task_max_polls=3,
        )
        self.addCleanup(client.close)
        return client

    def test_connect_sends_modern_wire_headers_and_admits_tools(self):
        self._connect()
        self.assertEqual(self.client.tool_names(), ("echo", "regional"))
        listed = [item for item in self.server.requests if item["body"].get("method") == "tools/list"]
        self.assertEqual(len(listed), 1)
        headers = listed[0]["headers"]
        self.assertEqual(headers["mcp-method"], "tools/list")
        self.assertEqual(headers["mcp-protocol-version"], "2026-07-28")
        self.assertIn("application/json", headers["accept"])
        self.assertIn("text/event-stream", headers["accept"])
        self.assertNotIn("mcp-session-id", headers)
        self.assertEqual(
            listed[0]["body"]["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28",
        )

    def test_connect_discovers_then_opens_a_long_lived_subscription(self):
        self._connect()
        methods = [item["body"].get("method") for item in self.server.requests]
        self.assertEqual(methods[:3], ["server/discover", "subscriptions/listen", "tools/list"])
        listen = next(
            item for item in self.server.requests
            if item["body"].get("method") == "subscriptions/listen"
        )
        self.assertEqual(listen["headers"]["mcp-method"], "subscriptions/listen")
        self.assertEqual(listen["headers"]["mcp-protocol-version"], "2026-07-28")
        self.assertNotIn("mcp-name", listen["headers"])
        self.assertEqual(
            listen["body"]["params"]["notifications"], {"toolsListChanged": True}
        )
        self.assertTrue(self.client._list_changed_subscribed)
        self.assertEqual(
            self.client.discovery["supported_versions"], ["2026-07-28"]
        )

    def test_discovery_without_list_changed_skips_the_subscription(self):
        self.server.list_changed = False
        self._connect()
        methods = [item["body"].get("method") for item in self.server.requests]
        self.assertNotIn("subscriptions/listen", methods)
        self.assertEqual(self.client.tool_names(), ("echo", "regional"))
        self.assertFalse(self.client._list_changed_subscribed)

    def test_discovery_without_the_modern_version_fails_closed(self):
        self.server.supported_versions = ["2025-11-25"]
        with self.assertRaisesRegex(McpError, "does not offer 2026-07-28"):
            self._connect()
        self.assertFalse(self.client._list_changed_subscribed)

    def test_subscription_notification_forces_a_relist_before_the_next_call(self):
        self.server.subscription_mode = "notify"
        self.server.subscription_notify.set()
        self._connect()
        self.assertTrue(_wait_for(lambda: self.client._pending_list_changed))
        result = self.client.call_tool("echo", {"text": "after-change"})
        self.assertFalse(result.is_error, result.text())
        listed = [
            item for item in self.server.requests
            if item["body"].get("method") == "tools/list"
        ]
        self.assertGreaterEqual(len(listed), 2)

    def test_graceful_subscription_close_marks_pending_without_quarantine(self):
        events: list[dict[str, Any]] = []
        self.client.audit = events.append
        self._connect()
        self.server.subscription_complete = True
        self.server.subscription_release.set()
        self.assertTrue(_wait_for(lambda: not self.client._list_changed_subscribed))
        self.assertTrue(self.client._pending_list_changed)
        self.assertFalse(self.client._quarantined)
        self.assertTrue(any(event.get("type") == "mcp.subscription_closed" for event in events))

    def test_abrupt_subscription_close_quarantines_the_server(self):
        self.server.subscription_mode = "drop"
        self._connect()
        self.assertTrue(_wait_for(lambda: self.client._quarantined))
        self.assertIn("subscriptions/listen", self.client._quarantine_reason)
        result = self.client.call_tool("echo", {"text": "blocked"})
        self.assertTrue(result.is_error)
        self.assertIn("quarantined", result.text())

    def test_declined_tool_list_subscription_is_not_an_error(self):
        events: list[dict[str, Any]] = []
        self.client.audit = events.append
        self.server.subscription_mode = "decline"
        self._connect()
        self.assertEqual(self.client.tool_names(), ("echo", "regional"))
        self.assertFalse(self.client._list_changed_subscribed)
        self.assertFalse(self.client._quarantined)
        self.assertTrue(any(event.get("type") == "mcp.subscription_declined" for event in events))

    def test_bad_subscription_acknowledgment_fails_connect(self):
        self.server.subscription_mode = "bad_ack"
        with self.assertRaisesRegex(McpError, "wrong subscription id"):
            self._connect()
        self.assertFalse(self.client._list_changed_subscribed)

    def test_subscription_error_response_fails_connect(self):
        self.server.subscription_mode = "error"
        with self.assertRaisesRegex(McpError, "subscriptions/listen"):
            self._connect()
        self.assertFalse(self.client._list_changed_subscribed)

    def test_close_closes_the_subscription_without_a_cancelled_notification(self):
        self._connect()
        self.server.subscription_release.set()
        self.client.close()
        self.assertFalse(self.client._list_changed_subscribed)
        methods = [item["body"].get("method") for item in self.server.requests]
        self.assertNotIn("notifications/cancelled", methods)

    def test_task_notification_completes_without_a_tasks_get(self):
        self.server.tasks_enabled = True
        self.server.task_subscription_mode = "complete"
        client = self._task_client()
        client.connect()
        result = client.call_tool("slow_task", {}, idempotency_key="task:test")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("task-done", result.text())
        task_listens = [
            item
            for item in self.server.requests
            if item["body"].get("method") == "subscriptions/listen"
            and "taskIds"
            in (item["body"].get("params", {}).get("notifications") or {})
        ]
        self.assertEqual(len(task_listens), 1)
        self.assertEqual(
            task_listens[0]["body"]["params"]["notifications"]["taskIds"],
            ["task-1"],
        )
        methods = [item["body"].get("method") for item in self.server.requests]
        self.assertNotIn("tasks/get", methods)

    def test_declined_task_subscription_falls_back_to_polling(self):
        self.server.tasks_enabled = True
        self.server.task_subscription_mode = "decline"
        client = self._task_client()
        client.connect()
        result = client.call_tool("slow_task", {}, idempotency_key="task:test")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("task-done", result.text())
        methods = [item["body"].get("method") for item in self.server.requests]
        self.assertIn("tasks/get", methods)

    def test_json_tools_call(self):
        self._connect()
        result = self.client.call_tool("echo", {"text": "hello"})
        self.assertFalse(result.is_error)
        self.assertIn("echo:hello", result.text())
        call = [item for item in self.server.requests if item["body"].get("method") == "tools/call"][-1]
        self.assertEqual(call["headers"]["mcp-name"], "echo")

    def test_sse_progress_is_ignored_and_final_response_is_used(self):
        self.server.sse = True
        self._connect()
        result = self.client.call_tool("echo", {"text": "sse"})
        self.assertFalse(result.is_error)
        self.assertIn("echo:sse", result.text())

    def test_x_mcp_header_values_are_mirrored(self):
        self._connect()
        result = self.client.call_tool("regional", {"region": "us-west1", "count": 7})
        self.assertFalse(result.is_error, result.text())
        self.assertIn("region:us-west1:7", result.text())
        call = [item for item in self.server.requests if item["body"].get("method") == "tools/call"][-1]
        self.assertEqual(call["headers"]["mcp-param-region"], "us-west1")
        self.assertEqual(call["headers"]["mcp-param-count"], "7")

    def test_non_ascii_x_mcp_header_is_base64_encoded(self):
        self._connect()
        result = self.client.call_tool("regional", {"region": "Hello, 世界", "count": 1})
        self.assertFalse(result.is_error, result.text())
        call = [item for item in self.server.requests if item["body"].get("method") == "tools/call"][-1]
        self.assertTrue(call["headers"]["mcp-param-region"].startswith("=?base64?"))

    def test_invalid_x_mcp_header_tool_is_excluded_not_whole_server(self):
        events: list[dict[str, Any]] = []
        self.client.audit = events.append
        self._connect()
        self.assertEqual(self.client.tool_names(), ("echo", "regional"))
        self.assertEqual(self.client.header_rejections[0]["tool"], "bad_header")
        self.assertTrue(any(event.get("type") == "mcp.header_schema_rejected" for event in events))

    def test_idempotency_header_is_explicit_and_present(self):
        self._connect()
        self.client.call_tool("echo", {"text": "keyed"}, idempotency_key="tool:abc")
        call = [item for item in self.server.requests if item["body"].get("method") == "tools/call"][-1]
        self.assertEqual(call["headers"]["idempotency-key"], "tool:abc")
        self.assertEqual(
            call["body"]["params"]["_meta"]["io.northstar/idempotency-key"], "tool:abc"
        )

    def test_http_500_after_tools_call_is_unknown_outcome(self):
        self._connect()
        self.server.fail_500 = True
        result = self.client.call_tool("echo", {"text": "x"})
        self.assertTrue(result.is_error)
        self.assertIn("external outcome is unknown", result.text())
        self.assertTrue(self.client.distrusted)

    def test_malformed_json_after_tools_call_is_unknown_outcome(self):
        self._connect()
        self.server.malformed = True
        result = self.client.call_tool("echo", {"text": "x"})
        self.assertTrue(result.is_error)
        self.assertIn("external outcome is unknown", result.text())
        self.assertTrue(self.client.distrusted)

    def test_malformed_sse_after_tools_call_is_unknown_outcome(self):
        self._connect()
        self.server.bad_sse = True
        result = self.client.call_tool("echo", {"text": "x"})
        self.assertTrue(result.is_error)
        self.assertIn("external outcome is unknown", result.text())
        self.assertTrue(self.client.distrusted)

    def test_redirect_is_not_followed(self):
        self.server.redirect = True
        with self.assertRaises(McpError):
            self._connect()
        self.assertEqual(
            [item["body"].get("method") for item in self.server.requests],
            ["server/discover", "subscriptions/listen", "tools/list"],
        )

    def test_managed_headers_cannot_be_overridden(self):
        with self.assertRaises(HttpTransportError):
            McpHttpClient(
                "demo",
                self.url,
                network="allowed",
                headers={"MCP-Protocol-Version": "2026-07-28"},
            )


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    saved_stdin, sys.stdin = sys.stdin, io.StringIO("")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        sys.stdin = saved_stdin
    return code, out.getvalue(), err.getvalue()


class CliHttpIntegrationTests(unittest.TestCase):
    """The HTTP flag must be a real governed path, not a second tool registry."""

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MCPHTTPHandler)
        self.server.requests = []  # type: ignore[attr-defined]
        self.server.sse = False  # type: ignore[attr-defined]
        self.server.fail_500 = False  # type: ignore[attr-defined]
        self.server.redirect = False  # type: ignore[attr-defined]
        self.server.malformed = False  # type: ignore[attr-defined]
        self.server.bad_sse = False  # type: ignore[attr-defined]
        self.server.list_changed = True  # type: ignore[attr-defined]
        self.server.supported_versions = ["2026-07-28"]  # type: ignore[attr-defined]
        self.server.subscription_mode = "hold"  # type: ignore[attr-defined]
        self.server.subscription_notify = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_release = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_closed = threading.Event()  # type: ignore[attr-defined]
        self.server.subscription_complete = False  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        self.workspace = tempfile.TemporaryDirectory(prefix="nsar-mcp-http-cli-")
        self.addCleanup(self.workspace.cleanup)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.subscription_release.set)  # type: ignore[attr-defined]

    def _args(self, **overrides: Any) -> SimpleNamespace:
        values = dict(
            mcp_trust_servers=[],
            mcp_trust_tools=[],
            workspace=self.workspace.name,
            mcp_protocol="auto",
            mcp_elicit=False,
            mcp_allow_sensitive_input=False,
            mcp_allow_roots=False,
            mcp_max_rounds=3,
            mcp_idempotency_key_carrier="meta",
            mcp_idempotency_key_header=False,
            mcp_seccomp="auto",
            mcp_network="allowed",
            mcp_filesystem="unconfined",
            mcp_http_bearer_env=[],
        )
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_cli_connects_http_and_registers_admitted_tools(self):
        registry = MagicMock()
        clients = _connect_mcp_clients(
            [],
            1000,
            registry,
            self._args(),
            http_servers=[("demo", self.url)],
        )
        try:
            names = [call.args[0].name for call in registry.register.call_args_list]
            self.assertEqual(names, ["mcp__demo__echo", "mcp__demo__regional"])
            self.assertEqual(len(clients), 1)
            self.assertEqual(clients[0].tool_names(), ("echo", "regional"))
        finally:
            for client in clients:
                client.close()

    def test_cli_passes_the_explicit_idempotency_header_opt_in(self):
        clients = _connect_mcp_clients(
            [],
            1000,
            MagicMock(),
            self._args(mcp_idempotency_key_header=True),
            http_servers=[("demo", self.url)],
        )
        try:
            self.assertTrue(clients[0].idempotency_header)
        finally:
            for client in clients:
                client.close()

    def test_cli_passes_imported_http_headers(self):
        clients = _connect_mcp_clients(
            [],
            1000,
            MagicMock(),
            self._args(),
            launch={"demo": {"headers": {"X-Api-Key": "imported-secret"}}},
            http_servers=[("demo", self.url)],
        )
        try:
            self.assertTrue(self.server.requests)
            self.assertEqual(
                self.server.requests[0]["headers"].get("x-api-key"),
                "imported-secret",
            )
        finally:
            for client in clients:
                client.close()

    def test_cli_connects_an_http_server_declared_in_the_workspace_config(self):
        config = Path(self.workspace.name) / ".mcp.json"
        config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "demo": {
                            "type": "http",
                            "url": self.url,
                            "headers": {"X-Api-Key": "from-config"},
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        code, _, err = run_cli(
            "run",
            "--workspace",
            self.workspace.name,
            "--prompt",
            "hi",
            "--scripted-text",
            "done",
            "--mcp-config",
            "auto",
            "--mcp-network",
            "allowed",
            "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(self.server.requests)
        self.assertEqual(
            self.server.requests[0]["headers"].get("x-api-key"), "from-config"
        )

    def test_dry_run_lists_the_http_endpoint_without_connecting(self):
        code, out, err = run_cli(
            "run",
            "--workspace",
            self.workspace.name,
            "--prompt",
            "hi",
            "--scripted-text",
            "x",
            "--mcp-http",
            f"demo={self.url}",
            "--mcp-network",
            "allowed",
            "--dry-run",
        )
        self.assertEqual(code, 0, err)
        self.assertIn(f"http:demo={self.url}", out)
        self.assertIn("idempotency_header=off", out)
        self.assertEqual(self.server.requests, [])

    def test_dry_run_refuses_http_without_network_opt_in(self):
        code, _, err = run_cli(
            "run",
            "--workspace",
            self.workspace.name,
            "--prompt",
            "hi",
            "--scripted-text",
            "x",
            "--mcp-http",
            f"demo={self.url}",
            "--dry-run",
        )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("--mcp-network allowed", err)

    def test_dry_run_refuses_duplicate_http_server_names(self):
        code, _, err = run_cli(
            "run",
            "--workspace",
            self.workspace.name,
            "--prompt",
            "hi",
            "--scripted-text",
            "x",
            "--mcp-http",
            f"demo={self.url}",
            "--mcp-http",
            f"demo={self.url}",
            "--mcp-network",
            "allowed",
            "--dry-run",
        )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("same server name", err)

    def test_dry_run_refuses_bearer_env_for_an_unknown_server(self):
        code, _, err = run_cli(
            "run",
            "--workspace",
            self.workspace.name,
            "--prompt",
            "hi",
            "--scripted-text",
            "x",
            "--mcp-http",
            f"demo={self.url}",
            "--mcp-network",
            "allowed",
            "--mcp-http-bearer-env",
            "ghost=TOKEN",
            "--dry-run",
        )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("unknown HTTP server", err)

    def test_http_flag_is_shown_in_the_help_surface(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as exited:
            with contextlib.redirect_stdout(out):
                main(["run", "--help"])
        self.assertEqual(exited.exception.code, 0)
        self.assertIn("--mcp-http", out.getvalue())
        self.assertIn("--mcp-http-bearer-env", out.getvalue())
        self.assertIn("--mcp-idempotency-key-header", out.getvalue())


if __name__ == "__main__":
    unittest.main()
