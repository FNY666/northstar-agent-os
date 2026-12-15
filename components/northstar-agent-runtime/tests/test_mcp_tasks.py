"""MCP Tasks extension: capability opt-in, polling, updates, cancellation and
durable handle resume over a real stdio server.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from cli import USAGE_ERROR, main
from mcp_client import McpHttpClient, McpStdioClient
from mcp_tasks import (
    TASKS_EXTENSION,
    TaskError,
    TaskHandleStore,
    TaskState,
    task_handle_key,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mcp_tasks_server.py"


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    saved_stdin, sys.stdin = sys.stdin, io.StringIO("")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        sys.stdin = saved_stdin
    return code, out.getvalue(), err.getvalue()


class TaskClientCase(unittest.TestCase):
    mode = "normal"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.wire_path = Path(self.tmp.name) / "wire.jsonl"
        self.state_path = Path(self.tmp.name) / "server-state.json"
        self.store_path = Path(self.tmp.name) / "tasks"
        self.client = self.connect()

    def connect(self, **kwargs):
        options = {
            "protocol": "modern",
            "allow_tasks": True,
            "task_store_path": str(self.store_path),
            "task_poll_timeout_ms": 2_000,
            "task_max_polls": 50,
            "network": "allowed",
            "env": {
                "TASKS_WIRE": str(self.wire_path),
                "TASKS_MODE": self.mode,
                "TASKS_STATE": str(self.state_path),
            },
        }
        options.update(kwargs)
        client = McpStdioClient(
            "demo",
            [sys.executable, str(FIXTURE)],
            timeout_ms=4_000,
            **options,
        )
        client.connect()
        self.addCleanup(client.close)
        return client

    def wire(self) -> list[dict]:
        if not self.wire_path.exists():
            return []
        return [
            json.loads(line)
            for line in self.wire_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def methods(self) -> list[str]:
        return [item["method"] for item in self.wire()]


class CapabilityTests(TaskClientCase):
    def test_tasks_extension_is_advertised_only_when_opted_in(self):
        capabilities = self.client._capabilities()
        self.assertEqual(capabilities["extensions"], {TASKS_EXTENSION: {}})
        plain = self.connect(allow_tasks=False)
        self.assertNotIn("extensions", plain._capabilities())

    def test_legacy_protocol_cannot_opt_into_tasks(self):
        with self.assertRaises(ValueError):
            McpStdioClient(
                "demo",
                ["true"],
                protocol="legacy",
                allow_tasks=True,
            )

    def test_http_client_uses_the_same_task_capability(self):
        client = McpHttpClient(
            "remote",
            "http://127.0.0.1:9/mcp",
            network="allowed",
            allow_tasks=True,
        )
        client.era = "modern"
        self.assertEqual(
            client._capabilities()["extensions"], {TASKS_EXTENSION: {}}
        )

    def test_poll_bounds_are_validated(self):
        with self.assertRaises(ValueError):
            McpStdioClient(
                "demo", ["true"], allow_tasks=True, task_poll_timeout_ms=1
            )
        with self.assertRaises(ValueError):
            McpStdioClient(
                "demo", ["true"], allow_tasks=True, task_max_polls=0
            )


class LifecycleTests(TaskClientCase):
    def test_slow_task_is_polled_to_completion(self):
        result = self.client.call_tool("slow", {}, idempotency_key="slow-1")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("slow done", result.text())
        self.assertIn("[structuredContent]", result.text())
        self.assertIn('"value":7', result.text())
        methods = self.methods()
        self.assertEqual(methods.count("tools/call"), 1)
        self.assertGreaterEqual(methods.count("tasks/get"), 2)
        self.assertNotIn("tasks/result", methods)

    def test_immediate_task_returns_without_polling(self):
        result = self.client.call_tool("immediate", {})
        self.assertFalse(result.is_error, result.text())
        self.assertIn("immediate done", result.text())
        self.assertEqual(self.methods().count("tasks/get"), 0)

    def test_input_required_task_is_answered_through_tasks_update(self):
        answers = []
        self.client.elicitor = lambda request: answers.append(request) or {"ok": True}
        result = self.client.call_tool("approve", {}, idempotency_key="approve-1")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("approved:", result.text())
        self.assertIn('"action":"accept"', result.text().replace(" ", ""))
        self.assertEqual(len(answers), 1)
        self.assertEqual(self.methods().count("tasks/update"), 1)
        self.assertEqual(len(self.client.elicitation_log), 1)

    def test_declined_task_input_cancels_the_task(self):
        self.client.elicitor = lambda request: False
        result = self.client.call_tool("approve", {})
        self.assertTrue(result.is_error)
        self.assertIn("declined", result.text())
        self.assertIn("tasks/cancel", self.methods())
        self.assertNotIn("tasks/update", self.methods())

    def test_failed_task_returns_a_governed_error(self):
        result = self.client.call_tool("fail", {})
        self.assertTrue(result.is_error)
        self.assertIn("server task failed", result.text())
        self.assertIn("boom", result.text())

    def test_already_cancelled_task_returns_an_error(self):
        result = self.client.call_tool("cancelled", {})
        self.assertTrue(result.is_error)
        self.assertIn("cancelled", result.text())

    def test_malformed_task_result_quarantines_the_server(self):
        result = self.client.call_tool("malformed", {})
        self.assertTrue(result.is_error)
        self.assertIn("malformed task result", result.text())
        self.assertTrue(self.client.quarantined)
        denied = self.client.call_tool("slow", {})
        self.assertIn("quarantined", denied.text())

    def test_repeated_input_request_is_not_answered_twice(self):
        self.client.elicitor = lambda request: {"ok": True}
        result = self.client.call_tool("repeat", {})
        self.assertTrue(result.is_error)
        self.assertIn("repeated a task input request", result.text())
        self.assertEqual(self.methods().count("tasks/update"), 1)

    def test_empty_input_request_cancels_instead_of_spinning(self):
        result = self.client.call_tool("empty_input", {}, idempotency_key="empty-1")
        self.assertTrue(result.is_error)
        self.assertIn("no input requests", result.text())
        methods = self.methods()
        self.assertIn("tasks/cancel", methods)
        self.assertNotIn("tasks/update", methods)
        self.assertNotIn("tasks/get", methods)


class DurabilityTests(TaskClientCase):
    def test_timeout_keeps_the_handle_and_resume_skips_tools_call(self):
        first = self.connect(task_max_polls=1)
        result = first.call_tool("slow", {}, idempotency_key="resume-1")
        self.assertTrue(result.is_error)
        self.assertIn("still working", result.text())
        store = TaskHandleStore(self.store_path)
        record = store.get("demo", "slow", "resume-1")
        self.assertIsNotNone(record)
        self.assertEqual(record["task_id"], "task-1")
        first.close()

        before = len(self.methods())
        second = self.connect()
        result = second.call_tool("slow", {}, idempotency_key="resume-1")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("slow done", result.text())
        new_methods = self.methods()[before:]
        self.assertNotIn("tools/call", new_methods)
        self.assertIn("tasks/get", new_methods)
        self.assertIsNone(store.get("demo", "slow", "resume-1"))

    def test_different_keys_create_separate_tasks(self):
        first = self.client.call_tool("slow", {}, idempotency_key="a")
        second = self.client.call_tool("slow", {}, idempotency_key="b")
        self.assertFalse(first.is_error, first.text())
        self.assertFalse(second.is_error, second.text())
        self.assertEqual(self.methods().count("tools/call"), 2)
        task_ids = {
            item["params"]["taskId"]
            for item in self.wire()
            if item["method"] == "tasks/get"
        }
        self.assertEqual(len(task_ids), 2)

    def test_store_file_and_directory_permissions(self):
        result = self.client.call_tool(
            "poll_error", {}, idempotency_key="perm-1"
        )
        self.assertTrue(result.is_error)
        store = TaskHandleStore(self.store_path)
        self.assertTrue(store.path.exists())
        self.assertEqual(stat.S_IMODE(store.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(store.directory.stat().st_mode), 0o700)

    def test_corrupt_store_fails_closed_before_a_second_side_effect(self):
        self.store_path.mkdir(mode=0o700)
        (self.store_path / "handles.json").write_text(
            "{not json", encoding="utf-8"
        )
        os.chmod(self.store_path / "handles.json", 0o600)
        result = self.client.call_tool("slow", {}, idempotency_key="corrupt-1")
        self.assertTrue(result.is_error)
        self.assertIn("unreadable", result.text())
        self.assertNotIn("tools/call", self.methods())

    def test_group_readable_store_directory_fails_closed(self):
        self.store_path.mkdir(mode=0o700)
        os.chmod(self.store_path, 0o755)
        result = self.client.call_tool("slow", {}, idempotency_key="dir-perm-1")
        self.assertTrue(result.is_error)
        self.assertIn("directory permissions must be 0700", result.text())
        self.assertNotIn("tools/call", self.methods())

    def test_symlinked_store_directory_fails_closed(self):
        real = Path(self.tmp.name) / "real-tasks"
        real.mkdir(mode=0o700)
        self.store_path.symlink_to(real, target_is_directory=True)
        result = self.client.call_tool("slow", {}, idempotency_key="symlink-1")
        self.assertTrue(result.is_error)
        self.assertIn("must not be a symlink", result.text())
        self.assertNotIn("tools/call", self.methods())

    def test_mismatched_handle_record_fails_closed(self):
        self.store_path.mkdir(mode=0o700)
        key = task_handle_key("demo", "slow", "mismatch-1")
        store_file = self.store_path / "handles.json"
        store_file.write_text(
            json.dumps(
                {
                    "version": 1,
                    "handles": {
                        key: {
                            "server": "other",
                            "tool": "slow",
                            "task_id": "task-1",
                            "ttl_ms": 60_000,
                            "expires_at": None,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(store_file, 0o600)
        result = self.client.call_tool("slow", {}, idempotency_key="mismatch-1")
        self.assertTrue(result.is_error)
        self.assertIn("does not match its key", result.text())
        self.assertNotIn("tools/call", self.methods())

    def test_zero_ttl_task_is_polled_but_not_persisted(self):
        result = self.client.call_tool("zero_ttl", {}, idempotency_key="zero-1")
        self.assertFalse(result.is_error, result.text())
        self.assertIn("zero ttl done", result.text())
        store = TaskHandleStore(self.store_path)
        self.assertFalse(store.path.exists())


class PollErrorTests(TaskClientCase):
    mode = "poll-error"

    def test_poll_error_keeps_the_handle_without_duplicating_the_call(self):
        result = self.client.call_tool("poll_error", {}, idempotency_key="poll-1")
        self.assertTrue(result.is_error)
        self.assertIn("handle is stored", result.text())
        store = TaskHandleStore(self.store_path)
        self.assertIsNotNone(store.get("demo", "poll_error", "poll-1"))
        before = len(self.methods())
        second = self.client.call_tool(
            "poll_error", {}, idempotency_key="poll-1"
        )
        self.assertTrue(second.is_error)
        new_methods = self.methods()[before:]
        self.assertNotIn("tools/call", new_methods)
        self.assertIn("tasks/get", new_methods)


class BadUpdateTests(TaskClientCase):
    mode = "bad-update"

    def test_malformed_update_acknowledgement_keeps_the_handle_pending(self):
        self.client.elicitor = lambda request: {"ok": True}
        result = self.client.call_tool("approve", {}, idempotency_key="bad-update-1")
        self.assertTrue(result.is_error)
        self.assertIn("did not acknowledge", result.text())
        store = TaskHandleStore(self.store_path)
        self.assertIsNotNone(store.get("demo", "approve", "bad-update-1"))


class ParsingTests(unittest.TestCase):
    def test_create_result_requires_created_at(self):
        with self.assertRaises(Exception):
            TaskState.from_create_result(
                {
                    "resultType": "task",
                    "taskId": "t",
                    "status": "working",
                    "lastUpdatedAt": "2026-01-01T00:00:00Z",
                    "ttlMs": 1,
                }
            )

    def test_completed_poll_requires_result(self):
        with self.assertRaises(Exception):
            TaskState.from_poll_result(
                {
                    "resultType": "complete",
                    "taskId": "t",
                    "status": "completed",
                    "createdAt": "2026-01-01T00:00:00Z",
                    "lastUpdatedAt": "2026-01-01T00:00:00Z",
                    "ttlMs": 1,
                }
            )

    def test_notification_accepts_a_full_task_snapshot(self):
        task = TaskState.from_notification(
            {
                "taskId": "task-notification",
                "status": "completed",
                "createdAt": "2026-12-15T00:00:00Z",
                "lastUpdatedAt": "2026-12-15T00:00:01Z",
                "ttlMs": 60000,
                "result": {"content": [{"type": "text", "text": "done"}]},
            }
        )
        self.assertEqual(task.task_id, "task-notification")
        self.assertTrue(task.terminal)
        with self.assertRaises(TaskError):
            TaskState.from_notification(
                {
                    "taskId": "task-notification",
                    "status": "completed",
                    "createdAt": "2026-12-15T00:00:00Z",
                    "lastUpdatedAt": "2026-12-15T00:00:01Z",
                    "ttlMs": 60000,
                }
            )

    def test_poll_interval_is_clamped(self):
        task = TaskState.from_create_result(
            {
                "resultType": "task",
                "taskId": "t",
                "status": "working",
                "createdAt": "2026-01-01T00:00:00Z",
                "lastUpdatedAt": "2026-01-01T00:00:00Z",
                "ttlMs": 1,
                "pollIntervalMs": 0,
            }
        )
        self.assertEqual(task.poll_interval_ms, 10)

    def test_hostile_field_types_are_task_errors_not_crashes(self):
        base = {
            "resultType": "task",
            "taskId": "t",
            "status": "working",
            "createdAt": "2026-01-01T00:00:00Z",
            "lastUpdatedAt": "2026-01-01T00:00:00Z",
            "ttlMs": 1,
        }
        with self.assertRaises(TaskError):
            TaskState.from_create_result({**base, "status": []})
        with self.assertRaises(TaskError):
            TaskState.from_create_result({**base, "statusMessage": 1})


class CliTests(unittest.TestCase):
    def test_dry_run_reports_task_opt_in(self):
        with tempfile.TemporaryDirectory() as workspace:
            code, out, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-tasks",
                "--mcp-server",
                "demo=true",
                "--mcp-network",
                "allowed",
                "--dry-run",
            )
        self.assertEqual(code, 0, err)
        self.assertIn("tasks=on", out)
        self.assertIn("task_polls=600", out)

    def test_legacy_protocol_is_rejected_at_configuration_time(self):
        with tempfile.TemporaryDirectory() as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-tasks",
                "--mcp-protocol",
                "legacy",
                "--mcp-server",
                "demo=true",
                "--mcp-network",
                "allowed",
                "--dry-run",
            )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("modern protocol", err)

    def test_dry_run_rejects_out_of_range_poll_limits(self):
        with tempfile.TemporaryDirectory() as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-tasks",
                "--mcp-task-max-polls",
                "0",
                "--mcp-server",
                "demo=true",
                "--mcp-network",
                "allowed",
                "--dry-run",
            )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("--mcp-task-max-polls", err)

    def test_relative_task_store_is_rejected(self):
        with tempfile.TemporaryDirectory() as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-tasks",
                "--mcp-task-store",
                "relative/tasks",
                "--mcp-server",
                "demo=true",
                "--mcp-network",
                "allowed",
            )
        self.assertEqual(code, USAGE_ERROR)
        self.assertIn("absolute path", err)
