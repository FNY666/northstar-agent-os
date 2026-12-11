"""Tests for the kernel process -> durable-run journal bridge."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(COMPONENT_ROOT.parent / "northstar-run-evidence"))

from durable_contract import RunContract  # noqa: E402
from kernel_journal import KernelJournalError, KernelRunJournal  # noqa: E402
from runner import FencingError, LeaseManager  # noqa: E402


RUN = RunContract.from_dict(
    {
        "schema_version": "northstar.durable-run.v1",
        "task_id": "task-kernel",
        "thread_id": "thread-kernel",
        "run_id": "run-kernel-001",
        "parent_run_id": None,
        "status": "planned",
        "deadline_at": 2_000,
        "scope_snapshot": ["workspace:kernel"],
        "trace_id": "trace-kernel",
    }
)

RUN_TWO = RunContract.from_dict(
    {
        "schema_version": "northstar.durable-run.v1",
        "task_id": "task-kernel-2",
        "thread_id": "thread-kernel-2",
        "run_id": "run-kernel-002",
        "parent_run_id": None,
        "status": "planned",
        "deadline_at": 2_000,
        "scope_snapshot": ["workspace:kernel"],
        "trace_id": "trace-kernel-2",
    }
)

RUN_UNSAFE = RunContract.from_dict(
    {
        "schema_version": "northstar.durable-run.v1",
        "task_id": "task-kernel-unsafe",
        "thread_id": "thread-kernel-unsafe",
        "run_id": "..",
        "parent_run_id": None,
        "status": "planned",
        "deadline_at": 2_000,
        "scope_snapshot": ["workspace:kernel"],
        "trace_id": "trace-kernel-unsafe",
    }
)

RUN_CONFLICT = RunContract.from_dict(
    {
        "schema_version": "northstar.durable-run.v1",
        "task_id": "task-kernel-other",
        "thread_id": "thread-kernel-other",
        "run_id": "run-kernel-001",
        "parent_run_id": None,
        "status": "planned",
        "deadline_at": 2_000,
        "scope_snapshot": ["workspace:kernel"],
        "trace_id": "trace-kernel-other",
    }
)


def record(
    *,
    state: str = "exited",
    exit_code: int | None = 0,
    error: str = "",
    timed_out: bool = False,
) -> SimpleNamespace:
    return SimpleNamespace(
        public_pid="p-000001",
        os_pid=1234,
        state=state,
        exit_code=exit_code,
        error=error,
        timed_out=timed_out,
        started_at=101,
        ended_at=102,
        cgroup_path="/sys/fs/cgroup/northstar/p-000001",
        memory_peak_bytes=1024,
        cpu_usage_usec=2000,
        pids_peak=2,
    )


class KernelRunJournalTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.directory = Path(self.tempdir.name) / "durable"
        self.now = 100
        self.clock = lambda: self.now

    def tearDown(self):
        self.tempdir.cleanup()

    def journal(self, owner: str = "worker-a") -> KernelRunJournal:
        return KernelRunJournal(
            self.directory,
            RUN,
            owner_id=owner,
            lease_ttl_seconds=30,
            heartbeat_interval_seconds=10,
            clock=self.clock,
        )

    def test_terminal_run_is_idempotent_and_releases_lease(self):
        journal = self.journal()
        self.assertIsNone(journal.open())
        self.assertEqual(journal.directory.stat().st_mode & 0o777, 0o700)
        journal.started(record())
        state = journal.finish(record())
        self.assertEqual(state["status"], "finished")
        self.assertEqual(
            [event.event_type for event in journal.store.read_history(RUN.run_id)],
            ["run.created", "run.started", "run.finished"],
        )
        self.assertFalse((journal.directory / "lease.json").exists())

        reopened = self.journal("worker-b")
        existing = reopened.open()
        self.assertIsNotNone(existing)
        self.assertEqual(existing["status"], "finished")
        self.assertEqual(len(reopened.store.read_history(RUN.run_id)), 3)

    def test_unfinished_run_is_marked_lost(self):
        journal = self.journal()
        journal.open()
        journal.started(record())
        journal.close()

        reclaimed = self.journal("worker-b")
        state = reclaimed.open()
        self.assertIsNotNone(state)
        self.assertEqual(state["status"], "failed")
        events = reclaimed.store.read_history(RUN.run_id)
        self.assertEqual(events[-1].event_type, "run.failed")
        payload = reclaimed.store.read_blob(events[-1])
        self.assertIsNotNone(payload)
        self.assertIn(b'"reason":"lost"', payload)
        self.assertFalse((reclaimed.directory / "lease.json").exists())

    def test_created_without_start_is_marked_lost(self):
        journal = self.journal()
        journal.open()
        journal.close()

        reclaimed = self.journal("worker-b")
        state = reclaimed.open()
        self.assertIsNotNone(state)
        self.assertEqual(state["status"], "failed")
        self.assertEqual(
            [event.event_type for event in reclaimed.store.read_history(RUN.run_id)],
            ["run.created", "run.started", "run.failed"],
        )

    def test_active_lease_refuses_another_owner(self):
        journal = self.journal()
        journal.open()
        other = self.journal("worker-b")
        with self.assertRaises(KernelJournalError):
            other.open()
        journal.close()

    def test_failed_exit_is_recorded(self):
        journal = self.journal()
        journal.open()
        journal.started(record())
        state = journal.finish(record(state="failed", exit_code=1, error="boom"))
        self.assertEqual(state["status"], "failed")
        events = journal.store.read_history(RUN.run_id)
        payload = journal.store.read_blob(events[-1])
        self.assertIsNotNone(payload)
        self.assertIn(b'"reason":"kernel-exit"', payload)
        self.assertIn(b'"error":"boom"', payload)

    def test_stale_token_refuses_append(self):
        journal = self.journal()
        journal.open()
        self.now = 200
        journal.lease.acquire("worker-b", now=self.now, ttl_seconds=30)
        with self.assertRaises(KernelJournalError):
            journal.started(record())
        journal.close()
        self.assertEqual(
            journal.lease.assert_valid("worker-b", now=self.now)["owner_id"],
            "worker-b",
        )

    def test_stale_release_does_not_delete_new_epoch(self):
        lease = LeaseManager(self.directory / RUN.run_id / "lease.json")
        first = lease.acquire("worker-a", now=100, ttl_seconds=30)
        second = lease.acquire("worker-a", now=200, ttl_seconds=30)
        with self.assertRaises(FencingError):
            lease.release("worker-a", token=first["fencing_token"])
        current = lease.assert_valid("worker-a", now=200)
        self.assertEqual(current["fencing_token"], second["fencing_token"])
        lease.release("worker-a", token=second["fencing_token"])
        self.assertFalse((self.directory / RUN.run_id / "lease.json").exists())

    def test_two_runs_can_share_one_durable_root(self):
        first = self.journal()
        first.open()
        first.started(record())
        first.finish(record())

        second = KernelRunJournal(
            self.directory,
            RUN_TWO,
            owner_id="worker-a",
            lease_ttl_seconds=30,
            heartbeat_interval_seconds=10,
            clock=self.clock,
        )
        second.open()
        second.started(record())
        second.finish(record())

        self.assertEqual(len(first.store.read_history(RUN.run_id)), 3)
        self.assertEqual(len(second.store.read_history(RUN_TWO.run_id)), 3)
        self.assertNotEqual(first.directory, second.directory)

        conflict = KernelRunJournal(
            self.directory,
            RUN_CONFLICT,
            owner_id="worker-a",
            lease_ttl_seconds=30,
            heartbeat_interval_seconds=10,
            clock=self.clock,
        )
        with self.assertRaisesRegex(KernelJournalError, "does not match this run identity"):
            conflict.open()

    def test_run_id_cannot_escape_the_journal_root(self):
        with self.assertRaisesRegex(KernelJournalError, "direct child"):
            KernelRunJournal(
                self.directory,
                RUN_UNSAFE,
                owner_id="worker-a",
                lease_ttl_seconds=30,
                heartbeat_interval_seconds=10,
                clock=self.clock,
            )


if __name__ == "__main__":
    unittest.main()
