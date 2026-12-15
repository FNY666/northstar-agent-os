"""Durable wait ledger: signal/timer identity, recovery and fail-closed edges."""

from __future__ import annotations

import json
import hashlib
import multiprocessing
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import durable_wait
from durable_wait import (
    MAX_GENERATION,
    MAX_LEDGER_BYTES,
    SCHEMA_VERSION,
    WaitConflict,
    WaitCommitUncertain,
    WaitError,
    WaitLedger,
    WaitLedgerContinued,
    WaitMismatch,
    WaitNotFound,
    WaitRecord,
    WaitUncommittedHistory,
    _wait_id,
)


def _wait_ledger_worker(directory, operation, payload, gate, output) -> None:
    """Exercise a separate process against the same permanent flock file."""
    try:
        gate.wait(timeout=5)
        ledger = WaitLedger(directory, lock_timeout_seconds=2)
        if operation == "create":
            decision = ledger.wait_for_signal(
                "run-race", "step-race", "approval", now=100
            )
        elif operation == "signal":
            decision = ledger.signal(
                "run-race", "step-race", "approval", now=110, payload=payload
            )
        else:  # pragma: no cover - the parent only supplies the two operations above.
            raise AssertionError(f"unknown worker operation {operation}")
        output.put(("ok", decision.status, decision.wait_id))
    except BaseException as error:
        output.put(("error", type(error).__name__, str(error)))


class WaitLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "waits"
        self.ledger = WaitLedger(self.root)

    def test_signal_wait_is_created_resolved_and_polled(self) -> None:
        created = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=100, deadline_at=200
        )
        self.assertEqual(created.status, "waiting")
        self.assertEqual(created.signal_name, "approval")
        self.assertFalse(created.resolved)

        signalled = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=110,
            payload={"approved": True, "by": "operator"},
            reason="approval webhook",
        )
        self.assertEqual(signalled.status, "signalled")
        self.assertTrue(signalled.signalled)
        self.assertEqual(signalled.payload, {"approved": True, "by": "operator"})
        self.assertEqual(signalled.resolved_at, 110)

        polled = self.ledger.poll("run-1", "step-1", now=120)
        self.assertEqual(polled.status, "signalled")
        self.assertEqual(polled.payload["by"], "operator")

    def test_signal_resolution_is_idempotent_only_with_the_same_payload(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        first = self.ledger.signal(
            "run-1", "step-1", "go", now=110, payload={"n": 1}
        )
        second = self.ledger.signal(
            "run-1", "step-1", "go", now=111, payload={"n": 1}
        )
        self.assertEqual(first, second)
        with self.assertRaises(WaitConflict):
            self.ledger.signal(
                "run-1", "step-1", "go", now=112, payload={"n": 2}
            )

    def test_duplicate_create_is_idempotent_and_a_second_wait_conflicts(self) -> None:
        first = self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        again = self.ledger.wait_for_signal("run-1", "step-1", "go", now=101)
        self.assertEqual(first.wait_id, again.wait_id)
        self.assertEqual(again.created_at, 100)
        with self.assertRaises(WaitConflict):
            self.ledger.wait_for_signal(
                "run-1", "step-1", "go", now=102, deadline_at=300
            )

    def test_wrong_signal_name_is_rejected_without_resolving_the_wait(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "approval", now=100)
        with self.assertRaises(WaitMismatch):
            self.ledger.signal("run-1", "step-1", "reject", now=110)
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=120).status, "waiting"
        )

    def test_signal_with_start_is_observed_by_a_later_waiter(self) -> None:
        early = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=100,
            payload={"approved": True, "by": "operator"},
            deadline_at=200,
            create_if_missing=True,
        )
        self.assertEqual(early.status, "signalled")
        self.assertEqual(early.created_at, 100)
        self.assertEqual(early.resolved_at, 100)
        self.assertEqual(early.payload["by"], "operator")

        late = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=105, deadline_at=200
        )
        self.assertEqual(late, early)
        self.assertEqual(self.ledger.poll("run-1", "step-1", now=106), early)

    def test_generation_distinguishes_repeated_waits_for_the_same_step(self) -> None:
        first = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=100, deadline_at=200
        )
        self.assertEqual(first.generation, 0)
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "approval", now=110).status,
            "signalled",
        )

        second = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=120, deadline_at=200, generation=1
        )
        self.assertEqual(second.generation, 1)
        self.assertNotEqual(first.wait_id, second.wait_id)
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=121, generation=0).status,
            "signalled",
        )
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=121, generation=1).status,
            "waiting",
        )
        self.assertEqual(
            [wait.generation for wait in self.ledger.list_active()], [1]
        )
        self.assertEqual(
            self.ledger.signal(
                "run-1", "step-1", "approval", now=130, generation=1
            ).status,
            "signalled",
        )
        self.assertEqual(self.ledger.list_active(), [])

    def test_a_new_generation_cannot_start_while_another_generation_is_active(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "approval", now=100)
        with self.assertRaises(WaitConflict):
            self.ledger.wait_for_signal(
                "run-1", "step-1", "approval", now=101, generation=1
            )
        with self.assertRaises(WaitMismatch):
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=102,
                create_if_missing=True,
                generation=1,
            )
        with self.assertRaises(WaitNotFound):
            self.ledger.poll("run-1", "step-1", now=103, generation=1)

    def test_signal_with_start_targets_only_its_generation(self) -> None:
        early = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=100,
            deadline_at=200,
            create_if_missing=True,
            generation=2,
        )
        self.assertEqual(early.generation, 2)
        self.assertEqual(early.status, "signalled")
        with self.assertRaises(WaitNotFound):
            self.ledger.poll("run-1", "step-1", now=101, generation=1)
        late = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=102, deadline_at=200, generation=2
        )
        self.assertEqual(late, early)

    def test_generation_is_bounded_and_legacy_records_stay_identity_compatible(self) -> None:
        self.assertEqual(
            _wait_id("run-1", "step-1", "signal", "go", 100),
            _wait_id("run-1", "step-1", "signal", "go", 100, 0),
        )
        self.assertNotEqual(
            _wait_id("run-1", "step-1", "signal", "go", 100),
            _wait_id("run-1", "step-1", "signal", "go", 100, 1),
        )
        created = self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertEqual(created.generation, 0)
        document = self.ledger._load()[0].to_dict()
        self.assertNotIn("generation", document)
        self.assertEqual(WaitRecord.from_dict(document).generation, 0)
        for invalid in (-1, 1.0, True, MAX_GENERATION + 1):
            with self.assertRaises(WaitError):
                self.ledger.wait_for_signal(
                    "run-1",
                    "step-1",
                    "go",
                    now=101,
                    generation=invalid,  # type: ignore[arg-type]
                )

    def test_signal_with_start_is_idempotent_only_with_the_same_payload(self) -> None:
        first = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=100,
            payload={"n": 1},
            deadline_at=200,
            create_if_missing=True,
        )
        second = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=101,
            payload={"n": 1},
            deadline_at=200,
            create_if_missing=True,
        )
        self.assertEqual(first, second)
        with self.assertRaises(WaitConflict):
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=102,
                payload={"n": 2},
                deadline_at=200,
                create_if_missing=True,
            )

    def test_signal_with_start_requires_the_waiters_deadline(self) -> None:
        early = self.ledger.signal(
            "run-1",
            "step-1",
            "approval",
            now=100,
            deadline_at=200,
            create_if_missing=True,
        )
        with self.assertRaises(WaitMismatch):
            self.ledger.wait_for_signal(
                "run-1", "step-1", "approval", now=105, deadline_at=300
            )
        self.assertEqual(
            self.ledger.wait_for_signal(
                "run-1", "step-1", "approval", now=106, deadline_at=200
            ),
            early,
        )

    def test_signal_with_start_requires_the_active_waits_deadline(self) -> None:
        self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=100, deadline_at=200
        )
        with self.assertRaises(WaitMismatch):
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=105,
                deadline_at=300,
                create_if_missing=True,
            )
        with self.assertRaises(WaitMismatch):
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=106,
                create_if_missing=True,
            )
        self.assertEqual(
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=107,
                deadline_at=200,
                create_if_missing=True,
            ).status,
            "signalled",
        )

    def test_signal_with_start_refuses_to_replace_terminal_history(self) -> None:
        self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=100, deadline_at=150
        )
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=150).status, "timed_out"
        )
        with self.assertRaises(WaitConflict):
            self.ledger.signal(
                "run-1",
                "step-1",
                "approval",
                now=160,
                deadline_at=200,
                create_if_missing=True,
            )

    def test_signal_with_start_deadline_requires_create_if_missing(self) -> None:
        with self.assertRaisesRegex(WaitError, "create_if_missing"):
            self.ledger.signal(
                "run-1", "step-1", "approval", now=100, deadline_at=200
            )

    def test_signal_with_start_retries_after_a_failed_resolution_append(self) -> None:
        original = self.ledger._append_locked
        calls = 0

        def flaky(directory_fd, record):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise WaitCommitUncertain("simulated resolution failure")
            return original(directory_fd, record)

        with mock.patch.object(self.ledger, "_append_locked", side_effect=flaky):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal(
                    "run-1",
                    "step-1",
                    "approval",
                    now=100,
                    payload={"approved": True},
                    deadline_at=200,
                    create_if_missing=True,
                )
        self.assertEqual(calls, 2)
        # The waiting record committed before the resolution append failed;
        # a retry against a fresh instance resolves it instead of losing the
        # early approval.
        retried = WaitLedger(self.root).signal(
            "run-1",
            "step-1",
            "approval",
            now=101,
            payload={"approved": True},
            deadline_at=200,
            create_if_missing=True,
        )
        self.assertEqual(retried.status, "signalled")
        self.assertTrue(retried.signalled)

    def test_records_without_source_remain_backward_compatible(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        document = json.loads(self.ledger.path.read_text(encoding="utf-8"))
        self.assertNotIn("source", document)
        reopened = WaitLedger(self.root)
        self.assertEqual(reopened.poll("run-1", "step-1", now=101).status, "waiting")
        document["source"] = "unknown"
        with self.assertRaisesRegex(WaitError, "source"):
            durable_wait.WaitRecord.from_dict(document)

    def test_timer_expires_at_its_deadline_and_is_idempotent(self) -> None:
        created = self.ledger.sleep_until("run-1", "step-1", 150, now=100)
        self.assertEqual(created.kind, "timer")
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=149).status, "waiting"
        )
        expired = self.ledger.poll("run-1", "step-1", now=150)
        self.assertEqual(expired.status, "timed_out")
        self.assertEqual(expired.resolved_at, 150)
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=151).status, "timed_out"
        )

    def test_signal_after_deadline_expires_the_wait_and_refuses_the_signal(self) -> None:
        self.ledger.wait_for_signal(
            "run-1", "step-1", "go", now=100, deadline_at=150
        )
        with self.assertRaises(WaitConflict):
            self.ledger.signal("run-1", "step-1", "go", now=150)
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=151).status, "timed_out"
        )

    def test_cancel_resolves_without_a_signal_and_cannot_repeat(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        cancelled = self.ledger.cancel(
            "run-1", "step-1", now=105, reason="operator cancelled"
        )
        self.assertEqual(cancelled.status, "cancelled")
        with self.assertRaises(WaitNotFound):
            self.ledger.cancel("run-1", "step-1", now=106)

    def test_cancel_run_resolves_every_active_wait_once(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-a", "go", now=100)
        self.ledger.wait_for_signal(
            "run-1", "step-b", "go", now=100, deadline_at=150
        )
        self.ledger.wait_for_signal("run-2", "step-c", "go", now=100)

        decisions = self.ledger.cancel_run(
            "run-1", now=110, reason="run cancelled"
        )
        self.assertEqual([item.step_id for item in decisions], ["step-a", "step-b"])
        self.assertEqual([item.status for item in decisions], ["cancelled", "cancelled"])
        self.assertEqual(
            [item.step_id for item in self.ledger.list_active()], ["step-c"]
        )
        self.assertEqual(self.ledger.cancel_run("run-1", now=111), [])
        self.assertEqual(
            self.ledger.poll("run-1", "step-a", now=112).status, "cancelled"
        )

    def test_cancel_run_persists_timeout_for_due_waits(self) -> None:
        self.ledger.sleep_until("run-1", "step-a", 150, now=100)
        decisions = self.ledger.cancel_run(
            "run-1", now=150, reason="run cancelled"
        )
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].status, "timed_out")
        self.assertEqual(decisions[0].resolved_at, 150)
        self.assertEqual(self.ledger.list_active(), [])

    def test_cancel_run_rejects_clock_rollback_without_writing(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-a", "go", now=100)
        with self.assertRaises(WaitError):
            self.ledger.cancel_run("run-1", now=99)
        self.assertEqual(
            self.ledger.poll("run-1", "step-a", now=101).status, "waiting"
        )

    def test_unknown_waits_are_not_created_by_signals_or_polls(self) -> None:
        with self.assertRaises(WaitNotFound):
            self.ledger.signal("run-1", "step-1", "go", now=100)
        with self.assertRaises(WaitNotFound):
            self.ledger.poll("run-1", "step-1", now=100)

    def test_state_survives_reopening_the_ledger(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        reopened = WaitLedger(self.root)
        self.assertEqual(reopened.poll("run-1", "step-1", now=101).status, "waiting")
        reopened.signal("run-1", "step-1", "go", now=110)
        self.assertEqual(
            WaitLedger(self.root).poll("run-1", "step-1", now=111).status,
            "signalled",
        )

    def test_active_waits_are_ordered_by_deadline_then_id(self) -> None:
        self.ledger.sleep_until("run-1", "late", 300, now=100)
        self.ledger.sleep_until("run-1", "early", 200, now=100)
        active = self.ledger.list_active()
        self.assertEqual([item.step_id for item in active], ["early", "late"])

    def test_expire_sweeps_all_due_timers(self) -> None:
        self.ledger.sleep_until("run-1", "a", 100, now=50)
        self.ledger.sleep_until("run-1", "b", 200, now=50)
        self.ledger.wait_for_signal("run-1", "c", "go", now=50)
        expired = self.ledger.expire(now=250)
        self.assertEqual([item.step_id for item in expired], ["a", "b"])
        self.assertEqual(
            self.ledger.poll("run-1", "c", now=250).status, "waiting"
        )

    def test_clock_rollback_is_rejected(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        with self.assertRaisesRegex(WaitError, "clock moved backwards"):
            self.ledger.signal("run-1", "step-1", "go", now=99)

    def test_invalid_wait_shapes_are_rejected_before_writing(self) -> None:
        with self.assertRaises(WaitError):
            self.ledger.sleep_until("run-1", "step-1", 100, now=100)
        with self.assertRaises(WaitError):
            self.ledger.create_wait(
                "run-1", "step-1", kind="timer", signal_name="go", deadline_at=200, now=100
            )
        with self.assertRaises(WaitError):
            self.ledger.wait_for_signal("run-1", "step-1", "go", now=100, deadline_at=100)
        with self.assertRaises(WaitError):
            self.ledger.wait_for_signal("run-1", "step-1", "bad\x00name", now=100)
        with self.assertRaises(WaitError):
            self.ledger.wait_for_signal("run/1", "step-1", "go", now=100)
        with self.assertRaises(WaitError):
            self.ledger.wait_for_signal(
                "run-1", "step-1", "go", now=100, payload={"x": "y" * 5000}
            )

    def test_ledger_and_directory_permissions_are_private(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.ledger.path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE((self.root / ".waits.lock").stat().st_mode), 0o600
        )

    def test_group_readable_ledger_or_directory_fails_closed(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        os.chmod(self.ledger.path, 0o644)
        with self.assertRaisesRegex(WaitError, "permissions must be 0600"):
            self.ledger.poll("run-1", "step-1", now=101)
        os.chmod(self.ledger.path, 0o600)
        os.chmod(self.root, 0o750)
        with self.assertRaisesRegex(WaitError, "directory permissions must be 0700"):
            self.ledger.poll("run-1", "step-1", now=101)

    def test_symlinked_directory_or_file_fails_closed(self) -> None:
        real = Path(self.tmp.name) / "real"
        real.mkdir(mode=0o700)
        self.root.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(WaitError, "must not be a symlink"):
            self.ledger.list_active()

        self.root.unlink()
        self.root.mkdir(mode=0o700)
        target = Path(self.tmp.name) / "target.jsonl"
        target.write_text("", encoding="utf-8")
        os.chmod(target, 0o600)
        self.ledger.path.symlink_to(target)
        with self.assertRaisesRegex(WaitError, "not a regular file"):
            self.ledger.list_active()

    def test_symlinked_lock_or_non_regular_lock_fails_closed(self) -> None:
        self.root.mkdir(mode=0o700)
        target = Path(self.tmp.name) / "lock-target"
        target.write_text("", encoding="utf-8")
        os.chmod(target, 0o600)
        lock = self.root / ".waits.lock"
        lock.symlink_to(target)
        with self.assertRaisesRegex(WaitError, "lock"):
            self.ledger.list_active()

        lock.unlink()
        os.mkfifo(lock, 0o600)
        with self.assertRaisesRegex(WaitError, "not a regular file"):
            self.ledger.list_active()

    def test_hard_linked_ledger_or_lock_fails_closed(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        copied_ledger = Path(self.tmp.name) / "copied-ledger"
        os.link(self.ledger.path, copied_ledger)
        with self.assertRaisesRegex(WaitError, "single-link"):
            self.ledger.list_active()

        copied_ledger.unlink()
        copied_lock = Path(self.tmp.name) / "copied-lock"
        os.link(self.root / ".waits.lock", copied_lock)
        with self.assertRaisesRegex(WaitError, "single-link"):
            self.ledger.list_active()

    def test_shared_writable_parent_is_rejected(self) -> None:
        shared = Path(self.tmp.name) / "shared"
        shared.mkdir(mode=0o777)
        os.chmod(shared, 0o777)
        ledger = WaitLedger(shared / "waits")
        with self.assertRaisesRegex(WaitError, "writable by other users"):
            ledger.list_active()
        self.assertFalse((shared / "waits").exists())

    def test_sticky_shared_parent_is_allowed(self) -> None:
        shared = Path(self.tmp.name) / "sticky"
        shared.mkdir(mode=0o777)
        os.chmod(shared, 0o1777)
        ledger = WaitLedger(shared / "waits")
        created = ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertEqual(created.status, "waiting")
        self.assertEqual(ledger.list_active()[0].wait_id, created.wait_id)

    def test_directory_replacement_is_detected_by_instance(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        os.rename(self.root, Path(self.tmp.name) / "waits-old")
        self.root.mkdir(mode=0o700)
        with self.assertRaisesRegex(WaitError, "replaced while in use"):
            self.ledger.list_active()

    def test_lock_replacement_is_detected_by_instance(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        lock = self.root / ".waits.lock"
        lock.unlink()
        lock.write_bytes(b"")
        os.chmod(lock, 0o600)
        with self.assertRaisesRegex(WaitError, "lock was replaced while in use"):
            self.ledger.list_active()

    def test_missing_secure_posix_primitives_fail_closed(self) -> None:
        with mock.patch.object(durable_wait, "fcntl", None):
            self.assertFalse(self.ledger.cross_process_serialized)
            with self.assertRaisesRegex(WaitError, "requires POSIX"):
                self.ledger.list_active()
        with mock.patch.object(durable_wait.os, "O_NOFOLLOW", 0):
            with self.assertRaisesRegex(WaitError, "requires POSIX"):
                self.ledger.list_active()

    def test_lock_wait_is_bounded_and_timeout_configuration_is_checked(self) -> None:
        with self.assertRaises(WaitError):
            WaitLedger(self.root, lock_timeout_seconds=0)
        with self.assertRaises(WaitError):
            WaitLedger(self.root, lock_timeout_seconds=float("nan"))

        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        contender = WaitLedger(self.root, lock_timeout_seconds=0.001)
        import fcntl

        with (self.root / ".waits.lock").open("rb") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            with self.assertRaisesRegex(WaitError, "timed out waiting"):
                contender.list_active()
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def test_real_processes_serialize_create_and_signal_races(self) -> None:
        try:
            context = multiprocessing.get_context("fork")
        except ValueError:
            self.skipTest("fork multiprocessing is unavailable on this platform")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        gate = context.Event()
        output = context.Queue()

        def run_pair(operation: str, payload):
            gate.clear()
            workers = [
                context.Process(
                    target=_wait_ledger_worker,
                    args=(str(self.root), operation, payload, gate, output),
                )
                for _ in range(2)
            ]
            for worker in workers:
                worker.start()
            gate.set()
            results = [output.get(timeout=10) for _ in workers]
            for worker in workers:
                worker.join(timeout=10)
                self.assertEqual(worker.exitcode, 0)
            return results

        created = run_pair("create", None)
        self.assertEqual([item[0] for item in created], ["ok", "ok"])
        self.assertEqual({item[1] for item in created}, {"waiting"})
        self.assertEqual(len({item[2] for item in created}), 1)

        signalled = run_pair("signal", {"by": "race"})
        self.assertEqual([item[0] for item in signalled], ["ok", "ok"])
        self.assertEqual({item[1] for item in signalled}, {"signalled"})
        self.assertEqual(
            WaitLedger(self.root).poll("run-race", "step-race", now=111).status,
            "signalled",
        )
        output.close()
        output.join_thread()

    def test_short_writes_are_completed_and_zero_progress_fails_closed(self) -> None:
        original_write = durable_wait.os.write
        writes: list[int] = []

        def short_write(descriptor, data):
            count = min(7, len(data))
            writes.append(count)
            return original_write(descriptor, data[:count])

        with mock.patch.object(durable_wait.os, "write", side_effect=short_write):
            self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertGreater(len(writes), 1)
        self.assertEqual(self.ledger.poll("run-1", "step-1", now=101).status, "waiting")

        other = WaitLedger(Path(self.tmp.name) / "zero-progress")
        # Create the permanent lock (and its generation token) first, so the
        # injected zero-progress write targets the ledger append itself.
        other.list_active()
        with mock.patch.object(durable_wait.os, "write", return_value=0):
            with self.assertRaises(WaitCommitUncertain):
                other.wait_for_signal("run-2", "step-1", "go", now=100)
        self.assertFalse(other.path.exists())
        self.assertEqual(other.list_active(), [])

    def test_partial_write_failure_is_uncertain_and_cleans_up_first_creation(self) -> None:
        self.ledger.list_active()
        original_write = durable_wait.os.write
        calls = 0

        def partial_then_fail(descriptor, data):
            nonlocal calls
            calls += 1
            if calls == 1:
                return original_write(descriptor, data[:11])
            raise OSError("injected write result lost after partial progress")

        with mock.patch.object(durable_wait.os, "write", side_effect=partial_then_fail):
            with self.assertRaises(WaitCommitUncertain) as raised:
                self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertEqual(type(raised.exception.__cause__).__name__, "_PartialWriteError")
        # A first append that never published a head is rolled back, not left
        # as a partial line that would poison every later reader.
        self.assertFalse(self.ledger.path.exists())
        with self.assertRaises(WaitNotFound):
            WaitLedger(self.root).reconcile("run-1", "step-1")
        retried = WaitLedger(self.root).wait_for_signal(
            "run-1", "step-1", "go", now=101
        )
        self.assertEqual(retried.status, "waiting")

    def test_ledger_fsync_after_success_is_uncertain_and_rolls_back_to_old_head(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        ledger_identity = (self.ledger.path.stat().st_dev, self.ledger.path.stat().st_ino)
        real_fsync = durable_wait.os.fsync
        injected = False

        def fsync_after_ledger_success(descriptor):
            nonlocal injected
            result = real_fsync(descriptor)
            info = os.fstat(descriptor)
            if (
                not injected
                and stat.S_ISREG(info.st_mode)
                and (info.st_dev, info.st_ino) == ledger_identity
            ):
                injected = True
                raise OSError("injected ledger fsync result lost")
            return result

        with mock.patch.object(durable_wait.os, "fsync", side_effect=fsync_after_ledger_success):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110, payload={"n": 1})
        self.assertTrue(injected)
        # No head was published, so the append is truncated back to the old
        # committed prefix and the caller may retry the same signal.
        reconciled = WaitLedger(self.root).reconcile("run-1", "step-1")
        self.assertEqual(reconciled.status, "waiting")
        retried = WaitLedger(self.root).signal(
            "run-1", "step-1", "go", now=111, payload={"n": 1}
        )
        self.assertEqual((retried.status, retried.payload), ("signalled", {"n": 1}))

    def test_head_rename_after_success_is_uncertain_but_reconciles(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        real_rename = durable_wait.os.rename
        injected = False

        def rename_after_success(source, destination, *, src_dir_fd=None, dst_dir_fd=None):
            nonlocal injected
            result = real_rename(
                source,
                destination,
                src_dir_fd=src_dir_fd,
                dst_dir_fd=dst_dir_fd,
            )
            if (
                not injected
                and str(source).startswith(".waits.head.")
                and destination == "waits.head"
            ):
                injected = True
                raise OSError("injected rename result lost")
            return result

        with mock.patch.object(durable_wait.os, "rename", side_effect=rename_after_success), \
             mock.patch.object(
                 durable_wait.WaitLedger,
                 "_secure_storage_supported",
                 return_value=True,
             ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110, payload={"n": 1})
        self.assertTrue(injected)
        reconciled = WaitLedger(self.root).reconcile("run-1", "step-1")
        self.assertEqual((reconciled.status, reconciled.payload), ("signalled", {"n": 1}))

    def test_head_directory_fsync_after_success_is_uncertain_but_reconciles(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        root_identity = (self.root.stat().st_dev, self.root.stat().st_ino)
        real_fsync = durable_wait.os.fsync
        directory_syncs = 0

        def fsync_after_head_directory_success(descriptor):
            nonlocal directory_syncs
            result = real_fsync(descriptor)
            info = os.fstat(descriptor)
            if stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == root_identity:
                directory_syncs += 1
                if directory_syncs == 2:
                    raise OSError("injected head directory fsync result lost")
            return result

        with mock.patch.object(
            durable_wait.os, "fsync", side_effect=fsync_after_head_directory_success
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110, payload={"n": 1})
        self.assertEqual(directory_syncs, 2)
        reconciled = WaitLedger(self.root).reconcile("run-1", "step-1")
        self.assertEqual((reconciled.status, reconciled.payload), ("signalled", {"n": 1}))

    def test_recover_truncates_uncommitted_suffix_after_stale_head(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        committed = self.ledger.path.read_bytes()
        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitCommitUncertain("injected stale head"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal(
                    "run-1", "step-1", "go", now=110, payload={"n": 1}
                )
        uncommitted_size = self.ledger.path.stat().st_size
        self.assertGreater(uncommitted_size, len(committed))
        with self.assertRaisesRegex(WaitError, "committed head"):
            WaitLedger(self.root).poll("run-1", "step-1", now=111)

        recovered = WaitLedger(self.root).recover()
        self.assertEqual(recovered.action, "truncated_uncommitted")
        self.assertEqual(recovered.ledger_bytes, len(committed))
        self.assertEqual(recovered.record_count, 1)
        self.assertEqual(recovered.discarded_bytes, uncommitted_size - len(committed))
        self.assertEqual(self.ledger.path.read_bytes(), committed)
        self.assertEqual(
            WaitLedger(self.root).poll("run-1", "step-1", now=112).status,
            "waiting",
        )
        retried = WaitLedger(self.root).signal(
            "run-1", "step-1", "go", now=113, payload={"n": 1}
        )
        self.assertEqual((retried.status, retried.payload), ("signalled", {"n": 1}))

    def test_recover_reports_unchanged_committed_history(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        before = self.ledger.path.read_bytes()
        recovered = self.ledger.recover()
        self.assertEqual(recovered.action, "unchanged")
        self.assertEqual(recovered.ledger_bytes, len(before))
        self.assertEqual(recovered.record_count, 1)
        self.assertEqual(recovered.discarded_bytes, 0)
        self.assertEqual(self.ledger.path.read_bytes(), before)
        with self.assertRaisesRegex(WaitError, "must be a boolean"):
            self.ledger.recover(allow_uncommitted_reset=1)  # type: ignore[arg-type]

    def test_recover_removes_empty_ledger_without_head(self) -> None:
        self.root.mkdir(mode=0o700)
        self.ledger.path.write_bytes(b"")
        os.chmod(self.ledger.path, 0o600)
        recovered = self.ledger.recover()
        self.assertEqual(recovered.action, "removed_empty_ledger")
        self.assertFalse(self.ledger.path.exists())
        self.assertEqual(self.ledger.list_active(), [])

    def test_health_reports_empty_ledger_without_creating_a_ledger_file(self) -> None:
        health = self.ledger.health()
        self.assertEqual(health.state, "empty")
        self.assertFalse(health.head_present)
        self.assertFalse(health.needs_recovery)
        self.assertEqual(
            (health.ledger_bytes, health.committed_bytes, health.committed_records),
            (0, 0, 0),
        )
        self.assertFalse(self.ledger.path.exists())

    def test_health_reports_committed_records_and_active_waits(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.wait_for_signal("run-2", "step-2", "go", now=101)
        self.ledger.signal("run-1", "step-1", "go", now=110, payload={"n": 1})

        health = self.ledger.health()
        self.assertEqual(health.state, "ok")
        self.assertTrue(health.head_present)
        self.assertFalse(health.needs_recovery)
        self.assertEqual(health.ledger_bytes, len(self.ledger.path.read_bytes()))
        self.assertEqual(health.committed_bytes, health.ledger_bytes)
        self.assertEqual(health.committed_records, 3)
        self.assertEqual(health.active_waits, 1)
        self.assertEqual(health.uncommitted_bytes, 0)
        self.assertRegex(health.ledger_digest or "", r"^sha256:[0-9a-f]{64}$")

    def test_health_reports_an_uncommitted_tail_without_truncating_it(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        committed = self.ledger.path.read_bytes()
        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitCommitUncertain("injected stale head"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110, payload={"n": 1})
        uncommitted_size = self.ledger.path.stat().st_size
        self.assertGreater(uncommitted_size, len(committed))
        before = self.ledger.path.read_bytes()

        health = self.ledger.health()
        self.assertEqual(health.state, "uncommitted_tail")
        self.assertTrue(health.needs_recovery)
        self.assertEqual(health.ledger_bytes, uncommitted_size)
        self.assertEqual(health.committed_bytes, len(committed))
        self.assertEqual(health.committed_records, 1)
        self.assertEqual(health.active_waits, 1)
        self.assertEqual(health.uncommitted_bytes, uncommitted_size - len(committed))
        self.assertEqual(self.ledger.path.read_bytes(), before)
        self.assertEqual(
            self.ledger.recover().action, "truncated_uncommitted"
        )
        self.assertEqual(self.ledger.health().state, "ok")

    def test_health_reports_unheaded_history_without_resetting_it(self) -> None:
        source = WaitLedger(Path(self.tmp.name) / "source")
        source.wait_for_signal("run-1", "step-1", "go", now=100)
        self.root.mkdir(mode=0o700)
        self.ledger.path.write_bytes(source.path.read_bytes())
        os.chmod(self.ledger.path, 0o600)
        before = self.ledger.path.read_bytes()

        health = self.ledger.health()
        self.assertEqual(health.state, "uncommitted_history")
        self.assertTrue(health.needs_recovery)
        self.assertFalse(health.head_present)
        self.assertEqual(health.committed_records, 0)
        self.assertEqual(health.uncommitted_bytes, len(before))
        with self.assertRaises(WaitUncommittedHistory):
            self.ledger.recover()
        self.assertEqual(self.ledger.path.read_bytes(), before)

    def test_health_refuses_a_corrupt_or_mismatched_head(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        head_path = self.root / "waits.head"
        original = head_path.read_bytes()
        head_path.write_bytes(b'{"schema_version":"northstar.durable-wait-head.v1"}\n')
        os.chmod(head_path, 0o600)
        with self.assertRaisesRegex(WaitError, "unknown or missing fields"):
            self.ledger.health()

        document = json.loads(original)
        document["ledger_digest"] = "sha256:" + "0" * 64
        head_path.write_bytes(json.dumps(document).encode("utf-8") + b"\n")
        os.chmod(head_path, 0o600)
        with self.assertRaisesRegex(WaitError, "committed prefix"):
            self.ledger.health()

        self.ledger.path.write_bytes(b"")
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "missing its committed history"):
            self.ledger.health()

    def test_budget_reports_empty_ledger_without_writing(self) -> None:
        budget = self.ledger.budget()
        self.assertEqual(budget.state, "empty")
        self.assertEqual(budget.committed_records, 0)
        self.assertEqual(budget.records_remaining, budget.record_limit)
        self.assertFalse(budget.warning)
        self.assertFalse(budget.continue_as_new_suggested)
        self.assertFalse(budget.at_limit)
        self.assertFalse(budget.needs_recovery)
        self.assertFalse(self.ledger.path.exists())

    def test_budget_warns_at_twenty_percent(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.wait_for_signal("run-2", "step-2", "go", now=101)
        with mock.patch.object(durable_wait, "MAX_RECORDS", 10):
            budget = self.ledger.budget()
        self.assertEqual(budget.committed_records, 2)
        self.assertEqual(budget.record_utilization, 0.2)
        self.assertTrue(budget.warning)
        self.assertFalse(budget.continue_as_new_suggested)
        self.assertFalse(budget.at_limit)

    def test_budget_suggests_continue_as_new_at_eighty_percent(self) -> None:
        for index in range(4):
            self.ledger.wait_for_signal(
                f"run-{index}", f"step-{index}", "go", now=100 + index
            )
        with mock.patch.object(durable_wait, "MAX_RECORDS", 5):
            budget = self.ledger.budget()
        self.assertEqual(budget.committed_records, 4)
        self.assertEqual(budget.record_utilization, 0.8)
        self.assertTrue(budget.continue_as_new_suggested)
        self.assertFalse(budget.at_limit)

    def test_budget_reports_a_hard_limit_and_uncommitted_tail(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        with mock.patch.object(durable_wait, "MAX_RECORDS", 1):
            budget = self.ledger.budget()
        self.assertTrue(budget.at_limit)
        self.assertEqual(budget.records_remaining, 0)

        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitCommitUncertain("injected stale head"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110)
        budget = self.ledger.budget()
        self.assertEqual(budget.state, "uncommitted_tail")
        self.assertTrue(budget.needs_recovery)
        self.assertFalse(budget.continue_as_new_suggested)
        self.assertGreater(budget.uncommitted_bytes, 0)

    def test_recover_refuses_unheaded_history_unless_explicitly_reset(self) -> None:
        source = WaitLedger(Path(self.tmp.name) / "source")
        source.wait_for_signal("run-1", "step-1", "go", now=100)
        self.root.mkdir(mode=0o700)
        self.ledger.path.write_bytes(source.path.read_bytes())
        os.chmod(self.ledger.path, 0o600)

        with self.assertRaises(WaitUncommittedHistory):
            self.ledger.recover()
        self.assertTrue(self.ledger.path.exists())
        recovered = self.ledger.recover(allow_uncommitted_reset=True)
        self.assertEqual(recovered.action, "reset_uncommitted")
        self.assertGreater(recovered.discarded_bytes, 0)
        self.assertFalse(self.ledger.path.exists())
        self.assertEqual(self.ledger.list_active(), [])

    def test_recover_never_repairs_a_corrupt_or_mismatched_head(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        ledger_before = self.ledger.path.read_bytes()
        head_path = self.root / "waits.head"
        original = head_path.read_bytes()
        head_path.write_bytes(b'{"schema_version":"northstar.durable-wait-head.v1"}\n')
        os.chmod(head_path, 0o600)
        with self.assertRaisesRegex(WaitError, "unknown or missing fields"):
            self.ledger.recover()

        document = json.loads(original)
        document["ledger_digest"] = "sha256:" + "0" * 64
        head_path.write_bytes(json.dumps(document).encode("utf-8") + b"\n")
        os.chmod(head_path, 0o600)
        with self.assertRaisesRegex(WaitError, "committed prefix"):
            self.ledger.recover()
        self.assertEqual(self.ledger.path.read_bytes(), ledger_before)

        self.ledger.path.write_bytes(b"")
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "missing its committed history"):
            self.ledger.recover()

    def test_head_commit_failure_before_publish_rolls_back_and_allows_retry(self) -> None:
        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitError("injected pre-publish head failure"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertFalse(self.ledger.path.exists())
        self.assertEqual(self.ledger.list_active(), [])

        self.ledger.wait_for_signal("run-1", "step-1", "go", now=101)
        committed = self.ledger.path.read_bytes()
        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitError("injected pre-publish head failure"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110)
        self.assertEqual(self.ledger.path.read_bytes(), committed)
        self.assertEqual(
            self.ledger.poll("run-1", "step-1", now=111).status, "waiting"
        )
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "go", now=112).status,
            "signalled",
        )

    def test_directory_sync_failure_fails_closed(self) -> None:
        real_fsync = durable_wait.os.fsync

        def fail_directory_sync(descriptor):
            mode = os.fstat(descriptor).st_mode
            if stat.S_ISDIR(mode):
                raise OSError("injected directory sync failure")
            return real_fsync(descriptor)

        with mock.patch.object(durable_wait.os, "fsync", side_effect=fail_directory_sync):
            with self.assertRaisesRegex(WaitError, "directory could not be synced"):
                self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)

    def test_ledger_name_replacement_between_metadata_and_open_fails_closed(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        original_open = durable_wait.os.open
        replacement = Path(self.tmp.name) / "replacement.jsonl"
        replacement.write_text("", encoding="utf-8")
        os.chmod(replacement, 0o600)
        changed = {"value": False}

        def replace_before_open(path, flags, mode=0o777, *, dir_fd=None):
            if path == "waits.jsonl" and not changed["value"]:
                changed["value"] = True
                os.replace(replacement, self.ledger.path)
            return original_open(path, flags, mode, dir_fd=dir_fd)

        with mock.patch.object(durable_wait.os, "open", side_effect=replace_before_open), \
             mock.patch.object(
                 durable_wait.WaitLedger,
                 "_secure_storage_supported",
                 return_value=True,
             ):
            with self.assertRaisesRegex(WaitError, "changed while being opened"):
                self.ledger.list_active()

    def test_history_byte_budget_is_enforced_before_append(self) -> None:
        original_limit = durable_wait.MAX_LEDGER_BYTES
        self.addCleanup(setattr, durable_wait, "MAX_LEDGER_BYTES", original_limit)
        durable_wait.MAX_LEDGER_BYTES = 1
        with self.assertRaisesRegex(WaitError, "history budget"):
            self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.assertFalse(self.ledger.path.exists())
        self.assertGreater(MAX_LEDGER_BYTES, 1)

    def test_committed_head_binds_the_complete_ledger_history(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        first_line = self.ledger.path.read_bytes()
        self.ledger.signal("run-1", "step-1", "go", now=110)
        self.assertGreater(self.ledger.path.stat().st_size, len(first_line))

        # The first line is valid JSONL, but it is only a legal prefix of the
        # committed history.  The sealed head prevents a stale wait from being
        # mistaken for an unresolved one after a truncation fault.
        self.ledger.path.write_bytes(first_line)
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "committed head"):
            WaitLedger(self.root).poll("run-1", "step-1", now=120)

    def test_reconcile_reads_without_appending_a_timeout(self) -> None:
        self.ledger.sleep_until("run-1", "step-1", 150, now=100)
        before = self.ledger.path.read_bytes()
        decision = WaitLedger(self.root).reconcile("run-1", "step-1")
        self.assertEqual(decision.status, "waiting")
        self.assertEqual(self.ledger.path.read_bytes(), before)
        self.assertEqual(
            WaitLedger(self.root).poll("run-1", "step-1", now=150).status,
            "timed_out",
        )

    def test_reconcile_missing_wait_is_not_a_new_wait(self) -> None:
        with self.assertRaises(WaitNotFound):
            self.ledger.reconcile("run-1", "step-1")
        self.assertFalse(self.ledger.path.exists())

    def test_record_budget_is_checked_before_append(self) -> None:
        original_limit = durable_wait.MAX_RECORDS
        self.addCleanup(setattr, durable_wait, "MAX_RECORDS", original_limit)
        durable_wait.MAX_RECORDS = 1
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        before = self.ledger.path.read_bytes()
        with self.assertRaisesRegex(WaitError, "record history budget"):
            self.ledger.wait_for_signal("run-1", "step-2", "go", now=100)
        self.assertEqual(self.ledger.path.read_bytes(), before)

    def test_repeated_create_after_terminal_uses_the_original_creation_payload(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100, payload={"round": 1})
        signalled = self.ledger.signal(
            "run-1", "step-1", "go", now=110, payload={"round": 2}
        )
        self.assertEqual(signalled.payload, {"round": 2})
        repeated = self.ledger.wait_for_signal(
            "run-1", "step-1", "go", now=111, payload={"round": 1}
        )
        self.assertEqual(repeated.status, "signalled")
        with self.assertRaises(WaitConflict):
            self.ledger.wait_for_signal(
                "run-1", "step-1", "go", now=112, payload={"round": 3}
            )

    def test_empty_ledger_and_missing_head_fail_closed(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.path.write_bytes(b"")
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "unexpectedly empty"):
            WaitLedger(self.root).list_active()

        self.root.joinpath("waits.head").unlink()
        self.ledger.path.write_bytes(b'{"still":"not-a-record"}\n')
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "invalid"):
            WaitLedger(self.root).list_active()

    def test_new_directory_components_sync_their_parent_entries(self) -> None:
        nested = WaitLedger(Path(self.tmp.name) / "one" / "two" / "waits")
        real_fsync = durable_wait.os.fsync
        synced_directories: list[tuple[int, int]] = []

        def recording_fsync(descriptor):
            info = os.fstat(descriptor)
            if stat.S_ISDIR(info.st_mode):
                synced_directories.append((info.st_dev, info.st_ino))
            return real_fsync(descriptor)

        with mock.patch.object(durable_wait.os, "fsync", side_effect=recording_fsync):
            nested.wait_for_signal("run-1", "step-1", "go", now=100)
        expected = {
            (path.stat().st_dev, path.stat().st_ino)
            for path in (
                Path(self.tmp.name),
                Path(self.tmp.name) / "one",
                Path(self.tmp.name) / "one" / "two",
                nested.directory,
            )
        }
        self.assertTrue(expected.issubset(set(synced_directories)))

    def test_corrupt_or_truncated_ledger_fails_closed(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        with self.ledger.path.open("a", encoding="utf-8") as stream:
            stream.write("{not json\n")
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "not valid JSON"):
            self.ledger.poll("run-1", "step-1", now=101)

    def test_payload_digest_and_wait_identity_are_checked_on_load(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        document = json.loads(self.ledger.path.read_text(encoding="utf-8"))
        document["payload"] = {"tampered": True}
        self.ledger.path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "payload_digest"):
            self.ledger.poll("run-1", "step-1", now=101)

        document = json.loads(self.ledger.path.read_text(encoding="utf-8"))
        document["wait_id"] = _wait_id("run-1", "step-1", "signal", "other", None)
        document["payload"] = {}
        from durable_wait import WaitRecord

        # Rebuild the digest after restoring the payload so the identity check
        # is what fails, not the digest check.
        from durable_wait import _payload

        body, digest = _payload({})
        document["payload"] = body
        document["payload_digest"] = digest
        self.ledger.path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "wait_id does not match"):
            WaitRecord.from_dict(document)

    def test_multiple_active_waits_for_one_step_are_detected(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "a", now=100)
        first = self.ledger._load()[0]
        document = first.to_dict()
        document["wait_id"] = _wait_id("run-1", "step-1", "signal", "b", None)
        document["signal_name"] = "b"
        self.ledger.path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n"
            + self.ledger.path.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "committed head"):
            self.ledger.poll("run-1", "step-1", now=101)

    def test_schema_version_and_unknown_fields_are_rejected(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        document = json.loads(self.ledger.path.read_text(encoding="utf-8"))
        document["schema_version"] = "northstar.durable-wait.v0"
        self.ledger.path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(self.ledger.path, 0o600)
        with self.assertRaisesRegex(WaitError, "schema_version"):
            self.ledger.list_active()

    def test_a_terminal_record_cannot_transition_again(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=110)
        record = self.ledger._load()[-1]
        with self.assertRaisesRegex(WaitError, "invalid wait status transition"):
            self.ledger._transition(record, "signalled", 111, {}, reason="")
        self.assertEqual(SCHEMA_VERSION, "northstar.durable-wait.v1")

    def test_continue_as_new_closes_source_and_opens_an_empty_destination(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=110)
        destination = Path(self.tmp.name) / "next"
        continuation = self.ledger.continue_as_new(
            destination, now=120, reason="history budget"
        )

        self.assertEqual(continuation.destination, str(destination.absolute()))
        self.assertEqual(continuation.source_records, 2)
        self.assertGreater(continuation.source_bytes, 0)
        self.assertEqual(continuation.created_at, 120)
        self.assertEqual(continuation.reason, "history budget")

        marker = json.loads(
            (self.root / "waits.continued").read_text(encoding="utf-8")
        )
        manifest = json.loads(
            (destination / "continuation.json").read_text(encoding="utf-8")
        )
        self.assertEqual(marker["schema_version"], continuation.to_dict()["schema_version"])
        self.assertEqual(marker["destination"], continuation.destination)
        self.assertEqual(marker["source_head_digest"], continuation.source_head_digest)
        self.assertEqual(marker["manifest_digest"], continuation.manifest_digest)
        self.assertEqual(
            marker["manifest_digest"],
            "sha256:"
            + hashlib.sha256(
                durable_wait._canonical_json(
                    {key: value for key, value in manifest.items() if key != "manifest_digest"}
                )
            ).hexdigest(),
        )
        self.assertEqual(self.ledger.continued_to(), marker)

        with self.assertRaises(WaitLedgerContinued) as error:
            self.ledger.wait_for_signal("run-2", "step-2", "go", now=130)
        self.assertEqual(
            error.exception.destination, str(destination.absolute())
        )
        with self.assertRaises(WaitLedgerContinued):
            self.ledger.continue_as_new(Path(self.tmp.name) / "again", now=131)

        next_ledger = WaitLedger(destination)
        opened = next_ledger.wait_for_signal("run-3", "step-3", "go", now=140)
        self.assertEqual(opened.status, "waiting")
        self.assertIsNone(next_ledger.continued_to())

    def test_continue_as_new_refuses_active_waits_without_creating_a_destination(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "approval", now=100)
        destination = Path(self.tmp.name) / "next"
        with self.assertRaisesRegex(WaitError, "active"):
            self.ledger.continue_as_new(destination, now=110)
        self.assertFalse(destination.exists())
        self.assertFalse((self.root / "waits.continued").exists())
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "approval", now=120).status,
            "signalled",
        )

    def test_continue_as_new_refuses_uncommitted_history(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        with mock.patch.object(
            durable_wait.WaitLedger,
            "_commit_head_locked",
            side_effect=WaitCommitUncertain("injected stale head"),
        ):
            with self.assertRaises(WaitCommitUncertain):
                self.ledger.signal("run-1", "step-1", "go", now=110)
        with self.assertRaisesRegex(WaitError, "uncommitted wait history"):
            self.ledger.continue_as_new(Path(self.tmp.name) / "next", now=120)
        self.assertEqual(self.ledger.budget().state, "uncommitted_tail")

    def test_continue_as_new_requires_a_nonempty_committed_source(self) -> None:
        with self.assertRaisesRegex(WaitError, "empty"):
            self.ledger.continue_as_new(Path(self.tmp.name) / "next", now=100)
        self.assertFalse((Path(self.tmp.name) / "next").exists())

    def test_continue_as_new_rejects_the_source_or_its_descendant(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        with self.assertRaisesRegex(WaitError, "differ"):
            self.ledger.continue_as_new(self.root, now=110)
        with self.assertRaisesRegex(WaitError, "inside"):
            self.ledger.continue_as_new(self.root / "next", now=110)

    def test_continue_as_new_requires_an_empty_destination(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=101)
        destination = Path(self.tmp.name) / "next"
        destination.mkdir(mode=0o700)
        (destination / "occupied").write_text("not empty", encoding="utf-8")
        os.chmod(destination / "occupied", 0o600)
        with self.assertRaisesRegex(WaitError, "empty"):
            self.ledger.continue_as_new(destination, now=110)
        self.assertFalse((self.root / "waits.continued").exists())
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "go", now=120).status,
            "signalled",
        )

    def test_continue_as_new_marker_is_validated_and_closes_writes(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=101)
        self.ledger.continue_as_new(Path(self.tmp.name) / "next", now=110)
        marker_path = self.root / "waits.continued"
        original = marker_path.read_bytes()
        document = json.loads(original)
        document["destination"] = "relative"
        marker_path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(marker_path, 0o600)
        with self.assertRaisesRegex(WaitError, "absolute"):
            self.ledger.continued_to()
        with self.assertRaises(WaitLedgerContinued):
            self.ledger.wait_for_signal("run-2", "step-2", "go", now=120)
        self.assertEqual(self.ledger.health().state, "ok")

        marker_path.write_bytes(original)
        os.chmod(marker_path, 0o600)
        self.assertEqual(self.ledger.continued_to()["destination"], str(Path(self.tmp.name) / "next"))

        document = json.loads(original)
        document["source_head_digest"] = "sha256:" + "0" * 64
        marker_path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(marker_path, 0o600)
        with self.assertRaisesRegex(WaitError, "does not match the source head"):
            self.ledger.continued_to()

    def test_continue_as_new_marker_failure_leaves_the_source_writable(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=101)
        destination = Path(self.tmp.name) / "next"
        original_write = durable_wait.WaitLedger._write_private_file_locked

        def fail_marker(
            ledger: durable_wait.WaitLedger,
            directory_fd: int,
            name: str,
            payload: bytes,
            *,
            max_bytes: int,
            label: str,
        ) -> None:
            if name == "waits.continued":
                raise WaitError("injected marker failure")
            original_write(
                ledger,
                directory_fd,
                name,
                payload,
                max_bytes=max_bytes,
                label=label,
            )

        with mock.patch.object(
            durable_wait.WaitLedger,
            "_write_private_file_locked",
            new=fail_marker,
        ):
            with self.assertRaisesRegex(WaitError, "injected marker failure"):
                self.ledger.continue_as_new(destination, now=110)

        self.assertFalse((self.root / "waits.continued").exists())
        self.assertIsNone(self.ledger.continued_to())
        self.assertTrue((destination / "continuation.json").exists())
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "go", now=120).status,
            "signalled",
        )

    def test_continue_as_new_carry_manifest_failure_leaves_a_seeded_orphan(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        destination = Path(self.tmp.name) / "next"
        original_write = durable_wait.WaitLedger._write_private_file_locked

        def fail_manifest(
            ledger: durable_wait.WaitLedger,
            directory_fd: int,
            name: str,
            payload: bytes,
            *,
            max_bytes: int,
            label: str,
        ) -> None:
            if name == "continuation.json":
                raise WaitError("injected carry manifest failure")
            original_write(
                ledger,
                directory_fd,
                name,
                payload,
                max_bytes=max_bytes,
                label=label,
            )

        with mock.patch.object(
            durable_wait.WaitLedger,
            "_write_private_file_locked",
            new=fail_manifest,
        ):
            with self.assertRaisesRegex(WaitError, "injected carry manifest failure"):
                self.ledger.continue_as_new(
                    destination, now=110, carry_active=True
                )

        self.assertFalse((self.root / "waits.continued").exists())
        self.assertIsNone(self.ledger.continued_to())
        seeded = WaitLedger(destination)
        self.assertEqual(seeded.health().committed_records, 1)
        self.assertEqual(
            seeded.signal("run-1", "step-1", "go", now=120).status,
            "signalled",
        )
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "go", now=120).status,
            "signalled",
        )

    def test_continue_as_new_manifest_fsync_failure_is_an_orphan(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=101)
        destination = Path(self.tmp.name) / "next"
        real_fsync = durable_wait.os.fsync
        original_write = durable_wait.WaitLedger._write_private_file_locked
        state = {"name": None}

        def record_write(
            ledger: durable_wait.WaitLedger,
            directory_fd: int,
            name: str,
            payload: bytes,
            *,
            max_bytes: int,
            label: str,
        ) -> None:
            state["name"] = name
            original_write(
                ledger,
                directory_fd,
                name,
                payload,
                max_bytes=max_bytes,
                label=label,
            )

        def fsync(descriptor: int) -> None:
            result = real_fsync(descriptor)
            if state["name"] == "continuation.json" and stat.S_ISDIR(
                os.fstat(descriptor).st_mode
            ):
                state["name"] = None
                raise OSError("injected manifest directory fsync loss")
            return result

        with mock.patch.object(
            durable_wait.WaitLedger,
            "_write_private_file_locked",
            new=record_write,
        ):
            with mock.patch.object(durable_wait.os, "fsync", side_effect=fsync):
                with self.assertRaises(WaitCommitUncertain):
                    self.ledger.continue_as_new(destination, now=110)

        self.assertFalse((self.root / "waits.continued").exists())
        self.assertTrue((destination / "continuation.json").exists())
        self.assertIsNone(self.ledger.continued_to())
        self.assertEqual(
            self.ledger.signal("run-1", "step-1", "go", now=120).status,
            "signalled",
        )

    def test_continue_as_new_marker_fsync_failure_still_closes_the_source(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=101)
        destination = Path(self.tmp.name) / "next"
        real_fsync = durable_wait.os.fsync
        original_write = durable_wait.WaitLedger._write_private_file_locked
        state = {"name": None}

        def record_write(
            ledger: durable_wait.WaitLedger,
            directory_fd: int,
            name: str,
            payload: bytes,
            *,
            max_bytes: int,
            label: str,
        ) -> None:
            state["name"] = name
            original_write(
                ledger,
                directory_fd,
                name,
                payload,
                max_bytes=max_bytes,
                label=label,
            )

        def fsync(descriptor: int) -> None:
            result = real_fsync(descriptor)
            if state["name"] == "waits.continued" and stat.S_ISDIR(
                os.fstat(descriptor).st_mode
            ):
                state["name"] = None
                raise OSError("injected marker directory fsync loss")
            return result

        with mock.patch.object(
            durable_wait.WaitLedger,
            "_write_private_file_locked",
            new=record_write,
        ):
            with mock.patch.object(durable_wait.os, "fsync", side_effect=fsync):
                with self.assertRaises(WaitCommitUncertain):
                    self.ledger.continue_as_new(destination, now=110)

        self.assertTrue((self.root / "waits.continued").exists())
        self.assertEqual(
            self.ledger.continued_to()["destination"],
            str(destination.absolute()),
        )
        with self.assertRaises(WaitLedgerContinued):
            self.ledger.wait_for_signal("run-2", "step-2", "go", now=120)
        self.assertEqual(self.ledger.health().state, "ok")

    def test_continued_budget_no_longer_suggests_another_rollover(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=110)
        with mock.patch.object(durable_wait, "MAX_RECORDS", 2):
            before = self.ledger.budget()
            self.assertTrue(before.continue_as_new_suggested)
            self.assertIsNone(before.continued_to)
        self.ledger.continue_as_new(Path(self.tmp.name) / "next", now=120)
        with mock.patch.object(durable_wait, "MAX_RECORDS", 2):
            after = self.ledger.budget()
        self.assertEqual(after.continued_to, str(Path(self.tmp.name) / "next"))
        self.assertFalse(after.continue_as_new_suggested)
        self.assertTrue(after.at_limit)

    def test_continue_as_new_can_carry_waiting_and_signalled_waits(self) -> None:
        waiting = self.ledger.wait_for_signal(
            "run-1", "step-1", "approval", now=100, deadline_at=200
        )
        signalled = self.ledger.wait_for_signal(
            "run-2", "step-2", "approval", now=101, deadline_at=200
        )
        self.ledger.signal(
            "run-2",
            "step-2",
            "approval",
            now=102,
            payload={"approved": True, "by": "operator"},
        )
        expired = self.ledger.wait_for_signal(
            "run-3", "step-3", "approval", now=103, deadline_at=110
        )
        self.assertEqual(
            self.ledger.poll("run-3", "step-3", now=120).status, "timed_out"
        )

        destination = Path(self.tmp.name) / "next"
        continuation = self.ledger.continue_as_new(
            destination, now=130, reason="carry live waits", carry_active=True
        )
        expected_ids = tuple(sorted((waiting.wait_id, signalled.wait_id)))
        self.assertEqual(continuation.carried_wait_ids, expected_ids)
        self.assertIsNotNone(continuation.destination_head_digest)
        self.assertNotIn(expired.wait_id, continuation.carried_wait_ids)

        marker = self.ledger.continued_to()
        self.assertEqual(marker["carried_wait_ids"], list(expected_ids))
        self.assertEqual(
            marker["destination_head_digest"],
            continuation.destination_head_digest,
        )
        manifest = json.loads(
            (destination / "continuation.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["carried_wait_ids"], list(expected_ids))
        self.assertEqual(
            manifest["destination_head_digest"],
            continuation.destination_head_digest,
        )

        with self.assertRaises(WaitLedgerContinued) as error:
            self.ledger.signal("run-1", "step-1", "approval", now=131)
        self.assertEqual(
            error.exception.destination, str(destination.absolute())
        )
        next_ledger = WaitLedger(error.exception.destination)
        self.assertEqual(next_ledger.health().committed_records, 3)
        self.assertEqual(
            [record.wait_id for record in next_ledger.list_active()],
            [waiting.wait_id],
        )
        self.assertEqual(
            next_ledger.poll("run-1", "step-1", now=131).status, "waiting"
        )
        self.assertEqual(
            next_ledger.poll("run-2", "step-2", now=131).payload["by"],
            "operator",
        )
        self.assertEqual(
            next_ledger.signal("run-1", "step-1", "approval", now=132).status,
            "signalled",
        )
        self.assertEqual(
            next_ledger.wait_for_signal(
                "run-1", "step-1", "approval", now=133, deadline_at=200
            ).status,
            "signalled",
        )
        self.assertEqual(
            next_ledger.wait_for_signal(
                "run-2", "step-2", "approval", now=133, deadline_at=200
            ).status,
            "signalled",
        )

    def test_continue_as_new_rejects_carrying_too_many_waits(self) -> None:
        for index in range(durable_wait.MAX_CARRIED_WAITS + 1):
            self.ledger.wait_for_signal(
                f"run-{index}", f"step-{index}", "approval", now=100 + index
            )
        destination = Path(self.tmp.name) / "next"
        with self.assertRaisesRegex(WaitError, "cannot carry more than"):
            self.ledger.continue_as_new(
                destination, now=200, carry_active=True
            )
        self.assertFalse(destination.exists())
        self.assertFalse((self.root / "waits.continued").exists())

    def test_continue_as_new_rejects_a_non_boolean_carry_flag(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=110)
        with self.assertRaisesRegex(WaitError, "carry_active"):
            self.ledger.continue_as_new(
                Path(self.tmp.name) / "next", now=120, carry_active=1  # type: ignore[arg-type]
            )

    def test_continued_to_rejects_an_unknown_carried_wait(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        destination = Path(self.tmp.name) / "next"
        self.ledger.continue_as_new(
            destination, now=110, carry_active=True
        )
        marker_path = self.root / "waits.continued"
        document = json.loads(marker_path.read_text(encoding="utf-8"))
        document["carried_wait_ids"] = [
            _wait_id("other-run", "other-step", "signal", "go", None)
        ]
        marker_path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(marker_path, 0o600)
        with self.assertRaisesRegex(WaitError, "carried wait is missing or terminal"):
            self.ledger.continued_to()

    def test_continued_to_reads_a_legacy_v1_marker(self) -> None:
        self.ledger.wait_for_signal("run-1", "step-1", "go", now=100)
        self.ledger.signal("run-1", "step-1", "go", now=110)
        self.ledger.continue_as_new(Path(self.tmp.name) / "next", now=120)
        marker_path = self.root / "waits.continued"
        document = json.loads(marker_path.read_text(encoding="utf-8"))
        document["schema_version"] = "northstar.durable-wait-continuation.v1"
        del document["carried_wait_ids"]
        del document["destination_head_digest"]
        marker_path.write_text(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.chmod(marker_path, 0o600)
        marker = self.ledger.continued_to()
        self.assertEqual(marker["carried_wait_ids"], [])
        self.assertIsNone(marker["destination_head_digest"])
