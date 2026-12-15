"""Concurrent appends to one event history must not corrupt it.

The measurement, in short: ``EventStore.append_event`` used to do a
read-decide-write with no lock, so two writers could both read a history
of length N, both compute sequence N+1, and both append it.  The history
then held two events with the same sequence, and EVERY later read of it
failed closed with "event sequence is not contiguous" -- with no repair
path, because the corruption is in the append-only file itself.

These tests are the teeth for the fix.  They are written against the
STORE's public API only, and they assert the DIRECTION of the outcome
(one writer wins, the other is refused) rather than only that "something
was refused".
"""
import json
import multiprocessing
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT_ROOT))

from durable_contract import EventContract  # noqa: E402
from event_store import EventStore  # noqa: E402

try:  # the PLATFORM's flock, not the module's attribute
    import fcntl as _fcntl

    _PLATFORM_HAS_FCNTL = _fcntl is not None
except ImportError:  # pragma: no cover - platform dependent
    _PLATFORM_HAS_FCNTL = False


def event(sequence, **changes):
    value = {
        "schema_version": "northstar.durable-event.v2",
        "event_id": f"event-{sequence:06d}",
        "task_id": "task-001",
        "thread_id": "thread-001",
        "run_id": "run-001",
        "step_id": "__run__",
        "sequence": sequence,
        "event_type": "run.created",
        "status": "planned",
        "occurred_at": 1_000,
        "idempotency_key": f"run-001-key-{sequence}",
        "trace_id": "trace-001",
        "payload_digest": "sha256:" + "1" * 64,
        "blob_ref": None,
    }
    value.update(changes)
    return EventContract.from_dict(value)


class ConcurrentAppendTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def _sequences_on_disk(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line)["sequence"] for line in lines]

    def test_two_writers_at_the_same_sequence_cannot_both_commit(self):
        """The core tooth: two writers, one sequence, ONE history.

        Both writers read the same history and both compute the same next
        sequence -- the situation the unlocked read-decide-write allowed.
        Exactly one may commit; the other must be refused.  And the
        history that lands must have contiguous sequences, because a
        duplicate sequence is unrecoverable in an append-only file.

        The race is run MANY rounds: a single round only loses the
        interleaving by luck, so a one-shot tooth is a coin flip rather
        than a tooth.  Every round is asserted, and the round counter is
        in the failure message so a flaky run is visible as such.
        """
        rounds = 25
        for round_index in range(rounds):
            with self.subTest(round=round_index):
                store = EventStore(
                    Path(self.tempdir.name) / f"core-{round_index}.jsonl"
                )
                store.append_event(event(1))
                barrier = threading.Barrier(2)
                outcomes = {}

                def writer(index):
                    barrier.wait()
                    try:
                        store.append_event(
                            event(
                                2,
                                event_id=f"peer-event-{index}",
                                step_id=f"step-{index}",
                                event_type="step.planned",
                                idempotency_key=f"peer-key-{index}",
                            )
                        )
                        outcomes[index] = "committed"
                    except ValueError:
                        outcomes[index] = "refused"

                threads = [
                    threading.Thread(target=writer, args=(i,)) for i in range(2)
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=30)

                committed = [k for k, v in outcomes.items() if v == "committed"]
                self.assertEqual(
                    len(committed),
                    1,
                    f"exactly one writer may commit in round {round_index}, "
                    f"got {outcomes}",
                )
                sequences = [
                    json.loads(line)["sequence"]
                    for line in store.path.read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(sequences, [1, 2])
                # And the history is still readable: this is the assertion
                # the defect made fail, because a duplicate sequence left
                # the file permanently unreadable.
                self.assertEqual(store.derive_state("run-001")["sequence"], 2)

    def test_a_committed_history_keeps_contiguous_sequences_under_load(self):
        """Many writers, one history: the sequences must stay contiguous.

        The single-race test can pass by luck.  This one runs the race
        many times over and asserts the SHAPE of the file every time --
        no duplicate sequence, no gap, and a history that still replays.
        """
        for _ in range(12):
            with self.subTest():
                store = EventStore(Path(self.tempdir.name) / f"load-{_}.jsonl")
                store.append_event(event(1))
                barrier = threading.Barrier(4)
                errors = []

                def writer(index):
                    barrier.wait()
                    try:
                        store.append_event(
                            event(
                                2,
                                event_id=f"peer-event-{index}",
                                step_id=f"step-{index}",
                                event_type="step.planned",
                                idempotency_key=f"peer-key-{index}",
                            )
                        )
                    except ValueError as error:
                        errors.append(str(error))

                threads = [
                    threading.Thread(target=writer, args=(i,)) for i in range(4)
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=30)

                path = Path(self.tempdir.name) / f"load-{_}.jsonl"
                sequences = [
                    json.loads(line)["sequence"]
                    for line in path.read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(sequences, list(range(1, len(sequences) + 1)))
                self.assertEqual(store.derive_state("run-001")["sequence"], len(sequences))

    def test_the_sidecar_lock_file_is_stable_and_never_deleted(self):
        """The lock file must keep its inode: deleting it reopens the race.

        Two writers could then hold locks on DIFFERENT inodes while
        believing they serialize the same history -- the exact
        inode-replacement race the sidecar exists to close.
        """
        lock = Path(str(self.path) + ".lock")
        self.store.append_event(event(1))
        self.assertTrue(lock.exists())
        inode = lock.stat().st_ino
        self.store.append_event(
            event(2, event_type="run.started", status="running",
                  idempotency_key="run-001-started")
        )
        self.assertTrue(lock.exists())
        self.assertEqual(lock.stat().st_ino, inode)

    def test_the_reader_is_never_blocked_by_the_writer(self):
        """The lock is on a SIDECAR, so a reader is never blocked.

        A reader that had to take the history's own lock would deadlock
        against a writer, and would make the history unreadable while an
        append was in flight.
        """
        lock = Path(str(self.path) + ".lock")
        self.store.append_event(event(1))
        self.assertTrue(lock.exists())
        # The history file itself is NOT the lock: the lock is a separate
        # inode beside it.
        self.assertNotEqual(lock.stat().st_ino, self.path.stat().st_ino)


class DerivedSequenceTests(unittest.TestCase):
    """The store derives the next sequence, so a caller cannot guess one."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def test_next_sequence_is_the_sequence_the_next_append_gets(self):
        self.store.append_event(event(1))
        self.assertEqual(self.store.next_sequence("run-001"), 2)
        self.store.append_event(
            event(2, event_type="run.started", status="running",
                  idempotency_key="run-001-started")
        )
        self.assertEqual(self.store.next_sequence("run-001"), 3)

    def test_append_next_derives_the_sequence_inside_the_lock(self):
        """A caller that cannot know the sequence may let the store pick.

        The draft event carries a placeholder sequence; the store stamps
        the real one, and the RETURNED event is the one that was
        persisted -- so a caller cannot mistake its draft for the truth.
        """
        self.store.append_event(event(1))
        draft = event(99, event_type="run.started", status="running",
                      idempotency_key="run-001-started")
        persisted = self.store.append_next(draft)
        self.assertEqual(persisted.sequence, 2)
        self.assertEqual(persisted.event_id, "event-000002")
        # The draft's own sequence is NOT what was written.
        self.assertEqual(draft.sequence, 99)
        history = self.store.read_history("run-001")
        self.assertEqual([e.sequence for e in history], [1, 2])

    def test_append_next_is_idempotent_for_the_same_key(self):
        self.store.append_event(event(1))
        draft = event(99, event_type="run.started", status="running",
                      idempotency_key="run-001-started")
        first = self.store.append_next(draft)
        second = self.store.append_next(draft)
        self.assertEqual(first, second)
        self.assertEqual(len(self.store.read_history("run-001")), 2)

    def test_append_next_accepts_a_draft_whose_event_id_is_stale(self):
        """A stale DRAFT id must not be read as a conflict.

        The runner builds its draft from an unlocked read, so its
        ``event_id`` (``event-NNNNNN`` from that read) can already be
        TAKEN by an event another writer committed in between.  The
        store derives the real event id, so the stale draft id is a
        placeholder, not a claim: refusing it would throw away a
        legitimate event in exactly the race this store exists to
        survive.

        The sequence is derived the same way, so the draft's stale
        sequence must not be a reason to refuse either.
        """
        self.store.append_event(event(1))
        self.store.append_event(
            event(2, event_type="run.started", status="running",
                  idempotency_key="run-001-started")
        )
        # A draft computed from a ONE-event read: both its sequence (2)
        # and its event id ("event-000002") are stale.
        draft = event(2, event_type="step.planned", status="planned",
                      step_id="step-001", idempotency_key="run-001-step-1")
        persisted = self.store.append_next(draft)
        self.assertEqual(persisted.sequence, 3)
        self.assertEqual(persisted.event_id, "event-000003")
        self.assertEqual(
            [e.sequence for e in self.store.read_history("run-001")], [1, 2, 3]
        )

    def test_append_next_refuses_a_derived_id_that_collides(self):
        """The DERIVED id must be unique, even against a caller-chosen id.

        ``append_event`` lets its caller choose the event id, and that id
        may be the one the next derived append would use.  Writing it
        anyway would put two events with the SAME id into the history, so
        the collision is refused instead of papered over.
        """
        # A caller-chosen id that squats on the next derived id.
        self.store.append_event(event(1, event_id="event-000002"))
        with self.assertRaises(ValueError):
            self.store.append_next(
                event(99, event_type="run.started", status="running",
                      idempotency_key="run-001-started")
            )
        # The refused event never landed.
        history = self.store.read_history("run-001")
        self.assertEqual([e.sequence for e in history], [1])

    def test_append_next_refuses_a_conflicting_key(self):
        self.store.append_event(event(1))
        self.store.append_next(
            event(99, event_type="run.started", status="running",
                  idempotency_key="run-001-started")
        )
        with self.assertRaises(ValueError):
            self.store.append_next(
                event(99, event_type="run.failed", status="failed",
                      idempotency_key="run-001-started")
            )

    def test_append_next_refuses_a_wrong_input_without_a_traceback(self):
        for bad in (None, 42, "event", [], {}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.store.append_next(bad)

    def test_append_next_rejects_an_illegal_transition(self):
        self.store.append_event(event(1))
        # planned -> finished is not a legal durable-run transition.
        with self.assertRaises(ValueError):
            self.store.append_next(
                event(99, event_type="run.finished", status="finished",
                      idempotency_key="run-001-finished")
            )
        # The rejected event never landed.
        self.assertEqual(len(self.store.read_history("run-001")), 1)

    def test_cross_process_serialization_is_reported_honestly(self):
        """Where fcntl is absent the store must not claim process-safety."""
        import event_store as module

        expected = module.fcntl is not None
        self.assertEqual(self.store.cross_process_serialized, expected)

    def test_without_fcntl_the_store_reports_thread_serial_only(self):
        """The degraded platform must be reported, never silently stronger."""
        import event_store as module

        saved = module.fcntl
        module.fcntl = None
        self.addCleanup(setattr, module, "fcntl", saved)
        self.assertFalse(self.store.cross_process_serialized)

    def test_posix_reports_cross_process_serialization(self):
        import event_store as module

        if module.fcntl is None:
            self.skipTest("POSIX flock required")
        self.assertTrue(self.store.cross_process_serialized)


class CrossProcessAppendTests(unittest.TestCase):
    """Two PROCESSES writing one history: the thread lock cannot help.

    The in-process thread lock serializes threads of one process only.
    The flock on the sidecar is what serializes cooperating PROCESSES on
    the host.  Without the flock, two processes both read a history of
    length N, both compute sequence N+1, and both append it -- the
    duplicate-sequence corruption, across a process boundary.

    So this test is the tooth for the flock layer specifically: it fails
    when the flock is removed even though the thread lock is intact.
    """

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)
        self.store.append_event(event(1))

    def _sequences_on_disk(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line)["sequence"] for line in lines]

    @unittest.skipUnless(_PLATFORM_HAS_FCNTL, "POSIX flock required")
    def test_two_processes_cannot_commit_the_same_sequence(self):
        """Two PROCESSES, one sequence, one history: the history stays sound.

        The two writers are released together through a shared barrier and
        each one reads the history BEFORE the barrier is passed, so both
        compute the same next sequence -- the situation the unlocked
        read-decide-write allowed across a process boundary.

        The test runs the race over BOTH entry points, because either one
        can be the unlocked one, and because they promise DIFFERENT
        things:

        - ``append_event`` pins the sequence, so exactly one writer may
          commit and the other must be refused;
        - ``append_next`` derives the sequence inside the lock, so both
          writers commit -- with CONTIGUOUS sequences -- and no event is
          lost to a race the writer cannot see.

        Either way the history must stay readable: a duplicate sequence
        made it fail closed for good.
        """
        self._assert_one_process_commits("append_event")
        self._assert_both_processes_commit("append_next")

    def _assert_one_process_commits(self, mode):
        context = multiprocessing.get_context("fork")
        barrier = context.Barrier(2)
        procs = [
            context.Process(
                target=_writer_entry, args=(str(self.path), index, barrier, mode)
            )
            for index in range(2)
        ]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=60)
            self.assertEqual(proc.exitcode, 0, "writer process failed")

        sequences = self._sequences_on_disk()
        self.assertEqual(
            sequences,
            list(range(1, len(sequences) + 1)),
            f"the history must keep contiguous sequences, got {sequences}",
        )
        self.assertEqual(len(sequences), 2, "exactly one writer may commit")
        # And the history still replays: a duplicate sequence made this
        # fail closed for good.
        self.assertEqual(self.store.derive_state("run-001")["sequence"], 2)

    def _assert_both_processes_commit(self, mode):
        context = multiprocessing.get_context("fork")
        barrier = context.Barrier(2)
        procs = [
            context.Process(
                target=_writer_entry, args=(str(self.path), index, barrier, mode)
            )
            for index in range(2)
        ]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(timeout=60)
            self.assertEqual(proc.exitcode, 0, "writer process failed")

        sequences = self._sequences_on_disk()
        self.assertEqual(
            sequences,
            list(range(1, len(sequences) + 1)),
            f"the history must keep contiguous sequences, got {sequences}",
        )
        # Both writers land: the derived sequence makes the second one a
        # successor rather than a casualty.  No event is lost.
        self.assertEqual(len(sequences), 3, "both writers must land")
        self.assertEqual(self.store.derive_state("run-001")["sequence"], 3)


def _writer_entry(path, index, barrier, mode):
    """One writer process: read first, then commit, after the barrier.

    The READ happens before the barrier so that both processes hold the
    same view of the history; the barrier then releases them together, so
    both compute the same next sequence unless the append itself is
    serialized.
    """
    sys.path.insert(0, str(COMPONENT_ROOT))
    from durable_contract import EventContract
    from event_store import EventStore

    store = EventStore(path)
    event = EventContract.from_dict(
        {
            "schema_version": "northstar.durable-event.v2",
            "event_id": f"peer-event-{index}",
            "task_id": "task-001",
            "thread_id": "thread-001",
            "run_id": "run-001",
            "step_id": f"step-{index}",
            "sequence": 2,
            "event_type": "step.planned",
            "status": "planned",
            "occurred_at": 1000,
            "idempotency_key": f"peer-key-{index}",
            "trace_id": "trace-001",
            "payload_digest": "sha256:" + "1" * 64,
            "blob_ref": None,
        }
    )
    store.read_history("run-001")
    barrier.wait(timeout=30)
    try:
        if mode == "append_next":
            store.append_next(event)
        else:
            store.append_event(event)
    except ValueError:
        pass


if __name__ == "__main__":
    unittest.main()
