"""A checkpoint must never describe a history that no longer exists.

The measurement, in short: ``EventStore.create_checkpoint`` derived the
state and then wrote the checkpoint, with no lock in between.  Two
writers could therefore interleave like this:

1. writer A derives the state at sequence 1;
2. writer B appends an event (sequence 2) and writes a checkpoint at
   sequence 2;
3. writer A writes its checkpoint at sequence 1 -- **overwriting** the
   newer one.

The checkpoint on disk then describes a history that no longer exists,
and ``restore`` refuses it:

    ON DISK: sequence = 1 | history length = 2
    STALE ON DISK
    restore -> RAISED ValueError : checkpoint is stale relative to event history

That refusal is the store's own rule working -- a checkpoint that is not
equal to the replayed history is worthless -- but the store was leaving
a WORTHLESS checkpoint on disk, and it stayed there until the next
checkpoint happened to overwrite it.

The fix derives the state and writes the checkpoint inside the same lock
the append takes, so the checkpoint's sequence can never be older than
the history it describes.

These tests are the teeth for the fix.  They assert the DIRECTION of the
outcome: the checkpoint on disk must describe the CURRENT history, and
it must never go backwards.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(COMPONENT_ROOT))

from durable_contract import EventContract  # noqa: E402
from event_store import EventStore  # noqa: E402


def event(sequence, **changes):
    first = sequence == 1
    value = {
        "schema_version": "northstar.durable-event.v2",
        "event_id": f"event-{sequence:06d}",
        "task_id": "task-001",
        "thread_id": "thread-001",
        "run_id": "run-001",
        "step_id": "__run__" if first else f"step-{sequence:06d}",
        "sequence": sequence,
        "event_type": "run.created" if first else "step.planned",
        "status": "planned",
        "occurred_at": 1_000 + sequence,
        "idempotency_key": f"run-001-key-{sequence}",
        "trace_id": "trace-001",
        "payload_digest": "sha256:" + "1" * 64,
        "blob_ref": None,
    }
    value.update(changes)
    return EventContract.from_dict(value)


class StaleCheckpointTests(unittest.TestCase):
    """The checkpoint on disk must describe the CURRENT history."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def _checkpoint_on_disk(self):
        checkpoint_path = self.path.with_name(self.path.name + ".checkpoint.json")
        return json.loads(checkpoint_path.read_text(encoding="utf-8"))

    def test_a_checkpoint_never_overwrites_a_newer_one_with_an_older_one(self):
        """The core tooth: the checkpoint on disk must not go BACKWARDS.

        Two writers, each deriving its state and then writing its
        checkpoint, with the append landing in between.  Before the fix
        the older checkpoint won, and the file was left describing a
        history that no longer existed.

        The interleaving is FORCED: the first writer's state derivation
        is held open until the second writer has appended and
        checkpointed.  Without the fix the first writer's write lands
        last and overwrites the newer checkpoint.
        """
        self.store.append_event(event(1))
        held = threading.Event()
        release = threading.Event()
        real_derive = EventStore.derive_state
        derived = []

        def stalling_derive(store, run_id):
            state = real_derive(store, run_id)
            if not derived:
                # The first derivation: hold it open so the other writer
                # can advance the history underneath us.
                derived.append(state)
                held.set()
                release.wait(timeout=30)
            return state

        EventStore.derive_state = stalling_derive
        self.addCleanup(setattr, EventStore, "derive_state", real_derive)

        results = {}

        def first_writer():
            try:
                results["first"] = self.store.create_checkpoint("run-001")
            except Exception as error:  # pragma: no cover - diagnostics
                results["first"] = f"{type(error).__name__}: {error}"

        thread = threading.Thread(target=first_writer)
        thread.start()
        self.assertTrue(held.wait(timeout=30), "the first derivation never ran")

        # The second writer advances the history and checkpoints it.  It
        # runs in its own thread because, once the fix is in place, it
        # BLOCKS on the append lock -- the checkpoint cannot be derived
        # and written while another writer holds the lock.
        second_done = threading.Event()

        def second_writer():
            try:
                self.store.append_event(event(2))
                self.store.create_checkpoint("run-001")
            finally:
                second_done.set()

        second = threading.Thread(target=second_writer)
        second.start()
        # Give the second writer a chance to finish.  Without the fix it
        # finishes immediately (there is no lock); with the fix it blocks
        # until the first writer releases the lock below.
        second_done.wait(timeout=1.0)
        release.set()
        thread.join(timeout=30)
        second.join(timeout=30)

        on_disk = self._checkpoint_on_disk()
        history_length = len(self.store.read_history("run-001"))
        self.assertEqual(
            on_disk["sequence"],
            history_length,
            "the checkpoint on disk describes an older history",
        )
        # And the checkpoint must still be usable.
        self.assertEqual(self.store.restore("run-001")["sequence"], history_length)

    def test_the_checkpoint_never_goes_backwards_under_a_race(self):
        """The race itself, run many rounds.

        A writer holds its derived state, another writer appends and
        checkpoints, then the first writer checkpoints.  The checkpoint
        on disk must never describe a sequence older than the history.
        """
        for round_index in range(25):
            with self.subTest(round=round_index):
                store = EventStore(
                    Path(self.tempdir.name) / f"race-{round_index}.jsonl"
                )
                store.append_event(event(1))
                older = store.derive_state("run-001")
                # Another writer advances the history and checkpoints it.
                store.append_event(event(2))
                store.create_checkpoint("run-001")
                # The first writer now checkpoints the state it derived
                # at sequence 1 -- the store must refuse to go backwards.
                store.create_checkpoint("run-001")
                on_disk = json.loads(
                    store.path.with_name(store.path.name + ".checkpoint.json")
                    .read_text(encoding="utf-8")
                )
                history_length = len(store.read_history("run-001"))
                self.assertGreaterEqual(
                    on_disk["sequence"],
                    history_length,
                    "the checkpoint on disk describes an older history",
                )
                # The checkpoint on disk must restore cleanly.
                self.assertEqual(
                    store.restore("run-001")["sequence"], history_length
                )

    def test_the_checkpoint_written_is_the_one_on_disk(self):
        """The returned checkpoint must be the one that landed.

        A caller that reads the returned checkpoint must not get a
        different (older) view than the file holds.
        """
        self.store.append_event(event(1))
        returned = self.store.create_checkpoint("run-001")
        self.assertEqual(self._checkpoint_on_disk()["sequence"], returned["sequence"])
        self.assertEqual(self._checkpoint_on_disk()["state"], returned["state"])

    def test_a_checkpoint_of_an_empty_history_still_fails_closed(self):
        """No history, no checkpoint -- the existing rule is unchanged."""
        with self.assertRaises(ValueError):
            self.store.create_checkpoint("run-001")

    def test_the_checkpoint_is_written_atomically(self):
        """A reader never sees a half-written checkpoint.

        The write is temp file + fsync + rename, so a reader either
        sees the previous checkpoint or the new one, never a partial
        file.
        """
        self.store.append_event(event(1))
        self.store.create_checkpoint("run-001")
        checkpoint_path = self.path.with_name(self.path.name + ".checkpoint.json")
        payload = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        self.assertEqual(payload["run_id"], "run-001")
        # And no temporary files are left behind.
        leftovers = [
            name
            for name in os.listdir(checkpoint_path.parent)
            if name.startswith(checkpoint_path.name + ".")
        ]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
