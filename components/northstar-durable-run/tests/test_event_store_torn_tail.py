"""A reader racing a writer must not mistake a torn tail for corruption.

The measurement, in short: an append writes one whole line terminated by
a newline, but the WRITE and the READ are not mutually exclusive -- the
writer's lock is on a sidecar file, so a reader never blocks on it.  A
reader can therefore catch a write in flight and see the file with a
half-written final line.

Before the fix, that half-written line was reported as corruption:

    ValueError: event history contains an invalid event at line 291

That is a false alarm about a history that is perfectly fine once the
writer finishes.  Measured over five trials of a reader racing a writer:
**8 failures in 13,502 reads**.  The error message also claimed the
history was corrupt at a line that was, in fact, the last one -- the
line still being written.

The worse consequence is the writer's own: a write interrupted mid-way
(an interrupted process, not just a reader racing) leaves a fragment
with no terminating newline, and the NEXT append was written ON TOP of
it.  The two MERGED into a line that is neither event, and the history
was wedged permanently -- every later read failed closed, with no repair
path:

    append -> RAISED ValueError : event history contains an invalid event at line 2

These tests are the teeth for the fix.  They assert the DIRECTION of the
outcome: a torn TAIL is skipped on read and repaired on the next append,
while corruption anywhere else still fails closed.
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


def canonical_line(event_contract):
    """The exact bytes one append writes for this event."""
    return json.dumps(
        event_contract.to_dict(),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class TornTailReadTests(unittest.TestCase):
    """The reader must skip a torn TAIL, not call it corruption."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def _write_fragment(self, sequence, fraction=0.5):
        """Write a HALF of the next event's line, with no newline.

        This is what a write interrupted mid-way leaves behind, and what
        a reader catches when it reads a file the writer is appending to.
        """
        line = canonical_line(event(sequence))
        fragment = line[: int(len(line) * fraction)]
        with self.path.open("ab") as stream:
            stream.write(fragment)
        return fragment

    def test_a_reader_skips_a_torn_tail_instead_of_calling_it_corruption(self):
        """The core tooth: the read must SUCCEED, not raise.

        Before the fix this raised "event history contains an invalid
        event at line 2" -- a false corruption report about a history
        that was fine once the writer finished.
        """
        self.store.append_event(event(1))
        self._write_fragment(2)
        history = self.store.read_history("run-001")
        self.assertEqual([e.sequence for e in history], [1])
        # And the derived state is the state of the WHOLE events, not a
        # refusal.
        self.assertEqual(self.store.derive_state("run-001")["sequence"], 1)

    def test_a_reader_never_blocks_on_the_writer(self):
        """The read is lock-free: it must not wait for the writer.

        If the reader took the writer's lock, a long write would stall
        every read.  The writer's lock is on the sidecar, so the reader
        is never blocked -- and that is exactly why it can see a torn
        tail.
        """
        self.store.append_event(event(1))
        self._write_fragment(2)
        started = time.monotonic()
        for _ in range(50):
            self.store.read_history("run-001")
        self.assertLess(time.monotonic() - started, 5.0)

    def test_corruption_before_the_last_line_still_fails_closed(self):
        """Only the TAIL may be torn.  Real corruption must still fail.

        A torn tail is tolerated because it is the last line and the
        write is in flight.  A corrupt line anywhere else is corruption,
        and the store must still refuse it -- otherwise the tolerance
        would let real damage through.
        """
        self.store.append_event(event(1))
        raw = self.path.read_bytes()
        self.path.write_bytes(b"not-json\n" + raw)
        with self.assertRaises(ValueError):
            self.store.read_history("run-001")

    def test_corruption_before_an_unterminated_tail_still_fails_closed(self):
        """Corruption plus a torn tail: the corruption still wins.

        The tolerance is for the TAIL, not for the file.  A history that
        is unterminated (a writer was interrupted) AND carries a corrupt
        line earlier is still corrupt -- the torn tail must not become a
        blanket excuse for the rest of the history.
        """
        self.store.append_event(event(1))
        self._write_fragment(2)
        # The raw bytes are captured AFTER the fragment is written, so
        # the file really is unterminated when the corruption is added.
        raw = self.path.read_bytes()
        self.assertFalse(raw.endswith(b"\n"), "the fixture must be unterminated")
        with self.path.open("wb") as stream:
            stream.write(b"not-json\n" + raw)
        with self.assertRaises(ValueError):
            self.store.read_history("run-001")

    def test_a_blank_line_still_fails_closed(self):
        """A blank line is not a torn tail: it is corruption."""
        self.store.append_event(event(1))
        with self.path.open("ab") as stream:
            stream.write(b"\n")
        with self.assertRaises(ValueError):
            self.store.read_history("run-001")

    def test_a_whole_event_that_lost_its_newline_is_KEPT_by_the_repair(self):
        """The opposite repair: a whole event must not be dropped.

        The tail has two possible shapes and they need OPPOSITE repairs.
        A fragment is dropped; a whole event that merely lost its
        terminator is KEPT, with its newline restored.  Dropping it
        would lose an event that was successfully written.

        Before the fix the whole event was appended ON TOP OF (merged
        with) the next event, and the file ended with one corrupt line.
        """
        self.store.append_event(event(1))
        with self.path.open("ab") as stream:
            stream.write(canonical_line(event(2)))  # whole line, no newline
        self.store.append_event(event(3))
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            json.loads(line)
        self.assertEqual(
            [e.sequence for e in self.store.read_history("run-001")], [1, 2, 3]
        )

    def test_a_whole_event_that_lost_its_newline_is_not_a_torn_tail(self):
        """A complete event without its newline is still a whole event.

        The reader must not discard an event that is entirely present
        but unterminated -- it is the writer's newline that was lost, not
        the event.  It is reported as the event it is, and the next
        append closes the line.
        """
        self.store.append_event(event(1))
        line = canonical_line(event(2))
        with self.path.open("ab") as stream:
            stream.write(line)  # whole line, no newline
        history = self.store.read_history("run-001")
        self.assertEqual([e.sequence for e in history], [1, 2])


class TornTailRepairTests(unittest.TestCase):
    """The next append must REPAIR a torn tail, not merge with it."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def _write_fragment(self, sequence, fraction=0.5):
        line = canonical_line(event(sequence))
        fragment = line[: int(len(line) * fraction)]
        with self.path.open("ab") as stream:
            stream.write(fragment)
        return fragment

    def test_the_next_append_repairs_a_torn_tail_instead_of_merging(self):
        """The core repair tooth: the append must land CLEAN.

        Before the fix the append was written ON TOP of the fragment and
        the two MERGED into a line that is neither event, wedging the
        history permanently.
        """
        self.store.append_event(event(1))
        self._write_fragment(2)
        persisted = self.store.append_event(event(2))
        self.assertEqual(persisted.sequence, 2)
        # Every line on disk is a whole event, and there are exactly two.
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            json.loads(line)
        self.assertEqual(
            [e.sequence for e in self.store.read_history("run-001")], [1, 2]
        )

    def test_the_repair_keeps_the_whole_events(self):
        """The repair drops the FRAGMENT, never a whole event."""
        self.store.append_event(event(1))
        self.store.append_event(event(2))
        self._write_fragment(3)
        self.store.append_event(event(3))
        history = self.store.read_history("run-001")
        self.assertEqual([e.sequence for e in history], [1, 2, 3])
        self.assertEqual(
            [e.event_id for e in history],
            ["event-000001", "event-000002", "event-000003"],
        )

    def test_append_next_also_repairs_a_torn_tail(self):
        """The derived-sequence path repairs too, not just append_event."""
        self.store.append_event(event(1))
        self._write_fragment(2)
        persisted = self.store.append_next(event(2))
        self.assertEqual(persisted.sequence, 2)
        self.assertEqual(
            [e.sequence for e in self.store.read_history("run-001")], [1, 2]
        )

    def test_next_sequence_survives_a_torn_tail(self):
        """The next sequence must count the WHOLE events, not the fragment."""
        self.store.append_event(event(1))
        self._write_fragment(2)
        self.assertEqual(self.store.next_sequence("run-001"), 2)

    def test_the_fragment_is_truncated_and_the_file_is_terminated(self):
        """The repair must leave the file ending in a newline.

        Otherwise the NEXT append would again land on an unterminated
        file, and the tear would repeat.  The file must also hold exactly
        the two whole events -- the fragment must not survive as a line
        of its own, and must not have been merged into either event.
        """
        self.store.append_event(event(1))
        self._write_fragment(2)
        self.store.append_event(event(2))
        raw = self.path.read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        expected = canonical_line(event(1)) + b"\n" + canonical_line(event(2)) + b"\n"
        self.assertEqual(raw, expected)


class ReaderWriterRaceTests(unittest.TestCase):
    """The race itself: a reader and a writer on one history."""

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "events.jsonl"
        self.store = EventStore(self.path)

    def test_a_reader_racing_a_writer_never_reports_corruption(self):
        """The measured defect: 8 failures in 13,502 reads.

        A reader that catches a write in flight must see the whole events
        so far, not a corruption report.  The race is run for a bounded
        time and every read must succeed.
        """
        self.store.append_event(event(1))
        stop = threading.Event()
        errors = []
        reads = [0]

        def reader():
            while not stop.is_set():
                try:
                    self.store.read_history("run-001")
                    reads[0] += 1
                except ValueError as error:
                    errors.append(str(error))
                time.sleep(0)

        def writer():
            sequence = 2
            while not stop.is_set():
                self.store.append_event(event(sequence))
                sequence += 1

        reader_thread = threading.Thread(target=reader)
        writer_thread = threading.Thread(target=writer)
        reader_thread.start()
        writer_thread.start()
        time.sleep(3.0)
        stop.set()
        reader_thread.join(timeout=30)
        writer_thread.join(timeout=30)
        self.assertEqual(errors, [], "the reader reported a corrupt history")
        self.assertGreater(reads[0], 0, "the reader never read the history")
        # The history the writer left behind is itself sound.
        history = self.store.read_history("run-001")
        self.assertEqual(
            [e.sequence for e in history], list(range(1, len(history) + 1))
        )


if __name__ == "__main__":
    unittest.main()
