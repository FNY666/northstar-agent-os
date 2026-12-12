"""Checkpoint <-> journal durable binding round-trip and resume checks."""
from __future__ import annotations

import unittest

from checkpoints import (
    CheckpointError,
    DurableBinding,
    build,
    from_record,
    prepare_resume,
)


def binding(sequence: int = 4, digest: str = "a" * 64) -> dict:
    return {
        "schema": "northstar.runtime-journal-binding.v1",
        "run_id": "run-1",
        "sequence": sequence,
        "head_digest": "sha256:" + digest,
        "last_turn": 2,
        "completed_tools": [],
        "ambiguous_tools": [],
        "lease_epoch": 3,
        "resume_epoch": 0,
    }


def checkpoint_payload(*, durable=None, transcript=None):
    payload = build(
        session_id="sess-1",
        record_index=1,
        transcript=transcript if transcript is not None else ["hello"],
        turns=2,
        tool_calls=0,
        cost_usd=0.1,
        usage=None,
        model="m",
        provider="p",
        permission_mode="default",
        run_id="run-1",
        durable_binding=durable,
    )
    return payload


class CheckpointDurableBindingTests(unittest.TestCase):
    def test_round_trip(self) -> None:
        payload = checkpoint_payload(durable=binding())
        record = {"type": "checkpoint", "index": 1, **payload}
        parsed = from_record(record)
        assert parsed is not None
        self.assertIsInstance(parsed.durable, DurableBinding)
        self.assertEqual(parsed.durable.as_dict(), binding())
        self.assertEqual(parsed.as_dict()["durable"], binding())

    def test_old_checkpoint_without_durable_is_still_readable(self) -> None:
        payload = checkpoint_payload()
        record = {"type": "checkpoint", "index": 1, **payload}
        parsed = from_record(record)
        assert parsed is not None
        self.assertIsNone(parsed.durable)
        self.assertNotIn("durable", parsed.as_dict())

    def test_malformed_durable_binding_is_rejected(self) -> None:
        payload = checkpoint_payload(durable=binding())
        payload["durable"]["head_digest"] = "not-a-digest"
        with self.assertRaises(CheckpointError):
            from_record({"type": "checkpoint", "index": 1, **payload})

    def test_prepare_resume_accepts_a_later_journal_head(self) -> None:
        parsed = from_record(
            {"type": "checkpoint", "index": 1, **checkpoint_payload(durable=binding(4))}
        )
        assert parsed is not None
        prepare_resume(
            parsed,
            ["hello"],
            expected_durable_binding=binding(6, "b" * 64),
        )

    def test_prepare_resume_rejects_a_checkpoint_ahead_of_journal(self) -> None:
        parsed = from_record(
            {"type": "checkpoint", "index": 1, **checkpoint_payload(durable=binding(7))}
        )
        assert parsed is not None
        with self.assertRaises(CheckpointError):
            prepare_resume(
                parsed,
                ["hello"],
                expected_durable_binding=binding(6),
            )

    def test_prepare_resume_rejects_same_sequence_with_other_digest(self) -> None:
        parsed = from_record(
            {"type": "checkpoint", "index": 1, **checkpoint_payload(durable=binding(6))}
        )
        assert parsed is not None
        with self.assertRaises(CheckpointError):
            prepare_resume(
                parsed,
                ["hello"],
                expected_durable_binding=binding(6, "b" * 64),
            )

    def test_prepare_resume_rejects_unbound_checkpoint_in_durable_mode(self) -> None:
        parsed = from_record(
            {"type": "checkpoint", "index": 1, **checkpoint_payload()}
        )
        assert parsed is not None
        with self.assertRaises(CheckpointError):
            prepare_resume(
                parsed,
                ["hello"],
                expected_durable_binding=binding(),
            )


if __name__ == "__main__":
    unittest.main()
