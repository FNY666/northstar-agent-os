"""The receiver side of the MCP idempotency contract.

The ledger tests cover atomic reservation, replay, payload conflicts,
in-flight duplicates, outcome-unknown recovery, expiry, persistence, and
concurrent claims.  The wire tests drive the same semantics through a real
modern MCP stdio fixture, proving that the key selected by the client actually
reaches the server's dispatch path rather than being silently dropped.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from mcp_client import McpStdioClient, mcp_tool_name, mcp_tool_specs
from mcp_idempotency import (
    IDEMPOTENCY_CONFLICT,
    IDEMPOTENCY_IN_FLIGHT,
    IDEMPOTENCY_NEW,
    IDEMPOTENCY_OUTCOME_UNKNOWN,
    IDEMPOTENCY_REPLAY,
    IdempotencyError,
    IdempotencyLedger,
    canonical_arguments_digest,
    canonical_arguments_json,
)
from tool_effects import IDEMPOTENT
from tools import ToolContext

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mcp_idempotent_server.py"


class CanonicalizationTests(unittest.TestCase):
    def test_key_order_does_not_change_the_fingerprint(self):
        first = {"a": 1, "b": {"x": [1, 2], "y": True}}
        second = {"b": {"y": True, "x": [1, 2]}, "a": 1}
        self.assertEqual(
            canonical_arguments_json(first),
            '{"a":1,"b":{"x":[1,2],"y":true}}',
        )
        self.assertEqual(
            canonical_arguments_digest(first),
            canonical_arguments_digest(second),
        )
        self.assertEqual(len(canonical_arguments_digest(first)), 64)

    def test_values_are_not_coerced(self):
        digests = {
            canonical_arguments_digest({"amount": value})
            for value in (1, 1.0, "1", True)
        }
        self.assertEqual(len(digests), 4)

    def test_non_json_arguments_fail_closed(self):
        for arguments in (
            {"x": {1, 2}},
            {"x": float("nan")},
            {"x": float("inf")},
            {1: "not a string key"},
            {"x": object()},
        ):
            with self.subTest(arguments=arguments), self.assertRaises(IdempotencyError):
                canonical_arguments_json(arguments)

    def test_deeply_nested_arguments_fail_closed(self):
        value: dict[str, object] = {}
        cursor = value
        for _ in range(70):
            child: dict[str, object] = {}
            cursor["x"] = child
            cursor = child
        with self.assertRaises(IdempotencyError):
            canonical_arguments_json(value)

    def test_arguments_must_be_an_object(self):
        with self.assertRaises(IdempotencyError):
            canonical_arguments_json(["not", "an", "object"])  # type: ignore[arg-type]


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="nsar-idem-")
        self.path = Path(self._temporary.name) / "idempotency.sqlite3"
        self.ledger = IdempotencyLedger(self.path)

    def tearDown(self):
        self._temporary.cleanup()

    def reserve(self, *, key="tool:abc", arguments=None, tool="create_note", scope="tenant/user"):
        return self.ledger.reserve(
            scope=scope,
            tool=tool,
            key=key,
            arguments={"body": "hello"} if arguments is None else arguments,
        )

    def test_new_claim_must_complete_before_it_can_replay(self):
        claim = self.reserve()
        self.assertEqual(claim.decision, IDEMPOTENCY_NEW)
        self.assertTrue(claim.should_execute)

        duplicate = self.reserve()
        self.assertEqual(duplicate.decision, IDEMPOTENCY_IN_FLIGHT)
        self.assertFalse(duplicate.should_execute)

        result = {"note_id": "note-1", "body": "hello", "replayed": False}
        self.ledger.complete(claim, result)
        replay = self.reserve()
        self.assertEqual(replay.decision, IDEMPOTENCY_REPLAY)
        self.assertEqual(replay.result, result)
        self.assertFalse(replay.should_execute)

    def test_same_key_with_different_arguments_is_a_conflict(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"ok": True})
        conflict = self.reserve(arguments={"body": "different"})
        self.assertEqual(conflict.decision, IDEMPOTENCY_CONFLICT)
        self.assertIsNone(conflict.result)

    def test_scope_and_tool_are_part_of_the_key(self):
        first = self.reserve()
        self.ledger.complete(first, {"ok": 1})
        self.assertEqual(
            self.reserve(tool="other").decision,
            IDEMPOTENCY_NEW,
        )
        self.assertEqual(
            self.reserve(scope="other-tenant/user").decision,
            IDEMPOTENCY_NEW,
        )

    def test_complete_is_idempotent_for_the_same_result(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"ok": True})
        self.ledger.complete(claim, {"ok": True})
        replay = self.reserve()
        self.assertEqual(replay.result, {"ok": True})

    def test_complete_cannot_replace_a_result_or_accept_a_replay(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"ok": True})
        with self.assertRaises(IdempotencyError):
            self.ledger.complete(claim, {"ok": False})
        with self.assertRaises(IdempotencyError):
            self.ledger.complete(self.reserve(), {"ok": True})

    def test_abandon_allows_a_deterministic_pre_effect_retry(self):
        claim = self.reserve()
        self.assertTrue(self.ledger.abandon(claim))
        self.assertFalse(self.ledger.abandon(claim))
        self.assertEqual(self.reserve().decision, IDEMPOTENCY_NEW)

    def test_a_stale_claim_cannot_complete_a_new_reservation(self):
        first = self.reserve()
        self.assertTrue(self.ledger.abandon(first))
        second = self.reserve()
        self.assertEqual(second.decision, IDEMPOTENCY_NEW)
        with self.assertRaises(IdempotencyError):
            self.ledger.complete(first, {"worker": "old"})
        self.ledger.complete(second, {"worker": "new"})
        replay = self.reserve()
        self.assertEqual(replay.decision, IDEMPOTENCY_REPLAY)
        self.assertEqual(replay.result, {"worker": "new"})

    def test_abandon_refuses_a_completed_claim(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"ok": True})
        with self.assertRaises(IdempotencyError):
            self.ledger.abandon(claim)

    def test_outcome_unknown_blocks_replay_and_can_be_recovered_after_restart(self):
        claim = self.reserve()
        self.ledger.mark_outcome_unknown(claim)
        unknown = self.reserve()
        self.assertEqual(unknown.decision, IDEMPOTENCY_OUTCOME_UNKNOWN)
        self.assertFalse(unknown.should_execute)

        # A second worker sees in_flight and, after the first worker died, can
        # convert the orphaned claim into outcome_unknown.  It must not start
        # a fresh execution.
        second = self.reserve(key="tool:orphan")
        self.assertEqual(second.decision, IDEMPOTENCY_NEW)
        orphan = self.reserve(key="tool:orphan")
        self.assertEqual(orphan.decision, IDEMPOTENCY_IN_FLIGHT)
        self.ledger.mark_outcome_unknown(orphan)
        self.assertEqual(
            self.reserve(key="tool:orphan").decision,
            IDEMPOTENCY_OUTCOME_UNKNOWN,
        )

    def test_reconciled_outcome_can_become_a_replayable_result(self):
        claim = self.reserve()
        self.ledger.mark_outcome_unknown(claim)
        unknown = self.reserve()
        self.assertEqual(unknown.decision, IDEMPOTENCY_OUTCOME_UNKNOWN)
        self.ledger.resolve_outcome_unknown(unknown, {"note_id": "note-reconciled"})
        self.ledger.resolve_outcome_unknown(unknown, {"note_id": "note-reconciled"})
        replay = self.reserve()
        self.assertEqual(replay.decision, IDEMPOTENCY_REPLAY)
        self.assertEqual(replay.result, {"note_id": "note-reconciled"})
        with self.assertRaises(IdempotencyError):
            self.ledger.resolve_outcome_unknown(unknown, {"note_id": "different"})

    def test_expiry_is_a_bounded_replay_window(self):
        ledger = IdempotencyLedger(self.path, ttl_seconds=10)
        claim = ledger.reserve(
            scope="tenant/user",
            tool="create_note",
            key="tool:ttl",
            arguments={"body": "hello"},
            now=1_000,
        )
        ledger.complete(claim, {"ok": True}, now=1_000)
        self.assertEqual(
            ledger.reserve(
                scope="tenant/user",
                tool="create_note",
                key="tool:ttl",
                arguments={"body": "hello"},
                now=1_009,
            ).decision,
            IDEMPOTENCY_REPLAY,
        )
        self.assertEqual(
            ledger.reserve(
                scope="tenant/user",
                tool="create_note",
                key="tool:ttl",
                arguments={"body": "hello"},
                now=1_010,
            ).decision,
            IDEMPOTENCY_NEW,
        )

    def test_an_in_progress_claim_is_not_evicted_by_ttl(self):
        ledger = IdempotencyLedger(self.path, ttl_seconds=10)
        claim = ledger.reserve(
            scope="tenant/user",
            tool="create_note",
            key="tool:slow",
            arguments={"body": "slow"},
            now=1_000,
        )
        # The handler outlives the TTL.  A retry must see in_flight, not a new
        # execution that could duplicate the still-running effect.
        self.assertEqual(
            ledger.reserve(
                scope="tenant/user",
                tool="create_note",
                key="tool:slow",
                arguments={"body": "slow"},
                now=1_010,
            ).decision,
            IDEMPOTENCY_IN_FLIGHT,
        )
        ledger.complete(claim, {"ok": True}, now=1_010)
        self.assertEqual(
            ledger.reserve(
                scope="tenant/user",
                tool="create_note",
                key="tool:slow",
                arguments={"body": "slow"},
                now=1_010,
            ).decision,
            IDEMPOTENCY_REPLAY,
        )

    def test_purge_expired_removes_only_old_records(self):
        old = self.ledger.reserve(
            scope="tenant/user",
            tool="create_note",
            key="tool:old",
            arguments={"body": "old"},
            now=1_000,
        )
        self.ledger.complete(old, {"ok": "old"}, now=1_000)
        new = self.ledger.reserve(
            scope="tenant/user",
            tool="create_note",
            key="tool:new",
            arguments={"body": "new"},
            now=1_020,
        )
        self.assertEqual(self.ledger.purge_expired(now=1_020), 0)
        # The default 24h window: the first record expires at 87,400 and the
        # second at 87,420.  The completed one is removed at its boundary; the
        # in-progress one is retained until it is explicitly resolved.
        self.assertEqual(self.ledger.purge_expired(now=87_400), 1)
        self.assertEqual(self.ledger.purge_expired(now=87_420), 0)
        self.ledger.mark_outcome_unknown(new, now=1_020)
        self.assertEqual(self.ledger.purge_expired(now=87_420), 1)

    def test_ledger_state_survives_a_new_instance(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"note_id": "note-1"})
        reopened = IdempotencyLedger(self.path)
        replay = reopened.reserve(
            scope="tenant/user",
            tool="create_note",
            key="tool:abc",
            arguments={"body": "hello"},
        )
        self.assertEqual(replay.decision, IDEMPOTENCY_REPLAY)
        self.assertEqual(replay.result, {"note_id": "note-1"})

    def test_concurrent_claims_allow_exactly_one_execution(self):
        barrier = threading.Barrier(6)

        def claim(_: int):
            barrier.wait(timeout=5)
            return self.reserve(key="tool:concurrent")

        with ThreadPoolExecutor(max_workers=6) as pool:
            claims = list(pool.map(claim, range(6)))
        winners = [item for item in claims if item.decision == IDEMPOTENCY_NEW]
        self.assertEqual(len(winners), 1)
        self.assertTrue(
            all(
                item.decision in (IDEMPOTENCY_NEW, IDEMPOTENCY_IN_FLIGHT)
                for item in claims
            )
        )
        self.ledger.complete(winners[0], {"ok": True})
        replay = self.reserve(key="tool:concurrent")
        self.assertEqual(replay.decision, IDEMPOTENCY_REPLAY)
        self.assertEqual(replay.result, {"ok": True})

    def test_invalid_configuration_and_keys_fail_closed(self):
        with self.assertRaises(IdempotencyError):
            IdempotencyLedger(":memory:")
        with self.assertRaises(IdempotencyError):
            IdempotencyLedger(self.path, ttl_seconds=0)
        with self.assertRaises(IdempotencyError):
            IdempotencyLedger(self.path, max_result_bytes=0)
        with self.assertRaises(IdempotencyError):
            self.ledger.reserve(scope="", tool="t", key="k", arguments={})
        with self.assertRaises(IdempotencyError):
            self.ledger.reserve(scope="s", tool="", key="k", arguments={})
        with self.assertRaises(IdempotencyError):
            self.ledger.reserve(scope="s", tool="t", key="", arguments={})
        with self.assertRaises(IdempotencyError):
            self.ledger.reserve(scope="s", tool="t", key="bad\nkey", arguments={})
        with self.assertRaises(IdempotencyError):
            self.ledger.reserve(scope="s", tool="t", key="k", arguments={}, now=True)

    def test_result_must_be_json_and_respect_the_size_cap(self):
        small = IdempotencyLedger(self.path, max_result_bytes=20)
        claim = small.reserve(scope="s", tool="t", key="k", arguments={})
        with self.assertRaises(IdempotencyError):
            small.complete(claim, {"x": "a" * 50})
        with self.assertRaises(IdempotencyError):
            small.complete(claim, {"x": {1, 2}})

    def test_non_ascii_result_round_trips(self):
        claim = self.reserve()
        self.ledger.complete(claim, {"note": "你好，Northstar"})
        self.assertEqual(self.reserve().result, {"note": "你好，Northstar"})


class WireTests(unittest.TestCase):
    """The client's selected carrier must reach a real server's dispatch path."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="nsar-idem-wire-")
        self.db = Path(self._temporary.name) / "idempotency.sqlite3"
        self.effects = Path(self._temporary.name) / "effects.jsonl"
        self.wire = Path(self._temporary.name) / "wire.jsonl"
        self.client: McpStdioClient | None = None

    def tearDown(self):
        if self.client is not None:
            self.client.close()
        self._temporary.cleanup()

    def connect(self, *, carrier: str = "param") -> McpStdioClient:
        client = McpStdioClient(
            "idem",
            [sys.executable, str(FIXTURE)],
            timeout_ms=8_000,
            protocol="auto",
            network="allowed",
            idempotency_key_carrier=carrier,
            env={
                "MCP_IDEMPOTENCY_DB": str(self.db),
                "MCP_IDEMPOTENCY_EFFECT_FILE": str(self.effects),
                "MCP_IDEMPOTENCY_WIRE": str(self.wire),
            },
        )
        client.connect()
        self.client = client
        return client

    def spec(self, client: McpStdioClient):
        return next(
            item
            for item in mcp_tool_specs(client, trust_annotations=True)
            if item.name == mcp_tool_name("idem", "create_note")
        )

    def effect_lines(self) -> list[dict]:
        if not self.effects.exists():
            return []
        return [
            json.loads(line)
            for line in self.effects.read_text(encoding="utf-8").splitlines()
            if line
        ]

    def wire_calls(self) -> list[dict]:
        return [
            entry
            for entry in (
                json.loads(line)
                for line in self.wire.read_text(encoding="utf-8").splitlines()
                if line
            )
            if entry["method"] == "tools/call"
        ]

    def test_param_carrier_reaches_dispatch_and_replays_without_a_second_effect(self):
        client = self.connect(carrier="param")
        spec = self.spec(client)
        context = ToolContext(effect_semantics=IDEMPOTENT, idempotency_key="tool:wire-1")

        first = spec.handler({"body": "hello"}, context)
        self.assertFalse(first.is_error, first.text())
        first_payload = json.loads(first.text())
        self.assertFalse(first_payload["replayed"])

        second = spec.handler({"body": "hello"}, context)
        self.assertFalse(second.is_error, second.text())
        second_payload = json.loads(second.text())
        self.assertTrue(second_payload["replayed"])
        self.assertEqual(second_payload["note_id"], first_payload["note_id"])
        self.assertEqual(len(self.effect_lines()), 1)

        calls = self.wire_calls()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["params"]["idempotencyKey"], "tool:wire-1")
        self.assertEqual(calls[1]["params"]["idempotencyKey"], "tool:wire-1")
        self.assertNotIn(
            "io.northstar/idempotency-key",
            calls[0]["params"].get("_meta", {}),
        )

    def test_same_key_with_changed_arguments_is_rejected_before_dispatch(self):
        client = self.connect()
        spec = self.spec(client)
        context = ToolContext(effect_semantics=IDEMPOTENT, idempotency_key="tool:wire-2")

        first = spec.handler({"body": "hello"}, context)
        self.assertFalse(first.is_error, first.text())
        conflict = spec.handler({"body": "changed"}, context)
        self.assertTrue(conflict.is_error)
        self.assertIn("IDEMPOTENCY_PAYLOAD_MISMATCH", conflict.text())
        self.assertEqual(len(self.effect_lines()), 1)
        self.assertEqual(len(self.wire_calls()), 2)

    def test_meta_carrier_also_reaches_the_fixture(self):
        client = self.connect(carrier="meta")
        spec = self.spec(client)
        context = ToolContext(effect_semantics=IDEMPOTENT, idempotency_key="tool:wire-3")
        first = spec.handler({"body": "meta"}, context)
        self.assertFalse(first.is_error, first.text())
        second = spec.handler({"body": "meta"}, context)
        self.assertFalse(second.is_error, second.text())
        self.assertTrue(json.loads(second.text())["replayed"])
        calls = self.wire_calls()
        self.assertEqual(
            calls[0]["params"]["_meta"]["io.northstar/idempotency-key"],
            "tool:wire-3",
        )
        self.assertNotIn("idempotencyKey", calls[0]["params"])

    def test_fixture_refuses_a_call_without_any_key(self):
        client = self.connect()
        result = client.call_tool("create_note", {"body": "no key"})
        self.assertTrue(result.is_error)
        self.assertIn("idempotencyKey is required", result.text())
        self.assertEqual(self.effect_lines(), [])


if __name__ == "__main__":
    unittest.main()
