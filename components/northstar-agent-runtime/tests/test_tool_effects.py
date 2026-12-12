"""Effect-semantics and idempotency-key tests (v1c effect slice)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tool_effects import (
    AT_MOST_ONCE,
    IDEMPOTENT,
    READ_ONLY,
    EffectSemanticsError,
    effect_idempotency_key,
    normalize_effect_semantics,
    resolve_effect_semantics,
    retry_is_allowed,
)
from tools import ToolRegistry, ToolSpec

from tests.support import load_durable


def _spec(
    name: str = "T",
    *,
    kind: str = "read",
    mutating: bool | None = None,
    semantics: str = "auto",
    delegation: bool = False,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        description=name,
        input_schema={"type": "object", "properties": {}},
        handler=lambda _payload, _context: None,
        kind=kind,
        is_mutating=mutating,
        is_delegation=delegation,
        side_effect_semantics=semantics,
    )


class EffectSemanticsTests(unittest.TestCase):
    def test_read_only_is_the_default_for_a_read_tool(self) -> None:
        spec = _spec(kind="read", mutating=False)
        self.assertEqual(spec.side_effect_semantics, "auto")
        self.assertEqual(spec.effect_semantics, READ_ONLY)
        self.assertEqual(resolve_effect_semantics(spec), READ_ONLY)
        self.assertTrue(retry_is_allowed(spec))

    def test_mutating_tool_defaults_to_at_most_once(self) -> None:
        spec = _spec(kind="edit", mutating=True)
        self.assertEqual(spec.effect_semantics, AT_MOST_ONCE)
        self.assertFalse(retry_is_allowed(spec))

    def test_kind_that_is_not_read_defaults_to_at_most_once(self) -> None:
        # A non-mutating declaration does not make an exec/network tool
        # repeatable: only the narrow ``read`` kind does.
        for kind in ("edit", "exec", "network", "other"):
            with self.subTest(kind=kind):
                spec = _spec(kind=kind, mutating=False)
                self.assertEqual(spec.effect_semantics, AT_MOST_ONCE)

    def test_delegation_defaults_to_at_most_once(self) -> None:
        spec = _spec(kind="read", mutating=False, delegation=True)
        self.assertEqual(spec.effect_semantics, AT_MOST_ONCE)

    def test_explicit_idempotent_is_honoured(self) -> None:
        spec = _spec(kind="edit", mutating=True, semantics=IDEMPOTENT)
        self.assertEqual(spec.effect_semantics, IDEMPOTENT)
        self.assertTrue(retry_is_allowed(spec))

    def test_missing_spec_is_at_most_once(self) -> None:
        self.assertEqual(resolve_effect_semantics(None), AT_MOST_ONCE)

    def test_unknown_declaration_is_refused(self) -> None:
        with self.assertRaises(EffectSemanticsError):
            normalize_effect_semantics("sometimes")
        with self.assertRaises(EffectSemanticsError):
            _spec(kind="edit", mutating=True, semantics="sometimes")

    def test_spec_dictionary_reports_declared_and_effective_semantics(self) -> None:
        spec = _spec(kind="edit", mutating=True, semantics=IDEMPOTENT)
        data = spec.as_dict()
        self.assertEqual(data["side_effect_semantics"], IDEMPOTENT)
        self.assertEqual(data["effect_semantics"], IDEMPOTENT)

    def test_registry_decorator_accepts_semantics(self) -> None:
        registry = ToolRegistry()

        @registry.tool(
            "send", kind="other", is_mutating=True, side_effect_semantics=IDEMPOTENT
        )
        def send(_payload, _context):
            return None

        self.assertEqual(registry.require("send").effect_semantics, IDEMPOTENT)


class IdempotencyKeyTests(unittest.TestCase):
    def test_key_is_stable_for_the_same_run_step_and_input(self) -> None:
        first = effect_idempotency_key(
            run_id="run-1", step_id="tool:1:0:c1", input_digest="sha256:abc"
        )
        second = effect_idempotency_key(
            run_id="run-1", step_id="tool:1:0:c1", input_digest="sha256:abc"
        )
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("tool:"))
        self.assertEqual(len(first), len("tool:") + 64)

    def test_key_changes_with_run_step_or_input(self) -> None:
        base = effect_idempotency_key(
            run_id="run-1", step_id="tool:1:0:c1", input_digest="sha256:abc"
        )
        for kwargs in (
            {"run_id": "run-2", "step_id": "tool:1:0:c1", "input_digest": "sha256:abc"},
            {"run_id": "run-1", "step_id": "tool:1:1:c1", "input_digest": "sha256:abc"},
            {"run_id": "run-1", "step_id": "tool:1:0:c1", "input_digest": "sha256:def"},
        ):
            with self.subTest(kwargs=kwargs):
                self.assertNotEqual(base, effect_idempotency_key(**kwargs))

    def test_key_rejects_empty_identity(self) -> None:
        with self.assertRaises(ValueError):
            effect_idempotency_key(
                run_id="run-1", step_id="", input_digest="sha256:abc"
            )
        with self.assertRaises(ValueError):
            effect_idempotency_key(
                run_id="run-1", step_id="tool:1:0:c1", input_digest=""
            )

    def test_key_matches_the_durable_journal_effect_key(self) -> None:
        RuntimeJournal = load_durable("runtime_journal").RuntimeJournal
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as workspace:
            journal = RuntimeJournal.for_runtime(
                Path(root),
                run_id="run-key",
                session_id="sess-key",
                workspace=Path(workspace),
                lease_ttl_seconds=30,
            )
            journal.start_run(metadata={"agent": "main"})
            journal.run_started(payload={"agent": "main"})
            step = type(
                "Step",
                (),
                {
                    "step_id": "tool:1:0:c1",
                    "call_id": "c1",
                    "tool": "Echo",
                    "turn": 1,
                    "ordinal": 0,
                },
            )()
            durable_key = journal._effect_key(step, "sha256:abc")
            journal.close()
        self.assertEqual(
            durable_key,
            effect_idempotency_key(
                run_id="run-key", step_id="tool:1:0:c1", input_digest="sha256:abc"
            ),
        )


if __name__ == "__main__":
    unittest.main()
