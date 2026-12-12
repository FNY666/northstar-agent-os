"""What a tool call does when it is repeated, and the key that makes it safe.

Durable resume re-issues an interrupted effect.  That is only correct when the
effect is repeatable.  The runtime therefore keeps three explicit semantics:

``read_only``
    The handler observes state.  Repeating it cannot mutate the workspace or an
    external system; the planner may retry it with an explicit operator flag.

``idempotent``
    The handler mutates state but promises that two calls with the same
    ``ToolContext.idempotency_key`` apply at most one effect.  The runtime
    passes a stable key derived from the run, the durable tool step and the
    post-hook input digest.  A retry after an ambiguous outcome still needs a
    signed resume approval; the key is what lets the receiver deduplicate.

``at_most_once``
    The handler may have an external side effect that cannot be deduplicated
    (send a message, transfer money, append a log line).  An ambiguous
    ``tool.started`` means the effect may already have happened, so the
    planner refuses a retry.  An operator must reconcile the external state
    and start a new run; the runtime will not guess.

The default is deliberately the safe one: a mutating tool is ``at_most_once``
unless it explicitly declares otherwise.  Declaring ``idempotent`` is a
contract with the handler, not a hint: the handler must consume
``ctx.idempotency_key``.  A tool that ignores the key and still declares
``idempotent`` re-introduces the duplicate-effect bug this module exists to
prevent.

The key formula is shared with ``northstar-durable-run``'s effect ledger
(``RuntimeJournal._effect_key``): ``tool:`` plus the SHA-256 of
``run_id + "\\n" + step_id + "\\n" + input_digest``.  The ledger uses the same
key for its own effect records, so a receiver can deduplicate the handler
attempt and the journal entry against one value.
"""
from __future__ import annotations

import hashlib
from typing import Any

READ_ONLY = "read_only"
IDEMPOTENT = "idempotent"
AT_MOST_ONCE = "at_most_once"
AUTO = "auto"

#: The closed vocabulary a ToolSpec may declare (``auto`` resolves at call time).
EFFECT_SEMANTICS = frozenset({READ_ONLY, IDEMPOTENT, AT_MOST_ONCE})
DECLARED_EFFECT_SEMANTICS = frozenset({AUTO, *EFFECT_SEMANTICS})

#: Semantics whose handlers promise a repeat is harmless.
RETRYABLE_SEMANTICS = frozenset({READ_ONLY, IDEMPOTENT})


class EffectSemanticsError(ValueError):
    """A tool declared an effect semantic the runtime does not understand."""


def normalize_effect_semantics(value: Any) -> str:
    """Validate a declared semantic; ``None`` means the fail-closed default."""
    if value is None:
        return AUTO
    if not isinstance(value, str) or value not in DECLARED_EFFECT_SEMANTICS:
        raise EffectSemanticsError(
            "side_effect_semantics must be one of "
            f"{', '.join(sorted(DECLARED_EFFECT_SEMANTICS))}; got {value!r}"
        )
    return value


def resolve_effect_semantics(spec: Any) -> str:
    """Resolve a tool's effective semantics, defaulting to ``at_most_once``.

    ``auto`` follows the same read-only rule the parallel scheduler uses: a
    non-mutating ``read`` tool is safe to repeat; everything else - including
    delegation and a non-mutating ``exec``/``edit``/``network`` tool whose
    declaration contradicts its kind - is at-most-once.  A missing spec is
    also at-most-once: an unknown tool must never be retried by default.
    """
    if spec is None:
        return AT_MOST_ONCE
    declared = normalize_effect_semantics(
        getattr(spec, "side_effect_semantics", AUTO)
    )
    if declared != AUTO:
        return declared
    if bool(getattr(spec, "is_delegation", False)):
        return AT_MOST_ONCE
    if bool(getattr(spec, "is_mutating", True)):
        return AT_MOST_ONCE
    kind = getattr(spec, "kind", None) or "other"
    return READ_ONLY if kind == "read" else AT_MOST_ONCE


def retry_is_allowed(spec: Any) -> bool:
    """True only when repeating the handler cannot duplicate an effect."""
    return resolve_effect_semantics(spec) in RETRYABLE_SEMANTICS


def effect_idempotency_key(
    *,
    run_id: str,
    step_id: str,
    input_digest: str,
) -> str:
    """The stable key a handler must use to deduplicate a repeated effect.

    The key binds the run, the durable step identity and the exact post-hook
    input.  Changing any of them produces a different key, so a rewritten
    argument cannot silently deduplicate against the old operation.  The
    ``tool:`` prefix matches the durable-run effect ledger's vocabulary.
    """
    if not isinstance(run_id, str):
        raise ValueError("run_id must be a string")
    if not isinstance(step_id, str) or not step_id:
        raise ValueError("step_id must be a non-empty string")
    if not isinstance(input_digest, str) or not input_digest:
        raise ValueError("input_digest must be a non-empty string")
    material = f"{run_id}\n{step_id}\n{input_digest}".encode("utf-8")
    return "tool:" + hashlib.sha256(material).hexdigest()


__all__ = [
    "AT_MOST_ONCE",
    "AUTO",
    "DECLARED_EFFECT_SEMANTICS",
    "EFFECT_SEMANTICS",
    "EffectSemanticsError",
    "IDEMPOTENT",
    "READ_ONLY",
    "RETRYABLE_SEMANTICS",
    "effect_idempotency_key",
    "normalize_effect_semantics",
    "resolve_effect_semantics",
    "retry_is_allowed",
]
