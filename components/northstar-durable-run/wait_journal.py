"""Bridge a durable wait ledger to the runtime's turn journal.

The journal and the wait ledger are separate state machines.  This module
makes the ordering explicit instead of copying a ``WaitDecision`` into an
event and calling that a binding:

1. derive a :class:`WaitRef` without writing;
2. append ``step.waiting`` with that reference;
3. create the ledger wait with the same identity;
4. on resume, read the reference back, reconcile it read-only, and compare.

A journal marker without a matching ledger record fails closed.  A ledger
record without a journal marker is still a valid wait for a caller that owns
the ledger directly, but it is not a runtime-journal binding.  Neither case
grants execution: the caller must still pass the ordinary ActionGateway
authorization checks after a signal.

This is a local, single-host bridge.  It does not add a dispatcher, a lease
protocol, cross-host fencing, or exactly-once delivery.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from durable_wait import (
    WaitCommitUncertain,
    WaitDecision,
    WaitError,
    WaitLedger,
    WaitNotFound,
    WaitRef,
)
from runtime_journal import RuntimeJournal, RuntimeJournalError


class WaitJournalError(RuntimeError):
    """A wait and its runtime-journal marker could not be bound safely."""


@dataclass(frozen=True)
class WaitJournalBinding:
    """The journal head and wait reference written by :meth:`begin_wait`."""

    wait_ref: dict[str, Any]
    journal_sequence: int
    journal_head_digest: str
    status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "wait_ref": dict(self.wait_ref),
            "journal_sequence": self.journal_sequence,
            "journal_head_digest": self.journal_head_digest,
            "status": self.status,
        }


class WaitJournalBridge:
    """Bind one local ``WaitLedger`` to one ``RuntimeJournal`` run."""

    def __init__(self, ledger: WaitLedger, journal: RuntimeJournal):
        if not isinstance(ledger, WaitLedger):
            raise WaitJournalError("ledger must be a WaitLedger")
        if not isinstance(journal, RuntimeJournal):
            raise WaitJournalError("journal must be a RuntimeJournal")
        self.ledger = ledger
        self.journal = journal

    def _binding(self) -> tuple[int, str]:
        binding = self.journal.binding()
        if binding is None:
            raise WaitJournalError("journal has no head to bind")
        return int(binding["sequence"]), str(binding["head_digest"])

    def _create_wait(
        self,
        ref: WaitRef,
        *,
        now: int,
        payload: Mapping[str, Any] | None,
    ) -> WaitDecision:
        try:
            decision = self.ledger.create_wait(
                ref.run_id,
                ref.step_id,
                kind=ref.kind,
                signal_name=ref.signal_name,
                deadline_at=ref.deadline_at,
                now=now,
                payload=payload,
                generation=ref.generation,
            )
        except WaitCommitUncertain:
            # The append may have committed without publishing its head.  The
            # journal marker already exists, so recovery must be explicit and
            # the retry must use the same identity, never a new generation.
            try:
                self.ledger.recover()
            except WaitError as error:
                raise WaitJournalError(
                    "wait commit is uncertain and ledger recovery failed"
                ) from error
            try:
                decision = self.ledger.create_wait(
                    ref.run_id,
                    ref.step_id,
                    kind=ref.kind,
                    signal_name=ref.signal_name,
                    deadline_at=ref.deadline_at,
                    now=now,
                    payload=payload,
                    generation=ref.generation,
                )
            except WaitError as error:
                raise WaitJournalError(
                    "wait commit is uncertain and the idempotent retry failed"
                ) from error
        except WaitError as error:
            raise WaitJournalError(
                "journal marker was written but wait creation failed"
            ) from error
        if not ref.matches(decision):
            raise WaitJournalError("created wait does not match its journal reference")
        return decision

    def begin_wait(
        self,
        run_id: str,
        step_id: str,
        *,
        turn: int,
        attempt: int,
        now: int,
        kind: str = "signal",
        signal_name: str | None = None,
        deadline_at: int | None = None,
        generation: int = 0,
        payload: Mapping[str, Any] | None = None,
    ) -> WaitJournalBinding:
        """Write the journal marker first, then create the matching wait.

        If the journal append fails, the ledger is untouched.  If the ledger
        create fails after the marker was written, the marker remains as
        evidence and a later resume must fail closed rather than redispatch
        the action.  The one exception is a provably uncertain append: it is
        recovered and retried with the same identity exactly once.
        """
        if run_id != self.journal.run.run_id:
            raise WaitJournalError("wait run does not match the journal run")
        try:
            ref = self.ledger.preview_wait(
                run_id,
                step_id,
                kind=kind,
                turn=turn,
                attempt=attempt,
                signal_name=signal_name,
                deadline_at=deadline_at,
                generation=generation,
                now=now,
            )
        except WaitError as error:
            raise WaitJournalError("wait reference is invalid") from error
        try:
            self.journal.turn_waiting(
                turn=turn,
                attempt=attempt,
                payload={
                    "outcome": "waiting",
                    "reason": "durable_wait",
                    "attempt": attempt,
                    "next_attempt": attempt + 1,
                    "wait_kind": ref.kind,
                    "wait_signal_name": ref.signal_name,
                    "wait_generation": ref.generation,
                },
                wait_ref=ref.to_dict(),
            )
        except RuntimeJournalError as error:
            raise WaitJournalError(
                "journal marker could not be written; no wait was created"
            ) from error
        decision = self._create_wait(ref, now=now, payload=payload)
        sequence, head_digest = self._binding()
        return WaitJournalBinding(
            wait_ref=ref.to_dict(),
            journal_sequence=sequence,
            journal_head_digest=head_digest,
            status=decision.status,
        )

    def begin_approval(
        self,
        run_id: str,
        step_id: str,
        *,
        turn: int,
        attempt: int,
        now: int,
        deadline_at: int | None = None,
        generation: int = 0,
        payload: Mapping[str, Any] | None = None,
    ) -> WaitJournalBinding:
        """Convenience wrapper for the fixed ``approval`` signal name."""
        return self.begin_wait(
            run_id,
            step_id,
            turn=turn,
            attempt=attempt,
            now=now,
            kind="signal",
            signal_name="approval",
            deadline_at=deadline_at,
            generation=generation,
            payload=payload,
        )

    def resume_wait(
        self,
        run_id: str,
        step_id: str,
        *,
        turn: int,
        attempt: int,
    ) -> WaitDecision:
        """Read the marker, reconcile the ledger, and compare identities.

        This method never appends to either store.  A missing marker, missing
        wait, or any identity/deadline mismatch raises :class:`WaitJournalError`.
        A returned ``waiting`` decision releases the worker; a returned
        ``signalled`` decision still has to pass ActionGateway authorization.
        """
        if run_id != self.journal.run.run_id:
            raise WaitJournalError("wait run does not match the journal run")
        try:
            raw_ref = self.journal.wait_ref(turn=turn, attempt=attempt)
        except RuntimeJournalError as error:
            raise WaitJournalError("journal wait reference is invalid") from error
        if raw_ref is None:
            raise WaitJournalError("journal has no wait reference for this attempt")
        try:
            ref = WaitRef.from_dict(
                raw_ref,
                expected_run_id=run_id,
                expected_turn=turn,
                expected_attempt=attempt,
            )
        except WaitError as error:
            raise WaitJournalError("journal wait reference is invalid") from error
        if ref.step_id != step_id:
            raise WaitJournalError("journal wait reference names a different step")
        try:
            decision = self.ledger.reconcile(
                run_id, step_id, generation=ref.generation
            )
        except WaitNotFound as error:
            raise WaitJournalError(
                "journal marker exists but the wait ledger has no matching wait"
            ) from error
        except WaitError as error:
            raise WaitJournalError("wait ledger reconciliation failed") from error
        if not ref.matches(decision):
            raise WaitJournalError("wait ledger record does not match its journal reference")
        return decision

    def record_checkpoint(
        self,
        ref: WaitRef | Mapping[str, Any],
        *,
        checkpoint_id: str,
        record_index: int,
        transcript_digest: str,
        sequence_before: int | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Bind a checkpoint to a wait that still reconciles to the same identity."""
        if isinstance(ref, WaitRef):
            parsed = ref
        elif isinstance(ref, Mapping):
            try:
                parsed = WaitRef.from_dict(
                    dict(ref), expected_run_id=self.journal.run.run_id
                )
            except WaitError as error:
                raise WaitJournalError("checkpoint wait reference is invalid") from error
        else:
            raise WaitJournalError("checkpoint wait reference must be a WaitRef or mapping")
        try:
            decision = self.ledger.reconcile(
                parsed.run_id, parsed.step_id, generation=parsed.generation
            )
        except WaitNotFound as error:
            raise WaitJournalError(
                "checkpoint cannot bind a wait that is absent from the ledger"
            ) from error
        except WaitError as error:
            raise WaitJournalError("checkpoint wait reconciliation failed") from error
        if not parsed.matches(decision):
            raise WaitJournalError("checkpoint wait does not match the ledger")
        self.journal.checkpoint_created(
            checkpoint_id=checkpoint_id,
            record_index=record_index,
            transcript_digest=transcript_digest,
            sequence_before=sequence_before,
            payload=payload or {},
            wait_ref=parsed.to_dict(),
        )
        binding = self.journal.binding()
        if binding is None:
            raise WaitJournalError("journal has no head after checkpoint")
        return {
            "wait_ref": parsed.to_dict(),
            "journal_sequence": int(binding["sequence"]),
            "journal_head_digest": str(binding["head_digest"]),
        }


__all__ = [
    "WaitJournalBinding",
    "WaitJournalBridge",
    "WaitJournalError",
]
