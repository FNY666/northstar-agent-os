"""Read-only deterministic full and snapshot-tail replay.

This Phase B module deliberately delegates byte-level event-chain validation to
``DeterministicKernel._read`` and performs no append, effect, sandbox launch,
or snapshot write. A snapshot is accepted only after its exact event anchor and
state digest have been verified against the authoritative event log.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from tools.deterministic_kernel import (
    DeterministicKernel,
    EventIntegrityError,
    KernelError,
    KernelState,
    _safe_text,
    _digest,
)
from tools.kernel_snapshot import (
    KernelSnapshot,
    SnapshotStale,
    SnapshotError,
    canonical_state_bytes,
    snapshot_from_dict,
    state_digest,
)


@dataclass(frozen=True)
class ReplayResult:
    state: KernelState
    last_sequence: int
    last_event_digest: str
    state_digest: str
    recovery_required_steps: tuple[str, ...]


class ReplayEngine:
    """Verify and fold an event log without performing any external effect."""

    def __init__(self, event_path: str):
        self.kernel = DeterministicKernel(event_path)

    @staticmethod
    def _event_text(value: Any, field: str) -> str:
        try:
            return _safe_text(value, field)
        except KernelError as exc:
            raise EventIntegrityError(f"invalid event field: {field}") from exc

    def _fold(
        self,
        events: list[dict[str, Any]],
        run_id: str,
        *,
        initial: KernelState | None = None,
        first_tail_sequence: int = 1,
    ) -> ReplayResult:
        if not events or events[0]["run_id"] != run_id:
            raise KernelError("run has no matching event history")
        if initial is None:
            status = "running"
            sequence = 0
            steps: dict[str, str] = {}
            results: dict[str, Any] = {}
            plan_digests: dict[str, str] = {}
        else:
            if initial.run_id != run_id:
                raise SnapshotStale("snapshot run_id does not match replay request")
            status = initial.status
            sequence = initial.sequence
            steps = dict(initial.steps)
            results = dict(initial.completed_results)
            plan_digests = dict(initial.plan_digests)

        tail = [event for event in events if event["sequence"] >= first_tail_sequence]
        for event in tail:
            event_sequence = event["sequence"]
            if event_sequence != sequence + 1:
                raise EventIntegrityError("replay sequence does not continue from state")
            kind = event["kind"]
            payload = event["payload"]
            if not isinstance(payload, Mapping):
                raise EventIntegrityError("event payload must be an object")
            if kind == "run.created":
                if initial is not None or event_sequence != 1 or steps:
                    raise EventIntegrityError("invalid run.created placement")
            elif kind == "step.planned":
                step_id = self._event_text(payload.get("step_id"), "step_id")
                self._event_text(payload.get("action_key"), "action_key")
                plan_digest = self._event_text(payload.get("plan_digest"), "plan_digest")
                if step_id in steps:
                    raise EventIntegrityError("step planned twice or has invalid action")
                steps[step_id] = "planned"
                plan_digests[step_id] = plan_digest
            elif kind == "step.started":
                step_id = self._event_text(payload.get("step_id"), "step_id")
                self._event_text(payload.get("action_key"), "action_key")
                plan_digest = self._event_text(payload.get("plan_digest"), "plan_digest")
                evidence_digest = self._event_text(payload.get("evidence_digest"), "evidence_digest")
                if steps.get(step_id) != "planned":
                    raise EventIntegrityError("step started without plan")
                if plan_digests.get(step_id) != plan_digest:
                    raise EventIntegrityError("step started with mismatched plan")
                if not evidence_digest:
                    raise EventIntegrityError("step started without sandbox evidence")
                steps[step_id] = "started"
            elif kind == "step.completed":
                step_id = self._event_text(payload.get("step_id"), "step_id")
                self._event_text(payload.get("action_key"), "action_key")
                plan_digest = self._event_text(payload.get("plan_digest"), "plan_digest")
                evidence_digest = self._event_text(payload.get("evidence_digest"), "evidence_digest")
                if steps.get(step_id) != "started":
                    raise EventIntegrityError("step completed without start")
                if plan_digests.get(step_id) != plan_digest or not evidence_digest:
                    raise EventIntegrityError("step completed evidence binding is invalid")
                if "result" not in payload or "result_digest" not in payload:
                    raise EventIntegrityError("step completed result binding is incomplete")
                try:
                    expected_result_digest = _digest(payload["result"])
                except KernelError as exc:
                    raise EventIntegrityError("step completed result is not canonical JSON") from exc
                if payload["result_digest"] != expected_result_digest:
                    raise EventIntegrityError("step completed result digest mismatch")
                results[step_id] = payload["result"]
                steps[step_id] = "completed"
            elif kind == "step.failed":
                step_id = self._event_text(payload.get("step_id"), "step_id")
                self._event_text(payload.get("action_key"), "action_key")
                if steps.get(step_id) != "started":
                    raise EventIntegrityError("step failed without start")
                steps[step_id] = "failed"
            else:
                raise EventIntegrityError(f"unsupported event kind: {kind}")
            sequence = event_sequence

        state = KernelState(run_id, status, sequence, steps, results, plan_digests)
        recovery = tuple(sorted(step_id for step_id, value in steps.items() if value == "started"))
        return ReplayResult(
            state=state,
            last_sequence=sequence,
            last_event_digest=events[sequence - 1]["digest"],
            state_digest=state_digest(state),
            recovery_required_steps=recovery,
        )

    def full_replay(self, run_id: str) -> ReplayResult:
        """Validate and fold the complete authoritative event history."""
        events = self.kernel._read()
        return self._fold(events, run_id)

    def replay_from_anchor(self, run_id: str, snapshot: KernelSnapshot | Mapping[str, Any]) -> ReplayResult:
        """Validate a snapshot anchor, then fold only its verified tail."""
        try:
            verified = snapshot if isinstance(snapshot, KernelSnapshot) else snapshot_from_dict(snapshot)
        except SnapshotError:
            raise
        events = self.kernel._read()
        if verified.run_id != run_id:
            raise SnapshotStale("snapshot run_id does not match replay request")
        if verified.sequence < 1 or verified.sequence > len(events):
            raise SnapshotStale("snapshot sequence is outside event history")
        anchor = events[verified.sequence - 1]
        if anchor["run_id"] != run_id or anchor["digest"] != verified.last_event_digest:
            raise SnapshotStale("snapshot last_event_digest does not anchor event history")
        if verified.state.sequence != verified.sequence:
            raise SnapshotStale("snapshot state sequence does not match anchor")
        if state_digest(verified.state) != verified.state_digest:
            raise SnapshotStale("snapshot state digest is stale")
        return self._fold(
            events,
            run_id,
            initial=verified.state,
            first_tail_sequence=verified.sequence + 1,
        )


__all__ = ["ReplayEngine", "ReplayResult", "RecoveryRequired"]
