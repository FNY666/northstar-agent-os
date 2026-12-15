"""Governed local Agent Loop contracts and admission boundary."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

import fcntl

from durable_contract import RunContract

if TYPE_CHECKING:
    from durable_wait import WaitLedger

_PLAN_SCHEMA = "northstar.agent-plan.v1"
_STEP_SCHEMA = "northstar.agent-plan-step.v1"
_DIGEST_PREFIX = "sha256:"
_ID_RE = re.compile(r"^[^\s/\\\x00]+$")
_SCOPE_RE = re.compile(r"^[^\s/\\:]+:[^\s/\\:]+$")
_MAX_ID = 128
_MAX_PAYLOAD_BYTES = 256_000
_MAX_STEPS = 64
_MAX_PLAN_STEP_ID_CHARS = 128
_APPROVAL_WAIT_SIGNAL = "approval"


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("value is not canonical JSON") from error


def _digest(value: Any) -> str:
    return _DIGEST_PREFIX + hashlib.sha256(_canonical(value)).hexdigest()


def _id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_ID or not _ID_RE.fullmatch(value):
        raise ValueError(f"{field} is invalid")
    return value


def _digest_field(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 71 or not value.startswith(_DIGEST_PREFIX) or any(c not in "0123456789abcdef" for c in value[7:]):
        raise ValueError(f"{field} is invalid")
    return value


def _positive(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


def _failure_reason(error: BaseException) -> str:
    """Name the failure kind without ever copying error text into evidence."""
    reason = type(error).__name__
    return reason if reason.isidentifier() and len(reason) <= _MAX_ID else "action_error"


def _validate_action_payload(action_id: str, payload: Any, *, step_id: str) -> None:
    """Validate only deterministic payload shape at plan admission time.

    Runtime facts such as allowlists, file existence, symlinks, and file size
    remain executor responsibilities. This first slice covers repo.read only.
    """
    if action_id != "repo.read":
        return
    prefix = f"step {step_id}: repo.read"
    if not isinstance(payload, dict):
        raise ValueError(f"{prefix} input_payload has invalid payload shape")
    missing = {"path", "max_bytes"} - set(payload)
    extra = set(payload) - {"path", "max_bytes"}
    if missing:
        raise ValueError(f"{prefix} payload missing {sorted(missing)[0]}")
    if extra:
        raise ValueError(f"{prefix} payload has unknown fields")
    path = payload["path"]
    if (
        not isinstance(path, str)
        or not path
        or len(path) > 1024
        or any(part in {"", ".", ".."} or "\\" in part or "\x00" in part
               for part in path.split("/"))
    ):
        raise ValueError(f"{prefix} path is invalid")
    limit = payload["max_bytes"]
    if type(limit) is not int or not 1 <= limit <= 65536:
        raise ValueError(f"{prefix} max_bytes is invalid")


class ActionNotExecuted(Exception):
    """Contract: the action certainly did not run.

    Raising this from a registered action tells the loop that the attempt never
    reached the outside world (refused authorization, unbound step, rejected
    contract). Unlike an ordinary error, the result is not merely unknown, so an
    observer that happens to find the world in the expected state must not be
    treated as verifying this step's execution.
    """


class ActionAwaitingApproval(ActionNotExecuted):
    """Contract: the action is waiting for an external condition (e.g. approval).

    Also certainly not executed, but distinct: waiting is a human time scale, so
    it must not consume the step's attempt budget. The step deadline bounds it.
    """


def _scopes(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} must be a non-empty list")
    result: list[str] = []
    seen: set[str] = set()
    for scope in value:
        if not isinstance(scope, str) or not _SCOPE_RE.fullmatch(scope) or scope in seen:
            raise ValueError(f"{field} contains an invalid or duplicate scope")
        seen.add(scope)
        result.append(scope)
    return tuple(result)


def _postconditions(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ValueError("expected_postconditions must be a list")
    result = tuple(_id(item, "expected_postcondition") for item in value)
    if len(set(result)) != len(result):
        raise ValueError("expected_postconditions contain duplicates")
    return result


@dataclass(frozen=True)
class PlanStep:
    schema_version: str
    step_id: str
    action_id: str
    input_payload: dict[str, Any]
    scope_snapshot: tuple[str, ...]
    expected_postconditions: tuple[str, ...]
    idempotency_key: str
    max_attempts: int
    deadline_at: int

    @classmethod
    def from_dict(cls, value: Any) -> "PlanStep":
        fields = {
            "schema_version", "step_id", "action_id", "input_payload", "scope_snapshot",
            "expected_postconditions", "idempotency_key", "max_attempts", "deadline_at",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("plan step has unknown or missing fields")
        if value["schema_version"] != _STEP_SCHEMA:
            raise ValueError("plan step schema is invalid")
        payload = value["input_payload"]
        if not isinstance(payload, dict):
            raise ValueError("input_payload must be an object")
        if len(_canonical(payload)) > _MAX_PAYLOAD_BYTES:
            raise ValueError("input_payload exceeds the maximum size")
        return cls(
            schema_version=_STEP_SCHEMA,
            step_id=_id(value["step_id"], "step_id"),
            action_id=_id(value["action_id"], "action_id"),
            input_payload=payload,
            scope_snapshot=_scopes(value["scope_snapshot"], "scope_snapshot"),
            expected_postconditions=_postconditions(value["expected_postconditions"]),
            idempotency_key=_id(value["idempotency_key"], "idempotency_key"),
            max_attempts=_positive(value["max_attempts"], "max_attempts"),
            deadline_at=_positive(value["deadline_at"], "deadline_at"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "step_id": self.step_id,
            "action_id": self.action_id,
            "input_payload": self.input_payload,
            "scope_snapshot": list(self.scope_snapshot),
            "expected_postconditions": list(self.expected_postconditions),
            "idempotency_key": self.idempotency_key,
            "max_attempts": self.max_attempts,
            "deadline_at": self.deadline_at,
        }


@dataclass(frozen=True)
class AgentPlan:
    schema_version: str
    plan_id: str
    plan_version: int
    task_id: str
    thread_id: str
    run_id: str
    actor_id: str
    workspace_id: str
    policy_revision: str
    trace_id: str
    steps: tuple[PlanStep, ...]
    plan_digest: str

    @classmethod
    def from_dict(cls, value: Any) -> "AgentPlan":
        fields = {
            "schema_version", "plan_id", "plan_version", "task_id", "thread_id", "run_id",
            "actor_id", "workspace_id", "policy_revision", "trace_id", "steps",
        }
        if not isinstance(value, dict) or set(value) not in (fields, fields | {"plan_digest"}):
            raise ValueError("agent plan has unknown or missing fields")
        if value["schema_version"] != _PLAN_SCHEMA:
            raise ValueError("agent plan schema is invalid")
        steps_value = value["steps"]
        if not isinstance(steps_value, list) or not steps_value or len(steps_value) > _MAX_STEPS:
            raise ValueError("agent plan steps are invalid")
        steps = tuple(PlanStep.from_dict(item) for item in steps_value)
        if len({step.step_id for step in steps}) != len(steps):
            raise ValueError("agent plan contains duplicate step_id")
        if len({step.idempotency_key for step in steps}) != len(steps):
            raise ValueError("agent plan contains duplicate idempotency_key")
        plan = cls(
            schema_version=_PLAN_SCHEMA,
            plan_id=_id(value["plan_id"], "plan_id"),
            plan_version=_positive(value["plan_version"], "plan_version"),
            task_id=_id(value["task_id"], "task_id"),
            thread_id=_id(value["thread_id"], "thread_id"),
            run_id=_id(value["run_id"], "run_id"),
            actor_id=_id(value["actor_id"], "actor_id"),
            workspace_id=_id(value["workspace_id"], "workspace_id"),
            policy_revision=_id(value["policy_revision"], "policy_revision"),
            trace_id=_id(value["trace_id"], "trace_id"),
            steps=steps,
            plan_digest="",
        )
        digest = _digest(plan._unsigned_dict())
        supplied = value.get("plan_digest")
        if supplied is not None and supplied != digest:
            raise ValueError("agent plan digest does not match plan")
        return cls(**{**plan.__dict__, "plan_digest": digest})

    def _unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "plan_version": self.plan_version,
            "task_id": self.task_id,
            "thread_id": self.thread_id,
            "run_id": self.run_id,
            "actor_id": self.actor_id,
            "workspace_id": self.workspace_id,
            "policy_revision": self.policy_revision,
            "trace_id": self.trace_id,
            "steps": [step.to_dict() for step in self.steps],
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._unsigned_dict(), "plan_digest": self.plan_digest}
def _manifest_for_plan(plan: AgentPlan) -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "step_id": step.step_id,
            "execution_id": f"execution-{step.idempotency_key}",
            "idempotency_key": step.idempotency_key,
            "max_attempts": step.max_attempts,
            "deadline_at": step.deadline_at,
        }
        for step in plan.steps
    )


def _plan_step_manifest(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, (list, tuple)) or not value or len(value) > _MAX_STEPS:
        raise ValueError("plan_step_manifest is invalid")
    fields = {"step_id", "execution_id", "idempotency_key", "max_attempts", "deadline_at"}
    result: list[dict[str, Any]] = []
    seen_steps: set[str] = set()
    seen_execution_ids: set[str] = set()
    seen_idempotency_keys: set[str] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("plan_step_manifest has unknown or missing fields")
        step_id = _id(item["step_id"], "plan_step_manifest.step_id")
        execution_id = _id(item["execution_id"], "plan_step_manifest.execution_id")
        idempotency_key = _id(item["idempotency_key"], "plan_step_manifest.idempotency_key")
        if execution_id != f"execution-{idempotency_key}":
            raise ValueError("plan_step_manifest execution_id does not match idempotency_key")
        if step_id in seen_steps or execution_id in seen_execution_ids or idempotency_key in seen_idempotency_keys:
            raise ValueError("plan_step_manifest contains duplicate identity")
        seen_steps.add(step_id)
        seen_execution_ids.add(execution_id)
        seen_idempotency_keys.add(idempotency_key)
        result.append({
            "step_id": step_id,
            "execution_id": execution_id,
            "idempotency_key": idempotency_key,
            "max_attempts": _positive(item["max_attempts"], "plan_step_manifest.max_attempts"),
            "deadline_at": _positive(item["deadline_at"], "plan_step_manifest.deadline_at"),
        })
    return tuple(result)


_LOOP_SCHEMA = "northstar.agent-loop-event.v1"
_LOOP_EVENT_TYPES = {
    "plan.admitted",
    "loop.started",
    "step.attempted",
    "step.action_failed",
    "step.action_denied",
    "step.awaiting_approval",
    "step.observed",
    "loop.paused",
    "loop.failed",
    "loop.finished",
}
_LOOP_STATUS_BY_EVENT = {
    "plan.admitted": "admitted",
    "loop.started": "running",
    "step.attempted": "attempted",
    "step.action_failed": "attempted",
    "step.action_denied": "attempted",
    "step.awaiting_approval": "awaiting_approval",
    "step.observed": {"verified_committed", "verified_absent", "paused_unknown"},
    "loop.paused": "paused_unknown",
    "loop.failed": "failed",
    "loop.finished": "finished",
}
_LOOP_STATUSES = {
    "admitted",
    "running",
    "attempted",
    "verified_absent",
    "verified_committed",
    "paused_unknown",
    "awaiting_approval",
    "failed",
    "finished",
}


def _nonnegative(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _optional_id(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return _id(value, field)


def _optional_digest(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return _digest_field(value, field)


@dataclass(frozen=True)
class PostconditionResult:
    verdict: str
    reason_code: str
    observed_digest: str | None = None

    def __post_init__(self) -> None:
        if self.verdict not in {"verified", "absent", "unknown"}:
            raise ValueError("postcondition verdict is invalid")
        _id(self.reason_code, "reason_code")
        if self.observed_digest is not None:
            _digest_field(self.observed_digest, "observed_digest")
        if self.verdict == "verified" and self.observed_digest is None:
            raise ValueError("verified postcondition requires observed_digest")


@dataclass(frozen=True)
class LoopEvent:
    schema_version: str
    sequence: int
    prev_event_digest: str | None
    event_digest: str
    plan_digest: str
    event_type: str
    step_id: str
    execution_id: str | None
    attempt_id: str | None
    attempt: int
    status: str
    reason_code: str | None
    observed_digest: str | None
    output_digest: str | None
    plan_step_manifest: tuple[dict[str, Any], ...] | None
    idempotency_key: str
    recorded_at: int
    # R21: bounded, redacted refusal reason for governance denials (None for
    # every other event type).  Written by the loop, consumed by diagnosis;
    # never produced from arbitrary model/provider text (R20 rule).
    detail: str | None = None
    # A durable wake-up marker is intentionally narrower than ``detail``.  It
    # is set only when an injected WaitLedger owns the approval wait, so a
    # later process cannot silently remove the ledger and redispatch an action.
    wait_signal_name: str | None = None
    # Repeated approval waits for one step get explicit generations.  Zero is
    # omitted so journals written before this field existed stay byte-identical.
    wait_generation: int | None = None

    @classmethod
    def create(
        cls,
        *,
        sequence: int,
        prev_event_digest: str | None,
        plan_digest: str,
        event_type: str,
        step_id: str,
        execution_id: str | None,
        attempt_id: str | None,
        attempt: int,
        status: str,
        reason_code: str | None,
        observed_digest: str | None,
        output_digest: str | None,
        plan_step_manifest: tuple[dict[str, Any], ...] | None = None,
        idempotency_key: str,
        recorded_at: int,
        detail: str | None = None,
        wait_signal_name: str | None = None,
        wait_generation: int | None = None,
    ) -> "LoopEvent":
        if sequence <= 0:
            raise ValueError("sequence must be positive")
        _digest_field(plan_digest, "plan_digest")
        if event_type not in _LOOP_EVENT_TYPES:
            raise ValueError("loop event type is invalid")
        expected_status = _LOOP_STATUS_BY_EVENT[event_type]
        if isinstance(expected_status, set):
            if status not in expected_status:
                raise ValueError("loop event status does not match event type")
        elif status != expected_status:
            raise ValueError("loop event status does not match event type")
        if sequence > 1:
            _digest_field(prev_event_digest, "prev_event_digest")
        elif prev_event_digest is not None:
            raise ValueError("first loop event cannot have predecessor")
        if step_id == "":
            raise ValueError("step_id is invalid")
        if detail is not None:
            if not isinstance(detail, str) or not detail or len(detail) > 400:
                raise ValueError("loop event detail is invalid")
        if wait_signal_name is not None:
            if event_type != "step.awaiting_approval":
                raise ValueError("wait signal marker is only valid for approval waits")
            if wait_signal_name != _APPROVAL_WAIT_SIGNAL:
                raise ValueError("wait signal marker is invalid")
        if wait_generation is not None:
            if event_type != "step.awaiting_approval":
                raise ValueError("wait generation is only valid for approval waits")
            if wait_signal_name is None:
                raise ValueError("wait generation requires a wait signal marker")
            wait_generation = _nonnegative(wait_generation, "wait_generation")
        _id(step_id, "step_id")
        execution_id = _optional_id(execution_id, "execution_id")
        attempt_id = _optional_id(attempt_id, "attempt_id")
        attempt = _nonnegative(attempt, "attempt")
        if attempt_id is None and attempt != 0:
            raise ValueError("non-attempt event must use attempt zero")
        if attempt_id is not None and attempt <= 0:
            raise ValueError("attempt event must use a positive attempt")
        if status not in _LOOP_STATUSES:
            raise ValueError("loop event status is invalid")
        reason_code = _optional_id(reason_code, "reason_code")
        observed_digest = _optional_digest(observed_digest, "observed_digest")
        output_digest = _optional_digest(output_digest, "output_digest")
        if event_type == "plan.admitted":
            if step_id != "__plan__" or execution_id is not None or attempt_id is not None or attempt != 0:
                raise ValueError("plan.admitted has invalid identity")
            plan_step_manifest = _plan_step_manifest(plan_step_manifest)
        elif plan_step_manifest is not None:
            raise ValueError("only plan.admitted can carry a plan_step_manifest")
        idempotency_key = _id(idempotency_key, "idempotency_key")
        recorded_at = _positive(recorded_at, "recorded_at")
        unsigned = {
            "schema_version": _LOOP_SCHEMA,
            "sequence": sequence,
            "prev_event_digest": prev_event_digest,
            "plan_digest": plan_digest,
            "event_type": event_type,
            "step_id": step_id,
            "execution_id": execution_id,
            "attempt_id": attempt_id,
            "attempt": attempt,
            "status": status,
            "reason_code": reason_code,
            "observed_digest": observed_digest,
            "output_digest": output_digest,
            "plan_step_manifest": list(plan_step_manifest) if plan_step_manifest is not None else None,
            "idempotency_key": idempotency_key,
            "recorded_at": recorded_at,
        }
        # R21: the digest must cover exactly what to_dict() serializes, so
        # detail is added only when set (pre-R21 journals stay verifiable).
        if detail is not None:
            unsigned["detail"] = detail
        if wait_signal_name is not None:
            unsigned["wait_signal_name"] = wait_signal_name
        if wait_generation is not None:
            unsigned["wait_generation"] = wait_generation
        return cls(
            schema_version=_LOOP_SCHEMA,
            sequence=sequence,
            prev_event_digest=prev_event_digest,
            event_digest=_digest(unsigned),
            plan_digest=plan_digest,
            event_type=event_type,
            step_id=step_id,
            execution_id=execution_id,
            attempt_id=attempt_id,
            attempt=attempt,
            status=status,
            reason_code=reason_code,
            observed_digest=observed_digest,
            output_digest=output_digest,
            plan_step_manifest=plan_step_manifest,
            idempotency_key=idempotency_key,
            recorded_at=recorded_at,
            detail=detail,
            wait_signal_name=wait_signal_name,
            wait_generation=wait_generation,
        )

    @classmethod
    def from_dict(cls, value: Any) -> "LoopEvent":
        fields = {
            "schema_version", "sequence", "prev_event_digest", "event_digest",
            "plan_digest", "event_type", "step_id", "execution_id", "attempt_id",
            "attempt", "status", "reason_code", "observed_digest", "output_digest",
            "plan_step_manifest", "idempotency_key", "recorded_at",
        }
        # ``detail``, ``wait_signal_name`` and ``wait_generation`` are optional
        # so journals written
        # before these additions still verify byte-for-byte.
        if not isinstance(value, dict):
            raise ValueError("loop event has unknown or missing fields")
        unknown = set(value) - fields - {
            "detail",
            "wait_signal_name",
            "wait_generation",
        }
        if unknown or (fields - set(value)):
            raise ValueError("loop event has unknown or missing fields")
        if value["schema_version"] != _LOOP_SCHEMA:
            raise ValueError("loop event schema is invalid")
        event = cls.create(
            sequence=_positive(value["sequence"], "sequence"),
            prev_event_digest=value["prev_event_digest"],
            plan_digest=value["plan_digest"],
            event_type=value["event_type"],
            step_id=value["step_id"],
            execution_id=value["execution_id"],
            attempt_id=value["attempt_id"],
            attempt=value["attempt"],
            status=value["status"],
            reason_code=value["reason_code"],
            observed_digest=value["observed_digest"],
            output_digest=value["output_digest"],
            plan_step_manifest=value["plan_step_manifest"],
            idempotency_key=value["idempotency_key"],
            recorded_at=value["recorded_at"],
            detail=value.get("detail"),
            wait_signal_name=value.get("wait_signal_name"),
            wait_generation=value.get("wait_generation"),
        )
        supplied = _digest_field(value["event_digest"], "event_digest")
        if supplied != event.event_digest:
            raise ValueError("loop event digest does not match event")
        return event

    def to_dict(self) -> dict[str, Any]:
        result = {
            "schema_version": self.schema_version,
            "sequence": self.sequence,
            "prev_event_digest": self.prev_event_digest,
            "event_digest": self.event_digest,
            "plan_digest": self.plan_digest,
            "event_type": self.event_type,
            "step_id": self.step_id,
            "execution_id": self.execution_id,
            "attempt_id": self.attempt_id,
            "attempt": self.attempt,
            "status": self.status,
            "reason_code": self.reason_code,
            "observed_digest": self.observed_digest,
            "output_digest": self.output_digest,
            "plan_step_manifest": list(self.plan_step_manifest) if self.plan_step_manifest is not None else None,
            "idempotency_key": self.idempotency_key,
            "recorded_at": self.recorded_at,
        }
        # R21: ``detail`` is omitted when unset so journals written before R21
        # round-trip byte-identically (the digest covers every present key).
        if self.detail is not None:
            result["detail"] = self.detail
        if self.wait_signal_name is not None:
            result["wait_signal_name"] = self.wait_signal_name
        if self.wait_generation is not None:
            result["wait_generation"] = self.wait_generation
        return result


@dataclass(frozen=True)
class LoopState:
    status: str
    plan_digest: str
    current_step_id: str | None
    steps: dict[str, dict[str, Any]]
    sequence: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "plan_digest": self.plan_digest,
            "current_step_id": self.current_step_id,
            "steps": self.steps,
            "sequence": self.sequence,
        }


class AgentLoop:
    """Governed local loop: admit, attempt, observe, checkpoint, and resume."""

    def __init__(
        self,
        run: RunContract,
        evidence_path: str | Path,
        *,
        actor_id: str,
        workspace_id: str,
        actions: dict[str, Callable[..., Any]],
        observer: Callable[..., Any],
        wait_ledger: "WaitLedger | None" = None,
        max_approval_rounds: int = 1,
    ):
        if not isinstance(run, RunContract):
            raise ValueError("run must be a RunContract")
        if not isinstance(actions, dict) or any(
            not isinstance(key, str) or not callable(value)
            for key, value in actions.items()
        ):
            raise ValueError("actions must be a mapping of IDs to callables")
        if not callable(observer):
            raise ValueError("observer must be callable")
        self.max_approval_rounds = _positive(
            max_approval_rounds, "max_approval_rounds"
        )
        if wait_ledger is not None:
            # Avoid a runtime import cycle while retaining a narrow, concrete
            # interface.  The ledger remains host-owned and must not live in
            # the agent workspace or evidence directory by default.
            from durable_wait import WaitLedger
            if not isinstance(wait_ledger, WaitLedger):
                raise ValueError("wait_ledger must be a WaitLedger")
        self.run_contract = run
        self.actor_id = _id(actor_id, "actor_id")
        self.workspace_id = _id(workspace_id, "workspace_id")
        self.evidence_path = Path(evidence_path).absolute()
        self.lock_path = self.evidence_path.with_name(self.evidence_path.name + ".lock")
        # Event appends use ``lock_path`` briefly.  The separate execution
        # lock spans a whole run/resume so two cooperating processes cannot
        # both observe the same signalled approval wait and invoke an action.
        # It is deliberately distinct so _append_event() can keep taking its
        # short-lived evidence lock while an execution owns this longer lock.
        self.execution_lock_path = self.evidence_path.with_name(
            self.evidence_path.name + ".execution.lock"
        )
        self.checkpoint_path = self.evidence_path.with_name(
            self.evidence_path.name + ".checkpoint.json"
        )
        self.evidence_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path.touch(mode=0o600, exist_ok=True)
        os.chmod(self.lock_path, 0o600)
        self.actions = dict(actions)
        self.observer = observer
        self.wait_ledger = wait_ledger

    @contextmanager
    def _locked(self):
        try:
            lock = self.lock_path.open("a+b")
        except OSError as error:
            raise ValueError("agent loop lock is unavailable") from error
        try:
            os.chmod(self.lock_path, 0o600)
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            except OSError as error:
                raise ValueError("agent loop lock is unavailable") from error
            yield
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            except OSError as error:
                raise ValueError("agent loop lock release failed") from error
        finally:
            lock.close()

    @contextmanager
    def _execution_locked(self):
        """Serialize a full execution across cooperating local processes.

        The evidence append lock alone is too narrow: a second process can
        otherwise see an idempotently appended ``step.attempted`` event and
        still call the action while the first process is between its append and
        its postcondition observation.  This lock is released by the kernel if
        its owner crashes.  It is local POSIX coordination, not an external
        effect idempotency guarantee.
        """
        try:
            descriptor = os.open(
                self.execution_lock_path,
                os.O_RDWR
                | os.O_CREAT
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
        except OSError as error:
            raise ValueError("agent loop execution lock is unavailable") from error
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
            ):
                raise ValueError(
                    "agent loop execution lock is not a private regular file"
                )
            os.fchmod(descriptor, 0o600)
            lock = os.fdopen(descriptor, "r+b", buffering=0)
        except Exception:
            os.close(descriptor)
            raise
        try:
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            except OSError as error:
                raise ValueError("agent loop execution lock is unavailable") from error
            yield
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            except OSError as error:
                raise ValueError("agent loop execution lock release failed") from error
        finally:
            lock.close()

    def _read_locked(self) -> list[LoopEvent]:
        if not self.evidence_path.exists():
            return []
        try:
            raw = self.evidence_path.read_bytes()
        except OSError as error:
            raise ValueError("agent loop evidence cannot be read") from error
        if not raw:
            return []
        events: list[LoopEvent] = []
        for raw_line in raw.splitlines(keepends=True):
            if not raw_line.endswith((b"\n", b"\r")):
                raise ValueError("agent loop evidence contains incomplete event")
            try:
                events.append(LoopEvent.from_dict(json.loads(raw_line.decode("utf-8"))))
            except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
                raise ValueError("agent loop evidence contains invalid event") from error
        previous: LoopEvent | None = None
        seen_keys: set[str] = set()
        for expected, event in enumerate(events, start=1):
            if event.sequence != expected:
                raise ValueError("agent loop evidence sequence is not contiguous")
            if event.prev_event_digest != (previous.event_digest if previous else None):
                raise ValueError("agent loop evidence predecessor does not match")
            if event.idempotency_key in seen_keys:
                raise ValueError("agent loop evidence contains duplicate idempotency key")
            seen_keys.add(event.idempotency_key)
            previous = event
        return events

    @staticmethod
    def _derive(events: list[LoopEvent]) -> LoopState:
        if not events:
            raise ValueError("agent loop has no evidence history")
        plan_digest = events[0].plan_digest
        if events[0].event_type != "plan.admitted" or events[0].status != "admitted":
            raise ValueError("agent loop must begin with plan.admitted")
        manifest = events[0].plan_step_manifest
        if manifest is None:
            raise ValueError("plan.admitted is missing plan_step_manifest")
        manifest_by_step = {item["step_id"]: item for item in manifest}
        status = "admitted"
        current_step_id: str | None = None
        steps: dict[str, dict[str, Any]] = {}
        for event in events:
            if event.plan_digest != plan_digest:
                raise ValueError("agent loop plan digest changed")
            if event.event_type == "plan.admitted":
                if event.sequence != 1 or status != "admitted" or event.plan_step_manifest != manifest:
                    raise ValueError("duplicate or misplaced plan.admitted")
                continue
            if event.step_id not in {"__loop__", "__plan__"} and event.step_id not in manifest_by_step:
                raise ValueError("loop event step is not in admitted plan")
            if event.event_type in {"step.attempted", "step.observed"}:
                expected = manifest_by_step[event.step_id]
                if event.execution_id != expected["execution_id"]:
                    raise ValueError("loop event execution_id is not bound to plan")
                if event.attempt_id is None or event.attempt_id != f"{expected['execution_id']}:attempt-{event.attempt}":
                    raise ValueError("loop event attempt_id is not bound to plan")
                if event.idempotency_key.startswith(event.attempt_id or "") is False:
                    raise ValueError("loop event attempt identity is invalid")
            if event.event_type == "loop.started":
                if status not in {"admitted", "paused_unknown", "awaiting_approval"}:
                    raise ValueError("loop.started follows invalid loop state")
                status = "running"
                current_step_id = None
                continue
            if event.event_type == "step.attempted":
                if status != "running":
                    raise ValueError("step.attempted requires a running loop")
                if event.execution_id is None or event.attempt_id is None:
                    raise ValueError("step.attempted requires attempt identity")
                old = steps.get(event.step_id)
                if old is not None and old["status"] == "verified_committed":
                    raise ValueError("verified step cannot be attempted again")
                if old is not None and event.attempt < old["attempt"]:
                    raise ValueError("step attempt moved backwards")
                expected = manifest_by_step[event.step_id]
                # The budget counts executions; waiting rounds are not executions.
                prior = steps.get(event.step_id)
                prior_waits = prior.get("waits", 0) if prior else 0
                if event.attempt - prior_waits > expected["max_attempts"]:
                    raise ValueError("step attempt exceeds plan maximum")
                steps[event.step_id] = {
                    "status": "attempted",
                    "attempt": event.attempt,
                    "execution_id": event.execution_id,
                    "attempt_id": event.attempt_id,
                    "reason_code": event.reason_code,
                    "observed_digest": None,
                    # Accumulated facts must survive a new attempt.
                    "waits": prior_waits,
                    "denied": prior.get("denied", False) if prior else False,
                }
                current_step_id = event.step_id
                continue
            if event.event_type in {"step.action_failed", "step.action_denied"}:
                if status != "running":
                    raise ValueError("action failure event requires a running loop")
                if event.execution_id is None or event.attempt_id is None:
                    raise ValueError("action failure event requires attempt identity")
                old = steps.get(event.step_id)
                if old is None or old["status"] != "attempted":
                    raise ValueError("action failure event requires an attempted step")
                if old["attempt"] != event.attempt or old["attempt_id"] != event.attempt_id:
                    raise ValueError("action failure event does not match attempted step")
                if event.event_type == "step.action_denied":
                    # Persist the refusal so recovery can tell "refused" apart
                    # from "ran and errored", whatever the observer reported.
                    old = dict(old)
                    old["denied"] = True
                    steps[event.step_id] = old
                # Trajectory record only: the step verdict still comes from step.observed.
                current_step_id = event.step_id
                continue
            if event.event_type == "step.awaiting_approval":
                if status != "running":
                    raise ValueError("step.awaiting_approval requires a running loop")
                if event.execution_id is None or event.attempt_id is None:
                    raise ValueError("step.awaiting_approval requires attempt identity")
                old = steps.get(event.step_id)
                if old is None or old["status"] not in {"attempted", "awaiting_approval"}:
                    raise ValueError("step.awaiting_approval requires an attempted step")
                if old["attempt"] != event.attempt or old["attempt_id"] != event.attempt_id:
                    raise ValueError("step.awaiting_approval does not match attempted step")
                old = dict(old)
                old["status"] = "awaiting_approval"
                old["reason_code"] = event.reason_code
                # Waiting does not consume the attempt budget: count the waits so
                # the budget can keep counting executions only.
                wait_generation = event.wait_generation or 0
                if event.wait_signal_name is not None and wait_generation != old.get(
                    "waits", 0
                ):
                    raise ValueError(
                        "step.awaiting_approval generation does not match wait count"
                    )
                old["waits"] = old.get("waits", 0) + 1
                if event.wait_signal_name is not None:
                    old["wait_signal_name"] = event.wait_signal_name
                    old["wait_generation"] = wait_generation
                steps[event.step_id] = old
                status = "awaiting_approval"
                current_step_id = event.step_id
                continue
            if event.event_type == "step.observed":
                if event.step_id not in steps:
                    raise ValueError("observation has no attempted step")
                old = steps[event.step_id]
                if old["attempt"] != event.attempt or old["attempt_id"] != event.attempt_id:
                    raise ValueError("observation attempt does not match attempted step")
                if event.status not in {"verified_committed", "verified_absent", "paused_unknown"}:
                    raise ValueError("step observation status is invalid")
                old = dict(old)
                old["status"] = event.status
                old["reason_code"] = event.reason_code
                old["observed_digest"] = event.observed_digest
                steps[event.step_id] = old
                current_step_id = event.step_id if event.status == "paused_unknown" else None
                continue
            if event.event_type == "loop.paused":
                if status != "running" or event.status != "paused_unknown":
                    raise ValueError("loop.paused follows invalid loop state")
                status = "paused_unknown"
                current_step_id = event.step_id if event.step_id != "__loop__" else current_step_id
                continue
            if event.event_type == "loop.failed":
                if status not in {"running", "paused_unknown", "awaiting_approval"} or event.status != "failed":
                    raise ValueError("loop.failed follows invalid loop state")
                status = "failed"
                current_step_id = None
                continue
            if event.event_type == "loop.finished":
                if status != "running" or event.status != "finished":
                    raise ValueError("loop.finished follows invalid loop state")
                if set(steps) != set(manifest_by_step) or any(step["status"] != "verified_committed" for step in steps.values()):
                    raise ValueError("loop.finished has unverified or missing steps")
                status = "finished"
                current_step_id = None
                continue
            raise ValueError("unsupported agent loop event")
        return LoopState(status, plan_digest, current_step_id, steps, events[-1].sequence)

    @staticmethod
    def _checkpoint_dict(state: LoopState, cursor: str | None) -> dict[str, Any]:
        body = {
            "schema_version": "northstar.agent-loop-checkpoint.v1",
            "plan_digest": state.plan_digest,
            "sequence": state.sequence,
            "cursor": cursor,
            "state": state.to_dict(),
        }
        return {**body, "state_digest": _digest(body)}

    def _write_checkpoint_locked(self, events: list[LoopEvent]) -> None:
        state = self._derive(events)
        checkpoint = self._checkpoint_dict(
            state,
            events[-1].event_digest if events else None,
        )
        fd = -1
        temporary: Path | None = None
        try:
            fd, name = tempfile.mkstemp(
                prefix=f".{self.checkpoint_path.name}.",
                dir=str(self.checkpoint_path.parent),
            )
            temporary = Path(name)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                fd = -1
                stream.write(_canonical(checkpoint) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.checkpoint_path)
        except OSError as error:
            if fd != -1:
                os.close(fd)
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
            raise ValueError("agent loop checkpoint could not be persisted") from error

    def _append_event(
        self,
        *,
        plan_digest: str,
        event_type: str,
        step_id: str,
        execution_id: str | None = None,
        attempt_id: str | None = None,
        attempt: int = 0,
        status: str,
        reason_code: str | None,
        observed_digest: str | None = None,
        output_digest: str | None = None,
        plan_step_manifest: tuple[dict[str, Any], ...] | None = None,
        idempotency_key: str,
        recorded_at: int,
        detail: str | None = None,
        wait_signal_name: str | None = None,
        wait_generation: int | None = None,
    ) -> LoopEvent:
        with self._locked():
            events = self._read_locked()
            for existing in events:
                if existing.idempotency_key == idempotency_key:
                    candidate = LoopEvent.create(
                        sequence=existing.sequence,
                        prev_event_digest=existing.prev_event_digest,
                        plan_digest=plan_digest,
                        event_type=event_type,
                        step_id=step_id,
                        execution_id=execution_id,
                        attempt_id=attempt_id,
                        attempt=attempt,
                        status=status,
                        reason_code=reason_code,
                        observed_digest=observed_digest,
                        output_digest=output_digest,
                        plan_step_manifest=plan_step_manifest,
                        idempotency_key=idempotency_key,
                        recorded_at=recorded_at,
                        detail=detail,
                        wait_signal_name=wait_signal_name,
                        wait_generation=wait_generation,
                    )
                    if candidate.to_dict() == existing.to_dict():
                        return existing
                    raise ValueError("agent loop event idempotency conflict")
            event = LoopEvent.create(
                sequence=len(events) + 1,
                prev_event_digest=events[-1].event_digest if events else None,
                plan_digest=plan_digest,
                event_type=event_type,
                step_id=step_id,
                execution_id=execution_id,
                attempt_id=attempt_id,
                attempt=attempt,
                status=status,
                reason_code=reason_code,
                observed_digest=observed_digest,
                output_digest=output_digest,
                plan_step_manifest=plan_step_manifest,
                idempotency_key=idempotency_key,
                recorded_at=recorded_at,
                detail=detail,
                wait_signal_name=wait_signal_name,
                wait_generation=wait_generation,
            )
            events.append(event)
            self._derive(events)
            try:
                with self.evidence_path.open("ab") as stream:
                    stream.write(_canonical(event.to_dict()) + b"\n")
                    stream.flush()
                    os.fsync(stream.fileno())
            except OSError as error:
                raise ValueError("agent loop event could not be persisted") from error
            self._write_checkpoint_locked(events)
            return event

    def _read_checkpoint_locked(self, state: LoopState, state_cursor: str | None) -> None:
        if not self.checkpoint_path.exists():
            raise ValueError("agent loop checkpoint is missing")
        try:
            value = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("agent loop checkpoint is invalid") from error
        fields = {"schema_version", "plan_digest", "sequence", "cursor", "state", "state_digest"}
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("agent loop checkpoint has unknown or missing fields")
        if value["schema_version"] != "northstar.agent-loop-checkpoint.v1":
            raise ValueError("agent loop checkpoint schema is invalid")
        if value["plan_digest"] != state.plan_digest or value["sequence"] != state.sequence:
            raise ValueError("agent loop checkpoint is stale")
        if value["state"] != state.to_dict():
            raise ValueError("agent loop checkpoint state does not match evidence")
        if value["cursor"] != state_cursor:
            raise ValueError("agent loop checkpoint cursor does not match evidence")
        supplied = _digest_field(value["state_digest"], "state_digest")
        body = {key: value[key] for key in ("schema_version", "plan_digest", "sequence", "cursor", "state")}
        if supplied != _digest(body):
            raise ValueError("agent loop checkpoint digest does not match")

    def _load_state(self, plan_digest: str) -> LoopState | None:
        with self._locked():
            events = self._read_locked()
            if not events:
                return None
            state = self._derive(events)
            if state.plan_digest != plan_digest:
                raise ValueError("agent loop plan digest does not match evidence")
            self._read_checkpoint_locked(
                state,
                events[-1].event_digest if events else None,
            )
            return state
    def admit(
        self,
        planner_output: AgentPlan | dict[str, Any],
        *,
        current_policy_revision: str,
    ) -> AgentPlan:
        if isinstance(planner_output, AgentPlan):
            plan = AgentPlan.from_dict(planner_output.to_dict())
        else:
            plan = AgentPlan.from_dict(planner_output)
        if not isinstance(current_policy_revision, str) or current_policy_revision != plan.policy_revision:
            raise ValueError("current policy revision does not match plan")
        for field in ("task_id", "thread_id", "run_id", "trace_id"):
            if getattr(plan, field) != getattr(self.run_contract, field):
                raise ValueError(f"plan {field} does not match run")
        if plan.actor_id != self.actor_id:
            raise ValueError("plan actor_id does not match host binding")
        if plan.workspace_id != self.workspace_id:
            raise ValueError("plan workspace_id does not match host binding")
        run_scopes = set(self.run_contract.scope_snapshot)
        for step in plan.steps:
            if step.action_id not in self.actions:
                raise ValueError(f"unknown action_id: {step.action_id}")
            if not set(step.scope_snapshot).issubset(run_scopes):
                raise ValueError(f"step {step.step_id} scope exceeds run scope")
            _validate_action_payload(step.action_id, step.input_payload, step_id=step.step_id)
            if step.deadline_at > self.run_contract.deadline_at:
                raise ValueError(f"step {step.step_id} deadline exceeds run deadline")
        return plan

    @staticmethod
    def _execution_id(step: PlanStep) -> str:
        return f"execution-{step.idempotency_key}"

    def _observe(self, step: PlanStep, attempt_id: str) -> PostconditionResult:
        try:
            result = self.observer(step, attempt_id)
        except BaseException:
            return PostconditionResult("unknown", "observer_exception")
        if not isinstance(result, PostconditionResult):
            return PostconditionResult("unknown", "observer_result_invalid")
        return result

    def _record_observation(
        self,
        plan: AgentPlan,
        step: PlanStep,
        attempt: int,
        attempt_id: str,
        result: PostconditionResult,
        *,
        output_digest: str | None = None,
        now: int,
    ) -> None:
        status = {
            "verified": "verified_committed",
            "absent": "verified_absent",
            "unknown": "paused_unknown",
        }[result.verdict]
        self._append_event(
            plan_digest=plan.plan_digest,
            event_type="step.observed",
            step_id=step.step_id,
            execution_id=self._execution_id(step),
            attempt_id=attempt_id,
            attempt=attempt,
            status=status,
            reason_code=result.reason_code,
            observed_digest=result.observed_digest,
            output_digest=output_digest,
            idempotency_key=f"{attempt_id}:observed:{result.verdict}",
            recorded_at=now,
        )

    def _run_attempt(
        self,
        plan: AgentPlan,
        step: PlanStep,
        attempt: int,
        *,
        now: int,
        observe_only: bool = False,
        existing_attempt_id: str | None = None,
        approval_generation: int = 0,
    ) -> PostconditionResult:
        execution_id = self._execution_id(step)
        attempt_id = existing_attempt_id or f"{execution_id}:attempt-{attempt}"
        output_digest: str | None = None
        denied = False
        if not observe_only:
            self._append_event(
                plan_digest=plan.plan_digest,
                event_type="step.attempted",
                step_id=step.step_id,
                execution_id=execution_id,
                attempt_id=attempt_id,
                attempt=attempt,
                status="attempted",
                reason_code="action_attempted",
                idempotency_key=f"{attempt_id}:attempted",
                recorded_at=now,
            )
            try:
                output = self.actions[step.action_id](step, attempt_id)
            except KeyboardInterrupt:
                raise
            except ActionAwaitingApproval as error:
                if (
                    self.wait_ledger is not None
                    and approval_generation >= self.max_approval_rounds
                ):
                    # The action still needs a decision, but this step has
                    # exhausted its explicit durable approval rounds.  Fail
                    # before creating another wait so a provider that never
                    # observes a valid token cannot keep the run waiting
                    # forever.
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.failed",
                        step_id=step.step_id,
                        status="failed",
                        reason_code="approval_rounds_exhausted",
                        idempotency_key=f"{attempt_id}:approval-rounds-exhausted",
                        recorded_at=now,
                    )
                    return PostconditionResult("unknown", "approval_rounds_exhausted")
                # Waiting is not an execution: record it and stop, without
                # observing a postcondition the step never produced.  When a
                # host injected a WaitLedger, the evidence marker is written
                # first.  The two ledgers are not one transaction: a crash
                # between them leaves a marker without a wait and recovery
                # deliberately fails closed instead of redispatching.
                self._append_event(
                    plan_digest=plan.plan_digest,
                    event_type="step.awaiting_approval",
                    step_id=step.step_id,
                    execution_id=execution_id,
                    attempt_id=attempt_id,
                    attempt=attempt,
                    status="awaiting_approval",
                    reason_code=_failure_reason(error),
                    idempotency_key=f"{attempt_id}:awaiting-approval",
                    recorded_at=now,
                    wait_signal_name=(
                        _APPROVAL_WAIT_SIGNAL if self.wait_ledger is not None else None
                    ),
                    wait_generation=(
                        approval_generation
                        if self.wait_ledger is not None and approval_generation
                        else None
                    ),
                )
                if self.wait_ledger is not None:
                    from durable_wait import WaitCommitUncertain

                    try:
                        try:
                            wait = self.wait_ledger.wait_for_signal(
                                plan.run_id,
                                step.step_id,
                                _APPROVAL_WAIT_SIGNAL,
                                now=now,
                                deadline_at=step.deadline_at,
                                generation=approval_generation,
                            )
                        except WaitCommitUncertain:
                            # The append may have committed the record without
                            # publishing its head.  recover() only truncates
                            # bytes the head never committed; retrying the
                            # create for the same run/step/signal is idempotent
                            # and bounded to one attempt.
                            self.wait_ledger.recover()
                            wait = self.wait_ledger.wait_for_signal(
                                plan.run_id,
                                step.step_id,
                                _APPROVAL_WAIT_SIGNAL,
                                now=now,
                                deadline_at=step.deadline_at,
                                generation=approval_generation,
                            )
                    except Exception:
                        # Do not copy an external/storage exception into the
                        # evidence journal.  A persistent marker means every
                        # recovery is gated, and a failed creation has no safe
                        # fallback that could redispatch the action.
                        self._append_event(
                            plan_digest=plan.plan_digest,
                            event_type="loop.failed",
                            step_id=step.step_id,
                            status="failed",
                            reason_code="approval_wait_unavailable",
                            idempotency_key=f"{attempt_id}:approval-wait-unavailable",
                            recorded_at=now,
                        )
                        return PostconditionResult("unknown", "approval_wait_unavailable")
                    if wait.status != "waiting":
                        # This can only happen when a previous durable wait
                        # with this exact generation was already terminal
                        # (normally signalled).  Reusing it would make every
                        # resume redispatch the gateway forever.
                        self._append_event(
                            plan_digest=plan.plan_digest,
                            event_type="loop.failed",
                            step_id=step.step_id,
                            status="failed",
                            reason_code="approval_wait_already_resolved",
                            idempotency_key=f"{attempt_id}:approval-wait-resolved",
                            recorded_at=now,
                        )
                        return PostconditionResult("unknown", "approval_wait_already_resolved")
                return PostconditionResult("unknown", "awaiting_approval")
            except ActionNotExecuted as error:
                output = None
                denied = True
                # Refused before reaching the outside world: recorded separately.
                # R21: GovernanceDenied may carry a bounded, host-sanitized
                # reason (R20 pattern); other refusals stay reason-only.
                denial_detail = getattr(error, "detail", None)
                if not isinstance(denial_detail, str) or not denial_detail:
                    denial_detail = None
                self._append_event(
                    plan_digest=plan.plan_digest,
                    event_type="step.action_denied",
                    step_id=step.step_id,
                    execution_id=execution_id,
                    attempt_id=attempt_id,
                    attempt=attempt,
                    status="attempted",
                    reason_code=_failure_reason(error),
                    idempotency_key=f"{attempt_id}:action-denied",
                    recorded_at=now,
                    detail=denial_detail,
                )
            except BaseException as error:
                output = None
                # Record the failure itself: "action ran" and "action raised"
                # must be distinguishable in the evidence stream.
                self._append_event(
                    plan_digest=plan.plan_digest,
                    event_type="step.action_failed",
                    step_id=step.step_id,
                    execution_id=execution_id,
                    attempt_id=attempt_id,
                    attempt=attempt,
                    status="attempted",
                    reason_code=_failure_reason(error),
                    idempotency_key=f"{attempt_id}:action-failed",
                    recorded_at=now,
                )
            if isinstance(output, dict):
                output_digest = _digest(output)
        result = self._observe(step, attempt_id)
        if denied and result.verdict == "verified":
            # A refused action is never a verified commit, even if the world
            # already matches: this step's execution never happened.
            result = PostconditionResult("unknown", "action_not_executed")
        self._record_observation(
            plan,
            step,
            attempt,
            attempt_id,
            result,
            output_digest=output_digest,
            now=now,
        )
        return result

    def _execute(
        self,
        plan: AgentPlan,
        *,
        owner_id: str,
        now: int,
        current_policy_revision: str,
    ) -> LoopState:
        _id(owner_id, "owner_id")
        if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
            raise ValueError("now must be a positive integer")
        if now >= self.run_contract.deadline_at:
            raise ValueError("run deadline has expired")
        if not isinstance(current_policy_revision, str) or not current_policy_revision:
            raise ValueError("current policy revision is required")
        plan = self.admit(plan, current_policy_revision=current_policy_revision)
        expected_manifest = _manifest_for_plan(plan)
        resume_marker: int | None = None
        state = self._load_state(plan.plan_digest)
        if state is not None:
            with self._locked():
                events = self._read_locked()
                if not events or events[0].plan_step_manifest != expected_manifest:
                    raise ValueError("admitted plan manifest does not match supplied plan")
        if state is None:
            self._append_event(
                plan_digest=plan.plan_digest,
                event_type="plan.admitted",
                step_id="__plan__",
                plan_step_manifest=_manifest_for_plan(plan),
                status="admitted",
                reason_code="plan_admitted",
                idempotency_key=f"{plan.plan_digest}:admitted",
                recorded_at=now,
            )
            state = self._load_state(plan.plan_digest)
            assert state is not None
        if state.status == "finished":
            return state
        if state.status == "failed":
            raise ValueError("agent loop has already failed")
        if state.status == "admitted":
            self._append_event(
                plan_digest=plan.plan_digest,
                event_type="loop.started",
                step_id="__loop__",
                status="running",
                reason_code="loop_started",
                idempotency_key=f"{plan.plan_digest}:started",
                recorded_at=now,
            )
        elif state.status == "paused_unknown":
            resume_marker = state.sequence + 1
            self._append_event(
                plan_digest=plan.plan_digest,
                event_type="loop.started",
                step_id="__loop__",
                status="running",
                reason_code="loop_resumed_for_readback",
                idempotency_key=f"{plan.plan_digest}:resumed:{resume_marker}",
                recorded_at=now,
            )
        elif state.status == "awaiting_approval":
            waiting_step_id = state.current_step_id
            waiting_details = (
                state.steps.get(waiting_step_id) if waiting_step_id is not None else None
            )
            if waiting_details is None:
                raise ValueError("awaiting approval state has no current step")
            if waiting_details.get("wait_signal_name") is not None:
                # A durable signal does not authorize an action.  It merely
                # permits this loop to invoke the ordinary gateway again,
                # which must revalidate the approval token, caller, input
                # digest, policy revision, and expiry for the new ToolCall.
                decision = None
                failure_reason = "approval_wait_unavailable"
                wait_generation = waiting_details.get("wait_generation", 0)
                if self.wait_ledger is None:
                    failure_reason = "approval_wait_ledger_missing"
                else:
                    try:
                        decision = self.wait_ledger.poll(
                            plan.run_id,
                            waiting_step_id,
                            now=now,
                            generation=wait_generation,
                        )
                    except Exception:
                        decision = None
                if decision is None:
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.failed",
                        step_id=waiting_step_id,
                        status="failed",
                        reason_code=failure_reason,
                        idempotency_key=(
                            f"{plan.plan_digest}:{waiting_step_id}:approval-wait-{failure_reason}"
                        ),
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
                waiting_step = next(
                    (step for step in plan.steps if step.step_id == waiting_step_id),
                    None,
                )
                if (
                    waiting_step is None
                    or decision.kind != "signal"
                    or decision.signal_name != waiting_details["wait_signal_name"]
                    or decision.generation != wait_generation
                    or decision.deadline_at != waiting_step.deadline_at
                ):
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.failed",
                        step_id=waiting_step_id,
                        status="failed",
                        reason_code="approval_wait_unavailable",
                        idempotency_key=(
                            f"{plan.plan_digest}:{waiting_step_id}:approval-wait-unavailable"
                        ),
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
                if decision.status == "waiting":
                    return state
                if decision.status == "timed_out":
                    failure_reason = "approval_wait_timed_out"
                elif decision.status == "cancelled":
                    failure_reason = "approval_wait_cancelled"
                elif decision.status != "signalled":
                    failure_reason = "approval_wait_unavailable"
                if failure_reason != "approval_wait_unavailable" or decision.status != "signalled":
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.failed",
                        step_id=waiting_step_id,
                        status="failed",
                        reason_code=failure_reason,
                        idempotency_key=(
                            f"{plan.plan_digest}:{waiting_step_id}:approval-wait-{failure_reason}"
                        ),
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
            resume_marker = state.sequence + 1
            self._append_event(
                plan_digest=plan.plan_digest,
                event_type="loop.started",
                step_id="__loop__",
                status="running",
                reason_code="loop_resumed_for_approval",
                idempotency_key=f"{plan.plan_digest}:resumed:{resume_marker}",
                recorded_at=now,
            )

        for step in plan.steps:
            state = self._load_state(plan.plan_digest)
            assert state is not None
            details = state.steps.get(step.step_id)
            if details is not None and details["status"] == "verified_committed":
                continue
            # A refused attempt never reached the outside world, so read-back
            # cannot stand in for it: fall through and re-dispatch within the
            # attempt budget instead of trusting an observation.
            if (
                details is not None
                and details["status"] in {"attempted", "paused_unknown"}
                and not details.get("denied")
            ):
                result = self._run_attempt(
                    plan,
                    step,
                    details["attempt"],
                    now=now,
                    observe_only=True,
                    existing_attempt_id=details["attempt_id"],
                )
                if result.verdict == "unknown":
                    # A repeated resume must still record that it happened;
                    # otherwise the run sits in "running" with no closing event.
                    pause_key = f"{details['attempt_id']}:paused"
                    if resume_marker is not None:
                        pause_key = f"{pause_key}:resume-{resume_marker}"
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.paused",
                        step_id=step.step_id,
                        execution_id=details["execution_id"],
                        attempt_id=details["attempt_id"],
                        attempt=details["attempt"],
                        status="paused_unknown",
                        reason_code=result.reason_code,
                        idempotency_key=pause_key,
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
                if result.verdict == "verified":
                    continue
                details = self._load_state(plan.plan_digest).steps[step.step_id]  # type: ignore[union-attr]
            attempt = details["attempt"] + 1 if details is not None else 1
            waited = details.get("waits", 0) if details is not None else 0
            executed = (details["attempt"] - waited) if details is not None else 0
            while executed < step.max_attempts:
                if now >= step.deadline_at:
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.failed",
                        step_id=step.step_id,
                        status="failed",
                        reason_code="step_deadline_expired",
                        idempotency_key=f"{plan.plan_digest}:{step.step_id}:deadline-failed",
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
                result = self._run_attempt(
                    plan,
                    step,
                    attempt,
                    now=now,
                    approval_generation=waited,
                )
                if result.verdict == "verified":
                    break
                if result.verdict == "unknown":
                    current = self._load_state(plan.plan_digest)
                    if current is not None and current.status == "failed":
                        return current
                    if current.steps[step.step_id]["status"] == "awaiting_approval":
                        # Waiting is not an execution: keep the budget untouched.
                        return current
                    attempt_id = f"{self._execution_id(step)}:attempt-{attempt}"
                    self._append_event(
                        plan_digest=plan.plan_digest,
                        event_type="loop.paused",
                        step_id=step.step_id,
                        execution_id=self._execution_id(step),
                        attempt_id=attempt_id,
                        attempt=attempt,
                        status="paused_unknown",
                        reason_code=result.reason_code,
                        idempotency_key=f"{attempt_id}:paused",
                        recorded_at=now,
                    )
                    return self._load_state(plan.plan_digest)  # type: ignore[return-value]
                attempt += 1
                executed += 1
            else:
                self._append_event(
                    plan_digest=plan.plan_digest,
                    event_type="loop.failed",
                    step_id=step.step_id,
                    status="failed",
                    reason_code="max_attempts_exhausted",
                    idempotency_key=f"{plan.plan_digest}:{step.step_id}:attempts-exhausted",
                    recorded_at=now,
                )
                return self._load_state(plan.plan_digest)  # type: ignore[return-value]

        self._append_event(
            plan_digest=plan.plan_digest,
            event_type="loop.finished",
            step_id="__loop__",
            status="finished",
            reason_code="all_postconditions_verified",
            idempotency_key=f"{plan.plan_digest}:finished",
            recorded_at=now,
        )
        return self._load_state(plan.plan_digest)  # type: ignore[return-value]

    def run(
        self,
        plan: AgentPlan,
        *,
        owner_id: str,
        now: int,
        current_policy_revision: str,
    ) -> LoopState:
        with self._execution_locked():
            return self._execute(
                plan,
                owner_id=owner_id,
                now=now,
                current_policy_revision=current_policy_revision,
            )

    def resume(
        self,
        plan: AgentPlan,
        *,
        owner_id: str,
        now: int,
        current_policy_revision: str,
    ) -> LoopState:
        with self._execution_locked():
            return self._execute(
                plan,
                owner_id=owner_id,
                now=now,
                current_policy_revision=current_policy_revision,
            )

    def state(self, plan_digest: str) -> LoopState:
        _digest_field(plan_digest, "plan_digest")
        state = self._load_state(plan_digest)
        if state is None:
            raise ValueError("agent loop has no evidence history")
        return state
