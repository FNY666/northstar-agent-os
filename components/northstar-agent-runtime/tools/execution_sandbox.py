"""Deterministic execution-sandbox policy and admission primitives.

This module does not launch bwrap, OCI, gVisor, or microVM. It compiles an
immutable capability policy and verifies host-produced evidence before an
executor is allowed to start. The host adapter remains responsible for actual
enforcement and must never treat this module as proof that isolation exists.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from tools.deterministic_kernel import SandboxPlan
from tools.sandbox_evidence import EvidenceError, SandboxEvidence, verify_evidence

POLICY_SCHEMA = "northstar.execution-sandbox-policy.v1"
EVIDENCE_SCHEMA = "northstar.execution-sandbox-evidence.v1"
_RECEIPT_SCHEMA = "northstar.execution-sandbox-admission.v1"
_ALLOWED_BACKENDS = frozenset({"bwrap", "oci", "gvisor", "microvm"})
_CAPABILITIES = frozenset({
    "user_namespace",
    "mount_namespace",
    "pid_namespace",
    "ipc_namespace",
    "network_namespace",
    "landlock",
    "seccomp",
    "cgroup_v2",
    "no_new_privs",
    "readonly_workspace",
    "no_inherited_fds",
})


class ExecutionSandboxError(ValueError):
    """Base class for invalid policy, evidence, or admission state."""


class SandboxPolicyError(ExecutionSandboxError):
    pass


class SandboxEvidenceError(ExecutionSandboxError):
    pass


class SandboxAdmissionError(ExecutionSandboxError):
    pass


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ExecutionSandboxError("value is not canonical JSON") from exc


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\n" in value:
        raise SandboxPolicyError(f"{field} must be a non-empty single-line string")
    return value


def _bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise SandboxPolicyError(f"{field} must be boolean")
    return value


def _digest_text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != len("sha256:") + 64
        or not value.startswith("sha256:")
        or any(char not in "0123456789abcdef" for char in value[7:])
    ):
        raise SandboxEvidenceError(f"{field} must be a lowercase sha256 digest")
    return value


def _capability_map(value: Any, *, error_type: type[ExecutionSandboxError]) -> dict[str, bool]:
    if not isinstance(value, Mapping) or set(value) != _CAPABILITIES:
        raise error_type("capabilities must contain exactly the supported capability names")
    result: dict[str, bool] = {}
    for name, enabled in value.items():
        if not isinstance(name, str) or name not in _CAPABILITIES or not isinstance(enabled, bool):
            raise error_type("capabilities must map supported names to booleans")
        result[name] = enabled
    return {name: result[name] for name in sorted(result)}


@dataclass(frozen=True)
class IsolationPolicy:
    """Immutable required/optional isolation capability matrix."""

    allowed_backends: tuple[str, ...] = ("bwrap", "oci", "gvisor", "microvm")
    require_os_isolation: bool = True
    required_capabilities: tuple[str, ...] = (
        "user_namespace",
        "mount_namespace",
        "pid_namespace",
        "network_namespace",
        "seccomp",
        "cgroup_v2",
        "no_new_privs",
        "readonly_workspace",
        "no_inherited_fds",
    )
    optional_capabilities: tuple[str, ...] = ("ipc_namespace", "landlock")

    def __post_init__(self) -> None:
        if not self.allowed_backends or any(
            not isinstance(item, str) or item not in _ALLOWED_BACKENDS
            for item in self.allowed_backends
        ):
            raise SandboxPolicyError("allowed_backends must use approved OS-isolation backends")
        if len(set(self.allowed_backends)) != len(self.allowed_backends):
            raise SandboxPolicyError("allowed_backends must not contain duplicates")
        _bool(self.require_os_isolation, "require_os_isolation")
        required = set(self.required_capabilities)
        optional = set(self.optional_capabilities)
        if not required or not required.issubset(_CAPABILITIES):
            raise SandboxPolicyError("required_capabilities contains an unsupported capability")
        if not optional.issubset(_CAPABILITIES):
            raise SandboxPolicyError("optional_capabilities contains an unsupported capability")
        if required & optional:
            raise SandboxPolicyError("a capability cannot be both required and optional")

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": POLICY_SCHEMA,
            "allowed_backends": list(self.allowed_backends),
            "require_os_isolation": self.require_os_isolation,
            "required_capabilities": sorted(self.required_capabilities),
            "optional_capabilities": sorted(self.optional_capabilities),
        }

    @property
    def digest(self) -> str:
        return _digest(self.as_dict())

    def compile(self, plan: SandboxPlan) -> "ExecutionSandboxPlan":
        if not isinstance(plan, SandboxPlan):
            raise SandboxPolicyError("plan must be a SandboxPlan")
        data = {
            "schema": "northstar.execution-sandbox-plan.v1",
            "base_plan": plan.as_dict(),
            "isolation_policy": self.as_dict(),
            "isolation_policy_digest": self.digest,
        }
        return ExecutionSandboxPlan(data=data, digest=_digest(data))


@dataclass(frozen=True)
class ExecutionSandboxPlan:
    data: dict[str, Any]
    digest: str

    @property
    def base_plan_digest(self) -> str:
        return self.data["base_plan"]["plan_digest"]

    @property
    def isolation_policy_digest(self) -> str:
        return self.data["isolation_policy_digest"]

    def as_dict(self) -> dict[str, Any]:
        return {**self.data, "execution_plan_digest": self.digest}


@dataclass(frozen=True)
class ExecutionSandboxEvidence:
    sandbox_evidence: SandboxEvidence
    isolation_policy_digest: str
    capabilities: dict[str, bool]
    evidence_digest: str

    def as_dict(self) -> dict[str, Any]:
        body = {
            "schema": EVIDENCE_SCHEMA,
            "sandbox_evidence": self.sandbox_evidence.as_dict(),
            "isolation_policy_digest": self.isolation_policy_digest,
            "capabilities": dict(sorted(self.capabilities.items())),
        }
        return {**body, "evidence_digest": _digest(body)}


def evidence_for(
    policy: IsolationPolicy,
    sandbox_raw: Mapping[str, Any],
    capabilities: Mapping[str, bool],
) -> dict[str, Any]:
    """Create a canonical wrapper around host-produced sandbox evidence.

    This helper only serializes facts. It does not assert that the host really
    enforced them; callers must still use :func:`admit_execution`.
    """
    try:
        sandbox = SandboxEvidence.from_dict(sandbox_raw)
    except EvidenceError as exc:
        raise SandboxEvidenceError(str(exc)) from exc
    normalized = _capability_map(capabilities, error_type=SandboxEvidenceError)
    body = {
        "schema": EVIDENCE_SCHEMA,
        "sandbox_evidence": sandbox.as_dict(),
        "isolation_policy_digest": policy.digest,
        "capabilities": normalized,
    }
    return {**body, "evidence_digest": _digest(body)}


def _parse_evidence(raw: Mapping[str, Any]) -> ExecutionSandboxEvidence:
    if not isinstance(raw, Mapping) or set(raw) != {
        "schema", "sandbox_evidence", "isolation_policy_digest", "capabilities", "evidence_digest"
    }:
        raise SandboxEvidenceError("execution sandbox evidence has unknown or missing fields")
    if raw["schema"] != EVIDENCE_SCHEMA:
        raise SandboxEvidenceError("execution sandbox evidence schema is invalid")
    expected = {key: raw[key] for key in raw if key != "evidence_digest"}
    if raw["evidence_digest"] != _digest(expected):
        raise SandboxEvidenceError("execution sandbox evidence digest mismatch")
    try:
        sandbox = SandboxEvidence.from_dict(raw["sandbox_evidence"])
    except EvidenceError as exc:
        raise SandboxEvidenceError(str(exc)) from exc
    policy_digest = _digest_text(raw["isolation_policy_digest"], "isolation_policy_digest")
    capabilities = _capability_map(raw["capabilities"], error_type=SandboxEvidenceError)
    return ExecutionSandboxEvidence(sandbox, policy_digest, capabilities, raw["evidence_digest"])


@dataclass(frozen=True)
class SandboxAdmission:
    schema: str
    execution_plan_digest: str
    isolation_policy_digest: str
    sandbox_evidence_digest: str
    status: str
    admission_digest: str

    def as_dict(self) -> dict[str, str]:
        body = {
            "schema": self.schema,
            "execution_plan_digest": self.execution_plan_digest,
            "isolation_policy_digest": self.isolation_policy_digest,
            "sandbox_evidence_digest": self.sandbox_evidence_digest,
            "status": self.status,
        }
        return {**body, "admission_digest": self.admission_digest}


def admit_execution(
    execution_plan: ExecutionSandboxPlan,
    evidence: Mapping[str, Any],
) -> SandboxAdmission:
    """Return a durable admission receipt only when every required gate passes."""
    if not isinstance(execution_plan, ExecutionSandboxPlan):
        raise SandboxAdmissionError("execution_plan must be an ExecutionSandboxPlan")
    try:
        base_plan = SandboxPlan(
            data=execution_plan.data["base_plan"].copy(),
            digest=execution_plan.base_plan_digest,
        )
        policy_raw = execution_plan.data["isolation_policy"]
        if policy_raw.get("schema") != POLICY_SCHEMA:
            raise SandboxAdmissionError("execution plan policy schema is invalid")
        policy = IsolationPolicy(
            allowed_backends=tuple(policy_raw["allowed_backends"]),
            require_os_isolation=policy_raw["require_os_isolation"],
            required_capabilities=tuple(policy_raw["required_capabilities"]),
            optional_capabilities=tuple(policy_raw["optional_capabilities"]),
        )
        if policy.digest != execution_plan.isolation_policy_digest:
            raise SandboxAdmissionError("execution plan policy digest mismatch")
        if _digest(execution_plan.data) != execution_plan.digest:
            raise SandboxAdmissionError("execution plan digest mismatch")
    except (KeyError, TypeError, ValueError) as exc:
        raise SandboxAdmissionError("execution plan is malformed") from exc

    parsed = _parse_evidence(evidence)
    if parsed.isolation_policy_digest != policy.digest:
        raise SandboxAdmissionError("evidence policy digest does not match execution plan")
    if parsed.sandbox_evidence.plan_digest != base_plan.digest:
        raise SandboxAdmissionError("sandbox evidence plan digest does not match base plan")
    if parsed.sandbox_evidence.backend not in policy.allowed_backends:
        raise SandboxAdmissionError("sandbox backend is not allowed by isolation policy")
    try:
        verify_evidence(
            base_plan,
            parsed.sandbox_evidence.as_dict(),
            require_os_isolation=policy.require_os_isolation,
        )
    except EvidenceError as exc:
        raise SandboxAdmissionError(str(exc)) from exc
    for capability in policy.required_capabilities:
        if parsed.capabilities.get(capability) is not True:
            raise SandboxAdmissionError(f"required isolation capability is not evidenced: {capability}")

    body = {
        "schema": _RECEIPT_SCHEMA,
        "execution_plan_digest": execution_plan.digest,
        "isolation_policy_digest": policy.digest,
        "sandbox_evidence_digest": parsed.evidence_digest,
        "status": "admitted",
    }
    return SandboxAdmission(**body, admission_digest=_digest(body))


__all__ = [
    "EVIDENCE_SCHEMA",
    "ExecutionSandboxError",
    "ExecutionSandboxEvidence",
    "ExecutionSandboxPlan",
    "IsolationPolicy",
    "POLICY_SCHEMA",
    "SandboxAdmission",
    "SandboxAdmissionError",
    "SandboxEvidenceError",
    "SandboxPolicyError",
    "admit_execution",
    "evidence_for",
]
