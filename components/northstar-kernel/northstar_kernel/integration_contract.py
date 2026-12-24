"""KERNEL-INTEGRATION-01: process-contract shadow boundary.

This module is deliberately a wire-format adapter, not a scheduler or policy
layer.  It reuses ``northstar.kernel.process.v1`` and only adds an integration
 envelope carrying the source SHA and a canonical request digest.  The native
x86_64 kernel currently exposes an agent/capability contract rather than a
process ABI; this boundary therefore stays executable offline until such an ABI
exists.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

from .kernel_contract import (
    SCHEMA as PROCESS_SCHEMA,
    STATES,
    IsolationPolicy,
    KernelContractError,
    ProcessRecord,
    ProcessSpec,
    ResourceLimits,
)

INTEGRATION_SCHEMA = "northstar.kernel.integration.v1"
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REQUEST_FIELDS = frozenset({"schema", "source_sha", "request_sha", "process"})
_OBSERVATION_FIELDS = frozenset({"schema", "source_sha", "request_sha", "state", "process"})


class IntegrationContractError(ValueError):
    """A malformed or cross-layer-inconsistent integration envelope."""


def canonical_json(value: Any) -> bytes:
    """Serialize only JSON values with one deterministic representation."""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise IntegrationContractError(f"value is not canonical JSON: {error}") from error


def _sha256(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value)).hexdigest()


def _source_sha(value: Any) -> str:
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value):
        raise IntegrationContractError("source_sha must be a lowercase 40-hex commit SHA")
    return value


def _process_from_dict(value: Any) -> ProcessSpec:
    if not isinstance(value, Mapping):
        raise IntegrationContractError("process must be an object")
    required = {"schema", "argv", "cwd", "timeout_seconds", "priority", "labels", "resources", "isolation"}
    if set(value) != required:
        raise IntegrationContractError("process fields must exactly match northstar.kernel.process.v1")
    if value["schema"] != PROCESS_SCHEMA:
        raise IntegrationContractError("process schema is invalid")
    resources_raw = value["resources"]
    if resources_raw is None:
        resources = None
    elif isinstance(resources_raw, Mapping):
        resources = ResourceLimits(**dict(resources_raw))
    else:
        raise IntegrationContractError("process.resources must be an object or null")
    isolation_raw = value["isolation"]
    if isolation_raw is None:
        isolation = None
    elif isinstance(isolation_raw, Mapping):
        isolation = IsolationPolicy(**dict(isolation_raw))
    else:
        raise IntegrationContractError("process.isolation must be an object or null")
    try:
        return ProcessSpec(
            argv=value["argv"],
            cwd=value["cwd"],
            timeout_seconds=value["timeout_seconds"],
            priority=value["priority"],
            labels=value["labels"],
            resources=resources,
            isolation=isolation,
        )
    except KernelContractError as error:
        raise IntegrationContractError(str(error)) from error


def request_sha(spec: ProcessSpec) -> str:
    if not isinstance(spec, ProcessSpec):
        raise IntegrationContractError("spec must be a ProcessSpec")
    return _sha256({"schema": PROCESS_SCHEMA, "process": spec.as_dict()})


def make_request(spec: ProcessSpec, *, source_sha: str) -> dict[str, Any]:
    """Build the sole integration request; no policy or business choice occurs."""
    source_sha = _source_sha(source_sha)
    process = spec.as_dict()
    return {
        "schema": INTEGRATION_SCHEMA,
        "source_sha": source_sha,
        "request_sha": request_sha(spec),
        "process": process,
    }


def validate_request(value: Any) -> ProcessSpec:
    """Validate envelope, canonical hash and process contract fail-closed."""
    if not isinstance(value, Mapping) or set(value) != _REQUEST_FIELDS:
        raise IntegrationContractError("request fields are not the unified contract")
    _source_sha(value["source_sha"])
    if value["schema"] != INTEGRATION_SCHEMA:
        raise IntegrationContractError("integration schema is invalid")
    spec = _process_from_dict(value["process"])
    expected = request_sha(spec)
    if value["request_sha"] != expected or not _DIGEST_RE.fullmatch(value["request_sha"]):
        raise IntegrationContractError("request_sha does not match canonical process bytes")
    return spec


def adapt_record(record: ProcessRecord, request: Mapping[str, Any]) -> dict[str, Any]:
    """Map an observed record to the envelope; never adjudicate its outcome."""
    if not isinstance(record, ProcessRecord):
        raise IntegrationContractError("record must be a ProcessRecord")
    spec = validate_request(request)
    if record.spec.as_dict() != spec.as_dict():
        raise IntegrationContractError("observation process does not match request")
    return {
        "schema": INTEGRATION_SCHEMA,
        "source_sha": request["source_sha"],
        "request_sha": request["request_sha"],
        "state": record.state,
        "process": record.spec.as_dict(),
    }


def validate_observation(value: Any, request: Mapping[str, Any]) -> None:
    """Check only contract invariants on a shadow observation."""
    validate_request(request)
    if not isinstance(value, Mapping) or set(value) != _OBSERVATION_FIELDS:
        raise IntegrationContractError("observation fields are not the unified contract")
    if value["schema"] != INTEGRATION_SCHEMA or value["source_sha"] != request["source_sha"]:
        raise IntegrationContractError("observation identity does not match request")
    if value["request_sha"] != request["request_sha"]:
        raise IntegrationContractError("observation request_sha does not match request")
    if value["state"] not in STATES:
        raise IntegrationContractError("observation state is invalid")
    observed_spec = _process_from_dict(value["process"])
    if observed_spec.as_dict() != request["process"]:
        raise IntegrationContractError("observation process drifted from request")


def shadow_submit(
    request: Mapping[str, Any],
    submit: Callable[[ProcessSpec], ProcessRecord],
) -> dict[str, Any]:
    """Validate, submit, and adapt; the callback owns execution semantics."""
    spec = validate_request(request)
    return adapt_record(submit(spec), request)


__all__ = [
    "INTEGRATION_SCHEMA",
    "IntegrationContractError",
    "adapt_record",
    "canonical_json",
    "make_request",
    "request_sha",
    "shadow_submit",
    "validate_observation",
    "validate_request",
]
