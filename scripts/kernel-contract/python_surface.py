#!/usr/bin/env python3
"""The Python surface's adapter for the kernel-boundary conformance suite.

The Python host is **not** changed by this slice.  This adapter runs the
host's own validators and reports the outcome under the contract's
**reason codes**.

The mapping is mechanical: each contract code is tied to the exact prose the
Python surface already produces.  If the Python side changes a message, the
mapping stops matching and the case is reported as a MISMATCH rather than
silently passing -- that is the property that makes the suite a measurement
rather than a restatement.

Prose that the registry does not cover is reported as
``unmapped``, which the runner counts as a mismatch.  A refusal the
contract has no code for is a gap in the registry, not a pass.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HOST_ROOT = ROOT / "components" / "northstar-host"
CONTRACT_ROOT = ROOT / "components" / "northstar-run-contract"
for path in (str(HOST_ROOT), str(CONTRACT_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

import authorization as A  # noqa: E402
import binding as B  # noqa: E402
import contract as C  # noqa: E402
import policy as P  # noqa: E402

CONTRACT_VERSION = "northstar.kernel.contract.v1"


#: The contract version rule, implemented once so every surface applies the
#: same rule in the same order.
def check_contract_version(value: Any) -> list[str]:
    if not isinstance(value, dict) or "contract_version" not in value:
        return ["contract_version_missing"]
    raw = value["contract_version"]
    if not isinstance(raw, str):
        return ["contract_version_malformed"]
    if raw == "":
        return ["contract_version_missing"]
    if raw != CONTRACT_VERSION:
        return ["contract_version_unsupported"]
    return []


def _raise(callable_, *args, **kwargs) -> list[str]:
    """Run the call; return the contract codes for what it did."""
    try:
        callable_(*args, **kwargs)
    except ValueError as error:
        return [code for code in CODE_BY_MESSAGE.get(str(error), [])]
    return []


#: Prose whose code DEPENDS on which operation produced it.  The host's
#: policy builder reuses the contract's id rule and the authorization
#: validator's wildcard prose, so the same sentence means a different
#: refusal depending on the caller.  The mapping is therefore scoped by
#: operation rather than by prose alone.
CODE_BY_OPERATION: dict[str, dict[str, list[str]]] = {
    "host_policy": {
        "wildcard actor_id is not permitted": ["policy_wildcard_actor"],
        "wildcard capabilities are not permitted": ["policy_wildcard_capability"],
    },
    "validate_authorization": {
        "wildcard capabilities are not permitted": ["capabilities_wildcard"],
    },
}


#: The prose the Python surface produces, mapped to contract codes.
#:
#: Every entry is (exact message, code).  A message that is not here is
#: reported as unmapped, which is a failure.
CODE_BY_MESSAGE: dict[str, list[str]] = {}

#: Messages the Python side emits with an INDEX in them, e.g.
#: ``capabilities[3] must be a non-empty string``.  These are matched by
#: regex, because two different codes share the ``capabilities[`` prefix
#: and a bare prefix would map them to the same code.
CODE_BY_PATTERN: list[tuple[re.Pattern[str], str]] = []


def _register(message: str, code: str) -> None:
    CODE_BY_MESSAGE.setdefault(message, []).append(code)


def _register_pattern(pattern: str, code: str) -> None:
    CODE_BY_PATTERN.append((re.compile(pattern), code))


# --- request / authorization / binding shape ------------------------------
_register("request must be an object", "request_not_object")
_register("authorization must be an object", "authorization_not_object")
_register("binding must be an object", "binding_not_object")
_register_pattern(r"^unknown request fields: ", "unknown_field")
_register_pattern(r"^unknown authorization fields: ", "unknown_field")
_register_pattern(r"^unknown binding fields: ", "unknown_field")

# --- schema version -------------------------------------------------------
_register("schema_version must be northstar.run.v1", "schema_version_mismatch")
_register(
    "schema_version must be northstar.authorization.v1", "schema_version_mismatch"
)

# --- identifiers -----------------------------------------------------------
for _field in ("run_id", "actor_id", "workspace_id", "parent_run_id"):
    _register("%s must be a non-empty string" % _field, "id_invalid")
    _register("%s is too long" % _field, "id_too_long")
    _register("%s must not contain whitespace, /, or \\" % _field, "id_invalid")
    _register("wildcard %s is not permitted" % _field, "id_wildcard")

# --- prompt / task kind / timeout -----------------------------------------
_register("task_kind is not permitted", "task_kind_not_permitted")
_register("prompt must be a non-empty string", "prompt_invalid")
_register("prompt exceeds maximum size", "prompt_too_long")
_register("timeout_ms must be an integer", "timeout_not_integer")
_register("timeout_ms is outside the permitted range", "timeout_out_of_range")

# --- capabilities ----------------------------------------------------------
_register("requested_capabilities must be a list", "capabilities_not_list")
_register("requested_capabilities has too many entries", "capabilities_too_many")
_register("capabilities must be a list", "capabilities_not_list")
_register("capabilities has too many entries", "capabilities_too_many")
_register("capability must be a non-empty string", "capability_not_string")
_register("capability is too long", "capability_too_long")
_register_pattern(r"^duplicate requested capability: ", "capability_duplicate")
_register_pattern(r"^duplicate capability: ", "capability_duplicate")
_register_pattern(r"^capabilities\[\d+\] must be a non-empty string$", "capability_not_string")
_register_pattern(r"^capabilities\[\d+\] is too long$", "capability_too_long")
_register_pattern(r"^requested_capabilities\[\d+\] must be a non-empty string$", "capability_not_string")
_register_pattern(r"^requested_capabilities\[\d+\] is too long$", "capability_too_long")

# --- policy-specific prose ------------------------------------------------
# The host's policy builder reuses the contract's id rule for the actor id,
# so a wildcard actor is refused as ``wildcard actor_id is not permitted``
# -- NOT as the policy code.  The registry records what the code IS, and
# this surface's answer is the id code; the contract's §5.1 note on
# overlapping vocabularies explains why that is not a contradiction.
_register_pattern(r"^duplicate policy capability: ", "policy_duplicate_capability")
_register_pattern(r"^wildcard actor_id is not permitted", "id_wildcard")

# --- expires_at ------------------------------------------------------------
_register("expires_at must be an integer", "expires_at_not_integer")
_register("expires_at must be positive", "expires_at_not_positive")

# --- revision --------------------------------------------------------------
# ``policy.validate_revision`` has its OWN prose, distinct from the
# contract's id rule.  A revision is a policy document identity, so a
# revision error is a revision code, not an id code.
_register("policy revision must be a string", "revision_not_string")
_register("policy revision must be a non-empty string", "revision_invalid")
_register("policy revision is too long", "revision_too_long")
_register("policy revision must not contain whitespace, /, or \\", "revision_invalid")

# --- policy schema version -------------------------------------------------
_register_pattern(r"^policy schema_version must be a string", "schema_version_malformed")
_register_pattern(r"^unsupported policy schema_version ", "schema_version_mismatch")

# --- host policy -----------------------------------------------------------
_register("actor_capabilities must be a mapping", "policy_actor_capabilities_not_mapping")
_register("wildcard actors are not permitted", "policy_wildcard_actor")
_register("actor capabilities must be an iterable of names", "policy_capabilities_not_iterable")
_register("actor capabilities must be iterable", "policy_capabilities_not_iterable")
_register("duplicate policy capability: ", "policy_duplicate_capability")

# --- codec -----------------------------------------------------------------
_register("invalid base64url segment", "base64url_segment_invalid")
_register("invalid base64url padding", "base64url_padding_invalid")

# --- misc ------------------------------------------------------------------
_register("secret must be non-empty bytes", "secret_invalid")
_register("authorization payload must be an object", "authorization_not_object")
_register("binding payload must be an object", "binding_not_object")
_register("authorization payload is not valid JSON", "json_invalid")
_register("binding payload is not valid JSON", "json_invalid")


def _prefix_codes(messages: list[str], op: str = "") -> list[str]:
    """Map a list of Python error strings to contract codes.

    The Python side sometimes emits a *prefixed* message (for example
    ``capabilities[0] must be a non-empty string``).  Those are matched by
    prefix against the registered prefix table, longest prefix first.
    """
    scoped = CODE_BY_OPERATION.get(op, {})
    codes: list[str] = []
    for message in messages:
        mapped = scoped.get(message) or CODE_BY_MESSAGE.get(message)
        if mapped is None:
            for pattern, code in CODE_BY_PATTERN:
                if pattern.search(message):
                    mapped = [code]
                    break
        if mapped is None:
            codes.append("unmapped:" + message)
        else:
            codes.extend(mapped)
    return codes


def evaluate(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one conformance case against the Python surface."""
    kind = case["kind"]
    op = case["op"]
    payload = case["input"]

    if op == "check_contract_version":
        codes = check_contract_version(payload)
        return {"kind": "refuse" if codes else "accept", "codes": codes}

    if op == "validate_run_request":
        validation = C.validate_run_request(payload)
        if validation.ok:
            return {"kind": "accept", "codes": []}
        return {"kind": "refuse", "codes": _prefix_codes(list(validation.errors), op)}

    if op == "validate_authorization":
        errors = list(A._validate_authorization(payload))
        if not errors:
            return {"kind": "accept", "codes": []}
        return {"kind": "refuse", "codes": _prefix_codes(errors, op)}

    if op == "validate_binding":
        errors = list(B._validate_binding(payload))
        if not errors:
            return {"kind": "accept", "codes": []}
        return {"kind": "refuse", "codes": _prefix_codes(errors, op)}

    if op == "validate_revision":
        errors = list(P.validate_revision(payload))
        if not errors:
            return {"kind": "accept", "codes": []}
        return {"kind": "refuse", "codes": _prefix_codes(errors, op)}

    if op == "host_policy":
        try:
            A.HostPolicy.from_mapping(payload["revision"], payload["actor_capabilities"])
        except ValueError as error:
            return {"kind": "refuse", "codes": _prefix_codes([str(error)], op)}
        return {"kind": "accept", "codes": []}

    if op == "base64url_decode":
        try:
            A._decode(payload)
        except ValueError as error:
            return {"kind": "refuse", "codes": _prefix_codes([str(error)], op)}
        return {"kind": "accept", "codes": []}

    if op == "base64url_encode":
        A._encode(payload.encode("utf-8") if isinstance(payload, str) else payload)
        return {"kind": "accept", "codes": []}

    if op == "canonical_json":
        if not isinstance(payload, dict):
            return {"kind": "refuse", "codes": ["canonical_json_not_object"]}
        A._canonical_json(payload)
        return {"kind": "accept", "codes": []}

    return {"kind": "not_implemented", "codes": []}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        case = json.loads(line)
        result = evaluate(case)
        sys.stdout.write(
            json.dumps(
                {"id": case["id"], "result": result},
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
