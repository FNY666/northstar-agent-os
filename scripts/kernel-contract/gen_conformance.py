#!/usr/bin/env python3
"""Generate the kernel-boundary conformance vectors.

The vectors are the machine-readable half of
``docs/contracts/kernel-boundary-contract.md``.  Every case names an
operation, a surface, an input, and an EXPECTED outcome: accept, refuse
by a named reason code, or not-implemented.

The point of the suite is that a surface's answer is compared against a
**name**, never against another surface's prose.  Two surfaces that word a
refusal differently still agree when the codes match; two surfaces that
return the same prose under different codes disagree.

Generation is separate from running on purpose: the runner must be able to
run a file it did not write, and the file must be reproducible byte for
byte so that a diff is meaningful.

Usage::

    python3 scripts/kernel-contract/gen_conformance.py > conformance.v1.jsonl
"""
from __future__ import annotations

import json
import sys

CONTRACT_VERSION = "northstar.kernel.contract.v1"

#: The run request the authorization cases are built around.
BASE_RUN = {
    "schema_version": "northstar.run.v1",
    "run_id": "run-001",
    "actor_id": "actor-001",
    "workspace_id": "ws-001",
    "task_kind": "research",
    "prompt": "hello",
    "timeout_ms": 5000,
    "requested_capabilities": ["read"],
    "parent_run_id": None,
}

#: A well-formed authorization document.
BASE_AUTH = {
    "schema_version": "northstar.authorization.v1",
    "actor_id": "actor-001",
    "run_id": "run-001",
    "workspace_id": "ws-001",
    "capabilities": ["read"],
    "policy_revision": "rev-001",
    "expires_at": 1700000000,
}

#: A well-formed binding document.  The binding's field set is its OWN,
#: smaller than the run request's: schema_version, run_id, actor_id,
#: workspace_id, expires_at.
BASE_BINDING = {
    "schema_version": "northstar.run.v1",
    "run_id": "run-001",
    "actor_id": "actor-001",
    "workspace_id": "ws-001",
    "expires_at": 1700000000,
}


def run(**overrides):
    value = dict(BASE_RUN)
    value.update(overrides)
    return value


def auth(**overrides):
    value = dict(BASE_AUTH)
    value.update(overrides)
    return value


def case(case_id, kind, op, surface, input_, expect):
    return {
        "id": case_id,
        "kind": kind,
        "op": op,
        "surface": surface,
        "input": input_,
        "expect": expect,
    }


def accept(*codes):
    return {"kind": "accept", "codes": list(codes)}


def refuse(*codes):
    return {"kind": "refuse", "codes": list(codes)}


def not_implemented():
    return {"kind": "not_implemented"}


def build() -> list[dict]:
    cases: list[dict] = []

    # ------------------------------------------------------------------
    # contract_version: the boundary version field itself.
    # ------------------------------------------------------------------
    cases.append(case(
        "contract-version.missing",
        "contract_version",
        "check_contract_version",
        "python-host",
        {},
        refuse("contract_version_missing"),
    ))
    cases.append(case(
        "contract-version.empty",
        "contract_version",
        "check_contract_version",
        "python-host",
        {"contract_version": ""},
        refuse("contract_version_missing"),
    ))
    cases.append(case(
        "contract-version.malformed",
        "contract_version",
        "check_contract_version",
        "python-host",
        {"contract_version": 1},
        refuse("contract_version_malformed"),
    ))
    cases.append(case(
        "contract-version.unsupported",
        "contract_version",
        "check_contract_version",
        "python-host",
        {"contract_version": "northstar.kernel.contract.v99"},
        refuse("contract_version_unsupported"),
    ))
    cases.append(case(
        "contract-version.supported",
        "contract_version",
        "check_contract_version",
        "python-host",
        {"contract_version": CONTRACT_VERSION},
        accept(),
    ))

    # ------------------------------------------------------------------
    # schema_version: the payload's own version.
    # ------------------------------------------------------------------
    cases.append(case(
        "schema-version.unknown",
        "schema_version",
        "validate_run_request",
        "python-host",
        run(schema_version="northstar.run.v99"),
        refuse("schema_version_mismatch"),
    ))
    cases.append(case(
        "schema-version.missing",
        "schema_version",
        "validate_run_request",
        "python-host",
        {k: v for k, v in BASE_RUN.items() if k != "schema_version"},
        refuse("schema_version_mismatch"),
    ))
    cases.append(case(
        "schema-version.correct",
        "schema_version",
        "validate_run_request",
        "python-host",
        run(),
        accept(),
    ))
    cases.append(case(
        "schema-version.authorization-unknown",
        "schema_version",
        "validate_authorization",
        "python-host",
        auth(schema_version="northstar.authorization.v99"),
        refuse("schema_version_mismatch"),
    ))

    # ------------------------------------------------------------------
    # unknown_field.
    # ------------------------------------------------------------------
    cases.append(case(
        "unknown-field.run-request",
        "unknown_field",
        "validate_run_request",
        "python-host",
        run(extra_field="x"),
        refuse("unknown_field"),
    ))
    cases.append(case(
        "unknown-field.run-request-two",
        "unknown_field",
        "validate_run_request",
        "python-host",
        run(zeta="x", alpha="y"),
        refuse("unknown_field"),
    ))
    cases.append(case(
        "unknown-field.authorization",
        "unknown_field",
        "validate_authorization",
        "python-host",
        auth(extra_field="x"),
        refuse("unknown_field"),
    ))
    cases.append(case(
        "unknown-field.binding",
        "unknown_field",
        "validate_binding",
        "python-host",
        dict(BASE_BINDING, extra_field="x"),
        refuse("unknown_field"),
    ))

    # ------------------------------------------------------------------
    # malformed_shape: the payload is the wrong shape entirely.
    # ------------------------------------------------------------------
    for name, value in (
        ("not-an-object", "a string"),
        ("array", [1, 2, 3]),
        ("null", None),
        ("number", 7),
    ):
        cases.append(case(
            "malformed-shape.run-request.%s" % name,
            "malformed_shape",
            "validate_run_request",
            "python-host",
            value,
            refuse("request_not_object"),
        ))
        cases.append(case(
            "malformed-shape.authorization.%s" % name,
            "malformed_shape",
            "validate_authorization",
            "python-host",
            value,
            refuse("authorization_not_object"),
        ))
        cases.append(case(
            "malformed-shape.binding.%s" % name,
            "malformed_shape",
            "validate_binding",
            "python-host",
            value,
            refuse("binding_not_object"),
        ))

    # ------------------------------------------------------------------
    # reason_code: one case per registry code the Python/Rust surfaces
    # can actually reach, so the code is pinned rather than assumed.
    # ------------------------------------------------------------------
    reason_cases = [
        ("id-invalid", "validate_run_request", run(run_id="bad id"), "id_invalid"),
        ("id-empty", "validate_run_request", run(run_id=""), "id_invalid"),
        ("id-too-long", "validate_run_request", run(run_id="x" * 129), "id_too_long"),
        ("task-kind", "validate_run_request", run(task_kind="fly"), "task_kind_not_permitted"),
        ("prompt-empty", "validate_run_request", run(prompt=""), "prompt_invalid"),
        ("prompt-blank", "validate_run_request", run(prompt="   "), "prompt_invalid"),
        ("prompt-too-long", "validate_run_request", run(prompt="x" * 100_001), "prompt_too_long"),
        ("timeout-not-integer", "validate_run_request", run(timeout_ms="5000"), "timeout_not_integer"),
        ("timeout-bool", "validate_run_request", run(timeout_ms=True), "timeout_not_integer"),
        ("timeout-too-small", "validate_run_request", run(timeout_ms=999), "timeout_out_of_range"),
        ("timeout-too-large", "validate_run_request", run(timeout_ms=300_001), "timeout_out_of_range"),
        ("capabilities-not-list", "validate_run_request", run(requested_capabilities="read"), "capabilities_not_list"),
        ("capabilities-too-many", "validate_run_request", run(requested_capabilities=["c%d" % i for i in range(17)]), "capabilities_too_many"),
        ("capability-not-string", "validate_run_request", run(requested_capabilities=[""]), "capability_not_string"),
        ("capability-too-long", "validate_run_request", run(requested_capabilities=["c" * 65]), "capability_too_long"),
        ("capability-duplicate", "validate_run_request", run(requested_capabilities=["read", "read"]), "capability_duplicate"),
        ("auth-id-wildcard", "validate_authorization", auth(actor_id="*"), "id_wildcard"),
        ("auth-capability-wildcard", "validate_authorization", auth(capabilities=["*"]), "capabilities_wildcard"),
        ("auth-capability-duplicate", "validate_authorization", auth(capabilities=["read", "read"]), "capability_duplicate"),
        ("auth-capabilities-not-list", "validate_authorization", auth(capabilities="read"), "capabilities_not_list"),
        ("auth-expires-not-integer", "validate_authorization", auth(expires_at="soon"), "expires_at_not_integer"),
        ("auth-expires-bool", "validate_authorization", auth(expires_at=True), "expires_at_not_integer"),
        ("auth-expires-not-positive", "validate_authorization", auth(expires_at=0), "expires_at_not_positive"),
    ]
    for name, op, payload, code in reason_cases:
        cases.append(case(
            "reason-code.%s" % name,
            "reason_code",
            op,
            "python-host",
            payload,
            refuse(code),
        ))

    # Codes that only the policy and codec surfaces can reach.
    policy_reason_cases = [
        ("policy-not-mapping", {"revision": "rev-001", "actor_capabilities": []}, "policy_actor_capabilities_not_mapping"),
        ("policy-wildcard-actor", {"revision": "rev-001", "actor_capabilities": {"*": ["read"]}}, "policy_wildcard_actor"),
        ("policy-wildcard-capability", {"revision": "rev-001", "actor_capabilities": {"actor-001": ["*"]}}, "policy_wildcard_capability"),
        ("policy-duplicate-capability", {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read", "read"]}}, "policy_duplicate_capability"),
        ("policy-capabilities-string", {"revision": "rev-001", "actor_capabilities": {"actor-001": "read"}}, "policy_capabilities_not_iterable"),
        ("policy-revision-invalid", {"revision": "bad rev", "actor_capabilities": {"actor-001": ["read"]}}, "revision_invalid"),
    ]
    for name, payload, code in policy_reason_cases:
        cases.append(case(
            "reason-code.%s" % name,
            "reason_code",
            "host_policy",
            "python-host",
            payload,
            refuse(code),
        ))

    codec_reason_cases = [
        ("base64-empty", "", "base64url_segment_invalid"),
        ("base64-bad-char", "ab*d", "base64url_segment_invalid"),
        ("base64-padding", "QUJDR", "base64url_padding_invalid"),
    ]
    for name, payload, code in codec_reason_cases:
        cases.append(case(
            "reason-code.%s" % name,
            "reason_code",
            "base64url_decode",
            "python-host",
            payload,
            refuse(code),
        ))

    # ------------------------------------------------------------------
    # operation: acceptance cases for the operations that have one.
    # ------------------------------------------------------------------
    cases.append(case(
        "operation.policy.accepts",
        "operation",
        "host_policy",
        "python-host",
        {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
        accept(),
    ))
    cases.append(case(
        "operation.base64url-encode.accepts",
        "operation",
        "base64url_encode",
        "python-host",
        "aGVsbG8",
        accept(),
    ))
    cases.append(case(
        "operation.base64url-decode.accepts",
        "operation",
        "base64url_decode",
        "python-host",
        "aGVsbG8",
        accept(),
    ))
    cases.append(case(
        "operation.canonical-json.accepts",
        "operation",
        "canonical_json",
        "python-host",
        {"b": 1, "a": 2},
        accept(),
    ))

    # ------------------------------------------------------------------
    # actor-derivation: the invariant that the actor is never supplied
    # by the request.  The Python/Rust surfaces derive it from the
    # verified binding; the kernel derives it from the scheduler.
    # ------------------------------------------------------------------
    cases.append(case(
        "actor-derivation.request-actor-ignored",
        "actor_derivation",
        "validate_run_request",
        "python-host",
        run(actor_id="attacker-999"),
        accept(),
    ))
    cases.append(case(
        "actor-derivation.wildcard-actor-refused",
        "actor_derivation",
        "validate_authorization",
        "python-host",
        auth(actor_id="*"),
        refuse("id_wildcard"),
    ))

    # ------------------------------------------------------------------
    # The native kernel surface: the same registry, over the kernel's
    # own operation.  These are the cases that make S3 measurable.
    # ------------------------------------------------------------------
    kernel_cases = [
        ("invalid-caller", {"caller_task": 9999, "call": {"op": "InspectTask", "task": 1}}, "invalid_caller"),
        ("task-not-found", {"caller_task": 1, "call": {"op": "InspectTask", "task": 4242}}, "task_not_found"),
        ("root-protected", {"caller_task": 1, "call": {"op": "TerminateTask", "task": 1}}, "root_protected"),
        ("start-a-ready-task", {"caller_task": 1, "call": {"op": "StartTask", "task": 1}}, "invalid_task_state"),
        ("yield-from-unknown-caller", {"caller_task": 9999, "call": {"op": "YieldSelf", "task": 1}}, "invalid_caller"),
        # The ROOT principal holds TASK_YIELD_SELF but the kernel refuses
        # root a yield: the root task is protected, so it never leaves
        # Running.  The check order is capability, then root-protection,
        # then state.
        ("root-cannot-yield", {"caller_task": 1, "call": {"op": "YieldSelf", "task": 1}}, "root_protected"),
        # The root principal does NOT hold IPC_RECEIVE, so a receive by
        # root is a PERMISSION refusal, not a blocked state.
        ("root-cannot-receive", {"caller_task": 1, "call": {"op": "ReceiveMessage", "task": 1}}, "permission_denied"),
    ]
    for name, payload, code in kernel_cases:
        cases.append(case(
            "kernel.%s" % name,
            "reason_code",
            "kernel_dispatch",
            "native-kernel",
            payload,
            refuse(code),
        ))
    cases.append(case(
        "kernel.accepts-inspect-root",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "InspectTask", "task": 1}},
        accept(),
    ))
    # The root task is protected from EVERY terminal transition: it may
    # not be terminated, may not yield (leaving Running) and may not exit
    # itself.  Inspecting it is allowed; changing its state is not.
    cases.append(case(
        "kernel.root-cannot-exit-self",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "ExitSelf", "task": 1}},
        refuse("root_protected"),
    ))

    return cases


def main() -> int:
    cases = build()
    for case_ in cases:
        sys.stdout.write(
            json.dumps(case_, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        )
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
