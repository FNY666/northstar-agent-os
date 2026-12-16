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

import base64
import hashlib
import hmac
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

#: The secret the signing cases use.  It is a test fixture, not a
#: credential: it grants nothing and is checked into the tree.
TEST_SECRET = b"conformance-fixture-secret"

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


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _canonical(value) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def sign(document: dict, secret: bytes = TEST_SECRET) -> str:
    """The token the host's own signing produces.

    The generator reproduces the host's token format so the verify cases
    carry a REAL token rather than a hand-written one: a verify case
    with a malformed token would test the parser, not the signature.
    """
    payload = _b64(_canonical(document))
    signature = _b64(
        hmac.new(secret, payload.encode("ascii"), hashlib.sha256).digest()
    )
    return "%s.%s" % (payload, signature)


def sign_text(raw: bytes, secret: bytes = TEST_SECRET) -> str:
    """A token whose PAYLOAD is arbitrary bytes, not JSON.

    The signature is correct; only the payload is wrong.  That is what
    separates a `json_invalid` refusal from a `signature_mismatch`.
    """
    payload = _b64(raw)
    signature = _b64(
        hmac.new(secret, payload.encode("ascii"), hashlib.sha256).digest()
    )
    return "%s.%s" % (payload, signature)


def with_secret(document: dict, **overrides) -> dict:
    """The case input for a signing operation."""
    value = {"document": document, "secret": TEST_SECRET.decode("ascii")}
    value.update(overrides)
    return value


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

    # ------------------------------------------------------------------
    # The kernel's OWN operation vocabulary.
    #
    # The kernel branch tip moved between the two contract slices: the
    # syscall set grew from ten to fourteen (CreateRootTask,
    # SpawnChildTask, ReapTask, WaitChild, SleepSelf are new), and the
    # capability bits grew with them.  Each of the fourteen operations
    # is measured here, and each of the ten `KernelError` codes is
    # measured where it is reachable.
    #
    # Two setups recur.  A CHILD is a task the kernel created for the
    # case: the kernel's `CreateTask` gives it a NON_ROOT principal,
    # which holds a different capability set from the root's.  A SERVICE
    # is a task the kernel created for the case with `CreateRootTask`:
    # it inherits the OS-root principal, and so may spawn children.
    # ------------------------------------------------------------------

    child = {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "child"}
    service = {"op": "CreateRootTask", "caller": 1, "bind": "service"}
    started_child = [child, {"op": "StartTask", "caller": 1, "target": "child"}]

    # --- CreateRootTask ---
    # Only the OS-root principal may mint one, and the root task's
    # principal IS the OS-root principal -- so the refusal is reached
    # by a caller that is not the root task.
    cases.append(case(
        "kernel.create-root-task-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "CreateRootTask"}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.create-root-task-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "CreateRootTask", "caller": "child"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.create-root-task-accepts",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "CreateRootTask", "run_id": 1, "session_id": 1}},
        accept(),
    ))

    # --- CreateTask ---
    # The root principal holds TASK_CREATE; a NON_ROOT principal does
    # not, so the refusal is reached by the child.
    cases.append(case(
        "kernel.create-task-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "CreateTask", "class": "Agent"}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.create-task-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "CreateTask", "caller": "child", "class": "Agent"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.create-task-accepts",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "CreateTask", "class": "Agent"}},
        accept(),
    ))

    # --- SpawnChildTask ---
    # The caller must NOT be the root task, must be Running, and must
    # hold an OS-root principal.  A SERVICE task does all three.
    cases.append(case(
        "kernel.spawn-child-task-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "SpawnChildTask"}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.spawn-child-task-refused-for-root",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "SpawnChildTask"}},
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.spawn-child-task-accepts",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                service,
                {"op": "StartTask", "caller": 1, "target": "service"},
            ],
            "call": {"op": "SpawnChildTask", "caller": "service", "bind": "grandchild"},
        },
        accept(),
    ))

    # --- StartTask ---
    cases.append(case(
        "kernel.start-task-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "StartTask", "task": 1}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.start-task-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "StartTask", "task": 4242}},
        refuse("task_not_found"),
    ))
    # The root task is already Running, so starting it is a STATE
    # refusal: the check order is capability, then existence, then state.
    cases.append(case(
        "kernel.start-task-invalid-state",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "StartTask", "task": 1}},
        refuse("invalid_task_state"),
    ))
    cases.append(case(
        "kernel.start-task-accepts-ready-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [child],
            "call": {"op": "StartTask", "caller": 1, "target": "child"},
        },
        accept(),
    ))

    # --- InspectTask ---
    cases.append(case(
        "kernel.inspect-task-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "InspectTask", "task": 4242}},
        refuse("task_not_found"),
    ))
    # A NON_ROOT principal holds TASK_INSPECT_SELF but not
    # TASK_INSPECT_ANY, so it may inspect itself and not another task.
    cases.append(case(
        "kernel.inspect-task-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                child,
                {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "other"},
            ],
            "call": {"op": "InspectTask", "caller": "child", "target": "other"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.inspect-task-accepts-root",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "InspectTask", "task": 1}},
        accept(),
    ))
    cases.append(case(
        "kernel.inspect-task-accepts-self",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "InspectTask", "caller": "child", "target": "child"},
        },
        accept(),
    ))

    # --- TerminateTask ---
    cases.append(case(
        "kernel.terminate-task-root-protected",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "TerminateTask", "task": 1}},
        refuse("root_protected"),
    ))
    cases.append(case(
        "kernel.terminate-task-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "TerminateTask", "task": 4242}},
        refuse("task_not_found"),
    ))
    # A NON_ROOT principal does not hold TASK_TERMINATE_ANY.
    cases.append(case(
        "kernel.terminate-task-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                child,
                {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "other"},
            ],
            "call": {"op": "TerminateTask", "caller": "child", "target": "other"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.terminate-task-accepts-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [child],
            "call": {"op": "TerminateTask", "caller": 1, "target": "child"},
        },
        accept(),
    ))

    # --- ReapTask ---
    # The root principal holds TASK_REAP_ANY; a NON_ROOT principal does
    # not, so the permission refusal is reached by the child.
    cases.append(case(
        "kernel.reap-task-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "ReapTask", "task": 1}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.reap-task-root-protected",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "ReapTask", "task": 1}},
        refuse("root_protected"),
    ))
    cases.append(case(
        "kernel.reap-task-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "ReapTask", "task": 4242}},
        refuse("task_not_found"),
    ))
    cases.append(case(
        "kernel.reap-task-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "ReapTask", "caller": "child", "target": "child"},
        },
        refuse("permission_denied"),
    ))
    # Reaping a task that has not finished is a STATE refusal.
    cases.append(case(
        "kernel.reap-task-invalid-state",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [child],
            "call": {"op": "ReapTask", "caller": 1, "target": "child"},
        },
        refuse("invalid_task_state"),
    ))
    cases.append(case(
        "kernel.reap-task-accepts-finished-task",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                child,
                {"op": "TerminateTask", "caller": 1, "target": "child"},
            ],
            "call": {"op": "ReapTask", "caller": 1, "target": "child"},
        },
        accept(),
    ))

    # --- WaitChild ---
    # The caller must not be the root task, must be Running, and the
    # target must be the caller's OWN child.
    cases.append(case(
        "kernel.wait-child-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "WaitChild", "task": 1}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.wait-child-refused-for-root",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "WaitChild", "task": 1}},
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.wait-child-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "WaitChild", "task": 4242}},
        refuse("task_not_found"),
    ))
    # A task that is not the caller's child is refused: the parent's
    # identity is part of the wait, not a hint.
    cases.append(case(
        "kernel.wait-child-not-own-child",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                child,
                {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "other"},
            ],
            "call": {"op": "WaitChild", "caller": "child", "target": "other"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.wait-child-accepts-finished-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                service,
                {"op": "StartTask", "caller": 1, "target": "service"},
                {"op": "SpawnChildTask", "caller": "service", "bind": "grandchild"},
                {"op": "TerminateTask", "caller": "service", "target": "grandchild"},
            ],
            "call": {"op": "WaitChild", "caller": "service", "target": "grandchild"},
        },
        accept(),
    ))

    # --- ExitSelf ---
    cases.append(case(
        "kernel.exit-self-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "ExitSelf", "task": 1}},
        refuse("invalid_caller"),
    ))
    # The root task is protected from every terminal transition.
    cases.append(case(
        "kernel.exit-self-root-protected",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "ExitSelf", "task": 1}},
        refuse("root_protected"),
    ))
    cases.append(case(
        "kernel.exit-self-accepts-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "ExitSelf", "caller": "child"},
        },
        accept(),
    ))

    # --- YieldSelf ---
    cases.append(case(
        "kernel.yield-self-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "YieldSelf", "task": 1}},
        refuse("invalid_caller"),
    ))
    # The root principal holds TASK_YIELD_SELF but the root task is
    # protected, so it never leaves Running.  The check order is
    # capability, then root-protection, then state.
    cases.append(case(
        "kernel.yield-self-root-protected",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "YieldSelf", "task": 1}},
        refuse("root_protected"),
    ))
    # A Ready task is not Running, so the yield is a STATE refusal.
    cases.append(case(
        "kernel.yield-self-invalid-state",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [child],
            "call": {"op": "YieldSelf", "caller": "child"},
        },
        refuse("invalid_task_state"),
    ))
    cases.append(case(
        "kernel.yield-self-accepts-running-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "YieldSelf", "caller": "child"},
        },
        accept(),
    ))

    # --- FaultSelf ---
    cases.append(case(
        "kernel.fault-self-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "FaultSelf", "task": 1}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.fault-self-root-protected",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "FaultSelf", "task": 1}},
        refuse("root_protected"),
    ))
    cases.append(case(
        "kernel.fault-self-accepts-child",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "FaultSelf", "caller": "child"},
        },
        accept(),
    ))

    # --- SendMessage ---
    # The root principal does NOT hold IPC_SEND, so a send BY root is a
    # permission refusal; and the root task may not be the TARGET
    # either.
    cases.append(case(
        "kernel.send-message-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "SendMessage", "task": 1}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.send-message-refused-for-root",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "SendMessage", "caller": 1, "target": "child"},
        },
        refuse("permission_denied"),
    ))
    cases.append(case(
        "kernel.send-message-not-found",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "SendMessage", "task": 4242}},
        refuse("task_not_found"),
    ))
    # The sender and the recipient must share a parent, a run and a
    # session.  A task with a different run id is refused.
    cases.append(case(
        "kernel.send-message-run-must-match",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 7,
                 "session_id": 9, "bind": "sender"},
                {"op": "StartTask", "caller": 1, "target": "sender"},
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 8,
                 "session_id": 9, "bind": "recipient"},
                {"op": "StartTask", "caller": 1, "target": "recipient"},
            ],
            "call": {"op": "SendMessage", "caller": "sender", "target": "recipient"},
        },
        refuse("permission_denied"),
    ))
    # The mailbox holds eight messages; the ninth is refused.
    cases.append(case(
        "kernel.send-message-ipc-queue-full",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 7,
                 "session_id": 9, "bind": "sender"},
                {"op": "StartTask", "caller": 1, "target": "sender"},
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 7,
                 "session_id": 9, "bind": "recipient"},
                {"op": "StartTask", "caller": 1, "target": "recipient"},
                {"op": "SendMessage", "caller": "sender", "target": "recipient",
                 "repeat": 8},
            ],
            "call": {"op": "SendMessage", "caller": "sender", "target": "recipient"},
        },
        refuse("ipc_queue_full"),
    ))
    cases.append(case(
        "kernel.send-message-accepts",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 7,
                 "session_id": 9, "bind": "sender"},
                {"op": "StartTask", "caller": 1, "target": "sender"},
                {"op": "CreateTask", "caller": 1, "class": "Agent", "run_id": 7,
                 "session_id": 9, "bind": "recipient"},
                {"op": "StartTask", "caller": 1, "target": "recipient"},
            ],
            "call": {"op": "SendMessage", "caller": "sender", "target": "recipient"},
        },
        accept(),
    ))

    # --- ReceiveMessage ---
    # The root principal does NOT hold IPC_RECEIVE.
    cases.append(case(
        "kernel.receive-message-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "ReceiveMessage"}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.receive-message-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "ReceiveMessage", "task": 1}},
        refuse("permission_denied"),
    ))
    # An empty mailbox BLOCKS the caller; that is a success, not a
    # refusal: the kernel's reply is TaskBlocked.
    cases.append(case(
        "kernel.receive-message-accepts-and-blocks",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "ReceiveMessage", "caller": "child"},
        },
        accept(),
    ))

    # --- SleepSelf ---
    # The root principal does NOT hold TASK_SLEEP_SELF.
    cases.append(case(
        "kernel.sleep-self-invalid-caller",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 9999, "call": {"op": "SleepSelf", "ticks": 5}},
        refuse("invalid_caller"),
    ))
    cases.append(case(
        "kernel.sleep-self-permission-denied",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {"caller_task": 1, "call": {"op": "SleepSelf", "ticks": 5}},
        refuse("permission_denied"),
    ))
    # A zero-tick sleep would not sleep at all, so it is a STATE
    # refusal.
    cases.append(case(
        "kernel.sleep-self-invalid-state",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "SleepSelf", "caller": "child", "ticks": 0},
        },
        refuse("invalid_task_state"),
    ))
    cases.append(case(
        "kernel.sleep-self-accepts",
        "operation",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": started_child,
            "call": {"op": "SleepSelf", "caller": "child", "ticks": 5},
        },
        accept(),
    ))

    # --- The capacity refusals ---
    # The audit ledger holds 256 records and the kernel fails CLOSED
    # when it is exhausted.  The boot itself consumes one record, so
    # 255 further dispatches fill it.
    cases.append(case(
        "kernel.audit-full",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "InspectTask", "caller": 1, "target": 1, "repeat": 255},
            ],
            "call": {"op": "InspectTask", "caller": 1, "target": 1},
        },
        refuse("audit_full"),
    ))
    # The task table holds 64 tasks; the root task is one of them, so
    # 63 further tasks fill it.
    cases.append(case(
        "kernel.task-table-full",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "repeat": 63},
            ],
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("task_table_full"),
    ))

    # The identifier counters are a DIFFERENT kind of exhaustion: the
    # kernel's `next_task_id`, `next_principal_id` and `next_ipc_sequence`
    # are private fields, and every increment is gated by a
    # fixed-capacity table, so no dispatch sequence can overflow them.
    #
    # The cases below therefore use the harness's TEST-ONLY seeded
    # construction: the adapter injects a seeded constructor into its
    # SCRATCH copy of the kernel core's source, so the counter starts
    # near overflow and the kernel's own `checked_add` refuses.  No
    # production limit is changed and the kernel branch is never
    # modified -- the branch's source is read-only input.
    #
    # The refusal is the kernel's OWN: `identifier_exhausted` comes out
    # of the kernel's `checked_add(...).ok_or(KernelError::
    # IdentifierExhausted)`, not from the harness.
    cases.append(case(
        "kernel.identifier-exhausted-task-id",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "seed": {"next_task_id": 4294967295},
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("identifier_exhausted"),
    ))
    cases.append(case(
        "kernel.identifier-exhausted-principal-id",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "seed": {"next_principal_id": 4294967295},
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("identifier_exhausted"),
    ))
    # The IPC sequence counter is a u64, and it is incremented by every
    # SENT message.  The sender must be a RUNNING non-root task and the
    # target a SIBLING, so the case creates two siblings and starts one.
    cases.append(case(
        "kernel.identifier-exhausted-ipc-sequence",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "seed": {"next_ipc_sequence": 18446744073709551615},
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "sender"},
                {"op": "CreateTask", "caller": 1, "class": "Agent", "bind": "peer"},
                {"op": "StartTask", "caller": 1, "target": "sender"},
            ],
            "call": {
                "op": "SendMessage",
                "caller": "sender",
                "target": "peer",
                "payload": 1,
            },
        },
        refuse("identifier_exhausted"),
    ))

    # ------------------------------------------------------------------
    # `principal_table_full`: the ONE refusal that is unreachable by any
    # dispatch sequence, and the reason is a check ORDER rather than an
    # arithmetic overflow.
    #
    # The kernel's `CreateTask` checks `task_count >= MAX_TASKS` BEFORE
    # `principal_count >= MAX_PRINCIPALS`, and every `CreateTask` adds
    # exactly one task AND one principal.  So the task table always
    # fills first and the principal check is never reached.
    #
    # This is DIFFERENT from `identifier_exhausted`, and the difference
    # matters: `identifier_exhausted` is an ARITHMETIC guard on a
    # counter, so a seeded counter reaches it.  `principal_table_full`
    # is a CAPACITY guard on a count, so no counter reaches it -- the
    # count is only ever incremented by the same operation that
    # increments the task count.
    #
    # So the proof is NOT "seed it and watch it fire".  The proof is
    # two cases that make the ORDER observable:
    #
    #   1. Fill the task table the ordinary way -- 63 `CreateTask`
    #      calls -- and the answer is `task_table_full`.  The principal
    #      check was reachable in principle and did not fire, because
    #      the task check came first.
    #   2. Seed BOTH counts at capacity.  The task check fires first
    #      again, and the answer is STILL `task_table_full` -- which is
    #      the order, measured.
    #
    # And a third case seeds ONLY the principal count at capacity, with
    # the task count empty, so the principal check is the one that
    # fires.  That is the harness's TEST-ONLY seeded construction, the
    # same discipline as `identifier_exhausted`: the refusal is the
    # KERNEL's own, no production limit is changed, and the kernel
    # branch is never modified.
    #
    # Together the three cases establish that the refusal is
    # unreachable-by-construction -- not that it is unreachable today.
    cases.append(case(
        "kernel.principal-table-full-is-unreachable-because-the-task-table-fills-first",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "setup": [
                {"op": "CreateTask", "caller": 1, "class": "Agent", "repeat": 63},
            ],
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("task_table_full"),
    ))
    cases.append(case(
        "kernel.principal-table-full-the-task-check-fires-first-when-both-are-full",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "seed": {"task_count": 64, "principal_count": 64},
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("task_table_full"),
    ))
    cases.append(case(
        "kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full",
        "reason_code",
        "kernel_dispatch",
        "native-kernel",
        {
            "seed": {"principal_count": 64},
            "call": {"op": "CreateTask", "caller": 1, "class": "Agent"},
        },
        refuse("principal_table_full"),
    ))

    # ------------------------------------------------------------------
    # The contract's operation table names fourteen operations for the
    # two authorization surfaces.  The first slice exercised six of
    # them; the other eight had NO case, so their codes were in the
    # registry but unmeasured.  Each is exercised here.
    # ------------------------------------------------------------------

    # sign_authorization / sign_binding: a valid document is signed; a
    # document the validator refuses is refused by the SAME validator,
    # so the case carries the validator's code.
    cases.append(case(
        "operation.sign-authorization.accepts",
        "operation",
        "sign_authorization",
        "python-host",
        with_secret(BASE_AUTH),
        accept(),
    ))
    cases.append(case(
        "operation.sign-binding.accepts",
        "operation",
        "sign_binding",
        "python-host",
        with_secret(BASE_BINDING),
        accept(),
    ))
    cases.append(case(
        "reason-code.sign-authorization-secret-invalid",
        "reason_code",
        "sign_authorization",
        "python-host",
        {"document": BASE_AUTH, "secret": ""},
        refuse("secret_invalid"),
    ))
    cases.append(case(
        "reason-code.sign-binding-secret-invalid",
        "reason_code",
        "sign_binding",
        "python-host",
        {"document": BASE_BINDING, "secret": ""},
        refuse("secret_invalid"),
    ))
    cases.append(case(
        "reason-code.sign-authorization-refuses-invalid-document",
        "reason_code",
        "sign_authorization",
        "python-host",
        with_secret(auth(expires_at=0)),
        refuse("expires_at_not_positive"),
    ))

    # verify_authorization / verify_binding: a real token verifies; a
    # token whose signature does not match does not; a token that is not
    # two segments is malformed.
    cases.append(case(
        "operation.verify-authorization.accepts",
        "operation",
        "verify_authorization",
        "python-host",
        {
            "token": sign(BASE_AUTH),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        accept(),
    ))
    cases.append(case(
        "operation.verify-binding.accepts",
        "operation",
        "verify_binding",
        "python-host",
        {
            "token": sign(BASE_BINDING),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        accept(),
    ))
    cases.append(case(
        "reason-code.verify-authorization-signature-mismatch",
        "reason_code",
        "verify_authorization",
        "python-host",
        {
            "token": sign(BASE_AUTH, b"a-different-secret"),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("signature_mismatch"),
    ))
    cases.append(case(
        "reason-code.verify-binding-signature-mismatch",
        "reason_code",
        "verify_binding",
        "python-host",
        {
            "token": sign(BASE_BINDING, b"a-different-secret"),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("signature_mismatch"),
    ))
    cases.append(case(
        "reason-code.verify-authorization-token-malformed",
        "reason_code",
        "verify_authorization",
        "python-host",
        {
            "token": "not-a-token",
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("token_malformed"),
    ))
    cases.append(case(
        "reason-code.verify-binding-token-malformed",
        "reason_code",
        "verify_binding",
        "python-host",
        {
            "token": "not-a-token",
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("token_malformed"),
    ))
    cases.append(case(
        "reason-code.verify-authorization-expired",
        "reason_code",
        "verify_authorization",
        "python-host",
        {
            "token": sign(BASE_AUTH),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1700000001,
        },
        refuse("authorization_expired"),
    ))
    # A token whose PAYLOAD is not JSON is refused by the decoder.  The
    # token is signed correctly, so only the payload is wrong.
    cases.append(case(
        "reason-code.verify-authorization-json-invalid",
        "reason_code",
        "verify_authorization",
        "python-host",
        {
            "token": sign_text(b"this is not json"),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("json_invalid"),
    ))
    cases.append(case(
        "reason-code.verify-binding-json-invalid",
        "reason_code",
        "verify_binding",
        "python-host",
        {
            "token": sign_text(b"this is not json"),
            "secret": TEST_SECRET.decode("ascii"),
            "now": 1600000000,
        },
        refuse("json_invalid"),
    ))

    # authorize_run: the operation that binds a run to a verified
    # binding under a host policy.  Its refusals are the ones the
    # contract's registry names for it.
    #
    # The binding is named by its TOKEN and the moment it was verified,
    # because that is the real flow: the host verifies the binding at
    # one moment and authorizes the run at another.  The two moments are
    # separate on purpose -- the binding-expiry refusal is only
    # reachable when the second moment is later than the first.
    verified_binding = {
        "token": sign(BASE_BINDING),
        "secret": TEST_SECRET.decode("ascii"),
        "now": 1600000000,
    }
    cases.append(case(
        "operation.authorize-run.accepts",
        "operation",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        accept(),
    ))
    cases.append(case(
        "reason-code.authorize-run-binding-required",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": {"document": None, "verified": False},
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("binding_required"),
    ))
    cases.append(case(
        "reason-code.authorize-run-binding-claims-invalid",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": {"document": {"run_id": "run-001"}, "verified": True},
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("binding_claims_invalid"),
    ))
    cases.append(case(
        "reason-code.authorize-run-binding-expired",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1700000001,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("binding_expired"),
    ))
    cases.append(case(
        "reason-code.authorize-run-binding-mismatch",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": run(run_id="run-002"),
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("binding_mismatch"),
    ))
    cases.append(case(
        "reason-code.authorize-run-actor-not-authorized",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-999": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("actor_not_authorized"),
    ))
    cases.append(case(
        "reason-code.authorize-run-capability-not-authorized",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": run(requested_capabilities=["write"]),
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        refuse("capability_not_authorized"),
    ))
    cases.append(case(
        "reason-code.authorize-run-grant-ttl-invalid",
        "reason_code",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": verified_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
            "grant_ttl_seconds": 0,
        },
        refuse("grant_ttl_invalid"),
    ))
    # The grant's expiry is the EARLIER of the binding's expiry and the
    # TTL horizon.  This case makes the TTL horizon overflow a 64-bit
    # signed integer, which is where the two surfaces USED to disagree:
    # the Python side's unbounded integers do not wrap, while the Rust
    # side's `i64` did -- so Rust refused `grant_expired` and Python
    # accepted, and the Rust DEBUG build panicked outright.
    #
    # The case pins the AGREEING behaviour: a grant whose TTL horizon
    # overflows is capped by the binding's expiry, not expired.  Both
    # surfaces must answer it the same way, which is what the Rust
    # surface's saturating add is for.
    #
    # The binding's expiry here is below i64::MAX and above `now`, so it
    # is the binding that decides the result on both surfaces.
    overflow_binding = {
        "document": {
            "schema_version": BASE_BINDING["schema_version"],
            "run_id": BASE_BINDING["run_id"],
            "actor_id": BASE_BINDING["actor_id"],
            "workspace_id": BASE_BINDING["workspace_id"],
            "expires_at": 9000000000000000000,
        },
        "verified": True,
    }
    cases.append(case(
        "operation.authorize-run-ttl-overflow-is-capped-by-the-binding",
        "operation",
        "authorize_run",
        "python-host",
        {
            "run": BASE_RUN,
            "binding": overflow_binding,
            "policy": {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}},
            "now": 8000000000000000000,
            "grant_ttl_seconds": 9000000000000000000,
            "secret": TEST_SECRET.decode("ascii"),
        },
        accept(),
    ))

    # --- the overflow-divergence class -------------------------------------
    #
    # CONTRACT-03 fixed ONE wrapping add.  CONTRACT-04 audits every
    # arithmetic site on a time/TTL/counter value and drives the
    # extremes across BOTH host surfaces, because a second site with the
    # same shape would be invisible until it was found.
    #
    # The values below are the ones that a 64-bit integer cannot hold.
    # CPython's `int` is unbounded, so the Python side computes every
    # one of them exactly; the Rust side used to differ on each.
    I64_MAX = 9223372036854775807
    I64_MIN = -9223372036854775808
    PY_BIG = 10 ** 30

    def _extreme_case(case_id, now, ttl, expect, expires_at=9000000000000000000):
        """One authorize_run case at an extreme time/TTL value."""
        return case(
            case_id,
            "operation",
            "authorize_run",
            "python-host",
            {
                "run": BASE_RUN,
                "binding": {
                    "document": {
                        "schema_version": BASE_BINDING["schema_version"],
                        "run_id": BASE_BINDING["run_id"],
                        "actor_id": BASE_BINDING["actor_id"],
                        "workspace_id": BASE_BINDING["workspace_id"],
                        "expires_at": expires_at,
                    },
                    "verified": True,
                },
                "policy": {
                    "revision": "rev-001",
                    "actor_capabilities": {"actor-001": ["read"]},
                },
                "now": now,
                "grant_ttl_seconds": ttl,
                "secret": TEST_SECRET.decode("ascii"),
            },
            expect,
        )

    # `now` beyond i64: the binding is expired on both surfaces, because
    # the comparison is exact.  The Rust side used to answer NOTHING
    # here -- its JSON parser failed on the number, so the whole
    # document was unparseable and the case was a SILENT SKIP.
    cases.append(_extreme_case(
        "extreme.authorize-run-now-beyond-i64-is-binding-expired",
        PY_BIG,
        300,
        refuse("binding_expired"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-now-at-i64-max-is-binding-expired",
        I64_MAX,
        300,
        refuse("binding_expired"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-now-at-i64-min-is-refused-by-the-binding",
        I64_MIN,
        300,
        refuse("expires_at_not_positive"),
    ))

    # A TTL beyond i64: the grant's horizon is `now + ttl`, which
    # overflows a 64-bit integer.  The binding's expiry decides the
    # result on both surfaces, and both must AGREE.
    cases.append(_extreme_case(
        "extreme.authorize-run-ttl-beyond-i64-is-capped-by-the-binding",
        8000000000000000000,
        PY_BIG,
        accept(),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-ttl-at-i64-max-is-capped-by-the-binding",
        8000000000000000000,
        I64_MAX,
        accept(),
    ))

    # A TTL that is not an integer, and a `now` that is not an integer.
    # The Python side refuses both BY NAME; the Rust side used to
    # coerce the value to zero and answer something else entirely.
    cases.append(_extreme_case(
        "extreme.authorize-run-now-must-be-an-integer",
        "not-a-number",
        300,
        refuse("now_not_integer"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-now-must-not-be-a-bool",
        True,
        300,
        refuse("now_not_integer"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-now-must-not-be-a-float",
        1.5,
        300,
        refuse("now_not_integer"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-ttl-must-be-an-integer",
        1600000000,
        "not-a-number",
        refuse("grant_ttl_invalid"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-ttl-must-not-be-a-bool",
        1600000000,
        True,
        refuse("grant_ttl_invalid"),
    ))
    cases.append(_extreme_case(
        "extreme.authorize-run-ttl-must-not-be-a-float",
        1600000000,
        1.5,
        refuse("grant_ttl_invalid"),
    ))

    # The same extremes at the VALIDATOR level, where the contract
    # names the refusal rather than the operation.
    cases.append(case(
        "extreme.validate-authorization-expires-at-beyond-i64-is-positive",
        "reason_code",
        "validate_authorization",
        "python-host",
        {
            "schema_version": "northstar.authorization.v1",
            "actor_id": "actor-001",
            "run_id": "run-001",
            "workspace_id": "ws-001",
            "capabilities": ["read"],
            "policy_revision": "rev-001",
            "expires_at": PY_BIG,
        },
        accept(),
    ))
    cases.append(case(
        "extreme.validate-authorization-expires-at-beyond-i64-negative",
        "reason_code",
        "validate_authorization",
        "python-host",
        {
            "schema_version": "northstar.authorization.v1",
            "actor_id": "actor-001",
            "run_id": "run-001",
            "workspace_id": "ws-001",
            "capabilities": ["read"],
            "policy_revision": "rev-001",
            "expires_at": -PY_BIG,
        },
        refuse("expires_at_not_positive"),
    ))
    cases.append(case(
        "extreme.validate-run-request-timeout-beyond-i64-is-out-of-range",
        "reason_code",
        "validate_run_request",
        "python-host",
        dict(BASE_RUN, timeout_ms=PY_BIG),
        refuse("timeout_out_of_range"),
    ))

    # validate_revision and validate_schema_version: the policy
    # document's own identity rules.
    cases.append(case(
        "reason-code.revision-not-string",
        "reason_code",
        "validate_revision",
        "python-host",
        7,
        refuse("revision_not_string"),
    ))
    cases.append(case(
        "reason-code.revision-too-long",
        "reason_code",
        "validate_revision",
        "python-host",
        "r" * 129,
        refuse("revision_too_long"),
    ))
    cases.append(case(
        "reason-code.schema-version-malformed",
        "reason_code",
        "validate_schema_version",
        "python-host",
        7,
        refuse("schema_version_malformed"),
    ))
    cases.append(case(
        "reason-code.schema-version-mismatch",
        "reason_code",
        "validate_schema_version",
        "python-host",
        "northstar.policy.v99",
        refuse("schema_version_mismatch"),
    ))
    cases.append(case(
        "reason-code.canonical-json-not-object",
        "reason_code",
        "canonical_json",
        "python-host",
        "a string",
        refuse("canonical_json_not_object"),
    ))

    # ------------------------------------------------------------------
    # The ADMISSION SEAM.
    #
    # Every other operation in this file calls ONE of the host's
    # functions.  The seam calls the host's CHAIN, end to end, with a
    # payload that carries a `contract_version`:
    #
    #     run request -> binding token -> verified binding -> authorized
    #     grant -> verified grant -> the reply surface
    #
    # The contract's version rule is applied AT the seam, before any of
    # the payload's fields are read, so a payload that claims a version
    # this surface does not implement is refused by name.
    #
    # This is a SEAM, not a wiring: nothing here is connected to the
    # live host, and no real external effect is enabled.
    # ------------------------------------------------------------------
    seam_binding_token = sign(BASE_BINDING)
    seam_policy = {"revision": "rev-001", "actor_capabilities": {"actor-001": ["read"]}}

    def seam(document: dict) -> dict:
        """One seam case's input, with the given contract-version document."""
        return {
            "document": document,
            "run": BASE_RUN,
            "binding_token": seam_binding_token,
            "policy": seam_policy,
            "now": 1600000000,
            "secret": TEST_SECRET.decode("ascii"),
            "binding_secret": TEST_SECRET.decode("ascii"),
            "ts": "2026-12-17T00:34:00Z",
        }

    # The version this contract implements.
    supported_document = {"contract_version": CONTRACT_VERSION}
    cases.append(case(
        "seam.host-admission.accepts-a-supported-version",
        "operation",
        "host_admission",
        "python-host",
        seam(supported_document),
        accept(),
    ))
    # An unknown version is refused BY NAME, at the seam.
    cases.append(case(
        "seam.host-admission-refuses-an-unknown-version",
        "reason_code",
        "host_admission",
        "python-host",
        seam({"contract_version": "northstar.kernel.contract.v2"}),
        refuse("contract_version_unsupported"),
    ))
    # An ABSENT version is refused by name too: the version is never
    # silently defaulted.
    cases.append(case(
        "seam.host-admission-refuses-an-absent-version",
        "reason_code",
        "host_admission",
        "python-host",
        seam({}),
        refuse("contract_version_missing"),
    ))
    # A malformed version (present but not a string) is a third
    # refusal, distinct from an absent one.
    cases.append(case(
        "seam.host-admission-refuses-a-malformed-version",
        "reason_code",
        "host_admission",
        "python-host",
        seam({"contract_version": 7}),
        refuse("contract_version_malformed"),
    ))
    # An empty version is an absent version, not a malformed one.
    cases.append(case(
        "seam.host-admission-refuses-an-empty-version",
        "reason_code",
        "host_admission",
        "python-host",
        seam({"contract_version": ""}),
        refuse("contract_version_missing"),
    ))
    # The seam's chain still refuses what the chain refuses: a binding
    # whose payload is not JSON never reaches the grant.
    cases.append(case(
        "seam.host-admission-refuses-a-binding-without-json-payload",
        "reason_code",
        "host_admission",
        "python-host",
        dict(
            seam(supported_document),
            binding_token=sign_text(b"not-a-binding-payload", TEST_SECRET),
        ),
        refuse("json_invalid"),
    ))
    # A binding that IS JSON but is not a binding document is refused
    # by the binding VALIDATOR, which names each field it dislikes.
    # The two surfaces agree on the list, in the same order.
    cases.append(case(
        "seam.host-admission-refuses-a-binding-with-invalid-claims",
        "reason_code",
        "host_admission",
        "python-host",
        dict(
            seam(supported_document),
            binding_token=sign({"run_id": "run-001"}),
        ),
        refuse(
            "schema_version_mismatch",
            "id_invalid",
            "id_invalid",
            "expires_at_not_integer",
        ),
    ))
    # The grant's TTL HORIZON, end to end, at an extreme value.
    #
    # The horizon is `now + grant_ttl_seconds`, and at these values the
    # sum does not fit in a 64-bit integer.  The seam's LAST hop
    # verifies the grant it has just made, so the horizon's VALUE is
    # observable: a wrapping add produces a grant that is already
    # expired, and the seam refuses it with `authorization_expired`
    # where the Python side accepts.  That is the case a wrapping add
    # is caught by, and it is why this case is at the SEAM rather than
    # at the operation: the operation only reports accept or refuse,
    # while the seam reports WHICH refusal.
    #
    # `now` is `i64::MAX` and the TTL is one second, so the exact sum
    # is `i64::MAX + 1` -- one past the end of the range.  The binding
    # expires at exactly that value, so the binding and the horizon
    # agree and the grant's expiry is `i64::MAX + 1`.
    cases.append(case(
        "seam.host-admission-with-an-extreme-ttl-horizon.accepts",
        "operation",
        "host_admission",
        "python-host",
        dict(
            seam(supported_document),
            binding_token=sign(dict(BASE_BINDING, expires_at=9223372036854775808)),
            now=9223372036854775807,
            grant_ttl_seconds=1,
        ),
        accept(),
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
