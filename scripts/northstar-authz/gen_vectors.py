#!/usr/bin/env python3
"""Generate the differential vector file.

The vectors are GENERATED, not hand-written, so that:

* the set is reproducible -- re-running this script yields the same file,
  byte for byte;
* every family has a stated shape, and the count is a consequence of the
  shapes rather than a number somebody typed;
* the rejection paths are as deliberate as the acceptance paths.

The generated file is committed; this script is how it was made, and the
Rust harness checks the file against it (the ``vectors`` test asserts the
file is the current output of this generator).

Run::

    python3 tools/gen_vectors.py > vectors/vectors.jsonl
"""
from __future__ import annotations

import base64 as base64_module
import base64
import hashlib as hashlib_module
import hmac as hmac_module
import json
import sys
from pathlib import Path
from typing import Any

AUTHORIZATION_SCHEMA_VERSION = "northstar.authorization.v1"
RUN_SCHEMA_VERSION = "northstar.run.v1"


def request(**overrides: Any) -> dict[str, Any]:
    """A structurally valid run request."""
    base = {
        "schema_version": RUN_SCHEMA_VERSION,
        "run_id": "run-001",
        "actor_id": "actor-001",
        "workspace_id": "workspace-001",
        "task_kind": "research",
        "prompt": "Collect the verified facts.",
        "timeout_ms": 10_000,
        "requested_capabilities": [],
        "parent_run_id": None,
    }
    base.update(overrides)
    return base


def authorization(**overrides: Any) -> dict[str, Any]:
    """A structurally valid authorization document."""
    base = {
        "schema_version": AUTHORIZATION_SCHEMA_VERSION,
        "actor_id": "actor-001",
        "run_id": "run-001",
        "workspace_id": "workspace-001",
        "capabilities": ["research"],
        "policy_revision": "2026-09-07.r1",
        "expires_at": 1_500,
    }
    base.update(overrides)
    return base


def binding(**overrides: Any) -> dict[str, Any]:
    """A structurally valid binding document."""
    base = {
        "schema_version": RUN_SCHEMA_VERSION,
        "run_id": "run-001",
        "actor_id": "actor-001",
        "workspace_id": "workspace-001",
        "expires_at": 1_500,
    }
    base.update(overrides)
    return base


def policy(actor: str = "actor-001", capabilities: Any = None, revision: str = "2026-09-07.r1"):
    return {
        "revision": revision,
        "actor_capabilities": {actor: capabilities if capabilities is not None else ["research"]},
    }


def emit(vectors: list[dict[str, Any]]) -> None:
    """Write the vectors as JSON Lines.

    ``ensure_ascii=True`` is deliberate.  The vector file carries values
    that contain U+2028 and U+2029 -- they are the LINE SEPARATOR and
    PARAGRAPH SEPARATOR characters, and CPython's ``str.splitlines()``
    splits a string on them.  A reader that used ``splitlines()`` would
    therefore see a vector file with two broken lines, and the vector
    that exercises "U+2028 is whitespace to CPython" would be the one to
    break.  Escaping the non-ASCII characters keeps the format honestly
    line-oriented: every line is one vector, and every line ends at a
    single ``\n``.

    The escaping is transparent: ``json.loads`` turns ``\u2028`` back
    into the character, so the vector still carries the character the
    test is about.
    """
    for vector in vectors:
        sys.stdout.write(
            json.dumps(vector, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            + "\n"
        )


def main() -> int:
    vectors: list[dict[str, Any]] = []

    def add(vector_id: str, kind: str, **fields: Any) -> None:
        vector = {"id": vector_id, "kind": kind}
        vector.update(fields)
        vectors.append(vector)

    # --- the id rule ---------------------------------------------------
    id_values = [
        ("plain", "run-001"),
        ("one-char", "a"),
        # One character AND outside the alphabet: the charset gate runs
        # FIRST, so this is a SEGMENT error and not a padding error.
        ("one-char-not-in-the-alphabet", "."),
        ("empty", ""),
        ("with-space", "run 001"),
        ("with-tab", "run\t001"),
        ("with-newline", "run\n001"),
        ("with-slash", "run/001"),
        ("with-backslash", "run\\001"),
        ("with-asterisk", "*"),
        ("non-ascii-letter", "é"),
        ("non-ascii-digit", "١"),
        ("emoji", "run-😀"),
        ("separator-control", "run\x1c001"),
        ("separator-control-1d", "run\x1d001"),
        ("separator-control-1e", "run\x1e001"),
        ("separator-control-1f", "run\x1f001"),
        ("nbsp", "run 001"),
        ("line-separator", "run 001"),
        ("zero-width-space", "run​001"),
        ("combining-mark", "ruń001"),
        ("other-alphabetic", "runͅ001"),
        ("max-length", "a" * 128),
        ("over-max-length", "a" * 129),
        ("max-length-emoji", "😀" * 128),
        ("over-max-length-emoji", "😀" * 129),
    ]
    for label, value in id_values:
        add("id.%s" % label, "valid_id", field="run_id", payload=value)
    # The same rule under another field name: the message names the field.
    for label, value in [("plain", "ok"), ("empty", ""), ("long", "a" * 129)]:
        add("id.field.%s" % label, "valid_id", field="actor_id", payload=value)

    # --- the policy revision rule -------------------------------------
    revision_values = [
        ("plain", "2026-09-07.r1"),
        ("none", None),
        ("empty", ""),
        ("with-space", "rev 1"),
        ("with-slash", "rev/1"),
        ("non-string", 7),
        ("bool", True),
        ("list", ["rev"]),
        ("too-long", "a" * 129),
        ("max-length", "a" * 128),
    ]
    for label, value in revision_values:
        add("revision.%s" % label, "validate_revision", payload=value)

    # --- the policy schema version ------------------------------------
    schema_values = [
        ("none", None),
        ("supported", "northstar.policy.v1"),
        ("unsupported", "northstar.policy.v2"),
        ("int", 1),
        ("bool", True),
        ("list", ["northstar.policy.v1"]),
    ]
    for label, value in schema_values:
        add("policy-schema.%s" % label, "validate_schema_version", payload=value)

    # --- the run request -----------------------------------------------
    request_cases: list[tuple[str, Any]] = [
        ("valid", request()),
        ("valid-with-capabilities", request(requested_capabilities=["research", "search"])),
        ("valid-with-parent", request(parent_run_id="run-000")),
        ("not-an-object", ["not", "an", "object"]),
        ("unknown-field", dict(request(), extra=1)),
        ("two-unknown-fields", dict(request(), zeta=1, alpha=2)),
        ("wrong-schema-version", request(schema_version="northstar.run.v2")),
        ("missing-schema-version", {k: v for k, v in request().items() if k != "schema_version"}),
        ("empty-run-id", request(run_id="")),
        ("missing-run-id", {k: v for k, v in request().items() if k != "run_id"}),
        ("run-id-with-space", request(run_id="run 001")),
        ("run-id-with-slash", request(run_id="run/001")),
        ("run-id-wildcard", request(run_id="*")),
        ("run-id-too-long", request(run_id="a" * 129)),
        ("actor-id-empty", request(actor_id="")),
        ("workspace-id-empty", request(workspace_id="")),
        ("bad-task-kind", request(task_kind="unknown")),
        ("wildcard-task-kind", request(task_kind="*")),
        ("empty-task-kind", request(task_kind="")),
        ("missing-task-kind", {k: v for k, v in request().items() if k != "task_kind"}),
        ("empty-prompt", request(prompt="")),
        ("whitespace-prompt", request(prompt="   ")),
        ("separator-control-prompt", request(prompt="\x1c")),
        ("non-string-prompt", request(prompt=42)),
        ("missing-prompt", {k: v for k, v in request().items() if k != "prompt"}),
        ("timeout-too-small", request(timeout_ms=999)),
        ("timeout-too-large", request(timeout_ms=300_001)),
        ("timeout-bool", request(timeout_ms=True)),
        ("timeout-float", request(timeout_ms=10_000.0)),
        ("timeout-string", request(timeout_ms="10000")),
        ("timeout-missing", {k: v for k, v in request().items() if k != "timeout_ms"}),
        ("capabilities-not-a-list", request(requested_capabilities="research")),
        ("capabilities-too-many", request(requested_capabilities=["c%d" % i for i in range(17)])),
        ("capabilities-max", request(requested_capabilities=["c%d" % i for i in range(16)])),
        ("capability-empty", request(requested_capabilities=[""])),
        ("capability-not-a-string", request(requested_capabilities=[7])),
        ("capability-duplicate", request(requested_capabilities=["research", "research"])),
        ("capability-too-long", request(requested_capabilities=["c" * 65])),
        ("capability-wildcard", request(requested_capabilities=["*"])),
        ("parent-run-id-empty", request(parent_run_id="")),
        ("parent-run-id-with-space", request(parent_run_id="run 000")),
        ("parent-run-id-too-long", request(parent_run_id="a" * 129)),
        ("parent-run-id-int", request(parent_run_id=5)),
    ]
    for label, payload in request_cases:
        add("request.%s" % label, "validate_run_request", payload=payload)

    # --- the authorization document ------------------------------------
    authorization_cases: list[tuple[str, Any]] = [
        ("valid", authorization()),
        ("valid-empty-capabilities", authorization(capabilities=[])),
        ("valid-many-capabilities", authorization(capabilities=["c%d" % i for i in range(16)])),
        ("not-an-object", "not an object"),
        ("unknown-field", dict(authorization(), extra=1)),
        ("two-unknown-fields", dict(authorization(), zeta=1, alpha=2)),
        ("wrong-schema-version", authorization(schema_version="northstar.authorization.v2")),
        ("missing-schema-version", {k: v for k, v in authorization().items() if k != "schema_version"}),
        ("empty-actor-id", authorization(actor_id="")),
        ("wildcard-actor-id", authorization(actor_id="*")),
        ("actor-id-with-space", authorization(actor_id="actor 001")),
        ("run-id-too-long", authorization(run_id="a" * 129)),
        ("policy-revision-empty", authorization(policy_revision="")),
        ("policy-revision-wildcard", authorization(policy_revision="*")),
        ("policy-revision-with-space", authorization(policy_revision="rev 1")),
        ("capabilities-not-a-list", authorization(capabilities="research")),
        ("capabilities-too-many", authorization(capabilities=["c%d" % i for i in range(17)])),
        ("capability-empty", authorization(capabilities=[""])),
        ("capability-not-a-string", authorization(capabilities=[7])),
        ("capability-duplicate", authorization(capabilities=["research", "research"])),
        ("capability-too-long", authorization(capabilities=["c" * 65])),
        ("capability-wildcard", authorization(capabilities=["*"])),
        ("capability-wildcard-and-duplicate", authorization(capabilities=["*", "*"])),
        ("expires-at-zero", authorization(expires_at=0)),
        ("expires-at-negative", authorization(expires_at=-1)),
        ("expires-at-bool", authorization(expires_at=True)),
        ("expires-at-float", authorization(expires_at=1.5)),
        ("expires-at-string", authorization(expires_at="1500")),
        ("expires-at-missing", {k: v for k, v in authorization().items() if k != "expires_at"}),
    ]
    for label, payload in authorization_cases:
        add("authorization.%s" % label, "validate_authorization", payload=payload)

    # --- the binding document -----------------------------------------
    binding_cases: list[tuple[str, Any]] = [
        ("valid", binding()),
        ("not-an-object", 42),
        ("unknown-field", dict(binding(), extra=1)),
        ("wrong-schema-version", binding(schema_version="northstar.run.v2")),
        ("empty-run-id", binding(run_id="")),
        ("run-id-with-space", binding(run_id="run 001")),
        ("expires-at-zero", binding(expires_at=0)),
        ("expires-at-bool", binding(expires_at=True)),
        ("expires-at-missing", {k: v for k, v in binding().items() if k != "expires_at"}),
    ]
    for label, payload in binding_cases:
        add("binding.%s" % label, "validate_binding", payload=payload)

    # --- the host policy ----------------------------------------------
    policy_cases: list[tuple[str, Any]] = [
        ("valid", ("2026-09-07.r1", {"actor-001": ["research"]})),
        ("valid-empty-capabilities", ("2026-09-07.r1", {"actor-001": []})),
        ("valid-many-actors", ("2026-09-07.r1", {"actor-001": ["research"], "actor-002": ["search"]})),
        ("revision-empty", ("", {"actor-001": ["research"]})),
        ("revision-with-space", ("rev 1", {"actor-001": ["research"]})),
        ("revision-wildcard", ("*", {"actor-001": ["research"]})),
        ("revision-too-long", ("a" * 129, {"actor-001": ["research"]})),
        ("revision-not-a-string", (7, {"actor-001": ["research"]})),
        ("actors-not-a-mapping", ("rev-1", ["actor-001"])),
        ("actor-empty", ("rev-1", {"": ["research"]})),
        ("actor-wildcard", ("rev-1", {"*": ["research"]})),
        ("actor-with-space", ("rev-1", {"actor 001": ["research"]})),
        ("capabilities-a-string", ("rev-1", {"actor-001": "research"})),
        ("capabilities-not-iterable", ("rev-1", {"actor-001": 5})),
        ("capabilities-none", ("rev-1", {"actor-001": None})),
        ("capability-empty", ("rev-1", {"actor-001": [""]})),
        ("capability-not-a-string", ("rev-1", {"actor-001": [7]})),
        ("capability-wildcard", ("rev-1", {"actor-001": ["*"]})),
        ("capability-duplicate", ("rev-1", {"actor-001": ["research", "research"]})),
        ("capability-too-long", ("rev-1", {"actor-001": ["c" * 65]})),
    ]
    for label, (revision, actors) in policy_cases:
        add(
            "policy.%s" % label,
            "host_policy",
            revision=revision,
            actor_capabilities=actors,
        )

    # --- signing and verifying ----------------------------------------
    secrets = ["authorization-test-secret", "s", "another-secret-value"]
    for index, secret in enumerate(secrets):
        add(
            "sign-authorization.%d" % index,
            "sign_authorization",
            payload=authorization(),
            secret=secret,
        )
        add(
            "sign-binding.%d" % index,
            "sign_binding",
            payload=binding(),
            secret=secret,
        )

    add(
        "sign-authorization.invalid-document",
        "sign_authorization",
        payload=authorization(expires_at=0),
        secret="secret",
    )
    add(
        "sign-binding.invalid-document",
        "sign_binding",
        payload=binding(expires_at=-1),
        secret="secret",
    )

    # The tokens to verify are the ones the Python side signs; they are
    # computed here so the vector file does not carry a hand-copied
    # token that could drift from the implementation.
    def sign_authorization_token(document: dict[str, Any], secret: str) -> str:
        payload = base64.urlsafe_b64encode(
            json.dumps(
                document,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii").rstrip("=")
        signature = base64.urlsafe_b64encode(
            hmac_module.new(
                secret.encode("utf-8"), payload.encode("ascii"), hashlib_module.sha256
            ).digest()
        ).decode("ascii").rstrip("=")
        return "%s.%s" % (payload, signature)

    def sign_binding_token(document: dict[str, Any], secret: str) -> str:
        payload = base64_module.urlsafe_b64encode(
            json.dumps(
                document,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii").rstrip("=")
        signature = base64_module.urlsafe_b64encode(
            hmac_module.new(
                secret.encode("utf-8"), payload.encode("ascii"), hashlib_module.sha256
            ).digest()
        ).decode("ascii").rstrip("=")
        return "%s.%s" % (payload, signature)

    good_token = sign_authorization_token(authorization(), "secret")
    binding_token = sign_binding_token(binding(), "secret")
    wrong_secret_token = sign_authorization_token(authorization(), "other-secret")
    expired_token = sign_authorization_token(authorization(expires_at=100), "secret")
    expired_binding_token = sign_binding_token(binding(expires_at=100), "secret")

    verify_authorization_cases = [
        ("valid", good_token, "secret", 1_000),
        ("valid-at-the-boundary", good_token, "secret", 1_499),
        ("expired", good_token, "secret", 1_500),
        ("expired-past", good_token, "secret", 9_999),
        ("wrong-secret", good_token, "other", 1_000),
        ("signed-with-another-secret", wrong_secret_token, "secret", 1_000),
        ("already-expired", expired_token, "secret", 100),
        ("empty-token", "", "secret", 1_000),
        ("no-dot", "abc", "secret", 1_000),
        ("two-dots", "a.b.c", "secret", 1_000),
        ("bad-base64-payload", "!!!.abc", "secret", 1_000),
        ("bad-base64-signature", "%s.!!!" % good_token.split(".")[0], "secret", 1_000),
        ("one-char-payload", "a.b", "secret", 1_000),
        ("truncated-signature", good_token[:-4], "secret", 1_000),
        ("empty-secret", good_token, "", 1_000),
    ]
    for label, token, secret, now in verify_authorization_cases:
        add(
            "verify-authorization.%s" % label,
            "verify_authorization",
            payload=token,
            secret=secret,
            now=now,
        )

    verify_binding_cases = [
        ("valid", binding_token, "secret", 1_000),
        ("expired", binding_token, "secret", 1_500),
        ("wrong-secret", binding_token, "other", 1_000),
        ("already-expired", expired_binding_token, "secret", 100),
        ("empty-token", "", "secret", 1_000),
        ("no-dot", "abc", "secret", 1_000),
        ("two-dots", "a.b.c", "secret", 1_000),
        ("bad-base64-payload", "!!!.abc", "secret", 1_000),
        ("one-char-payload", "a.b", "secret", 1_000),
        ("empty-secret", binding_token, "", 1_000),
    ]
    for label, token, secret, now in verify_binding_cases:
        add(
            "verify-binding.%s" % label,
            "verify_binding",
            payload=token,
            secret=secret,
            now=now,
        )

    # --- the whole boundary -------------------------------------------
    authorize_cases: list[tuple[str, Any]] = [
        (
            "valid",
            dict(
                run=request(requested_capabilities=["research"]),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "valid-no-capabilities",
            dict(
                run=request(),
                binding=binding(),
                policy=policy(capabilities=[]),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "valid-two-capabilities",
            dict(
                run=request(requested_capabilities=["research", "search"]),
                binding=binding(),
                policy=policy(capabilities=["research", "search"]),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-ttl-caps-the-expiry",
            dict(
                run=request(),
                binding=binding(expires_at=10_000),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=60,
            ),
        ),
        (
            "the-binding-caps-the-expiry",
            dict(
                run=request(),
                binding=binding(expires_at=1_100),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-actor-is-not-listed",
            dict(
                run=request(actor_id="actor-999"),
                binding=binding(actor_id="actor-999"),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-capability-is-not-allowed",
            dict(
                run=request(requested_capabilities=["write"]),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-run-id-does-not-match",
            dict(
                run=request(run_id="run-002"),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-actor-id-does-not-match",
            dict(
                run=request(actor_id="actor-002"),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-workspace-id-does-not-match",
            dict(
                run=request(workspace_id="workspace-002"),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-binding-is-expired",
            dict(
                run=request(),
                binding=binding(expires_at=1_000),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-run-is-invalid",
            dict(
                run=request(task_kind="unknown"),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=300,
            ),
        ),
        (
            "the-ttl-is-zero",
            dict(
                run=request(),
                binding=binding(),
                policy=policy(),
                now=1_000,
                secret="secret",
                grant_ttl_seconds=0,
            ),
        ),
    ]
    for label, fields in authorize_cases:
        add("authorize.%s" % label, "authorize_run", **fields)

    # --- the canonical JSON -------------------------------------------
    canonical_cases: list[tuple[str, Any]] = [
        ("flat", {"b": 1, "a": 2}),
        ("mixed-case", {"B": 1, "a": 2, "A": 3}),
        ("nested", {"z": {"b": 1, "a": [1, 2]}}),
        ("empty-object", {}),
        ("empty-array", {"a": []}),
        ("booleans", {"t": True, "f": False}),
        ("null", {"n": None}),
        ("negative", {"n": -17}),
        ("zero", {"n": 0}),
        ("big-int", {"n": 2**62}),
        ("non-ascii", {"k": "é"}),
        ("non-ascii-key", {"é": 1, "a": 2}),
        ("control-characters", {"k": "\x00\x1f"}),
        ("del", {"k": "\x7f"}),
        ("line-separator", {"k": " "}),
        ("quotes-and-backslash", {"k": 'a"b\\c'}),
        ("short-escapes", {"k": "\b\f\n\r\t"}),
        ("emoji", {"k": "😀"}),
        ("non-ascii-value-and-key", {"é": "é"}),
        ("combining-mark", {"k": "\u0301"}),
        ("array-of-objects", {"a": [{"z": 1, "a": 2}]}),
    ]
    for label, payload in canonical_cases:
        add("canonical.%s" % label, "canonical_json", payload=payload)

    # --- the base64url codec ------------------------------------------
    encode_payloads = [
        ("empty", ""),
        ("one-byte", "61"),
        ("text", "48656c6c6f"),
        ("json", "7b2261223a20317d"),
        ("binary", "00ff8007"),
    ]
    for label, payload in encode_payloads:
        add("b64-encode.%s" % label, "base64url_encode", payload=payload)

    decode_payloads = [
        ("empty", ""),
        ("one-char", "a"),
        # One character AND outside the alphabet: the charset gate runs
        # FIRST, so this is a SEGMENT error and not a padding error.
        ("one-char-not-in-the-alphabet", "."),
        ("two-chars", "aQ"),
        ("three-chars", "aGk"),
        ("four-chars", "aGVs"),
        ("padding-in-the-middle", "aG=s"),
        ("plus", "a+b"),
        ("slash", "a/b"),
        ("space", "a b"),
        ("non-ascii-one-char", "é"),
        ("non-ascii-two-chars", "éé"),
        # U+0345 is alphabetic to RUST and not to CPython.  U+0305 (the
        # combining overline) is alphabetic to NEITHER, so it would not
        # have distinguished the two implementations.
        ("other-alphabetic", "\u0345"),
        ("other-alphabetic-plus-alnum", "\u0345a"),
        ("non-zero-trailing-bits", "QUFB"),
        # "QUJ" is three symbols: the last one, "J", carries bits that
        # are discarded when the two bytes are decoded, and they are NOT
        # zero.  CPython's `validate=True` decoder accepts the segment
        # and yields b"AB"; a decoder that insists the discarded bits be
        # zero refuses it.
        ("non-zero-trailing-bits-two-bytes", "QUJ"),
        ("valid-text", "aGVsbG8"),
        ("url-safe", "-_-_"),
    ]
    for label, payload in decode_payloads:
        add("b64-decode.%s" % label, "base64url_decode", payload=payload)

    emit(vectors)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
