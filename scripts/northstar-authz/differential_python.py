#!/usr/bin/env python3
"""The Python side of the differential harness.

The harness runs the SAME vector through the Python implementation and the
Rust crate and compares the two outputs byte for byte.  This script is the
Python half: it reads a vector file, evaluates it against
``components/northstar-host/authorization.py`` (with its helpers in
``components/northstar-run-contract/``), and prints one JSON line per
vector holding the result.

The Rust half is ``crates/northstar-authz/tests/differential.rs``, which
reads the same file, evaluates it against the crate, and compares.

Usage::

    python3 tools/differential_python.py vectors/vectors.jsonl

Each output line is a JSON object::

    {"id": "...", "result": {"kind": "...", ...}}

The ``kind`` is one of:

* ``ok``       -- a token was produced; ``token`` holds it.
* ``errors``   -- the call raised; ``errors`` holds the error tuple.
* ``message``  -- the call raised; ``message`` holds the message.

The Rust side must produce the SAME object for every vector.  The
comparison is on the serialized JSON, so a difference in an error
message, in the ORDER of an error tuple, or in a single byte of a token
is a failure.

Nothing here reads the clock or the environment: every vector carries its
own ``now``, ``secret`` and inputs, so the two runs are comparable.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any

#: The repository root.  The script lives in ``scripts/northstar-authz/``,
#: two directories below the root.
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

#: The vector kinds this harness knows.
KINDS = (
    "valid_id",
    "validate_revision",
    "validate_schema_version",
    "validate_run_request",
    "validate_authorization",
    "validate_binding",
    "host_policy",
    "sign_authorization",
    "verify_authorization",
    "sign_binding",
    "verify_binding",
    "authorize_run",
    "canonical_json",
    "base64url_encode",
    "base64url_decode",
)


def _result_error(callable_, *args, **kwargs) -> dict[str, Any]:
    """Run the call and describe what it did."""
    try:
        value = callable_(*args, **kwargs)
    except ValueError as error:
        return {"kind": "message", "message": str(error)}
    return {"kind": "ok", "value": value}


def _errors(value: Any) -> list[str]:
    return list(value.errors)


def evaluate(vector: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one vector against the Python implementation."""
    kind = vector["kind"]
    payload = vector.get("payload")

    if kind == "valid_id":
        return _result_error(lambda: C._valid_id(payload, vector["field"]))

    if kind == "validate_revision":
        return _result_error(lambda: list(P.validate_revision(payload)))

    if kind == "validate_schema_version":
        return _result_error(lambda: list(P.validate_schema_version(payload)))

    if kind == "validate_run_request":
        validation = C.validate_run_request(payload)
        return {"kind": "errors", "errors": _errors(validation)}

    if kind == "validate_authorization":
        return {"kind": "errors", "errors": list(A._validate_authorization(payload))}

    if kind == "validate_binding":
        return {"kind": "errors", "errors": list(B._validate_binding(payload))}

    if kind == "host_policy":
        try:
            built = A.HostPolicy.from_mapping(
                vector["revision"], vector["actor_capabilities"]
            )
        except ValueError as error:
            return {"kind": "message", "message": str(error)}
        return {
            "kind": "ok",
            "revision": built.revision,
            "actors": {
                actor: sorted(capabilities)
                for actor, capabilities in built.actor_capabilities.items()
            },
        }

    if kind == "sign_authorization":
        try:
            token = A.sign_authorization(payload, vector["secret"].encode("utf-8"))
        except ValueError as error:
            return {"kind": "message", "message": str(error)}
        return {"kind": "ok", "token": token}

    if kind == "verify_authorization":
        validation = A.verify_authorization(
            payload, vector["secret"].encode("utf-8"), now=vector["now"]
        )
        return {
            "kind": "ok",
            "valid": validation.ok,
            "errors": list(validation.errors),
        }

    if kind == "sign_binding":
        try:
            token = B.sign_binding(payload, vector["secret"].encode("utf-8"))
        except ValueError as error:
            return {"kind": "message", "message": str(error)}
        return {"kind": "ok", "token": token}

    if kind == "verify_binding":
        validation = B.verify_binding(
            payload, vector["secret"].encode("utf-8"), now=vector["now"]
        )
        return {
            "kind": "ok",
            "valid": validation.ok,
            "errors": list(validation.errors),
        }

    if kind == "authorize_run":
        policy = A.HostPolicy.from_mapping(
            vector["policy"]["revision"], vector["policy"]["actor_capabilities"]
        )
        token = B.sign_binding(
            vector["binding"], vector["secret"].encode("utf-8")
        )
        binding_validation = B.verify_binding(
            token, vector["secret"].encode("utf-8"), now=vector["now"]
        )
        try:
            grant = A.authorize_run(
                vector["run"],
                binding_validation,
                policy,
                now=vector["now"],
                secret=vector["secret"].encode("utf-8"),
                grant_ttl_seconds=vector["grant_ttl_seconds"],
            )
        except ValueError as error:
            return {"kind": "message", "message": str(error)}
        return {"kind": "ok", "token": grant}

    if kind == "canonical_json":
        return {
            "kind": "ok",
            "canonical": A._canonical_json(payload).decode("utf-8"),
        }

    if kind == "base64url_encode":
        return {
            "kind": "ok",
            "encoded": A._encode(bytes.fromhex(payload)),
        }

    if kind == "base64url_decode":
        try:
            decoded = A._decode(payload)
        except ValueError as error:
            return {"kind": "message", "message": str(error)}
        return {"kind": "ok", "decoded": decoded.hex()}

    raise ValueError("unknown vector kind: %s" % kind)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(argv[1])
    count = 0
    # Split on "\n" ONLY.  ``str.splitlines()`` also splits on U+2028 and
    # U+2029, and the vector file deliberately carries those characters.
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        vector = json.loads(line)
        result = evaluate(vector)
        count += 1
        sys.stdout.write(
            json.dumps(
                {"id": vector["id"], "result": result},
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
    sys.stderr.write("evaluated %d vectors\n" % count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
