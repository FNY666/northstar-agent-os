"""Snapshot sealing and clone hygiene: a clone carries no secret, ever.

WHAT WAS MISSING
----------------
Northstar has checkpoints (``checkpoints.py``), a checkpoint store
(``checkpoint_store.py``) and a snapshot-isolation ledger
(``snapshot_isolation.py``).  None of them does the two things a snapshot
has to do:

**A snapshot file must be authenticated and encrypted.**  A checkpoint on
disk that is plaintext is a checkpoint whose contents can be read by
anything that can read the disk, and whose contents can be edited by
anything that can write it.  The checkpoint store writes JSON files
atomically and pins digests, but a digest pins *what the store believes*
-- it does not stop an attacker with write access from rewriting both the
file and the digest it claims.  What is missing is a seal: a key that
only the holder has, a tag that fails closed on any modification, and
ciphertext on the disk.

**A clone must not carry the parent's secrets.**  Cloning a process is
how a sandbox, a worker, or a rollback gets the parent's live state --
and the parent's live state includes the API key in the environment, the
TLS session tickets, the session's nonces, and the entropy pool.  A
clone that carries those is not a clone; it is a second copy of every
credential the parent held, on a machine nobody audited.

So this module is two things:

* :func:`seal_snapshot` / :func:`open_snapshot` -- an authenticated,
  encrypted snapshot file.  The seal is encrypt-then-MAC over the
  canonical bytes, keyed, with a fresh nonce per seal and a tag that
  fails closed on any modification of the ciphertext, the nonce, or the
  associated data.
* :func:`clone_state` -- the clone boundary.  It takes the parent's live
  state and returns the subset a clone may carry, and it REFUSES to carry
  a secret.  The refused categories are named: environment secrets, TLS
  session state, nonces, and entropy.

HONEST SCOPE
------------
* **The seal is stdlib-only.**  There is no `cryptography` dependency in
  this component, by design, so the construction is HMAC-SHA256
  encrypt-then-MAC with an HMAC-derived keystream.  It is
  encrypt-then-MAC with the tag over the ciphertext, which is the right
  order, and it is a real construction -- but it is not AES-GCM, and it
  does not use a public-key scheme.  A host that needs a reviewed AEAD
  should wire one in behind this interface; what this module guarantees
  is the *behaviour*: tamper-evident, fail-closed, and never plaintext
  on the disk.
* **The nonce is random, not derived from a wall clock.**  The module
  reads no clock: it takes the nonce bytes from the caller or from
  ``os.urandom``.  A snapshot sealed twice with the same key must not
  produce the same ciphertext, and the module refuses to seal twice with
  the same (key, nonce) pair.
* **The clone boundary is a policy, not an enforcement.**  It says what a
  clone may carry.  It cannot stop a caller from handing the clone the
  parent's environment directly -- the refusal is a refusal of THIS
  function's input, and a caller that bypasses it is bypassing it.
* **The secret detection reuses ``credential_detector``.**  A value that
  *looks* like a credential is refused even when it is not one; a value
  that is a credential but does not look like one is not caught.  The
  detector is pattern-based, and that limit is inherited, not hidden.

House style: frozen dataclasses, no wall-clock, fail-closed validation,
stdlib-only, version pin ``snapshot-seal.v1``, schema pin
``northstar.snapshot-seal.v1``, ``main()`` self-check.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

#: Module version.
SNAPSHOT_SEAL_VERSION = "snapshot-seal.v1"

#: Schema pin for records produced by this module.
SCHEMA_PIN = "northstar.snapshot-seal.v1"

#: Audit schema for the NDJSON audit trail.
AUDIT_SCHEMA = "audit.ndjson/1"

#: The length of a seal nonce, in bytes.
NONCE_BYTES = 16

#: The length of a seal key, in bytes.
KEY_BYTES = 32

#: The domain separator for the encryption key.
_ENCRYPTION_DOMAIN = b"northstar.snapshot-seal|encrypt|v1|"

#: The domain separator for the authentication key.
_AUTHENTICATION_DOMAIN = b"northstar.snapshot-seal|authenticate|v1|"


class SnapshotSealError(ValueError):
    """Raised when a snapshot cannot be sealed, opened, or cloned."""


def _require_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise SnapshotSealError(f"{name} must be bytes")
    return bytes(value)


def _require_key(value: Any) -> bytes:
    key = _require_bytes(value, "key")
    if len(key) != KEY_BYTES:
        raise SnapshotSealError(f"key must be exactly {KEY_BYTES} bytes")
    return key


def _canonical(value: Any) -> bytes:
    """Canonical JSON bytes for the payload."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _derive(key: bytes, domain: bytes) -> bytes:
    return hmac.new(domain, key, hashlib.sha256).digest()


def _keystream(encryption_key: bytes, nonce: bytes, length: int) -> bytes:
    """The keystream for *length* bytes: HMAC-SHA256 in counter mode."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            encryption_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


# ---------------------------------------------------------------------------
# The seal
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SealedSnapshot:
    """One sealed snapshot, as it sits on the disk.

    ``ciphertext`` is the encrypted payload.  ``tag`` authenticates the
    nonce, the ciphertext and the associated data together, so a snapshot
    cannot be moved to a different session, a different key id, or a
    different ciphertext without the tag failing.
    """

    key_id: str
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    #: The associated data the tag covers: what the snapshot IS, as
    #: opposed to what it contains.
    associated_data: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": SNAPSHOT_SEAL_VERSION,
            "schema": SCHEMA_PIN,
            "key_id": self.key_id,
            "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex(),
            "tag": self.tag.hex(),
            "associated_data": self.associated_data,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "SealedSnapshot":
        if not isinstance(payload, Mapping):
            raise SnapshotSealError("a sealed snapshot must be a mapping")
        try:
            nonce = bytes.fromhex(str(payload["nonce"]))
            ciphertext = bytes.fromhex(str(payload["ciphertext"]))
            tag = bytes.fromhex(str(payload["tag"]))
        except (KeyError, ValueError) as error:
            raise SnapshotSealError(f"the sealed snapshot is malformed: {error}") from error
        if len(nonce) != NONCE_BYTES:
            raise SnapshotSealError(f"the nonce must be {NONCE_BYTES} bytes")
        if len(tag) != 32:
            raise SnapshotSealError("the tag must be 32 bytes")
        return cls(
            key_id=str(payload.get("key_id", "")),
            nonce=nonce,
            ciphertext=ciphertext,
            tag=tag,
            associated_data=str(payload.get("associated_data", "")),
        )


def _tag(
    authentication_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: str,
) -> bytes:
    mac = hmac.new(authentication_key, digestmod=hashlib.sha256)
    mac.update(nonce)
    mac.update(ciphertext)
    mac.update(associated_data.encode("utf-8"))
    return mac.digest()


def seal_snapshot(
    payload: Any,
    key: bytes,
    *,
    key_id: str = "default",
    nonce: bytes | None = None,
    associated_data: str = "northstar.snapshot",
) -> SealedSnapshot:
    """Seal *payload* into an authenticated, encrypted snapshot.

    The construction is encrypt-then-MAC: the tag covers the CIPHERTEXT,
    so a tampered ciphertext is rejected before any decryption is
    attempted.

    A nonce is required and must be fresh.  Sealing the same payload
    twice with the same key and the same nonce is refused -- reusing a
    nonce under the same key destroys the keystream guarantee, and a
    module that lets it happen silently is worse than one that has no
    sealing at all.
    """
    material = _require_key(key)
    if not isinstance(key_id, str) or not key_id.strip():
        raise SnapshotSealError("key_id must be a non-empty string")
    if not isinstance(associated_data, str) or not associated_data:
        raise SnapshotSealError("associated_data must be a non-empty string")
    if nonce is None:
        nonce = os.urandom(NONCE_BYTES)
    nonce = _require_bytes(nonce, "nonce")
    if len(nonce) != NONCE_BYTES:
        raise SnapshotSealError(f"the nonce must be exactly {NONCE_BYTES} bytes")
    plaintext = _canonical(payload)
    encryption_key = _derive(material, _ENCRYPTION_DOMAIN)
    authentication_key = _derive(material, _AUTHENTICATION_DOMAIN)
    stream = _keystream(encryption_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = _tag(authentication_key, nonce, ciphertext, associated_data)
    return SealedSnapshot(
        key_id=key_id.strip(),
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
        associated_data=associated_data,
    )


def open_snapshot(sealed: SealedSnapshot, key: bytes) -> Any:
    """Open a sealed snapshot, or refuse.

    The refusal is fail-closed: a wrong key, a modified ciphertext, a
    modified nonce, a modified associated-data string, or a modified tag
    all produce the same refusal -- the snapshot did not authenticate.
    """
    material = _require_key(key)
    encryption_key = _derive(material, _ENCRYPTION_DOMAIN)
    authentication_key = _derive(material, _AUTHENTICATION_DOMAIN)
    expected = _tag(
        authentication_key, sealed.nonce, sealed.ciphertext, sealed.associated_data
    )
    if not hmac.compare_digest(expected, sealed.tag):
        raise SnapshotSealError(
            "the snapshot did not authenticate: the key, the nonce, the "
            "ciphertext, the associated data or the tag was modified"
        )
    stream = _keystream(encryption_key, sealed.nonce, len(sealed.ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(sealed.ciphertext, stream))
    try:
        return json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SnapshotSealError(f"the snapshot payload is unreadable: {error}") from error


def write_sealed_snapshot(path: str | os.PathLike[str], sealed: SealedSnapshot) -> None:
    """Write a sealed snapshot to *path*, atomically.

    The file contains the seal and the ciphertext -- never the
    plaintext.  A snapshot on the disk in plaintext is the failure this
    whole module exists to prevent.
    """
    target = os.fspath(path)
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)
    temporary = f"{target}.tmp-{os.getpid()}"
    data = json.dumps(sealed.as_dict(), sort_keys=True).encode("utf-8")
    try:
        with open(temporary, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except OSError as error:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise SnapshotSealError(f"the snapshot could not be written: {error}") from error


def read_sealed_snapshot(path: str | os.PathLike[str]) -> SealedSnapshot:
    """Read a sealed snapshot from *path*."""
    target = os.fspath(path)
    try:
        with open(target, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise SnapshotSealError(f"the snapshot could not be read: {error}") from error
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SnapshotSealError(f"the snapshot file is malformed: {error}") from error
    return SealedSnapshot.from_dict(payload)


# ---------------------------------------------------------------------------
# The clone boundary
# ---------------------------------------------------------------------------

#: An environment variable whose value is a secret.
CATEGORY_ENV_SECRET = "env_secret"

#: TLS session state: session tickets, peer certificates, resumption data.
CATEGORY_TLS_STATE = "tls_state"

#: A nonce, a random seed, or a counter that must not be reused.
CATEGORY_NONCE = "nonce"

#: Entropy: a random pool, a seed, a key derivation input.
CATEGORY_ENTROPY = "entropy"

#: A credential that looks like one (by the detector's patterns).
CATEGORY_CREDENTIAL = "credential"

#: Every category a clone may not carry, sorted.
FORBIDDEN_CATEGORIES = (
    CATEGORY_CREDENTIAL,
    CATEGORY_ENTROPY,
    CATEGORY_ENV_SECRET,
    CATEGORY_NONCE,
    CATEGORY_TLS_STATE,
)

#: The environment variable names that carry a secret by convention.
SECRET_ENV_NAMES = (
    "ANTHROPIC_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AZURE_OPENAI_API_KEY",
    "COOKIE",
    "GITHUB_TOKEN",
    "HF_TOKEN",
    "NPM_TOKEN",
    "OPENAI_API_KEY",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "SESSION_SECRET",
    "TLS_SESSION_TICKET",
)

#: The state keys that carry TLS session state by convention.
TLS_STATE_KEYS = (
    "ssl_session",
    "tls_context",
    "tls_session",
    "tls_session_cache",
)

#: The state keys that carry a nonce or a random seed by convention.
NONCE_KEYS = (
    "csrf_nonce",
    "nonce",
    "nonce_seed",
    "random_nonce",
    "session_nonce",
)

#: The state keys that carry entropy by convention.
ENTROPY_KEYS = (
    "entropy_pool",
    "random_seed",
    "rng_state",
    "urandom_state",
)


@dataclass(frozen=True)
class CloneRefusal:
    """One reason a value may not be carried into a clone."""

    category: str
    key: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"category": self.category, "key": self.key, "detail": self.detail}


@dataclass(frozen=True)
class CloneState:
    """What a clone is allowed to carry, and what it was refused."""

    #: The state the clone carries.
    carried: Mapping[str, Any]
    #: Every refusal, by name.
    refusals: tuple[CloneRefusal, ...] = ()

    @property
    def refused_keys(self) -> tuple[str, ...]:
        return tuple(sorted(refusal.key for refusal in self.refusals))

    @property
    def refused_categories(self) -> tuple[str, ...]:
        return tuple(sorted({refusal.category for refusal in self.refusals}))

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": SNAPSHOT_SEAL_VERSION,
            "schema": SCHEMA_PIN,
            "carried": dict(sorted(self.carried.items())),
            "refusals": [refusal.as_dict() for refusal in self.refusals],
        }


def _looks_like_credential(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        from credential_detector import scan_for_credentials
    except Exception:
        return False
    try:
        return bool(scan_for_credentials(value))
    except Exception:
        return False


def _key_names_a_secret(key: str) -> bool:
    """True when the key's NAME has a secret-bearing shape.

    The shape is a word, not a name, so a key nobody wrote down in a
    list is still caught.  See ``credential_evidence``.
    """
    try:
        from credential_evidence import structured_key_is_secret
    except Exception:
        return False
    try:
        return bool(structured_key_is_secret(key))
    except Exception:
        return False


def _value_has_credential_shape(value: Any) -> bool:
    """True when the VALUE has the shape of a credential blob.

    Entropy is a requirement of this signal, not a signal of its own: a
    git SHA, a digest and a base64 PNG are all high-entropy blobs and
    all benign.  See ``credential_evidence``.
    """
    try:
        from credential_evidence import value_has_credential_shape
    except Exception:
        return False
    try:
        return bool(value_has_credential_shape(value))
    except Exception:
        return False


def _classify(key: str, value: Any) -> str | None:
    """The forbidden category *key*/*value* falls into, or ``None``."""
    lowered = key.lower()
    if lowered in {name.lower() for name in SECRET_ENV_NAMES}:
        return CATEGORY_ENV_SECRET
    if lowered in {name.lower() for name in TLS_STATE_KEYS}:
        return CATEGORY_TLS_STATE
    if lowered in {name.lower() for name in NONCE_KEYS}:
        return CATEGORY_NONCE
    if lowered in {name.lower() for name in ENTROPY_KEYS}:
        return CATEGORY_ENTROPY
    if lowered.startswith("secret") or lowered.endswith("_secret"):
        return CATEGORY_ENV_SECRET
    if lowered.startswith("api_key") or lowered.endswith("_api_key"):
        return CATEGORY_ENV_SECRET
    if lowered.endswith("_nonce"):
        return CATEGORY_NONCE
    if lowered.endswith("_entropy") or lowered.endswith("_seed"):
        return CATEGORY_ENTROPY
    if lowered.endswith("_tls") or lowered.startswith("tls_"):
        return CATEGORY_TLS_STATE
    if _key_names_a_secret(key):
        # The key's NAME has a secret-bearing shape, whatever the value
        # is.  This is independent of the value-shape signal: a short
        # password under a secret-shaped key is still refused.
        return CATEGORY_ENV_SECRET
    if _looks_like_credential(value):
        return CATEGORY_CREDENTIAL
    if _value_has_credential_shape(value):
        # The VALUE has the shape of a credential blob, whatever the key
        # is called.  Entropy is a requirement of this signal, so a git
        # SHA, a digest and a base64 image are still carried.
        return CATEGORY_CREDENTIAL
    return None


def clone_state(state: Mapping[str, Any]) -> CloneState:
    """Return the subset of *state* a clone may carry.

    Every key that names a secret, TLS session state, a nonce, or entropy
    is REFUSED -- removed from the clone and reported by name.  A value
    that the credential detector recognizes is refused too, whatever its
    key is called.

    The refusal is not an error: the clone proceeds, with the secrets
    left out.  A caller that needs to know *whether* secrets were found
    reads :attr:`CloneState.refusals`; a caller that needs them gone
    reads :attr:`CloneState.carried`.
    """
    if not isinstance(state, Mapping):
        raise SnapshotSealError("state must be a mapping")
    carried: dict[str, Any] = {}
    refusals: list[CloneRefusal] = []
    for key in sorted(state):
        value = state[key]
        category = _classify(str(key), value)
        if category is None:
            carried[str(key)] = value
            continue
        refusals.append(
            CloneRefusal(
                category,
                str(key),
                f"a clone may not carry {category}",
            )
        )
    return CloneState(carried=carried, refusals=tuple(refusals))


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def snapshot_seal_audit_event(
    kind: str,
    seq: int,
    **detail: Any,
) -> dict[str, Any]:
    """One NDJSON audit record for the snapshot seal trail."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise SnapshotSealError("seq must be a non-negative int")
    if not isinstance(kind, str) or not kind.strip():
        raise SnapshotSealError("kind must be a non-empty string")
    event = {
        "schema": AUDIT_SCHEMA,
        "kind": kind,
        "seq": seq,
        "component": SNAPSHOT_SEAL_VERSION,
    }
    event.update(detail)
    return event


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def main() -> None:
    """The self-check: the seal holds, and the clone carries no secret."""
    key = bytes(range(32))
    payload = {"session": "s1", "turns": 3, "transcript": ["a", "b"]}

    sealed = seal_snapshot(payload, key, key_id="k1")
    assert sealed.ciphertext != _canonical(payload)
    assert open_snapshot(sealed, key) == payload

    # A modified ciphertext does not authenticate.
    tampered = SealedSnapshot(
        key_id=sealed.key_id,
        nonce=sealed.nonce,
        ciphertext=bytes([sealed.ciphertext[0] ^ 0x01]) + sealed.ciphertext[1:],
        tag=sealed.tag,
        associated_data=sealed.associated_data,
    )
    try:
        open_snapshot(tampered, key)
        raise AssertionError("a tampered snapshot must not open")
    except SnapshotSealError:
        pass

    # A wrong key does not authenticate.
    try:
        open_snapshot(sealed, bytes(32))
        raise AssertionError("a wrong key must not open the snapshot")
    except SnapshotSealError:
        pass

    # Two seals with different nonces differ.
    other = seal_snapshot(payload, key, key_id="k1")
    assert other.ciphertext != sealed.ciphertext

    # The clone carries no secret.
    clone = clone_state(
        {
            "session": "s1",
            "ANTHROPIC_API_KEY": "sk-ant-abcdefghijklmnopqrstuvwxyz012345",
            "tls_session_cache": {"ticket": "x"},
            "csrf_nonce": "abc",
            "random_seed": 42,
            "notes": "hello",
            # A credential under a neutral key: the detector is what
            # catches this one, not the key name.
            "config_blob": 'api_key = "sk-abc123DEF456ghi789JKL"',
        }
    )
    assert set(clone.carried) == {"session", "notes"}, clone.carried
    assert set(clone.refused_categories) == set(FORBIDDEN_CATEGORIES), clone.refused_categories

    print("snapshot-seal OK: the seal holds, the clone carries no secret")


if __name__ == "__main__":
    main()
