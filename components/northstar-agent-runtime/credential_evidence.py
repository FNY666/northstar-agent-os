"""Credential evidence beyond the pattern detector: shape, key and entropy.

WHAT THIS IS
------------
``credential_detector`` finds credentials by PATTERN: a vendor prefix
(``sk-``, ``AKIA``, ``ghp_``), an assignment (``api_key=...``), a PEM
block.  Those are strong signals and they are worth keeping.

They are not sufficient.  A secret with no recognisable prefix and a
neutral key -- ``{"blob": "<48 random base64 characters>"}`` -- matches
no pattern, because a bare blob has nothing to pattern-match on.  The
slice-32 design doc named this honestly: "the key-name set is the
primary defence, not the pattern", and the key-name set is CLOSED, so
a key outside it is carried into the clone.

This module supplies three signals that are not a closed list:

* **Structured-key evidence.**  The key's NAME has a secret-bearing
  shape: ``*_token``, ``*_password``, ``*_credential``, ``*_auth``,
  ``*_bearer``, ``*_private_key``, ``*_access_key``, ``*_secret`` and
  friends.  The vocabulary is a shape, not a list of names, so a name
  nobody wrote down is still caught.
* **Value shape.**  The value has a credential STRUCTURE: a long blob
  of one alphabet family (base64 / base32 / hex) whose character
  distribution is not what an identifier or a sentence looks like.
* **Entropy.**  Shannon entropy over the character distribution, in
  bits per character.

WHY ENTROPY IS A REQUIREMENT AND NOT A SIGNAL
---------------------------------------------
Entropy on its own is not a credential detector.  A git commit SHA, a
SHA-256 digest, a UUID and a base64 PNG all score high, and all four
are ordinary state that a clone must carry.  So entropy is used as a
REQUIREMENT of the shape signal: the value must have the shape of a
credential blob AND the character distribution of a random one.

THE FALSE-POSITIVE CONTROLS ARE PART OF THE DETECTOR
-----------------------------------------------------
A detector that refuses everything masks every other check, and a clone
that silently drops half its state is not a clean clone, it is a broken
one.  So the exemptions are part of the rule set, not afterthoughts:

* a hex value of a DIGEST LENGTH (32, 40, 64 -- MD5, SHA-1, SHA-256)
  is an identifier, not a secret;
* a base64 value that decodes to a known binary MAGIC (a PNG, a JPEG, a
  PDF, a GIF) is a file, not a secret;
* a value with spaces is prose, not a blob.

None of these exemptions is universal: a key whose NAME says
``password`` is refused whatever its value looks like, because the
structured-key signal is independent of the value.

House style: stdlib-only, no wall-clock, deterministic, fail-closed on
malformed input, version pin ``credential-evidence.v1``, schema pin
``northstar.credential-evidence.v1``, ``main()`` self-check.
"""

from __future__ import annotations

import ast
import base64
import binascii
import math
import re
from pathlib import Path as _Path
from typing import Any

#: Module version.
CREDENTIAL_EVIDENCE_VERSION = "credential-evidence.v1"

#: Schema pin for the records this module produces.
SCHEMA_PIN = "northstar.credential-evidence.v1"

# ---------------------------------------------------------------------------
# The structured-key signal
# ---------------------------------------------------------------------------

#: Words that name a secret wherever they appear in a key.
SECRET_WORDS = frozenset(
    {
        "password",
        "passwords",
        "passwd",
        "passwds",
        "pwd",
        "passphrase",
        "passphrases",
        "secret",
        "secrets",
        "token",
        "tokens",
        "credential",
        "credentials",
        "creds",
        "apikey",
        "auth",
        "bearer",
    }
)

#: Two-word compounds that name a secret.  ``key`` on its own is far too
#: generic to be a signal -- ``sort_key``, ``partition_key`` and
#: ``public_key`` are ordinary state -- so the compound is what counts.
SECRET_COMPOUNDS = frozenset(
    {
        ("private", "key"),
        ("access", "key"),
        ("secret", "key"),
        ("session", "key"),
        ("signing", "key"),
        ("encryption", "key"),
        ("master", "key"),
        ("api", "key"),
        ("client", "secret"),
        ("consumer", "key"),
    }
)

#: Trailing words that say the key DESCRIBES a secret rather than holding
#: one.  ``password_hint`` is a hint; ``password`` is the password.
NON_SECRET_TRAILERS = frozenset(
    {
        "hint",
        "hints",
        "mask",
        "masked",
        "type",
        "types",
        "name",
        "names",
        "id",
        "ids",
        "length",
        "len",
        "field",
        "fields",
        "format",
        "example",
        "examples",
        "sample",
        "samples",
        "placeholder",
        "redacted",
        "policy",
        "policies",
        "required",
        "optional",
        "expiry",
        "expires",
        "ttl",
    }
)

#: A camelCase boundary: a lower/digit followed by an upper.
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _split_key(key: str) -> list[str]:
    """The key's word parts, lowercased.

    Separators are non-alphanumeric characters AND camelCase
    boundaries, so ``serviceToken`` splits into ``service`` and
    ``token`` -- a name nobody wrote down in a list still has a
    recognisable shape.
    """
    original = str(key or "").strip()
    if not original:
        return []
    spaced = _CAMEL_BOUNDARY.sub(" ", original)
    return [part for part in re.split(r"[^A-Za-z0-9]+", spaced) if part]


def _parts(key: str) -> list[str]:
    """The key's word parts, lowercased."""
    return [part.lower() for part in _split_key(key)]


def structured_key_is_secret(key: str) -> bool:
    """True when the key's NAME has a secret-bearing shape.

    The shape is a word, not a name: ``db_password``, ``serviceToken``
    and ``auth.header`` all match, while ``password_hint`` and
    ``author`` do not.  The check is on the key alone -- it does not
    look at the value, so a short or unremarkable value under a
    secret-shaped key is still refused.
    """
    parts = _parts(key)
    if not parts:
        return False
    last = parts[-1]
    if last in SECRET_WORDS:
        return True
    if len(parts) >= 2 and (parts[-2], last) in SECRET_COMPOUNDS:
        return True
    # The key STARTS with a secret word and does not end in a word that
    # says it merely DESCRIBES a secret.
    if parts[0] in SECRET_WORDS and last not in NON_SECRET_TRAILERS:
        return True
    return False


# ---------------------------------------------------------------------------
# The value-shape signal
# ---------------------------------------------------------------------------

#: The minimum length for a value to be considered a credential blob.
#: Below this, a random-looking string is more likely to be a short
#: identifier or a word.
MIN_BLOB_LENGTH = 24

#: The hexadecimal lengths that are DIGEST lengths (MD5, SHA-1, SHA-256,
#: SHA-512).  A hex value of exactly one of these lengths is an
#: identifier, not a secret -- unless the key says otherwise.
DIGEST_HEX_LENGTHS = (32, 40, 64, 128)

#: The binary magics a base64 blob may decode to and still be benign.
#: These are file headers, not secrets.
_BINARY_MAGICS = (
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
    b"%PDF-",  # PDF
    b"PK\x03\x04",  # zip
    b"\x1f\x8b",  # gzip
    b"BM",  # BMP
    b"\x00\x00\x01\x00",  # ICO
)

#: The characters of each alphabet family.
_BASE64_CHARS = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_"
)
_BASE32_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_HEX_CHARS = set("0123456789abcdefABCDEF")

#: The minimum Shannon entropy (bits per character) for a blob to read as
#: random rather than as a word or an identifier.
MIN_ENTROPY_BITS = 3.4

#: The minimum length for a base32 blob.  Base32's alphabet is small, so
#: a short base32 string is easily a word.
MIN_BASE32_LENGTH = 32


def shannon_entropy(text: str) -> float:
    """The Shannon entropy of *text*, in bits per character.

    Zero for the empty string.  Deterministic: the same text always
    gives the same number.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for character in text:
        counts[character] = counts.get(character, 0) + 1
    total = len(text)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    return entropy


def _looks_like_hex_blob(value: str) -> bool:
    """True when *value* is a long hexadecimal string.

    A hexadecimal value of a DIGEST length is an identifier, not a
    secret, so it is exempt.  Any other long hex string is a candidate.
    """
    if len(value) < MIN_BLOB_LENGTH or len(value) % 2:
        return False
    if not set(value) <= _HEX_CHARS:
        return False
    if len(value) in DIGEST_HEX_LENGTHS:
        return False
    # A hex string of only one repeated character is not random.
    return len(set(value.lower())) >= 8


def _looks_like_base64_blob(value: str) -> bool:
    """True when *value* is a long base64-ish string.

    Base64 mixes cases and digits; a value with no digit, or no case
    variation, is a word in a different costume.
    """
    if len(value) < MIN_BLOB_LENGTH:
        return False
    if not set(value) <= _BASE64_CHARS:
        return False
    stripped = value.rstrip("=")
    if len(stripped) < MIN_BLOB_LENGTH - 2:
        return False
    if not any(character.isdigit() for character in stripped):
        return False
    if not any(character.isupper() for character in stripped):
        return False
    if not any(character.islower() for character in stripped):
        return False
    return len(set(stripped)) >= 12


def _looks_like_base32_blob(value: str) -> bool:
    """True when *value* is a long base32-ish string."""
    if len(value) < MIN_BASE32_LENGTH:
        return False
    if not set(value) <= _BASE32_CHARS:
        return False
    return len(set(value.rstrip("="))) >= 12


def _decodes_to_known_binary(value: str) -> bool:
    """True when *value* is base64 of a file with a known magic header.

    A base64 PNG is high-entropy base64 -- exactly the shape the
    credential signal fires on -- and it is benign.  The magic header is
    what tells them apart.
    """
    candidate = value.strip()
    if not candidate or len(candidate) % 4:
        return False
    try:
        decoded = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return False
    if not decoded:
        return False
    return any(decoded.startswith(magic) for magic in _BINARY_MAGICS)


def value_has_credential_shape(value: Any) -> bool:
    """True when the VALUE has the shape of a credential blob.

    The shape is one alphabet family, long enough, and with the
    character distribution of randomness.  Spaces disqualify a value
    outright: prose is not a blob.
    """
    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if len(candidate) < MIN_BLOB_LENGTH:
        return False
    if any(character.isspace() for character in candidate):
        return False
    if _looks_like_hex_blob(candidate):
        return shannon_entropy(candidate) >= MIN_ENTROPY_BITS
    if _looks_like_base32_blob(candidate):
        return shannon_entropy(candidate) >= MIN_ENTROPY_BITS
    if _looks_like_base64_blob(candidate):
        if _decodes_to_known_binary(candidate):
            return False
        return shannon_entropy(candidate) >= MIN_ENTROPY_BITS
    return False


def value_evidence(value: Any) -> dict[str, Any]:
    """A record of WHY a value was (or was not) called a credential.

    The record names the signal and the measurement, so a reader can see
    which rule fired rather than having to take the verdict on trust.
    """
    if not isinstance(value, str):
        return {"shape": False, "entropy_bits": 0.0, "reason": "the value is not text"}
    candidate = value.strip()
    if len(candidate) < MIN_BLOB_LENGTH:
        return {
            "shape": False,
            "entropy_bits": 0.0,
            "reason": f"the value is shorter than {MIN_BLOB_LENGTH} characters",
        }
    if any(character.isspace() for character in candidate):
        return {
            "shape": False,
            "entropy_bits": shannon_entropy(candidate),
            "reason": "the value contains whitespace, so it is prose rather than a blob",
        }
    if _looks_like_hex_blob(candidate):
        entropy = shannon_entropy(candidate)
        return {
            "shape": entropy >= MIN_ENTROPY_BITS,
            "entropy_bits": entropy,
            "alphabet": "hex",
            "reason": "the value is a long hexadecimal blob",
        }
    if _looks_like_base32_blob(candidate):
        entropy = shannon_entropy(candidate)
        return {
            "shape": entropy >= MIN_ENTROPY_BITS,
            "entropy_bits": entropy,
            "alphabet": "base32",
            "reason": "the value is a long base32 blob",
        }
    if _looks_like_base64_blob(candidate):
        if _decodes_to_known_binary(candidate):
            return {
                "shape": False,
                "entropy_bits": shannon_entropy(candidate),
                "alphabet": "base64",
                "reason": "the value decodes to a file with a known binary magic header",
            }
        entropy = shannon_entropy(candidate)
        return {
            "shape": entropy >= MIN_ENTROPY_BITS,
            "entropy_bits": entropy,
            "alphabet": "base64",
            "reason": "the value is a long base64 blob",
        }
    return {
        "shape": False,
        "entropy_bits": shannon_entropy(candidate),
        "reason": "the value does not have a credential blob's shape",
    }


def stdlib_only() -> bool:
    """AST check: this module imports stdlib modules only."""
    tree = ast.parse(
        _Path(__file__).read_text(encoding="utf-8"), filename=__file__
    )
    allowed = {
        "__future__",
        "ast",
        "base64",
        "binascii",
        "math",
        "pathlib",
        "re",
        "typing",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in allowed:
                    return False
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] not in allowed:
                return False
    return True


def main() -> None:
    """The self-check: the signals fire, and the controls do not."""

    # Structured-key evidence.
    assert structured_key_is_secret("db_password")
    assert structured_key_is_secret("serviceToken")
    assert structured_key_is_secret("auth_header")
    assert not structured_key_is_secret("password_hint")
    assert not structured_key_is_secret("author")
    assert not structured_key_is_secret("note")

    # Value shape.
    assert value_has_credential_shape(
        "kQ7x2NvB8mL4pR9wT3yH6cF1dJ5sA0eZ8gX2uI4oP7tQ3wR6yH9cV2bM5nK8jF1d"
    )
    assert not value_has_credential_shape("a" * 40)
    assert not value_has_credential_shape("b" * 64)
    assert not value_has_credential_shape("123e4567-e89b-12d3-a456-426614174000")
    assert not value_has_credential_shape(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
        "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    )
    assert not value_has_credential_shape("the quick brown fox jumps over it")

    # Entropy is a requirement, not a signal.
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("") == 0.0

    assert stdlib_only()
    print("credential-evidence OK: shape, key and entropy; controls stay clean")


if __name__ == "__main__":
    main()
