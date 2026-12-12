"""DSSE PAE conformance: the lengths are BYTES, and the base64 is either alphabet.

The DSSE pre-authentication encoding is what gets signed, so an encoder that
disagrees with the specification produces an envelope a conforming verifier
rejects — and, worse, one that verifies over bytes the signer did not mean.

Three properties are pinned here, each against the specification text rather
than against the implementation:

* ``LEN(s)`` is the BYTE length of ``s`` (DSSE v1.0.0 and v1.0.2:
  "LEN(s) = ASCII decimal encoding of the byte length of s").  The payload
  type is UTF-8 encoded before the PAE, so its length is the length of the
  encoding, not the number of characters.
* The payload type is BOUND into the signature.  Two different payload types
  must not produce the same PAE bytes for the same body, or the type means
  nothing to a verifier.
* Base64 fields may be in EITHER alphabet — standard or URL-safe — and a
  verifier "MUST accept either" (DSSE envelope spec).  A decoder that
  silently discards the characters it does not recognise decodes to the
  WRONG bytes, which is worse than refusing.

The tests use the vendored ``ed25519`` module and the module under test, so
a change to the encoder is caught by the signature, not by a restatement of
the implementation.
"""
import base64
import hashlib
import json
import unittest
from pathlib import Path

import support  # noqa: F401

import audit_rekor
from audit_rekor import (
    ANCHOR_RECORD_VERSION,
    PAYLOAD_TYPE,
    anchor_statement,
    build_envelope,
    pae,
    verify_anchor_offline,
)
from ed25519 import public_key as ed_public_key
from ed25519 import sign as ed_sign
from ed25519 import verify as ed_verify

_SEED = hashlib.sha256(b"northstar-pae-conformance-seed").digest()
_PUBKEY = ed_public_key(_SEED)

#: A payload type whose character count differs from its byte count.
#: "é" is U+00E9, which UTF-8 encodes to two bytes.
_NON_ASCII_TYPE = "application/vnd.nörrthstar"


def _spec_pae(payload_type: str, payload: bytes) -> bytes:
    """The DSSE specification's PAE, written out independently.

    This is the reference the implementation is measured against: the
    lengths are byte lengths, and the payload type is the UTF-8 encoding.
    """
    type_bytes = payload_type.encode("utf-8")
    return b" ".join(
        [
            b"DSSEv1",
            str(len(type_bytes)).encode("ascii"),
            type_bytes,
            str(len(payload)).encode("ascii"),
            payload,
        ]
    )


def _spec_parse(raw: bytes):
    """Parse PAE bytes the way the specification defines them.

    ``LEN`` is a byte count, so a reader takes that many BYTES for the
    payload type.  Returns ``(type_bytes, body)`` or ``None`` when the
    bytes are not a well-formed PAE.
    """
    try:
        if not raw.startswith(b"DSSEv1 "):
            return None
        index = 7
        end = raw.index(b" ", index)
        type_len = int(raw[index:end])
        index = end + 1
        type_bytes = raw[index:index + type_len]
        if len(type_bytes) != type_len:
            return None
        if raw[index + type_len:index + type_len + 1] != b" ":
            return None
        index = index + type_len + 1
        end = raw.index(b" ", index)
        body_len = int(raw[index:end])
        index = end + 1
        body = raw[index:index + body_len]
        if len(body) != body_len:
            return None
        return type_bytes, body
    except (ValueError, IndexError):
        return None


class PaeByteLengthTests(unittest.TestCase):
    """The PAE's lengths are byte lengths, not character counts."""

    def test_ascii_payload_type_is_unchanged(self):
        # The regression control: for an ASCII type the two counts agree,
        # so this must keep passing whatever the encoder does.  If it ever
        # fails, the test below is no longer measuring the difference.
        self.assertEqual(pae("t", b"body"), b"DSSEv1 1 t 4 body")
        self.assertEqual(pae(PAYLOAD_TYPE, b"{}"), _spec_pae(PAYLOAD_TYPE, b"{}"))

    def test_non_ascii_payload_type_length_is_the_byte_length(self):
        # 27 characters, 28 bytes: the character count is what the bug used.
        self.assertNotEqual(len(_NON_ASCII_TYPE), len(_NON_ASCII_TYPE.encode("utf-8")))
        self.assertEqual(pae(_NON_ASCII_TYPE, b"body"), _spec_pae(_NON_ASCII_TYPE, b"body"))

    def test_the_encoded_length_field_is_the_byte_count(self):
        raw = pae(_NON_ASCII_TYPE, b"body")
        expected = len(_NON_ASCII_TYPE.encode("utf-8"))
        self.assertTrue(raw.startswith(b"DSSEv1 %d " % expected), raw[:20])
        self.assertNotIn(b"DSSEv1 %d " % len(_NON_ASCII_TYPE), raw)

    def test_empty_type_and_body_still_carry_their_separators(self):
        self.assertEqual(pae("", b""), b"DSSEv1 0  0 ")

    def test_the_body_length_is_a_byte_length_too(self):
        body = "é".encode("utf-8")  # two bytes
        self.assertEqual(len(body), 2)
        raw = pae("t", body)
        self.assertEqual(raw, b"DSSEv1 1 t 2 " + body)

    def test_a_spec_reader_parses_our_pae_as_we_intend(self):
        # The encoder's output must round-trip through a spec reader with
        # the type and body it was given.
        for payload_type in ("t", PAYLOAD_TYPE, _NON_ASCII_TYPE, "éé 1"):
            for body in (b"", b"Z", b"hello", b'{"a":1}'):
                with self.subTest(payload_type=payload_type, body=body):
                    parsed = _spec_parse(pae(payload_type, body))
                    self.assertIsNotNone(parsed, "our PAE is not readable as a PAE")
                    self.assertEqual(parsed[0], payload_type.encode("utf-8"))
                    self.assertEqual(parsed[1], body)

    def test_the_payload_type_is_bound_into_the_signature(self):
        # The point of the PAE.  If two payload types could produce the
        # same bytes for the same body, the type would mean nothing to a
        # verifier, and a signature would carry over from one type to
        # another.  This is the failure CVE-2026-48758 describes in
        # @sigstore/core.
        body = b"PAYLOAD"
        for other in ("éé 1", "é ", "ö", "application/vnd.other"):
            with self.subTest(other=other):
                self.assertNotEqual(
                    pae(other, body),
                    pae(_NON_ASCII_TYPE, body),
                    "two different payload types produced the same PAE bytes",
                )

    def test_a_signature_over_one_type_does_not_verify_for_another(self):
        # The end-to-end shape of the type binding: sign for one payload
        # type, then try to verify the same signature against the PAE of
        # a different type.  It must not verify.
        body = b'{"a":1}'
        signature = ed_sign(_SEED, pae(_NON_ASCII_TYPE, body))
        self.assertTrue(ed_verify(_PUBKEY, pae(_NON_ASCII_TYPE, body), signature))
        self.assertFalse(ed_verify(_PUBKEY, pae("application/vnd.other", body), signature))

    def test_a_signature_verifies_under_a_spec_readers_pae(self):
        # The signature-level version of the same property, and the one
        # that measures the actual damage.
        #
        # A conforming verifier reads our PAE with the specification's
        # rules -- LEN is a BYTE count -- and rebuilds the bytes it will
        # check the signature against.  Those rebuilt bytes must be the
        # bytes we signed, or the signature does not verify for a
        # conforming verifier.
        #
        # With a character count the reader takes too few bytes for the
        # type and lands mid-string, so it recovers a DIFFERENT type AND
        # a different body -- the signature is then over bytes nobody
        # intended to sign.
        body = b'{"a":1}'
        signature = ed_sign(_SEED, pae(_NON_ASCII_TYPE, body))
        parsed = _spec_parse(pae(_NON_ASCII_TYPE, body))
        self.assertIsNotNone(parsed)
        recovered_type, recovered_body = parsed
        rebuilt = _spec_pae(recovered_type.decode("utf-8"), recovered_body)
        self.assertTrue(
            ed_verify(_PUBKEY, rebuilt, signature),
            "a spec reader rebuilds different bytes from our PAE, so the "
            "signature does not verify for a conforming verifier",
        )
        self.assertEqual(recovered_type, _NON_ASCII_TYPE.encode("utf-8"))
        self.assertEqual(recovered_body, body)

    def test_the_pae_matches_the_specification_for_a_type_with_spaces(self):
        # A payload type containing a space is legal (it is a byte
        # sequence), and it is where a length-prefixed encoding has to be
        # unambiguous.
        payload_type = "a b c"
        self.assertEqual(pae(payload_type, b"x"), _spec_pae(payload_type, b"x"))
        parsed = _spec_parse(pae(payload_type, b"x"))
        self.assertEqual(parsed[0], payload_type.encode("utf-8"))
        self.assertEqual(parsed[1], b"x")


class Base64AlphabetTests(unittest.TestCase):
    """DSSE: "verifiers MUST accept either" base64 alphabet."""

    def _decoder(self):
        """The module's base64 decoder.

        Resolved at CALL time rather than imported at module scope: the
        decoder is the thing under test, and a test that cannot run
        because the name is missing must say so as a FAILURE, not as a
        collection error that hides every other result.
        """
        decoder = getattr(audit_rekor, "_b64decode", None)
        self.assertIsNotNone(
            decoder,
            "audit_rekor has no _b64decode that accepts both base64 alphabets",
        )
        return decoder

    def test_the_standard_alphabet_decodes(self):
        raw = b"\xfb\xff\xbe" * 3
        self.assertEqual(self._decoder()(base64.b64encode(raw)), raw)

    def test_the_url_safe_alphabet_decodes_to_the_same_bytes(self):
        raw = b"\xfb\xff\xbe" * 3
        self.assertEqual(self._decoder()(base64.urlsafe_b64encode(raw)), raw)

    def test_the_url_safe_alphabet_is_not_silently_truncated(self):
        # Python's plain b64decode DISCARDS the characters it does not
        # recognise, so the URL-safe payload decodes to the wrong bytes
        # instead of failing.  That is the dangerous direction: a
        # verifier that quietly decodes to the wrong payload is worse
        # than one that refuses.
        raw = b"\xfb\xff\xbe" * 3
        url_safe = base64.urlsafe_b64encode(raw)
        self.assertNotEqual(base64.b64decode(url_safe), raw)
        self.assertEqual(self._decoder()(url_safe), raw)

    def test_junk_is_refused_rather_than_decoded_to_garbage(self):
        decoder = self._decoder()
        for junk in (b"not base64!", b"ab$cd", b"@@@@"):
            with self.subTest(junk=junk):
                with self.assertRaises(ValueError):
                    decoder(junk)

    def test_an_anchor_signed_over_a_url_safe_envelope_verifies(self):
        # End to end: the anchor record's signature field may be URL-safe
        # base64, and the verifier must still accept it.
        payload = anchor_statement(
            feed_sha256="ab" * 32,
            head_chain_hash="cd" * 32,
            records=3,
            anchored_at="2026-10-03T10:00:00Z",
        )
        signature = ed_sign(_SEED, pae(PAYLOAD_TYPE, payload))
        # Force a signature whose base64 uses the URL-safe alphabet.
        url_safe_signature = base64.urlsafe_b64encode(signature).decode()
        self.assertNotEqual(url_safe_signature, base64.b64encode(signature).decode())
        anchor = {
            "anchor": ANCHOR_RECORD_VERSION,
            "log_index": 7,
            "payload_type": PAYLOAD_TYPE,
            "payload": json.loads(payload.decode()),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "signature": url_safe_signature,
            "pubkey": _PUBKEY.hex(),
        }
        ok, note = verify_anchor_offline(anchor, head_chain_hash="cd" * 32)
        self.assertTrue(ok, note)


class PayloadTypePinTests(unittest.TestCase):
    """DSSE: "Reject if PAYLOAD_TYPE is not a supported type." """

    def _anchor(self, payload_type: str) -> dict:
        payload = anchor_statement(
            feed_sha256="ab" * 32,
            head_chain_hash="cd" * 32,
            records=3,
            anchored_at="2026-10-03T10:00:00Z",
        )
        return {
            "anchor": ANCHOR_RECORD_VERSION,
            "log_index": 7,
            "payload_type": payload_type,
            "payload": json.loads(payload.decode()),
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "signature": base64.b64encode(
                ed_sign(_SEED, pae(payload_type, payload))
            ).decode(),
            "pubkey": _PUBKEY.hex(),
        }

    def test_the_supported_type_verifies(self):
        anchor = self._anchor(PAYLOAD_TYPE)
        ok, note = verify_anchor_offline(anchor, head_chain_hash="cd" * 32)
        self.assertTrue(ok, note)

    def test_an_unsupported_payload_type_is_refused_by_name(self):
        anchor = self._anchor("application/json")
        ok, note = verify_anchor_offline(anchor, head_chain_hash="cd" * 32)
        self.assertFalse(ok)
        self.assertIn("unsupported payload type", note)

    def test_an_unsupported_type_is_refused_even_when_it_is_signed_correctly(self):
        # The signature over the unsupported type verifies — that is the
        # point: the refusal is about the TYPE, not about the crypto.
        # Without the type pin, a well-signed statement of a type this
        # build does not implement would be accepted as an anchor about
        # the anchor statement.
        anchor = self._anchor("application/json")
        ok, note = verify_anchor_offline(anchor, head_chain_hash="cd" * 32)
        self.assertFalse(ok)
        self.assertIn(PAYLOAD_TYPE, note)


class EnvelopeShapeTests(unittest.TestCase):
    def test_the_envelope_carries_the_payload_type_verbatim(self):
        envelope = build_envelope(b"{}", PAYLOAD_TYPE, b"\x00" * 64)
        self.assertEqual(envelope["payloadType"], PAYLOAD_TYPE)
        self.assertEqual(base64.b64decode(envelope["payload"]), b"{}")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
