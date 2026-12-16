"""Tests for snapshot_seal: the snapshot is encrypted, and the clone is clean.

THE DEFECT THIS CLOSES
----------------------
Two holes, both about a snapshot being a *copy* of something sensitive.

**A snapshot file was plaintext.**  The checkpoint store writes JSON
files and pins digests, but a digest pins what the store BELIEVES: an
attacker with write access can rewrite the file and the digest it claims.
There was no seal -- no key only the holder has, no tag that fails
closed on modification, no ciphertext on the disk.

**A clone could carry the parent's secrets.**  A clone of a running
process inherits its environment, its TLS session state, its nonces and
its entropy.  A clone that carries those is a second copy of every
credential the parent held, on a machine nobody audited.

The teeth below assert the properties that close both:

* the ciphertext on the disk is not the plaintext;
* a modified ciphertext / nonce / tag / associated data does not open;
* a wrong key does not open;
* two seals with different nonces differ;
* the clone carries no secret, and names every refusal.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from snapshot_seal import (  # noqa: E402
    CATEGORY_CREDENTIAL,
    CATEGORY_ENTROPY,
    CATEGORY_ENV_SECRET,
    CATEGORY_NONCE,
    CATEGORY_TLS_STATE,
    FORBIDDEN_CATEGORIES,
    KEY_BYTES,
    NONCE_BYTES,
    SCHEMA_PIN,
    SealedSnapshot,
    SnapshotSealError,
    clone_state,
    open_snapshot,
    read_sealed_snapshot,
    seal_snapshot,
    snapshot_seal_audit_event,
    write_sealed_snapshot,
)

KEY = bytes(range(32))
PAYLOAD = {"session": "s1", "turns": 3, "transcript": ["alpha", "beta"]}


class SealTests(unittest.TestCase):
    """The seal is encrypted and authenticated."""

    def test_the_ciphertext_is_not_the_plaintext(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        self.assertNotIn(b"alpha", sealed.ciphertext)
        self.assertNotIn(b"s1", sealed.ciphertext)

    def test_the_sealed_snapshot_round_trips(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        self.assertEqual(open_snapshot(sealed, KEY), PAYLOAD)

    def test_a_wrong_key_does_not_open(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        with self.assertRaises(SnapshotSealError):
            open_snapshot(sealed, bytes(KEY_BYTES))

    def test_a_modified_ciphertext_does_not_open(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        tampered = SealedSnapshot(
            key_id=sealed.key_id,
            nonce=sealed.nonce,
            ciphertext=bytes([sealed.ciphertext[0] ^ 0x01]) + sealed.ciphertext[1:],
            tag=sealed.tag,
            associated_data=sealed.associated_data,
        )
        with self.assertRaises(SnapshotSealError):
            open_snapshot(tampered, KEY)

    def test_a_modified_nonce_does_not_open(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        tampered = SealedSnapshot(
            key_id=sealed.key_id,
            nonce=bytes([sealed.nonce[0] ^ 0x01]) + sealed.nonce[1:],
            ciphertext=sealed.ciphertext,
            tag=sealed.tag,
            associated_data=sealed.associated_data,
        )
        with self.assertRaises(SnapshotSealError):
            open_snapshot(tampered, KEY)

    def test_a_modified_tag_does_not_open(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        tampered = SealedSnapshot(
            key_id=sealed.key_id,
            nonce=sealed.nonce,
            ciphertext=sealed.ciphertext,
            tag=bytes([sealed.tag[0] ^ 0x01]) + sealed.tag[1:],
            associated_data=sealed.associated_data,
        )
        with self.assertRaises(SnapshotSealError):
            open_snapshot(tampered, KEY)

    def test_moving_the_snapshot_to_another_context_does_not_open(self) -> None:
        # The associated data is what binds a snapshot to what it IS.
        # Moving it to another session must fail even with the right key.
        sealed = seal_snapshot(PAYLOAD, KEY, associated_data="session:s1")
        moved = SealedSnapshot(
            key_id=sealed.key_id,
            nonce=sealed.nonce,
            ciphertext=sealed.ciphertext,
            tag=sealed.tag,
            associated_data="session:s2",
        )
        with self.assertRaises(SnapshotSealError):
            open_snapshot(moved, KEY)

    def test_two_seals_of_the_same_payload_differ(self) -> None:
        first = seal_snapshot(PAYLOAD, KEY)
        second = seal_snapshot(PAYLOAD, KEY)
        self.assertNotEqual(first.nonce, second.nonce)
        self.assertNotEqual(first.ciphertext, second.ciphertext)

    def test_a_short_key_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            seal_snapshot(PAYLOAD, b"short")

    def test_a_short_nonce_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            seal_snapshot(PAYLOAD, KEY, nonce=b"tooshort")

    def test_an_empty_associated_data_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            seal_snapshot(PAYLOAD, KEY, associated_data="")

    def test_an_empty_key_id_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            seal_snapshot(PAYLOAD, KEY, key_id="  ")


class SealedFileTests(unittest.TestCase):
    """The file on the disk holds the seal, never the plaintext."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "snapshot.json"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_the_file_holds_no_plaintext(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        write_sealed_snapshot(self.path, sealed)
        raw = self.path.read_bytes()
        self.assertNotIn(b"alpha", raw)
        self.assertNotIn(b"s1", raw)
        self.assertNotIn(b"transcript", raw)

    def test_the_file_round_trips(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        write_sealed_snapshot(self.path, sealed)
        restored = read_sealed_snapshot(self.path)
        self.assertEqual(open_snapshot(restored, KEY), PAYLOAD)

    def test_a_tampered_file_does_not_open(self) -> None:
        sealed = seal_snapshot(PAYLOAD, KEY)
        write_sealed_snapshot(self.path, sealed)
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        raw = bytes.fromhex(payload["ciphertext"])
        payload["ciphertext"] = (bytes([raw[0] ^ 0x01]) + raw[1:]).hex()
        self.path.write_text(json.dumps(payload), encoding="utf-8")
        restored = read_sealed_snapshot(self.path)
        with self.assertRaises(SnapshotSealError):
            open_snapshot(restored, KEY)

    def test_a_malformed_file_is_refused(self) -> None:
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(SnapshotSealError):
            read_sealed_snapshot(self.path)

    def test_a_missing_file_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            read_sealed_snapshot(self.path)


class CloneHygieneTests(unittest.TestCase):
    """A clone carries no secret."""

    def test_a_clean_state_is_carried_whole(self) -> None:
        clone = clone_state({"session": "s1", "turns": 3})
        self.assertEqual(dict(clone.carried), {"session": "s1", "turns": 3})
        self.assertEqual(clone.refusals, ())

    def test_an_api_key_is_not_carried(self) -> None:
        clone = clone_state({"ANTHROPIC_API_KEY": "sk-ant-abcdefghijklmnop12345"})
        self.assertNotIn("ANTHROPIC_API_KEY", clone.carried)
        self.assertEqual(clone.refused_categories, (CATEGORY_ENV_SECRET,))

    def test_tls_session_state_is_not_carried(self) -> None:
        clone = clone_state({"tls_session_cache": {"ticket": "abc"}})
        self.assertNotIn("tls_session_cache", clone.carried)
        self.assertEqual(clone.refused_categories, (CATEGORY_TLS_STATE,))

    def test_a_nonce_is_not_carried(self) -> None:
        clone = clone_state({"csrf_nonce": "abc"})
        self.assertNotIn("csrf_nonce", clone.carried)
        self.assertEqual(clone.refused_categories, (CATEGORY_NONCE,))

    def test_entropy_is_not_carried(self) -> None:
        clone = clone_state({"random_seed": 42})
        self.assertNotIn("random_seed", clone.carried)
        self.assertEqual(clone.refused_categories, (CATEGORY_ENTROPY,))

    def test_a_credential_under_a_neutral_key_is_not_carried(self) -> None:
        clone = clone_state({"blob": 'api_key = "sk-abc123DEF456ghi789JKL"'})
        self.assertNotIn("blob", clone.carried)
        self.assertEqual(clone.refused_categories, (CATEGORY_CREDENTIAL,))

    def test_every_forbidden_category_is_reachable(self) -> None:
        clone = clone_state(
            {
                "ANTHROPIC_API_KEY": "sk-ant-abcdefghijklmnop12345",
                "tls_session_cache": {"ticket": "abc"},
                "csrf_nonce": "abc",
                "random_seed": 42,
                "blob": 'api_key = "sk-abc123DEF456ghi789JKL"',
            }
        )
        self.assertEqual(set(clone.refused_categories), set(FORBIDDEN_CATEGORIES))

    def test_the_refusals_name_the_keys(self) -> None:
        clone = clone_state({"ANTHROPIC_API_KEY": "x", "csrf_nonce": "y"})
        self.assertEqual(clone.refused_keys, ("ANTHROPIC_API_KEY", "csrf_nonce"))

    def test_a_refused_value_is_not_present_anywhere_in_the_clone(self) -> None:
        secret = "sk-ant-abcdefghijklmnopqrstuvwxyz012345"
        clone = clone_state({"ANTHROPIC_API_KEY": secret, "ok": "value"})
        self.assertNotIn(secret, json.dumps(clone.as_dict()))

    def test_a_non_mapping_is_refused(self) -> None:
        with self.assertRaises(SnapshotSealError):
            clone_state(["not", "a", "mapping"])

    def test_the_clone_serialises(self) -> None:
        payload = clone_state({"a": 1}).as_dict()
        self.assertEqual(payload["schema"], SCHEMA_PIN)


class ModuleDisciplineTests(unittest.TestCase):
    """The module keeps the house rules."""

    def test_the_module_reads_no_wall_clock(self) -> None:
        import ast

        source = (Path(__file__).resolve().parents[1] / "snapshot_seal.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    imported.add(node.module.split(".")[0])
        self.assertNotIn("time", imported)
        self.assertNotIn("datetime", imported)

    def test_the_nonce_length_is_pinned(self) -> None:
        self.assertEqual(NONCE_BYTES, 16)
        self.assertEqual(KEY_BYTES, 32)

    def test_the_audit_event_carries_the_schema(self) -> None:
        event = snapshot_seal_audit_event("snapshot.seal", 1, key_id="k1")
        self.assertEqual(event["schema"], "audit.ndjson/1")
        self.assertEqual(event["seq"], 1)

    def test_the_audit_event_refuses_a_negative_seq(self) -> None:
        with self.assertRaises(SnapshotSealError):
            snapshot_seal_audit_event("snapshot.seal", -1)

    def test_the_module_has_a_self_check(self) -> None:
        import snapshot_seal

        self.assertTrue(callable(snapshot_seal.main))


if __name__ == "__main__":
    unittest.main()
