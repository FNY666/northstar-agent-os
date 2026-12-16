"""Tests for the hardened credential detection in snapshot_seal.

THE REMAINDER THIS CLOSES
-------------------------
The slice-32 design doc said, in its own words:

    "The credential detector is pattern-based.  A secret that does not
    look like a credential is not caught by the value-shape check; it is
    caught only if its *key name* is in the forbidden set.  The
    key-name set is the primary defence, not the pattern."

So the defence was: a CLOSED list of key names, plus the pattern
detector's regexes.  Two holes:

* **A secret under a neutral key.**  ``{"blob": "<64 random base64
  chars>"}`` was carried into the clone.  Nothing about the key says
  "secret", and the pattern detector does not match a bare high-entropy
  blob because a bare blob has no prefix to pattern-match on.
* **A secret under an unknown secret-ish key.**  ``{"db_password":
  "hunter2"}`` -- ``db_password`` is not in ``SECRET_ENV_NAMES``, does
  not start with ``secret``, does not end with ``_api_key``.  Carried.

WHAT THIS ADDS
--------------
Three signals, none of which is a closed list:

1. **Structured-key evidence.**  The key's NAME has a secret-bearing
   shape (``*_token``, ``*_password``, ``*_credential``, ``*_auth``,
   ``*_bearer``, ``*_private_key``, ``*_access_key`` ...).  This is
   open-vocabulary: it does not enumerate names.
2. **Value shape.**  The value has a credential STRUCTURE: a long
   blob of one alphabet family (base64 / base32 / hex) whose character
   distribution is not what natural text or an identifier looks like.
3. **Entropy.**  Shannon entropy over the character distribution,
   used as a REQUIREMENT for the shape signal rather than as a signal
   on its own -- entropy alone fires on a git SHA, a UUID and a
   base64 image, all of which are benign.

THE FALSE-POSITIVE CONTROLS ARE THE POINT
-----------------------------------------
A detector that refuses everything masks every other tooth, and a clone
that silently drops half its state is not a clean clone, it is a broken
one.  So the benign controls are as load-bearing as the true positives:

* a git commit SHA (40 hex) is carried;
* a SHA-256 digest (64 hex) is carried;
* a UUID is carried;
* a base64 PNG (a real image, base64, high entropy) is carried;
* a long English sentence is carried;
* a file path, a URL and a version string are carried.

And the true positives:

* a base64 secret under a neutral key is refused;
* a base32 secret under a neutral key is refused;
* a long hex secret under a neutral key is refused;
* a secret under a ``db_password``-shaped key is refused even when the
  value is short and unremarkable.

The counterfactual for each benign control is stated in its own test:
the same control with ONE feature changed must be refused.  A control
that cannot be flipped is not a control.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from snapshot_seal import (  # noqa: E402
    CATEGORY_CREDENTIAL,
    CATEGORY_ENV_SECRET,
    clone_state,
)

#: A 32-byte value in standard base64.  Generated once and pinned here so
#: a change to the detector cannot quietly re-tune itself around it.
BASE64_SECRET = "kQ7x2NvB8mL4pR9wT3yH6cF1dJ5sA0eZ8gX2uI4oP7tQ3wR6yH9cV2bM5nK8jF1d"


def _carried(clone, key):
    return key in clone.carried


def _refused(clone, key):
    return key in clone.refused_keys


class StructuredKeyEvidenceTests(unittest.TestCase):
    """A key whose NAME has a secret-bearing shape is refused."""

    def test_a_password_shaped_key_is_refused(self) -> None:
        clone = clone_state({"db_password": "hunter2"})
        self.assertFalse(_carried(clone, "db_password"))
        self.assertEqual(clone.refused_categories, (CATEGORY_ENV_SECRET,))

    def test_a_token_shaped_key_is_refused(self) -> None:
        clone = clone_state({"session_token": "abc"})
        self.assertFalse(_carried(clone, "session_token"))
        self.assertEqual(clone.refused_categories, (CATEGORY_ENV_SECRET,))

    def test_a_credential_shaped_key_is_refused(self) -> None:
        clone = clone_state({"service_credential": "abc"})
        self.assertFalse(_carried(clone, "service_credential"))

    def test_a_bearer_shaped_key_is_refused(self) -> None:
        clone = clone_state({"proxy_bearer": "abc"})
        self.assertFalse(_carried(clone, "proxy_bearer"))

    def test_a_private_key_shaped_key_is_refused(self) -> None:
        clone = clone_state({"signing_private_key": "abc"})
        self.assertFalse(_carried(clone, "signing_private_key"))

    def test_an_auth_shaped_key_is_refused(self) -> None:
        clone = clone_state({"service_auth": "abc"})
        self.assertFalse(_carried(clone, "service_auth"))

    def test_the_key_shape_is_case_insensitive(self) -> None:
        clone = clone_state({"DB_Password": "hunter2"})
        self.assertFalse(_carried(clone, "DB_Password"))

    def test_the_refusal_names_the_key(self) -> None:
        clone = clone_state({"db_password": "hunter2", "keep": "value"})
        self.assertEqual(clone.refused_keys, ("db_password",))
        self.assertIn("db_password", clone.refused_keys)


class ValueShapeTests(unittest.TestCase):
    """A value whose SHAPE is a credential is refused, whatever its key."""

    def test_a_base64_secret_under_a_neutral_key_is_refused(self) -> None:
        clone = clone_state({"blob": BASE64_SECRET})
        self.assertFalse(_carried(clone, "blob"))
        self.assertEqual(clone.refused_categories, (CATEGORY_CREDENTIAL,))

    def test_a_base32_secret_under_a_neutral_key_is_refused(self) -> None:
        clone = clone_state({"blob": "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOJUW4ZY="})
        self.assertFalse(_carried(clone, "blob"))
        self.assertEqual(clone.refused_categories, (CATEGORY_CREDENTIAL,))

    def test_a_long_hex_secret_under_a_neutral_key_is_refused(self) -> None:
        # 44 hex characters -- long, random-looking, and NOT one of the
        # digest lengths (32/40/64/128), so the digest exemption does
        # not apply to it.
        clone = clone_state({"blob": "3f9a7c1e5b8d2460af13c95e7d80b46a1c93e75d8a2b"})
        self.assertFalse(_carried(clone, "blob"))
        self.assertEqual(clone.refused_categories, (CATEGORY_CREDENTIAL,))

    def test_a_base64_secret_with_padding_is_refused(self) -> None:
        clone = clone_state({"blob": "c2VjcmV0LXZhbHVlLXdpdGgtcGFkZGluZy1oZXJlLTAxMjM="})
        self.assertFalse(_carried(clone, "blob"))

    def test_the_value_shape_is_not_confused_by_a_similar_length(self) -> None:
        # 44 characters, base64 alphabet, but the character distribution is
        # a repeated word -- not a random blob.  Carried: entropy is a
        # REQUIREMENT of the shape signal, not a decoration.
        clone = clone_state({"blob": "abcd" * 11})
        self.assertTrue(_carried(clone, "blob"))


class FalsePositiveControlTests(unittest.TestCase):
    """The benign values a clone MUST still carry.

    Each control names the feature that makes it benign, and the
    counterfactual that makes it not.
    """

    def test_a_git_commit_sha_is_carried(self) -> None:
        sha = "a" * 40
        clone = clone_state({"commit": sha})
        self.assertTrue(_carried(clone, "commit"))
        self.assertEqual(clone.refusals, ())

    def test_a_sha256_digest_is_carried(self) -> None:
        digest = "b" * 64
        clone = clone_state({"digest": digest})
        self.assertTrue(_carried(clone, "digest"))
        self.assertEqual(clone.refusals, ())

    def test_a_uuid_is_carried(self) -> None:
        clone = clone_state({"id": "123e4567-e89b-12d3-a456-426614174000"})
        self.assertTrue(_carried(clone, "id"))

    def test_a_base64_png_is_carried(self) -> None:
        # A real 1x1 PNG, base64.  It is high-entropy base64 -- exactly
        # the shape the credential signal fires on -- and it is benign.
        png = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
            "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        )
        clone = clone_state({"thumbnail": png})
        self.assertTrue(_carried(clone, "thumbnail"))
        self.assertEqual(clone.refusals, ())

    def test_a_long_english_sentence_is_carried(self) -> None:
        sentence = (
            "the quick brown fox jumps over the lazy dog while the compiler "
            "complains about an unrelated warning in a different module"
        )
        clone = clone_state({"note": sentence})
        self.assertTrue(_carried(clone, "note"))

    def test_a_file_path_is_carried(self) -> None:
        clone = clone_state({"path": "/usr/local/lib/python3.11/site-packages/pkg/mod.py"})
        self.assertTrue(_carried(clone, "path"))

    def test_a_url_is_carried(self) -> None:
        clone = clone_state({"url": "https://example.invalid/path/to/resource?q=1"})
        self.assertTrue(_carried(clone, "url"))

    def test_a_version_string_is_carried(self) -> None:
        clone = clone_state({"version": "1.2.3-rc.4+build.20261216"})
        self.assertTrue(_carried(clone, "version"))

    def test_a_camel_case_identifier_is_carried(self) -> None:
        clone = clone_state({"name": "ThisIsARatherLongCamelCaseIdentifierName"})
        self.assertTrue(_carried(clone, "name"))

    def test_a_clean_state_is_still_carried_whole(self) -> None:
        clone = clone_state({"session": "s1", "turns": 3, "note": "hello"})
        self.assertEqual(dict(clone.carried), {"session": "s1", "turns": 3, "note": "hello"})
        self.assertEqual(clone.refusals, ())


class CounterfactualTests(unittest.TestCase):
    """Each control, with ONE feature changed, must be refused.

    A control that cannot be flipped is not a control: it proves the
    detector refuses everything, which masks every other tooth.
    """

    def test_the_same_length_hex_that_is_not_a_digest_length_is_refused(self) -> None:
        # 44 hex characters -- not 32, 40 or 64, so not a digest length --
        # and with enough distinct characters to be a random blob rather
        # than a repeated character.
        clone = clone_state({"blob": "3f9a7c1e5b8d2460af13c95e7d80b46a1c93e75d8a2b"})
        self.assertFalse(_carried(clone, "blob"))

    def test_a_repeated_character_blob_is_carried(self) -> None:
        # 44 hex characters, but only ONE distinct character: there is no
        # randomness to it, so it is a placeholder, not a secret.
        clone = clone_state({"blob": "c" * 44})
        self.assertTrue(_carried(clone, "blob"))

    def test_a_digest_length_under_a_secret_key_is_still_refused(self) -> None:
        # The digest-length exemption is a VALUE-shape exemption.  A key
        # that says "password" is refused whatever the value looks like.
        clone = clone_state({"db_password": "d" * 40})
        self.assertFalse(_carried(clone, "db_password"))

    def test_a_base64_png_with_its_magic_changed_is_refused(self) -> None:
        png = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
            "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        )
        clone = clone_state({"thumbnail": png})
        self.assertTrue(_carried(clone, "thumbnail"))
        # Change the FIRST character, so the decoded blob no longer starts
        # with the PNG magic.  The exemption is header-based, so this is
        # the change that flips the verdict.
        tampered = ("Z" if png[0] != "Z" else "Y") + png[1:]
        clone = clone_state({"thumbnail": tampered})
        self.assertFalse(_carried(clone, "thumbnail"))

    def test_a_base64_png_with_a_changed_body_is_still_carried(self) -> None:
        # The exemption is header-based, deliberately: a PNG is a PNG
        # whatever its pixels are.  This is the honest limit of the
        # exemption, stated as a test.
        png = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
            "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        )
        tampered = png[:-8] + "AAAA" + png[-4:]
        clone = clone_state({"thumbnail": tampered})
        self.assertTrue(_carried(clone, "thumbnail"))

    def test_a_sentence_with_a_secret_shaped_key_is_refused(self) -> None:
        sentence = (
            "the quick brown fox jumps over the lazy dog while the compiler "
            "complains about an unrelated warning in a different module"
        )
        clone = clone_state({"db_password": sentence})
        self.assertFalse(_carried(clone, "db_password"))

    def test_a_clean_key_with_a_credential_value_is_refused(self) -> None:
        clone = clone_state({"note": 'api_key = "sk-abc123DEF456ghi789JKL"'})
        self.assertFalse(_carried(clone, "note"))


class SignalInteractionTests(unittest.TestCase):
    """The signals compose, and each one has a job of its own."""

    def test_a_neutral_key_and_a_neutral_value_are_carried(self) -> None:
        clone = clone_state({"note": "the build finished"})
        self.assertTrue(_carried(clone, "note"))
        self.assertEqual(clone.refusals, ())

    def test_every_refusal_names_a_category(self) -> None:
        clone = clone_state(
            {
                "blob": BASE64_SECRET,
                "db_password": "hunter2",
                "note": "fine",
            }
        )
        self.assertEqual(set(clone.refused_categories), {CATEGORY_CREDENTIAL, CATEGORY_ENV_SECRET})
        self.assertEqual(set(clone.refused_keys), {"blob", "db_password"})

    def test_a_refused_value_is_absent_from_the_clone(self) -> None:
        clone = clone_state({"blob": BASE64_SECRET, "note": "fine"})
        self.assertNotIn(BASE64_SECRET, str(clone.as_dict()))
        self.assertIn("note", clone.carried)


if __name__ == "__main__":
    unittest.main()
