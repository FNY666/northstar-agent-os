"""Signed resume approval tokens: signature, binding, expiry and replay primitives."""
from __future__ import annotations

import unittest

from permissions import digest_arguments
from resume_approval import (
    MAX_APPROVAL_LIFETIME_SECONDS,
    ResumeApproval,
    ResumeApprovalError,
    approval_digest,
    sign_resume_approval,
    verify_resume_approval,
)

SECRET = "test-resume-approval-secret-32-bytes"
NOW = 2_000_000_000


def _approval(**overrides) -> ResumeApproval:
    values = {
        "approval_id": "approval-1",
        "approver_id": "operator-1",
        "run_id": "run-1",
        "step_id": "tool:1:0:call-1",
        "call_id": "call-1",
        "tool_name": "Write",
        "input_digest": digest_arguments({"value": "x"}),
        "expires_at": NOW + 600,
        "allow_ambiguous_retry": True,
    }
    values.update(overrides)
    return ResumeApproval(**values)


class ResumeApprovalTests(unittest.TestCase):
    def test_sign_and_verify_round_trip_preserves_every_binding(self) -> None:
        approval = _approval()
        token = sign_resume_approval(approval, SECRET, now=NOW)
        self.assertTrue(token.startswith("nrv1."))
        verified = verify_resume_approval(
            token,
            SECRET,
            now=NOW,
            expected_run_id="run-1",
            expected_step_id="tool:1:0:call-1",
            expected_call_id="call-1",
            expected_tool_name="Write",
        )
        self.assertEqual(verified, approval)
        self.assertEqual(verified.input_digest, digest_arguments({"value": "x"}))
        self.assertTrue(verified.allow_ambiguous_retry)
        audit = verified.as_dict()
        self.assertEqual(audit["approval_digest"], approval_digest(approval))
        self.assertNotIn("signature", audit)
        self.assertNotIn("token", audit)

    def test_tampered_payload_fails_signature_before_json_is_read(self) -> None:
        token = sign_resume_approval(_approval(), SECRET, now=NOW)
        prefix, payload, signature = token.split(".")
        replacement = "A" if payload[0] != "A" else "B"
        tampered = f"{prefix}.{replacement}{payload[1:]}.{signature}"
        with self.assertRaises(ResumeApprovalError) as raised:
            verify_resume_approval(tampered, SECRET, now=NOW)
        self.assertIn("signature", str(raised.exception))

    def test_wrong_secret_is_rejected(self) -> None:
        token = sign_resume_approval(_approval(), SECRET, now=NOW)
        with self.assertRaises(ResumeApprovalError) as raised:
            verify_resume_approval(token, "another-secret-at-least-16-bytes", now=NOW)
        self.assertIn("signature", str(raised.exception))

    def test_expired_token_is_rejected(self) -> None:
        approval = _approval(expires_at=NOW + 10)
        token = sign_resume_approval(approval, SECRET, now=NOW)
        with self.assertRaises(ResumeApprovalError) as raised:
            verify_resume_approval(token, SECRET, now=NOW + 10)
        self.assertIn("expired", str(raised.exception))

    def test_excessive_remaining_lifetime_is_rejected_on_verification(self) -> None:
        approval = _approval(
            expires_at=NOW + MAX_APPROVAL_LIFETIME_SECONDS + 1
        )
        token = sign_resume_approval(approval, SECRET, now=NOW + 1)
        with self.assertRaises(ResumeApprovalError) as raised:
            verify_resume_approval(token, SECRET, now=NOW)
        self.assertIn("lifetime", str(raised.exception))

    def test_identity_mismatch_is_rejected(self) -> None:
        token = sign_resume_approval(_approval(), SECRET, now=NOW)
        cases = (
            ({"expected_run_id": "run-2"}, "different run"),
            ({"expected_step_id": "tool:1:0:call-2"}, "different step"),
            ({"expected_call_id": "call-2"}, "different call"),
            ({"expected_tool_name": "Read"}, "different tool"),
        )
        for kwargs, message in cases:
            with self.subTest(message=message):
                with self.assertRaises(ResumeApprovalError) as raised:
                    verify_resume_approval(token, SECRET, now=NOW, **kwargs)
                self.assertIn(message, str(raised.exception))

    def test_lifetime_and_malformed_tokens_are_rejected(self) -> None:
        with self.assertRaises(ResumeApprovalError) as raised:
            sign_resume_approval(
                _approval(expires_at=NOW + MAX_APPROVAL_LIFETIME_SECONDS + 1),
                SECRET,
                now=NOW,
            )
        self.assertIn("lifetime", str(raised.exception))
        for token in ("", "nrv1.only-two-parts", "other.parts.here", "nrv1.%%%.%%%"):
            with self.subTest(token=token):
                with self.assertRaises(ResumeApprovalError):
                    verify_resume_approval(token, SECRET, now=NOW)

    def test_short_secret_and_invalid_approval_fields_are_rejected(self) -> None:
        with self.assertRaises(ResumeApprovalError):
            sign_resume_approval(_approval(), "short", now=NOW)
        invalid = (
            {"approval_id": "bad id"},
            {"approver_id": ""},
            {"step_id": "turn:1"},
            {"input_digest": "sha256:not-a-digest"},
            {"expires_at": -1},
            {"allow_ambiguous_retry": "yes"},
            {"decision": "rejected"},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ResumeApprovalError):
                    _approval(**overrides)


if __name__ == "__main__":
    unittest.main()
