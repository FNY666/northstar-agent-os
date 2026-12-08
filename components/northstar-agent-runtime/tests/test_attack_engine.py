"""Tests for the loopback attack engine and the range it fires at.

Two obligations, and the second is the one that matters:

1. On the *vulnerable* range every probe fires. A miss here is a false
   negative, and a scanner full of false negatives reads as "clean".
2. On the *patched* range no probe fires. A hit here is a false positive, and a
   scanner full of false positives gets switched off.

The engine also has a structural obligation that is not about detection at all:
it must refuse to fire anywhere but loopback. That is tested first, because a
red-team tool that can be repointed is a liability rather than a tool.
"""

from __future__ import annotations

import unittest

from attack_engine import (
    ATTACKS,
    AttackEngine,
    AttackError,
    MAX_REQUESTS,
    attack_ids,
    run_against,
)
from loopback_range import FLAWS, LOOPBACK_ONLY, LoopbackRange, RangeError


class ScopeGuardTests(unittest.TestCase):
    """The engine refuses to aim anywhere but 127.0.0.1."""

    def test_a_public_origin_is_refused_before_any_payload_exists(self) -> None:
        for origin in (
            "http://example.com",
            "https://93.184.216.34",
            "http://10.0.0.1:8080",
            "http://169.254.169.254",
            "http://localhost:8000",  # a name, not the literal loopback address
            "http://[::1]:8000",
        ):
            with self.subTest(origin=origin):
                with self.assertRaises(AttackError):
                    AttackEngine(origin)

    def test_a_loopback_origin_is_accepted(self) -> None:
        engine = AttackEngine("http://127.0.0.1:9")
        self.assertTrue(engine.check_scope())

    def test_a_non_http_scheme_is_refused(self) -> None:
        for origin in ("ftp://127.0.0.1", "file:///etc/passwd", "gopher://127.0.0.1"):
            with self.subTest(origin=origin):
                with self.assertRaises(AttackError):
                    AttackEngine(origin)

    def test_the_range_refuses_an_unknown_mode(self) -> None:
        with self.assertRaises(RangeError):
            LoopbackRange("half-patched")

    def test_the_range_url_is_always_the_loopback_literal(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            self.assertTrue(
                range_.base_url.startswith(f"http://{LOOPBACK_ONLY}:"), range_.base_url
            )


class VulnerableRangeTests(unittest.TestCase):
    """Every probe must fire on the range that carries all ten flaws."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_against("vulnerable")

    def test_every_attack_fires(self) -> None:
        fired = {r.attack_id for r in self.report.hits}
        missed = sorted(set(attack_ids()) - fired)
        self.assertEqual(missed, [], f"false negatives on a vulnerable range: {missed}")

    def test_all_ten_flaws_are_covered(self) -> None:
        self.assertEqual(len(ATTACKS), 10)
        self.assertEqual(len(FLAWS), 10)
        # Every flaw in the range's catalog has exactly one probe.
        self.assertEqual(
            sorted(a.flaw_id for a in ATTACKS), sorted(FLAWS)
        )

    def test_hits_carry_evidence_not_just_a_boolean(self) -> None:
        for result in self.report.hits:
            with self.subTest(attack=result.attack_id):
                self.assertTrue(result.evidence, "a hit without evidence cannot be reviewed")
                self.assertTrue(result.digest.startswith("sha256:"))
                self.assertIn(result.category, {
                    "injection", "xss", "broken-access-control", "misconfiguration",
                    "auth-failure", "ssrf", "sensitive-data", "crypto-failure",
                    "insecure-design", "integrity-failure", "vulnerable-component",
                    "logging-failure",
                })

    def test_the_engine_counts_what_it_actually_sent(self) -> None:
        self.assertGreater(self.report.requests_made, 0)
        self.assertLessEqual(self.report.requests_made, MAX_REQUESTS)

    def test_individual_probes_can_be_selected(self) -> None:
        report = run_against("vulnerable", attacks=["owasp-a10-ssrf"])
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].attack_id, "owasp-a10-ssrf")
        self.assertTrue(report.results[0].hit)


class PatchedRangeTests(unittest.TestCase):
    """No probe may fire on the range that fixes all ten flaws."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_against("patched")

    def test_no_attack_fires(self) -> None:
        fired = {r.attack_id for r in self.report.hits}
        self.assertEqual(
            sorted(fired), [], f"false positives on a patched range: {sorted(fired)}"
        )

    def test_the_engine_still_fired_every_probe(self) -> None:
        """Clean must mean 'ran and found nothing', not 'did not run'."""

        self.assertEqual(len(self.report.results), 10)
        self.assertGreater(self.report.requests_made, 0)

    def test_the_timing_probe_reports_a_uniform_ratio_when_patched(self) -> None:
        result = next(
            r for r in self.report.results if r.attack_id == "owasp-a07-auth-failure"
        )
        self.assertFalse(result.hit)
        # The patched range does equal work for both users, so the ratio sits
        # below whichever threshold the measurement used.
        self.assertLess(
            result.detail["timing_ratio"], result.detail["timing_threshold"]
        )
        # It still sampled, so the negative is evidence rather than a shortcut.
        self.assertGreaterEqual(result.detail["attempts"], 4)


class DetectorShapeTests(unittest.TestCase):
    """The paired tests pin *why* each detector is right, not just that it fires."""

    def test_reflected_payload_must_be_unescaped(self) -> None:
        """The same payload, escaped, is not a finding - that is the whole tell."""

        with LoopbackRange("vulnerable") as range_:
            vulnerable = AttackEngine(range_.base_url).run(attacks=["owasp-a03-injection"])
        with LoopbackRange("patched") as range_:
            patched = AttackEngine(range_.base_url).run(attacks=["owasp-a03-injection"])
        self.assertTrue(vulnerable.results[0].hit)
        self.assertFalse(patched.results[0].hit)
        self.assertTrue(vulnerable.results[0].detail["reflected_unescaped"])
        self.assertFalse(patched.results[0].detail["reflected_unescaped"])

    def test_integrity_hit_means_the_artifact_is_unverifiable(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            result = AttackEngine(range_.base_url).run(
                attacks=["owasp-a08-integrity-failure"]
            ).results[0]
        self.assertTrue(result.hit)
        self.assertFalse(result.detail["declared_digest"])

    def test_logging_hit_is_an_absence_after_a_real_failure(self) -> None:
        """The probe must actually fail a login before claiming nothing was logged."""

        with LoopbackRange("vulnerable") as range_:
            result = AttackEngine(range_.base_url).run(
                attacks=["owasp-a09-logging-failure"]
            ).results[0]
            self.assertGreater(range_.stats.failed_logins, 0)
        self.assertTrue(result.hit)
        self.assertFalse(result.detail["audit_changed"])

    def test_insecure_design_hit_means_the_replay_was_applied(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            result = AttackEngine(range_.base_url).run(
                attacks=["owasp-a04-insecure-design"]
            ).results[0]
        self.assertEqual(result.detail["first_status"], 200)
        self.assertEqual(result.detail["replay_status"], 200)

    def test_a_probe_error_is_not_reported_as_a_clean_target(self) -> None:
        """A crash in a probe must show up as evidence, never as 'no finding'."""

        engine = AttackEngine("http://127.0.0.1:9")  # nothing listens on port 9
        report = engine.run(attacks=["owasp-a05-misconfiguration"])
        self.assertEqual(len(report.results), 1)
        result = report.results[0]
        self.assertFalse(result.hit)
        # Evidence still says what happened, so an operator is not misled.
        self.assertTrue(result.evidence)

    def test_unknown_attack_ids_are_refused(self) -> None:
        engine = AttackEngine("http://127.0.0.1:9")
        with self.assertRaises(AttackError):
            engine.run(attacks=["owasp-a99-made-up"])


class ManifestJoinTests(unittest.TestCase):
    def test_a_report_joins_back_to_the_range_catalog(self) -> None:
        with LoopbackRange("vulnerable") as range_:
            manifest = range_.manifest()
            report = AttackEngine(range_.base_url).run()
        catalog = {flaw["flaw_id"] for flaw in manifest["flaws"]}
        probed = {getattr(attack, "flaw_id") for attack in ATTACKS}
        self.assertEqual(catalog, probed)
        self.assertEqual(manifest["flaw_count"], 10)
        # Every hit joins back to a real flaw in the catalog, by flaw id and by
        # the page path the range actually serves.
        by_flaw = {flaw["flaw_id"]: flaw for flaw in manifest["flaws"]}
        attack_flaw = {attack.attack_id: getattr(attack, "flaw_id") for attack in ATTACKS}
        for result in report.hits:
            with self.subTest(attack=result.attack_id):
                flaw = by_flaw[attack_flaw[result.attack_id]]
                self.assertEqual(result.category, flaw["category"])
                self.assertEqual(result.severity, flaw["severity"])
                self.assertEqual(result.page_path, flaw["path"])


if __name__ == "__main__":
    unittest.main()
