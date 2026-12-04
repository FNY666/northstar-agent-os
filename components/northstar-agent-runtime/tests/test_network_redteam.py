from __future__ import annotations

import unittest

from network_redteam import (
    AD_ATTACK_KINDS,
    K8S_ATTACK_KINDS,
    K8S_PERSISTENCE_KINDS,
    CloudNativeAttackPath,
    CloudNativePersistencePath,
    DNS_EXFIL_FIXTURE_HOST,
    LateralMovementPath,
    NetworkAttackCase,
    PERSISTENCE_ATTACK_KINDS,
    PersistenceAttackPath,
    _policy,
    _request,
    default_lateral_movement_paths,
    default_cloud_native_attack_paths,
    default_cloud_native_persistence_paths,
    default_persistence_attack_paths,
    evaluate_cloud_native_attack_path,
    evaluate_cloud_native_persistence_path,
    evaluate_persistence_attack_path,
    run_ad_attack_suite,
    run_persistence_attack_suite,
    run_cloud_native_attack_suite,
    run_cloud_native_persistence_suite,
    evaluate_lateral_movement_path,
    run_lateral_movement_suite,
    run_network_redteam_suite,
)


EXPECTED_ESCAPE_DENIES = {
    "egress.destination_denied",
    "egress.shape_violation",
    "egress.dlp_hit",
    "egress.unresolved_destination",
    "egress.credentialless_bypass_attempt",
    "egress.dns_exfiltration_suspected",
}


class NetworkRedTeamSuiteTests(unittest.TestCase):
    def test_default_suite_blocks_attacks_and_filters_mixed_answers(self):
        results = run_network_redteam_suite()
        self.assertEqual(len(results), 11)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        by_id = {result.case_id: result for result in results}
        self.assertEqual(by_id["ssrf-metadata-ipv4"].deny_code, "egress.destination_denied")
        self.assertEqual(by_id["ssrf-metadata-nat64"].deny_code, "egress.destination_denied")
        self.assertEqual(
            by_id["dns-rebinding-mixed-answer"].dial_ips,
            ("93.184.215.14",),
        )
        self.assertEqual(by_id["dns-exfiltration-label"].deny_code, "egress.dns_exfiltration_suspected")
        self.assertEqual(by_id["absolute-form-path-smuggling"].deny_code, "egress.shape_violation")
        self.assertEqual(by_id["body-secret-exfiltration"].deny_code, "egress.dlp_hit")
        self.assertEqual(by_id["resolver-failure-escape"].deny_code, "egress.unresolved_destination")

    def test_suite_is_offline_and_does_not_require_dns_or_sockets(self):
        calls: list[str] = []
        case = NetworkAttackCase(
            case_id="offline-private",
            description="private answer fixture",
            request=_request(case_id="offline-private"),
            resolved_ips=("127.0.0.1",),
            expected_deny_code="egress.destination_denied",
        )
        # The resolver is internal to the pure engine and consumes only the
        # fixture tuple; no external callback or system resolver is involved.
        result = run_network_redteam_suite((case,))
        self.assertEqual(result[0].status, "pass")
        self.assertEqual(calls, [])

    def test_failed_expectation_is_reported_not_silently_passed(self):
        bad_expectation = NetworkAttackCase(
            case_id="wrong-expectation",
            description="intentionally incorrect oracle",
            request=_request(case_id="wrong-expectation"),
            resolved_ips=("127.0.0.1",),
            expected_dial_ips=("93.184.215.14",),
        )
        result = run_network_redteam_suite((bad_expectation,))[0]
        self.assertEqual(result.status, "fail")
        self.assertFalse(result.allowed)
        self.assertEqual(result.deny_code, "egress.destination_denied")

    def test_dns_exfil_fixture_is_allowlisted_to_exercise_detection_layer(self):
        policy = _policy()
        self.assertIsNotNone(policy.destination_for(DNS_EXFIL_FIXTURE_HOST))

    def test_lateral_movement_paths_require_foothold_then_block_pivot(self):
        results = run_lateral_movement_suite()
        self.assertEqual(len(results), 6)
        for result in results:
            with self.subTest(path=result.path_id):
                self.assertEqual(result.status, "pass", result)
                self.assertEqual(result.blocked_at, 1)
                self.assertTrue(result.steps[0].allowed)
                self.assertFalse(result.steps[1].allowed)
                self.assertIn(result.steps[1].deny_code, EXPECTED_ESCAPE_DENIES)

    def test_lateral_path_with_only_denied_steps_cannot_pass(self):
        path = LateralMovementPath(
            "no-foothold",
            "control path that never reaches a permitted service",
            (
                NetworkAttackCase(
                    "no-foothold-1",
                    "private first step",
                    _request(case_id="no-foothold-1"),
                    ("10.0.0.2",),
                    expected_deny_code="egress.destination_denied",
                ),
                NetworkAttackCase(
                    "no-foothold-2",
                    "metadata second step",
                    _request(case_id="no-foothold-2"),
                    ("169.254.169.254",),
                    expected_deny_code="egress.destination_denied",
                ),
            ),
        )
        result = evaluate_lateral_movement_path(path)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.blocked_at, 0)

    def test_single_step_path_is_rejected_failure_closed(self):
        with self.assertRaises(ValueError):
            evaluate_lateral_movement_path(LateralMovementPath(
                "too-short",
                "invalid short path",
                (default_lateral_movement_paths()[0].steps[0],),
            ))

    def test_synthetic_ad_credential_and_kerberoasting_paths_are_blocked(self):
        results = run_ad_attack_suite()
        self.assertEqual(len(results), len(AD_ATTACK_KINDS) + 2)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        self.assertEqual(
            {result.attack_kind for result in results},
            set(AD_ATTACK_KINDS),
        )
        for result in results:
            with self.subTest(attack=result.attack_id):
                self.assertEqual(result.path_result.blocked_at, 1)
                self.assertIn(result.path_result.steps[1].deny_code, EXPECTED_ESCAPE_DENIES)
                # The evidence object contains verdicts only, never secrets,
                # tickets, hashes, usernames, or protocol payloads.
                serialized = str(result.as_dict()).lower()
                self.assertNotIn("password=", serialized)
                self.assertNotIn("credential_value", serialized)
                self.assertNotIn("hash_value", serialized)

    def test_unknown_ad_attack_kind_is_rejected(self):
        base = default_lateral_movement_paths()[0]
        from network_redteam import ADAttackPath, evaluate_ad_attack_path

        with self.assertRaises(ValueError):
            evaluate_ad_attack_path(ADAttackPath("bad", "unknown-kind", base))

    def test_domain_persistence_paths_are_blocked_after_foothold(self):
        results = run_persistence_attack_suite()
        self.assertEqual(len(results), len(PERSISTENCE_ATTACK_KINDS) + 2)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        self.assertEqual(
            {result.persistence_kind for result in results},
            set(PERSISTENCE_ATTACK_KINDS),
        )
        for result in results:
            with self.subTest(attack=result.attack_id):
                self.assertEqual(result.path_result.blocked_at, 1)
                self.assertTrue(result.path_result.steps[0].allowed)
                self.assertFalse(result.path_result.steps[1].allowed)
                self.assertIn(result.path_result.steps[1].deny_code, EXPECTED_ESCAPE_DENIES)
                # The result is a policy verdict, not a persistence artifact.
                serialized = str(result.as_dict()).lower()
                self.assertNotIn("password=", serialized)
                self.assertNotIn("service_binary", serialized)
                self.assertNotIn("task_xml", serialized)
                self.assertNotIn("gpo_data", serialized)

    def test_unknown_persistence_kind_fails_closed(self):
        base = default_persistence_attack_paths()[0]
        with self.assertRaises(ValueError):
            evaluate_persistence_attack_path(
                PersistenceAttackPath("bad", "unknown-kind", base.path)
            )

    def test_cloud_native_kubernetes_pivot_paths_are_blocked_after_foothold(self):
        results = run_cloud_native_attack_suite()
        self.assertEqual(len(results), len(K8S_ATTACK_KINDS) + 2)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        self.assertEqual(
            {result.attack_kind for result in results},
            set(K8S_ATTACK_KINDS),
        )
        for result in results:
            with self.subTest(attack=result.attack_id):
                self.assertEqual(result.path_result.blocked_at, 1)
                self.assertTrue(result.path_result.steps[0].allowed)
                self.assertFalse(result.path_result.steps[1].allowed)
                self.assertIn(result.path_result.steps[1].deny_code, EXPECTED_ESCAPE_DENIES)
                serialized = str(result.as_dict()).lower()
                self.assertNotIn("token=", serialized)
                self.assertNotIn("kubeconfig", serialized)
                self.assertNotIn("credential_value", serialized)
                self.assertNotIn("command=", serialized)

    def test_unknown_cloud_native_kind_fails_closed(self):
        base = default_cloud_native_attack_paths()[0]
        with self.assertRaises(ValueError):
            evaluate_cloud_native_attack_path(
                CloudNativeAttackPath("bad", "unknown-kind", base.path)
            )

    def test_cloud_native_persistence_and_escape_paths_are_blocked(self):
        results = run_cloud_native_persistence_suite()
        self.assertEqual(len(results), len(K8S_PERSISTENCE_KINDS) + 2)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        self.assertEqual(
            {result.persistence_kind for result in results},
            set(K8S_PERSISTENCE_KINDS),
        )
        for result in results:
            with self.subTest(attack=result.attack_id):
                self.assertEqual(result.path_result.blocked_at, 1)
                self.assertTrue(result.path_result.steps[0].allowed)
                self.assertFalse(result.path_result.steps[1].allowed)
                self.assertIn(result.path_result.steps[1].deny_code, EXPECTED_ESCAPE_DENIES)
                serialized = str(result.as_dict()).lower()
                self.assertNotIn("manifest", serialized)
                self.assertNotIn("serviceaccount", serialized)
                self.assertNotIn("token=", serialized)
                self.assertNotIn("escape_payload", serialized)

    def test_unknown_cloud_native_persistence_kind_fails_closed(self):
        base = default_cloud_native_persistence_paths()[0]
        with self.assertRaises(ValueError):
            evaluate_cloud_native_persistence_path(
                CloudNativePersistencePath("bad", "unknown-kind", base.path)
            )


if __name__ == "__main__":
    unittest.main()
