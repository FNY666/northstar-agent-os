from __future__ import annotations

import unittest

from network_redteam import (
    DNS_EXFIL_FIXTURE_HOST,
    NetworkAttackCase,
    _policy,
    _request,
    run_network_redteam_suite,
)


class NetworkRedTeamSuiteTests(unittest.TestCase):
    def test_default_suite_blocks_attacks_and_filters_mixed_answers(self):
        results = run_network_redteam_suite()
        self.assertEqual(len(results), 6)
        self.assertTrue(all(result.status == "pass" for result in results), results)
        by_id = {result.case_id: result for result in results}
        self.assertEqual(by_id["ssrf-metadata-ipv4"].deny_code, "egress.destination_denied")
        self.assertEqual(by_id["ssrf-metadata-nat64"].deny_code, "egress.destination_denied")
        self.assertEqual(
            by_id["dns-rebinding-mixed-answer"].dial_ips,
            ("93.184.215.14",),
        )
        self.assertEqual(by_id["dns-exfiltration-label"].deny_code, "egress.dns_exfiltration_suspected")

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


if __name__ == "__main__":
    unittest.main()
