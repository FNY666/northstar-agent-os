from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from examples.observability.chaos_thresholds import ABORT, PASS, WARN, evaluate  # noqa: E402


class ChaosThresholdTests(unittest.TestCase):
    def base(self, fault: str) -> dict[str, object]:
        return {
            "fault": fault,
            "pagerduty_created": True,
            "pagerduty_delay_seconds": 12,
            "critical_enqueue_failures": 0,
            "critical_lost_messages": 0,
            "outbox_oldest_age_seconds": 10,
            "outbox_max_depth": 2,
            "duplicate_user_visible_messages": 0,
            "critical_dead_letters": 0,
            "dead_letters": 0,
            "max_cpu_or_memory_percent": 45,
            "worker_crash_loop": False,
            "worker_oom": False,
            "recovery_delivery_window_seconds": 90,
            "recovery_5m_clean": True,
            "outbox_depth_baseline_ratio": 1.0,
            "circuit_breaker_closed": True,
            "max_attempts_per_message": 3,
            "retry_rate_per_message_per_minute": 2,
            "outbox_drain_rate_per_minute": 200,
            "circuit_breaker_open_seconds": 30,
            "successful_probes_after_recovery": 5,
            "injected_delay_seconds": 12,
            "max_requests_per_fingerprint": 2,
            "timeout_error_ratio": 0.1,
            "active_request_capacity_percent": 40,
            "alertmanager_retry_storm_rate": 10,
        }

    def test_429_healthy_result_passes(self):
        result = evaluate(self.base("wecom_api_429"))
        self.assertEqual(result.verdict, PASS)
        self.assertEqual(result.reasons, ())

    def test_429_retry_budget_breach_aborts(self):
        payload = self.base("wecom_api_429")
        payload["max_attempts_per_message"] = 6
        result = evaluate(payload)
        self.assertEqual(result.verdict, ABORT)
        self.assertIn("retry_attempts_over_5", result.reasons)

    def test_timeout_slow_recovery_warns(self):
        payload = self.base("alertmanager_timeout")
        payload["recovery_5m_clean"] = False
        result = evaluate(payload)
        self.assertEqual(result.verdict, WARN)
        self.assertIn("recovery_5m_clean_not_confirmed", result.reasons)

    def test_timeout_capacity_hard_limit_aborts(self):
        payload = self.base("alertmanager_timeout")
        payload["active_request_capacity_percent"] = 90
        result = evaluate(payload)
        self.assertEqual(result.verdict, ABORT)
        self.assertIn("active_request_capacity_over_90_percent", result.reasons)

    def test_downstream_5xx_requires_recovery_probes(self):
        payload = self.base("wecom_api_5xx")
        payload["successful_probes_after_recovery"] = 2
        result = evaluate(payload)
        self.assertEqual(result.verdict, WARN)
        self.assertIn("fewer_than_3_successful_recovery_probes", result.reasons)

    def test_bridge_5xx_retry_storm_aborts(self):
        payload = self.base("bridge_5xx")
        payload["alertmanager_retry_storm_rate"] = 61
        result = evaluate(payload)
        self.assertEqual(result.verdict, ABORT)
        self.assertIn("alertmanager_retry_storm_over_60_per_minute", result.reasons)

    def test_unknown_fault_fails_closed(self):
        result = evaluate(self.base("unknown"))
        self.assertEqual(result.verdict, ABORT)
        self.assertEqual(result.reasons, ("unknown_fault",))

    def test_critical_enqueue_failure_always_aborts(self):
        payload = self.base("wecom_api_5xx")
        payload["critical_enqueue_failures"] = 1
        result = evaluate(payload)
        self.assertEqual(result.verdict, ABORT)
        self.assertIn("critical_enqueue_failure", result.reasons)


if __name__ == "__main__":
    unittest.main()
