from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "evaluate-chaos-ci.py"


class ChaosCITests(unittest.TestCase):
    def base_result(self) -> dict[str, object]:
        return {
            "fault": "wecom_api_5xx",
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
            "injected_delay_seconds": 0,
            "max_requests_per_fingerprint": 1,
            "timeout_error_ratio": 0,
            "active_request_capacity_percent": 40,
            "alertmanager_retry_storm_rate": 0,
        }

    def run_ci(self, result: dict[str, object], *extra: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "result.json"
            output_path = root / "report.json"
            summary_path = root / "summary.md"
            input_path.write_text(json.dumps(result), encoding="utf-8")
            return subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    str(input_path),
                    "--output",
                    str(output_path),
                    "--summary-file",
                    str(summary_path),
                    *extra,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

    def test_pass_returns_zero_and_writes_report(self):
        completed = self.run_ci(self.base_result())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("PASS", completed.stdout)

    def test_warning_is_non_blocking_by_default_and_blocking_when_requested(self):
        result = self.base_result()
        result["recovery_5m_clean"] = False
        completed = self.run_ci(result)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("WARN", completed.stdout)
        completed = self.run_ci(result, "--fail-on-warn")
        self.assertEqual(completed.returncode, 1, completed.stderr)

    def test_abort_returns_two(self):
        result = self.base_result()
        result["critical_lost_messages"] = 1
        completed = self.run_ci(result)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("ABORT", completed.stdout)


if __name__ == "__main__":
    unittest.main()
