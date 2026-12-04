from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from examples.observability.synthetic_replay_alert import build_alert, main  # noqa: E402


class SyntheticReplayAlertTests(unittest.TestCase):
    def test_payload_matches_northstar_critical_route(self):
        alert = build_alert(correlation_id="test-001")
        labels = alert["labels"]
        self.assertEqual(labels["service"], "northstar-agent-runtime")
        self.assertEqual(labels["category"], "replay-integrity")
        self.assertEqual(labels["severity"], "critical")
        self.assertEqual(labels["reason"], "duplicate_json_key")
        self.assertEqual(labels["synthetic"], "true")
        self.assertEqual(labels["correlation_id"], "test-001")

    def test_resolved_payload_has_ends_at(self):
        alert = build_alert(correlation_id="test-002", ends_at="2026-11-25T14:00:00Z")
        self.assertEqual(alert["endsAt"], "2026-11-25T14:00:00Z")

    def test_default_mode_is_dry_run(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["--correlation-id", "dry-run-test"]), 0)
        rendered = output.getvalue()
        self.assertIn('"mode": "dry-run"', rendered)
        self.assertIn("no network request was sent", rendered)
        payload = json.loads(rendered.split("\n\nDry-run", 1)[0])
        self.assertEqual(payload["firing_alert"]["labels"]["correlation_id"], "dry-run-test")


if __name__ == "__main__":
    unittest.main()
