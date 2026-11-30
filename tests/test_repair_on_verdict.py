"""A verdict must say when it came from a repaired environment.

A task that could not run in the published image was evaluated in a
repaired one. That is a fact about the result, and a record that leaves it
out reads as if the published image had produced the verdict.
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.swe_bench_integrity import judge_instance  # noqa: E402


class RepairOnTheVerdictTests(unittest.TestCase):
    def test_the_repair_travels_with_the_verdict(self):
        repair = {
            "instance_id": "t1",
            "image": "official:latest",
            "repaired_image": "derived:latest",
            "removed": ["pyarrow"],
            "applied": True,
        }
        item = judge_instance(
            "t1", "RESOLVED_FULL", "RESOLVED_NO",
            None, None, environment_repair=repair,
        )
        self.assertEqual(item.environment_repair, repair)
        self.assertEqual(item.to_json()["environment_repair"], repair)

    def test_a_task_without_a_repair_carries_none(self):
        item = judge_instance("t2", "RESOLVED_FULL", "RESOLVED_NO")
        self.assertIsNone(item.environment_repair)
        self.assertIsNone(item.to_json()["environment_repair"])

    def test_the_repair_is_kept_for_every_verdict(self):
        repair = {"repaired_image": "derived:latest", "applied": True}
        for gold, empty in (
            ("RESOLVED_FULL", "RESOLVED_NO"),
            ("RESOLVED_FULL", "RESOLVED_FULL"),
            ("RESOLVED_NO", "RESOLVED_NO"),
            (None, None),
        ):
            item = judge_instance(
                "t3", gold, empty, None, None, environment_repair=repair,
            )
            self.assertEqual(
                item.environment_repair, repair,
                f"the repair was lost for the verdict {item.verdict}",
            )


if __name__ == "__main__":
    unittest.main()
