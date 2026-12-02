"""Checks that a measurement record says what it needs to say.

A measurement is only readable later if it says which model produced each
verdict and which environment each verdict came from.  A record that omits
one of those reads like a homogeneous run even when it was not, and that
misreading is the expensive kind: nobody notices until the numbers are
quoted.

The check runs over the records in the repository, so a record that is
added without its conditions fails the suite instead of waiting to be
misread.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MEASUREMENTS = REPO / "benchmarks" / "swe-bench" / "measurements"
INTEGRITY = REPO / "benchmarks" / "swe-bench" / "integrity"

# The dimensions a measurement has to carry.  A record that scores a run
# has to name the model and the environment behind every verdict.
REQUIRED = ("model",)


def _records(directory: Path) -> list[Path]:
    return sorted(p for p in directory.glob("*.json"))


def _is_measurement(data: dict) -> bool:
    """A trust report is not a measurement; it has no tasks of its own."""
    return "tasks" in data and data.get("schema", "").endswith("measurement.v1")


class MeasurementRecordTests(unittest.TestCase):
    def test_every_measurement_record_names_the_model(self):
        missing = []
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            if not data.get("conditions", {}).get("model"):
                missing.append(path.name)
        self.assertEqual(missing, [],
                         "measurement records without a model in conditions: "
                         + ", ".join(missing))

    def test_every_measurement_record_says_which_environment_it_used(self):
        missing = []
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            if not data.get("conditions", {}).get("environment"):
                missing.append(path.name)
        self.assertEqual(missing, [],
                         "measurement records without an environment in "
                         "conditions: " + ", ".join(missing))

    def test_a_record_that_mixes_environments_names_each_instance(self):
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            conditions = data.get("conditions", {})
            per = conditions.get("environment_per_instance")
            if not per:
                continue
            # Every task has to be accounted for, or the breakdown is
            # incomplete and the counts do not add up.
            ids = {t["instance_id"] for t in data.get("tasks", [])}
            self.assertEqual(set(per) - ids, set(),
                             f"{path.name} names an instance it does not "
                             "contain")
            self.assertEqual(ids - set(per), set(),
                             f"{path.name} has an instance with no "
                             "environment")

    def test_a_record_that_mixes_models_says_so(self):
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            conditions = data.get("conditions", {})
            per = conditions.get("model_per_instance")
            if not per:
                continue
            model_field = conditions.get("model", "")
            # Every model that produced a verdict has to be named, with the
            # number of tasks it produced: one name would misreport the run.
            for name in set(per.values()):
                self.assertIn(name, model_field,
                              f"{path.name} does not name the model {name} "
                              "in its model field")
            self.assertRegex(model_field, r"\(\d+ tasks\)",
                             f"{path.name} does not say how many tasks each "
                             "model produced")


if __name__ == "__main__":
    unittest.main()
