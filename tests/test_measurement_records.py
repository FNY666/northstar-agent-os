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

import hashlib
import json
import re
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

    def test_the_recorded_task_count_is_the_number_of_tasks(self):
        """The count in the record is the number of tasks it holds.

        The count says how much was measured.  A record that says one
        task and holds six reads like a single task that was measured,
        and the difference between one task and six is the difference
        between a sample and a fragment of one.
        """
        wrong = []
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            sample = data.get("conditions", {}).get("sample") or {}
            count = sample.get("task_count")
            if count is None:
                continue
            tasks = len(data.get("tasks", []))
            if count != tasks:
                wrong.append(f"{path.name}: says {count}, holds {tasks}")
        self.assertEqual(wrong, [],
                         "a record disagrees with itself about how much it "
                         "measured: " + ", ".join(wrong))

    def test_every_record_still_points_at_the_sample_in_the_repository(self):
        """The sample a record was measured on is the sample that is there.

        The fingerprint says which sample was measured.  If the sample
        has changed since, the record describes a sample that is no longer
        in the repository and the number cannot be reproduced at all.
        """
        wrong = []
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            sample = data.get("conditions", {}).get("sample") or {}
            recorded = sample.get("sample_sha256")
            relative = sample.get("path")
            if not recorded or not relative:
                continue
            sample_path = REPO / relative
            if not sample_path.exists():
                wrong.append(f"{path.name}: {relative} is not in the repository")
                continue
            digest = hashlib.sha256(sample_path.read_bytes()).hexdigest()
            if digest != recorded:
                wrong.append(f"{path.name}: the sample changed since it was "
                             "measured")
        self.assertEqual(wrong, [],
                         "a record points at a sample that is no longer there: "
                         + ", ".join(wrong))

    def test_a_verdict_names_the_model_that_produced_it(self):
        """The batch's model and the model's of a single verdict must agree.

        A batch can be solved by more than one model.  The record says so
        in conditions, but a verdict quoted on its own later reads like it
        came from the batch's model unless the row names its own.
        """
        wrong = []
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if not _is_measurement(data):
                continue
            per_instance = data.get("conditions", {}).get("model_per_instance")
            if not per_instance:
                continue
            for task in data.get("tasks", []):
                instance_id = task.get("instance_id")
                if instance_id not in per_instance:
                    continue
                if task.get("model") != per_instance[instance_id]:
                    wrong.append(f"{path.name}: {instance_id} says "
                                 f"{task.get('model')!r}, the record says "
                                 f"{per_instance[instance_id]!r}")
        self.assertEqual(wrong, [],
                         "a verdict does not name the model that produced it: "
                         + ", ".join(wrong))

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


class IntegrityRecordTests(unittest.TestCase):
    """An integrity record says which environment each probe ran in.

    The measurement record says it too.  Both have to: the measurement
    record is what gets quoted, and the integrity record is where the
    evidence for the trust verdicts lives.  A trust score that does not
    say where its verdicts came from cannot be traced back.
    """

    def test_every_integrity_record_says_which_environment_it_used(self):
        missing = []
        for path in _records(INTEGRITY):
            data = json.loads(path.read_text(encoding="utf-8"))
            if "instances" not in data:
                continue
            if not data.get("conditions", {}).get("environment"):
                missing.append(path.name)
        self.assertEqual(missing, [],
                         "integrity records without an environment in "
                         "conditions: " + ", ".join(missing))

    def test_the_repaired_count_matches_what_the_record_says(self):
        """The number of repaired instances has to match the environment field.

        The environment field says how many tasks ran in a repaired image.
        The instances say which ones those were.  If the two disagree, a
        reader cannot tell which verdicts came from the derived image.
        """
        for path in _records(INTEGRITY):
            data = json.loads(path.read_text(encoding="utf-8"))
            instances = data.get("instances")
            if not instances:
                continue
            environment = data.get("conditions", {}).get("environment", "")
            match = re.search(r"repaired derived image \((\d+) tasks?\)", environment)
            if not match:
                continue
            claimed = int(match.group(1))
            repaired = [i for i in instances if i.get("environment_repair")]
            self.assertEqual(
                len(repaired), claimed,
                f"{path.name} claims {claimed} repaired tasks but "
                f"{len(repaired)} instances carry a repair")
            for instance in repaired:
                repair = instance["environment_repair"]
                self.assertTrue(repair.get("repaired_image"),
                                f"{path.name}: {instance['instance_id']} "
                                "has a repair without a repaired image")


class ScoreOutputTests(unittest.TestCase):
    """A score that sits in the repository still points at its record.

    A stored score is quoted long after the run that produced it.  The
    fingerprint in it is what ties it back: without one, the score is a
    number with no evidence attached to it.
    """

    def _scores(self):
        for path in _records(MEASUREMENTS):
            data = json.loads(path.read_text(encoding="utf-8"))
            if "trusted_resolved_rate" in data:
                yield path, data

    def test_a_stored_score_says_which_measurement_it_came_from(self):
        for path, data in self._scores():
            self.assertTrue(
                data.get("measurement_sha256"),
                f"{path.name} is a score without the fingerprint of the "
                "measurement it was computed from")

    def test_a_stored_score_says_which_model_and_environment_it_was(self):
        for path, data in self._scores():
            self.assertTrue(data.get("model"),
                            f"{path.name} does not say which model produced it")
            self.assertTrue(data.get("environment"),
                            f"{path.name} does not say which environment it ran in")


if __name__ == "__main__":
    unittest.main()
