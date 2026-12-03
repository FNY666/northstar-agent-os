"""Checks that a code-task measurement says what it needs to say.

A code-task record is read long after the run that produced it, and the
questions asked of it are the same ones a swe-bench record is asked: which
model produced the outcomes, which pack they were measured on, and what
the sandbox was.  A record that omits one of those cannot be compared with
another run, and the comparison is the reason the record exists.

The pack fingerprint is checked against the pack that is in the
repository.  The fingerprint says which sample was measured; if the pack
has changed since, the record describes a sample that is no longer there
and the number cannot be reproduced at all.

The check runs over the records in the repository, so a record that is
added without its conditions fails the suite instead of waiting to be
misread.
"""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MEASUREMENTS = REPO / "benchmarks" / "code-tasks" / "v1" / "measurements"
PACK_SCRIPT = REPO / "scripts" / "run-code-task-pack.py"


def _pack():
    spec = importlib.util.spec_from_file_location("run_code_task_pack", PACK_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _records() -> list[Path]:
    return sorted(MEASUREMENTS.glob("*.json"))


class CodeTaskRecordTests(unittest.TestCase):
    def test_every_record_names_the_model_and_the_endpoint(self):
        missing = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            model = data.get("model", {})
            if not model.get("model") or not model.get("provider"):
                missing.append(f"{path.name}: model")
            elif not model.get("endpoint_note"):
                missing.append(f"{path.name}: endpoint_note")
        self.assertEqual(missing, [],
                         "a record does not say where the model ran: "
                         + ", ".join(missing))

    def test_every_record_names_the_pack_it_was_measured_on(self):
        missing = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            if not data.get("pack_id") or not data.get("pack_manifest_sha256"):
                missing.append(path.name)
        self.assertEqual(missing, [],
                         "a record does not say which pack it was measured on: "
                         + ", ".join(missing))

    def test_every_record_still_points_at_the_pack_in_the_repository(self):
        """The pack a record was measured on is the pack that is there.

        The fingerprint says which sample was measured.  If the pack has
        changed since, the record describes a sample that is no longer in
        the repository and the number cannot be reproduced at all.
        """
        pack = _pack()
        payload = json.loads(pack.MANIFEST.read_text(encoding="utf-8"))
        current = pack.VALIDATOR.fingerprint(payload)
        stale = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("pack_manifest_sha256") != current:
                stale.append(path.name)
        self.assertEqual(stale, [],
                         "the pack changed since these records were measured: "
                         + ", ".join(stale))

    def test_every_record_names_the_sandbox_and_the_toolchain(self):
        missing = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            if not data.get("sandbox"):
                missing.append(f"{path.name}: sandbox")
            if not data.get("toolchain"):
                missing.append(f"{path.name}: toolchain")
        self.assertEqual(missing, [],
                         "a record does not say what it was measured under: "
                         + ", ".join(missing))

    def test_every_record_says_whether_a_real_model_was_measured(self):
        missing = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            if "real_model_evaluated" not in data:
                missing.append(path.name)
        self.assertEqual(missing, [],
                         "a record does not say whether a model was measured: "
                         + ", ".join(missing))

    def test_the_summary_agrees_with_the_tasks(self):
        """The counts in the summary are the counts of the tasks.

        A summary that says more tasks passed than the task rows do is a
        summary of something else, and the score is read off the summary.
        """
        wrong = []
        for path in _records():
            data = json.loads(path.read_text(encoding="utf-8"))
            summary = data.get("summary", {})
            tasks = data.get("tasks", [])
            if not tasks or "checked" not in summary:
                continue
            if summary["checked"] != len(tasks):
                wrong.append(f"{path.name}: checked {summary['checked']} "
                             f"but {len(tasks)} tasks")
            passed = sum(1 for t in tasks if t.get("outcome") == "passed")
            if "passed" in summary and summary["passed"] != passed:
                wrong.append(f"{path.name}: passed {summary['passed']} "
                             f"but {passed} tasks passed")
        self.assertEqual(wrong, [],
                         "a summary does not match its tasks: " + ", ".join(wrong))


if __name__ == "__main__":
    unittest.main()
