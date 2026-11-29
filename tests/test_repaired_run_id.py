"""The rerun in a repaired environment must not read the first run's report.

The upstream harness returns the report of an earlier run when it finds
one already written:

    if report_path.exists():
        return instance_id, json.loads(report_path.read_text())

The report path is built from the run id, so a rerun that shares the run
id of the run that broke never runs at all -- it returns the report of
the failure and reads as a repair that did not help. That is how a
repair that works can look like a repair that does nothing.

The rerun therefore writes under its own run id, and this test pins that
down: the two runs have to be told apart on disk, not just in the log.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "scripts" / "run_integrity_check.py"


def _source() -> str:
    return SOURCE.read_text(encoding="utf-8")


class RepairedRunIdTests(unittest.TestCase):
    def test_the_repaired_run_writes_under_its_own_run_id(self):
        source = _source()
        self.assertIn("repaired_run_id", source)

    def test_the_repaired_run_id_is_derived_from_the_first_run(self):
        """The two runs belong together, so the second is named after the first."""
        tree = ast.parse(_source())
        assignments = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "repaired_run_id"
                for target in node.targets
            )
        ]
        self.assertEqual(len(assignments), 1, "the repaired run id is set once")
        value = assignments[0].value
        self.assertIsInstance(value, ast.JoinedStr)
        names = {
            part.value.id
            for part in value.values
            if isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name)
        }
        self.assertIn("run_id", names)

    def test_the_probes_of_the_repaired_run_receive_the_repaired_run_id(self):
        """The id has to reach the call that runs the probes."""
        source = _source()
        self.assertIn("repaired_run_id, timeout, workdir", source)

    def test_the_first_run_keeps_its_own_run_id(self):
        """The broken run is the evidence of the failure, and stays where it is."""
        source = _source()
        self.assertIn("arguments.run_id", source)


if __name__ == "__main__":
    unittest.main()
