"""The stored verdict must carry the repair that made it possible.

A task that could only be evaluated in a repaired image must not be read
as one that the published image produced, so the repair has to survive
the trip from the run to the file. This test drives the whole path: the
probe breaks, the repair happens, and the file that ends up on disk has
to say so.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.run_integrity_check import _repair_and_retry  # noqa: E402
from scripts.swe_bench_integrity import CheckStore, judge_instance  # noqa: E402


CRASH = (
    "Traceback (most recent call last):\n"
    '  File "/opt/conda/lib/python3.10/site-packages/pyarrow/__init__.py", '
    "line 65, in <module>\n"
    "    create_module()\n"
    "Segmentation fault (core dumped)\n"
)


class StoredRepairTests(unittest.TestCase):
    """The repair must be readable in the stored record."""

    def test_the_stored_verdict_keeps_the_repair(self) -> None:
        """What is stored has to name the image the verdict came from."""
        repair = {
            "instance_id": "task-1",
            "image": "upstream:latest",
            "repaired_image": "upstream:latest-repaired",
            "removed": ["pyarrow"],
            "reason": "the interpreter crashed while importing pyarrow",
            "applied": True,
        }
        item = judge_instance(
            "task-1",
            "RESOLVED_FULL",
            "RESOLVED_NO",
            environment_repair=repair,
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.json"
            store = CheckStore(path)
            store.add(item, {"environment_repair": repair})
            store.flush("sample")
            stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            stored["instances"][0].get("environment_repair"),
            repair,
            "the repair is missing from the stored verdict",
        )

    def test_the_run_reports_the_repair_it_made(self) -> None:
        """A run that repaired the image has to say which image it used."""
        calls: list[str] = []

        def fake_run_probes(client, spec, instance_id, probes, run_id, timeout, workdir):
            calls.append(run_id)
            return (
                {"gold": None, "empty": None},
                {},
                {"gold": "Segmentation fault", "empty": "Segmentation fault"},
                {"gold": {}, "empty": {}},
            )

        def fake_repair(client, upstream, instance_id, probes, run_id, timeout, workdir, infra):
            # The repaired run gets its own id, so that the harness does
            # not read back the report the broken run left behind.
            calls.append(f"{run_id}-repaired")
            return (
                {"gold": "RESOLVED_FULL", "empty": "RESOLVED_NO"},
                {},
                {},
                {"gold": {}, "empty": {}},
                _Attempt(),
            )

        import scripts.run_integrity_check as checker

        original_probes = checker._run_probes
        original_repair = checker._repair_and_retry
        original_spec = checker.make_test_spec
        original_pull = checker._pull_image
        checker._run_probes = fake_run_probes
        checker._repair_and_retry = fake_repair
        checker.make_test_spec = lambda upstream: upstream
        checker._pull_image = lambda client, image: None
        try:
            with tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "out.json"
                sample = Path(tmp) / "sample.json"
                sample.write_text(
                    json.dumps(
                        {
                            "tasks": [
                                {
                                    "instance_id": "task-1",
                                    "repo": "org/repo",
                                    "version": "1.0",
                                    "image": "upstream:latest",
                                    "environment_image": "upstream:latest",
                                    "eval_script": "echo hi",
                                    "log_parser": "noop",
                                    "eval_type": "test",
                                    "base_commit": "abc",
                                    "fail_to_pass": [],
                                    "pass_to_pass": [],
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                code = checker.main(
                    [
                        "--sample", str(sample),
                        "--output", str(output),
                        "--task", "task-1",
                        "--run-id", "first",
                    ]
                )
                stored = json.loads(output.read_text(encoding="utf-8"))
        finally:
            checker._run_probes = original_probes
            checker._repair_and_retry = original_repair
            checker.make_test_spec = original_spec
            checker._pull_image = original_pull
        self.assertEqual(code, 0)
        self.assertIn("first-repaired", calls, "the repaired run did not happen")
        self.assertEqual(
            stored["instances"][0].get("environment_repair"),
            {
                "instance_id": "task-1",
                "image": "upstream:latest",
                "repaired_image": "upstream:latest-repaired",
                "removed": ["pyarrow"],
                "reason": "the interpreter crashed while importing pyarrow",
                "applied": True,
            },
            "the stored verdict does not say that it came from a repaired image",
        )


class _Attempt:
    """A repair that was made."""

    def to_json(self) -> dict:
        return {
            "instance_id": "task-1",
            "image": "upstream:latest",
            "repaired_image": "upstream:latest-repaired",
            "removed": ["pyarrow"],
            "reason": "the interpreter crashed while importing pyarrow",
            "applied": True,
        }


if __name__ == "__main__":
    unittest.main()
