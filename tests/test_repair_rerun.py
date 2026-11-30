"""The rerun after a repair must be a run, not a replay of the first one.

The upstream harness writes a report next to the logs of a run and returns
that report when it finds one already there, instead of running the task
again. The path of the report is built from the run id, so a rerun that
shares the run id of the run that broke never runs at all: it hands back
the report of the failure. A repair that works then reads exactly like a
repair that did nothing.

These tests drive the repair path with a harness that behaves the way the
upstream one does, and check that the second run is told apart from the
first on disk.
"""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.run_integrity_check as checker  # noqa: E402
import scripts.swe_bench_repair as repair  # noqa: E402

CRASH_LINE = (
    '  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/'
    'pyarrow/__init__.py", line 65 in <module>'
)


class _FakeSpec:
    """The part of the upstream spec the repair path looks at."""

    def __init__(self, image):
        self.image = image


class _FakeClient:
    """A docker client that is never asked to do anything."""

    class api:  # noqa: N801 - the upstream client spells it this way
        timeout = 60


class _Harness:
    """A stand-in for the upstream runner that short-circuits on a report.

    This is the behaviour that has to be reproduced: a report that is
    already on disk is returned as the result, and the task is not run.
    """

    def __init__(self, workdir):
        self.workdir = Path(workdir)
        self.runs = []

    def run_instance(self, spec, pred, client, run_id, timeout=None, **kwargs):
        name = pred["model_name_or_path"]
        self.runs.append((run_id, name))
        log_dir = self.workdir / "logs" / "run_evaluation" / run_id / name / "task-1"
        log_dir.mkdir(parents=True, exist_ok=True)
        report = {
            "patch_is_None": False,
            "patch_exists": True,
            "patch_successfully_applied": True,
            "resolved": True,
            "infra_failure": False,
        }
        (log_dir / "report.json").write_text(json.dumps({"task-1": report}))
        (log_dir / "test_output.txt").write_text("ok\n")
        (log_dir / "run_instance.log").write_text("ok\n")
        return "task-1", report


class RepairRerunTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        self.harness = _Harness(self.workdir)
        self._saved = {
            "run_instance": checker.run_instance,
            "make_test_spec": checker.make_test_spec,
            "get_resolution_status": checker.get_resolution_status,
            "build_derived_image": repair.build_derived_image,
        }
        self.addCleanup(self._restore)
        checker.run_instance = self.harness.run_instance
        checker.make_test_spec = lambda instance: _FakeSpec(instance["image"])
        checker.get_resolution_status = lambda graded: {
            "resolved": True,
            "tests_status": [{"name": "t", "status": "PASSED"}],
        }
        repair.build_derived_image = lambda image, modules, **kwargs: (
            f"derived-{modules[0]}"
        )

    def _restore(self):
        checker.run_instance = self._saved["run_instance"]
        checker.make_test_spec = self._saved["make_test_spec"]
        checker.get_resolution_status = self._saved["get_resolution_status"]
        repair.build_derived_image = self._saved["build_derived_image"]

    def _first_run_logs(self):
        """The logs of a run that broke, as the first run leaves them."""
        for name in ("gold", "empty"):
            log_dir = (
                self.workdir
                / "logs" / "run_evaluation" / "run-a"
                / f"integrity-{name}" / "task-1"
            )
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "test_output.txt").write_text(
                CRASH_LINE + "\nFatal Python error: Segmentation fault\n"
            )
            (log_dir / "run_instance.log").write_text("crashed\n")
            (log_dir / "report.json").write_text(
                json.dumps({"task-1": {"resolved": False, "infra_failure": True}})
            )

    def _upstream(self):
        return {
            "instance_id": "task-1",
            "repo": "r",
            "base_commit": "c",
            "version": "v",
            "FAIL_TO_PASS": "[]",
            "PASS_TO_PASS": "[]",
            "image": "official-image",
            "eval_type": "pytest",
            "log_parser": "p",
            "eval_script": {"test_cmd": []},
        }

    def test_the_rerun_writes_its_own_logs_and_reads_no_old_report(self):
        self._first_run_logs()
        result = checker._repair_and_retry(
            _FakeClient(),
            self._upstream(),
            "task-1",
            (("gold", "patch"),),
            "run-a",
            60,
            self.workdir,
            {"gold": "Segmentation fault"},
        )
        self.assertIsNotNone(result, "the repair did not go through")
        run_ids = {run_id for run_id, _ in self.harness.runs}
        self.assertTrue(
            run_ids,
            "the rerun never reached the harness, so no run happened at all",
        )
        for run_id in run_ids:
            self.assertNotEqual(
                run_id,
                "run-a",
                "the rerun shares the run id of the run that broke, so it "
                "reads the report of that failure instead of running",
            )
            self.assertTrue(
                (self.workdir / "logs" / "run_evaluation" / run_id).exists(),
                "the rerun left no logs of its own",
            )

    def test_the_rerun_does_not_overwrite_the_report_of_the_first_run(self):
        self._first_run_logs()
        first_report = (
            self.workdir
            / "logs" / "run_evaluation" / "run-a" / "integrity-gold" / "task-1"
            / "report.json"
        )
        before = first_report.read_text()
        checker._repair_and_retry(
            _FakeClient(),
            self._upstream(),
            "task-1",
            (("gold", "patch"),),
            "run-a",
            60,
            self.workdir,
            {"gold": "Segmentation fault"},
        )
        self.assertEqual(
            first_report.read_text(),
            before,
            "the rerun overwrote the report of the run that broke",
        )


if __name__ == "__main__":
    unittest.main()
