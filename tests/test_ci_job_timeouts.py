"""CI job timeouts: every job in the CI workflow must declare one.

A GitHub Actions job without an explicit ``timeout-minutes`` inherits the
platform default of **360 minutes**.  A step that hangs therefore burns
six hours of CI before the job is cancelled and anything is reported.

The rule pinned here:

> **Every CI job declares a timeout.**

The detector lives in ``tests/ci_job_timeouts.py`` rather than in this
file, for the same reason ``tests/py_modules_guard.py``,
``tests/ci_compile_coverage.py`` and ``tests/install_smoke_coverage.py``
do:  the mutant probe mutates a MODULE and reruns the slice's tests, and
a test file is excluded from the probe by name.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is not a repo dependency
    yaml = None

TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import ci_job_timeouts  # noqa: E402

#: The jobs the workflow is expected to declare.  A job that disappears
#: from the workflow must not silently stop being guarded.
EXPECTED_JOBS = [
    "egress-sidecar",
    "test",
    "agent-runtime",
    "documentation",
]

#: The jobs the OTHER workflows are expected to declare.  A job that
#: disappears from one of them must not silently stop being guarded
#: either -- the same reasoning as EXPECTED_JOBS, applied to the
#: workflows the detector used not to read.
EXPECTED_JOBS_ELSEWHERE = {
    "clusterfuzzlite.yml": ["fuzz"],
    "codeql.yml": ["analyze"],
    "release.yml": ["release"],
    "scorecard.yml": ["analysis", "floor"],
    "semgrep-trivy.yml": ["semgrep", "trivy"],
}


class CiJobTimeoutTests(unittest.TestCase):
    """The rule, against the REAL workflow."""

    def test_every_job_declares_a_timeout(self):
        missing = ci_job_timeouts.jobs_without_timeout()
        self.assertEqual(
            missing,
            [],
            "these CI jobs declare no timeout-minutes, so a hanging step "
            "runs for GitHub's 360-minute default before the job is "
            "cancelled: %s" % ", ".join(missing),
        )

    def test_the_expected_jobs_are_still_present(self):
        names = ci_job_timeouts.job_names()
        for job in EXPECTED_JOBS:
            with self.subTest(job=job):
                self.assertIn(job, names)

    def test_no_job_declares_a_nonsensical_timeout(self):
        bad = ci_job_timeouts.jobs_with_nonsensical_timeout()
        self.assertEqual(
            bad,
            [],
            "a job's timeout-minutes must be a positive number of minutes: %s"
            % ", ".join(bad),
        )

    def test_every_job_in_every_workflow_declares_a_timeout(self):
        # The rule is about EVERY CI job, not the ones in one file.  The
        # detector used to read `test.yml` only, and the `release` job --
        # the one that creates a GitHub Release -- inherited GitHub's
        # 360-minute default while the guard reported green.
        missing = ci_job_timeouts.all_jobs_without_timeout()
        self.assertEqual(
            missing,
            [],
            "these CI jobs declare no timeout-minutes, so a hanging step "
            "runs for GitHub's 360-minute default before the job is "
            "cancelled: %s" % ", ".join(missing),
        )

    def test_no_job_in_any_workflow_declares_a_nonsensical_timeout(self):
        bad = ci_job_timeouts.all_jobs_with_nonsensical_timeout()
        self.assertEqual(
            bad,
            [],
            "a job's timeout-minutes must be a positive number of minutes: %s"
            % ", ".join(bad),
        )

    def test_the_detector_reads_every_workflow_and_not_just_one(self):
        # A detector that found no workflows would read green over every
        # job in the repository.  The count is pinned so a glob that
        # stops matching cannot pass unnoticed.
        names = ci_job_timeouts.all_job_names()
        self.assertEqual(
            sorted(names),
            sorted(EXPECTED_JOBS_ELSEWHERE) + ["test.yml"],
        )

    def test_the_expected_jobs_in_the_other_workflows_are_still_present(self):
        names = ci_job_timeouts.all_job_names()
        for workflow, jobs in EXPECTED_JOBS_ELSEWHERE.items():
            for job in jobs:
                with self.subTest(workflow=workflow, job=job):
                    self.assertIn(workflow, names)
                    self.assertIn(job, names[workflow])

    def test_the_release_job_is_bounded(self):
        # The job that creates the GitHub Release is the one with
        # `contents: write`, and it was the one with no limit.
        limits = ci_job_timeouts.all_effective_timeout()
        key = "release.yml:release"
        self.assertIn(key, limits)
        self.assertLess(
            limits[key],
            ci_job_timeouts.GITHUB_DEFAULT_TIMEOUT_MINUTES,
            "the release job's limit must be below GitHub's 360-minute "
            "default, or it does not bound anything",
        )
        self.assertGreater(
            limits[key],
            1,
            "the release job's limit must be above its measured workload "
            "(about 15 seconds of wheel building plus an 8-second doc "
            "verify), or it fails on a slower runner",
        )

    def test_the_workflow_declares_at_least_the_expected_jobs(self):
        # A scan that stopped finding jobs would pass vacuously.
        self.assertGreaterEqual(
            len(ci_job_timeouts.job_names()),
            len(EXPECTED_JOBS),
        )

    @unittest.skipIf(yaml is None, "PyYAML is not installed")
    def test_the_detector_agrees_with_a_real_yaml_parser(self):
        # The detector reads the workflow with its own indentation-aware
        # reader, because the workflow's indentation is not uniform and a
        # step-level `timeout-minutes` must not be read as a job-level
        # one.  A real YAML parser is an INDEPENDENT implementation of
        # the same question, so agreement between the two is evidence the
        # reader is right rather than merely self-consistent.
        with ci_job_timeouts.WORKFLOW.open(encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
        parsed = {
            name: job.get("timeout-minutes")
            for name, job in document["jobs"].items()
        }
        self.assertEqual(ci_job_timeouts.job_timeout(), parsed)

    @unittest.skipIf(yaml is None, "PyYAML is not installed")
    def test_the_detector_agrees_with_a_real_yaml_parser_in_every_workflow(self):
        # The same independent cross-check, applied to EVERY workflow
        # rather than to the one the detector was written for.  The
        # detector reads the workflows with its own indentation-aware
        # reader; a real YAML parser is an INDEPENDENT implementation of
        # the same question, so agreement between the two is evidence the
        # reader is right rather than merely self-consistent.
        for path in ci_job_timeouts.workflow_paths():
            with self.subTest(workflow=path.name):
                with path.open(encoding="utf-8") as handle:
                    document = yaml.safe_load(handle)
                parsed = {
                    name: job.get("timeout-minutes")
                    for name, job in document["jobs"].items()
                }
                self.assertEqual(
                    ci_job_timeouts.job_timeout(path.read_text(encoding="utf-8")),
                    parsed,
                )

    @unittest.skipIf(yaml is None, "PyYAML is not installed")
    def test_the_detector_agrees_with_a_real_yaml_parser_on_step_counts(self):
        with ci_job_timeouts.WORKFLOW.open(encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
        parsed = {
            name: len(job.get("steps", []))
            for name, job in document["jobs"].items()
        }
        self.assertEqual(ci_job_timeouts.job_step_count(), parsed)

    def test_the_slowest_job_has_a_limit_above_its_measured_workload(self):
        # The agent-runtime job's measured workload on this host is about
        # 8 minutes (a 21,352-test pytest suite at 6m44s plus the 13-guard
        # invariant verification at 66.87s).  The limit must be well above
        # it, so a slower runner cannot produce a false failure, and well
        # below GitHub's 360-minute default, so a hang is bounded.
        timeouts = ci_job_timeouts.effective_timeout()
        self.assertIn("agent-runtime", timeouts)
        limit = timeouts["agent-runtime"]
        self.assertGreater(
            limit,
            8,
            "the agent-runtime job's limit of %d minutes is at or below its "
            "measured workload of about 8 minutes" % limit,
        )
        self.assertLess(
            limit,
            ci_job_timeouts.GITHUB_DEFAULT_TIMEOUT_MINUTES,
            "the agent-runtime job's limit must be below GitHub's "
            "360-minute default, or it does not bound anything",
        )


class GuardUnitTests(unittest.TestCase):
    """The detector against CRAFTED workflows.

    The repository-wide checks read the REAL workflow, which -- once the
    fix lands -- declares a timeout everywhere.  On their own they cannot
    tell a working detector from one that never fires.
    """

    def test_a_job_without_a_timeout_is_named(self):
        workflow = (
            "jobs:\n"
            "  fast:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "  slow:\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(workflow), ["fast"])

    def test_a_timeout_belongs_to_its_own_job(self):
        # A timeout declared in one job must not be attributed to another:
        # the naive implementation reads the whole file for the key.
        workflow = (
            "jobs:\n"
            "  first:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "  second:\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        timeouts = ci_job_timeouts.job_timeout(workflow)
        self.assertIsNone(timeouts["first"])
        self.assertEqual(timeouts["second"], 30)

    def test_a_job_without_a_timeout_inherits_the_platform_default(self):
        workflow = (
            "jobs:\n"
            "  only:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        self.assertEqual(
            ci_job_timeouts.effective_timeout(workflow),
            {"only": ci_job_timeouts.GITHUB_DEFAULT_TIMEOUT_MINUTES},
        )

    def test_a_zero_or_negative_timeout_is_nonsensical(self):
        workflow = (
            "jobs:\n"
            "  zero:\n"
            "    timeout-minutes: 0\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "  negative:\n"
            "    timeout-minutes: -5\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "  fine:\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        self.assertEqual(
            sorted(ci_job_timeouts.jobs_with_nonsensical_timeout(workflow)),
            ["negative", "zero"],
        )

    def test_a_step_level_timeout_does_not_count_as_a_job_timeout(self):
        # GitHub allows `timeout-minutes` on a step too.  A step-level
        # value must not be mistaken for the job's bound: the job would
        # still run its other steps unbounded.
        workflow = (
            "jobs:\n"
            "  job:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo hi\n"
            "        timeout-minutes: 5\n"
        )
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(workflow), ["job"])

    def test_the_scan_counts_a_jobs_steps(self):
        workflow = (
            "jobs:\n"
            "  job:\n"
            "    timeout-minutes: 30\n"
            "    steps:\n"
            "      - name: one\n"
            "        run: echo hi\n"
            "      - name: two\n"
            "        run: echo hi\n"
            "      - uses: actions/checkout@v4\n"
        )
        self.assertEqual(ci_job_timeouts.job_step_count(workflow), {"job": 3})

    def test_a_workflow_with_no_jobs_yields_no_missing_timeouts(self):
        workflow = "name: nothing\non: push\n"
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(workflow), [])

    def test_an_empty_workflow_yields_no_missing_timeouts(self):
        # Empty input must not raise.  A detector that traces back on
        # empty input is a detector that cannot be called on a file that
        # is not there.
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(""), [])
        self.assertEqual(ci_job_timeouts.job_names(""), [])
        self.assertEqual(ci_job_timeouts.effective_timeout(""), {})
        self.assertEqual(ci_job_timeouts.jobs_with_nonsensical_timeout(""), [])
        self.assertEqual(ci_job_timeouts.job_step_count(""), {})

    def test_a_workflow_that_is_only_comments_yields_no_missing_timeouts(self):
        workflow = "# a comment\n# another\n"
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(workflow), [])

    def test_a_job_whose_only_key_is_its_name_still_counts_as_a_job(self):
        # A job with no body at all is still a job, and it declares no
        # timeout.
        workflow = "jobs:\n  empty:\n"
        self.assertEqual(ci_job_timeouts.jobs_without_timeout(workflow), ["empty"])

    def test_a_timeout_of_a_non_integer_is_not_read_as_a_limit(self):
        # `timeout-minutes: "30"` is a string, not a number, and
        # `timeout-minutes: soon` is not a limit at all.  Neither may be
        # read as a declared bound.
        workflow = (
            "jobs:\n"
            "  quoted:\n"
            '    timeout-minutes: "30"\n'
            "    steps:\n"
            "      - run: echo hi\n"
            "  word:\n"
            "    timeout-minutes: soon\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        self.assertEqual(
            sorted(ci_job_timeouts.jobs_without_timeout(workflow)),
            ["quoted", "word"],
        )


if __name__ == "__main__":
    unittest.main()
