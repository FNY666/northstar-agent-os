"""Landlock must fail fast: a boundary that could not be established is a fact.

``tools/sandbox.py``'s loader can fail at six places: the ABI probe,
``landlock_create_ruleset``, ``landlock_add_rule`` (a path that could not be
added), a rule whose path could not be opened, ``PR_SET_NO_NEW_PRIVS``, and
``landlock_restrict_self``.  Before this slice, five of the six warned on
stderr and exec'd the inner argv ANYWAY -- the child ran with no filesystem
boundary at all, and the only evidence was a warning on a stream the caller
might not be reading.

The contract this file holds:

* mode ``on`` is a hard requirement: every one of the six failure points
  exits 126 with the failing step named, and the child never runs;
* mode ``auto`` may degrade, but the loader REPORTS what it did through the
  report fd, so a program can tell "restricted" from "unrestricted" without
  reading stderr;
* a report that is absent or unreadable is NOT evidence of a restriction.

The fault injection happens at the SYSCALL BOUNDARY, not by patching the
host: the loader is a string of source, and these tests run it under a
``sitecustomize`` that makes one syscall fail.  Nothing here can weaken the
machine it runs on -- the failing child is the loader, in its own process.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import support  # noqa: F401 — puts the runtime root on sys.path
from support import RuntimeTestCase

from tools.sandbox import (
    LANDLOCK_MODES,
    LandlockError,
    build_landlock_spec,
    default_profile,
    landlock_abi_version,
    landlock_loader_argv,
    landlock_report,
    landlock_supported,
    resolve_mode,
    validate_mode,
)

#: The six steps the loader can fail at.  Each names a place in the loader
#: source where a failure means "the boundary was not established".
FAILURE_STEPS = (
    "probe",
    "create_ruleset",
    "add_rule",
    "no_new_privs",
    "restrict_self",
    "add_network_rule",
)

#: The syscall numbers the loader uses, so the injector can fail one of them
#: by number rather than by matching on the source text.
NR_CREATE_RULESET = 444
NR_ADD_RULE = 445
NR_RESTRICT_SELF = 446


def _injector_source(fail: str) -> str:
    """A ``sitecustomize`` that makes ONE landlock step fail.

    ``fail`` is one of the step names above.  The injector patches
    ``ctypes.CDLL`` so the loader's own ``syscall`` call returns failure for
    exactly that syscall number (and for ``prctl`` when the step is
    ``no_new_privs``).  It is installed on ``sys.path`` via
    ``PYTHONPATH``, so the loader -- which runs as its own interpreter --
    picks it up.  The host's kernel is untouched: the failure happens in
    the loader's own address space.
    """
    return textwrap.dedent(
        """
        import ctypes

        _FAIL = %r
        _NR_CREATE_RULESET = 444
        _NR_ADD_RULE = 445
        _NR_RESTRICT_SELF = 446

        _real_cdll = ctypes.CDLL

        def _patched_cdll(*args, **kwargs):
            # CDLL's ``syscall``/``prctl`` are instance attributes (a
            # ctypes func pointer), not class methods, so the patch is
            # applied to the INSTANCE: bind the originals, then replace
            # them with wrappers.  The wrappers call the originals, so
            # there is no recursion.
            lib = _real_cdll(*args, **kwargs)
            real_syscall = lib.syscall
            real_prctl = lib.prctl

            def syscall(number, *rest):
                # The ABI probe and the real ruleset creation use the SAME
                # syscall number (444).  They differ in their arguments:
                # the probe passes NULL and asks for the version, the real
                # call passes an attribute buffer.  Failing only the one
                # that carries a buffer is what makes the fault name the
                # step the loader actually failed at.
                if _FAIL == "create_ruleset" and number == _NR_CREATE_RULESET \
                        and rest and rest[0] is not None:
                    import errno as _errno
                    ctypes.set_errno(_errno.EPERM)
                    return -1
                if _FAIL == "add_network_rule" and number == _NR_ADD_RULE \\
                        and rest and len(rest) > 1 and rest[1] == 2:
                    # The loader adds path rules with rule_type 1 and TCP
                    # rules with rule_type 2.  Failing only the TCP one
                    # isolates the network path.
                    import errno as _errno
                    ctypes.set_errno(_errno.EPERM)
                    return -1
                if _FAIL == "add_rule" and number == _NR_ADD_RULE:
                    import errno as _errno
                    ctypes.set_errno(_errno.EPERM)
                    return -1
                if _FAIL == "restrict_self" and number == _NR_RESTRICT_SELF:
                    import errno as _errno
                    ctypes.set_errno(_errno.EPERM)
                    return -1
                if _FAIL == "probe" and number == _NR_CREATE_RULESET:
                    return -1
                return real_syscall(number, *rest)

            def prctl(option, *rest):
                if _FAIL == "no_new_privs" and option == 38:
                    import errno as _errno
                    ctypes.set_errno(_errno.EPERM)
                    return -1
                return real_prctl(option, *rest)

            lib.syscall = syscall
            lib.prctl = prctl
            return lib

        ctypes.CDLL = _patched_cdll
        """
        % (fail,)
    ).strip()


class _Run:
    """One loader run: the child's outcome and the loader's report."""

    def __init__(self, returncode, stdout, stderr, report):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.report = report


def _run_loader(
    argv_builder,
    *,
    injector_dir: str | None = None,
    timeout: int = 60,
) -> _Run:
    """Run the loader with a report fd and collect both outcomes.

    ``argv_builder`` is called with the write end of the report pipe, so
    the loader's spec can name it -- the same way the process backend
    does it.
    """
    read_fd, write_fd = os.pipe()
    env = dict(os.environ)
    if injector_dir is not None:
        env["PYTHONPATH"] = injector_dir + os.pathsep + env.get("PYTHONPATH", "")
    argv = argv_builder(write_fd)
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            pass_fds=(write_fd,),
            env=env,
        )
    finally:
        os.close(write_fd)
    with os.fdopen(read_fd, "r", encoding="utf-8") as handle:
        raw = handle.read(1 << 20)
    return _Run(
        completed.returncode,
        completed.stdout,
        completed.stderr,
        landlock_report(raw),
    )


class TestLoaderContract(unittest.TestCase):
    """The contract itself: modes, and what each promises."""

    def test_the_three_modes_are_still_auto_on_off(self):
        self.assertEqual(LANDLOCK_MODES, ("auto", "on", "off"))

    def test_a_mode_is_validated_not_guessed(self):
        self.assertEqual(validate_mode("ON"), "on")
        with self.assertRaises(LandlockError):
            validate_mode("maybe")

    def test_a_caller_can_tighten_but_not_loosen(self):
        self.assertEqual(resolve_mode("on", "auto"), "on")
        self.assertEqual(resolve_mode("off", "on"), "on")
        self.assertEqual(resolve_mode(None, "auto"), "auto")

    def test_the_loader_argv_carries_the_report_fd_in_the_spec(self):
        spec = {"mode": "auto", "rules": []}
        argv = landlock_loader_argv(["/bin/true"], spec, report_fd=7)
        import base64

        payload = json.loads(base64.b64decode(argv[3]).decode())
        self.assertEqual(payload["report_fd"], 7)

    def test_the_loader_argv_without_a_report_fd_names_none(self):
        import base64

        argv = landlock_loader_argv(["/bin/true"], {"mode": "auto"})
        payload = json.loads(base64.b64decode(argv[3]).decode())
        self.assertNotIn("report_fd", payload)

    def test_an_empty_inner_argv_is_refused(self):
        with self.assertRaises(LandlockError):
            landlock_loader_argv([], {"mode": "auto"})


class TestReportIsData(unittest.TestCase):
    """The report is how a PROGRAM learns the outcome.  These hold its shape."""

    def test_a_missing_report_is_not_evidence_of_a_restriction(self):
        report = landlock_report("")
        self.assertFalse(report["established"])
        self.assertEqual(report["step"], "no_report")

    def test_an_unreadable_report_is_not_evidence_of_a_restriction(self):
        report = landlock_report("not json at all")
        self.assertFalse(report["established"])
        self.assertEqual(report["step"], "unreadable_report")

    def test_a_report_that_is_not_an_object_is_not_evidence(self):
        report = landlock_report("[1, 2, 3]")
        self.assertFalse(report["established"])
        self.assertEqual(report["step"], "unreadable_report")

    def test_a_report_says_established_only_when_it_says_so(self):
        report = landlock_report(json.dumps({"established": True, "abi": 8}))
        self.assertTrue(report["established"])
        self.assertEqual(report["abi"], 8)

    def test_the_report_keeps_the_failing_step(self):
        report = landlock_report(
            json.dumps(
                {
                    "established": False,
                    "step": "restrict_self",
                    "detail": "landlock_restrict_self failed, errno 1",
                }
            )
        )
        self.assertFalse(report["established"])
        self.assertEqual(report["step"], "restrict_self")
        self.assertIn("errno 1", report["detail"])


@unittest.skipUnless(
    sys.platform.startswith("linux") and landlock_supported(),
    "needs a Linux kernel with Landlock",
)
class TestLiveEstablishment(unittest.TestCase):
    """On a real kernel the loader establishes the boundary and says so."""

    def test_a_working_loader_reports_established(self):
        with tempfile.TemporaryDirectory() as workspace:
            spec = default_profile(workspace)
            spec["mode"] = "auto"

            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            run = _run_loader(build)
        self.assertTrue(run.report["established"], run.report)
        self.assertEqual(run.report["step"], "established")
        self.assertEqual(run.report["rules_dropped"], [])
        self.assertIn("child-ran", run.stdout)

    def test_a_working_loader_in_mode_on_reports_established(self):
        with tempfile.TemporaryDirectory() as workspace:
            spec = default_profile(workspace)
            spec["mode"] = "on"

            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            run = _run_loader(build)
        self.assertTrue(run.report["established"], run.report)
        self.assertIn("child-ran", run.stdout)

    def test_the_boundary_actually_bites(self):
        """The report says established; the kernel agrees."""
        workspace = tempfile.mkdtemp(prefix="w2-landlock-ws-")
        self.addCleanup(shutil.rmtree, workspace, True)
        spec = default_profile(workspace)
        spec["mode"] = "on"
        marker = os.path.join(workspace, "inside.txt")
        outside = "/tmp/w2-landlock-outside-%d" % os.getpid()

        def build(fd):
            return landlock_loader_argv(
                ["/bin/sh", "-c", "touch %s; touch %s 2>/dev/null || echo denied" % (
                    marker, outside,
                )],
                spec,
                python=sys.executable,
                report_fd=fd,
            )

        run = _run_loader(build)
        self.assertTrue(run.report["established"], run.report)
        self.assertTrue(os.path.exists(marker), "the write inside the workspace failed")
        self.assertIn("denied", run.stdout)
        self.assertFalse(os.path.exists(outside), "the write outside the workspace succeeded")


@unittest.skipUnless(
    sys.platform.startswith("linux") and landlock_supported(),
    "needs a Linux kernel with Landlock",
)
class TestFaultInjection(unittest.TestCase):
    """Each failure point, in each mode, with the fault injected at the
    syscall boundary.  The child must not run unrestricted, and the caller
    must be able to tell."""

    def _argv(self, mode: str, workspace: str):
        """A builder that takes the report fd and returns the loader argv."""
        spec = default_profile(workspace)
        spec["mode"] = mode

        def build(fd):
            return landlock_loader_argv(
                ["/bin/sh", "-c", "echo child-ran"],
                spec,
                python=sys.executable,
                report_fd=fd,
            )

        return build

    def _inject(self, step: str, workspace: str):
        """A directory holding a sitecustomize that fails *step*."""
        directory = tempfile.mkdtemp(prefix="w2-landlock-inject-")
        path = Path(directory) / "sitecustomize.py"
        path.write_text(_injector_source(step), encoding="utf-8")
        self.addCleanup(shutil.rmtree, directory, True)
        return directory

    def test_the_injector_actually_fails_the_step_it_names(self):
        """A control: the injector must bite, or every test below is vacuous."""
        for step in ("create_ruleset", "no_new_privs", "restrict_self"):
            with self.subTest(step=step):
                with tempfile.TemporaryDirectory() as workspace:
                    build = self._argv("auto", workspace)
                    directory = self._inject(step, workspace)
                    run = _run_loader(build, injector_dir=directory)
                self.assertFalse(
                    run.report["established"],
                    "the %s fault did not bite: %r" % (step, run.report),
                )
                self.assertEqual(run.report["step"], step)

    def test_mode_on_refuses_to_run_when_the_boundary_cannot_be_established(self):
        """The hard requirement: the child must NOT run."""
        for step in ("create_ruleset", "no_new_privs", "restrict_self"):
            with self.subTest(step=step):
                with tempfile.TemporaryDirectory() as workspace:
                    build = self._argv("on", workspace)
                    directory = self._inject(step, workspace)
                    run = _run_loader(build, injector_dir=directory)
                self.assertNotEqual(run.returncode, 0, "the child ran anyway")
                self.assertNotIn(
                    "child-ran", run.stdout, "the child ran unrestricted"
                )
                self.assertFalse(run.report["established"])
                self.assertEqual(run.report["step"], step)
                self.assertIn("landlock", run.stderr.lower())

    def test_mode_auto_degrades_but_REPORTS_that_it_did(self):
        """A warning is not enough: the report must carry the verdict."""
        for step in ("create_ruleset", "no_new_privs", "restrict_self"):
            with self.subTest(step=step):
                with tempfile.TemporaryDirectory() as workspace:
                    build = self._argv("auto", workspace)
                    directory = self._inject(step, workspace)
                    run = _run_loader(build, injector_dir=directory)
                self.assertFalse(
                    run.report["established"],
                    "auto mode claimed the boundary was established: %r" % run.report,
                )
                self.assertEqual(run.report["step"], step)
                self.assertTrue(run.report["errors"], "the report names no error")

    def test_the_report_is_written_even_when_the_child_runs(self):
        """auto mode execs the inner argv; the report must still be there."""
        with tempfile.TemporaryDirectory() as workspace:
            build = self._argv("auto", workspace)
            directory = self._inject("restrict_self", workspace)
            run = _run_loader(build, injector_dir=directory)
        self.assertFalse(run.report["established"])
        self.assertEqual(run.report["step"], "restrict_self")

    def test_the_failing_step_is_named_on_stderr_as_well(self):
        with tempfile.TemporaryDirectory() as workspace:
            build = self._argv("on", workspace)
            directory = self._inject("restrict_self", workspace)
            run = _run_loader(build, injector_dir=directory)
        self.assertIn("restrict_self", run.stderr)


@unittest.skipUnless(
    sys.platform.startswith("linux") and landlock_supported(),
    "needs a Linux kernel with Landlock",
)
class TestRuleDropIsNotSilent(unittest.TestCase):
    """A rule that could not be added is a path that was NOT excluded.

    This is the worst of the failures: the ruleset IS installed, so the
    child runs with a filesystem boundary -- just not the one that was
    promised.  Dropping it without a word would make the sandbox weaker
    than the spec said, with no signal at all.
    """

    def test_a_dropped_rule_is_reported_by_name(self):
        with tempfile.TemporaryDirectory() as workspace:
            # A path that does not exist: the loader cannot open it, so the
            # rule cannot be added.  The rest of the profile is real.
            spec = default_profile(workspace)
            spec["mode"] = "auto"
            spec["rules"].append(
                {"path": "/nonexistent-w2-landlock", "rights": ["READ_FILE"]}
            )
            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            run = _run_loader(build)
        self.assertIn("/nonexistent-w2-landlock", run.report["rules_dropped"])
        self.assertEqual(run.report["step"], "add_rule")
        # The boundary is established: a missing rule is a missing GRANT,
        # so the path is denied rather than allowed.  The deviation is in
        # the strict direction, and the report says so rather than hiding
        # it.
        self.assertTrue(run.report["established"], run.report)
        self.assertEqual(run.report["status"], "established_with_deviation")
        self.assertTrue(run.report["errors"])

    def test_mode_on_refuses_to_run_with_a_dropped_rule(self):
        """The operator asked for the boundary; running without it is fail-open."""
        with tempfile.TemporaryDirectory() as workspace:
            spec = default_profile(workspace)
            spec["mode"] = "on"
            spec["rules"].append(
                {"path": "/nonexistent-w2-landlock", "rights": ["READ_FILE"]}
            )
            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            run = _run_loader(build)
        self.assertNotEqual(run.returncode, 0, "the child ran with a dropped rule")
        self.assertNotIn("child-ran", run.stdout, "the child ran unrestricted")
        self.assertFalse(run.report["established"])
        self.assertIn("/nonexistent-w2-landlock", run.report["rules_dropped"])

    def test_a_network_rule_that_cannot_be_added_is_also_reported(self):
        """The TCP rule path has the same obligation as the path rule path.

        Before this slice the loader ignored the return value of the TCP
        ``landlock_add_rule`` entirely: a port that could not be allowed
        was invisible -- not even a warning.  The port is named in the
        report, and mode ``on`` refuses to run.
        """
        with tempfile.TemporaryDirectory() as workspace:
            spec = default_profile(workspace)
            spec["mode"] = "auto"
            spec["network"] = True
            spec["tcp_ports"] = [9999]

            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            injector = tempfile.mkdtemp(prefix="w2-landlock-net-")
            self.addCleanup(shutil.rmtree, injector, True)
            with open(os.path.join(injector, "sitecustomize.py"), "w") as handle:
                handle.write(_injector_source("add_network_rule"))

            run = _run_loader(build, injector_dir=injector)
        # The TCP rule was refused by the kernel, so the port was NOT
        # allowed -- the strict direction again.  The boundary is
        # established; the deviation is named.
        self.assertTrue(
            run.report["established"],
            "the boundary was not established at all: %r" % (run.report,),
        )
        self.assertIn("tcp:9999", run.report["rules_dropped"])
        self.assertEqual(run.report["step"], "add_rule")
        self.assertEqual(run.report["status"], "established_with_deviation")

    def test_mode_on_refuses_to_run_with_a_dropped_network_rule(self):
        """A TCP port that could not be allowed is a dropped rule too."""
        with tempfile.TemporaryDirectory() as workspace:
            spec = default_profile(workspace)
            spec["mode"] = "on"
            spec["network"] = True
            spec["tcp_ports"] = [9999]

            def build(fd):
                return landlock_loader_argv(
                    ["/bin/sh", "-c", "echo child-ran"],
                    spec,
                    python=sys.executable,
                    report_fd=fd,
                )

            injector = tempfile.mkdtemp(prefix="w2-landlock-net-on-")
            self.addCleanup(shutil.rmtree, injector, True)
            with open(os.path.join(injector, "sitecustomize.py"), "w") as handle:
                handle.write(_injector_source("add_network_rule"))

            run = _run_loader(build, injector_dir=injector)
        self.assertNotEqual(run.returncode, 0, "the child ran with a dropped TCP rule")
        self.assertNotIn("child-ran", run.stdout, "the child ran unrestricted")
        self.assertFalse(run.report["established"])
        self.assertIn("tcp:9999", run.report["rules_dropped"])


class TestCallerSeesTheOutcome(unittest.TestCase):
    """The caller must be able to tell, programmatically, whether the
    boundary was established.  A detail line a human reads is not enough."""

    def test_the_result_carries_the_landlock_outcome(self):
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory() as workspace:
            request = SandboxRequest(
                argv=(sys.executable, "-c", "print('caller-ok')"),
                cwd=workspace,
                workspace=workspace,
                timeout_ms=15_000,
                max_output_bytes=8_192,
                cpu_limit_seconds=10,
                memory_limit_bytes=2 * 1024 * 1024 * 1024,
                file_size_limit_bytes=1024 * 1024 * 1024,
                env=None,
                seccomp="auto",
                landlock="auto",
                capdrop_whitelist=(),
            )
            result = run_sandboxed(request, backend="process")
        self.assertIsNotNone(result.landlock, "the result carries no landlock outcome")
        self.assertIn("established", result.landlock)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("caller-ok", result.stdout)

    def test_the_caller_can_tell_that_the_boundary_was_established(self):
        """The verdict must be TRUE on a host where it was established.

        A test that only checks the key EXISTS would pass whether the
        boundary was established or not -- and would pass even if the
        report never arrived at all.  The value is the contract.
        """
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory() as workspace:
            request = SandboxRequest(
                argv=(sys.executable, "-c", "print('caller-ok')"),
                cwd=workspace,
                workspace=workspace,
                timeout_ms=15_000,
                max_output_bytes=8_192,
                cpu_limit_seconds=10,
                memory_limit_bytes=2 * 1024 * 1024 * 1024,
                file_size_limit_bytes=1024 * 1024 * 1024,
                env=None,
                seccomp="auto",
                landlock="auto",
                capdrop_whitelist=(),
            )
            result = run_sandboxed(request, backend="process")
        self.assertIsNotNone(result.landlock, "the result carries no landlock outcome")
        self.assertTrue(
            result.landlock["established"],
            "the boundary was established but the caller cannot tell: %r"
            % (result.landlock,),
        )
        self.assertEqual(result.landlock["status"], "established")

    def test_the_detail_line_states_the_verdict_either_way(self):
        """A human reads the detail line, so it must not claim a boundary
        that was not established."""
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory() as workspace:
            request = SandboxRequest(
                argv=(sys.executable, "-c", "print('caller-ok')"),
                cwd=workspace,
                workspace=workspace,
                timeout_ms=15_000,
                max_output_bytes=8_192,
                cpu_limit_seconds=10,
                memory_limit_bytes=2 * 1024 * 1024 * 1024,
                file_size_limit_bytes=1024 * 1024 * 1024,
                env=None,
                seccomp="auto",
                landlock="auto",
                capdrop_whitelist=(),
            )
            result = run_sandboxed(request, backend="process")
        if result.landlock and result.landlock.get("established"):
            self.assertIn("landlock established", result.detail)
        else:
            self.assertIn("landlock NOT established", result.detail)

    def test_the_result_dict_carries_the_outcome_too(self):
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory() as workspace:
            request = SandboxRequest(
                argv=(sys.executable, "-c", "print('caller-ok')"),
                cwd=workspace,
                workspace=workspace,
                timeout_ms=15_000,
                max_output_bytes=8_192,
                cpu_limit_seconds=10,
                memory_limit_bytes=2 * 1024 * 1024 * 1024,
                file_size_limit_bytes=1024 * 1024 * 1024,
                env=None,
                seccomp="auto",
                landlock="auto",
                capdrop_whitelist=(),
            )
            payload = run_sandboxed(request, backend="process").as_dict()
        self.assertIn("landlock", payload)
        self.assertIn("established", payload["landlock"])

    def test_landlock_off_leaves_no_outcome_claim(self):
        """No Landlock layer ran, so the result must not CLAIM one."""
        from tools.os_sandbox import SandboxRequest, run_sandboxed

        with tempfile.TemporaryDirectory() as workspace:
            request = SandboxRequest(
                argv=(sys.executable, "-c", "print('caller-ok')"),
                cwd=workspace,
                workspace=workspace,
                timeout_ms=15_000,
                max_output_bytes=8_192,
                cpu_limit_seconds=10,
                memory_limit_bytes=2 * 1024 * 1024 * 1024,
                file_size_limit_bytes=1024 * 1024 * 1024,
                env=None,
                seccomp="off",
                landlock="off",
                capdrop_whitelist=(),
            )
            result = run_sandboxed(request, backend="process")
        self.assertIsNone(result.landlock)
        self.assertEqual(result.exit_code, 0)


if __name__ == "__main__":
    unittest.main()
