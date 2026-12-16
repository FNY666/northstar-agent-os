"""The isolation class is a first-class, host-visible, host-acknowledged fact.

**P1-3.**  The audit found that the default shell backend (``auto``)
silently became ``process`` on a host without working bubblewrap, and the
runtime's own init record said only ``"isolation": "process"`` -- which
cannot tell a filesystem-confined run from one where the host filesystem
is reachable.  That difference is a filesystem boundary, not a performance
knob, and nothing in the runtime required the host to acknowledge it.

What this module pins:

* the CLASS is resolved from the host, never asserted by the caller;
* the ladder is ``none`` < ``fs`` < ``os``, and an acknowledged class is a
  MINIMUM (a host that asked for ``fs`` and got ``os`` was not downgraded);
* a run whose effective class is ``none`` is REFUSED at construction unless
  the host names ``none`` -- the same shape as ``--allow-tool Shell``;
* a run whose effective class is weaker than the acknowledged one is
  REFUSED at the call, because the class is a property of the host and can
  change between construction and execution;
* the class is reported: in the init record, in the tool result, and in the
  render line the model reads.

Every expectation here is hard-coded.  A test that computed the expected
class with the code under test would pass whatever the code did.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, ".")
sys.path.insert(0, "tests")

from loop import RuntimeConfig, RuntimeConfigurationError, _RunState
from tools import ToolContext, ToolSandbox
from tools.os_sandbox import (
    DEFAULT_ISOLATION_CLASS,
    ISOLATION_LADDER,
    SandboxCapabilities,
    SandboxError,
    isolation_class_at_least,
    resolve_isolation_class,
)

#: A host with no bubblewrap: the case P1-3 is about.
NO_BWRAP = SandboxCapabilities(
    bwrap_path=None,
    bwrap_usable=False,
    bwrap_detail="simulated host without bubblewrap",
)

#: A host with bubblewrap.
WITH_BWRAP = SandboxCapabilities(
    bwrap_path="/usr/bin/bwrap",
    bwrap_usable=True,
    bwrap_detail="simulated host with bubblewrap",
    preferred="bwrap",
)


class IsolationLadderTests(unittest.TestCase):
    """The ladder is a fixed, ordered set -- and the order is the claim."""

    def test_the_ladder_is_exactly_none_fs_os(self):
        self.assertEqual(ISOLATION_LADDER, ("none", "fs", "os"))

    def test_the_ladder_is_ordered_weakest_first(self):
        self.assertTrue(isolation_class_at_least("os", "none"))
        self.assertTrue(isolation_class_at_least("os", "fs"))
        self.assertTrue(isolation_class_at_least("os", "os"))
        self.assertTrue(isolation_class_at_least("fs", "none"))
        self.assertTrue(isolation_class_at_least("fs", "fs"))
        self.assertTrue(isolation_class_at_least("none", "none"))

    def test_a_weaker_class_never_satisfies_a_stronger_requirement(self):
        self.assertFalse(isolation_class_at_least("none", "fs"))
        self.assertFalse(isolation_class_at_least("none", "os"))
        self.assertFalse(isolation_class_at_least("fs", "os"))

    def test_an_unknown_class_is_an_error_not_a_pass(self):
        with self.assertRaises(SandboxError):
            isolation_class_at_least("os", "everything")
        with self.assertRaises(SandboxError):
            isolation_class_at_least("everything", "os")


class IsolationClassResolutionTests(unittest.TestCase):
    """The class is a fact about the HOST, resolved rather than asserted."""

    def test_bwrap_delivers_the_os_class(self):
        self.assertEqual(
            resolve_isolation_class("bwrap", capabilities=WITH_BWRAP), "os"
        )

    def test_auto_delivers_os_where_bubblewrap_is_usable(self):
        self.assertEqual(
            resolve_isolation_class(
                "auto", capabilities=WITH_BWRAP, landlock=True
            ),
            "os",
        )

    def test_the_process_backend_with_landlock_delivers_the_fs_class(self):
        self.assertEqual(
            resolve_isolation_class(
                "process", capabilities=NO_BWRAP, landlock=True
            ),
            "fs",
        )

    def test_the_process_backend_without_landlock_delivers_the_none_class(self):
        self.assertEqual(
            resolve_isolation_class(
                "process", capabilities=NO_BWRAP, landlock=False
            ),
            "none",
        )

    def test_landlock_off_delivers_none_even_where_the_kernel_could_enforce_it(self):
        # The operator turned the path layer off, so the class follows the
        # SETTING, not the kernel's capability.
        self.assertEqual(
            resolve_isolation_class(
                "process",
                capabilities=NO_BWRAP,
                landlock=True,
                landlock_mode="off",
            ),
            "none",
        )

    def test_auto_on_a_host_without_bubblewrap_delivers_the_weakest_class(self):
        self.assertEqual(
            resolve_isolation_class(
                "auto", capabilities=NO_BWRAP, landlock=False
            ),
            "none",
        )


class IsolationClassIsRefusedWithoutAcknowledgementTests(unittest.TestCase):
    """`auto` no longer accepts a boundary-less run silently (P1-3)."""

    def _config(self, **kwargs):
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=False):
            return RuntimeConfig(**kwargs)

    def test_auto_refuses_a_run_with_no_filesystem_boundary(self):
        with self.assertRaises(RuntimeConfigurationError) as caught:
            self._config(allowed_tools=("Shell",))
        message = str(caught.exception)
        self.assertIn("none", message)
        self.assertIn("no filesystem boundary", message)

    def test_the_refusal_names_the_way_out(self):
        with self.assertRaises(RuntimeConfigurationError) as caught:
            self._config(allowed_tools=("Shell",))
        self.assertIn("--sandbox-isolation none", str(caught.exception))

    def test_a_host_that_names_none_is_accepted(self):
        config = self._config(allowed_tools=("Shell",), shell_isolation="none")
        self.assertEqual(config.shell_isolation, "none")

    def test_a_host_that_names_fs_on_a_boundary_less_host_is_refused(self):
        with self.assertRaises(RuntimeConfigurationError) as caught:
            self._config(allowed_tools=("Shell",), shell_isolation="fs")
        self.assertIn("fs", str(caught.exception))
        self.assertIn("none", str(caught.exception))

    def test_a_run_that_cannot_execute_anything_is_not_refused(self):
        # There is no command to bound, so refusing would be refusing a
        # read-only analysis over a setting that cannot affect it.
        config = self._config()
        self.assertEqual(config.shell_isolation, "auto")

    def test_a_run_that_denies_shell_is_not_refused(self):
        config = self._config(
            allowed_tools=("Shell",), disallowed_tools=("Shell",)
        )
        self.assertEqual(config.shell_isolation, "auto")

    def test_host_owned_verification_commands_do_bring_the_floor(self):
        # Verification commands execute in the same sandbox envelope, so a
        # boundary-less host must be named explicitly.
        with self.assertRaises(RuntimeConfigurationError):
            self._config(verification_commands=("true",))
        config = self._config(
            verification_commands=("true",), shell_isolation="none"
        )
        self.assertEqual(config.shell_isolation, "none")

    def test_an_unknown_class_is_a_configuration_error(self):
        with self.assertRaises(RuntimeConfigurationError) as caught:
            self._config(shell_isolation="everything")
        self.assertIn("shell_isolation", str(caught.exception))


class IsolationClassIsAcknowledgedAtConstructionTests(unittest.TestCase):
    """A named class the host cannot deliver is refused, like `bwrap`."""

    def test_naming_os_on_a_host_without_bubblewrap_is_refused(self):
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=True):
            with self.assertRaises(RuntimeConfigurationError) as caught:
                RuntimeConfig(shell_isolation="os", allowed_tools=("Shell",))
        message = str(caught.exception)
        self.assertIn("os", message)
        self.assertIn("fs", message)

    def test_naming_fs_on_a_host_with_landlock_is_accepted(self):
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=True):
            config = RuntimeConfig(
                shell_isolation="fs", allowed_tools=("Shell",)
            )
        self.assertEqual(config.shell_isolation, "fs")

    def test_the_default_floor_is_the_fs_class(self):
        # `auto` refuses a boundary-less run, and `fs` is the weakest
        # class that still has a filesystem boundary.
        self.assertEqual(DEFAULT_ISOLATION_CLASS, "fs")


class IsolationClassIsCheckedAtCallTimeTests(unittest.TestCase):
    """The class is re-checked where a command would actually run.

    Construction cannot know that the host's capabilities changed
    afterwards, nor that a host approval callback will approve a mutating
    call.  The call is the only moment the boundary matters.
    """

    def _context(self, **services):
        from shell_approval import host_issuer

        base = {
            "registry": None,
            "shell_backend": "process",
            "shell_isolation": "fs",
            "shell_landlock": "auto",
            # The shell path refuses a spawn with no approval bound to the
            # request.  This fixture is a HOST that approves; the refusal
            # path is exercised in tests/test_shell_guarded_spawn.py.
            "shell_approval_issuer": host_issuer(lambda request: True),
        }
        base.update(services)
        root = Path(tempfile.mkdtemp(prefix="p13-class-"))
        return ToolContext(sandbox=ToolSandbox(root), services=base)

    def test_a_call_is_refused_when_the_host_weakened_after_construction(self):
        from tools.shell import shell_handler

        ctx = self._context(shell_isolation="fs")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=False):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.is_error)
        self.assertIn("isolation class", result.content)
        self.assertIn("weaker", result.content)

    def test_a_call_succeeds_when_the_host_still_delivers_the_acknowledged_class(self):
        from tools.shell import shell_handler

        ctx = self._context(shell_isolation="none")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=False):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertFalse(result.is_error, result.content)


class IsolationClassIsReportedTests(unittest.TestCase):
    """The class is reported, not left to be inferred from a backend name."""

    def test_the_shell_result_carries_the_class(self):
        from tools.shell import shell_handler
        from shell_approval import host_issuer

        ctx = ToolContext(
            sandbox=ToolSandbox(tempfile.mkdtemp(prefix="p13-report-")),
            services={
                "registry": None,
                "shell_backend": "process",
                "shell_isolation": "none",
                "shell_landlock": "auto",
                "shell_approval_issuer": host_issuer(lambda request: True),
            },
        )
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=False):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertFalse(result.is_error, result.content)
        self.assertEqual(result.data["isolation_class"], "none")
        self.assertIn("class=none", result.content)

    def test_the_init_record_carries_the_class(self):
        from support import RuntimeTestCase

        class _Case(RuntimeTestCase):
            def runTest(self):  # pragma: no cover - only the helper is used
                pass

        case = _Case()
        case.setUp()
        try:
            runtime = case.runtime([])
            with patch(
                "tools.os_sandbox.probe_capabilities", return_value=WITH_BWRAP
            ), patch("tools.os_sandbox.landlock_supported", return_value=True):
                init = runtime._init_data(_RunState(session_id="p13"))
        finally:
            case.tearDown()
        self.assertEqual(init["sandbox"]["isolation_class"], "os")
        self.assertEqual(init["sandbox"]["backend"], "bwrap")

    def test_the_init_record_names_the_weak_class_on_a_boundary_less_host(self):
        from support import RuntimeTestCase

        class _Case(RuntimeTestCase):
            def runTest(self):  # pragma: no cover - only the helper is used
                pass

        case = _Case()
        case.setUp()
        try:
            runtime = case.runtime([])
            with patch(
                "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
            ), patch("tools.os_sandbox.landlock_supported", return_value=False):
                init = runtime._init_data(_RunState(session_id="p13"))
        finally:
            case.tearDown()
        self.assertEqual(init["sandbox"]["isolation_class"], "none")
        self.assertIn("host filesystem IS reachable", init["sandbox"]["detail"])

    def test_the_status_line_names_the_class(self):
        from tools.shell import sandbox_status_line

        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=False):
            line = sandbox_status_line("process")
        self.assertIn("class=none", line)

    def test_the_status_line_names_the_fs_class_where_landlock_holds(self):
        from tools.shell import sandbox_status_line

        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=NO_BWRAP
        ), patch("tools.os_sandbox.landlock_supported", return_value=True):
            line = sandbox_status_line("process")
        self.assertIn("class=fs", line)


class TheContractIsStatedWhereAHostReadsItTests(unittest.TestCase):
    """A rule nobody can find is a rule nobody applies."""

    def test_the_config_field_documents_the_acknowledgement(self):
        source = Path("loop.py").read_text(encoding="utf-8")
        self.assertIn("shell_isolation", source)
        self.assertIn("acknowledge", source.lower())

    def test_the_sandbox_module_documents_the_classes(self):
        source = Path("tools/os_sandbox.py").read_text(encoding="utf-8")
        self.assertIn("ISOLATION_CLASSES", source)
        self.assertIn("ISOLATION_LADDER", source)
        self.assertIn("host filesystem is reachable", source)

    def test_the_cli_exposes_the_flag(self):
        source = Path("cli.py").read_text(encoding="utf-8")
        self.assertIn("--sandbox-isolation", source)


if __name__ == "__main__":
    unittest.main()
