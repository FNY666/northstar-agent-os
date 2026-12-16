"""Tests for the shell path going through the guarded spawn.

THE DEFECT THIS CLOSES
-----------------------
The previous slice built the gate (``sandbox_enforcement_audit.py``) and the
guarded spawn (``sandbox_guard.py``), and left the runtime's own shell path
calling ``run_sandboxed`` directly.  The gate was therefore **opt-in at the
call site**: correct, tested, and never used by the tool the runtime
actually ships.

That is the shape of a gate that measures nothing.  A caller can always
bypass an opt-in gate, and the runtime's own path was bypassing it.

THE APPROVAL-ISSUER DECISION
-----------------------------
The audit refuses a spawn when no approval is bound to the request digest.
So the shell path needs an approval, and the question is *who issues it*.

Three candidates:

1. **The permission gate.**  It already decided this call, per call, and
   already binds its decision to ``(call_id, arguments_digest)``.  But its
   decision is about *whether the tool may run*, not about *whether this
   host can confine it* -- and the permission decision happens BEFORE the
   sandbox is asked what it can deliver.  A permission decision cannot
   witness a containment fact.
2. **The model.**  Never.  The model is the party the gate exists to
   constrain.
3. **The host.**  A host-supplied issuer, registered like every other host
   service, that is asked *at spawn time* whether this exact request may be
   confined, and that returns an approval bound to the request digest.

The third is what this slice implements.  The issuer is a **host** surface,
it is consulted at the moment of the spawn (so it sees the request that is
about to run, not the request that was authorized), and its approval is
bound to that request's digest -- so a payload rewritten between the
issuer's answer and the spawn is refused.

**The default is DENY.**  A host that has not configured an issuer gets no
approval, and the audit refuses the spawn.  That is the whole point: the
old path let a command run without anyone having established that the
containment was real.

BUT: refusing every shell call by default would make the runtime unusable
and would break the "benign sandboxed shell still works" acceptance
criterion.  So the default is a **two-part decision**, both parts explicit
and both visible in the refusal:

* ``shell_approval_issuer`` -- the host's callable.  Absent means no
  approval, and the audit refuses.
* ``shell_audit_mode`` -- ``"guarded"`` (the default) or ``"off"``.

``"off"`` is the **operator's explicit opt-out**: it says "I have read the
audit, I am not running it".  It is a named, recorded, deliberate choice --
not a silent fallback.  The refusal for the absent-issuer case names the
opt-out so an operator reading the transcript knows exactly what to do.

Both are host services, so a host that configures neither gets the strict
behaviour, and a host that configures ``shell_audit_mode="off"`` gets the
old behaviour *knowingly*.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools import ToolContext, ToolSandbox  # noqa: E402

#: A host that cannot deliver bubblewrap, so the process backend is the
#: one that would run -- and Landlock is the layer that must engage.
def _no_bwrap_capabilities():
    from tools.os_sandbox import SandboxCapabilities

    return SandboxCapabilities(
        bwrap_path=None,
        bwrap_usable=False,
        bwrap_detail="fixture: no bwrap",
    )


def _context(**services) -> ToolContext:
    base = {
        "registry": None,
        "shell_backend": "process",
        "shell_isolation": "fs",
        "shell_landlock": "auto",
        "shell_seccomp": "auto",
        "shell_capdrop": "off",
    }
    base.update(services)
    root = Path(tempfile.mkdtemp(prefix="s33-shell-"))
    return ToolContext(sandbox=ToolSandbox(root), services=base)


class ShellApprovalIssuerTests(unittest.TestCase):
    """The issuer is asked, and its answer is bound to the request."""

    def test_the_shell_path_calls_the_issuer(self) -> None:
        from tools.shell import shell_handler

        seen: list[object] = []

        def issuer(request: object, **kwargs: object) -> object:
            seen.append(request)
            return _approval_for(request)

        ctx = _context(shell_approval_issuer=issuer)
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            shell_handler({"argv": ["true"]}, ctx)
        self.assertEqual(len(seen), 1, "the issuer must be consulted once per call")

    def test_the_issuer_is_not_consulted_when_the_audit_is_off(self) -> None:
        from tools.shell import shell_handler

        seen: list[object] = []

        def issuer(request: object, **kwargs: object) -> object:
            seen.append(request)
            return _approval_for(request)

        ctx = _context(shell_approval_issuer=issuer, shell_audit_mode="off")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            shell_handler({"argv": ["true"]}, ctx)
        self.assertEqual(seen, [], "an opted-out audit must not consult the issuer")

    def test_an_issuer_that_raises_refuses_the_spawn(self) -> None:
        from tools.shell import shell_handler

        def issuer(request: object, **kwargs: object) -> object:
            raise RuntimeError("the host's issuer is broken")

        ctx = _context(shell_approval_issuer=issuer)
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.is_error)
        self.assertIn("issuer", result.content.lower())


class ShellAuditRefusalTests(unittest.TestCase):
    """No approval, or a refused audit, means the command does not spawn."""

    def test_no_issuer_refuses_by_name(self) -> None:
        from tools.shell import shell_handler

        ctx = _context()
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.is_error)
        self.assertIn("approval", result.content.lower())

    def test_the_refusal_names_the_opt_out(self) -> None:
        """An operator reading the refusal must learn what to do."""
        from tools.shell import shell_handler

        ctx = _context()
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertIn("shell_audit_mode", result.content)

    def test_a_refused_audit_does_not_spawn(self) -> None:
        """The command must not run.  The marker file proves it."""
        from tools.shell import shell_handler

        root = Path(tempfile.mkdtemp(prefix="s33-nospawn-"))
        marker = root / "ran"
        ctx = ToolContext(
            sandbox=ToolSandbox(root),
            services={
                "registry": None,
                "shell_backend": "process",
                "shell_isolation": "fs",
                "shell_landlock": "auto",
                "shell_seccomp": "auto",
                "shell_capdrop": "off",
            },
        )
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["/bin/sh", "-c", f"touch {marker}"]}, ctx)
        self.assertTrue(result.is_error)
        self.assertFalse(marker.exists(), "a refused audit must not spawn the command")

    def test_an_approval_for_a_different_request_refuses(self) -> None:
        """The approval must bind THIS request."""
        from tools.shell import shell_handler

        def issuer(request: object, **kwargs: object) -> object:
            from sandbox_enforcement_audit import approval_for

            return approval_for({"cmd": "something-else"}, approver="host", seq=1)

        ctx = _context(shell_approval_issuer=issuer)
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.is_error)
        self.assertIn("approval", result.content.lower())

    def test_the_refusal_carries_the_denial_code(self) -> None:
        """A machine must be able to classify the refusal."""
        from tools.shell import shell_handler

        ctx = _context()
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.data.get("enforcement_status"))
        self.assertEqual(result.data.get("enforcement_status"), "refused")


class ShellAuditOptOutTests(unittest.TestCase):
    """The opt-out is explicit, named, and recorded."""

    def test_the_opt_out_lets_a_benign_command_run(self) -> None:
        from tools.shell import shell_handler

        ctx = _context(shell_audit_mode="off")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertFalse(result.is_error, result.content)

    def test_the_opt_out_is_recorded_in_the_result(self) -> None:
        """An opted-out run says so in its own data."""
        from tools.shell import shell_handler

        ctx = _context(shell_audit_mode="off")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertEqual(result.data.get("enforcement_status"), "not_audited")

    def test_an_unknown_audit_mode_is_refused(self) -> None:
        """A typo in the mode must not silently mean 'off'."""
        from tools.shell import shell_handler

        ctx = _context(shell_audit_mode="offf")
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertTrue(result.is_error)


class BenignShellStillWorksTests(unittest.TestCase):
    """The acceptance criterion: a benign sandboxed shell still works."""

    def test_a_benign_command_runs_under_the_guarded_path(self) -> None:
        from tools.shell import shell_handler

        root = Path(tempfile.mkdtemp(prefix="s33-benign-"))
        marker = root / "ran"
        ctx = ToolContext(
            sandbox=ToolSandbox(root),
            services={
                "registry": None,
                "shell_backend": "process",
                "shell_isolation": "none",
                "shell_landlock": "auto",
                "shell_seccomp": "auto",
                "shell_capdrop": "off",
                "shell_approval_issuer": _issuer_for,
            },
        )
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler(
                {"argv": ["/bin/sh", "-c", f"touch {marker}"]}, ctx
            )
        self.assertFalse(result.is_error, result.content)
        self.assertTrue(marker.exists(), "the benign command must actually run")
        self.assertEqual(result.data.get("enforcement_status"), "enforced")

    def test_the_guarded_path_reports_the_isolation_class(self) -> None:
        from tools.shell import shell_handler

        ctx = _context(
            shell_isolation="none",
            shell_approval_issuer=_issuer_for,
        )
        with patch(
            "tools.os_sandbox.probe_capabilities", return_value=_no_bwrap_capabilities()
        ):
            result = shell_handler({"argv": ["true"]}, ctx)
        self.assertFalse(result.is_error, result.content)
        self.assertIn("isolation_class", result.data)


def _approval_for(request: object) -> object:
    from sandbox_enforcement_audit import approval_for

    return approval_for(request, approver="host", seq=1)


def _issuer_for(request: object, **kwargs: object) -> object:
    return _approval_for(request)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
