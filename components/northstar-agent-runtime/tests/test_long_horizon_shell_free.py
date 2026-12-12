"""The long-horizon harness must not run a declared command through a shell.

WHY THIS FILE EXISTS
--------------------
The module's own execution contract says a declared command is an **argv
line, not a shell script**: it is split with ``shlex.split`` and executed
without a shell.  That contract is load-bearing, because it is what makes
a metacharacter in a host-declared command *inert argument text* instead
of syntax.

A prose contract does not hold itself.  These tests are the teeth:

* ``test_the_module_contains_no_shell_true_execution`` reads the module's
  **source** and refuses any ``shell=True``.  It reads the source rather
  than the namespace on purpose: ``subprocess.run``'s ``shell`` parameter
  defaults to ``False``, so a call that *omitted* the argument would still
  be shell-free at runtime, but a call that passes ``shell=True`` is
  caught only if the text is looked at.  The source is the thing that is
  reviewed.

* ``test_a_metacharacter_in_a_command_does_not_execute_the_injected_command``
  is the behavioural half.  It declares a command carrying a payload and
  asserts the payload's **effect** is absent.  The guard above would still
  pass if the module stopped using ``subprocess`` at all and started
  writing the file some other way; this one cannot.

Both are written to FAIL against the old behaviour -- the first because
the old module had two ``shell=True`` sites, the second because under
``/bin/sh -c`` the payload *did* run.  See the module's git history for
the revert check.

HOUSE STYLE
-----------
The guard reads source with ``ast`` rather than with a regex: the point is
to find a *keyword argument* named ``shell`` whose value is ``True``, and
an AST cannot be fooled by a mention of the words in a comment, a docstring
or an unrelated variable.
"""

from __future__ import annotations

import ast
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import long_horizon as lh  # noqa: E402
from long_horizon import AuditCheck, AuditorBackend, ExecutorBackend, ManagerBackend  # noqa: E402

MODULE = ROOT / "long_horizon.py"


def _shell_true_calls(tree: ast.AST) -> list[int]:
    """The line numbers of every call that passes ``shell=True``.

    A ``shell=True`` is a *keyword argument* on a call.  The walk is over
    the whole tree, so it finds the argument wherever it is passed -- to
    ``subprocess.run``, to ``subprocess.Popen``, to a helper that forwards
    one -- and not only in the two functions the fix touched.
    """
    offenders: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "shell":
                continue
            value = keyword.value
            if isinstance(value, ast.Constant) and value.value is True:
                offenders.append(node.lineno)
    return offenders


class NoShellExecutionTests(unittest.TestCase):
    """The guard: the module does not ask for a shell, anywhere."""

    def test_the_module_contains_no_shell_true_execution(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(MODULE))
        offenders = _shell_true_calls(tree)
        self.assertEqual(
            offenders,
            [],
            "long_horizon.py runs a command through a shell at line(s) %s; a "
            "declared command is an argv line and must be executed without "
            "one" % ", ".join(str(line) for line in offenders),
        )

    def test_the_contract_is_stated_where_a_caller_reads_it(self) -> None:
        """The contract must be *visible*, not only true.

        A caller writing a plan reads ``StepPlan``'s docstring and
        ``AuditCheck``'s docstring; the module's own docstring is what a
        reader of the file sees.  If the contract is not stated there, the
        next person to add a command will assume a shell.
        """
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("Command contract", source)
        self.assertIn("argv line", source)
        for name in ("StepPlan", "AuditCheck"):
            doc = getattr(lh, name).__doc__ or ""
            self.assertIn(
                "argv line",
                doc,
                "%s's docstring does not state the argv-line command contract" % name,
            )


class MetacharacterInertnessTests(unittest.TestCase):
    """The behaviour: a metacharacter in a command is argument text.

    These are the tests that would have caught the old behaviour.  Under
    ``shell=True`` the payload below **ran**: the file was created, and the
    step reported success.  Under the argv contract the payload is three
    literal arguments to a program named ``true;``, and nothing is
    created.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _state(self):
        return ManagerBackend().rebuild(
            objective="do it", verified_progress=(), failures=(), round_index=0
        )

    def test_a_metacharacter_in_a_command_does_not_execute_the_injected_command(self) -> None:
        """``; touch <file>`` must not create the file.

        Under the old ``shell=True`` this file WAS created, and the step
        still reported success -- the payload ran *and* the step looked
        like it worked.  The assertion is about the file's existence, not
        about the step's verdict: a step that failed loudly would still
        have executed the injected command.
        """
        target = self.workspace / "pwned.txt"
        executor = ExecutorBackend(workspace=self.workspace)
        outcome = executor.run_step(
            state=self._state(),
            plan=lambda _state: ["true; touch %s" % target],
            step_id="s0",
        )
        self.assertFalse(
            target.exists(),
            "the injected command ran: %s was created" % target,
        )
        # The metacharacter became part of the *program name*: the argv
        # was ("true;", "touch", "<path>"), and no program named "true;"
        # exists.  So the step failed -- loudly, and without touching
        # anything.  That is the fail-closed half of the same contract:
        # the payload did not run, and it did not run *silently* either.
        self.assertEqual(outcome.kind, lh.STEP_FAILED)
        self.assertIn("could not be run", outcome.reason)

    def test_every_shell_metacharacter_in_a_command_is_inert(self) -> None:
        """The whole metacharacter class, not one payload.

        One payload proves one payload.  The class of injections is what
        the contract claims to close, so every operator is checked: the
        separator forms, the conditional forms, the pipe, the background
        form, the two substitution forms, the redirection form, and the
        two *whitespace* separators a shell also honours -- a newline and
        a tab.

        Each payload below is one that a shell WOULD have executed as a
        second command.  A payload that names a real program in the first
        position -- ``touch <file>`` on its own -- is not an injection
        and is deliberately not in this list: running it would be the
        declared command running, which is the point.
        """
        payloads = (
            "true; touch {t}",
            "true && touch {t}",
            "true || touch {t}",
            "true | touch {t}",
            "true & touch {t}",
            "true $(touch {t})",
            "true `touch {t}`",
            "true > {t}",
            "true\ntouch {t}",
            "true\r\ntouch {t}",
            "true\ttouch {t}",
        )
        for template in payloads:
            with self.subTest(payload=template):
                target = self.workspace / ("pwned-%d.txt" % abs(hash(template)))
                command = template.format(t=target)
                executor = ExecutorBackend(workspace=self.workspace)
                executor.run_step(
                    state=self._state(),
                    plan=lambda _state, c=command: [c],
                    step_id="s0",
                )
                self.assertFalse(
                    target.exists(),
                    "the injected command ran: %s was created by %r" % (target, command),
                )

    def test_a_metacharacter_in_an_audit_check_does_not_execute_the_injected_command(self) -> None:
        """The second site: the auditor's check is a host-declared command too.

        The executor's half is the obvious one.  The auditor's check is
        reached by a *different* caller -- the host's ``checks`` argument
        -- and it is the half that decides whether a round becomes
        trusted state, so it gets its own test.
        """
        target = self.workspace / "pwned-check.txt"
        auditor = AuditorBackend(workspace=self.workspace)
        verdict = auditor.audit(
            state=self._state(),
            declared_artifacts=(),
            checks=(
                AuditCheck(
                    check_id="c1",
                    description="a check that carries a payload",
                    command="true; touch %s" % target,
                ),
            ),
        )
        self.assertFalse(
            target.exists(),
            "the injected command ran: %s was created" % target,
        )
        # The check itself did not pass: the argv was ("true;", "touch",
        # "<path>"), and no program named "true;" exists.  A check that
        # could not run is a check that did NOT pass -- that is the
        # fail-closed half of the same contract.
        self.assertFalse(verdict.passed)

    def test_a_command_with_a_shell_metacharacter_is_reported_not_silently_repaired(self) -> None:
        """The refusal is visible in the evidence.

        A command that cannot be split is refused, and the refusal is
        reported as a failed step -- not repaired into something that
        runs.  A repaired command is a command nobody declared.
        """
        executor = ExecutorBackend(workspace=self.workspace)
        outcome = executor.run_step(
            state=self._state(),
            plan=lambda _state: ["printf 'unterminated"],
            step_id="s0",
        )
        self.assertEqual(outcome.kind, lh.STEP_FAILED)
        self.assertIn("unrunnable", outcome.reason)


class ArgvContractTests(unittest.TestCase):
    """The positive half: legitimate commands still behave the same way.

    A fix that broke every command would pass the injection tests.  These
    are the tests that say the *legitimate* path is intact: a command
    with arguments still runs, a failing command still fails the step
    with its exit code, and a check that reads a real file still passes.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _state(self):
        return ManagerBackend().rebuild(
            objective="do it", verified_progress=(), failures=(), round_index=0
        )

    def test_a_command_with_arguments_still_runs(self) -> None:
        executor = ExecutorBackend(workspace=self.workspace)
        outcome = executor.run_step(
            state=self._state(),
            plan=lambda _state: ["printf hello"],
            step_id="s0",
        )
        self.assertEqual(outcome.kind, lh.STEP_PENDING_AUDIT)
        self.assertIn("hello", outcome.summary)

    def test_a_failing_command_still_fails_the_step_with_its_exit_code(self) -> None:
        executor = ExecutorBackend(workspace=self.workspace)
        outcome = executor.run_step(
            state=self._state(),
            plan=lambda _state: ["sh -c 'exit 3'"],
            step_id="s0",
        )
        self.assertEqual(outcome.kind, lh.STEP_FAILED)
        self.assertIn("exited 3", outcome.reason)

    def test_a_check_that_reads_a_real_file_still_passes(self) -> None:
        (self.workspace / "artifact.txt").write_text("fixed\n", encoding="utf-8")
        auditor = AuditorBackend(workspace=self.workspace)
        verdict = auditor.audit(
            state=self._state(),
            declared_artifacts=("artifact.txt",),
            checks=(
                AuditCheck(
                    check_id="c1",
                    description="artifact.txt contains the word fixed",
                    command="grep -q fixed artifact.txt",
                ),
            ),
        )
        self.assertTrue(verdict.passed, verdict.summary)

    def test_a_check_that_reads_a_real_file_still_fails_when_the_file_is_wrong(self) -> None:
        (self.workspace / "artifact.txt").write_text("broken\n", encoding="utf-8")
        auditor = AuditorBackend(workspace=self.workspace)
        verdict = auditor.audit(
            state=self._state(),
            declared_artifacts=("artifact.txt",),
            checks=(
                AuditCheck(
                    check_id="c1",
                    description="artifact.txt contains the word fixed",
                    command="grep -q fixed artifact.txt",
                ),
            ),
        )
        self.assertFalse(verdict.passed)


if __name__ == "__main__":
    unittest.main()
