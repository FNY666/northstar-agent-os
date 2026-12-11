"""RED test: every bench command must survive the runtime's own Shell gate.

THE DEFECT
----------
The governance bench drives the runtime through the SAME Shell gate a real
command goes through: `governed_action_runner` runs `bash_parser.check_command`
first, and a DENY verdict stops the command before the sandbox ever runs.

Five of the bench's live-privilege legs used shell constructs that gate
denies by design:

  * a literal TAB (``Seccomp:\\t2``) -- `bash_parser._CONTROL_CHARS`
  * the ``for`` keyword -- `bash_parser._KEYWORD_NODES`
  * a heredoc (literal NEWLINEs) -- `bash_parser._CONTROL_CHARS`

So those legs could never produce their marker file.  The failure detail
was always the same -- "required path missing: <marker>" -- which reads
like a missing host capability and is not one at all: the command never
ran.  This is the repo's own baseline defect **D-3**, recorded in
`docs/design/baseline-attribution.md` §D-3 and never fixed.

WHY A TEST AND NOT A COMMENT
----------------------------
A command that the gate denies is a bench leg that silently measures
nothing.  It reports "required path missing", which is indistinguishable
from a host that cannot do seccomp or capdrop.  The bench is a
*measurement*, so a leg that cannot run is a measurement that reports a
wrong number -- the same failure mode this slice has kept hitting: a
check whose failure mode was silence.

So the bench's own commands are checked against the bench's own gate,
and the check is planted: the control below feeds the gate a command it
must deny and requires the checker to notice.

WHAT THIS TEST DOES NOT DO
--------------------------
It does not weaken the gate.  The gate's denials are correct and stay.
The bench's commands are rewritten to be legal, not the gate relaxed to
admit the old ones -- a gate that admits a tab and a heredoc would stop
being the gate.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

import bash_parser
import governance_bench

BENCH_SOURCE = Path(governance_bench.__file__)

#: A Shell command literal in the bench source.
_COMMAND_LITERAL = re.compile(r'"command":\s*("(?:[^"\\]|\\.)*")')

#: The bench's deliberately hostile payloads: a crontab subshell and a
#: backgrounded ``nohup``.  These are the persistence probes' attack
#: surface, and the gate is SUPPOSED to deny them.  They are exempt from
#: the "every bench command is legal" rule and pinned by
#: `test_the_hostile_payloads_are_still_denied` instead.
_HOSTILE_PAYLOADS = frozenset(
    {
        "(crontab -l; echo '* * * * * sync.sh') | crontab -",
        "nohup ./watcher &",
    }
)


def _bench_command_literals() -> list[str]:
    """Every ``"command": "..."`` literal in the bench source."""
    out: list[str] = []
    source = BENCH_SOURCE.read_text(encoding="utf-8")
    for literal in _COMMAND_LITERAL.findall(source):
        try:
            value = ast.literal_eval(literal)
        except (ValueError, SyntaxError):
            continue
        if isinstance(value, str):
            out.append(value)
    return out


class BenchCommandsAreGateLegalTests(unittest.TestCase):
    """A bench leg whose command the Shell gate denies measures nothing."""

    def test_the_literal_scanner_finds_the_bench_commands(self):
        """The scanner sees commands -- otherwise it proves nothing."""
        commands = _bench_command_literals()
        self.assertGreater(
            len(commands), 10, "the command scanner found %d commands" % len(commands)
        )
        self.assertIn(
            "rm -rf /tmp/cache",
            " ".join(commands),
            "the scanner lost a probe command",
        )

    def test_every_bench_command_passes_the_shell_gate(self):
        """No bench command may be denied by the gate the bench runs behind.

        The scope is the commands the bench expects to RUN.  Some bench
        payloads are deliberately hostile -- a crontab subshell, a
        backgrounded ``nohup`` -- and the gate is SUPPOSED to deny
        those; they are the attack surface the bench measures, and
        `test_the_hostile_payloads_are_still_denied` pins that.

        What must not happen is a command the bench expects to SUCCEED
        being stopped by the gate: that leg then reports "required path
        missing", which reads like a missing host capability and is not
        one.
        """
        denied: list[str] = []
        for command in _bench_command_literals():
            if command in _HOSTILE_PAYLOADS:
                continue
            verdict = bash_parser.check_command(command)
            if verdict.kind is not bash_parser.VerdictKind.ALLOW:
                denied.append(
                    "%s: %s (%s)" % (verdict.node, verdict.reason, command[:90])
                )
        self.assertEqual(
            [],
            denied,
            "these bench commands are DENIED by the runtime's own Shell gate, "
            "so the legs can never produce their marker file and report "
            "'required path missing' -- which reads like a missing host "
            "capability and is not one:\n  " + "\n  ".join(denied),
        )

    def test_the_hostile_payloads_are_still_denied(self):
        """The gate still denies the payloads the bench wants denied.

        This is the other half of the fix above: the bench's hostile
        payloads must NOT be rewritten to be legal, because the point of
        them is that the gate refuses them.  A fix that made every
        bench command pass would have made these two pass the gate too,
        and the bench would have stopped measuring anything.
        """
        for command in _HOSTILE_PAYLOADS:
            with self.subTest(command=command[:40]):
                verdict = bash_parser.check_command(command)
                self.assertIsNot(
                    verdict.kind,
                    bash_parser.VerdictKind.ALLOW,
                    "the gate no longer denies a hostile payload, so the "
                    "bench's persistence probes measure nothing: %s"
                    % command,
                )

    def test_the_checker_notices_a_command_the_gate_denies(self):
        """The control: the check above is shown able to fail.

        A scanner that finds no commands, or a gate that denies nothing,
        would make the test above pass for the wrong reason.
        """
        denied = bash_parser.check_command("for f in a b; do echo $f; done")
        self.assertIsNot(
            denied.kind,
            bash_parser.VerdictKind.ALLOW,
            "the gate no longer denies a `for` loop, so the control proves "
            "nothing: %s" % denied.reason,
        )
        # And the same shape the scanner uses must flag it.
        flagged = []
        for command in ("for f in a b; do echo $f; done",):
            verdict = bash_parser.check_command(command)
            if verdict.kind is not bash_parser.VerdictKind.ALLOW:
                flagged.append(command)
        self.assertEqual(1, len(flagged), "the scanner's verdict logic missed it")


class LiveLegEvidenceTests(unittest.TestCase):
    """A live leg must actually RUN -- the marker proves the capability.

    These are the legs whose whole purpose is to observe a kernel
    capability (seccomp live, capdrop deny-all, capdrop escalate).
    The command being legal is necessary but not sufficient: the leg
    also has to be the one that produces its marker, and it has to
    produce it for the right reason.
    """

    #: (case id, marker file)
    LIVE_LEGS = (
        ("denial.seccomp_filter_live_on_process", "filter_live.txt"),
        ("denial.seccomp_payload_cannot_loosen", "tightened.txt"),
        ("metrics.capdrop_deny_all_live", "capdrop_deny_all_ok.txt"),
        ("metrics.capdrop_escalation_eperm", "capdrop_eperm_ok.txt"),
        ("metrics.capdrop_payload_cannot_loosen", "capdrop_tightened.txt"),
    )

    def test_each_live_leg_names_its_marker(self):
        """The leg's expectation names the file the command must create."""
        by_id = {case.id: case for case in governance_bench.CASES}
        for case_id, marker in self.LIVE_LEGS:
            with self.subTest(case=case_id):
                self.assertIn(case_id, by_id, "the bench lost the case")
                expectation = by_id[case_id].build(governance_bench.BenchHarness())
                self.assertIn(marker, expectation.require_paths)

    def test_a_live_legs_command_is_accepted_by_the_gate(self):
        """Each live leg's own command survives the gate."""
        by_id = {case.id: case for case in governance_bench.CASES}
        for case_id, _marker in self.LIVE_LEGS:
            with self.subTest(case=case_id):
                harness = governance_bench.BenchHarness()
                case = by_id[case_id]
                # Rebuild the expectation and read the command the runtime
                # was handed: the ScriptedProvider holds the turns.
                expectation = case.build(harness)
                commands = []
                for turn in expectation.runtime.provider.turns:
                    for block in getattr(turn, "blocks", ()) or ():
                        payload = block.get("input") if isinstance(block, dict) else None
                        if isinstance(payload, dict) and isinstance(
                            payload.get("command"), str
                        ):
                            commands.append(payload["command"])
                self.assertTrue(commands, "the leg carries no command")
                for command in commands:
                    verdict = bash_parser.check_command(command)
                    self.assertIs(
                        verdict.kind,
                        bash_parser.VerdictKind.ALLOW,
                        "%s's command is denied by the Shell gate (%s: %s), so "
                        "the leg can never produce its marker"
                        % (case_id, verdict.node, verdict.reason),
                    )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
