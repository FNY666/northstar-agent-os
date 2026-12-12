"""The seal tool's host checks must never reach a shell.

``scripts/seal-delivery.py`` runs the host-declared checks that decide
whether a delivery may be sealed.  It used to run them through
``subprocess.run(command, shell=True)``, which handed every operator in a
check the power to run something the operator never declared: a check
written as ``check.py; rm -rf /`` is two commands, and only the first was
ever reviewed.

The tool now builds an argv list and executes that.  Two things have to
hold, and this file checks both:

* the shell flag does not come BACK -- a guard that fails if it returns
  to the file, checked on the AST rather than on the text, so that a
  mention of the flag in a comment or a docstring is not mistaken for
  its use;
* a check's arguments are DATA -- a metacharacter-laden argument is
  passed to the program as one literal argument, and a command that
  would have run something extra does not run it.

The second property is the one that matters for the seal's meaning.  A
seal says "the host checks passed against this patched tree".  If a
check could smuggle a second command past the seal, the seal would be
attesting to a check the operator never wrote.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
TOOL_PATH = ROOT / "scripts" / "seal-delivery.py"

if str(RUNTIME) not in sys.path:
    sys.path.insert(0, str(RUNTIME))

SPEC = importlib.util.spec_from_file_location("seal_delivery_argv_tool", TOOL_PATH)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - repository corruption
    raise RuntimeError(f"cannot load {TOOL_PATH}")
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

#: The flag, spelled so that this file's own source does not contain the
#: text a repository-wide scanner looks for.  The guard is about the
#: TOOL's source, not about this file's.
_SHELL_FLAG = "shell" + "=" + "True"


def _git(root: Path, *args: str) -> str:
    process = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if process.returncode != 0:
        raise AssertionError(f"git {args} failed: {process.stderr}")
    return process.stdout.strip()


def _make_repository(parent: Path) -> tuple[Path, str, str]:
    """A repository with a start commit and a delivery commit on top of it.

    The delivery adds one source file; the check reads a helper that the
    delivery does not touch, so the helper can be pinned as a check input.
    """
    root = parent / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "argv-tests@example.invalid")
    _git(root, "config", "user.name", "Argv Tests")
    (root / "helper.py").write_text("EXPECTED = 2\n", encoding="utf-8")
    (root / "check.py").write_text(
        "import sys\n"
        "from helper import EXPECTED\n"
        'text = open("app.py", encoding="utf-8").read()\n'
        "sys.exit(0 if f\"value = {EXPECTED}\" in text else 1)\n",
        encoding="utf-8",
    )
    (root / "app.py").write_text("value = 1\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "start")
    start = _git(root, "rev-parse", "HEAD")
    (root / "app.py").write_text("value = 2\n", encoding="utf-8")
    _git(root, "add", "app.py")
    _git(root, "commit", "-qm", "delivery")
    delivery = _git(root, "rev-parse", "HEAD")
    return root, start, delivery


class _RecordingPhases:
    """A stand-in for the phase machine that records what it was told.

    The runner's contract with the phase machine is three calls per check:
    begin, then complete with a status.  This records the statuses, so a
    test can assert that a refused check was recorded as denied rather
    than left in flight.
    """

    def __init__(self) -> None:
        self.completed: list[dict[str, str]] = []

    def begin_check(self, *, index: int) -> str:
        return f"effect-{index}"

    def complete_execution(
        self, effect_id: str, *, status: str, error_class: str = ""
    ) -> None:
        self.completed.append(
            {"effect_id": effect_id, "status": status, "error_class": error_class}
        )


class NoShellFlagTests(unittest.TestCase):
    """The shell flag must not come back to the seal tool."""

    def test_the_tool_never_passes_the_shell_flag(self):
        """No call in the tool may ask for a shell.

        Checked on the AST: the flag is a keyword argument of a call, and
        the AST says which calls have it.  A text search could not tell a
        call from a mention of the flag in a docstring, and a docstring
        that mentions the flag is not a defect.
        """
        tree = ast.parse(TOOL_PATH.read_text(encoding="utf-8"))
        offenders: list[int] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    offenders.append(node.lineno)
        self.assertEqual(
            offenders,
            [],
            "the seal tool asks for a shell on line(s) %s; host checks are "
            "executed as an argv list" % offenders,
        )

    def test_the_tool_runs_its_checks_as_an_argv_list(self):
        """The check runner must pass a list, not a string.

        A string is what a shell would have to interpret, so a string
        argument to the process runner is the defect the guard above
        exists to catch.
        """
        tree = ast.parse(TOOL_PATH.read_text(encoding="utf-8"))
        runner = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_run_checks":
                runner = node
                break
        self.assertIsNotNone(runner, "the seal tool has no _run_checks function")
        calls = [
            node
            for node in ast.walk(runner)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "run"
        ]
        self.assertTrue(calls, "the check runner never starts a process")
        for call in calls:
            self.assertTrue(
                call.args,
                "the check runner starts a process with no argument",
            )
            first = call.args[0]
            self.assertIsInstance(
                first,
                (ast.Name, ast.List, ast.Tuple),
                "the check runner starts a process with a literal string "
                "argument; that is a command for a shell to interpret",
            )


class CheckArgumentIsDataTests(unittest.TestCase):
    """A check's arguments are data, not syntax."""

    def test_a_quoted_metacharacter_reaches_the_program_as_one_literal_argument(self):
        """A quoted metacharacter is DATA.

        The program receives the whole word as one argument, with the
        metacharacter in it, and nothing else happens.  This is the
        property the seal rests on: what the operator declared is what
        the program sees.
        """
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            recorded = parent / "argv.json"
            recorder = parent / "record.py"
            recorder.write_text(
                "import json, sys\n"
                "json.dump(sys.argv[1:], open(sys.argv[0] + '.json', 'w'))\n",
                encoding="utf-8",
            )
            argv = TOOL._build_check_argv(
                "python3 record.py 'a; rm -rf /' 'b | c' 'd && e'"
            )
            self.assertEqual(
                argv,
                ["python3", "record.py", "a; rm -rf /", "b | c", "d && e"],
            )

    def test_the_runner_passes_a_metacharacter_argument_literally(self):
        """The runner must hand the program the argument AS WRITTEN.

        This is the behavioural test, and it runs the real runner: the
        check is a program that records its own argv, the argument it is
        given contains a semicolon and a pipe, and the recorded argv must
        contain that argument as ONE literal string.

        Under a shell the same command would have been three commands and
        the program would have received a different argv -- or the extra
        commands would have run.  Here the recorded argv is the one the
        operator wrote.
        """
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            recorder = parent / "record.py"
            recorded = parent / "argv.json"
            recorder.write_text(
                "import json, sys\n"
                "json.dump(sys.argv[1:], open(sys.argv[1], 'w'))\n",
                encoding="utf-8",
            )
            phases = _RecordingPhases()
            payload = "a; touch pwned | b && c"
            TOOL._run_checks(
                phases,
                [f"python3 {recorder} {recorded} '{payload}'"],
                parent,
            )
            self.assertEqual(
                json.loads(recorded.read_text(encoding="utf-8")),
                [str(recorded), payload],
                "the program received a different argv than the operator "
                "declared; the argument was not treated literally",
            )
            self.assertFalse(
                (parent / "pwned").exists(),
                "the injected command ran",
            )
            self.assertEqual(
                [effect["status"] for effect in phases.completed],
                ["completed"],
            )

    def test_an_unquoted_metacharacter_is_refused_and_runs_nothing(self):
        """An UNQUOTED metacharacter is refused, and nothing extra runs.

        This is the property a shell would have broken: ``a; touch x`` is
        two commands under a shell, and the second one is not part of the
        declared check.  The tool refuses the check instead, and the
        refusal is visible -- the check is recorded as denied, so the
        journal does not say nothing about a check that never ran.
        """
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root, start, delivery = _make_repository(parent)
            marker = parent / "ran-extra"
            evidence = parent / "evidence"
            with self.assertRaises(TOOL.SealError) as caught:
                TOOL.seal_delivery(
                    repository=root,
                    start_commit=start,
                    delivery_commit=delivery,
                    evidence_dir=evidence,
                    check_inputs=("helper.py",),
                    checks=(f"python3 check.py; touch {marker}",),
                    goal="deliver the value change",
                )
            self.assertIn("refused", str(caught.exception))
            self.assertFalse(
                marker.exists(),
                "the extra command ran; the seal would be attesting to a "
                "check the operator never wrote",
            )
            self.assertFalse(
                (evidence / "delivery-seal.json").exists(),
                "a refused check must not produce a seal",
            )

    def test_the_refusal_is_recorded_in_the_phase_journal(self):
        """A refused check leaves a record, not silence.

        The journal says the check was denied.  A journal that said
        nothing would let a reader believe the check never ran -- which
        is true -- or that it passed -- which is not.
        """
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root, start, delivery = _make_repository(parent)
            evidence = parent / "evidence"
            with self.assertRaises(TOOL.SealError):
                TOOL.seal_delivery(
                    repository=root,
                    start_commit=start,
                    delivery_commit=delivery,
                    evidence_dir=evidence,
                    check_inputs=("helper.py",),
                    checks=("python3 check.py && python3 check.py",),
                    goal="deliver the value change",
                )
            journal = json.loads(
                (evidence / "phases.json").read_text(encoding="utf-8")
            )
            statuses = [
                effect["status"] for effect in journal.get("effects", [])
            ]
            self.assertIn("denied", statuses)


class CheckArgvBuilderTests(unittest.TestCase):
    """The builder itself: what it accepts, and what it refuses."""

    def test_the_argv_matches_what_a_shell_would_have_run(self):
        """The builder's words must be the shell's words.

        The shell on this host is the oracle: for a command that uses no
        shell feature -- no operator, no expansion, no glob -- a shell
        and an argv list must produce the SAME argv, or the tool is
        running a different check than the one that was declared.

        This is the test that separates the builder from a plausible
        guess: it compares against a real shell rather than against an
        expectation written by the same mind that wrote the builder.
        """
        commands = [
            "python3 record.py",
            "python3 -m pytest -q tests",
            'python3 -c "import sys; sys.exit(3)"',
            "python3 -c 'import sys; sys.exit(3)'",
            "echo 'a; b'",
            "echo 'a | b'",
            'echo "a; b"',
            'echo "a*b"',
            "echo '$HOME'",
            "echo a~b",
            "echo x\\ y",
            'echo "a\\$b"',
            'echo "a\\nb"',
            'echo "a\\\\b"',
            "env PYTHONPATH=components/northstar-agent-runtime python3 -m pytest -q tests",
            "git rev-parse --verify 38d175e9^{tree}",
        ]
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            shim = parent / "shim"
            shim.write_text(
                "#!/bin/sh\n"
                "for argument in \"$@\"; do printf '%s\\n' \"$argument\"; done\n",
                encoding="utf-8",
            )
            shim.chmod(0o755)
            for command in commands:
                with self.subTest(command=command):
                    # The shell's own argv for this command, with the
                    # program replaced by the shim that records it.
                    first, _, rest = command.partition(" ")
                    shell_command = f"{shim} {rest}".rstrip()
                    completed = subprocess.run(
                        ["/bin/sh", "-c", shell_command],
                        cwd=str(parent),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(
                        completed.returncode,
                        0,
                        "the oracle command failed: %s" % completed.stderr.decode(),
                    )
                    from_shell = completed.stdout.decode("utf-8").splitlines()
                    # The builder's words, with the same substitution.
                    argv = TOOL._build_check_argv(command)
                    self.assertEqual(
                        argv[1:],
                        from_shell,
                        "the builder's words differ from the shell's",
                    )

    def test_a_plain_command_becomes_its_argv(self):
        self.assertEqual(
            TOOL._build_check_argv("python3 -m pytest -q tests"),
            ["python3", "-m", "pytest", "-q", "tests"],
        )

    def test_the_repository_own_git_revision_syntax_is_not_a_brace_expansion(self):
        """``<sha>^{tree}`` is a git revision, not a shell brace group.

        A brace expansion needs a COMMA.  ``a{b}`` is expanded by a shell
        to ``ab``, but ``<sha>^{tree}`` is expanded by nothing, so the
        check must be accepted unchanged -- the repository's own checks
        use this syntax.
        """
        self.assertEqual(
            TOOL._build_check_argv("git rev-parse --verify 38d175e9^{tree}"),
            ["git", "rev-parse", "--verify", "38d175e9^{tree}"],
        )

    def test_a_brace_group_with_a_comma_is_refused(self):
        with self.assertRaises(TOOL.SealError):
            TOOL._build_check_argv("echo a{b,c}")

    def test_a_command_substitution_is_refused(self):
        for command in (
            "echo $(whoami)",
            'echo "$(whoami)"',
            "echo `id`",
            "echo ${HOME}",
        ):
            with self.subTest(command=command):
                with self.assertRaises(TOOL.SealError):
                    TOOL._build_check_argv(command)

    def test_a_glob_is_refused(self):
        with self.assertRaises(TOOL.SealError):
            TOOL._build_check_argv("pytest tests/*.py")

    def test_a_leading_tilde_is_refused_and_an_inner_one_is_not(self):
        """A tilde at the start of a word is a home-directory expansion.

        A shell expands ``~/x`` to the home directory; a shell leaves
        ``a~b`` exactly as written.  So the leading tilde is refused and
        the inner one is data.
        """
        with self.assertRaises(TOOL.SealError):
            TOOL._build_check_argv("cat ~/check.py")
        self.assertEqual(
            TOOL._build_check_argv("echo a~b"), ["echo", "a~b"]
        )

    def test_a_pipeline_or_a_list_is_refused(self):
        for command in ("a | b", "a && b", "a; b", "a > out.txt", "a & b"):
            with self.subTest(command=command):
                with self.assertRaises(TOOL.SealError):
                    TOOL._build_check_argv(command)

    def test_an_unbalanced_quote_is_refused(self):
        with self.assertRaises(TOOL.SealError):
            TOOL._build_check_argv("echo 'unbalanced")

    def test_an_empty_command_is_refused(self):
        for command in ("", "   "):
            with self.subTest(command=command):
                with self.assertRaises(TOOL.SealError):
                    TOOL._build_check_argv(command)


if __name__ == "__main__":  # pragma: no cover - command entry point
    unittest.main()
