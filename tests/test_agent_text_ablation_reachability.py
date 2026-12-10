"""Tests for the ablation harness's skill-reachability instrument.

THE DEFECT THIS SLICE FIXES
---------------------------

The audit's central measurement is the leak audit: three skill bodies,
eighteen runs, zero opens.  It was taken to mean the model never wanted
the skills.

It did not mean that.  The skills were never THERE.

``sdk.run_code`` does not run the agent in the fixture directory.  It
prepares an ``IsolatedCodeWorkspace``, which creates a detached Git
worktree from the fixture's START COMMIT.  A worktree materialises the
commit, not the working directory, so a file installed after the
fixture's commit is untracked and does not exist in the worktree at all.

The harness installed the skills after preparing the fixture, so every
catalogue row named a path the model could not open.  "Never opened"
was then true for a reason that had nothing to do with the model.

These tests pin the fix and the instrument that makes it visible:

* the installed skills are COMMITTED, so the worktree carries them;
* the reachability check reads the run's OWN evidence, so "reachable"
  is measured rather than assumed;
* the leak audit distinguishes "the model did not open it" from "it was
  not there to open".

Every test here is offline: it builds a small Git repository and reads
the harness's own functions.  None of them runs the model.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "research" / "agent-text-ablation-2026-12"

sys.path.insert(0, str(ROOT / "components" / "northstar-agent-runtime"))
sys.path.insert(0, str(HARNESS))

import run_condition as runner  # noqa: E402


class SkillReachabilityTests(unittest.TestCase):
    """The skills the catalogue names must be present in the run's workspace."""

    def _repository(self) -> Path:
        """A throwaway Git repository with one committed file."""
        directory = Path(tempfile.mkdtemp(prefix="ablation-reachability-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        subprocess.run(
            ["git", "-C", str(directory), "init", "--quiet", "--initial-branch=main", "."],
            check=True,
        )
        (directory / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(directory), "add", "--all"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(directory),
                "-c",
                "user.email=fixture@localhost",
                "-c",
                "user.name=fixture",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
            check=True,
        )
        return directory

    def _tracked(self, repository: Path) -> list[str]:
        result = subprocess.run(
            ["git", "-C", str(repository), "ls-tree", "-r", "--name-only", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [line for line in result.stdout.splitlines() if line]

    def test_installed_skills_are_committed_into_the_start_commit(self):
        """The fix: the skills are in the commit the worktree is made from."""
        repository = self._repository()
        installed = runner.install_skills("A-full", repository)
        self.assertTrue(installed, "the A-full arm installs the snapshot's skills")
        committed = runner.commit_installed_skills(repository)
        self.assertEqual(sorted(committed), sorted(installed))
        for path in installed:
            self.assertIn(path, self._tracked(repository))

    def test_a_skill_left_uncommitted_is_absent_from_the_worktree(self):
        """The defect, reproduced: an uncommitted skill never reaches the agent.

        This is the control for the test above.  It states the mechanism
        the fix works around, so the fix cannot silently stop being
        necessary: if Git ever materialised untracked files in a
        worktree, this test would fail and the fix would be redundant.
        """
        repository = self._repository()
        runner.install_skills("A-full", repository)
        worktree = Path(tempfile.mkdtemp(prefix="ablation-worktree-"))
        self.addCleanup(shutil.rmtree, worktree, ignore_errors=True)
        target = worktree / "wt"
        subprocess.run(
            ["git", "-C", str(repository), "worktree", "add", "--detach", str(target), "HEAD"],
            check=True,
            capture_output=True,
        )
        for skill in sorted(repository.glob(".northstar/skills/*/SKILL.md")):
            relative = skill.relative_to(repository).as_posix()
            self.assertFalse(
                (target / relative).exists(),
                f"{relative} is absent from the worktree: an uncommitted "
                "skill does not reach the agent",
            )

    def test_committed_skills_do_reach_the_worktree(self):
        """The fix, end to end: a committed skill IS in the worktree."""
        repository = self._repository()
        runner.install_skills("A-full", repository)
        runner.commit_installed_skills(repository)
        worktree = Path(tempfile.mkdtemp(prefix="ablation-worktree-"))
        self.addCleanup(shutil.rmtree, worktree, ignore_errors=True)
        target = worktree / "wt"
        subprocess.run(
            ["git", "-C", str(repository), "worktree", "add", "--detach", str(target), "HEAD"],
            check=True,
            capture_output=True,
        )
        for skill in sorted(repository.glob(".northstar/skills/*/SKILL.md")):
            relative = skill.relative_to(repository).as_posix()
            self.assertTrue((target / relative).is_file(), f"{relative} is in the worktree")

    def test_the_minimal_arm_installs_and_commits_nothing(self):
        """Condition C installs nothing; committing nothing must not fail."""
        repository = self._repository()
        self.assertEqual(runner.install_skills("C-minimal", repository), ())
        self.assertEqual(runner.commit_installed_skills(repository), ())
        self.assertEqual(self._tracked(repository), ["module.py"])

    def test_the_commit_carries_the_skills_and_leaves_the_rest_alone(self):
        """The commit adds the skills; it does not disturb the fixture."""
        repository = self._repository()
        installed = runner.install_skills("A-full", repository)
        runner.commit_installed_skills(repository)
        tracked = self._tracked(repository)
        self.assertIn("module.py", tracked)
        for path in installed:
            self.assertIn(path, tracked)


class ReachabilityInstrumentTests(unittest.TestCase):
    """The reachability check reads the run's own evidence."""

    def _evidence(self, files: list[str]) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="ablation-evidence-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        bundle = directory / "code-run"
        bundle.mkdir()
        (bundle / "repository-snapshot.json").write_text(
            json.dumps({"files": files}), encoding="utf-8"
        )
        return directory

    def test_a_skill_in_the_snapshot_is_reachable(self):
        evidence = self._evidence(["module.py", ".northstar/skills/demo/SKILL.md"])
        reachable = runner.reachable_skills(
            evidence, [".northstar/skills/demo/SKILL.md"]
        )
        self.assertEqual(reachable, (".northstar/skills/demo/SKILL.md",))

    def test_a_skill_missing_from_the_snapshot_is_not_reachable(self):
        """The instrument must be able to say "not there"."""
        evidence = self._evidence(["module.py"])
        reachable = runner.reachable_skills(
            evidence, [".northstar/skills/demo/SKILL.md"]
        )
        self.assertEqual(reachable, ())

    def test_evidence_without_a_snapshot_reaches_nothing(self):
        """An instrument that cannot see must not claim to see."""
        directory = Path(tempfile.mkdtemp(prefix="ablation-evidence-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        self.assertEqual(
            runner.reachable_skills(directory, [".northstar/skills/demo/SKILL.md"]), ()
        )

    def test_a_corrupt_snapshot_reaches_nothing(self):
        directory = Path(tempfile.mkdtemp(prefix="ablation-evidence-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        bundle = directory / "code-run"
        bundle.mkdir()
        (bundle / "repository-snapshot.json").write_text("{not json", encoding="utf-8")
        self.assertEqual(
            runner.reachable_skills(directory, [".northstar/skills/demo/SKILL.md"]), ()
        )

    def test_reachability_and_opens_are_different_questions(self):
        """A reachable skill that was not opened is still "not opened".

        The leak audit and the reachability check answer different
        questions: one is about the model's curiosity, the other is about
        the harness's plumbing.  Conflating them would make a broken
        fixture look like a decisive finding about the model.
        """
        evidence = self._evidence([".northstar/skills/demo/SKILL.md"])
        reachable = runner.reachable_skills(
            evidence, [".northstar/skills/demo/SKILL.md"]
        )
        self.assertEqual(len(reachable), 1)
        # The model opened nothing; the leak audit must still say so, and
        # the reachability check must still say the skill was there.
        self.assertEqual(reachable, (".northstar/skills/demo/SKILL.md",))


class ScorecardReachabilityTests(unittest.TestCase):
    """The scorecard must not read "unreachable" as "never opened"."""

    def _run(self, **notes) -> "object":
        import ablation

        return ablation.RunOutcome(
            condition="A-full",
            task_id="py-bug-001-bounded-retry",
            replicate=1,
            score=100.0,
            public_passed=1,
            public_total=1,
            hidden_passed=True,
            opened_files=("module.py",),
            notes=dict(notes),
        )

    def test_an_unreachable_file_is_not_counted_as_never_opened(self):
        """The defect's shape, at the scorecard level.

        A file the catalogue named but the agent never had must not be
        reported as a refusal to read.
        """
        import scorecard as scorecard_module

        listed = [".northstar/skills/demo/SKILL.md"]
        outcome = self._run(
            reachable_skills=[],
            unreachable_skills=[".northstar/skills/demo/SKILL.md"],
        )
        data = scorecard_module.scorecard(
            [outcome], listed_in_prompt=listed, reachable=()
        )
        self.assertEqual(data["never_opened"], [])
        self.assertEqual(data["unreachable"], listed)

    def test_a_reachable_but_unopened_file_is_still_never_opened(self):
        """Reachability narrows the claim; it does not replace it."""
        import scorecard as scorecard_module

        listed = [".northstar/skills/demo/SKILL.md"]
        outcome = self._run(
            reachable_skills=[".northstar/skills/demo/SKILL.md"],
            unreachable_skills=[],
        )
        data = scorecard_module.scorecard(
            [outcome], listed_in_prompt=listed, reachable=listed
        )
        self.assertEqual(data["never_opened"], listed)
        self.assertEqual(data["unreachable"], [])

    def test_without_reachability_the_claim_is_left_unchanged(self):
        """A run that predates the check must not be silently narrowed."""
        import scorecard as scorecard_module

        listed = [".northstar/skills/demo/SKILL.md"]
        outcome = self._run()
        data = scorecard_module.scorecard([outcome], listed_in_prompt=listed)
        self.assertEqual(data["never_opened"], listed)

    def test_the_rendered_scorecard_names_the_unreachable_files(self):
        import scorecard as scorecard_module

        listed = [".northstar/skills/demo/SKILL.md"]
        outcome = self._run(unreachable_skills=listed)
        data = scorecard_module.scorecard(
            [outcome], listed_in_prompt=listed, reachable=()
        )
        rendered = scorecard_module.render_markdown(data)
        self.assertIn("NOT present in the agent's workspace", rendered)
        self.assertIn(".northstar/skills/demo/SKILL.md", rendered)


class HarnessImportHygieneTests(unittest.TestCase):
    """The shipped harness must import its OWN modules, not a scratch tree.

    The harness used to put ``ROOT/.poteto-scratch`` on ``sys.path``.
    That directory is untracked, so the shipped harness was importing a
    private copy of its own modules -- and a checkout WITHOUT the scratch
    tree behaved differently from one with it.  The repository said the
    harness was in ``research/``; the code said it was wherever a
    developer's scratch tree happened to be.
    """

    def test_the_harness_does_not_import_from_the_scratch_tree(self):
        source = (HARNESS / "run_condition.py").read_text(encoding="utf-8")
        # The check is on the CODE, not on the prose: the module's own
        # comment names the scratch tree to explain why it is gone.
        code = [
            line
            for line in source.splitlines()
            if not line.lstrip().startswith("#")
        ]
        self.assertFalse(
            [line for line in code if ".poteto-scratch" in line],
            "the shipped harness puts a scratch tree on sys.path; it must "
            "import its own modules from its own directory",
        )

    def test_the_harness_puts_its_own_directory_on_the_path(self):
        source = (HARNESS / "run_condition.py").read_text(encoding="utf-8")
        self.assertIn(
            'sys.path.insert(0, str(Path(__file__).resolve().parent))',
            source,
        )

    def test_the_imported_scorecard_is_the_shipped_one(self):
        """The check that would have caught the shadowing."""
        import scorecard as scorecard_module

        self.assertEqual(
            Path(scorecard_module.__file__).resolve().parent,
            HARNESS.resolve(),
            "the imported scorecard is not the shipped one",
        )


class HarnessSideEffectTests(unittest.TestCase):
    """Importing the harness must not change the process it is imported into.

    The harness used to monkey-patch ``sdk._build`` at import time, so
    the seccomp layer was disabled in the runtime config for the rest of
    the process's life -- for ANY process that imported the harness,
    including the repository's own test suite.

    The visible symptom was a test whose result depended on test ORDER:
    ``tests/test_code_task_pack.py`` failed on a clean tree and passed
    when the harness happened to be imported first.  That is a property
    of neither test, and it hid a real global side effect.
    """

    def test_importing_the_harness_does_not_patch_the_runtime(self):
        import sdk

        original = sdk._build
        self.addCleanup(setattr, sdk, "_build", original)
        # The harness is already imported at module scope; re-import it
        # and confirm the runtime's builder is untouched.
        import importlib

        importlib.reload(runner)
        self.assertIs(
            sdk._build,
            original,
            "importing the harness replaced the runtime's build function",
        )

    def test_the_seccomp_override_is_scoped_to_the_run(self):
        import sdk

        original = sdk._build
        with runner.host_shell_seccomp_off():
            self.assertIsNot(sdk._build, original)
        self.assertIs(
            sdk._build,
            original,
            "the seccomp override leaked past the run that asked for it",
        )

    def test_the_seccomp_override_is_restored_after_a_failure(self):
        import sdk

        original = sdk._build
        with self.assertRaises(RuntimeError):
            with runner.host_shell_seccomp_off():
                raise RuntimeError("the run failed")
        self.assertIs(
            sdk._build,
            original,
            "a failed run left the seccomp override in place",
        )

    def test_the_harness_module_does_not_patch_at_import_time(self):
        """The check on the CODE: the patch is applied inside a function."""
        source = (HARNESS / "run_condition.py").read_text(encoding="utf-8")
        code = [
            line
            for line in source.splitlines()
            if not line.lstrip().startswith("#")
        ]
        self.assertFalse(
            [line for line in code if line.strip() == "_patch_shell_seccomp()"],
            "the harness still patches the runtime at import time",
        )


class RecordedRunsTests(unittest.TestCase):
    """The recorded runs must carry their reachability, if they claim to.

    The eighteen recorded runs were re-run with the fix, so their skills
    were committed into the fixture and their ``reachable_skills`` notes
    name the paths the agent could actually open.  A run that records
    reachability must record it truthfully: a skill it installed and
    committed is a skill that was present, and a skill it installed but
    did not commit is one that was advertised at a path that did not
    exist.

    Before the re-run these runs carried no reachability at all, and the
    scorecard had to be read as a statement about the harness rather than
    about the model.  The guard is the other way round now: the runs
    must NOT go back to being reachability-free, because that would
    restore exactly the confusion this slice closed.
    """

    def _recorded(self) -> list[dict]:
        path = HARNESS / "runs" / "ablation.raw.json"
        if not path.is_file():
            self.skipTest("the recorded runs are not in this checkout")
        return json.loads(path.read_text(encoding="utf-8"))

    def test_the_recorded_runs_carry_their_reachability(self):
        """Every recorded run states which of its skills were reachable."""
        runs = self._recorded()
        self.assertTrue(runs, "the recorded runs are empty")
        for run in runs:
            notes = run.get("notes") or {}
            self.assertIn(
                "reachable_skills",
                notes,
                f"a recorded run does not say which skills were reachable: "
                f"{run.get('condition')}/{run.get('task_id')}/"
                f"r{run.get('replicate')}",
            )

    def test_a_recorded_run_is_not_reachable_without_being_committed(self):
        """Reachability must not claim a skill that was never committed.

        This is the defect that produced the withdrawn finding: the
        skills were installed on disk but never committed, so they were
        absent from the worktree.  A run whose notes say a skill was
        reachable, but whose own notes say it was never committed, is
        recording the truth about the model and a lie about the harness
        at the same time.
        """
        for run in self._recorded():
            notes = run.get("notes") or {}
            committed = set(notes.get("committed_skills") or ())
            reachable = set(notes.get("reachable_skills") or ())
            installed = set(notes.get("installed_skills") or ())
            self.assertTrue(
                reachable <= installed,
                f"a run claims to have reached a skill it did not install: "
                f"{run.get('condition')}/{run.get('task_id')}",
            )
            for path in reachable - committed:
                # An always-load file is present by construction and is
                # not committed into the fixture.
                if path == "CLAUDE.md":
                    continue
                self.fail(
                    f"a run claims to have reached a skill it never "
                    f"committed: {path}"
                )

    def test_the_recorded_runs_are_the_re_run(self):
        """The re-run is what is recorded; the pre-fix runs are not.

        The pre-fix runs carried no reachability notes and reported zero
        opens.  If the recorded file is ever those again, the audit's
        section 4 prose is quoting runs that no longer exist.
        """
        for run in self._recorded():
            notes = run.get("notes") or {}
            self.assertIn(
                "committed_skills",
                notes,
                "the recorded runs predate the harness fix; they must be "
                "re-run before the audit quotes them",
            )


class EvaluatorDirectoryTests(unittest.TestCase):
    """The hidden suite must be copied to the PACK's directory, not a literal.

    This is the audit's fourth harness bug: the harness copied the
    hidden suite to ``.northstar-evaluator`` (hyphen) when the pack puts
    it in ``.northstar_evaluator`` (underscore), so the suite file was
    never where the suite's own command looked for it and every hidden
    check failed -- including the ones that should have passed.  A
    uniform 50-point haircut across every arm erases exactly the
    discrimination the experiment exists to measure.

    The fix the audit's report describes is to use the pack's own
    ``EVALUATOR_DIR`` constant rather than a literal.  These tests pin
    that: the harness must not carry its own spelling of the directory.
    """

    def test_the_harness_does_not_spell_the_evaluator_directory_itself(self):
        """No literal spelling of the pack's evaluator directory."""
        source = (HARNESS / "run_condition.py").read_text(encoding="utf-8")
        # The GRADED copy deliberately uses a different name; the pack's
        # own name must come from the pack's constant.
        self.assertNotIn('".northstar_evaluator"', source)
        self.assertIn("run_code_task_pack.EVALUATOR_DIR", source)

    def test_the_pack_constant_is_the_name_the_suites_command_uses(self):
        """The constant and the suite commands must agree."""
        manifest = json.loads(
            (ROOT / "benchmarks" / "code-tasks" / "v1" / "manifest.json").read_text(
                encoding="utf-8"
            )
        )
        pack = ROOT / "benchmarks" / "code-tasks" / "v1"
        expected = None
        for task in manifest["tasks"]:
            suite = json.loads(
                (pack / task["evaluator_suite"] / "suite.json").read_text(
                    encoding="utf-8"
                )
            )
            for part in suite["command"]:
                if part.endswith("test_hidden.py"):
                    expected = part
        self.assertIsNotNone(expected)
        runner_dir = runner.run_code_task_pack.EVALUATOR_DIR
        self.assertEqual(
            expected,
            "%s/test_hidden.py" % runner_dir,
            "the pack's constant and the suite's own command name different "
            "directories",
        )

    def test_the_graded_copy_rewrites_the_packs_own_path(self):
        """The graded command must rewrite the path the PACK names.

        The graded run copies the suite under a different directory name,
        so the suite's command -- which names the pack's directory -- has
        to be rewritten to point at the graded copy.  If the rewrite
        names a literal instead of the pack's constant, the graded run
        cannot find the suite either.
        """
        source = (HARNESS / "run_condition.py").read_text(encoding="utf-8")
        self.assertIn("pack_suite_path", source)
        self.assertIn("run_code_task_pack.EVALUATOR_DIR", source)


class GradedNoteCompletenessTests(unittest.TestCase):
    """A run's graded note must carry every key, or it is PARTIAL.

    THE DEFECT THIS SLICE FIXES
    ---------------------------

    The audit's route out of its saturated score is the finer-grained
    per-test metric -- ``model_tests_written`` and the model's own
    test counts.  The re-run's eighteen arms recorded a graded note
    with only SIX keys: the four public/hidden counts and the two
    failure lists.  The three finer keys were missing.

    They were missing because the recording path wrote a partial note
    (it named six of the nine the grading produces), and the
    backfill that exists to recover exactly this SKIPPED any note that
    was present.  A partial note was therefore indistinguishable from
    a complete one, and the finer metric was lost for good -- with
    nothing in the tree to say so.

    The audit's prose still quoted the finer metric's spread ("0 to 21
    of its own tests per run") from the PRE-FIX runs, so the number in
    the report was true of a set of runs that was no longer the
    recorded one.  That is the same shape of mistake as the withdrawn
    leak audit: a claim carried over from runs that are no longer the
    ones on disk.
    """

    def _note(self, **overrides) -> dict:
        note = {key: 0 for key in runner.GRADED_NOTE_KEYS}
        note["public_tests_total"] = 2
        note["hidden_tests_total"] = 3
        note.update(overrides)
        return note

    def test_the_note_carries_every_graded_key(self):
        """The note the harness records has all nine keys."""
        self.assertEqual(len(runner.GRADED_NOTE_KEYS), 9)
        self.assertIn("model_tests_written", runner.GRADED_NOTE_KEYS)
        self.assertIn("own_tests_passed", runner.GRADED_NOTE_KEYS)
        self.assertIn("own_tests_total", runner.GRADED_NOTE_KEYS)

    def test_a_complete_note_is_not_missing_anything(self):
        self.assertEqual(runner.missing_graded_keys(self._note()), [])

    def test_a_note_without_the_finer_metric_is_partial(self):
        """The control: the re-run's shape is detected as partial."""
        partial = self._note()
        for key in ("own_tests_passed", "own_tests_total", "model_tests_written"):
            del partial[key]
        missing = runner.missing_graded_keys(partial)
        self.assertIn("model_tests_written", missing)
        self.assertEqual(len(missing), 3)

    def test_an_absent_note_is_wholly_missing(self):
        self.assertEqual(
            runner.missing_graded_keys(None), list(runner.GRADED_NOTE_KEYS)
        )
        self.assertEqual(runner.missing_graded_keys({}), list(runner.GRADED_NOTE_KEYS))

    def test_the_harness_refuses_to_record_a_partial_note(self):
        """A grading that produced no key is an ERROR, not an omission.

        The defect was silent: the recording path simply did not name
        the three keys.  Now the path that builds the note raises, so
        a missing key cannot become a short note.
        """
        with self.assertRaises(RuntimeError) as caught:
            runner._graded_note({"public_tests_passed": 1})
        self.assertIn("model_tests_written", str(caught.exception))

    def test_the_backfill_repairs_a_partial_note_rather_than_skipping_it(self):
        """The backfill's skip condition must be COMPLETENESS, not presence.

        This is the check on the backfill's own condition, read from its
        source: the old code skipped any note that was present, which
        is why a partial note was never repaired.
        """
        source = (HARNESS / "backfill_graded.py").read_text(encoding="utf-8")
        self.assertNotIn('if notes.get("graded"):', source)
        self.assertIn("missing_graded_keys", source)

    def test_the_recorded_runs_carry_the_finer_metric(self):
        """The recorded runs must carry the metric the audit quotes.

        The report's "0 to 21 of its own tests per run" is a claim about
        the recorded runs, so the recorded runs must carry it.
        """
        path = HARNESS / "runs" / "ablation.raw.json"
        if not path.is_file():
            self.skipTest("the recorded runs are not in this checkout")
        runs = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(runs, "the recorded runs are empty")
        for run in runs:
            graded = (run.get("notes") or {}).get("graded")
            missing = runner.missing_graded_keys(graded)
            self.assertEqual(
                missing,
                [],
                f"a recorded run's graded note is missing {missing}: "
                f"{run.get('condition')}/{run.get('task_id')}",
            )

    def test_the_recorded_finer_metric_has_spread(self):
        """The finer metric must actually vary, or it is no route out.

        A metric pinned at a single value cannot tell two arms apart,
        which is the audit's whole problem with its primary score.  The
        finer metric is supposed to have spread; if a future re-run
        loses that, the audit's stated route out of saturation is gone
        and the report must say so.
        """
        path = HARNESS / "runs" / "ablation.raw.json"
        if not path.is_file():
            self.skipTest("the recorded runs are not in this checkout")
        runs = json.loads(path.read_text(encoding="utf-8"))
        values = {
            run["notes"]["graded"]["model_tests_written"]
            for run in runs
            if (run.get("notes") or {}).get("graded")
        }
        self.assertGreater(
            len(values),
            1,
            "the recorded runs' model_tests_written takes one value; the "
            "metric has no spread and cannot discriminate",
        )


if __name__ == "__main__":
    unittest.main()
