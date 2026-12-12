"""Tests for the audit's own measurement check.

The check that reads the audit's stated numbers must itself be tested
twice over: once on the real tree, and once on a tree where the numbers
are wrong.  A check that has only ever passed is not a check.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent_text_measurements as measurements  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _SUITES_THE_RESULTS_TABLE_NAMES() -> list[str]:
    """The test files the report's results table names, read from it.

    Two throwaway trees in this file need the test files the results
    table names -- the suite-count check reads them, and complains
    about a suite that is not in the tree.  Those lists used to be
    written out by hand, and they were WRONG the moment the report
    gained a row: this slice added
    ``tests/test_duplicate_definitions.py`` to the table, and the
    hand-written list did not follow, so the sweep's "the real tree is
    quiet" half failed in a fresh worktree and passed in the working
    tree.

    That is the same defect this module exists to catch -- a copy that
    drifts from its source -- with the copy in the TEST rather than in
    the report.  So the list is READ from the report instead of written
    beside it, and it cannot drift.
    """
    text = measurements._report_text(ROOT)
    section = measurements._section(text, "Test results")
    names = re.findall(r"^\|\s*`([^`]+)`\s*\|", section, re.MULTILINE)
    suites = [
        name
        for name in names
        if name.startswith("tests/") and name.endswith(".py")
    ]
    if not suites:
        raise AssertionError(
            "the report's results table names no test files, so the "
            "throwaway trees cannot be built from it"
        )
    return suites


class MeasurementDriftTests(unittest.TestCase):
    """The check fires on drift, and stays quiet when there is none."""

    def _copy_tree(self) -> Path:
        """A throwaway copy of the repository's report and text files."""
        directory = Path(tempfile.mkdtemp(prefix="agent-text-measurements-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / measurements.REPORT, directory / measurements.REPORT
        )
        for relative in (
            "CLAUDE.md",
            "skills/security-audit/SKILL.md",
            ".claude/skills/northstar-batch/SKILL.md",
            ".claude/skills/northstar-verify/SKILL.md",
            "examples/demo/workspace/AGENTS.md",
            "examples/demo/workspace/.northstar/skills/demo-orientation/SKILL.md",
            "examples/demo/workspace/.northstar/agents/summariser.md",
        ):
            target = directory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        # The conditions check builds the arm's text with the harness, so
        # the harness has to be present for the check to say anything.
        harness = ROOT / "research/agent-text-ablation-2026-12"
        if harness.is_dir():
            shutil.copytree(harness, directory / "research/agent-text-ablation-2026-12")
        return directory

    def test_the_real_tree_has_no_drift(self):
        self.assertEqual(measurements.all_problems(ROOT), [])

    def test_the_pruning_table_is_read(self):
        rows = measurements.pruning_table(ROOT)
        self.assertIn("CLAUDE.md", rows)
        self.assertIn("skills/security-audit/SKILL.md", rows)

    def test_a_stale_after_size_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| `CLAUDE.md` | 4625 | 4487 |", "| `CLAUDE.md` | 4625 | 9999 |"),
            encoding="utf-8",
        )
        problems = measurements.pruning_drift(tree)
        self.assertTrue(problems)
        self.assertIn("CLAUDE.md", problems[0])
        self.assertIn("9999", problems[0])

    def test_a_total_that_does_not_sum_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("**21883** | **21144**", "**21883** | **21287**"),
            encoding="utf-8",
        )
        problems = measurements.total_drift(tree)
        self.assertTrue(problems)
        self.assertIn("21287", problems[0])

    def test_a_stale_before_size_is_reported(self):
        """The ``before`` column is a claim about a commit.

        It was checked by nobody: the ``after`` column is checked against
        the working tree, and the ``before`` column -- a number the
        reader has no other way to confirm -- was hand-typed.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| `CLAUDE.md` | 4625 | 4487 |", "| `CLAUDE.md` | 9999 | 4487 |"),
            encoding="utf-8",
        )
        problems = measurements.pruning_before_drift(tree)
        self.assertTrue(problems, "a stale before-size was not reported")
        joined = " ".join(problems)
        self.assertIn("CLAUDE.md", joined)
        self.assertIn("9999", joined)
        self.assertIn("4625", joined)

    def test_a_wrong_byte_breakdown_is_reported(self):
        """The prose's account of WHAT was pruned must match the diff.

        The claim had already drifted: the report said the three bullets
        "totalled about 130 bytes" when they total 216.  A number that is
        "about" something is a number nobody can check.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("totalling 216 bytes", "totalling 130 bytes"),
            encoding="utf-8",
        )
        problems = measurements.pruning_breakdown_drift(tree)
        self.assertTrue(problems, "the wrong byte breakdown was not reported")
        joined = " ".join(problems)
        self.assertIn("130", joined)
        self.assertIn("216", joined)

    def test_the_byte_breakdown_is_clean_on_the_real_tree(self):
        self.assertEqual(measurements.pruning_breakdown_drift(ROOT), [])

    def test_the_before_sizes_are_clean_on_the_real_tree(self):
        self.assertEqual(measurements.pruning_before_drift(ROOT), [])

    def test_a_file_that_is_not_in_the_tree_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `CLAUDE.md` | 4625 | 4487 |",
                "| `docs/gone.md` | 100 | 50 |",
            ),
            encoding="utf-8",
        )
        problems = measurements.pruning_drift(tree)
        self.assertTrue(problems)
        self.assertIn("not in the tree", problems[0])

    def test_the_section_lookup_ignores_other_tables(self):
        """The inventory table has the same shape and must not be read."""
        rows = measurements.pruning_table(ROOT)
        self.assertNotIn("examples/demo/workspace/AGENTS.md", rows)

    def test_a_stale_classification_size_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `CLAUDE.md` | 4487 | 0 | 435 | 3692 |",
                "| `CLAUDE.md` | 9999 | 0 | 435 | 3692 |",
            ),
            encoding="utf-8",
        )
        problems = measurements.classification_drift(tree)
        self.assertTrue(problems)
        self.assertIn("9999", problems[0])

    def test_a_wrong_class_column_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `CLAUDE.md` | 4487 | 0 | 435 | 3692 |",
                "| `CLAUDE.md` | 4487 | 0 | 999 | 3692 |",
            ),
            encoding="utf-8",
        )
        problems = measurements.classification_drift(tree)
        self.assertTrue(problems)
        self.assertIn("classifier says", problems[0])

    def test_the_classification_table_is_read(self):
        rows = measurements.classification_table(ROOT)
        self.assertIn("CLAUDE.md", rows)
        self.assertIn("skills/security-audit/SKILL.md", rows)

    def test_a_wrong_condition_size_is_reported(self):
        """The conditions table must match what the harness builds."""
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| **A-full** | root instructions + skill catalogue | 5853 | 1456 |",
                "| **A-full** | root instructions + skill catalogue | 9999 | 1456 |",
            ),
            encoding="utf-8",
        )
        problems = measurements.condition_drift(tree)
        self.assertTrue(problems)
        self.assertIn("9999", problems[0])

    def test_a_saturated_score_is_reported(self):
        """The report's dynamic-range claim must match the runs."""
        tree = self._copy_tree()
        runs = tree / measurements.RUNS
        shutil.rmtree(runs, ignore_errors=True)
        runs.mkdir(parents=True, exist_ok=True)
        (runs / "one.raw.json").write_text(
            json.dumps(
                [
                    {
                        "condition": "A-full",
                        "task_id": "py-sec-001-archive-path",
                        "replicate": 1,
                        "score": 50.0,
                    },
                    {
                        "condition": "A-full",
                        "task_id": "py-sec-001-archive-path",
                        "replicate": 2,
                        "score": 100.0,
                    },
                ]
            ),
            encoding="utf-8",
        )
        problems = measurements.saturation_drift(tree)
        self.assertTrue(problems)
        self.assertIn("spread is zero", " ".join(problems))

    def test_the_conditions_table_is_read(self):
        rows = measurements.condition_table(ROOT)
        self.assertIn("A-full", rows)
        self.assertIn("C-minimal", rows)

    def test_a_scorecard_that_does_not_match_the_runs_is_reported(self):
        """The report's scorecard must be the one the runs produce."""
        tree = self._copy_tree()
        runs = tree / measurements.RUNS
        # The tree carries the real runs; the check reads every file in
        # the directory, so the copy's runs are replaced, not joined.
        shutil.rmtree(runs, ignore_errors=True)
        runs.mkdir(parents=True, exist_ok=True)
        (runs / "recorded.raw.json").write_text(
            json.dumps(
                [
                    {
                        "condition": "A-full",
                        "task_id": "py-sec-001-archive-path",
                        "replicate": 1,
                        "score": 42.0,
                    }
                ]
            ),
            encoding="utf-8",
        )
        problems = measurements.scorecard_drift(tree)
        self.assertTrue(problems)
        self.assertIn("42.0", " ".join(problems))

    def test_a_run_recorded_twice_is_reported(self):
        """The same run key in two files is a problem, not two runs."""
        tree = self._copy_tree()
        runs = tree / measurements.RUNS
        document = {
            "condition": "A-full",
            "task_id": "py-sec-001-archive-path",
            "replicate": 1,
            "score": 100.0,
        }
        (runs / "one.raw.json").write_text(json.dumps([document]), encoding="utf-8")
        (runs / "two.raw.json").write_text(json.dumps([document]), encoding="utf-8")
        problems = measurements.scorecard_drift(tree)
        self.assertTrue(problems)
        self.assertIn("recorded in both", " ".join(problems))

    def test_a_diff_that_touches_a_component_is_reported(self):
        """The report claims the diff leaves components/ alone -- and it does not.

        The control PLANTS the claim into a copy of the report, rather
        than relying on the live report to still make it.  That is the
        point: this slice re-worded the report's scope sentence, because
        the diff now touches ``components/`` and the old sentence was no
        longer true -- and a guard keyed on the old words went quiet on
        a report that still made the claim.  A control that reads the
        live report's wording cannot tell "the claim was removed" from
        "the check was switched off".
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        # Plant the claim the guard is about: the diff touches nothing
        # under components/.
        marker = "So the whole diff is"
        self.assertIn(marker, text, "the scope sentence moved")
        text = text.replace(
            marker,
            "This branch changes nothing under `components/`.  So the whole diff is",
            1,
        )
        # Point the report at a base commit that DID change a component
        # file, so the guard has something to catch.
        text = text.replace(
            "`1be3b896`, this branch's base commit",
            "`1aecc029`, this branch's base commit",
        )
        report.write_text(text, encoding="utf-8")
        self.assertTrue(
            measurements._claims_the_component_tree_is_untouched(
                measurements._section(text, "Test results")
            ),
            "the planted claim was not recognised, so the control would "
            "prove nothing",
        )
        problems = measurements.component_diff_drift(tree)
        self.assertTrue(problems)
        self.assertIn("changes nothing under components", " ".join(problems))

    def test_the_guard_fires_on_any_wording_of_the_claim(self):
        """A re-wording must not switch the guard off.

        This is the blind spot the guard itself had, found while fixing
        it.  It was triggered by the report using one exact phrase,
        "changes nothing under", so RE-WORDING the report's scope
        sentence -- which this slice had to do, because the diff now
        touches ``components/`` -- silently disabled it.  The check
        returned "no problems" because it found no claim to contradict,
        which is indistinguishable from the diff being clean.

        So the guard now recognises a SET of phrasings, and this test
        requires every one of them to trigger it.  A guard that only
        fires on one phrasing of the claim is a guard with a silent
        failure mode, which is the failure mode this module exists to
        catch.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        marker = "So the whole diff is"
        self.assertIn(marker, text, "the scope sentence moved")
        for phrase in measurements._UNTOUCHED_COMPONENT_CLAIMS:
            with self.subTest(claim=phrase):
                planted = text.replace(
                    marker,
                    "This branch %s.  So the whole diff is" % phrase,
                    1,
                ).replace(
                    "`1be3b896`, this branch's base commit",
                    "`1aecc029`, this branch's base commit",
                )
                report.write_text(planted, encoding="utf-8")
                problems = measurements.component_diff_drift(tree)
                self.assertTrue(
                    problems,
                    "the guard did not fire on the claim %r" % phrase,
                )
        # And the guard must NOT fire when the report makes no such
        # claim at all -- otherwise it would be noise.
        report.write_text(text, encoding="utf-8")
        self.assertEqual(
            measurements.component_diff_drift(tree),
            [],
            "the guard fired on a report that makes no claim about "
            "components/",
        )

    def test_the_component_diff_is_clean_at_the_reported_base(self):
        """The guard does not fire against the base the report names."""
        self.assertEqual(measurements.component_diff_drift(ROOT), [])

    def test_the_diff_scope_is_clean_on_the_real_tree(self):
        self.assertEqual(measurements.diff_scope_drift(ROOT), [])

    def test_an_unnamed_area_of_the_diff_is_reported(self):
        """The report enumerates what the diff touches; the enumeration had
        drifted, and the CI workflow was in the diff and not in the list.

        An enumeration that misses a file is a claim that is wrong about
        the repository it describes, and the omission is invisible in
        prose.

        The plant removes the phrase wherever it is, INCLUDING across a
        line break: the report wraps its prose, and a plant that only
        matched the unwrapped spelling would prove nothing -- which is
        the very defect this audit found in its own checks.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        planted = re.sub(r"the CI\s+workflow,\s*", "", text)
        self.assertNotEqual(
            planted, text, "the plant did not match the report's own wording"
        )
        report.write_text(planted, encoding="utf-8")
        problems = measurements.diff_scope_drift(tree)
        self.assertTrue(problems, "an unnamed area of the diff was not reported")
        joined = " ".join(problems)
        self.assertIn(".github", joined)
        self.assertIn("CI workflow", joined)

    def test_the_scope_claim_counts_the_component_files_it_names(self):
        """The report's scope claim must COUNT the component files it names.

        The claim said "one file under `components/`" and the diff had
        SEVEN.  A number in prose is a claim like any other, and this
        audit's whole subject is claims that drifted away from the
        tree.  The count is DERIVED from the diff and compared.
        """
        problems = measurements.component_scope_count_drift(ROOT)
        self.assertEqual(problems, [])

    def _plant_in_the_scope_claim(self, tree: Path, replacement: str) -> str:
        """Rewrite the scope claim's count, IN the claim itself.

        A plant that rewrites "the first phrase that looks like a count"
        is not a plant of the claim: the report names the count in more
        than one place, and the scope claim is the one the guard reads.
        So the claim is located first -- by asking the module which text
        it reads -- and the replacement is made inside that text.

        The replacement is applied to the claim's FLATTENED form and the
        flattened text is written back, because the claim is compared
        against a flattened report: a plant that only matches the report's
        line breaks stops matching the moment the prose is re-wrapped.
        """
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        section = measurements._section(text, "Test results")
        claim = measurements._scope_claim(section)
        self.assertIsNotNone(claim, "the report states no scope claim to plant in")
        self.assertIn(claim, text, "the scope claim is not a verbatim part of the report")
        start = text.index(claim)
        region = text[start : start + len(claim)]
        planted_region, count = re.subn(
            r"\*\*\w+ files?\s+under\s+`components/`\*\*",
            replacement,
            region,
        )
        self.assertEqual(
            count, 1, "the scope claim does not carry exactly one countable phrase"
        )
        self.assertNotEqual(
            planted_region, region, "the plant did not change the scope claim"
        )
        planted = text[:start] + planted_region + text[start + len(claim) :]
        self.assertNotEqual(planted, text, "the plant did not reach the report")
        report.write_text(planted, encoding="utf-8")
        return planted

    def test_a_wrong_component_count_is_reported(self):
        """The guard fires when the report's count is wrong.

        The plant rewrites the number in the report's own scope claim.
        Without this the guard could pass by never looking.
        """
        tree = self._copy_tree()
        self._plant_in_the_scope_claim(tree, "**one file under `components/`**")
        problems = measurements.component_scope_count_drift(tree)
        self.assertTrue(problems, "a wrong component count was not reported")
        self.assertIn("components", " ".join(problems))

    def test_a_claim_with_no_count_is_reported(self):
        """A scope claim that names no count cannot be checked.

        The guard's premise has failed, and a check whose premise has
        failed must say so rather than pass quietly.
        """
        tree = self._copy_tree()
        self._plant_in_the_scope_claim(tree, "**the component tree**")
        problems = measurements.component_scope_count_drift(tree)
        self.assertTrue(problems, "a countless scope claim was not reported")

    def test_the_scorecard_is_read(self):
        rows = measurements.scorecard_rows(ROOT)
        self.assertIn("A-full", rows)

    def test_the_section_lookup_strips_the_section_number(self):
        section = measurements._section(
            measurements._report_text(ROOT), "What was pruned"
        )
        self.assertIn("**Total**", section)
        self.assertNotIn("| File | Kind | Load | Bytes |", section)

    # -- the aggregate classification percentages ---------------------------

    def test_the_aggregate_percentages_are_clean_on_the_real_tree(self):
        self.assertEqual(measurements.classification_total_drift(ROOT), [])

    def test_a_complement_that_is_not_the_trees_number_is_reported(self):
        """The stated complement must be a number the table derives.

        The defect this pins is the one the report shipped: a stated
        "91%" where the tree gives 85.6% (the irreducible asserting
        share) or 92.4% (the complement of the checkable share).  91% is
        close to 92.4% but it is NOT 92.4% rounded -- a reader who trusts
        it is reading a number no computation in the tree produces.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "The other 92% is irreducible or structural",
                "The other 91% is irreducible",
            ),
            encoding="utf-8",
        )
        problems = measurements.classification_total_drift(tree)
        self.assertTrue(problems)
        self.assertIn("91", " ".join(problems))

    def test_a_wrong_checkable_byte_count_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "1676 of 22022 bytes (7.6%)",
                "1600 of 22022 bytes (7.6%)",
            ),
            encoding="utf-8",
        )
        problems = measurements.classification_total_drift(tree)
        self.assertTrue(problems)
        self.assertIn("1600", " ".join(problems))

    # -- the inventory table's token arithmetic -----------------------------

    def test_the_inventory_totals_are_clean_on_the_real_tree(self):
        self.assertEqual(measurements.inventory_table_drift(ROOT), [])

    def test_a_token_total_that_is_not_the_sum_of_the_rows_is_reported(self):
        """The group totals must be the sum of the rows above them.

        Dividing the group's BYTE sum by four gives a different number
        from summing each row's own rounded token count, and the
        difference is invisible to a reader.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "Always-load: 4860 bytes (1216\ntokens).  On-read: 17901 bytes (4478 tokens).",
                "Always-load: 4860 bytes (1215\ntokens).  On-read: 17901 bytes (4476 tokens).",
            ),
            encoding="utf-8",
        )
        problems = measurements.inventory_table_drift(tree)
        self.assertTrue(problems)
        joined = " ".join(problems)
        self.assertIn("1215", joined)
        self.assertIn("4476", joined)

    def test_a_row_whose_token_count_does_not_match_its_bytes_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `CLAUDE.md` | root instructions | always | 4625 | 1157 |",
                "| `CLAUDE.md` | root instructions | always | 4625 | 9999 |",
            ),
            encoding="utf-8",
        )
        problems = measurements.inventory_table_drift(tree)
        self.assertTrue(problems)
        self.assertIn("9999", " ".join(problems))


class HarnessDuplicateDefinitionTests(unittest.TestCase):
    """The harness must not define the same name twice.

    ``drive_ablation.py`` carried two identical copies of ``_rescore``,
    with the ``if __name__ == "__main__"`` guard wedged between them.  The
    script path bound the first copy and the import path bound the
    second, so the module a reader re-runs was not the module a library
    saw.  The two copies were identical, so nothing measured was wrong --
    but an instrument with two definitions is not the instrument the
    report describes, and the next edit to one of them would have made
    the two disagree silently.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-harness-dup-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        harness = ROOT / "research/agent-text-ablation-2026-12"
        if not harness.is_dir():
            self.skipTest("the harness is not in this checkout")
        shutil.copytree(harness, directory / "research/agent-text-ablation-2026-12")
        return directory

    def test_the_real_harness_defines_no_name_twice(self):
        self.assertEqual(measurements.harness_duplicate_definitions(ROOT), [])

    def test_a_duplicate_definition_is_reported(self):
        tree = self._copy_tree()
        driver = tree / "research/agent-text-ablation-2026-12/drive_ablation.py"
        source = driver.read_text(encoding="utf-8")
        # Plant the defect: the same function, defined a second time.
        driver.write_text(
            source + "\n\ndef _rescore(outcomes, raw_path, out_path):\n    pass\n",
            encoding="utf-8",
        )
        problems = measurements.harness_duplicate_definitions(tree)
        self.assertTrue(problems, "the duplicate definition was not reported")
        joined = " ".join(problems)
        self.assertIn("_rescore", joined)
        self.assertIn("drive_ablation.py", joined)

    def test_the_planted_duplicate_is_what_the_original_defect_looked_like(self):
        """Non-vacuity control: the guard must fire on the REAL shape.

        The defect was a duplicate BELOW the ``__main__`` guard, so the
        import path and the script path bound different copies.  The
        planted copy above is appended at the end of the file, which is
        the same shape -- a second definition after the guard.  If the
        guard only fired for duplicates before the guard, this test would
        fail.
        """
        tree = self._copy_tree()
        driver = tree / "research/agent-text-ablation-2026-12/drive_ablation.py"
        source = driver.read_text(encoding="utf-8")
        self.assertIn('if __name__ == "__main__":', source)
        driver.write_text(source + "\n\ndef _rescore(outcomes, raw_path, out_path):\n    pass\n", encoding="utf-8")
        problems = measurements.harness_duplicate_definitions(tree)
        self.assertTrue(problems)

    def test_a_module_that_does_not_parse_is_reported(self):
        """A harness that cannot be parsed cannot be the measured instrument."""
        tree = self._copy_tree()
        driver = tree / "research/agent-text-ablation-2026-12/drive_ablation.py"
        driver.write_text("def broken(:\n", encoding="utf-8")
        problems = measurements.harness_duplicate_definitions(tree)
        self.assertTrue(problems)
        self.assertIn("does not parse", " ".join(problems))


class HarnessSelfBlindnessTests(unittest.TestCase):
    """The duplicate guard must be able to see a duplicate IN ITSELF.

    The defect the verification window found: ``harness_duplicate_definitions``
    looked only under ``research/agent-text-ablation-2026-12/``, so it
    could not see a duplicate definition in the guard module that
    contains it -- ``tests/agent_text_measurements.py``.

    That is the worst shape a guard can have.  The module that is
    supposed to detect shadowed definitions was itself carrying one
    (``_count_test_methods``, defined at lines 1335 and 1354 with
    byte-identical bodies), and the guard that was supposed to say so
    was looking somewhere else entirely.  The repository-wide scan in
    ``tests/test_duplicate_definitions.py`` DID catch it, by luck of
    placement: the guard module happens to live in ``tests/``, which
    that scan walks.  Nothing about the design made that true.

    These tests plant a duplicate in the guard module itself and
    require the check to report it.
    """

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-self-blind-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        tests = directory / "tests"
        tests.mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / "tests/agent_text_measurements.py",
            tests / "agent_text_measurements.py",
        )
        harness = ROOT / "research/agent-text-ablation-2026-12"
        if harness.is_dir():
            shutil.copytree(harness, directory / "research/agent-text-ablation-2026-12")
        return directory

    def test_a_duplicate_in_the_guard_module_itself_is_reported(self):
        tree = self._tree()
        guard = tree / "tests/agent_text_measurements.py"
        source = guard.read_text(encoding="utf-8")
        # Plant the defect: a SECOND copy of an existing top-level
        # function, in the guard module itself.
        guard.write_text(
            source + "\n\ndef _flattened(text):\n    return text\n",
            encoding="utf-8",
        )
        problems = measurements.harness_duplicate_definitions(tree)
        self.assertTrue(
            problems,
            "a duplicate definition in the guard module itself was not "
            "reported",
        )
        joined = " ".join(problems)
        self.assertIn("_flattened", joined)
        self.assertIn("agent_text_measurements.py", joined)

    def test_a_duplicate_in_the_guard_module_is_reported_even_with_no_harness(self):
        """The check must not depend on the harness being present.

        The blind version looked under the harness directory and simply
        returned no problems when the directory was absent.  A guard
        that reports nothing because it found nothing to look at is
        indistinguishable from a guard that passed -- the failure mode
        this whole module exists to catch.
        """
        tree = self._tree()
        shutil.rmtree(tree / "research/agent-text-ablation-2026-12")
        guard = tree / "tests/agent_text_measurements.py"
        source = guard.read_text(encoding="utf-8")
        guard.write_text(
            source + "\n\ndef _flattened(text):\n    return text\n",
            encoding="utf-8",
        )
        problems = measurements.harness_duplicate_definitions(tree)
        self.assertTrue(
            problems,
            "with no harness present, the check reported nothing -- it "
            "had nothing to look at, and said so by staying silent",
        )
        self.assertIn("agent_text_measurements.py", " ".join(problems))

    def test_the_real_tree_is_quiet(self):
        self.assertEqual(measurements.harness_duplicate_definitions(ROOT), [])

    def test_the_check_reads_the_whole_instrument(self):
        """The check's coverage is an assertion, not a comment.

        The blind version walked ONE directory.  This asserts the
        surface it walks now, so a directory cannot fall out of it
        silently the way `research/` fell out of the repository-wide
        scan.

        The scope is the INSTRUMENT -- the harness and the audit's own
        tests -- not the whole tree.  That is a deliberate choice, and
        it is measured: parsing every Python file in the repository
        takes two to three MINUTES (measured twice: 133 s and 181 s),
        which is not a price a CI step should
        pay.  The whole-tree coverage lives in
        `tests/test_duplicate_definitions.py`, which runs as a test.
        """
        files = measurements._duplicate_scan_files(ROOT)
        reached = {path.relative_to(ROOT).parts[0] for path in files}
        for name in ("research", "tests"):
            self.assertIn(
                name,
                reached,
                "the duplicate scan does not reach %s" % name,
            )
        names = {path.name for path in files}
        self.assertIn(
            "agent_text_measurements.py",
            names,
            "the duplicate scan does not reach the guard module itself",
        )

    def test_the_scan_reads_the_harness_and_the_audit_tests(self):
        """Both halves of the instrument are read, not one of them."""
        files = measurements._duplicate_scan_files(ROOT)
        names = {path.name for path in files}
        self.assertIn("drive_ablation.py", names, "the scan misses the harness")
        self.assertIn(
            "test_agent_text_measurements.py",
            names,
            "the scan misses the audit's own tests",
        )


class FinerMetricDriftTests(unittest.TestCase):
    """The finer metric's claims must match the recorded runs.

    The finer metric -- the count of the model's own tests -- is the
    audit's stated route out of its saturated score.  It is the only
    measurement in the experiment with any spread, so the numbers the
    report states about it are claims about the recorded runs, and they
    are checked the way every other number in the report is checked.

    The check was written once and shipped broken: its regex required
    the claim to sit on a single line, while the report wraps its prose
    at about 78 columns.  The check therefore passed on the very drift
    it was written to catch.  The tests below include the wrapped form
    specifically, because that is the shape the real report has.
    """

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-finer-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = directory / "research/agent-text-ablation-2026-12/runs"
        runs.mkdir(parents=True, exist_ok=True)
        source = ROOT / "research/agent-text-ablation-2026-12/runs/ablation.raw.json"
        shutil.copy2(source, runs / "ablation.raw.json")
        return directory

    def _report(self, tree: Path) -> Path:
        return tree / measurements.REPORT

    def test_the_real_tree_has_no_finer_metric_drift(self):
        self.assertEqual(measurements.finer_metric_drift(ROOT), [])

    def test_the_claim_is_read_across_a_line_break(self):
        """The defect the check was written with: a wrapped claim.

        The report's own wording puts a newline between "0 to 15" and
        "of its own tests".  A regex that requires one line does not
        match it, and the check passes on a stale number.
        """
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        self.assertIn("the model wrote 0 to 15\nof its own tests", text)
        report.write_text(
            text.replace(
                "the model wrote 0 to 15\nof its own tests",
                "the model wrote 0 to 21\nof its own tests",
            ),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("0 to 21", " ".join(problems))

    def test_a_one_line_stale_range_is_reported(self):
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "the model wrote 0 to 15\nof its own tests",
                "the model wrote 0 to 21 of its own tests",
            ),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)

    def test_an_absent_range_is_reported(self):
        """A metric that was never stated cannot be silently unchecked."""
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "the model wrote 0 to 15\nof its own tests",
                "the model wrote a number of\nof its own tests",
            ),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("states no range", " ".join(problems))

    def test_a_wrong_median_in_the_table_is_reported(self):
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        self.assertIn("| `A-full` | 6 | 7.5 | 3-14 |", text)
        report.write_text(
            text.replace("| `A-full` | 6 | 7.5 | 3-14 |", "| `A-full` | 6 | 9.5 | 3-14 |"),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("median 9.5", " ".join(problems))

    def test_a_wrong_range_in_the_table_is_reported(self):
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| `A-full` | 6 | 7.5 | 3-14 |", "| `A-full` | 6 | 7.5 | 2-20 |"),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("ranges 2-20", " ".join(problems))

    def test_a_missing_table_row_is_reported(self):
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| `C-minimal` | 6 | 4.0 | 0-15 |", ""),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("no row for C-minimal", " ".join(problems))

    def test_a_wrong_run_count_in_the_table_is_reported(self):
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| `B-domain` | 6 | 7.0 | 3-14 |", "| `B-domain` | 5 | 7.0 | 3-14 |"),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("5 runs", " ".join(problems))

    def test_a_missing_table_is_reported(self):
        """A table that vanishes cannot leave its numbers unchecked."""
        tree = self._tree()
        report = self._report(tree)
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "#### The finer measurement: the model's own tests",
                "#### The finer measuremenx",
            ),
            encoding="utf-8",
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("no finer-metric table", " ".join(problems))

    def test_runs_without_the_metric_are_reported(self):
        """A metric that was never measured is not a metric with no spread."""
        tree = self._tree()
        runs = tree / "research/agent-text-ablation-2026-12/runs"
        documents = json.loads((runs / "ablation.raw.json").read_text(encoding="utf-8"))
        for document in documents:
            (document.get("notes") or {}).get("graded", {}).pop(
                "model_tests_written", None
            )
        (runs / "ablation.raw.json").write_text(
            json.dumps(documents), encoding="utf-8"
        )
        problems = measurements.finer_metric_drift(tree)
        self.assertTrue(problems)
        self.assertIn("carry no model_tests_written", " ".join(problems))


class FinerMetricOverlapTests(unittest.TestCase):
    """Section 4.2's claim about the arms' OVERLAP must match the runs.

    The section says the two distributions overlap and then says how:
    "the maximum of `C-minimal` (15) is above **every** catalogue run".
    That qualifier is a claim about the data, not a turn of phrase, and
    the report got it wrong: it said "above every catalogue run **but
    one**" when the runs say above every one of them.  A reader who
    took the qualifier at face value would have been told the arms
    overlap more than they do.

    The check is here so the qualifier cannot drift again, and the
    control is here so the check cannot pass silently.
    """

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-overlap-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = directory / "research/agent-text-ablation-2026-12/runs"
        runs.mkdir(parents=True, exist_ok=True)
        source = ROOT / "research/agent-text-ablation-2026-12/runs/ablation.raw.json"
        shutil.copy2(source, runs / "ablation.raw.json")
        return directory

    def _plant(self, tree: Path, replacement: str) -> None:
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        planted = re.sub(
            r"is above\s+\*\*every\*\* catalogue run", replacement, text
        )
        self.assertNotEqual(planted, text, "the plant did not apply")
        report.write_text(planted, encoding="utf-8")

    def test_the_real_tree_has_no_overlap_drift(self):
        self.assertEqual(measurements._finer_metric_overlap_drift(ROOT), [])

    def test_the_hedged_claim_is_reported(self):
        """The control: the defect this check was written for.

        "above every catalogue run but one" is what the report said;
        the runs say above every one of them.
        """
        tree = self._tree()
        self._plant(tree, "is above every catalogue run but one")
        problems = measurements._finer_metric_overlap_drift(tree)
        self.assertTrue(problems, "the hedged claim was not reported")
        self.assertIn("but 1", " ".join(problems))

    def test_a_different_hedge_is_reported(self):
        tree = self._tree()
        self._plant(tree, "is above every catalogue run but two")
        problems = measurements._finer_metric_overlap_drift(tree)
        self.assertTrue(problems, "the hedged claim was not reported")
        self.assertIn("but 2", " ".join(problems))

    def test_the_claim_is_read_across_a_line_break(self):
        """The report wraps its prose, and the claim spans the break.

        A pattern that required the phrase on one line would not match
        the report's own wording -- and would pass silently, which is
        the failure mode this module now treats as a defect.
        """
        tree = self._tree()
        self._plant(tree, "is above\n**every** catalogue run")
        self.assertEqual(measurements._finer_metric_overlap_drift(tree), [])


class SectionLookupTests(unittest.TestCase):
    """The section lookup must find every heading shape the report has.

    The report numbers its subsections `4.1`, `4.2`, `4.3` -- two
    digits after the dot.  The lookup stripped only `4.`-shaped
    numbers, so no check could find a `###` subsection numbered with
    two digits, and a check that cannot find its section silently
    reports nothing.
    """

    def test_a_two_digit_subsection_is_found(self):
        section = measurements._section(
            measurements._report_text(ROOT),
            "The finer metric: the score's escape route",
        )
        self.assertIn("Mann", section)

    def test_a_generated_subsection_is_found(self):
        section = measurements._section(
            measurements._report_text(ROOT),
            "The finer measurement: the model's own tests",
        )
        self.assertIn("| `A-full` | 6 | 7.5 |", section)

    def test_a_single_digit_section_is_still_found(self):
        section = measurements._section(
            measurements._report_text(ROOT), "What was pruned"
        )
        self.assertIn("**Total**", section)

    def test_an_unchaptered_heading_is_still_found(self):
        section = measurements._section(
            measurements._report_text(ROOT), "Which documents were never opened"
        )
        self.assertIn("northstar-verify", section)

    def test_a_missing_section_is_empty(self):
        section = measurements._section(
            measurements._report_text(ROOT), "A heading that is not there"
        )
        self.assertEqual(section, "")


class SilentPassTests(unittest.TestCase):
    """**No check may pass silently.**

    This is the audit's recurring failure mode, caught three times in
    its own instrument: a presence check standing in for a completeness
    check, a regex that could not match the report's own wrapped prose,
    and a section lookup that could not find the section.  Each had the
    same shape -- the check's *failure mode was silence*.  A check that
    reports "no problems" because it found nothing to look at is
    indistinguishable from a check that passed.

    So every check is pointed at a report whose section has been
    renamed, and each one must COMPLAIN.  A check that goes quiet is a
    defect, and this test is what makes it a defect rather than a
    surprise.
    """

    #: The checks, and the section each one reads.
    CHECKS = (
        ("leak_audit_drift", "Which documents were never opened"),
        ("scorecard_drift", "The scorecard"),
        ("scorecard_columns_drift", "The scorecard"),
        ("saturation_drift", "The result, and what it does"),
        ("finer_metric_drift", "The result, and what it does"),
        ("condition_drift", "The conditions"),
        ("classification_total_drift", "The classification is per LINE"),
        ("classification_drift", "The classification is per LINE"),
        ("inventory_table_drift", "The inventory"),
        ("gitignore_count_drift", "The result, and what it does and does not say"),
        ("pruning_drift", "What was pruned"),
        ("pruning_before_drift", "What was pruned"),
        ("pruning_breakdown_drift", "The finding the measurement produced"),
        ("total_drift", "What was pruned"),
        ("suite_count_drift", "Test results"),
        ("repository_total_drift", "Test results"),
        ("snapshot_path_drift", "The conditions"),
        ("diff_scope_drift", "Test results"),
        ("component_scope_count_drift", "Test results"),
    )

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-silent-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = directory / "research/agent-text-ablation-2026-12/runs"
        runs.mkdir(parents=True, exist_ok=True)
        source = ROOT / "research/agent-text-ablation-2026-12/runs/ablation.raw.json"
        shutil.copy2(source, runs / "ablation.raw.json")
        for relative in (
            "CLAUDE.md",
            "skills/security-audit/SKILL.md",
            ".claude/skills/northstar-batch/SKILL.md",
            ".claude/skills/northstar-verify/SKILL.md",
            "examples/demo/workspace/AGENTS.md",
            "examples/demo/workspace/.northstar/skills/demo-orientation/SKILL.md",
            "examples/demo/workspace/.northstar/agents/summariser.md",
        ):
            target = directory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        harness = ROOT / "research/agent-text-ablation-2026-12"
        if harness.is_dir():
            shutil.copytree(
                harness,
                directory / "research/agent-text-ablation-2026-12",
                dirs_exist_ok=True,
            )
        # The suite-count check reads the test FILES the results table
        # names, and checks that the component suite is a directory that
        # holds tests.  A tree without them would make the check
        # complain about suites that are really there, and the
        # "the real tree is quiet" half of this test would fail for a
        # reason that has nothing to do with the report.
        for relative in _SUITES_THE_RESULTS_TABLE_NAMES():
            target = directory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        # The repository-total check DERIVES the suite's size from the
        # test FILES, not from the rows the table names.  So the tree
        # needs every test file the runner's own pattern selects, or
        # the derivation sees a subset and the sweep's "the real tree
        # is quiet" half fails for a reason that has nothing to do with
        # the report.
        tests = directory / "tests"
        tests.mkdir(parents=True, exist_ok=True)
        for source in sorted((ROOT / "tests").glob("test_*.py")):
            shutil.copy2(source, tests / source.name)
        component = directory / "components" / "northstar-agent-runtime" / "tests"
        component.mkdir(parents=True, exist_ok=True)
        (component / "test_placeholder.py").write_text(
            "class TestPlaceholder:\n    def test_placeholder(self):\n        pass\n",
            encoding="utf-8",
        )
        return directory

    def test_no_check_is_silent_when_its_section_is_gone(self):
        for name, heading in self.CHECKS:
            with self.subTest(check=name):
                tree = self._tree()
                report = tree / measurements.REPORT
                text = report.read_text(encoding="utf-8")
                # A check may look in more than one place, so every
                # heading it could read is renamed -- otherwise the
                # check finds the other one and the probe proves
                # nothing.
                for candidate in measurements.SECTIONS_A_CHECK_READS:
                    text = text.replace(candidate, "RENAMED " + candidate)
                report.write_text(text, encoding="utf-8")
                problems = getattr(measurements, name)(tree)
                self.assertTrue(
                    problems,
                    "%s reported nothing when its section was renamed" % name,
                )

    def test_the_real_tree_is_quiet(self):
        tree = self._tree()
        for name, _heading in self.CHECKS:
            with self.subTest(check=name):
                self.assertEqual(getattr(measurements, name)(tree), [])

    #: Checks that are wired into ``all_problems`` but cannot be
    #: triggered by RENAMING A SECTION, and so are not in the sweep.
    #:
    #: ``component_diff_drift`` compares the report's claim against a
    #: real ``git diff`` of the real repository: the claim can only be
    #: contradicted by a branch that actually changed a component, so
    #: the probe cannot plant it.  ``harness_duplicate_definitions``
    #: is structural: it needs a duplicate definition PLANTED in a
    #: harness module, and a renamed heading cannot create one.
    #: ``snapshot_commit_is_in_history`` is structural in the same way:
    #: it compares the commit the report names against the branch's
    #: real history, so contradicting it means naming a commit that is
    #: not an ancestor of HEAD -- a rename cannot do that.  Each has its
    #: own control in its own test class.
    #:
    #: They are listed here so that the invariant below can be exact:
    #: every wired check is either swept or explicitly exempt, and
    #: every swept check is wired.
    NOT_SWEEPABLE = (
        "component_diff_drift",
        "harness_duplicate_definitions",
        "snapshot_commit_is_in_history",
    )

    def test_every_check_in_the_sweep_is_wired_into_all_problems(self):
        """**A check the CI entry point never calls is a check CI never runs.**

        `all_problems` is what `tests/agent_text_measurements.py`
        executes, and CI runs that script.  `snapshot_path_drift` was
        in the sweep above but NOT in `all_problems`, so the drift it
        was written to catch -- the report naming a snapshot path that
        is not in the delivery -- passed CI silently.

        The two lists are the same instrument's two halves, so they
        are held to each other: a check in the sweep must be wired, and
        a check that is wired must be in the sweep or explicitly
        exempt.  This is the third instance of the same failure mode
        in this module, and it is the one the previous two were about.
        """
        import inspect

        source = inspect.getsource(measurements.all_problems)
        wired = set(re.findall(r"problems\.extend\((\w+)\(", source))
        swept = {name for name, _heading in self.CHECKS}
        exempt = set(self.NOT_SWEEPABLE)
        self.assertEqual(
            swept - wired,
            set(),
            "these checks are in the silent-pass sweep but are not "
            "wired into all_problems, so CI never runs them: %s"
            % sorted(swept - wired),
        )
        self.assertEqual(
            wired - swept - exempt,
            set(),
            "these checks are wired into all_problems but are neither "
            "in the silent-pass sweep nor listed as not sweepable: %s"
            % sorted(wired - swept - exempt),
        )
        for name in exempt:
            with self.subTest(check=name):
                self.assertIn(
                    name,
                    wired,
                    "%s is listed as not sweepable but is not wired "
                    "into all_problems either" % name,
                )


class LeakAuditDriftTests(unittest.TestCase):
    """The leak-audit table's open counts must match the recorded runs.

    The leak audit is the audit's only DISCRIMINATING measurement -- the
    score saturated at 100.0 in all eighteen runs, so the open counts
    are what the experiment actually established.  After the harness
    fix they are a claim about the MODEL: with the skills genuinely
    present, the model reached for two of them on the security task.

    A hand-typed open count is therefore a claim about the model, and it
    has to be recomputable from the raw file's own ``opened_skills``
    notes.  This window found one that was not: the prose said
    ``.gitignore`` was opened "once, in one run" when the runs open it
    twice.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-leak-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = ROOT / measurements.RUNS
        if not runs.is_dir():
            self.skipTest("the recorded runs are not in this checkout")
        shutil.copytree(runs, directory / measurements.RUNS)
        return directory

    def test_the_real_tree_has_no_leak_drift(self):
        self.assertEqual(measurements.leak_audit_drift(ROOT), [])

    def test_the_table_is_read(self):
        """The guard must actually find the table, or it checks nothing."""
        section = measurements._section(
            measurements._report_text(ROOT), "Which documents were never opened"
        )
        rows = measurements._leak_rows(section)
        self.assertTrue(rows, "the leak-audit table was not found")
        paths = [path for path, _ in rows]
        self.assertIn(".northstar/skills/security-audit/SKILL.md", paths)

    def test_a_wrong_open_count_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `.northstar/skills/security-audit/SKILL.md` (repo copy at "
                "`skills/security-audit/SKILL.md`) | catalogue row | 3/18",
                "| `.northstar/skills/security-audit/SKILL.md` (repo copy at "
                "`skills/security-audit/SKILL.md`) | catalogue row | 1/18",
            ),
            encoding="utf-8",
        )
        problems = measurements.leak_audit_drift(tree)
        self.assertTrue(problems, "the wrong open count was not reported")
        joined = " ".join(problems)
        self.assertIn("security-audit", joined)
        self.assertIn("1", joined)

    def test_a_skill_that_was_never_opened_cannot_be_stated_as_opened(self):
        """The control: a skill opened 0 times cannot be stated as 3."""
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `.northstar/skills/northstar-verify/SKILL.md` (repo copy at "
                "`.claude/skills/northstar-verify/SKILL.md`) | catalogue row | "
                "**never** (0/18)",
                "| `.northstar/skills/northstar-verify/SKILL.md` (repo copy at "
                "`.claude/skills/northstar-verify/SKILL.md`) | catalogue row | "
                "3/18",
            ),
            encoding="utf-8",
        )
        problems = measurements.leak_audit_drift(tree)
        self.assertTrue(problems, "a never-opened skill was stated as opened")
        self.assertIn("northstar-verify", " ".join(problems))


class GitignoreCountDriftTests(unittest.TestCase):
    """The `.gitignore` count in §4 must match the recorded runs.

    This is the one discrepancy this window found in the RE-RUN's prose:
    the rewritten section said the `C-minimal` arm "opened `.gitignore`
    once, in one run" when the recorded runs open it twice.  The guard
    exists so that the count cannot drift again, and so that the next
    reader can check it without running the harness.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-gitignore-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = ROOT / measurements.RUNS
        if not runs.is_dir():
            self.skipTest("the recorded runs are not in this checkout")
        shutil.copytree(runs, directory / measurements.RUNS)
        return directory

    def test_the_real_tree_has_no_gitignore_drift(self):
        self.assertEqual(measurements.gitignore_count_drift(ROOT), [])

    def test_a_wrong_gitignore_count_is_reported(self):
        """The defect this window found, planted back."""
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "opened `.gitignore` in **two** of its six runs",
                "opened `.gitignore` in **one** of its six runs",
            ),
            encoding="utf-8",
        )
        problems = measurements.gitignore_count_drift(tree)
        self.assertTrue(problems, "the wrong .gitignore count was not reported")
        joined = " ".join(problems)
        self.assertIn("gitignore", joined)
        self.assertIn("1", joined)
        self.assertIn("2", joined)

    def test_the_count_is_read_from_the_prose(self):
        """The guard must find the sentence, or it checks nothing."""
        section = measurements._section(
            measurements._report_text(ROOT),
            "The result, and what it does and does not say",
        )
        self.assertIn(".gitignore", section)
        self.assertEqual(measurements.gitignore_count_drift(ROOT), [])


class RepositoryTotalDriftTests(unittest.TestCase):
    """The repository suite's own TOTAL must be checked, not trusted.

    The verification window found the gap this class closes
    (§13.10, item 4).  The results table states the repository's test
    total in a row whose suite is a DIRECTORY, ``tests/``.  And
    ``suite_count_drift`` SKIPS a directory row: a component suite's
    count is "measured, not derived", so the check only verifies the
    directory holds tests.

    That reasoning is right for a COMPONENT, whose count depends on
    what ``unittest discover`` resolves.  It is wrong for the
    repository's OWN suite, whose total IS derivable: it is the sum of
    the ``test`` methods in ``tests/test_*.py``, and the AST can count
    them exactly.

    So the total was stated, and checked by nothing.  A test added
    anywhere in ``tests/`` would move the real total and leave the
    report's number where it was -- silently, because the row that
    would have caught it was skipped.

    The guard DERIVES the total and holds the report to it.  It does
    not guess the counting rule: the rule is stated in the report, so
    the report can be checked against it.
    """

    def _state_total(self, tree: Path, total: int) -> None:
        """Rewrite the report's repository total to ``total``."""
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        stated = measurements._stated_repository_total(text)
        self.assertIsNotNone(stated)
        report.write_text(
            text.replace("%d tests" % stated, "%d tests" % total, 1),
            encoding="utf-8",
        )

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-repo-total-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        # The guard derives the total from the test FILES, so the
        # throwaway tree needs them.
        tests = directory / "tests"
        tests.mkdir(parents=True, exist_ok=True)
        for source in sorted((ROOT / "tests").glob("test_*.py")):
            shutil.copy2(source, tests / source.name)
        return directory

    def test_the_derived_total_equals_the_measured_total(self):
        """Derived and MEASURED must be the same number.

        The guard's whole claim is that the repository's total is
        *derivable* -- that the number the report states can be
        computed from the source rather than merely observed.  That
        claim is only worth anything if the derivation agrees with
        what the runner actually collects, so the agreement is
        measured here rather than asserted in prose.

        ``unittest discover`` is the runner CI uses, and it is the
        measurement that matters: if the derivation counted a
        different set of tests than the runner runs, the guard would
        be checking the report against a number CI never produces.
        """
        import unittest as unittest_module

        loader = unittest_module.TestLoader()
        suite = loader.discover(str(ROOT / "tests"), pattern=measurements.TEST_FILE_PATTERN)

        def _count(node) -> int:
            total = 0
            for item in node:
                if isinstance(item, unittest_module.TestSuite):
                    total += _count(item)
                else:
                    total += 1
            return total

        measured = _count(suite)
        derived, broken = measurements._repository_test_total(ROOT)
        self.assertEqual(broken, [])
        self.assertIsNotNone(derived)
        self.assertEqual(
            derived,
            measured,
            "the derived total (%d) and the measured total (%d) disagree, "
            "so the derivation is not counting what the runner runs"
            % (derived, measured),
        )

    def test_the_derivation_uses_the_runners_own_pattern(self):
        """The derivation must count the files CI actually runs.

        The repository's test total is derived by globbing
        ``tests/test_*.py``.  That glob is a COPY of the pattern CI
        runs with, and a copy that drifts from its source is the exact
        defect class this module exists to catch -- with the copy in
        the guard rather than in the report.

        So the pattern is pinned to the workflow that runs it.  If CI
        ever selects a different set of files, this fails rather than
        leaving the derivation counting a suite CI does not run.
        """
        workflow = ROOT / ".github/workflows/test.yml"
        self.assertTrue(workflow.is_file(), "the CI workflow is not in the tree")
        text = workflow.read_text(encoding="utf-8")
        self.assertIn(
            "unittest discover -s tests -p '%s'" % measurements.TEST_FILE_PATTERN,
            text,
            "the CI runner no longer selects test files with the "
            "pattern this guard derives its total from: %r"
            % measurements.TEST_FILE_PATTERN,
        )
        # And the derivation must actually use that pattern.
        files = measurements._repository_test_files(ROOT)
        self.assertTrue(files, "the derivation selected no files at all")
        for path in files:
            self.assertTrue(
                path.name.startswith("test_"),
                "the derivation selected a file the runner would not: %s" % path,
            )

    def test_the_real_tree_has_no_total_drift(self):
        self.assertEqual(measurements.repository_total_drift(ROOT), [])

    def test_the_derived_total_is_the_real_total(self):
        """The derivation must produce the number the report states.

        This is the control for the guard: if the derivation were
        wrong, the guard would be comparing the report against a wrong
        number, and the two would agree while both were wrong.
        """
        derived, broken = measurements._repository_test_total(ROOT)
        self.assertEqual(broken, [], "the derivation could not read every file")
        self.assertIsNotNone(derived, "the total could not be derived")
        self.assertGreater(derived, 0, "the derivation found no tests at all")
        text = measurements._report_text(ROOT)
        stated = measurements._stated_repository_total(text)
        self.assertIsNotNone(stated, "the report states no repository total")
        self.assertEqual(
            derived,
            stated,
            "the derived total (%d) and the stated total (%d) disagree"
            % (derived, stated),
        )

    def test_a_wrong_total_is_reported(self):
        """The defect this class exists to catch, planted back."""
        tree = self._tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        stated = measurements._stated_repository_total(text)
        self.assertIsNotNone(stated)
        planted = text.replace(
            "%d tests" % stated, "%d tests" % (stated + 1), 1
        )
        self.assertNotEqual(planted, text, "the plant did not match the report")
        report.write_text(planted, encoding="utf-8")
        problems = measurements.repository_total_drift(tree)
        self.assertTrue(problems, "the wrong repository total was not reported")
        joined = " ".join(problems)
        self.assertIn(str(stated + 1), joined)

    def test_a_test_added_to_the_tree_moves_the_total(self):
        """Non-vacuity control: the guard must FAIL when a test lands.

        The failure mode this guards against is silent: a test is added
        to ``tests/``, the real total moves, and the report's number
        does not.  So the control starts from a tree whose report states
        the RIGHT total -- quiet -- adds a test file, and requires the
        guard to complain.

        Starting from a quiet tree is what makes this non-vacuous: a
        guard that always complained would pass this control too, and
        so would one that never derived anything.  The assertion is
        that the verdict flips because of the added file and nothing
        else.
        """
        tree = self._tree()
        # Make the tree QUIET: state the total the tree actually has.
        derived, broken = measurements._repository_test_total(tree)
        self.assertEqual(broken, [])
        self.assertIsNotNone(derived)
        self._state_total(tree, derived)
        self.assertEqual(
            measurements.repository_total_drift(tree),
            [],
            "the control tree could not be made quiet, so the rest of "
            "this test would prove nothing",
        )

        added = tree / "tests/test_b173_added.py"
        added.write_text(
            "import unittest\n\n\n"
            "class AddedTests(unittest.TestCase):\n"
            "    def test_added(self):\n"
            "        pass\n",
            encoding="utf-8",
        )
        moved, broken = measurements._repository_test_total(tree)
        self.assertEqual(broken, [])
        self.assertEqual(
            moved,
            derived + 1,
            "adding a test file did not move the derived total",
        )
        problems = measurements.repository_total_drift(tree)
        self.assertTrue(
            problems,
            "adding a test to the tree did not move the guard's verdict",
        )
        joined = " ".join(problems)
        self.assertIn(str(derived), joined)
        self.assertIn(str(moved), joined)
        self.assertNotIn("parse", joined)

    def test_a_total_that_is_not_stated_is_reported(self):
        """A report that stops stating the total cannot be checked.

        The check's failure mode must never be silence: if the report
        drops the number, the guard has to say so rather than quietly
        pass on a claim that is no longer there.
        """
        tree = self._tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        stated = measurements._stated_repository_total(text)
        self.assertIsNotNone(stated)
        report.write_text(
            text.replace("%d tests" % stated, "some tests", 1),
            encoding="utf-8",
        )
        problems = measurements.repository_total_drift(tree)
        self.assertTrue(problems, "the missing total was not reported")
        self.assertIn("no repository test total", " ".join(problems))

    def test_a_test_file_that_does_not_parse_is_reported(self):
        """An unparseable test file makes the total underivable.

        A guard that counted an unreadable file as an empty one would
        call a broken file a file with no tests, and the total it
        derived would be wrong in a way no reader could see.
        """
        tree = self._tree()
        (tree / "tests/test_b173_broken.py").write_text(
            "def broken(:\n", encoding="utf-8"
        )
        problems = measurements.repository_total_drift(tree)
        self.assertTrue(problems, "an unparseable test file was not reported")
        self.assertIn("do not parse", " ".join(problems))
        self.assertIn("test_b173_broken.py", " ".join(problems))


class SnapshotCommitHistoryTests(unittest.TestCase):
    """The commit the report names must be one the BRANCH carries.

    The verification window found this by verifying the delivery the way
    the parent receives it: it built the bundle, cloned it, and ran the
    suite in the clone.  Seven tests failed, all with the same message
    -- "the report names no commit for the pre-pruning snapshot" -- and
    the reason was that the report named ``80d8eef6``, which carries
    the snapshot's blobs but lives on another branch.

    The working tree passed.  The working tree's object store holds
    every branch's objects, so the commit was there and the check was
    satisfied by an object the DELIVERY does not contain.  A bundle
    carries one branch's history.

    So the defect was invisible to every check in the module and to
    every run in the working tree, and it made the delivery red.  These
    tests pin the distinction the guard makes: "the object exists
    somewhere on this machine" is not "the branch carries it".
    """

    def _tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-snapshot-commit-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        return directory

    def _plant(self, tree: Path, sha: str) -> None:
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        match = re.search(
            r"byte-identical to commit `(?P<sha>[0-9a-f]{7,40})`", text
        )
        self.assertIsNotNone(match, "the report names no commit to replace")
        report.write_text(
            text.replace(match.group("sha"), sha, 1), encoding="utf-8"
        )

    def test_the_real_tree_names_a_commit_in_its_history(self):
        self.assertEqual(measurements.snapshot_commit_is_in_history(ROOT), [])

    def test_the_named_commit_is_an_ancestor_of_head(self):
        """The control for the guard: the commit the report names.

        Without this, the guard could pass because it never looks at
        anything -- the failure mode this module exists to catch.  The
        commit the report names must be one the branch's history
        carries, which is the property the whole guard is about.
        """
        text = measurements._report_text(ROOT)
        match = re.search(
            r"byte-identical to commit `(?P<sha>[0-9a-f]{7,40})`", text
        )
        self.assertIsNotNone(match, "the report names no commit")
        sha = match.group("sha")
        result = subprocess.run(
            ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", sha, "HEAD"],
            capture_output=True,
            timeout=120,
        )
        self.assertEqual(
            result.returncode,
            0,
            "the commit the report names (%s) is not in this branch's "
            "history" % sha,
        )

    def test_a_commit_outside_the_branch_history_is_reported(self):
        """The defect this class exists to catch, planted back.

        ``80d8eef6`` is the commit the report used to name.  It is not
        an ancestor of HEAD, which is exactly the condition that made
        the delivery red.

        The assertion is on the phrase that holds in BOTH trees.  The
        commit may or may not be in the local object store -- it is on
        another branch, so a working tree that has fetched that branch
        has it and a clone of the delivery does not -- and the guard
        says which of the two it found.  The part that does not vary is
        that the commit is NOT in this branch's history, and that is
        what the guard must say either way.
        """
        tree = self._tree()
        self._plant(tree, "80d8eef6")
        problems = measurements.snapshot_commit_is_in_history(tree)
        self.assertTrue(
            problems,
            "a commit that is not in the branch's history was not reported",
        )
        joined = " ".join(problems)
        self.assertIn("80d8eef6", joined)
        self.assertIn("not in this branch's history", joined)

    def test_a_commit_that_does_not_exist_at_all_is_reported(self):
        tree = self._tree()
        self._plant(tree, "0" * 40)
        problems = measurements.snapshot_commit_is_in_history(tree)
        self.assertTrue(problems, "a commit that does not exist was not reported")
        joined = " ".join(problems)
        self.assertIn("not in this branch's history", joined)
        self.assertIn("does not exist in this repository at all", joined)

    def test_a_report_that_names_no_commit_is_reported(self):
        """The check must not go quiet when it finds nothing to read."""
        tree = self._tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            re.sub(
                r"byte-identical to commit `(?P<sha>[0-9a-f]{7,40})`",
                "byte-identical to the pre-pruning tree",
                text,
            ),
            encoding="utf-8",
        )
        problems = measurements.snapshot_commit_is_in_history(tree)
        self.assertTrue(problems, "a report naming no commit was not reported")
        self.assertIn("names no commit", " ".join(problems))

    def test_the_check_is_wired_into_all_problems(self):
        """A check the CI entry point never calls is a check CI never runs.

        This is the defect class §11.7 recorded: a check present in the
        test list but absent from ``all_problems`` proves nothing,
        because CI never runs it.
        """
        import inspect

        source = inspect.getsource(measurements.all_problems)
        self.assertIn(
            "problems.extend(snapshot_commit_is_in_history(",
            source,
            "the snapshot-commit guard is not wired into all_problems, so "
            "CI never runs it",
        )


class SuiteCountDriftTests(unittest.TestCase):
    """The results table's per-suite test counts must be the real counts.

    The row for ``tests/agent_text_measurements.py`` claimed "52 tests":
    the wrong number, and the wrong file -- that module is the CHECK
    SCRIPT, not a test file.  A hand-typed test count is the same defect
    class as a hand-typed byte count, and it rots the same way.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-suite-count-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        for relative in _SUITES_THE_RESULTS_TABLE_NAMES():
            target = directory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        # The component suite is a DIRECTORY row.  The check verifies that
        # the directory holds tests, so the tree needs one -- a single
        # file is enough, and the real component's whole tracked tree is
        # not copied just to satisfy a presence check.  (An earlier
        # version of this comment carried the component's file COUNT.
        # A hand-typed count drifts, and a drifted count is a claim that
        # lies, so the count is gone and the reason stays.)
        component = directory / "components" / "northstar-agent-runtime" / "tests"
        component.mkdir(parents=True, exist_ok=True)
        (component / "test_placeholder.py").write_text(
            "class TestPlaceholder:\n    def test_placeholder(self):\n        pass\n",
            encoding="utf-8",
        )
        return directory

    def test_the_real_tree_has_no_suite_count_drift(self):
        self.assertEqual(measurements.suite_count_drift(ROOT), [])

    def test_the_throwaway_trees_are_built_from_the_report(self):
        """The list of suites to copy is READ, not written beside it.

        The defect this slice found: the two throwaway trees listed the
        test files to copy by hand, and when the report gained a row --
        ``tests/test_duplicate_definitions.py`` -- the hand-written list
        did not follow.  The sweep's "the real tree is quiet" half then
        failed in a FRESH WORKTREE and passed in the working tree,
        because the working tree is the one with the real file in it.

        That is this module's own defect class -- a copy that drifts
        from its source -- with the copy in the TEST rather than in the
        report.  So the list is derived from the report, and this test
        pins that the derivation covers every suite the table names.
        """
        named = _SUITES_THE_RESULTS_TABLE_NAMES()
        text = measurements._report_text(ROOT)
        section = measurements._section(text, "Test results")
        rows = re.findall(r"^\|\s*`([^`]+)`\s*\|", section, re.MULTILINE)
        expected = [
            name for name in rows if name.startswith("tests/") and name.endswith(".py")
        ]
        self.assertEqual(
            named,
            expected,
            "the derived list does not match the suites the report names",
        )
        for name in expected:
            self.assertTrue(
                (ROOT / name).is_file(),
                "the report names %s, which is not in the tree" % name,
            )

    def test_a_report_row_for_a_missing_suite_is_reported(self):
        """Non-vacuity control for the row list.

        If the derivation were broken -- reading the wrong section, or
        the wrong rows -- the sweep would go quiet about a missing
        suite.  This plants a row for a suite that is not in the tree
        and requires the check to complain.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        # The row has to go INSIDE the table: a row appended after the
        # table is not in the section the check reads, and a plant that
        # lands outside the claim proves nothing.
        # The row is DERIVED from the report, not written here: a
        # hard-coded count rots the moment a test is added, which is
        # the very defect this class exists to catch -- and did, in
        # the copy that sat in this line.
        match = re.search(
            r"^\| `tests/test_duplicate_definitions\.py` \| OK — \d+ tests \|$",
            text,
            re.MULTILINE,
        )
        self.assertIsNotNone(match, "the results table row moved")
        marker = match.group(0)
        report.write_text(
            text.replace(
                marker,
                marker + "\n| `tests/test_b173_absent.py` | OK — 3 tests |",
            ),
            encoding="utf-8",
        )
        problems = measurements.suite_count_drift(tree)
        self.assertTrue(problems, "a suite that is not in the tree was not reported")
        self.assertIn("absent", " ".join(problems))

    #: The row this class plants into.  Its count is READ from the
    #: report rather than written here: a hard-coded count is a claim
    #: about a file that rots the moment a test is added, which is the
    #: very defect this class exists to catch.
    ROW = "| `tests/test_agent_text_measurements.py` | OK — {count} tests |"

    def _row(self, count: int) -> str:
        return self.ROW.format(count=count)

    def _current_count(self) -> int:
        """The count the report states for this suite, read from it."""
        text = (ROOT / measurements.REPORT).read_text(encoding="utf-8")
        match = re.search(
            r"\| `tests/test_agent_text_measurements\.py` \| OK — (\d+) tests \|",
            text,
        )
        self.assertIsNotNone(match, "the report states no count for the guard suite")
        return int(match.group(1))

    def test_a_wrong_test_count_is_reported(self):
        """The defect this window found, planted back."""
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        current = self._current_count()
        report.write_text(
            text.replace(
                self._row(current),
                self._row(52),
            ),
            encoding="utf-8",
        )
        problems = measurements.suite_count_drift(tree)
        self.assertTrue(problems, "the wrong test count was not reported")
        joined = " ".join(problems)
        self.assertIn("52", joined)
        self.assertIn(str(current), joined)

    def test_a_suite_that_is_not_in_the_tree_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        current = self._current_count()
        report.write_text(
            text.replace(
                self._row(current),
                "| `tests/test_agent_text_nonexistent.py` | OK — %d tests |" % current,
            ),
            encoding="utf-8",
        )
        problems = measurements.suite_count_drift(tree)
        self.assertTrue(problems, "a suite that is not in the tree was not reported")
        self.assertIn("nonexistent", " ".join(problems))

    def test_the_check_script_is_not_counted_as_a_test_file(self):
        """The check module is a SCRIPT; naming it as a suite is wrong.

        This is the other half of the defect: the row named
        ``tests/agent_text_measurements.py`` -- the check script, which
        has no test methods at all -- rather than the test file that
        exercises it.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "| `tests/agent_text_measurements.py` | OK |",
                "| `tests/agent_text_measurements.py` | OK — 7 tests |",
            ),
            encoding="utf-8",
        )
        problems = measurements.suite_count_drift(tree)
        self.assertTrue(problems, "the check script was counted as a suite")
        self.assertIn("agent_text_measurements.py", " ".join(problems))


class SnapshotPathDriftTests(unittest.TestCase):
    """The report must name the snapshot the harness actually reads.

    The report said the conditions are built from
    ``.poteto-scratch/textsets/`` -- the audit's untracked scratch tree,
    which is not in the delivery.  The harness reads the shipped copy
    under ``research/``.  A reader following the report's path would
    find nothing.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-snapshot-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        harness = ROOT / "research" / "agent-text-ablation-2026-12"
        if not harness.is_dir():
            self.skipTest("the shipped harness is not in this checkout")
        shutil.copytree(
            harness, directory / "research" / "agent-text-ablation-2026-12"
        )
        return directory

    def test_the_real_tree_has_no_snapshot_drift(self):
        self.assertEqual(measurements.snapshot_path_drift(ROOT), [])

    def test_the_stale_scratch_path_is_reported(self):
        """The defect this window found, planted back."""
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "research/agent-text-ablation-2026-12/textsets/`",
                ".poteto-scratch/textsets/`",
            ),
            encoding="utf-8",
        )
        problems = measurements.snapshot_path_drift(tree)
        self.assertTrue(problems, "the stale snapshot path was not reported")
        joined = " ".join(problems)
        self.assertIn(".poteto-scratch/textsets", joined)
        self.assertIn("research/agent-text-ablation-2026-12/textsets", joined)

    def test_a_report_that_names_no_snapshot_is_reported(self):
        """An ABSENT claim is a claim that cannot be checked.

        A check that stops checking when the claim is removed is a
        check whose failure mode is silence -- the failure mode this
        audit found in itself four times.
        """
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace(
                "research/agent-text-ablation-2026-12/textsets/`",
                "a snapshot of the repository's text`",
            ),
            encoding="utf-8",
        )
        problems = measurements.snapshot_path_drift(tree)
        self.assertTrue(problems, "an absent snapshot path was not reported")
        self.assertIn("does not name", " ".join(problems))


class ScorecardColumnDriftTests(unittest.TestCase):
    """The scorecard's blind-judge and instruction-token columns must hold.

    The scorecard's run count, median and mean were checked against the
    runs.  Its other two numeric columns were read by no guard, so a
    drift in either would have gone uncaught.
    """

    def _copy_tree(self) -> Path:
        directory = Path(tempfile.mkdtemp(prefix="agent-text-columns-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        (directory / measurements.REPORT).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / measurements.REPORT, directory / measurements.REPORT)
        runs = directory / measurements.RUNS
        runs.mkdir(parents=True, exist_ok=True)
        source = ROOT / "research/agent-text-ablation-2026-12/runs/ablation.raw.json"
        if not source.is_file():
            self.skipTest("the recorded runs are not in this checkout")
        shutil.copy2(source, runs / "ablation.raw.json")
        return directory

    def test_the_real_tree_has_no_column_drift(self):
        self.assertEqual(measurements.scorecard_columns_drift(ROOT), [])

    def test_a_wrong_judge_median_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| 94.0 | 1456 |", "| 88.0 | 1456 |"),
            encoding="utf-8",
        )
        problems = measurements.scorecard_columns_drift(tree)
        self.assertTrue(problems, "the wrong judge median was not reported")
        joined = " ".join(problems)
        self.assertIn("88.0", joined)
        self.assertIn("94.0", joined)

    def test_a_wrong_token_count_is_reported(self):
        tree = self._copy_tree()
        report = tree / measurements.REPORT
        text = report.read_text(encoding="utf-8")
        report.write_text(
            text.replace("| 94.0 | 1456 |", "| 94.0 | 9999 |"),
            encoding="utf-8",
        )
        problems = measurements.scorecard_columns_drift(tree)
        self.assertTrue(problems, "the wrong token count was not reported")
        joined = " ".join(problems)
        self.assertIn("9999", joined)
        self.assertIn("1456", joined)

    def test_an_arm_whose_runs_disagree_is_reported(self):
        """The arms differ only in their text, so their cost is fixed.

        A spread across an arm's runs means the arm was not what the
        report says it was.
        """
        tree = self._copy_tree()
        runs = tree / measurements.RUNS / "ablation.raw.json"
        documents = json.loads(runs.read_text(encoding="utf-8"))
        for document in documents:
            if document.get("condition") == "A-full":
                document["system_tokens"] = 4242
        runs.write_text(json.dumps(documents), encoding="utf-8")
        problems = measurements.scorecard_columns_drift(tree)
        self.assertTrue(problems, "a spread in an arm's token cost was not reported")
        self.assertIn("4242", " ".join(problems))


if __name__ == "__main__":
    unittest.main()
