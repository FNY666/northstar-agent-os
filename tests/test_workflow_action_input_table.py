"""The workflow-contract gate's ACTION-INPUT TABLE, held from outside the gate.

The gate's ``ACTION_INPUTS`` table is **hand-enumerated**: one row per
third-party action, read from that action's own ``action.yml`` at the
SHA the workflow pins.  That is the only way to know an action's
inputs offline -- but a hand-enumerated list covers what was there
when it was written and nothing else, and the rule that reads it says
**nothing** about an action it does not know.

Measured, before this rule (2026-12-15):

* the workflows used **thirteen** third-party actions and the table
  named **twelve**.  ``actions/setup-node`` was missing;
* a step that set ``node-verison: '22'`` (a misspelling) on that
  action was read as clean by **every** gate in the repository --
  the runner ignores an input the action does not declare, so the step
  installed the runner's default Node instead of 22;
* the table records the SHA it was **read at**, and nothing tied that
  to the SHA the workflow **pins**, so a workflow that moved to a
  different commit was checked against a table describing a different
  version of the action.

These tests are **external** (they do not call the gate's own
self-test) and **offline** (nothing here reaches the network).
"""

import importlib.util
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"


def _load(name: str, relative: str):
    path = REPO / relative
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError("no loader for %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _workflow_actions() -> dict[str, set[str]]:
    """Every third-party action the repository's workflows use.

    DERIVED from the tree, so a case can compare it against the
    gate's table without a hand-written list of its own.
    """
    found: dict[str, set[str]] = {}
    pattern = re.compile(
        r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})"
    )
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for line in path.read_text(encoding="utf-8").splitlines():
            match = pattern.search(line)
            if match is None:
                continue
            found.setdefault(match.group(1), set()).add(match.group(2))
    return found


class ActionTableCoverageTests(unittest.TestCase):
    """The table must cover every action the tree uses."""

    @classmethod
    def setUpClass(cls):
        cls.gate = _load(
            "ci_workflow_contracts_action_table", "scripts/check-ci-workflow-contracts.py"
        )

    def test_every_action_the_workflows_use_is_in_the_table(self):
        # The CONTROL for the CI-46 finding: the table must name every
        # action the workflows use, or every input rule is silent about
        # the ones it does not name.
        used = _workflow_actions()
        self.assertTrue(used, "no workflows use any action -- the tree changed")
        missing = sorted(a for a in used if a not in self.gate.ACTION_INPUTS)
        self.assertEqual(
            missing,
            [],
            "the gate's action-input table does not name %s, so every "
            "input rule is silent about it: an input the action does "
            "not declare is ignored by the runner and reported by "
            "nobody" % (missing,),
        )

    def test_the_setup_node_row_is_present(self):
        # The specific row whose absence was measured.
        self.assertIn(
            "actions/setup-node",
            self.gate.ACTION_INPUTS,
            "actions/setup-node is used by the workflows and must be in "
            "the table",
        )

    def test_the_setup_node_row_declares_the_inputs_upstream_declares(self):
        # The row was read from the action's own action.yml at the
        # pinned SHA.  These are the inputs that file declares; if the
        # row is edited, this must be edited with it.
        row = self.gate.ACTION_INPUTS["actions/setup-node"][1]
        for name in (
            "always-auth",
            "node-version",
            "node-version-file",
            "architecture",
            "check-latest",
            "registry-url",
            "scope",
            "token",
            "cache",
            "cache-dependency-path",
            "mirror",
            "mirror-token",
        ):
            self.assertIn(
                name, row, "the setup-node row does not declare %r" % name
            )

    def test_the_table_read_at_sha_matches_the_sha_the_workflows_pin(self):
        # The table records the SHA it was read at.  A row whose SHA is
        # not the one the workflow pins describes a DIFFERENT version of
        # that action, so it is a row whose inputs -- and whose REQUIRED
        # inputs -- are the wrong ones.
        used = _workflow_actions()
        drifted = []
        for action, shas in sorted(used.items()):
            row = self.gate.ACTION_INPUTS.get(action)
            if row is None:
                continue
            read_at = row[0]
            if shas != {read_at}:
                drifted.append((action, sorted(shas), read_at))
        self.assertEqual(
            drifted,
            [],
            "the table was read at a SHA the workflows do not pin: %s"
            % (drifted,),
        )

    def test_every_row_of_the_table_names_an_action_the_tree_uses(self):
        # The OTHER direction: a row for an action nobody uses is a row
        # that was read from upstream and never checked against
        # anything.  It is not an error -- a table may cover more than
        # the tree uses -- but it is worth knowing, so the report says
        # how many there are rather than failing on them.
        used = _workflow_actions()
        unused = sorted(a for a in self.gate.ACTION_INPUTS if a not in used)
        self.assertEqual(
            unused,
            [],
            "the table names actions no workflow uses: %s" % (unused,),
        )

    def test_a_local_reusable_workflow_is_not_a_missing_row(self):
        # A local reusable workflow has no upstream action.yml, so it
        # must not be reported as an action the table does not name.
        self.assertIsNone(
            self.gate.action_reference({"uses": "./.github/workflows/other.yml"}),
            "a local reusable workflow was read as a third-party action",
        )

    def test_a_container_reference_is_not_a_missing_row(self):
        # The DIGEST-PINNED form, which carries an `@`: this is the shape
        # that makes the prefix guard load-bearing rather than
        # redundant.  A container image is not a third-party action and
        # has no input table.
        self.assertIsNone(
            self.gate.action_reference(
                {"uses": "docker://alpine@sha256:" + "a" * 64}
            ),
            "a digest-pinned docker:// reference was read as a "
            "third-party action",
        )

    def test_a_tagged_container_reference_is_not_a_missing_row(self):
        self.assertIsNone(
            self.gate.action_reference({"uses": "docker://alpine:3.20"}),
            "a tagged docker:// reference was read as a third-party action",
        )

    def test_a_digest_pinned_container_is_not_reported_as_uncovered(self):
        # The rule, not just the helper: a container image in a
        # workflow must not be reported as an action the table does not
        # name.
        workflow = {
            "jobs": {
                "j": {
                    "steps": [
                        {"uses": "docker://alpine@sha256:" + "a" * 64},
                    ]
                }
            }
        }
        found = self.gate.action_table_problems(workflow, Path("t.yml"))
        self.assertEqual(
            found,
            [],
            "a container image was reported as an action the table does "
            "not name: %s" % found,
        )


class ActionTableRuleTests(unittest.TestCase):
    """The rules, driven over crafted workflows."""

    @classmethod
    def setUpClass(cls):
        cls.gate = _load(
            "ci_workflow_contracts_action_table_rules",
            "scripts/check-ci-workflow-contracts.py",
        )

    def _workflow(self, uses_line: str) -> dict:
        return {
            "name": "T",
            "on": {"push": None},
            "permissions": {"contents": "read"},
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"uses": uses_line}],
                }
            },
        }

    def test_an_action_the_table_does_not_name_is_reported(self):
        workflow = self._workflow(
            "actions/cache@5a3ec84eff668545956fd18022155c47e93e2684"
        )
        found = self.gate.action_table_problems(workflow, Path("t.yml"))
        self.assertEqual(
            len(found),
            1,
            "an action the table does not name was not reported: %s" % found,
        )
        self.assertIn("actions/cache", found[0])

    def test_an_action_the_table_names_is_not_reported(self):
        workflow = self._workflow(
            "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020"
        )
        found = self.gate.action_table_problems(workflow, Path("t.yml"))
        self.assertEqual(
            found, [], "an action the table names was reported: %s" % found
        )

    def test_an_action_pinned_at_another_sha_is_reported(self):
        workflow = self._workflow(
            "actions/setup-node@0000000000000000000000000000000000000000"
        )
        found = self.gate.action_sha_problems(workflow, Path("t.yml"))
        self.assertEqual(
            len(found),
            1,
            "an action pinned at a SHA the table was not read at was not "
            "reported: %s" % found,
        )

    def test_an_action_pinned_at_the_read_at_sha_is_not_reported(self):
        workflow = self._workflow(
            "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020"
        )
        found = self.gate.action_sha_problems(workflow, Path("t.yml"))
        self.assertEqual(
            found, [], "an action pinned at the table's own SHA was reported: %s" % found
        )

    def test_an_action_the_table_does_not_name_is_not_reported_twice(self):
        # The SHA rule must not also report an action the coverage rule
        # already reports: one defect, one report.
        workflow = self._workflow(
            "actions/cache@5a3ec84eff668545956fd18022155c47e93e2684"
        )
        self.assertEqual(
            self.gate.action_sha_problems(workflow, Path("t.yml")),
            [],
            "the SHA rule reported an action the coverage rule already "
            "reports",
        )

    def test_a_misspelled_input_on_setup_node_is_reported(self):
        # The measured defect, with the row now present.
        workflow = {
            "name": "T",
            "on": {"push": None},
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        {
                            "uses": (
                                "actions/setup-node@"
                                "49933ea5288caeca8642d1e84afbd3f7d6820020"
                            ),
                            "with": {"node-verison": "22"},
                        }
                    ],
                }
            },
        }
        found = self.gate.input_problems(
            workflow["jobs"]["j"]["steps"][0], "actions/setup-node"
        )
        self.assertEqual(
            len(found),
            1,
            "a misspelled input on setup-node was not reported: %s" % found,
        )
        self.assertIn("node-verison", found[0])

    def test_a_legitimate_setup_node_input_is_clean(self):
        workflow = {
            "jobs": {
                "j": {
                    "steps": [
                        {
                            "uses": (
                                "actions/setup-node@"
                                "49933ea5288caeca8642d1e84afbd3f7d6820020"
                            ),
                            "with": {"node-version": "22", "check-latest": False},
                        }
                    ]
                }
            }
        }
        found = self.gate.input_problems(
            workflow["jobs"]["j"]["steps"][0], "actions/setup-node"
        )
        self.assertEqual(
            found, [], "a legitimate setup-node input was reported: %s" % found
        )


class ActionTableStructureTests(unittest.TestCase):
    """The gate's own self-test must carry the cases."""

    @classmethod
    def setUpClass(cls):
        cls.gate = _load(
            "ci_workflow_contracts_action_table_structure",
            "scripts/check-ci-workflow-contracts.py",
        )

    def test_the_gate_carries_the_coverage_case(self):
        names = [case[0] for case in self.gate._SELF_TEST_CASES]
        self.assertTrue(
            any("does not name" in name for name in names),
            "the gate's self-test has no case for an action the table "
            "does not name",
        )

    def test_the_gate_carries_the_sha_case(self):
        names = [case[0] for case in self.gate._SELF_TEST_CASES]
        self.assertTrue(
            any("not read at" in name for name in names),
            "the gate's self-test has no case for an action pinned at a "
            "SHA the table was not read at",
        )

    def test_the_gate_self_test_passes(self):
        self.assertEqual(
            self.gate.self_test(), 0, "the gate's own self-test failed"
        )

    def test_the_gate_passes_on_the_real_tree(self):
        self.assertEqual(
            self.gate.main([]), 0, "the gate failed on the real tree"
        )


if __name__ == "__main__":
    unittest.main()
