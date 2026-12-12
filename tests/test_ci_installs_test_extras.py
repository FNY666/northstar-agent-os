"""The CI job must install the extras the test suite's own guards require.

THE DEFECT
----------
`tests/test_tool_input_schema.py` guards five tests, four of them on
either dependency of the extra and one on `jsonschema` alone:

    @unittest.skipIf(tool_input_schema._jsonschema is None
                     or tool_input_schema._safe_regex is None,
                     "install the json-schema extra (jsonschema AND regex)")

and the runtime declares that extra in `pyproject.toml`:

    json-schema = ["jsonschema>=4.26,<5", "regex>=2025.7.31,<2027"]

The runtime component's CI job installs only:

    pip install -r requirements.txt -r requirements-tracing.txt -r requirements-test.txt

and none of those three files carries `jsonschema` or `regex`.  So in CI
those five tests **SKIP**.  A guard that skips is a guard that measures
nothing: the Draft 2020-12 support, the local `$ref` resolution, the
bounded-regex backtracking, and the timeout-can-not-become-a-failure
property are all untested in the pipeline that gates every merge.

The suite has been green in CI for as long as the extra was missing,
because "skipped" and "passed" both read as a green run.

WHY THE EXTRA, AND NOT A LOWER FLOOR
-------------------------------------
The `jsonschema` floor (`>=4.26`) is real: with 4.19.2 the enum check
accepts `1` for `True`, so booleans and numbers are confused.  The
`regex` extra is what makes pattern validation bounded at all: without
it, `_bounded_pattern` raises "pattern validation requires the regex
extra" and every pattern-bearing schema is refused.  Neither is
optional in practice, so the CI job must install the extra it declares.

WHAT THIS TEST DOES NOT DO
--------------------------
It does not make the extra a hard dependency of the package.  The
runtime deliberately ships with no hard dependencies -- the whole
offline suite must run on a bare interpreter -- so the extra stays an
extra.  What the test requires is that the pipeline INSTALLS it, so the
guards run instead of skipping.
"""
from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
WORKFLOW = ROOT / ".github" / "workflows" / "test.yml"


def _install_step(workflow: str) -> str:
    """The runtime component's ``Install`` step, as text.

    Found by the requirements line the step must contain, so the check
    follows the step if it moves rather than pinning a line number.
    The step's COMMENT lines are removed: the word "json-schema" in a
    comment does not install anything, and a check that reads comments
    would pass on a step that installs nothing.
    """
    marker = "pip install -r requirements.txt -r requirements-tracing.txt -r requirements-test.txt"
    index = workflow.find(marker)
    if index < 0:
        return ""
    start = workflow.rfind("- name: Install", 0, index)
    if start < 0:
        start = max(0, index - 400)
    # The step ends at the next ``- name:`` at the same indentation.
    rest = workflow[index:]
    nxt = rest.find("\n      - name:")
    end = index + (len(rest) - len(rest[nxt:])) if nxt >= 0 else len(workflow)
    step = workflow[start:end]
    return "\n".join(
        line for line in step.splitlines() if not line.strip().startswith("#")
    )


class CiInstallsTheJsonSchemaExtraTests(unittest.TestCase):

    def test_the_extra_is_still_declared(self):
        """The extra exists -- otherwise the CI fix would install nothing."""
        config = tomllib.loads((RUNTIME / "pyproject.toml").read_text(encoding="utf-8"))
        extra = config["project"]["optional-dependencies"]["json-schema"]
        self.assertIn("jsonschema>=4.26,<5", extra)
        self.assertIn("regex>=2025.7.31,<2027", extra)

    def test_the_runtime_dependencies_stay_empty(self):
        """The extra must stay OPTIONAL.

        The runtime ships with no hard dependencies on purpose: the
        offline suite and the scripted provider must run on a bare
        interpreter.  If this test ever fails because somebody made the
        extra mandatory, the fix is to install the extra in CI -- not to
        make the package depend on it.
        """
        config = tomllib.loads((RUNTIME / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual([], config["project"]["dependencies"])

    def test_the_ci_job_installs_the_json_schema_extra(self):
        """The runtime component's CI job installs the extra.

        The check reads the workflow and requires the extra to be
        installed in the agent-runtime job -- the job that runs the
        suite.  Installing it somewhere else would not help: the
        guarded tests are in the runtime's own suite.
        """
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            'pip install -r requirements.txt -r requirements-tracing.txt -r requirements-test.txt',
            workflow,
            "the CI install line moved; this test must follow it",
        )
        # The extra must be installed in the SAME step as the requirements:
        # a separate step would still work, but the runtime component's
        # install step is the one that names what the suite needs, and
        # reading the step as a unit is what makes the check checkable.
        install_step = _install_step(workflow)
        self.assertIn(
            "json-schema",
            install_step,
            "the runtime component's CI job does not install the "
            "json-schema extra, so the five tests that guard it SKIP "
            "instead of running: the pipeline is green without ever "
            "measuring them",
        )

    def test_the_checker_notices_a_workflow_without_the_extra(self):
        """The control: the check above is shown able to fail.

        The install step is stripped of the extra in a copy of the
        workflow, and the checker must then say "no".
        """
        workflow = WORKFLOW.read_text(encoding="utf-8")
        stripped = workflow.replace(
            "pip install --quiet '.[json-schema]'", "pip install --quiet ."
        )
        self.assertNotEqual(
            workflow, stripped, "the plant did not land, so the control proves nothing"
        )
        self.assertNotIn(
            "json-schema",
            _install_step(stripped),
            "the checker still found the extra in the stripped workflow",
        )
        self.assertIn(
            "json-schema",
            _install_step(workflow),
            "the checker lost the extra in the real workflow",
        )


class TheCountsInTheProseAreDerivedTests(unittest.TestCase):
    """A count written in prose drifts; a count that is DERIVED does not.

    The workflow's comment says how many tests the extra's absence
    would skip.  That number was written by hand, and it was wrong:
    the guard was widened to name BOTH dependencies (``_jsonschema`` and
    ``_safe_regex``), so the number of tests that skip when the extra
    is missing changed -- and the prose kept the old one.  A reader
    would take the prose as the count and be off by one.

    The fix is the same one this branch has used elsewhere: DERIVE the
    number from the test module and hold the prose to it.  The control
    below plants a wrong count and requires the checker to notice.
    """

    #: The number word the prose may use.
    NUMBER_WORDS = {
        "one": 1,
        "two": 2,
        "three": 3,
        "four": 4,
        "five": 5,
        "six": 6,
        "seven": 7,
        "eight": 8,
        "nine": 9,
        "ten": 10,
    }

    def _skipped_without_the_extra(self) -> int:
        """How many tests SKIP when the extra is not installed.

        Counted from the test module itself, by reading each guard's
        decorator: a test whose guard names ``_safe_regex`` skips when
        the extra is missing, and so does one whose guard names
        ``_jsonschema``.  The count is read from the code, not typed.
        """
        module = RUNTIME / "tests" / "test_tool_input_schema.py"
        tree = ast.parse(module.read_text(encoding="utf-8"))
        count = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            for decorator in node.decorator_list:
                source = ast.unparse(decorator)
                if "skipIf" not in source:
                    continue
                if "_jsonschema" in source or "_safe_regex" in source:
                    count += 1
                break
        return count

    def _prose_count(self, workflow: str) -> int | None:
        """The count the workflow's comment states, if it states one.

        The comment wraps, so the number word and the word "tests" can
        be separated by a newline, by indentation, and by the ``#``
        marker of the next comment line.  So the markers are stripped
        and the text is flattened before the count is read.
        """
        stripped = "\n".join(
            line.lstrip().lstrip("#").strip()
            for line in workflow.splitlines()
            if line.lstrip().startswith("#")
        )
        flattened = re.sub(r"\s+", " ", stripped)
        match = re.search(
            r"`?json-schema`? extra carries.*?\b("
            + "|".join(sorted(self.NUMBER_WORDS))
            + r")\s+tests?\b",
            flattened,
            re.I,
        )
        if match is None:
            return None
        return self.NUMBER_WORDS.get(match.group(1).lower())

    def test_the_prose_count_matches_the_derived_count(self):
        """The comment's count equals the number of tests that skip."""
        workflow = WORKFLOW.read_text(encoding="utf-8")
        derived = self._skipped_without_the_extra()
        self.assertGreater(derived, 0, "the derivation found no guarded tests")
        stated = self._prose_count(workflow)
        self.assertIsNotNone(
            stated,
            "the workflow's comment states no count of the tests the extra "
            "protects; the count must be stated and it must be the "
            "derived one (%d)" % derived,
        )
        self.assertEqual(
            derived,
            stated,
            "the workflow's comment says %d tests skip without the extra; "
            "the test module says %d.  The comment's number is a claim, "
            "and a claim that drifts is a claim that lies." % (stated, derived),
        )

    def test_the_checker_notices_a_wrong_count(self):
        """The control: the check above is shown able to fail.

        The workflow's count is replaced with a wrong one in a copy,
        and the checker must then say "no".
        """
        workflow = WORKFLOW.read_text(encoding="utf-8")
        planted = workflow.replace("Five\n        # tests in", "Nine\n        # tests in")
        self.assertNotEqual(
            workflow, planted, "the plant did not land, so the control proves nothing"
        )
        self.assertNotEqual(
            self._skipped_without_the_extra(),
            self._prose_count(planted),
            "the checker accepted a wrong count",
        )
        self.assertEqual(
            self._skipped_without_the_extra(),
            self._prose_count(workflow),
            "the checker rejected the real workflow's count",
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
