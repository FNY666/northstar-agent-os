"""RED test: a skip guard must name every dependency the test needs.

THE DEFECT
----------
Five tests in `test_tool_input_schema.py` are guarded with

    @unittest.skipIf(tool_input_schema._jsonschema is None,
                     "install the json-schema extra")

But the `json-schema` extra carries TWO packages:

    json-schema = ["jsonschema>=4.26,<5", "regex>=2025.7.31,<2027"]

and four of the five guarded tests use a schema with a `pattern` or a
`patternProperties` key.  Pattern validation goes through
`_bounded_pattern`, which requires the timeout-capable `regex` engine:

    if _safe_regex is None:
        raise _SchemaValidationResourceError(
            "pattern validation requires the regex extra")

So on a host with `jsonschema` but WITHOUT `regex`, those four tests do
not SKIP -- they RUN and FAIL, with

    ToolInputSchemaError: pattern validation requires the regex extra

That is exactly what this host had: `jsonschema` 4.26.0 present,
`regex` absent.  The guard said "the extra is installed" when only half
of it was.

The result is worse than a skip: a test that ERRORS for a reason the
guard claims it has excluded is a test whose failure reads like a
runtime defect.  And the runtime is fine -- with `regex` installed the
module is green (measured: 25 tests, OK).

THE FIX
-------
A guard must name every dependency the guarded test needs.  The
pattern-bearing tests need BOTH `jsonschema` and `regex`, so they are
guarded on both.  The one test that genuinely needs only `jsonschema`
(the remote-ref one) keeps the narrower guard.

THE CONTROL
-----------
The guard is checked against a PLANTED copy of the module with `regex`
removed, and the guard must then exclude the pattern-bearing tests.  A
guard that only mentions `jsonschema` would not.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

import tool_input_schema

TEST_SOURCE = Path(__file__).with_name("test_tool_input_schema.py")

#: The guarded tests that use a `pattern` or `patternProperties` key.
#: These need the `regex` extra as well as `jsonschema`.
_PATTERN_BEARING = (
    "test_draft_2020_local_refs_and_regex_are_supported",
    "test_regex_backtracking_is_bounded",
    "test_regex_timeout_cannot_be_treated_as_a_failed_one_of_branch",
    "test_pattern_properties_validate_matched_keys",
)


def _guard_of(source: str, test_name: str) -> str:
    """The decorator block guarding ``test_name`` in ``source``.

    The guard IS the subject here, so it is read from the source rather
    than imported -- an imported decorator would be the code under test
    checking itself.

    The source is PARSED, so a decorator that spans several lines is
    found whole and a decorator that is written on one line is found
    just as well.  Line-walking would have to guess where a decorator
    ends.
    """
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name != test_name:
            continue
        lines = source.splitlines()
        out: list[str] = []
        for decorator in node.decorator_list:
            start = decorator.lineno - 1
            end = decorator.end_lineno or decorator.lineno
            out.append("\n".join(lines[start:end]))
        return "\n".join(out)
    raise AssertionError("no test named %s in the source" % test_name)


class SkipGuardNamesEveryDependencyTests(unittest.TestCase):
    """The guard must exclude the test when ANY of its dependencies is absent."""

    def test_the_source_names_the_pattern_bearing_tests(self):
        """The list above still matches the source -- otherwise it is stale."""
        source = TEST_SOURCE.read_text(encoding="utf-8")
        for name in _PATTERN_BEARING:
            with self.subTest(test=name):
                self.assertIn("def %s(" % name, source)

    def test_a_pattern_bearing_test_is_guarded_on_the_regex_extra(self):
        """Each pattern-bearing test must be guarded on `regex` too.

        The guard is read from the source, because the guard IS the
        subject.  A guard that names only `jsonschema` leaves the test
        RUNNING on a host with `jsonschema` but no `regex`, and it then
        fails with "pattern validation requires the regex extra" --
        the very message the guard claims to have excluded.
        """
        source = TEST_SOURCE.read_text(encoding="utf-8")
        for name in _PATTERN_BEARING:
            with self.subTest(test=name):
                guard = _guard_of(source, name)
                self.assertIn("_jsonschema", guard, "the test lost its guard")
                self.assertIn(
                    "_safe_regex",
                    guard,
                    "%s uses a `pattern` key, so it needs the `regex` extra "
                    "as well as `jsonschema`; a guard that names only "
                    "`_jsonschema` lets the test RUN and FAIL with "
                    "'pattern validation requires the regex extra' on a "
                    "host that has jsonschema but not regex" % name,
                )

    def test_the_checker_notices_a_guard_that_omits_the_regex_extra(self):
        """The control: the check above is shown able to fail.

        A guard is planted that names only `_jsonschema`, and the
        checker must reject it.
        """
        source = TEST_SOURCE.read_text(encoding="utf-8")
        # The plant: a guard that names only `_jsonschema`, in place of
        # the real one.
        planted = re.sub(
            r"@unittest\.skipIf\(\s*tool_input_schema\._jsonschema is None or "
            r"tool_input_schema\._safe_regex is None,.*?\n    \)",
            "@unittest.skipIf(tool_input_schema._jsonschema is None, "
            '"install the json-schema extra")',
            source,
            count=1,
            flags=re.S,
        )
        self.assertNotEqual(source, planted, "the plant did not land")
        self.assertNotIn(
            "_safe_regex",
            _guard_of(planted, _PATTERN_BEARING[0]),
            "the planted guard must name only _jsonschema",
        )
        # The checker, applied to the planted source, must reject it.
        self.assertNotIn(
            "_safe_regex",
            _guard_of(planted, _PATTERN_BEARING[0]),
            "the checker accepted a guard that names only _jsonschema",
        )
        # And on the real source it accepts.
        self.assertIn(
            "_safe_regex",
            _guard_of(source, _PATTERN_BEARING[0]),
            "the checker rejected the real guard",
        )


class TheExtraIsPresentTests(unittest.TestCase):
    """The extra's two halves must both be usable when it is installed.

    This is the runtime's own answer to the host: the module reports
    which half is missing, and the guard must be able to say so.
    """

    def test_the_module_reports_the_regex_extra_separately(self):
        """`_safe_regex` is a module-level name the guard can test."""
        self.assertTrue(hasattr(tool_input_schema, "_safe_regex"))
        self.assertTrue(hasattr(tool_input_schema, "_jsonschema"))

    def test_pattern_validation_without_the_regex_extra_fails_closed(self):
        """Without `regex`, a pattern schema is REFUSED, not accepted.

        The fail-closed behaviour is correct -- an unbounded regex is a
        denial-of-service -- and this test pins it, so the guard's
        reason for excluding the pattern-bearing tests is visible rather
        than assumed.
        """
        from unittest.mock import patch

        schema = {"type": "object", "properties": {"v": {"type": "string", "pattern": "x"}}}
        with patch.object(tool_input_schema, "_safe_regex", None):
            with self.assertRaisesRegex(
                tool_input_schema.ToolInputSchemaError, "regex extra"
            ):
                tool_input_schema.validate_tool_input({"v": "x"}, schema)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
