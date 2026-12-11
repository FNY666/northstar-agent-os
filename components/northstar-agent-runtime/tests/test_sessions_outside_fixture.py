"""RED test: a test's scratch file must have a name nobody else uses.

THE DEFECT
----------
`test_sessions.WriteTests` writes its "outside the workspace" fixture to

    root.parent / "outside.jsonl"

and ``root`` is a `tempfile.mkdtemp` directly under `/tmp`, so
``root.parent`` is ``/tmp`` and the path is the FIXED, SHARED
``/tmp/outside.jsonl``.

Two things follow, and both were observed on this host:

1. **It collides with the world.**  Any other process that put a file
   at ``/tmp/outside.jsonl`` -- another test run, another user, a
   leftover from a previous run -- made the write fail with
   ``PermissionError: [Errno 13] Permission denied``.  On this host the
   file exists, owned by root with mode 644, dated 2026-12-08, from an
   unrelated run.  The test then ERRORED (an exception, not an
   assertion failure), which is why it appeared among the suite's
   errors rather than its failures.

2. **It is not even a per-run path.**  Two tests in the same class use
   it, so they can see each other's file.  The third symlink test in
   the same class already gets this right: it names the file after the
   workspace it belongs to.

A test fixture whose path is a fixed string in a shared directory is a
test whose result depends on what else happened to run before it.  The
fixture must be unique per run, so the test measures the runtime and
not the machine's `/tmp`.

THE FIX
-------
The outside file is named after the workspace it belongs to, exactly
like `test_resume_refuses_a_transcript_symlink` already does, and it is
cleaned up afterwards.

THE CONTROL
-----------
The check reads the test module's SOURCE, so the checker is exercised
against a planted copy of the offending literal -- a second definition,
not a new name.  And the refusal itself is exercised against a live
symlink, so the behaviour is not merely asserted by a string match.
"""
from __future__ import annotations

import inspect
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import test_sessions
from sessions import SessionIntegrityError, SessionStore, load_jsonl

#: The fixed, shared path the fixture must not use.  ``root.parent`` is
#: ``/tmp`` for a ``tempfile.mkdtemp`` workspace, so a bare file name
#: under it lands on a single machine-wide path.
_SHARED_FIXTURE_LITERAL = 'root.parent / "outside.jsonl"'

#: The rule, as a function of the source text, so it can be planted.
_FIXTURE_LITERAL = re.compile(r'root\.parent\s*/\s*"outside\.jsonl"')


def _shared_fixture_paths(source: str) -> list[str]:
    """The lines in ``source`` that name the shared fixture path."""
    return [
        line.strip()
        for line in source.splitlines()
        if _FIXTURE_LITERAL.search(line)
    ]


class OutsideFixtureIsUniqueTests(unittest.TestCase):
    """The outside-the-workspace fixture must not share a fixed path."""

    def test_the_outside_fixture_is_not_the_shared_tmp_path(self):
        """The fixture path must be unique, not the fixed /tmp name.

        Read the test source rather than re-implementing the rule: the
        path is a literal in the test, and a literal is exactly what can
        go stale.
        """
        source = inspect.getsource(test_sessions)
        self.assertEqual(
            [],
            _shared_fixture_paths(source),
            "the symlink tests still use the FIXED shared path "
            "/tmp/outside.jsonl, so their fixture collides with anything "
            "else that put a file there",
        )

    def test_the_checker_notices_a_planted_offending_literal(self):
        """The control: the rule above is shown able to fail.

        A checker that matches nothing would make the test above pass
        for the wrong reason.  The offending literal is planted into a
        copy of the source and the checker must find it.
        """
        planted = inspect.getsource(test_sessions).replace(
            'root.parent / f"{root.name}-outside.jsonl"',
            _SHARED_FIXTURE_LITERAL,
        )
        self.assertIn(
            _SHARED_FIXTURE_LITERAL,
            planted,
            "the plant did not land, so the control proves nothing",
        )
        self.assertTrue(
            _shared_fixture_paths(planted),
            "the checker did not find the planted shared fixture path",
        )
        # And on the real source it finds nothing, because the fix has
        # removed the shared path.
        self.assertEqual([], _shared_fixture_paths(inspect.getsource(test_sessions)))


class SymlinkRefusalTests(unittest.TestCase):
    """The runtime must refuse to follow a transcript symlink.

    This is the BEHAVIOUR the two fixed tests are about.  It is
    exercised here with a per-run path so the check does not depend on
    the machine's shared ``/tmp`` state.
    """

    def _workspace(self) -> Path:
        root = Path(tempfile.mkdtemp(prefix="nsar-test-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        return root

    def test_append_refuses_a_transcript_symlink(self):
        root = self._workspace()
        outside = root.parent / f"{root.name}-outside.jsonl"
        outside.write_text("do not append here\n", encoding="utf-8")
        (root / "ns-link.jsonl").symlink_to(outside)
        with self.assertRaises(SessionIntegrityError):
            SessionStore(root, session_id="ns-link")
        self.assertEqual(outside.read_text(encoding="utf-8"), "do not append here\n")

    def test_read_refuses_a_transcript_symlink(self):
        root = self._workspace()
        outside = root.parent / f"{root.name}-outside.jsonl"
        outside.write_text('{"index":0,"type":"session_start"}\n', encoding="utf-8")
        link = root / "ns-link.jsonl"
        link.symlink_to(outside)
        with self.assertRaises(SessionIntegrityError):
            load_jsonl(link)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
