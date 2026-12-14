"""CI-42: the refresh path must not write a table that still passes the gate.

`scripts/refresh-advisory-table.py` is the command that keeps the
advisory tables in `scripts/check-dependency-advisories.py` current.
Until this slice it was a script that COULD write a table the gate
would still clear, and every hole below was measured on a crafted tree
before it was closed.

THE HOLES, AND WHAT EACH ONE COST

1. **A degraded answer emptied an entry.**  The OSV API answers `{}`
   for a package with no advisory AND `{}` for a package that does not
   exist -- byte-identical, measured.  A degraded answer therefore
   looks exactly like "no advisory", the refresh wrote the empty
   answer into the table, and the gate then reported `[]` for a pin
   that five advisories affected and exited **0**.  So an advisory may
   leave the table only when the answer EXPLAINS it: the answer says
   it is withdrawn, or a human names it with `--accept-removal`.

2. **The lock's name and the refresh's name disagreed.**  A lock can
   pin `httpx2[http2]==2.10.0`, and the extras marker is not part of
   the distribution's name -- pip installs `httpx2`.  The gate's
   declaration path stripped it (`packaging`'s `Requirement.name` does)
   but the gate's LOCK path did not, and the refresh had a third copy
   of the rule again.  The refresh looked up `httpx2[http2]`, a
   distribution that does not exist, got `{}`, and wrote an empty entry
   for it -- while the real `httpx2` entry went unconsulted.  The gate
   then reported `[]` for that pin and exited **0**.

3. **A response that is not an answer was read as "no advisory".**
   A body that is not an object, or an object with no `vulns` key, is a
   different response.  Reading it as "no advisory" records a lookup
   that never happened.

These tests are EXTERNAL to the refresh script on purpose, and they
run OFFLINE.  A rule that can only be exercised against the live OSV
service is a rule whose coverage is a claim, and a test that needs
the network is a test that does not run in the pipeline.

The refresh script's lookup is therefore a PARAMETER, so a degraded
answer can be handed to it directly, and the script is driven over a
COPY of the gate in a scratch tree -- never over the working tree.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "check-dependency-advisories.py"
REFRESH = ROOT / "scripts" / "refresh-advisory-table.py"

#: The advisories the table records for `httpx2`.  Hard-coded on
#: purpose: a test that reads the expectation out of the table it is
#: testing cannot fail.
HTTPX2_ADVISORIES = [
    "GHSA-7mj9-2mp8-4m2p",
    "GHSA-8xx6-hgc6-gc2m",
    "GHSA-f2fp-rgf2-35cp",
    "GHSA-h4x7-gw46-3wm6",
    "GHSA-pf96-p4fj-6566",
]


def _load_refresh():
    """The refresh script, loaded from its path."""
    spec = importlib.util.spec_from_file_location("refresh_advisory", REFRESH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_table(gate: Path, name: str):
    """A table the gate's source holds, read without executing it."""
    import ast

    source = gate.read_text(encoding="utf-8")
    pattern = re.compile(
        r"^%s: dict\[str, list\[tuple\[str, str\]\]\] = (?P<value>\{.*?\n\})$"
        % re.escape(name),
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(source)
    assert match is not None, "the gate has no %s table" % name
    return ast.literal_eval(match.group("value"))


def _load_gate(path: Path):
    spec = importlib.util.spec_from_file_location("dependency_advisories", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RefreshScratchTests(unittest.TestCase):
    """A scratch tree with a COPY of the gate and the refresh script.

    The refresh writes to the gate's source, so it is driven over a
    copy in a scratch directory -- never over the working tree.  The
    copy's REPO is the scratch tree, because the refresh derives REPO
    from its own path, so the lock files it reads are the ones the
    scratch tree holds.
    """

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="ci42-refresh-"))
        self.addCleanup(shutil.rmtree, self.scratch, ignore_errors=True)
        (self.scratch / "scripts").mkdir(parents=True)
        self.gate = self.scratch / "scripts" / "check-dependency-advisories.py"
        shutil.copy2(GATE, self.gate)
        self.refresh_path = self.scratch / "scripts" / "refresh-advisory-table.py"
        shutil.copy2(REFRESH, self.refresh_path)
        # The lock the refresh reads.  ONE package, so the degraded
        # answer has exactly one place it can act.
        runtime = self.scratch / "components" / "northstar-agent-runtime"
        runtime.mkdir(parents=True)
        (runtime / "requirements.lock").write_text(
            "httpx2==2.10.0\n", encoding="utf-8"
        )
        (runtime / "requirements-lock.in").write_text(
            "httpx2==2.10.0\n", encoding="utf-8"
        )
        (self.scratch / "build-constraints.in").write_text(
            "setuptools==84.1.0\n", encoding="utf-8"
        )
        (self.scratch / "build-constraints.lock").write_text(
            "setuptools==84.1.0\n", encoding="utf-8"
        )
        # The advisories the COPIED gate's tables hold, so a case can
        # degrade ONE package and leave the rest alone.  Read from the
        # copy, so the fixture and the gate cannot drift apart.
        self.runtime_table = _read_table(self.gate, "ADVISORIES")
        self.build_table = _read_table(self.gate, "BUILD_ADVISORIES")

    def _only(self, package):
        """The advisories the copied table holds for one package."""
        found = self.runtime_table.get(package)
        if found is None:
            found = self.build_table.get(package)
        return list(found or [])

    def _refresh(self, lookup, argv=None):
        """Run the SCRATCH COPY of the refresh over the scratch tree.

        The scratch copy matters: the refresh derives its REPO -- and so
        the lock files it reads and the gate source it writes -- from
        its own path.  Loading the real one would read the real tree
        and write the real gate, which is the one thing this test must
        not do.
        """
        spec = importlib.util.spec_from_file_location(
            "refresh_advisory", self.refresh_path
        )
        assert spec is not None and spec.loader is not None
        refresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(refresh)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            status = refresh.main(list(argv or []), lookup=lookup)
        self.report = buffer.getvalue()
        return status


class DegradedAnswerTests(RefreshScratchTests):
    """Hole 1: a degraded answer must not empty a table entry."""

    def test_a_degraded_answer_is_refused_and_nothing_is_written(self):
        # THE TOOTH.  `httpx2` carries five advisories in the table.
        # A lookup that answers `{}` for it -- what a degraded API
        # looks like, and what the API answers for a package that does
        # not exist -- would empty the entry, and the gate would then
        # clear `httpx2==2.10.0`, a pin five advisories below the fix.
        before = self.gate.read_text(encoding="utf-8")

        def degraded(package):
            if package == "httpx2":
                return ([], [])
            return (self._only(package), [])

        status = self._refresh(degraded)
        after = self.gate.read_text(encoding="utf-8")

        self.assertEqual(
            status,
            1,
            "the refresh accepted a degraded answer that dropped every "
            "advisory, so a table that clears a vulnerable pin can be "
            "written",
        )
        self.assertEqual(
            after,
            before,
            "the refresh wrote the gate's source even though it refused "
            "the answer, so the refusal left a half-applied change "
            "behind",
        )

    def test_the_refusal_names_the_advisory_that_would_have_been_lost(self):
        # The refusal must be READABLE.  A refusal that says only
        # "no" leaves the reader to guess which advisory was lost.
        def degraded(package):
            return ([], [])

        captured: list[str] = []

        class _Stream:
            def write(self, text):
                captured.append(text)

            def flush(self):
                pass

        stderr, sys.stderr = sys.stderr, _Stream()
        try:
            self._refresh(degraded)
        finally:
            sys.stderr = stderr
        report = "".join(captured)
        self.assertIn(
            "GHSA-7mj9-2mp8-4m2p",
            report,
            "the refusal does not name the advisory that would have been "
            "dropped, so a reader cannot tell which loss was refused",
        )
        self.assertIn(
            "httpx2",
            report,
            "the refusal does not name the package the advisory affected",
        )

    def test_a_withdrawn_advisory_may_leave_the_table(self):
        # The other half of the rule: a removal the answer EXPLAINS is
        # a removal, and must be writable.  Otherwise the refusal
        # above would make the table impossible to shrink, and a rule
        # that can only grow is a rule that cannot be trusted to say
        # anything.
        def withdrawn(package):
            if package == "httpx2":
                return ([], list(HTTPX2_ADVISORIES))
            return (self._only(package), [])

        status = self._refresh(withdrawn)
        after = self.gate.read_text(encoding="utf-8")
        self.assertEqual(
            status,
            0,
            "the refresh refused a removal the answer explained as "
            "withdrawn, so the table can never shrink",
        )
        for identifier in HTTPX2_ADVISORIES:
            self.assertNotIn(
                identifier,
                after,
                "the refresh reported success but left the withdrawn "
                "advisory %s in the table" % identifier,
            )

    def test_a_human_can_accept_a_removal(self):
        # A removal that is real but is not a withdrawal -- the OSV
        # data was corrected -- needs a human to say so, and then it
        # must go through.
        def degraded(package):
            if package == "httpx2":
                return ([], [])
            return (self._only(package), [])

        status = self._refresh(
            degraded, argv=["--accept-removal", ",".join(HTTPX2_ADVISORIES)]
        )
        after = self.gate.read_text(encoding="utf-8")
        self.assertEqual(
            status,
            0,
            "the refresh refused a removal a human explicitly accepted",
        )
        for identifier in HTTPX2_ADVISORIES:
            self.assertNotIn(
                identifier,
                after,
                "the refresh reported success but left the accepted "
                "advisory %s in the table" % identifier,
            )


class NonAnswerTests(RefreshScratchTests):
    """Hole 3: a response that is not an answer must be refused."""

    def test_a_body_that_is_not_an_object_is_refused(self):
        refresh = _load_refresh()
        with self.assertRaises(SystemExit) as caught:
            refresh.advisories_from_payload(["not", "an", "object"], "httpx2")
        self.assertIn(
            "not an object",
            str(caught.exception),
            "the refusal does not say what was wrong with the answer",
        )

    def test_an_object_with_no_vulns_key_is_refused(self):
        refresh = _load_refresh()
        with self.assertRaises(SystemExit) as caught:
            refresh.advisories_from_payload({"message": "quota exceeded"}, "httpx2")
        self.assertIn(
            "no 'vulns' key",
            str(caught.exception),
            "the refusal does not say what was wrong with the answer",
        )

    def test_the_empty_object_is_the_no_advisory_answer(self):
        # The OTHER half: `{}` IS the API's answer for "no advisory",
        # and it is byte-identical to the answer for "no such package".
        # So it must be read as "no advisory" and NOT refused -- a
        # refresh that refused it could never write an empty entry,
        # and the empty entry is what says "looked up, nothing affects
        # it".
        refresh = _load_refresh()
        advisories, withdrawn = refresh.advisories_from_payload({}, "attrs")
        self.assertEqual(
            (advisories, withdrawn),
            ([], []),
            "the empty answer was not read as 'no advisory'",
        )


class ExtrasMarkerTests(RefreshScratchTests):
    """Hole 2: the extras marker is not part of a distribution's name."""

    def test_the_refresh_looks_up_the_distribution_and_not_the_marker(self):
        # A lock can pin `httpx2[http2]==2.10.0`.  pip installs
        # `httpx2`; there is no distribution called `httpx2[http2]`,
        # and the index answers "no advisory" for one -- exactly as it
        # answers "no advisory" for a package that does not exist.
        # So a refresh that looked up the whole string wrote an EMPTY
        # entry for a package that does not exist, and the real
        # `httpx2` entry went unconsulted.
        runtime = self.scratch / "components" / "northstar-agent-runtime"
        (runtime / "requirements.lock").write_text(
            "httpx2[http2]==2.10.0\n", encoding="utf-8"
        )
        (runtime / "requirements-lock.in").write_text(
            "httpx2[http2]==2.10.0\n", encoding="utf-8"
        )

        asked: list[str] = []

        def lookup(package):
            asked.append(package)
            return ([], [])

        self._refresh(lookup)

        self.assertIn(
            "httpx2",
            asked,
            "the refresh did not look up the distribution the lock pins, "
            "so the entry it wrote was about a package that does not "
            "exist",
        )
        self.assertNotIn(
            "httpx2[http2]",
            asked,
            "the refresh looked up the lock's marker as if it were a "
            "distribution name",
        )

    def test_the_gate_reports_the_marker_pin_as_the_lock_writes_it(self):
        # The gate's own docstring says the report quotes the lock's
        # own spelling, because a report about a file nobody has is
        # not a report.  A lock that writes `httpx2[http2]==2.10.0`
        # must be reported as that, not as a pin of a distribution the
        # lock never wrote -- and the report must still NAME the
        # distribution the advisory affects.
        gate = _load_gate(self.gate)
        found = gate._locked_problems_for("httpx2[http2]==2.10.0\n")
        self.assertTrue(
            found,
            "the gate reported nothing for a marker pin, so a lock that "
            "pins httpx2[http2]==2.10.0 is not checked at all",
        )
        self.assertTrue(
            any("httpx2[http2]==2.10.0" in problem for problem in found),
            "the report does not quote the lock's own spelling: %s" % found,
        )

    def test_the_gate_reads_the_same_pin_the_way_the_refresh_does(self):
        # The gate's LOCK path and its DECLARATION path must agree
        # about the name of a pin.  They did not: the declaration path
        # stripped the marker and the lock path did not.
        gate = _load_gate(self.gate)
        pins = gate._locked_versions(
            self.scratch
            / "components"
            / "northstar-agent-runtime"
            / "requirements.lock"
        )
        self.assertIn(
            "httpx2",
            pins,
            "the gate's lock path did not strip the extras marker, so the "
            "pin was read as a distribution that does not exist",
        )
        self.assertNotIn(
            "httpx2[http2]",
            pins,
            "the gate's lock path kept the extras marker in the "
            "distribution's name",
        )


class RefreshStructureTests(unittest.TestCase):
    """The refresh script's shape, read from its source.

    The refresh's OWN self-test does not exist -- it is a command, not
    a gate -- so the checks that hold its structure live here, where
    they read the source.
    """

    def test_the_lookup_is_a_parameter(self):
        # A rule that can only be exercised against the live service is
        # a rule whose coverage is a claim.  The lookup must be
        # injectable.
        source = REFRESH.read_text(encoding="utf-8")
        self.assertRegex(
            source,
            r"def build_tables\(\s*rules=None,\s*lookup=None,",
            "the refresh script's lookup is not injectable, so its rules "
            "can only be exercised against the live OSV service",
        )

    def test_the_gate_is_the_one_source_of_a_package_name(self):
        source = REFRESH.read_text(encoding="utf-8")
        self.assertIn(
            "_distribution_name",
            source,
            "the refresh script does not take a package's name from the "
            "gate's own parser, so the two can disagree about it again",
        )
        self.assertNotRegex(
            source,
            r"def normalise\(",
            "the refresh script has its own copy of the name rule, and a "
            "second copy is the defect this slice is about",
        )

    def test_a_removal_is_refused_unless_it_is_explained(self):
        source = REFRESH.read_text(encoding="utf-8")
        self.assertIn(
            "--accept-removal",
            source,
            "the refresh script has no way for a human to accept a "
            "removal, so the refusal cannot be lifted",
        )
        self.assertIn(
            "removed_advisories",
            source,
            "the refresh script does not compare the old table with the "
            "new one, so a lost advisory is not noticed",
        )


if __name__ == "__main__":
    unittest.main()
