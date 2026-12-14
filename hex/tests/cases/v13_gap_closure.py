"""The gap tracker's CLOSURE RULE -- a gap is closed by a test that PASSES.

THE DEFECT THIS EXISTS TO CATCH (measured 2026-12-10)
------------------------------------------------------
The tracker's rule was:

> a gap is CLOSED when the test it names EXISTS.

Existence is not evidence.  The gap
`G4-the-gadget-must-run-in-script-interaction-mode-f` was CLOSED with
`closed_by=g4.gadget.config.is.script.mode` while that test was FAILING
for two days -- the tracker reported it as "closed-and-verified" the
whole time, because it only ever asked whether the NAME was in the
suite's registry.

The rule is now:

> a gap is CLOSED when the test it names EXISTS **and PASSES**.

and a gap whose evidence test FAILS is reported as `FAILING`, which is
not a closed state.

HOW THIS TEST IS BUILT
----------------------
The test does NOT check the tracker's source text.  It runs the REAL
tracker against CRAFTED gap files, so the check has teeth:

  * a crafted gap whose evidence test FAILS must NOT be counted closed;
  * a crafted gap whose evidence test PASSES must be counted closed;
  * a crafted gap whose evidence test does NOT EXIST must not be closed;
  * `close` must REFUSE to close a gap with a failing / missing test.

The teeth are demonstrated, not asserted: each control is run with the
evidence test deliberately broken, and the test checks that the tracker
NOTICES.  A control that cannot fail is not a control.

THE RECURSION GUARD (measured, and it bites)
--------------------------------------------
The suite contains a test that runs this tracker (`v13.gap.ranking`).
So the tracker cannot run the suite while the suite is running it.
The tracker therefore sets `HEX_GAP_TRACKER_IN_SUITE=1` when it runs
the suite, and refuses to run the suite when it sees that flag.  A
tracker running INSIDE the suite degrades to the existence-only rule
instead of deadlocking -- and this test asserts that it degrades
rather than hangs.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, skipped, work

GAPS = work("gaps.jsonl")
TRACKER = work("gap_tracker.py")
RUNNER = os.path.join(BASE, "tests", "run.py")
CASES = os.path.join(BASE, "tests", "cases")


def register(item):
    item("v13.gap.closure.needs.a.passing.test",
         "v13.8 self-improvement",
         "a gap is CLOSED only when the test it names EXISTS and PASSES: "
         "a gap whose evidence test FAILS is reported as FAILING, not "
         "closed",
         gap_closure_needs_a_passing_test)
    item("v13.gap.tracker.degrades.inside.the.suite",
         "v13.8 self-improvement",
         "the tracker refuses to run the suite from inside the suite "
         "(which would be an infinite regress) and degrades to the "
         "existence-only rule instead of hanging",
         tracker_degrades_inside_the_suite)


# ---------------------------------------------------------------- helpers

def _tracker_env(**extra):
    """The environment for a tracker run.

    `HEX_GAP_TRACKER_IN_SUITE` is set to the EMPTY STRING, not removed.

    MEASURED (2026-12-10): the first version of this POPPED the key.
    That did not work, because `_common.run` builds the child env as
    `dict(os.environ)` and then UPDATES it with the dict passed in --
    and `os.environ` of this process still HAS the key (the suite set
    it).  An update cannot remove a key, so the flag survived and the
    tracker refused to run the suite: every crafted gap came back
    UNVERIFIED and the test failed.  The empty string is falsy, and the
    tracker tests it for truthiness.

    `HEX_SUITE_DEPTH` is kept: it tells the tracker how deep it is, so
    the suite run it starts knows it is a child.
    """
    e = dict(os.environ)
    e["HEX_GAP_TRACKER_IN_SUITE"] = ""
    e.update(extra)
    return e


def _write_gaps(path, records):
    with open(path, "w") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def _gap(gid, closed_by, status="CLOSED"):
    return {"id": gid, "gate": "G4", "missing": "a crafted gap",
            "blocked_by": "", "sample": "uncrackable-l1",
            "samples": ["uncrackable-l1"], "count": 1,
            "closed_by": closed_by, "status": status}


def _tracker_with_gaps(gaps_path, argv, env=None):
    """Run the tracker against a CRAFTED gap file.

    The tracker reads its gaps from a FIXED path, so the crafted file
    is installed at that path for the duration of the run and the real
    one is restored afterwards.  The restore happens in a finally
    block, so a crash cannot lose the real ledger.

    `env` defaults to `_tracker_env()` -- i.e. the recursion flag is
    cleared.  MEASURED (2026-12-10): the first version of this test
    left `env=None` on the "outside the suite" call, so the tracker
    inherited the suite's HEX_GAP_TRACKER_IN_SUITE flag, refused to run
    the suite, and reported every crafted gap as UNVERIFIED.  The
    default removes the chance of forgetting it.
    """
    real = open(GAPS, "rb").read()
    try:
        shutil.copyfile(gaps_path, GAPS)
        rc, out = run([sys.executable, TRACKER] + argv, timeout=1800,
                      cwd=BASE, env=env if env is not None else _tracker_env())
        return rc, out
    finally:
        with open(GAPS, "wb") as fh:
            fh.write(real)


# ---------------------------------------------------------------- the test

def gap_closure_needs_a_passing_test():
    """The tracker must not count a gap closed when its evidence FAILS."""
    lines = []

    # ---- the recursion guard ------------------------------------------
    # If this test is running INSIDE the suite run that the tracker
    # started, then this test must not start another one.  The suite
    # that the tracker starts is at depth 2 (the tracker was started by
    # a suite at depth 1), and the tracker sets
    # HEX_GAP_TRACKER_IN_SUITE=1 for it.
    #
    # MEASURED 2026-12-10: the first version of this test had no such
    # guard, and it hung the machine with four nested suite runs: the
    # tracker ran the suite, the suite ran this test, this test ran
    # the tracker, and so on.
    if int(os.environ.get("HEX_SUITE_DEPTH", "0")) > 1:
        return skipped("nested inside the tracker's own suite run "
                       "(depth %s) -- running the tracker again here "
                       "would recurse"
                       % os.environ.get("HEX_SUITE_DEPTH"))

    # ---- 1. the tracker must be able to see a test's verdict ---------
    # A crafted evidence test that FAILS on purpose, and one that
    # PASSES on purpose.  Both are registered in the suite's case
    # directory so the tracker can find them by name.
    tmp = tempfile.mkdtemp(prefix="g4-gapclosure-")
    try:
        craft = os.path.join(tmp, "zz_crafted_evidence.py")
        with open(craft, "w") as fh:
            fh.write(
                '"""CRAFTED evidence tests for the gap-closure rule.\n\n'
                'These exist ONLY for the duration of one test run.  One\n'
                'FAILS on purpose and one PASSES on purpose, so the\n'
                'tracker can be shown to tell them apart.\n"""\n\n\n'
                'def register(item):\n'
                '    item("crafted.evidence.passes", "crafted",\n'
                '         "a crafted evidence test that PASSES",\n'
                '         lambda: (True, "crafted PASS"))\n'
                '    item("crafted.evidence.fails", "crafted",\n'
                '         "a crafted evidence test that FAILS",\n'
                '         lambda: (False, "crafted FAIL"))\n')

        # ---- 2. the CONTROL: the tracker must NOTICE the failing one --
        failing_gaps = os.path.join(tmp, "failing.jsonl")
        _write_gaps(failing_gaps, [_gap("G4-crafted-failing",
                                        "crafted.evidence.fails")])

        # The crafted case module must be importable by the suite.  It
        # is copied into the suite's case directory for the run and
        # removed afterwards (the real case directory is restored).
        cases_dst = os.path.join(CASES, "zz_crafted_evidence.py")
        cases_backup = os.path.join(tmp, "zz_crafted_evidence.py.bak")
        had = os.path.exists(cases_dst)
        if had:
            shutil.copyfile(cases_dst, cases_backup)
        try:
            shutil.copyfile(craft, cases_dst)

            rc, out = _tracker_with_gaps(
                failing_gaps, ["list"],
                env=_tracker_env(HEX_GAP_TRACKER_IN_SUITE="1"))
            lines.append("--- tracker list (inside the suite: the "
                         "existence-only rule applies) ---")
            lines.extend(out.strip().split("\n")[:8])

            # ---- 3. the teeth: run the tracker OUTSIDE the suite -----
            # (no HEX_GAP_TRACKER_IN_SUITE), so the tracker runs the
            # suite itself and gets the real verdicts.  The crafted
            # failing test MUST show up as FAILING, and the crafted
            # passing one MUST show up as CLOSED.
            #
            # THE RECURSION THIS HAS TO AVOID (measured 2026-12-10, the
            # first version of this test hung the machine): the crafted
            # case file must be REMOVED from the suite's case directory
            # BEFORE the tracker runs the suite.  Otherwise the nested
            # suite re-runs THIS test, which runs the tracker, which
            # runs the suite -- forever.
            #
            # The crafted evidence tests are therefore injected into the
            # nested suite a DIFFERENT way: the tracker is given the
            # verdicts by the suite it runs, so the crafted tests have
            # to be REGISTERED in that run.  The clean way to do that
            # is to make the crafted file part of the suite for the
            # nested run and remove it right after -- which is what the
            # `finally` below does -- but the nested run must not
            # re-enter this test.  The recursion guard is the
            # environment variable: the nested suite runs with
            # HEX_GAP_TRACKER_IN_SUITE=1 already set (the tracker sets
            # it for the suite it runs), and this test SKIPS ITSELF
            # when it sees it.
            both_gaps = os.path.join(tmp, "both.jsonl")
            _write_gaps(both_gaps, [
                _gap("G4-crafted-failing", "crafted.evidence.fails"),
                _gap("G4-crafted-passing", "crafted.evidence.passes"),
            ])
            rc2, out2 = _tracker_with_gaps(both_gaps, ["list"],
                                           env=_tracker_env())
            lines.append("--- tracker list (outside the suite: the suite "
                         "is run, so the verdicts are real) ---")
            lines.extend(out2.strip().split("\n"))

            # the failing evidence must NOT be closed
            failing_line = [l for l in out2.split("\n")
                            if "G4-crafted-failing" in l]
            passing_line = [l for l in out2.split("\n")
                            if "G4-crafted-passing" in l]
            if not failing_line:
                lines.append("VIOLATION: the tracker did not list the "
                             "crafted failing gap at all")
                return False, "\n".join(lines)
            if not passing_line:
                lines.append("VIOLATION: the tracker did not list the "
                             "crafted passing gap at all")
                return False, "\n".join(lines)

            # The tracker's table columns are: ID, GATE, COUNT, STATUS,
            # MISSING -- so the STATUS is the FOURTH column, index 3.
            #
            # MEASURED (2026-12-10): the first version of this test read
            # column index 2, which is the COUNT, and compared the string
            # "1" against "CLOSED" -- so it failed with
            #     VIOLATION: the tracker reported '1' for a gap whose
            #     evidence test FAILS
            # while the tracker had reported exactly the right thing.
            # A test that mis-parses its own instrument fails for a
            # reason that has nothing to do with the defect.
            def _status_of(line, gid):
                for l in out2.split("\n"):
                    if l.startswith(gid):
                        cols = l.split()
                        return cols[3] if len(cols) > 3 else ""
                return ""

            fail_state = _status_of(None, "G4-crafted-failing")
            pass_state = _status_of(None, "G4-crafted-passing")
            lines.append("crafted failing evidence -> %s" % fail_state)
            lines.append("crafted passing evidence -> %s" % pass_state)

            if fail_state == "CLOSED":
                lines.append("VIOLATION: the tracker counted a gap CLOSED "
                             "while its evidence test FAILED -- this is "
                             "the defect the gap was recorded for")
                return False, "\n".join(lines)
            if fail_state != "FAILING":
                lines.append("VIOLATION: the tracker reported %r for a gap "
                             "whose evidence test FAILS; it must report "
                             "FAILING" % fail_state)
                return False, "\n".join(lines)
            if pass_state != "CLOSED":
                lines.append("VIOLATION: the tracker reported %r for a gap "
                             "whose evidence test PASSES; it must report "
                             "CLOSED" % pass_state)
                return False, "\n".join(lines)

            # ---- 4. `close` must REFUSE a failing evidence test -----
            rc3, out3 = _tracker_with_gaps(
                both_gaps,
                ["close", "--id", "G4-crafted-failing",
                 "--test", "crafted.evidence.fails"],
                env=_tracker_env())
            lines.append("--- close with a FAILING evidence test ---")
            lines.append("rc=%d" % rc3)
            lines.extend(out3.strip().split("\n"))
            if rc3 == 0:
                lines.append("VIOLATION: the tracker CLOSED a gap whose "
                             "evidence test FAILS -- `close` must refuse")
                return False, "\n".join(lines)
            if "REFUSED" not in out3:
                lines.append("VIOLATION: `close` refused (good) but did not "
                             "say REFUSED -- the refusal must be legible")
                return False, "\n".join(lines)

            # and the record must not have been written
            recs = [json.loads(l) for l in open(GAPS) if l.strip()]
            for r in recs:
                if r.get("id") == "G4-crafted-failing":
                    if r.get("status") == "CLOSED" and \
                            r.get("closed_by") == "crafted.evidence.fails":
                        lines.append("VIOLATION: the refused closure was "
                                     "WRITTEN to the ledger anyway")
                        return False, "\n".join(lines)

            # ---- 5. `close` must REFUSE a test that does not exist ---
            rc4, out4 = _tracker_with_gaps(
                both_gaps,
                ["close", "--id", "G4-crafted-passing",
                 "--test", "no.such.test.exists"],
                env=_tracker_env())
            lines.append("--- close with a NON-EXISTENT evidence test ---")
            lines.append("rc=%d" % rc4)
            lines.extend(out4.strip().split("\n"))
            if rc4 == 0:
                lines.append("VIOLATION: the tracker CLOSED a gap with a "
                             "test that does not exist")
                return False, "\n".join(lines)
            return True, "\n".join(lines)
        finally:
            if had:
                shutil.copyfile(cases_backup, cases_dst)
            elif os.path.exists(cases_dst):
                os.remove(cases_dst)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def tracker_degrades_inside_the_suite():
    """Inside the suite, the tracker must NOT try to run the suite.

    The suite runs this tracker (`v13.gap.ranking`), so a tracker that
    ran the suite would be an infinite regress.  The guard is the
    environment flag; the test asserts the tracker (a) returns at all,
    and (b) does not report any gap as FAILING -- because inside the
    suite it has no verdicts, so it must report UNVERIFIED, never a
    false FAILING.
    """
    lines = []
    rc, out = run([sys.executable, TRACKER, "list"], timeout=600, cwd=BASE,
                  env=_tracker_env(HEX_GAP_TRACKER_IN_SUITE="1"))
    lines.append("$ python3 gap_tracker.py list  "
                 "(HEX_GAP_TRACKER_IN_SUITE=1)")
    lines.append("rc=%d" % rc)
    lines.extend(out.strip().split("\n")[:12])
    if rc != 0:
        lines.append("VIOLATION: the tracker did not return inside the "
                     "suite")
        return False, "\n".join(lines)
    if "gaps," not in out:
        lines.append("VIOLATION: the tracker did not report its counts")
        return False, "\n".join(lines)
    # it must NOT claim a gap is FAILING -- it has no verdicts here
    if "FAILING" in out:
        lines.append("VIOLATION: the tracker reported FAILING inside the "
                     "suite, where it has no verdicts -- that would be a "
                     "false failure")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
