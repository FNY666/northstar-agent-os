"""INFRA -- the suite's own verdict vocabulary must not lose a skip.

THE DEFECT
----------
`tests/run.py` and `tests/cases/_common.py` each defined their OWN
`SKIP = object()`.  They were different objects, and `run.py` compared
the verdict with `verdict is SKIP`, so a `_common.skipped()` verdict was
never recognised.  MEASURED 2026-12-12: with `/usr/sbin` removed from
`PATH` the item `kali.john.crack` returned `RESULT 1/1 passed` -- it had
SKIPPED, and the suite counted the skip as evidence.

There was a SECOND, independent defect in the same place: `run.py`'s own
`skipped()` returns the TUPLE `(SKIP, reason)`, but the loop tested
`verdict is SKIP` -- the bare object.  The tuple never matched, and when
it fell through to `ok, detail = verdict`, `ok` was the sentinel OBJECT,
which is TRUTHY.  So `run.py`'s own skip was ALSO recorded as a PASS.

WHY IT MATTERS
--------------
A skipped item proves NOTHING: the capability was not exercised.  The
gap tracker already refuses to close a gap on a skipped evidence test
("SKIP proves nothing -- a skipped evidence test is not a passing one"),
but the suite was contradicting the tracker: it published "PASS" for
items it had not run.  The tracker reads the suite's own verdicts, so
the two disagreed, and the tracker's refusal was the only thing standing
between a skipped item and a closed gap.

WHAT THIS ITEM CHECKS
---------------------
Three things, and the third is the one that makes the first two mean
something:

  1. The sentinel is SHARED: `run.py` and `_common.py` import the SAME
     object, so a verdict from either is recognised by the other.
  2. The verdict TRAVELS AS A TUPLE `(SKIP, reason)` and the receiver
     recognises it -- including the reason string.
  3. END TO END: a real suite run in which an item skips reports
     **SKIP**, never **PASS**.  This is checked by RUNNING the suite
     (as a child process) with a purpose-built case module that skips,
     and reading the verdict out of the suite's own `--results-json`.

The end-to-end check is the one that matters: the first two are about
the vocabulary, the third is about what the suite actually PUBLISHES.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
BASE = os.path.dirname(TESTS)
sys.path.insert(0, HERE)

import skip_verdict   # noqa: E402


#: A purpose-built case module, written to a temporary directory and run
#: by the suite.  It registers one item that SKIPS and one that PASSES,
#: so the suite's own verdict for a skip can be read out of its output.
_SKIP_CASE_MODULE = '''
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from _common import skipped


def register(item):
    item("w12.skip.probe.skips", "W12 skip probe",
         "this item SKIPS with a reason, and the suite must say SKIP",
         skips)
    item("w12.skip.probe.passes", "W12 skip probe",
         "this item PASSES, so the probe is not trivially all-SKIP",
         passes)


def skips():
    return skipped("w12: this item deliberately skipped")


def passes():
    return True, "w12: this item passed"
'''


def register(item):
    item("infra.suite.skip.is.a.skip", "INFRA",
         "a skipped item is reported as SKIP, never as a PASS -- the "
         "sentinel is shared and the verdict is recognised end to end",
         skip_is_a_skip)
    item("infra.suite.skip.control", "INFRA",
         "the skip check is not vacuous: with the sentinel split back "
         "into two objects the same check FAILS",
         skip_control)


def _load(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_probe_tree(tmp):
    """Build a COPY of the suite with a purpose-built skipping item.

    The suite loads its case modules from ITS OWN `tests/cases/`, so a
    probe module cannot simply be dropped into a temp directory -- the
    suite would never see it.  The tree is therefore COPIED: the copy's
    `tests/cases/` holds the probe module, and the copy's `tests/` holds
    the suite's own `run.py` and `skip_verdict.py`.

    A COPY, not the shared tree: another window may be running the suite
    from this very directory, and a probe that writes into it would be
    both a race and a mutation of somebody else's evidence.
    """
    import shutil
    tree = os.path.join(tmp, "suite")
    os.makedirs(tree, exist_ok=True)
    tests_copy = os.path.join(tree, "tests")
    os.makedirs(tests_copy, exist_ok=True)
    shutil.copy(os.path.join(TESTS, "run.py"),
                os.path.join(tests_copy, "run.py"))
    shutil.copy(os.path.join(TESTS, "skip_verdict.py"),
                os.path.join(tests_copy, "skip_verdict.py"))
    cases_copy = os.path.join(tests_copy, "cases")
    os.makedirs(cases_copy, exist_ok=True)
    shutil.copy(os.path.join(TESTS, "cases", "_common.py"),
                os.path.join(cases_copy, "_common.py"))
    with open(os.path.join(cases_copy, "w12_skip_probe.py"), "w") as fh:
        fh.write(_SKIP_CASE_MODULE)
    return tests_copy


def _run_probe_suite(tmp, tests_copy):
    """Run the REAL suite (a copy) over the probe module."""
    results = os.path.join(tmp, "results.json")
    proc = subprocess.run(
        [sys.executable, os.path.join(tests_copy, "run.py"),
         "--only", "w12.skip.probe.skips,w12.skip.probe.passes",
         "--results-json", results],
        capture_output=True, text=True, timeout=300,
        cwd=tmp, env=_env(tmp))
    with open(results) as fh:
        payload = json.load(fh)
    return proc, payload


def _env(tmp):
    e = dict(os.environ)
    e["PYTHONPATH"] = tmp + os.pathsep + e.get("PYTHONPATH", "")
    return e


def _status_of(payload, name):
    for r in payload.get("results", []):
        if r.get("name") == name:
            return r.get("status")
    return None


def skip_is_a_skip():
    """The shared sentinel, the recognised tuple, and the end-to-end run."""
    lines = []
    problems = []

    # --- 1. the sentinel is SHARED -----------------------------------
    run = _load("w12_runmod", os.path.join(TESTS, "run.py"))
    common = _load("w12_commonmod", os.path.join(TESTS, "cases",
                                                  "_common.py"))
    lines.append("  run.py SKIP is _common SKIP      : %s"
                 % (run.SKIP is common.SKIP))
    if run.SKIP is not common.SKIP:
        problems.append("run.py and _common.py have DIFFERENT skip "
                        "sentinels: a verdict from one is not recognised "
                        "by the other")
    if run.SKIP is not skip_verdict.SKIP:
        problems.append("run.py does not use the shared sentinel from "
                        "tests/skip_verdict.py")
    if common.SKIP is not skip_verdict.SKIP:
        problems.append("_common.py does not use the shared sentinel from "
                        "tests/skip_verdict.py")

    # --- 2. the verdict travels as a tuple and is recognised --------
    for label, verdict in (("_common.skipped", common.skipped("why")),
                            ("run.skipped", run.skipped("why"))):
        ok = run.is_skip(verdict)
        reason = run.skip_reason(verdict)
        lines.append("  %-18s recognised=%-5s reason=%r"
                     % (label, ok, reason))
        if not ok:
            problems.append("the %s() verdict is NOT recognised as a skip"
                            % label)
        if reason != "why":
            problems.append("the %s() verdict lost its reason (got %r)"
                            % (label, reason))
        # The tuple form must be recognised, not just the bare object:
        # `skipped()` returns a TUPLE and the old `verdict is SKIP` test
        # could never match it.
        if not isinstance(verdict, tuple):
            problems.append("%s() does not return the (SKIP, reason) "
                            "tuple" % label)

    # --- 3. END TO END: the suite PUBLISHES a skip as SKIP ----------
    with tempfile.TemporaryDirectory(prefix="w12-skip-probe-") as tmp:
        tests_copy = _make_probe_tree(tmp)
        proc, payload = _run_probe_suite(tmp, tests_copy)
        by_name = {r.get("name"): r.get("status")
                   for r in payload.get("results", [])}
        lines.append("  suite rc=%d  published verdicts: %s"
                     % (proc.returncode, by_name))
        if proc.returncode != 0:
            lines.append("  the probe suite's own output:")
            for ln in (proc.stdout or "").splitlines()[-12:]:
                lines.append("    %s" % ln)
        skip_status = _status_of(payload, "w12.skip.probe.skips")
        pass_status = _status_of(payload, "w12.skip.probe.passes")
        lines.append("  the skipping item's published status : %r"
                     % skip_status)
        lines.append("  the passing  item's published status : %r"
                     % pass_status)
        if skip_status != "SKIP":
            problems.append("a skipping item was published as %r, not SKIP"
                            % skip_status)
        if pass_status != "PASS":
            problems.append("the control item was published as %r, not "
                            "PASS -- the probe is broken, so the skip "
                            "check above proves nothing" % pass_status)
        # The summary counters must agree with the published verdicts.
        lines.append("  summary: passed=%s failed=%s skipped=%s"
                     % (payload.get("passed"), payload.get("failed"),
                        payload.get("skipped")))
        if payload.get("skipped") != 1:
            problems.append("the summary counted %r skipped items, not 1"
                            % payload.get("skipped"))
        if payload.get("passed") != 1:
            problems.append("the summary counted %r passed items, not 1 "
                            "-- a skip was counted as a pass"
                            % payload.get("passed"))

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def skip_control():
    """The check must be ABLE to fail: re-split the sentinel and it must.

    The mutation is applied to a COPY of the suite -- the shared tree is
    never modified, because another window may be reading it.
    """
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12-skip-control-") as tmp:
        cases_dir = os.path.join(tmp, "cases")
        os.makedirs(cases_dir, exist_ok=True)
        import shutil
        shutil.copy(os.path.join(TESTS, "cases", "_common.py"),
                    os.path.join(cases_dir, "_common.py"))
        with open(os.path.join(cases_dir, "w12_skip_probe.py"), "w") as fh:
            fh.write(_SKIP_CASE_MODULE)

        # The MUTATION: give `_common` its OWN sentinel again, exactly as
        # it had before the fix, and copy the suite's `run.py` beside it
        # so the two are separate modules with separate objects.
        shutil.copy(os.path.join(TESTS, "skip_verdict.py"),
                    os.path.join(tmp, "skip_verdict.py"))
        shutil.copy(os.path.join(TESTS, "run.py"),
                    os.path.join(tmp, "run.py"))
        common_path = os.path.join(cases_dir, "_common.py")
        with open(common_path) as fh:
            src = fh.read()
        mutated = src.replace(
            "from skip_verdict import SKIP, is_skip, skip_reason",
            "SKIP = object()\n\n\ndef is_skip(v):\n"
            "    return v is SKIP\n\n\ndef skip_reason(v):\n"
            "    return ''")
        if mutated == src:
            lines.append("VIOLATION: the mutation did not apply -- the "
                         "import line is not what the control expects")
            return False, "\n".join(lines)
        with open(common_path, "w") as fh:
            fh.write(mutated)

        results = os.path.join(tmp, "results.json")
        rc = subprocess.run(
            [sys.executable, os.path.join(tmp, "run.py"),
             "--only", "w12.skip.probe.skips,w12.skip.probe.passes",
             "--results-json", results],
            capture_output=True, text=True, timeout=300,
            cwd=tmp, env=_env(tmp))
        with open(results) as fh:
            payload = json.load(fh)
        by_name = {r.get("name"): r.get("status")
                   for r in payload.get("results", [])}
        skip_status = _status_of(payload, "w12.skip.probe.skips")
        pass_status = _status_of(payload, "w12.skip.probe.passes")
        lines.append("  with the sentinel split back apart:")
        lines.append("    the skipping item's published status : %r"
                     % skip_status)
        lines.append("    summary: passed=%s failed=%s skipped=%s"
                     % (payload.get("passed"), payload.get("failed"),
                        payload.get("skipped")))
        # The whole point: with the sentinel split, the skip is NO
        # LONGER published as SKIP.  The exact shape depends on whether
        # the suite also has the "a verdict that is neither a skip nor
        # a (bool, str) pair is a broken item" guard -- with the guard
        # the mis-recorded skip surfaces as a FAIL, without it as a
        # PASS.  Either way the defect is caught, and either way the
        # main item's check is not vacuous.
        #
        # MEASURED on the ORIGINAL pre-fix code (no guard either): the
        # skipping item was published as **PASS**, and the summary read
        # `passed=2 failed=0 skipped=0` -- a PASS for an item that never
        # ran.
        if skip_status == "SKIP":
            problems.append("CONTROL FAILED: with the sentinel split the "
                            "skipping item was STILL published as SKIP, so "
                            "the main item's check cannot tell a shared "
                            "sentinel from a split one")
        else:
            lines.append("    -> the split sentinel made the skip "
                         "disappear: it was published as %r" % skip_status)
        if pass_status != "PASS":
            problems.append("the control's passing item was published as "
                            "%r, not PASS" % pass_status)

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
