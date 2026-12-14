"""The Hex supervisor's `verify()` -- it must run EVERY check.

MEASURED 2026-12-10 (step 9, the L1 behaviour simulator): the
supervisor's `verify()` returned at the FIRST failing check.  For step 9
the gate group failed, so the three checks that came after it -- the
full-suite no-new-failures check, the report-existence check and the
number-provenance check -- never ran at all.  Their verdicts were
UNKNOWN, and two of them had never been exercised against that step's
artifacts.

That is the same defect this window found in the G4 lane: an unexercised
check is not a passing check.  A verification that stops at the first
failure cannot say which of the remaining requirements the work actually
met, so the step's acceptance is never established -- it is merely not
refused.

So the rule this item guards is:

    EVERY check runs, every failure is reported, and `info` records the
    verdict of every check -- not just the ones that ran before the
    first failure.

Two items:

  hex.supervisor.verify.runs.every.check  -- the property itself
  hex.supervisor.verify.has.teeth        -- the property can be lost

The teeth item is the important one.  It pastes the PRE-FIX `verify()`
(kept verbatim in `tests/fixtures/hex_supervisor_old_verify.py`) over a
COPY of the supervisor module -- never the live supervisor -- and
requires the property to FAIL there.  A property that cannot be lost is
not a property.
"""
import importlib.util
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE                                # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SUPERVISOR = os.path.join(os.path.dirname(BASE), "hex-supervisor.py")
OLD_VERIFY = os.path.join(os.path.dirname(HERE), "fixtures",
                           "hex_supervisor_old_verify.py")


def _load_supervisor(path=None):
    """Import the supervisor module by path, under a unique name."""
    path = path or SUPERVISOR
    name = "hex_supervisor_under_test_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def register(item):
    item("hex.supervisor.verify.runs.every.check",
         "Hex supervisor",
         "the supervisor's verify() runs EVERY check instead of "
         "returning at the first failure, and records every check's "
         "verdict -- an unexercised check is not a passing check",
         verify_runs_every_check)
    item("hex.supervisor.verify.has.teeth",
         "Hex supervisor",
         "the supervisor's verify() FAILS when the property is removed: "
         "the pre-fix early-return implementation stops at the first "
         "failure, so the later checks never run",
         verify_has_teeth)
    item("hex.supervisor.verify.classifies.a.race",
         "Hex supervisor",
         "the supervisor's verify() tells a RACE from a REGRESSION: a "
         "test that failed in the suite but PASSES in isolation is "
         "reported as a race, not as a regression",
         verify_classifies_a_race)


# --------------------------------------------------------------- helpers

def _stub_run_regression(mod, calls, raced=(), real=(), gate_fails="g9.gate.test"):
    """Replace the supervisor's regression runner with a stub.

    The stub records every call, so the test can see WHICH checks ran.
    This is the instrument's boundary: `verify()` asks for regressions
    through `run_regression`, and the stub answers at that boundary --
    it does not re-implement the rules.

    `raced` names the tests that FAIL in a suite run but PASS when run
    alone -- the race signature.  `real` names the tests that fail in
    ISOLATION too -- a real regression.  A test in neither list is
    treated as a race, because the default isolated run passes.

    `gate_fails` is the test the gate group fails on.  It is NOT the
    evidence test: the evidence test (`g9.some.test`) always passes,
    so the only failing check is the one under test.
    """
    def stub(pattern, timeout=600):
        calls.append(pattern)
        if pattern is None:
            return {"rc": 0, "passed": 100, "total": 100, "failed": 0,
                    "skipped": 0, "failing": []}
        if pattern == "g9":
            # the gate group fails -- this is what stopped step 9
            return {"rc": 1, "passed": 7, "total": 8, "failed": 1,
                    "skipped": 0, "failing": [gate_fails]}
        if pattern in real:
            # it fails on its own too -- a REAL regression
            return {"rc": 1, "passed": 0, "total": 1, "failed": 1,
                    "skipped": 0, "failing": [pattern]}
        if pattern in raced:
            # a single test run in isolation PASSES
            return {"rc": 0, "passed": 1, "total": 1, "failed": 0,
                    "skipped": 0, "failing": []}
        return {"rc": 0, "passed": 1, "total": 1, "failed": 0,
                "skipped": 0, "failing": []}
    mod.run_regression = stub


def _fake_gap_world(mod, tmp, report_rel):
    """Build a world where the target gap IS closed and everything else
    is unchanged, so every check except the one under test can pass.

    Returns (gap, before, final_path, log_path).
    """
    gid = "G9-a-test-gap"
    rows = [{"id": gid, "gate": "G9", "status": "CLOSED",
             "closed_by": "g9.some.test", "count": 1,
             "missing": "a test gap", "sample": "x", "samples": ["x"],
             "blocked_by": "none"}]
    before_rows = [dict(rows[0], status="OPEN", closed_by="")]

    def snapshot_of(rs):
        def snapshot():
            return {"rows": [dict(r) for r in rs],
                    "by_id": {r["id"]: (r.get("status", ""),
                                        r.get("closed_by", ""))
                              for r in rs},
                    "open_count": sum(1 for r in rs
                                      if r.get("status") == "OPEN")}
        return snapshot

    mod.snapshot_gaps = snapshot_of(rows)

    final_path = os.path.join(tmp, "final.txt")
    with open(final_path, "w") as fh:
        fh.write("Implemented and verified the thing.\n"
                 "The regression passed 12/12.\n"
                 "The completion report is [%s](%s).\n"
                 % (os.path.basename(report_rel), report_rel))
    log_path = os.path.join(tmp, "log.txt")
    with open(log_path, "w") as fh:
        fh.write("working output here\n")
        fh.write("12/12\n")
        # every number in the FINAL must be findable in the WORKING part
        # of the log -- the part BEFORE the echoed final report.  The
        # final names the report path, whose name carries the pid, so
        # the working part carries the path too.
        fh.write("report: %s\n" % report_rel)
        fh.write("Implemented and verified the thing.\n"
                 "The regression passed 12/12.\n")
    gap = {"id": gid, "gate": "G9"}
    return gap, snapshot_of(before_rows)(), final_path, log_path


def _install_fake_report(mod):
    """Create the report the final references, in the real reports dir.

    `verify()` resolves `work/reports/*.md` against the supervisor's
    PLATFORM constant, so the report has to be there for the check to
    have something true to find.  It is removed again afterwards.
    """
    rel = "work/reports/TMP-supervisor-verify-fixture-%d.md" % os.getpid()
    path = os.path.join(mod.PLATFORM, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write("# fixture report\n\nA report that exists.\n")
    return rel, path


# --------------------------------------------------------------- item 1

def verify_runs_every_check():
    """The gate-group check fails; every OTHER check must still run."""
    if not os.path.exists(SUPERVISOR):
        return False, "the supervisor is not at %s" % SUPERVISOR
    mod = _load_supervisor()
    tmp = tempfile.mkdtemp(prefix="hex-supervisor-verify-")
    report_path = None
    try:
        report_rel, report_path = _install_fake_report(mod)
        gap, before, final_path, log_path = _fake_gap_world(
            mod, tmp, report_rel)
        calls = []
        # the gate group fails AND the failure reproduces in isolation:
        # a REAL regression, so the step IS refused.  The point of this
        # item is not the verdict but that the LATER checks still ran.
        _stub_run_regression(mod, calls, real=("g9.gate.test",))

        ok, reasons, info = mod.verify(gap, before, final_path, log_path,
                                       run_full_suite=True, baseline=set())
        lines = ["ok=%s" % ok,
                 "reasons: %s" % reasons,
                 "regression runs requested: %s" % calls]
        for c in info.get("checks", []):
            lines.append("  %-16s %-5s %s"
                         % (c["check"], "PASS" if c["ok"] else
                            ("SKIP" if c["skip"] else "FAIL"),
                            c["detail"] or ""))

        # The gate group is made to fail, so the overall verdict MUST be
        # False.  That is the premise of the test.
        if ok:
            lines.append("FAIL: the gate group failed, so verify() must "
                         "not report ok")
            return False, "\n".join(lines)

        # THE PROPERTY: the checks that come AFTER the gate group must
        # still have run.
        ran = set(c["check"] for c in info.get("checks", []))
        for required in ("full_suite", "report_exists", "numbers"):
            if required not in ran:
                lines.append("FAIL: the %r check did not run -- the "
                             "supervisor stopped at an earlier failure, so "
                             "its verdict is UNKNOWN" % required)
                return False, "\n".join(lines)
            lines.append("the %r check ran" % required)

        # The full-suite check must have actually ASKED for the suite --
        # a check that ran but checked nothing would still be vacuous.
        if None not in calls:
            lines.append("FAIL: the full-suite check did not run the "
                         "suite: %s" % calls)
            return False, "\n".join(lines)

        # And every check must have a verdict recorded, so the receipt
        # says which ones PASSED as well as which failed.
        verdicts = dict((k, v) for k, v in info.items()
                        if k.startswith("check_"))
        lines.append("verdicts: %s" % sorted(verdicts.items()))
        if "PASS" not in verdicts.values():
            lines.append("FAIL: no check reported PASS -- the receipt "
                         "records only failures")
            return False, "\n".join(lines)
        if verdicts.get("check_report_exists") != "PASS":
            lines.append("FAIL: the report-existence check did not PASS, "
                         "even though the referenced report exists")
            return False, "\n".join(lines)

        # The failures must be reported, not just counted.
        if not reasons:
            lines.append("FAIL: the gate group failed but no reason was "
                         "reported")
            return False, "\n".join(lines)
        lines.append("the failure was reported: %s" % reasons[0])

        # And the evidence test must have been run -- it comes before the
        # gate group, but it is also part of the receipt.
        if "g9.some.test" not in calls:
            lines.append("FAIL: the evidence test was never run: %s" % calls)
            return False, "\n".join(lines)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if report_path and os.path.exists(report_path):
            os.remove(report_path)


# --------------------------------------------------------------- item 2

def verify_has_teeth():
    """Plant the pre-fix verify() and require the property to FAIL.

    The pre-fix implementation is pasted over a COPY of the supervisor
    module -- the live supervisor is never modified.  This is the same
    discipline the rest of this window uses: a probe that plants a
    mutant runs in a copy.
    """
    if not os.path.exists(SUPERVISOR):
        return False, "the supervisor is not at %s" % SUPERVISOR
    if not os.path.exists(OLD_VERIFY):
        return False, "the pre-fix verify() fixture is missing at %s" \
               % OLD_VERIFY
    lines = []
    tmp = tempfile.mkdtemp(prefix="hex-supervisor-teeth-")
    report_path = bpath = None
    try:
        # -- the property, measured on the LIVE supervisor --------------
        mod = _load_supervisor()
        report_rel, report_path = _install_fake_report(mod)
        gap, before, final_path, log_path = _fake_gap_world(
            mod, tmp, report_rel)
        calls = []
        _stub_run_regression(mod, calls)
        ok, reasons, info = mod.verify(gap, before, final_path, log_path,
                                        run_full_suite=True, baseline=set())
        ran = set(c["check"] for c in info.get("checks", []))
        lines.append("live supervisor: checks that ran = %s" % sorted(ran))
        if "numbers" not in ran or "report_exists" not in ran:
            lines.append("FAIL: the live supervisor does not run the "
                         "later checks, so the property is not there to "
                         "lose")
            return False, "\n".join(lines)

        # -- the SAME supervisor with the pre-fix verify() --------------
        src = open(SUPERVISOR, encoding="utf-8").read()
        old_body = open(OLD_VERIFY, encoding="utf-8").read()
        # the fixture file is a docstring + the function; take the function
        old_body = old_body[old_body.index("def verify("):]
        start = src.index("def verify(")
        end = src.index("# ------"
                        "----------------------------------------------------------"
                        " one step")
        broken = src[:start] + old_body.rstrip() + "\n\n\n" + src[end:]

        broken_path = os.path.join(tmp, "hex-supervisor-broken.py")
        with open(broken_path, "w") as fh:
            fh.write(broken)

        bmod = _load_supervisor(broken_path)
        brel, bpath = _install_fake_report(bmod)
        gap2, before2, final2, log2 = _fake_gap_world(bmod, tmp, brel)
        calls2 = []
        _stub_run_regression(bmod, calls2)
        bok, breasons, binfo = bmod.verify(gap2, before2, final2, log2,
                                            run_full_suite=True,
                                            baseline=set())
        bran = set(c["check"] for c in binfo.get("checks", []))
        lines.append("reverted supervisor: checks that ran = %s" % sorted(bran))
        lines.append("reverted supervisor: regression runs = %s" % calls2)
        if "numbers" in bran or "report_exists" in bran or None in calls2:
            lines.append("FAIL: the reverted supervisor still ran the "
                         "later checks, so the revert did not remove the "
                         "property and this control proves nothing")
            return False, "\n".join(lines)
        lines.append("the reverted supervisor stopped at the gate group "
                     "-- the later checks never ran, which is exactly the "
                     "defect")
        lines.append("the reverted supervisor's reasons: %s" % breasons)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        for p in (report_path, bpath):
            if p and os.path.exists(p):
                os.remove(p)


# --------------------------------------------------------------- item 3

def verify_classifies_a_race():
    """A failure that passes in isolation is a RACE, not a regression.

    MEASURED 2026-12-11: the second step-9 re-verification reported
    `gate group 'g4': 2 failed` and a NEW full-suite failure, and both
    were a RACE -- another window was rewriting the DVWA test files
    while the suite was reading them.  The same items PASSED on an
    isolated re-run.

    A verification that calls a race a regression refuses a step that is
    actually fine.  One that calls a regression a race accepts a broken
    step.  So the supervisor re-runs each failing test IN ISOLATION and
    says which it was.
    """
    if not os.path.exists(SUPERVISOR):
        return False, "the supervisor is not at %s" % SUPERVISOR
    lines = []
    tmp = tempfile.mkdtemp(prefix="hex-supervisor-race-")
    report_path = None
    try:
        mod = _load_supervisor()
        report_rel, report_path = _install_fake_report(mod)
        gap, before, final_path, log_path = _fake_gap_world(
            mod, tmp, report_rel)

        # -- the RACE case ---------------------------------------------
        calls = []
        _stub_run_regression(mod, calls, raced=("g9.gate.test",))
        ok, reasons, info = mod.verify(gap, before, final_path, log_path,
                                        run_full_suite=False, baseline=set())
        lines.append("race case: ok=%s" % ok)
        lines.append("  race_passed: %s" % info.get("race_passed"))
        lines.append("  race_real  : %s" % info.get("race_real"))
        if info.get("race_passed") != ["g9.gate.test"]:
            lines.append("FAIL: the failing test was not re-run in "
                         "isolation, so it was never classified")
            return False, "\n".join(lines)
        lines.append("  the failing test was re-run in isolation and "
                     "PASSED, so it was classified as a race")

        # The verdict must SAY so -- the reason has to name the race.
        race_check = [c for c in info.get("checks", [])
                      if c["check"] == "failure_kind"]
        if not race_check or "RACE" not in (race_check[0].get("detail")
                                             or ""):
            lines.append("FAIL: the failure_kind check does not say it "
                         "was a race: %s" % race_check)
            return False, "\n".join(lines)
        lines.append("  the check says so: %s"
                     % race_check[0]["detail"][:110])

        # A race is NOT a regression: the step must not be refused for
        # a failure that the classification proved was a race.  The
        # full-suite check that reported it is REVISED, and the
        # revision is recorded in its detail -- not silent.
        if not ok:
            lines.append("FAIL: the step was refused even though the only "
                         "failure was a RACE: reasons=%s" % reasons)
            return False, "\n".join(lines)
        lines.append("  the step is NOT refused for a race")
        suite_check = [c for c in info.get("checks", [])
                       if c["check"] in ("full_suite", "gate_group")
                       and not c["skip"]]
        if not suite_check or not suite_check[0]["ok"]:
            lines.append("FAIL: the check that reported the race was not "
                         "revised: %s" % suite_check)
            return False, "\n".join(lines)
        if "REVISED" not in (suite_check[0].get("detail") or ""):
            lines.append("FAIL: the revision was not recorded in the "
                         "check's detail: %s" % suite_check)
            return False, "\n".join(lines)
        lines.append("  the check that reported the race was revised, and "
                     "the revision is recorded in its detail")

        # -- the REGRESSION case ---------------------------------------
        mod2 = _load_supervisor()
        report_rel2, report_path2 = _install_fake_report(mod2)
        gap2, before2, final2, log2 = _fake_gap_world(mod2, tmp, report_rel2)
        calls2 = []
        # not in `raced`, so the isolated re-run fails too
        _stub_run_regression(mod2, calls2, raced=())
        def stub_fails_in_isolation(pattern, timeout=600):
            calls2.append(pattern)
            if pattern is None:
                return {"rc": 0, "passed": 100, "total": 100, "failed": 0,
                        "skipped": 0, "failing": []}
            if pattern == "g9":
                return {"rc": 1, "passed": 7, "total": 8, "failed": 1,
                        "skipped": 0, "failing": ["g9.gate.test"]}
            if pattern == "g9.gate.test":
                # it fails on its own too -- a REAL regression
                return {"rc": 1, "passed": 0, "total": 1, "failed": 1,
                        "skipped": 0, "failing": ["g9.gate.test"]}
            return {"rc": 0, "passed": 1, "total": 1, "failed": 0,
                    "skipped": 0, "failing": []}
        mod2.run_regression = stub_fails_in_isolation
        ok2, reasons2, info2 = mod2.verify(gap2, before2, final2, log2,
                                            run_full_suite=False,
                                            baseline=set())
        lines.append("regression case: ok=%s" % ok2)
        lines.append("  race_passed: %s" % info2.get("race_passed"))
        lines.append("  race_real  : %s" % info2.get("race_real"))
        if info2.get("race_passed"):
            lines.append("FAIL: a real regression was classified as a "
                         "race")
            return False, "\n".join(lines)
        if info2.get("race_real") != ["g9.gate.test"]:
            lines.append("FAIL: the real regression was not classified: %s"
                         % info2.get("race_real"))
            return False, "\n".join(lines)
        lines.append("  a failure that reproduces in isolation is "
                     "classified as a real regression")
        # A real regression MUST refuse the step.  A filter that calls
        # a regression a race accepts a broken step -- that is the
        # other half of the property.
        if ok2:
            lines.append("FAIL: a real regression did NOT refuse the step")
            return False, "\n".join(lines)
        lines.append("  a real regression DOES refuse the step")

        # -- and the LIVE supervisor must hold the property --------------
        # the teeth: revert the classification and the check must fail.
        src = open(SUPERVISOR, encoding="utf-8").read()
        broken = src.replace(
            "            elif r[\"failed\"] == 0:\n"
            "                raced.append(name)\n",
            "            elif True:\n"
            "                raced.append(name)\n")
        if broken == src:
            lines.append("FAIL: the revert pattern did not match -- the "
                         "classification has changed shape")
            return False, "\n".join(lines)
        broken_path = os.path.join(tmp, "hex-supervisor-norace.py")
        with open(broken_path, "w") as fh:
            fh.write(broken)
        bmod = _load_supervisor(broken_path)
        brel, bpath = _install_fake_report(bmod)
        gap3, before3, final3, log3 = _fake_gap_world(bmod, tmp, brel)
        bcalls = []
        _stub_run_regression(bmod, bcalls, raced=())
        def stub_all_race(pattern, timeout=600):
            bcalls.append(pattern)
            if pattern is None:
                return {"rc": 0, "passed": 100, "total": 100, "failed": 0,
                        "skipped": 0, "failing": []}
            if pattern == "g9":
                return {"rc": 1, "passed": 7, "total": 8, "failed": 1,
                        "skipped": 0, "failing": ["g9.gate.test"]}
            if pattern == "g9.gate.test":
                return {"rc": 1, "passed": 0, "total": 1, "failed": 1,
                        "skipped": 0, "failing": ["g9.gate.test"]}
            return {"rc": 0, "passed": 1, "total": 1, "failed": 0,
                    "skipped": 0, "failing": []}
        bmod.run_regression = stub_all_race
        bok, breasons, binfo = bmod.verify(gap3, before3, final3, log3,
                                            run_full_suite=False,
                                            baseline=set())
        lines.append("reverted supervisor: race_passed=%s race_real=%s"
                     % (binfo.get("race_passed"), binfo.get("race_real")))
        if binfo.get("race_real"):
            lines.append("FAIL: the reverted supervisor still classified "
                         "a real regression as real -- the revert did not "
                         "remove the property")
            return False, "\n".join(lines)
        lines.append("  the reverted supervisor calls EVERY failure a "
                     "race -- that is the defect")
        # The property that is LOST: with every failure called a race,
        # the REAL regression is no longer refused -- the supervisor
        # accepts a broken step.
        if not bok:
            lines.append("FAIL: the reverted supervisor still refused the "
                         "step -- the revert did not remove the property")
            return False, "\n".join(lines)
        lines.append("  the reverted supervisor ACCEPTS a broken step -- "
                     "the property is gone")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        for p in (report_path, locals().get("report_path2"),
                  locals().get("bpath")):
            if p and os.path.exists(p):
                os.remove(p)
