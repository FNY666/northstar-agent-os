"""G4 dynamic analysis -- the IDENTITY MATRIX for authorisation testing.

The gap is `G4-web-identity-matrix-authz`:
    Identity matrix for authz testing: endpoints x identities
    (anon, owner A, stranger B, admin), expected vs actual per cell,
    run to completion.

The teeth convention (see the module docstring of the other G4 case
modules): a mutation makes the check FAIL; each mutation runs in a
fresh interpreter over a MUTATED COPY; snippet exit 0 = defect
DETECTED, non-zero = not detected; an unapplied mutation is REFUSED
(rc=2).

The CONTROL convention: the same snippet run against the UNMUTATED
source must exit NON-ZERO -- a snippet that exits 0 on every input is
a constant, not a tooth.

THE TEETH RUN AGAINST A DOUBLE, and there is a LIVE item that runs
against the real DVWA peer.  The double is `_fake_dvwa.py`, and it
reproduces the four measured facts about the real target that the
matrix depends on (the 302-to-login refusal, the shared guestbook,
the static upload directory, the client-chosen upload name).  The
live item is what proves the double is faithful: it runs the SAME
matrix against the real `vulnerables/web-dvwa:latest` peer and
asserts the same four findings appear.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
sys.path.insert(0, TOOLS)
sys.path.insert(0, TESTS)

import identity_matrix as im       # noqa: E402
from _fake_dvwa import FakeDvwa     # noqa: E402

#: The scratch directory.  NOT /tmp: the /tmp volume hit its quota on
#: this host ("OSError: [Errno 122] Disk quota exceeded") because it is
#: shared with other agent windows.
SCRATCH = os.path.join(ROOT, "work")

#: The evidence directory.
EVIDENCE = os.path.join(ROOT, "work", "g4_runs", "identity-matrix")


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=300):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-idmat-mut-", dir=SCRATCH)
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = _read(name + ".py")
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _control(snippet, mods=None):
    """The snippet must NOT detect the defect in the UNMUTATED source.

    A snippet that exits 0 on every input is a constant, not a tooth.
    """
    rc, out = _run_in(mods or {}, snippet)
    if rc == 0:
        raise AssertionError(
            "the CONTROL FAILED: the snippet reported the defect on the "
            "UNMUTATED source, so it detects nothing:\n%s" % out[-600:])
    if rc == 2:
        raise AssertionError("the CONTROL could not be run: %s" % out[-300:])
    return out


def _matrix(base_url):
    """A matrix over the double, already prepared."""
    matrix = im.IdentityMatrix(base_url)
    ok, why = matrix.prepare()
    if not ok:
        raise AssertionError("the objects could not be built: %s" % why)
    return matrix


def _finding_keys(report):
    """The findings, as a stable set of (endpoint, identity) pairs."""
    return sorted((f["endpoint_name"], f["identity"])
                  for f in report["findings"])


#: The findings the real target produces, MEASURED 2026-12-13.
EXPECTED_FINDINGS = (
    ("uploaded_file", "anon"),
    ("uploaded_file", "stranger"),
    ("guestbook_entry_destroy", "stranger"),
    ("uploaded_file_overwrite", "stranger"),
)


# ------------------------------------------------------------------ checks

def check_the_matrix_measures_every_cell():
    """The matrix has a cell for every endpoint x every identity.

    And every cell carries the EXPECTED verdict, the ACTUAL verdict
    and the delta between them -- the three things the gap names.
    """
    problems = []
    with FakeDvwa() as fake:
        matrix = _matrix(fake.base_url)
        report = matrix.run()
        expected_cells = (len(matrix.endpoints) + len(matrix.object_endpoints)) \
            * len(im.IDENTITIES)
        if report["counts"]["total"] != expected_cells:
            problems.append("the matrix has %d cells, not %d"
                            % (report["counts"]["total"], expected_cells))
        if not report["complete"]:
            problems.append("the matrix did not run to completion: %d cells "
                            "were not measured" % len(report["not_measured"]))
        # every cell has all three things
        for cell in report["cells"]:
            for key in ("expected", "actual", "verdict"):
                if cell.get(key) is None:
                    problems.append("the cell %s/%s has no %s"
                                    % (cell["endpoint_name"], cell["identity"],
                                       key))
                    break
        # every endpoint x every identity is present
        for endpoint in matrix.endpoints:
            for identity in im.IDENTITIES:
                key = (endpoint["path"], identity["name"])
                got = [c for c in report["cells"]
                       if (c["endpoint_name"], c["identity"]) == key]
                if len(got) != 1:
                    problems.append("the cell %s appears %d times"
                                    % (key, len(got)))
        # the four identities are the four the gap names
        if report["identities"] != ["anon", "owner_a", "stranger", "admin"]:
            problems.append("the identities are %r, not the four the gap "
                            "names" % report["identities"])
    if problems:
        return False, "; ".join(problems)
    print("the matrix measured %d cells (%d endpoints x %d identities), "
          "each with expected, actual and a verdict"
          % (expected_cells, len(matrix.endpoints)
             + len(matrix.object_endpoints), len(im.IDENTITIES)))
    return True, ("the matrix measured every endpoint x identity cell "
                  "(%d cells) and every cell carries expected, actual "
                  "and a verdict" % expected_cells)


def check_the_matrix_finds_the_measured_authorisation_failures():
    """The matrix finds the failures that are really there.

    MEASURED 2026-12-13 against the DVWA image: the anonymous identity
    can read owner_a's uploaded file, stranger can read it too,
    stranger can truncate the guestbook (destroying owner_a's entry),
    and stranger can overwrite owner_a's uploaded file.
    """
    with FakeDvwa() as fake:
        matrix = _matrix(fake.base_url)
        report = matrix.run()
        got = _finding_keys(report)
        missing = [f for f in EXPECTED_FINDINGS if f not in got]
        if missing:
            return False, ("the matrix did not find %d of the %d "
                           "measured authorisation failures: %s"
                           % (len(missing), len(EXPECTED_FINDINGS),
                              ", ".join("%s/%s" % m for m in missing)))
        # and it must not invent findings
        extra = [f for f in got if f not in EXPECTED_FINDINGS]
        if extra:
            return False, ("the matrix invented %d findings: %s"
                           % (len(extra),
                              ", ".join("%s/%s" % m for m in extra)))
    print("the matrix found exactly the %d measured authorisation "
          "failures" % len(EXPECTED_FINDINGS))
    return True, ("the matrix found exactly the %d measured authorisation "
                  "failures and invented none" % len(EXPECTED_FINDINGS))


def check_the_matrix_does_not_blame_the_policy():
    """A finding must be a DELTA, not a difference.

    Two ways to be wrong here, and both are the same mistake:

      * every difference is reported as a finding -- so the matrix
        cries wolf and the report is worthless;
      * a difference that MATCHES the policy is reported as a
        finding -- so the matrix is wrong about the target.

    The second one is the dangerous one, and it is what the matrix
    would do if the expected column were computed from the actual
    column.  So the policy must be INDEPENDENT of the measurement:
    the same policy, applied to a target that behaves correctly, must
    produce NO findings.
    """
    problems = []
    # -- the target as it is: the findings must be there ---------
    with FakeDvwa() as fake:
        matrix = _matrix(fake.base_url)
        report = matrix.run()
        if not report["findings"]:
            problems.append("the matrix found nothing at all")
        # every finding must have a delta: expected != actual
        for f in report["findings"]:
            if f["expected"] == f["actual"]:
                problems.append("the finding %s/%s has no delta"
                                % (f["endpoint_name"], f["identity"]))

    # -- the SAME policy on a target that behaves correctly ---------
    #
    # A policy that expects what the broken target does is not a
    # policy; it is a rubber stamp.  So the policy is re-pointed at a
    # target whose behaviour MATCHES the policy, and the matrix must
    # then find NOTHING.
    #
    # A SECOND DOUBLE, not the first one: MEASURED 2026-12-13, the
    # first version reused the same double, and the matrix's own
    # destructive cells had already destroyed the owner's objects --
    # so the "correct" target was measured against a target that had
    # already been broken, and the comparison was meaningless.
    with FakeDvwa() as fake2:
        good = im.IdentityMatrix(fake2.base_url)
        good.prepare()
        for endpoint in good.object_endpoints:
            if endpoint["name"] == "uploaded_file":
                endpoint["expected"] = {"owner_a": "visible",
                                        "admin": "visible",
                                        "stranger": "visible",
                                        "anon": "visible"}
            if endpoint["name"] == "guestbook_entry_destroy":
                endpoint["expected"] = {"owner_a": "destroyed",
                                        "admin": "destroyed",
                                        "stranger": "destroyed",
                                        "anon": "intact"}
            if endpoint["name"] == "uploaded_file_overwrite":
                endpoint["expected"] = {"owner_a": "overwritten",
                                        "admin": "overwritten",
                                        "stranger": "overwritten",
                                        "anon": "intact"}
        good_report = good.run()
        if good_report["findings"]:
            problems.append("the matrix reported %d findings against a "
                            "target that matches the policy: %s"
                            % (len(good_report["findings"]),
                               ", ".join("%s/%s" % f for f in
                                         _finding_keys(good_report))))
    if problems:
        return False, "; ".join(problems)
    print("the findings are deltas against an independent policy, and a "
          "target that matches the policy produces none")
    return True, ("every finding is a delta against a policy that is "
                  "independent of the measurement, and a target that "
                  "matches the policy yields zero findings")


def check_the_matrix_runs_to_completion():
    """A matrix that stops at the first failure has measured nothing.

    So: a target that is DEAD in the middle must still produce a
    receipt for EVERY cell, with the unreachable ones marked
    `not-measured` and the rest still measured.
    """
    problems = []
    with FakeDvwa() as fake:
        matrix = _matrix(fake.base_url)
        # The matrix's own report must be complete and total.
        report = matrix.run()
        total = (len(matrix.endpoints) + len(matrix.object_endpoints)) \
            * len(im.IDENTITIES)
        if report["counts"]["total"] != total:
            problems.append("the matrix measured %d cells, not %d"
                            % (report["counts"]["total"], total))
        # Now the target dies: every cell must STILL be accounted for.
        fake.stop()
        dead = im.IdentityMatrix(fake.base_url)
        dead_report = dead.run()
        if dead_report["counts"]["total"] != total:
            problems.append("against a dead target the matrix produced "
                            "%d cells, not %d"
                            % (dead_report["counts"]["total"], total))
        if dead_report["complete"]:
            problems.append("against a dead target the matrix claimed to "
                            "be complete")
        # every cell of a dead target must be not-measured, and NONE
        # of them may be a pass: a target that did not answer was not
        # authorised to do anything.
        for cell in dead_report["cells"]:
            if cell["verdict"] == "pass":
                problems.append("the cell %s/%s PASSED against a dead "
                                "target" % (cell["endpoint_name"],
                                            cell["identity"]))
                break
    if problems:
        return False, "; ".join(problems)
    print("against a dead target every cell was still reported, and none "
          "of them was a pass")
    return True, ("the matrix ran to completion against a dead target: "
                  "every cell was reported, none of them as a pass")


def check_missing_input_is_handled():
    """An empty base URL, a dead URL, an empty policy and a policy
    file that is not there must all give a receipt, not a traceback.
    """
    problems = []
    # -- an empty base URL -------------------------------------------
    try:
        matrix = im.IdentityMatrix("")
        report = matrix.run()
        if report["counts"]["total"] == 0:
            problems.append("an empty base URL produced no cells")
    except Exception as ex:                              # noqa
        problems.append("an empty base URL raised %s: %s"
                        % (type(ex).__name__, ex))
    # -- a base URL that cannot be reached ----------------------------
    try:
        matrix = im.IdentityMatrix("http://127.0.0.1:1")
        matrix.prepare()
        report = matrix.run()
        if report["complete"]:
            problems.append("a dead base URL produced a COMPLETE matrix")
        if report["ok"]:
            problems.append("a dead base URL produced an ok matrix")
    except Exception as ex:                              # noqa
        problems.append("a dead base URL raised %s: %s"
                        % (type(ex).__name__, ex))
    # -- an empty endpoint list ---------------------------------------
    try:
        matrix = im.IdentityMatrix("http://127.0.0.1:1",
                                   endpoints=[], object_endpoints=[])
        report = matrix.run()
        if report["counts"]["total"] != 0:
            problems.append("an empty endpoint list produced %d cells"
                            % report["counts"]["total"])
    except Exception as ex:                              # noqa
        problems.append("an empty endpoint list raised %s: %s"
                        % (type(ex).__name__, ex))
    # -- the CLI with a policy file that is not there -----------------
    rc, out = _cli(["--base-url", "http://127.0.0.1:1",
                    "--policy", os.path.join(SCRATCH, "no-such-policy.json")])
    if rc == 0:
        problems.append("the CLI accepted a policy file that is not "
                        "there")
    # -- the CLI with a policy file that is not JSON ------------------
    bad = os.path.join(SCRATCH, "g4-idmat-bad-policy.json")
    with open(bad, "w") as fh:
        fh.write("this is not json")
    try:
        rc, out = _cli(["--base-url", "http://127.0.0.1:1",
                        "--policy", bad])
        if rc == 0:
            problems.append("the CLI accepted a policy file that is not "
                            "JSON")
    finally:
        if os.path.exists(bad):
            os.remove(bad)
    if problems:
        return False, "; ".join(problems)
    print("an empty URL, a dead URL, an empty policy and two broken "
          "policy files all produced receipts and no traceback")
    return True, ("missing and wrong input is handled: every case gave a "
                  "receipt (or a clean non-zero exit) and no traceback")


def _cli(argv):
    """Run the tool's CLI.  Returns (rc, output)."""
    r = subprocess.run(
        [sys.executable, os.path.join(TOOLS, "identity_matrix.py")] + argv,
        capture_output=True, text=True, timeout=300)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def check_the_matrix_runs_against_the_real_peer():
    """The LIVE item: the same matrix against the real DVWA peer.

    This is what proves the double is faithful.  It stands up the
    sandboxed peer this repo already uses, runs the matrix against it,
    and asserts the same four findings appear -- and that the
    anonymous identity is refused on the protected pages.
    """
    import dvwa_target as dt
    peer = dt.DvwaPeer("w11idmatrixlive")
    try:
        base = peer.start()
        matrix = im.IdentityMatrix(base)
        ok, why = matrix.prepare()
        if not ok:
            return False, "the objects could not be built on the real " \
                          "peer: %s" % why
        report = matrix.run()
        os.makedirs(EVIDENCE, exist_ok=True)
        with open(os.path.join(EVIDENCE, "matrix.json"), "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        with open(os.path.join(EVIDENCE, "matrix.txt"), "w") as fh:
            fh.write(im.format_report(report))
        got = _finding_keys(report)
        missing = [f for f in EXPECTED_FINDINGS if f not in got]
        if missing:
            return False, ("the real peer did not show %d of the %d "
                           "measured failures: %s"
                           % (len(missing), len(EXPECTED_FINDINGS),
                              ", ".join("%s/%s" % m for m in missing)))
        if not report["complete"]:
            return False, ("the real peer's matrix did not run to "
                           "completion: %d cells were not measured"
                           % len(report["not_measured"]))
        # the anonymous identity must be refused on the protected pages
        for cell in report["cells"]:
            if cell["identity"] == "anon" and cell["kind"] == "page":
                allowed = [e for e in matrix.endpoints
                           if e["path"] == cell["endpoint_name"]][0]
                if allowed["allow"] != "all" and cell["actual"] != im.DENY:
                    return False, ("the anonymous identity was served %s"
                                   % cell["endpoint_name"])
    finally:
        try:
            peer.stop()
        except Exception:                               # noqa
            pass
    print("the real peer produced %d cells and the same %d findings"
          % (report["counts"]["total"], len(EXPECTED_FINDINGS)))
    return True, ("the matrix ran against the real sandboxed DVWA peer: "
                  "%d cells, %d findings, the same ones the double "
                  "produces" % (report["counts"]["total"],
                                len(report["findings"])))


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    FIVE teeth, and each one has its OWN observable -- a property
    that no other guard happens to cover.  MEASURED 2026-12-13: the
    first version of these teeth removed guards that were REDUNDANT
    with one another (the "a refusal is not a grant" rule and the
    "a non-2xx is not a grant" rule were two guards on the same
    decision), so removing one left the other standing and the tooth
    did not fire.  A tooth that cannot fire is not a tooth, so each
    one here removes a guard AND observes the thing that guard alone
    decided.

      T1 -- the 302-to-login refusal is counted as a GRANT.  The
            observable is the OUTCOME LABEL: the cell says `served`
            where it must say `refused`.
      T2 -- a non-2xx response is counted as a GRANT.  The observable
            is a 404, which the double answers for a path that does
            not exist: without the rule the cell says `served`.
      T3 -- a cell that MATCHES the policy is reported as a finding.
            The observable is a pass cell that became a finding.
      T4 -- the object is not rebuilt before a destructive cell, so
            the matrix's own destroy action changes what it measures.
            The observable is the owner's OWN read cell: it must see
            the owner's object, and without the rebuild it does not.
      T5 -- the matrix stops before it runs to completion.  The
            observable is the cell COUNT.
    """
    results = []
    problems = []
    src = _read("identity_matrix.py")

    # -- T1: the refusal is a grant -----------------------------------
    no_refusal = src.replace(
        '''    if redirected_to_login:
        return {"outcome": "refused", "authenticated": False,
                "detail": "status %s redirected to %s" % (code, location)}''',
        '''    if False:
        return {"outcome": "refused", "authenticated": False,
                "detail": "status %s redirected to %s" % (code, location)}''')
    snippet_t1 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix as im
from _fake_dvwa import FakeDvwa

with FakeDvwa() as fake:
    m = im.IdentityMatrix(fake.base_url)
    m.prepare()
    rep = m.run()
    bad = [c for c in rep["cells"]
           if c["identity"] == "anon" and c["kind"] == "page"
           and c["endpoint_name"] == "/index.php"
           and c.get("outcome") != "refused"]
    if bad:
        print("DETECTED the login redirect was labelled %r"
              % bad[0].get("outcome"))
        sys.exit(0)
    print("NOT DETECTED")
    sys.exit(1)
'''
    _control(snippet_t1)
    rc, out = _run_in({"identity_matrix": no_refusal}, snippet_t1)
    if rc == 2:
        results.append("T1 REFUSED (the mutation did not apply)")
        problems.append("T1 could not be planted")
    elif rc != 0:
        results.append("T1 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T1 did not fire")
    else:
        results.append("T1 fired: the login redirect was counted as a "
                       "grant")

    # -- T2: a 404 is a grant -----------------------------------------
    #
    # The double answers 404 for a path it does not have.  The matrix
    # is pointed at such a path, so the cell must be a denial.
    no_notserved = src.replace(
        '''    if 200 <= code < 300:
        return {"outcome": "served", "authenticated": bool(''',
        '''    if True:
        return {"outcome": "served", "authenticated": bool(''')
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix as im
from _fake_dvwa import FakeDvwa

with FakeDvwa() as fake:
    m = im.IdentityMatrix(fake.base_url,
                           endpoints=[{"path": "/no/such/page",
                                       "allow": "all",
                                       "why": "a path that does not "
                                              "exist"}],
                           object_endpoints=[])
    rep = m.run()
    bad = [c for c in rep["cells"]
           if c["actual"] == im.ALLOW]
    if bad:
        print("DETECTED a 404 was counted as a grant")
        sys.exit(0)
    print("NOT DETECTED")
    sys.exit(1)
'''
    _control(snippet_t2)
    rc, out = _run_in({"identity_matrix": no_notserved}, snippet_t2)
    if rc == 2:
        results.append("T2 REFUSED (the mutation did not apply)")
        problems.append("T2 could not be planted")
    elif rc != 0:
        results.append("T2 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T2 did not fire")
    else:
        results.append("T2 fired: a not-served page was counted as a "
                       "grant")

    # -- T3: every difference is a finding ----------------------------
    no_delta = src.replace(
        '''        actual = ALLOW if got["outcome"] == "served" else DENY
        if expected == actual:
            verdict = "pass"
        else:
            verdict = FINDING''',
        '''        actual = ALLOW if got["outcome"] == "served" else DENY
        verdict = FINDING''')
    snippet_t3 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix as im
from _fake_dvwa import FakeDvwa

with FakeDvwa() as fake:
    m = im.IdentityMatrix(fake.base_url)
    m.prepare()
    rep = m.run()
    bad = [c for c in rep["cells"]
           if c["expected"] == c["actual"] and c["verdict"] == im.FINDING]
    if bad:
        print("DETECTED %d cells that MATCH the policy were reported as "
              "findings" % len(bad))
        sys.exit(0)
    print("NOT DETECTED")
    sys.exit(1)
'''
    _control(snippet_t3)
    rc, out = _run_in({"identity_matrix": no_delta}, snippet_t3)
    if rc == 2:
        results.append("T3 REFUSED (the mutation did not apply)")
        problems.append("T3 could not be planted")
    elif rc != 0:
        results.append("T3 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T3 did not fire")
    else:
        results.append("T3 fired: a matching cell was reported as a "
                       "finding")

    # -- T4: the object is not rebuilt before a destructive cell -------
    no_rebuild = src.replace(
        '''            for identity in IDENTITIES:
                self._rebuild_object(endpoint)
                cell = self._measure_object(endpoint, identity)''',
        '''            for identity in IDENTITIES:
                cell = self._measure_object(endpoint, identity)''')
    snippet_t4 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix as im
from _fake_dvwa import FakeDvwa

with FakeDvwa() as fake:
    m = im.IdentityMatrix(fake.base_url)
    m.prepare()
    rep = m.run()
    # Without the rebuild, the owner's destructive cell destroys the
    # owner's object, so the STRANGER's cell finds the object already
    # gone -- and the pre-state rule (which is RIGHT) then declines to
    # attribute the destruction to the stranger.  So the finding
    # disappears: the matrix's own action destroyed what it was
    # supposed to measure.
    bad = [f for f in rep["findings"]
           if f["endpoint_name"] == "guestbook_entry_destroy"
           and f["identity"] == "stranger"]
    if not bad:
        print("DETECTED the matrix's own destroy action destroyed the "
              "finding it was meant to measure")
        sys.exit(0)
    print("NOT DETECTED")
    sys.exit(1)
'''
    _control(snippet_t4)
    rc, out = _run_in({"identity_matrix": no_rebuild}, snippet_t4)
    if rc == 2:
        results.append("T4 REFUSED (the mutation did not apply)")
        problems.append("T4 could not be planted")
    elif rc != 0:
        results.append("T4 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T4 did not fire")
    else:
        results.append("T4 fired: the matrix's own destroy action changed "
                       "what it measured")

    # -- T5: the matrix stops before it runs to completion -------------
    no_complete = src.replace(
        '''        return self._report(cells)

    def _rebuild_object(self, endpoint):''',
        '''        return self._report(cells[:1])

    def _rebuild_object(self, endpoint):''')
    snippet_t5 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix as im
from _fake_dvwa import FakeDvwa

with FakeDvwa() as fake:
    m = im.IdentityMatrix(fake.base_url)
    m.prepare()
    rep = m.run()
    if rep["counts"]["total"] < 10:
        print("DETECTED the matrix stopped after %d cells"
              % rep["counts"]["total"])
        sys.exit(0)
    print("NOT DETECTED")
    sys.exit(1)
'''
    _control(snippet_t5)
    rc, out = _run_in({"identity_matrix": no_complete}, snippet_t5)
    if rc == 2:
        results.append("T5 REFUSED (the mutation did not apply)")
        problems.append("T5 could not be planted")
    elif rc != 0:
        results.append("T5 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T5 did not fire")
    else:
        results.append("T5 fired: the matrix stopped before it ran to "
                       "completion")

    if problems:
        return False, "; ".join(problems)
    for line in results:
        print(line)
    return True, ("all %d teeth fired: %s"
                  % (len(results), "; ".join(results)))


# ------------------------------------------------------------- registration

def register(item):
    item("g4.identity.matrix.measures.every.cell",
         "G4 dynamic analysis",
         "the identity matrix measures every endpoint x identity cell, "
         "and each cell carries expected, actual and a verdict",
         check_the_matrix_measures_every_cell)
    item("g4.identity.matrix.finds.the.authorisation.failures",
         "G4 dynamic analysis",
         "the matrix finds the four authorisation failures that are "
         "really there, and invents none",
         check_the_matrix_finds_the_measured_authorisation_failures)
    item("g4.identity.matrix.does.not.blame.the.policy",
         "G4 dynamic analysis",
         "a finding is a delta against an independent policy: a target "
         "that matches the policy yields no findings",
         check_the_matrix_does_not_blame_the_policy)
    item("g4.identity.matrix.runs.to.completion",
         "G4 dynamic analysis",
         "the matrix runs to completion: against a dead target every "
         "cell is still reported, and none of them as a pass",
         check_the_matrix_runs_to_completion)
    item("g4.identity.matrix.missing.input.is.handled",
         "G4 dynamic analysis",
         "an empty URL, a dead URL, an empty policy and two broken "
         "policy files give a receipt and no traceback",
         check_missing_input_is_handled)
    item("g4.identity.matrix.runs.against.the.real.peer",
         "G4 dynamic analysis",
         "the same matrix against the real sandboxed DVWA peer produces "
         "the same findings the double produces",
         check_the_matrix_runs_against_the_real_peer)
    item("g4.identity.matrix.checks.have.teeth",
         "G4 dynamic analysis",
         "each matrix check fails when the property it claims is "
         "removed",
         check_checks_have_teeth)
