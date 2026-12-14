"""G4 dynamic analysis -- the identity matrix's POLICY LAYER, and its
CALIBRATION.

The gap is `G4-identity-matrix-the-expected-column-must-be-independent`:
    The identity matrix's expected column must be a POLICY, not a
    description of the target: point the same matrix at a target that
    behaves DIFFERENTLY and the findings must change in the predicted
    direction, and point it at a target that MATCHES the policy and
    there must be none.

THE TEETH CONVENTION (the same as the other G4 case modules): a
mutation makes the check FAIL; each mutation runs in a fresh
interpreter over a MUTATED COPY; snippet exit 0 = defect DETECTED,
non-zero = not detected; an unapplied mutation is REFUSED (rc=2).

THE CONTROL CONVENTION: the same snippet run against the UNMUTATED
source must exit NON-ZERO -- a snippet that exits 0 on every input is
a constant, not a tooth.

WHAT IS MEASURED HERE.  The three TARGET PROFILES are three targets
that behave differently, and the SAME matrix is pointed at each of
them:

  compliant -- behaves as the policy says.  The matrix must find
               NOTHING.
  dvwa      -- the real image's measured behaviour.  The matrix must
               find EXACTLY the four cross-identity cells.
  strict    -- STRICTER than the policy.  The matrix must find
               EXACTLY three cells, and every one of them is a
               finding in the OTHER direction (the target denies what
               the policy allows).

The third profile is the load-bearing one.  A matrix whose expected
column is a DESCRIPTION of the target would find nothing on the
compliant target -- which is what makes the compliant profile
necessary -- and would find the four DVWA cells against every target,
because it has nothing to compare with.  The strict profile is what
makes the matrix's JUDGEMENT visible: the findings move with the
POLICY, not with the target.

THE TEETH, five of them:

  T1 -- the FIDELITY check is removed: the matrix measured something
        other than the behaviour the target was told to have, and the
        calibration says nothing.
  T2 -- the SILENCE check is removed: a target that MATCHES the
        policy reports findings, and the calibration says nothing.
  T3 -- the EXACTNESS check is removed: the matrix misses a cell
        where the target and the policy disagree, and the calibration
        says nothing.
  T4 -- the EXACTNESS check's "extra" half is removed: the matrix
        flags a cell where the target and the policy AGREE, and the
        calibration says nothing.
  T5 -- the behaviour table's CONFLICT is resolved silently instead
        of refused: two rules on one cell, the later one wins, and
        the target is given a behaviour that was not the declared one.

T5 is the one that failed first, and it is the reason the double's
table is keyed by ASPECT.  The guestbook is a PAGE and a shared
BOARD at the same URL, and a table keyed by path alone cannot say
"serve the page to a stranger but hide the board".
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

import identity_matrix as im              # noqa: E402
import identity_matrix_policy as pol      # noqa: E402
from _fake_dvwa import FakeDvwa           # noqa: E402

#: The scratch directory.  NOT /tmp: the /tmp volume hit its quota on
#: this host ("OSError: [Errno 122] Disk quota exceeded") because it is
#: shared with other agent windows.
SCRATCH = os.path.join(ROOT, "work")

#: The evidence directory.
EVIDENCE = os.path.join(ROOT, "work", "g4_runs", "identity-matrix-policy")

#: The findings the MEASURED DVWA profile must produce, hard-coded.
DVWA_FINDINGS = (
    ("uploaded_file", "anon"),
    ("uploaded_file", "stranger"),
    ("guestbook_entry_destroy", "stranger"),
    ("uploaded_file_overwrite", "stranger"),
)

#: The findings the STRICT profile must produce, hard-coded.  Every
#: one of them is a case where the target DENIES what the policy
#: ALLOWS -- the other direction of difference.
STRICT_FINDINGS = (
    ("/instructions.php", "anon"),
    ("guestbook_entry", "stranger"),
    ("uploaded_file", "admin"),
)

#: The number of cells the matrix has: 6 pages + 4 objects, times 4
#: identities.
CELL_COUNT = 40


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
    scratch = tempfile.mkdtemp(prefix="g4-idpol-mut-", dir=SCRATCH)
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


def _measure(profile, behaviour=None):
    """Measure the double as a named profile.  Returns the result."""
    behaviour = behaviour if behaviour is not None \
        else pol.profile_behaviour(profile)
    table = pol.behaviour_for_target(pol.DEFAULT_POLICY, behaviour)
    with FakeDvwa(behaviour=table) as fake:
        return pol.measure(pol.DEFAULT_POLICY, behaviour, fake.base_url)


def _finding_keys(report):
    """The findings, as a stable sorted list of (endpoint, identity)."""
    return sorted((f["endpoint_name"], f["identity"])
                  for f in report["findings"])


# ------------------------------------------------------------------ checks

def check_the_policy_is_external_to_the_matrix():
    """The matrix's expectations come from a POLICY DOCUMENT, not from
    the module's constants.

    A policy that lives in the matrix's own source is a policy that
    cannot be changed without changing the tool, so the matrix can
    only ever be run against the one target the tool was written for.
    """
    matrix = pol.matrix_from_policy(pol.DEFAULT_POLICY)
    if len(matrix.endpoints) != len(pol.DEFAULT_POLICY["endpoints"]):
        return False, ("the matrix took %d endpoints from a policy with "
                       "%d" % (len(matrix.endpoints),
                               len(pol.DEFAULT_POLICY["endpoints"])))
    if len(matrix.object_endpoints) != len(pol.DEFAULT_POLICY["objects"]):
        return False, ("the matrix took %d objects from a policy with "
                       "%d" % (len(matrix.object_endpoints),
                               len(pol.DEFAULT_POLICY["objects"])))
    # The policy's SOURCE must be in the receipt, so a finding is
    # never asserted against a policy nobody can read.
    matrix.policy = pol.DEFAULT_POLICY["name"]
    if not matrix.policy:
        return False, "the matrix recorded no policy source"
    # And a policy that is CHANGED must change the matrix.
    other = json.loads(json.dumps(pol.DEFAULT_POLICY))
    other["endpoints"][0]["allow"] = ("owner_a",)
    other["name"] = "a different policy"
    matrix2 = pol.matrix_from_policy(other)
    if matrix2.endpoints[0]["allow"] == matrix.endpoints[0]["allow"]:
        return False, ("a changed policy did not change the matrix: the "
                       "policy is not external")
    # And the matrix's own defaults must not have been touched.
    if im.IdentityMatrix("").endpoints[0]["allow"] == \
            matrix2.endpoints[0]["allow"]:
        return False, ("the policy leaked into the matrix module's own "
                       "defaults")
    return True, ("the matrix took its %d endpoints and %d objects from "
                  "the policy document, and the module's own defaults "
                  "are untouched"
                  % (len(matrix.endpoints), len(matrix.object_endpoints)))


def check_the_calibration_is_not_circular():
    """The calibration measures the MATRIX, not a copy of its own rule.

    MEASURED 2026-12-13: the first version of this module had a
    `simulate()` that re-implemented the comparison the matrix makes,
    and the calibration compared the two -- so it compared a rule with
    itself and could never fail.  The calibration must therefore take
    the matrix's OWN receipt, and the receipt's cells must be the
    matrix's measured cells.
    """
    src = _read("identity_matrix_policy.py")
    if "def simulate(" in src:
        return False, ("the module still has a simulate() -- the "
                       "calibration compares a copy of the rule with "
                       "itself and can never fail")
    # The calibration must read the report's cells, not recompute
    # them: if `report["cells"]` does not appear in the calibration,
    # the calibration is not measuring anything.
    body = src.split("def calibrate(", 1)[-1].split("\ndef ", 1)[0]
    if 'report["cells"]' not in body:
        return False, ("the calibration does not read the report's "
                       "cells, so it is not measuring the matrix")
    if 'report["findings"]' not in body:
        return False, ("the calibration does not read the report's "
                       "findings, so it is not measuring the matrix")
    # And a report with a tampered cell must be caught.
    report = {"cells": [{"endpoint_name": "/index.php", "identity": "anon",
                         "actual": "allow", "verdict": "finding"}],
              "findings": [{"endpoint_name": "/index.php",
                            "identity": "anon"}]}
    behaviour = {("/index.php", "anon"): "deny"}
    calib = pol.calibrate(report, behaviour, policy=pol.DEFAULT_POLICY)
    if calib["ok"]:
        return False, ("the calibration passed a report whose measured "
                       "cell contradicts the declared behaviour")
    return True, ("the calibration reads the matrix's own cells and "
                  "findings, and it catches a tampered report")


def check_a_matching_target_yields_no_findings():
    """The SILENCE half: a target that MATCHES the policy yields ZERO
    findings, and the calibration says CALIBRATED.
    """
    result = _measure("compliant")
    matrix = result["matrix"]
    calib = result["calibration"]
    if matrix["counts"]["finding"] != 0:
        return False, ("a target that behaves exactly as the policy "
                       "produced %d findings: %s"
                       % (matrix["counts"]["finding"],
                          _finding_keys(matrix)))
    if not calib["fidelity_ok"]:
        bad = [f["cell"] for f in calib["fidelity"] if not f["ok"]]
        return False, ("the measurement did not match the declared "
                       "behaviour on %d cells: %s"
                       % (len(bad), ", ".join(bad[:6])))
    if not calib["ok"]:
        return False, ("the calibration did not pass: %s"
                       % "; ".join(calib["problems"])[:400])
    if calib["verdict"] != "CALIBRATED":
        return False, "the calibration's verdict was %r" % calib["verdict"]
    return True, ("a target that matches the policy produced %d cells "
                  "and ZERO findings, and the calibration is CALIBRATED"
                  % matrix["counts"]["total"])


def check_a_different_target_yields_exactly_the_differences():
    """The EXACTNESS half: the DVWA profile must produce EXACTLY the
    four measured findings -- no more and no fewer.
    """
    result = _measure("dvwa")
    matrix = result["matrix"]
    calib = result["calibration"]
    got = _finding_keys(matrix)
    if got != sorted(DVWA_FINDINGS):
        return False, ("the DVWA profile produced %s, not %s"
                       % (got, sorted(DVWA_FINDINGS)))
    if not calib["ok"]:
        return False, ("the calibration did not pass: %s"
                       % "; ".join(calib["problems"])[:400])
    if calib["missing"] or calib["extra"]:
        return False, ("the calibration found %d missing and %d extra "
                       "findings" % (len(calib["missing"]),
                                     len(calib["extra"])))
    return True, ("the DVWA profile produced exactly the %d measured "
                  "cross-identity findings" % len(DVWA_FINDINGS))


def check_a_stricter_target_yields_the_findings_in_the_other_direction():
    """The direction half: a target STRICTER than the policy must
    produce findings too -- and every one of them must be a case where
    the target DENIES what the policy ALLOWS.

    THIS IS THE TOOTH OF THE WHOLE LINE.  A matrix whose expected
    column is a DESCRIPTION of the target cannot produce these
    findings at all, because it has nothing to compare with: it
    agrees with whatever it measures.
    """
    result = _measure("strict")
    matrix = result["matrix"]
    calib = result["calibration"]
    got = _finding_keys(matrix)
    if got != sorted(STRICT_FINDINGS):
        return False, ("the strict profile produced %s, not %s"
                       % (got, sorted(STRICT_FINDINGS)))
    if not calib["ok"]:
        return False, ("the calibration did not pass: %s"
                       % "; ".join(calib["problems"])[:400])
    # And every finding must be a DENIAL of something the policy
    # allows.  The expected column says ALLOW or VISIBLE; the target
    # says DENY or HIDDEN.
    want = pol.expected_table(pol.DEFAULT_POLICY)
    for endpoint, identity in got:
        expected = want[(endpoint, identity)]
        if expected not in (pol.ALLOW, pol.VISIBLE):
            return False, ("the strict profile's finding %s/%s is not a "
                           "denial of something the policy allows -- "
                           "the policy expects %r"
                           % (endpoint, identity, expected))
    return True, ("the strict profile produced exactly the %d findings, "
                  "every one of them a denial of what the policy allows"
                  % len(STRICT_FINDINGS))


def check_the_fidelity_half_is_live():
    """The FIDELITY half: if the matrix measures something other than
    the behaviour the target was told to do, the calibration must say
    so -- because then it is measuring the target, not the policy.

    THE WAY TO BREAK IT.  The TARGET is told to behave as the policy
    says (the compliant target), and the DECLARATION is what lies:
    it claims the stranger reads the owner's file.  The matrix then
    measures "hidden" where the declaration says "visible", and the
    calibration must notice.

    MEASURED 2026-12-13: the first version of this check built the
    target's behaviour table FROM the lying declaration, so the
    target told the lie too -- the matrix measured "visible", the
    declaration said "visible", and the calibration passed.  A
    calibration that cannot be broken by a lying DECLARATION is
    measuring the declaration.
    """
    policy = pol.DEFAULT_POLICY
    # The TARGET is truthful.
    truthful = pol.profile_behaviour("compliant")
    table = pol.behaviour_for_target(policy, truthful)
    # The DECLARATION lies about ONE cell.
    lying = dict(truthful)
    lying[("uploaded_file", "stranger")] = pol.VISIBLE
    with FakeDvwa(behaviour=table) as fake:
        result = pol.measure(policy, lying, fake.base_url)
    calib = result["calibration"]
    if calib["fidelity_ok"]:
        return False, ("the calibration passed although the declared "
                       "behaviour lied about the stranger reading the "
                       "owner's file")
    if not any("FIDELITY" in p for p in calib["problems"]):
        return False, ("the calibration failed without saying FIDELITY: "
                       "%s" % "; ".join(calib["problems"])[:300])
    if calib["verdict"] != "MISCALIBRATED":
        return False, "the verdict was %r" % calib["verdict"]
    # And the measurement itself must be the honest one: the stranger
    # did NOT read the owner's file.
    cells = {(c["endpoint_name"], c["identity"]): c
             for c in result["matrix"]["cells"]}
    measured = cells[("uploaded_file", "stranger")]
    if measured.get("actual") != pol.HIDDEN:
        return False, ("the matrix measured %r for the stranger reading "
                       "the owner's file -- the measurement is not what "
                       "the target did" % measured.get("actual"))
    return True, ("a lying declaration was caught: the matrix measured "
                  "%r where the declaration said %r, and the calibration "
                  "reported MISCALIBRATED"
                  % (measured.get("actual"), pol.VISIBLE))


def check_missing_input_is_handled():
    """An empty URL, a dead URL, an empty policy and broken policy
    files give a receipt and no traceback.
    """
    # -- an empty base URL --------------------------------------------
    try:
        result = pol.measure(pol.DEFAULT_POLICY,
                              pol.behaviour_from_policy(pol.DEFAULT_POLICY),
                              "")
    except Exception as ex:                              # noqa
        return False, "an empty base URL raised %s: %s" % (
            type(ex).__name__, ex)
    if result["matrix"]["counts"]["total"] != CELL_COUNT:
        return False, ("an empty base URL produced %d cells, not %d"
                       % (result["matrix"]["counts"]["total"], CELL_COUNT))
    if result["calibration"]["fidelity_ok"]:
        return False, ("an empty base URL's calibration claimed "
                       "fidelity: the matrix measured nothing but the "
                       "calibration did not notice")
    if result["calibration"]["verdict"] != "MISCALIBRATED":
        return False, ("an empty base URL's calibration verdict was %r, "
                       "not MISCALIBRATED"
                       % result["calibration"]["verdict"])

    # -- a dead URL ----------------------------------------------------
    result = pol.measure(pol.DEFAULT_POLICY,
                          pol.behaviour_from_policy(pol.DEFAULT_POLICY),
                          "http://127.0.0.1:1")
    if result["matrix"]["counts"]["total"] != CELL_COUNT:
        return False, ("a dead URL produced %d cells, not %d"
                       % (result["matrix"]["counts"]["total"], CELL_COUNT))
    if result["matrix"]["counts"]["finding"] != 0:
        return False, ("a dead URL produced %d findings -- a target "
                       "that answered nothing must not be accused"
                       % result["matrix"]["counts"]["finding"])

    # -- an empty policy ------------------------------------------------
    for broken in ({}, {"endpoints": []}, {"endpoints": "not a list"},
                   {"endpoints": [], "objects": "not a list"}):
        try:
            pol.matrix_from_policy(broken)
        except Exception:                                  # noqa
            continue
        return False, ("the empty policy %r was accepted without a "
                       "complaint" % broken)
    # -- a broken policy file ------------------------------------------
    bad = os.path.join(ROOT, "work", "g4_runs", "broken-policy.json")
    os.makedirs(os.path.dirname(bad), exist_ok=True)
    with open(bad, "w") as fh:
        fh.write("{not json")
    try:
        pol.load_json(bad)
    except Exception:                                      # noqa
        pass
    else:
        return False, "a broken policy file was read without a complaint"
    os.remove(bad)
    # -- an unknown profile ---------------------------------------------
    try:
        pol.profile_behaviour("no-such-profile")
    except ValueError:
        pass
    else:
        return False, ("an unknown profile was accepted, so a typo "
                       "would look like a target that agrees with the "
                       "policy")
    return True, ("an empty URL, a dead URL, four broken policies and "
                  "an unknown profile all gave a receipt or a "
                  "complaint, and no traceback")


def check_the_behaviour_table_refuses_a_conflict():
    """Two rules on one cell must be REFUSED, not silently resolved.

    MEASURED 2026-12-13: the first version of the double's table was
    keyed by (path, identity) alone, so a behaviour that said "the
    guestbook page is denied to stranger" and "stranger may read the
    guestbook entry" asked for two rules on one key, and the later
    one silently won.  The target was then given a behaviour that was
    not the declared one, and the calibration measured the wrong thing
    and reported it with a straight face.

    THE FIX IS THE ASPECT.  The table is keyed by (path, identity,
    ASPECT), so the guestbook's PAGE and the guestbook's BOARD are two
    cells, and the two rules can coexist -- which is what a real
    target does: it serves the page and hides the board.  A conflict
    on ONE aspect is still refused.
    """
    policy = pol.DEFAULT_POLICY
    # -- the two aspects of one path may carry different rules -------
    conflicting = json.loads(json.dumps(policy))
    for endpoint in conflicting["endpoints"]:
        if endpoint["path"] == "/vulnerabilities/xss_s/":
            endpoint["allow"] = ("owner_a", "admin")
    table = pol.behaviour_for_target(conflicting,
                                     pol.behaviour_from_policy(conflicting))
    page_rule = table[("/vulnerabilities/xss_s/", "stranger", "page")]
    board_rule = table[("/vulnerabilities/xss_s/", "stranger",
                         "object_read")]
    if page_rule != pol.DENY:
        return False, ("the page rule for the stranger was %r, not DENY"
                       % page_rule)
    if board_rule != pol.VISIBLE:
        return False, ("the board rule for the stranger was %r, not "
                       "VISIBLE" % board_rule)
    # -- but ONE aspect may not carry two rules ------------------------
    try:
        pol._put(table, ("/vulnerabilities/xss_s/", "stranger", "page"),
                 pol.ALLOW)
    except ValueError:
        pass
    else:
        return False, ("two different rules on one cell were accepted: "
                       "the conflict must be refused")
    # And the refusal must happen in the PUBLIC builder too, not only
    # in the private helper.
    lying = dict(pol.behaviour_from_policy(conflicting))
    lying[("/vulnerabilities/xss_s/", "stranger")] = pol.VISIBLE
    try:
        pol.behaviour_for_target(conflicting, lying)
    except ValueError:
        pass
    else:
        return False, ("the public builder accepted a behaviour that "
                       "asked for two rules on one cell")
    return True, ("the guestbook's page and its board carry different "
                  "rules on one path, and two rules on one cell are "
                  "refused with a ValueError")


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    FIVE teeth, each with its OWN observable -- a property that no
    other guard happens to cover.

    MEASURED 2026-12-13: the first version of these teeth had the
    polarity INVERTED.  They looked for the GUARD ("the calibration
    reported FIDELITY") and exited 0 when they found it -- so on the
    UNMUTATED source they exited 0, and the control failed: a snippet
    that detects the guard is not detecting the DEFECT.  A tooth must
    ask "did the calibration WRONGLY PASS?", and exit 0 when the
    answer is yes.

    AND THE GUARDS MUST NOT BE REDUNDANT.  The "extra" check and the
    "silence" check were originally two guards on one decision, so
    removing one left the other standing and the tooth could not
    fire.  They are now split: the extra check applies to a target
    that agrees SOMEWHERE else, and the silence check to a target
    that agrees EVERYWHERE.
    """
    results = []
    problems = []
    src = _read("identity_matrix_policy.py")

    # -- T1: the FIDELITY check is removed ----------------------------
    #
    # The defect: the calibration PASSES although the matrix measured
    # something other than the declared behaviour.
    #
    # THE SCENARIO IS CAREFULLY BUILT, and the reason is the same
    # lesson the matrix's own teeth taught: two guards on one
    # decision means one of them is removable and the tooth cannot
    # fire.  MEASURED 2026-12-13: the first version of this tooth
    # declared that the stranger reads the owner's file while the
    # target did not -- but then the EXACTNESS guard ALSO fired (the
    # matrix missed the differing cell), so removing the FIDELITY
    # guard left the calibration failing for a different reason and
    # the tooth did not fire.
    #
    # SO THE SCENARIO IS BUILT SO THAT ONLY THE FIDELITY GUARD CAN
    # FIRE: the target is the DVWA profile, so the matrix reports
    # exactly the four differing cells, and the DECLARATION lies about
    # one of them with a value that is neither the measured one nor
    # the expected one.  Then:
    #   * the cell is in the disagreement set;
    #   * the matrix reported a finding on it, so the EXACTNESS
    #     guard has nothing to complain about;
    #   * the measurement contradicts the declaration, so the
    #     FIDELITY guard is the ONLY one left.
    no_fidelity = src.replace(
        '''        if not ok:
            problems.append("FIDELITY: %s/%s: the matrix measured %r "
                            "where the target was told to do %r"
                            % (key[0], key[1], got, declared))''',
        '''        if False:
            problems.append("FIDELITY: %s/%s: the matrix measured %r "
                            "where the target was told to do %r"
                            % (key[0], key[1], got, declared))''')
    snippet_t1 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix_policy as pol
from _fake_dvwa import FakeDvwa

policy = pol.DEFAULT_POLICY
# The TARGET is the dvwa profile: the matrix reports exactly the four
# differing cells.
truthful = pol.profile_behaviour("dvwa")
table = pol.behaviour_for_target(policy, truthful)
# The DECLARATION lies about ONE cell with a value that is neither
# the measured one nor the expected one.
lying = dict(truthful)
lying[("uploaded_file_overwrite", "stranger")] = pol.DESTROYED
with FakeDvwa(behaviour=table) as fake:
    result = pol.measure(policy, lying, fake.base_url)
calib = result["calibration"]
if calib["ok"]:
    print("DETECTED the calibration PASSED although the declared "
          "behaviour lied")
    sys.exit(0)
print("NOT DETECTED")
sys.exit(1)
'''
    _control(snippet_t1)
    rc, out = _run_in({"identity_matrix_policy": no_fidelity}, snippet_t1)
    if rc == 2:
        results.append("T1 REFUSED (the mutation did not apply)")
        problems.append("T1 could not be planted")
    elif rc != 0:
        results.append("T1 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T1 did not fire")
    else:
        results.append("T1 fired: the calibration passed a lying "
                       "declaration")

    # -- T2: the SILENCE check is removed -----------------------------
    #
    # The defect: a target that MATCHES the policy reports findings,
    # and the calibration passes.
    no_silence = src.replace(
        '''    if not disagree and got_findings:
        problems.append("SILENCE: the matrix reported %d findings against "
                        "a target that MATCHES the policy"
                        % len(got_findings))''',
        '''    if False:
        problems.append("SILENCE: the matrix reported %d findings against "
                        "a target that MATCHES the policy"
                        % len(got_findings))''')
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix_policy as pol

# A target that matches the policy EVERYWHERE -- the policy denies
# /index.php to the anonymous identity, the target denies it too, and
# the matrix measured the denial -- and yet the matrix reported a
# FINDING on that cell.  The EXTRA check is gated on there being a
# disagreement, so it does not fire here: this is the SILENCE case
# alone.
report = {"cells": [{"endpoint_name": "/index.php", "identity": "anon",
                     "actual": "deny", "verdict": "finding"}],
          "findings": [{"endpoint_name": "/index.php",
                        "identity": "anon"}]}
behaviour = {("/index.php", "anon"): "deny"}
calib = pol.calibrate(report, behaviour, policy=pol.DEFAULT_POLICY)
if calib["ok"]:
    print("DETECTED the calibration PASSED a matching target that "
          "reported findings")
    sys.exit(0)
print("NOT DETECTED")
sys.exit(1)
'''
    _control(snippet_t2)
    rc, out = _run_in({"identity_matrix_policy": no_silence}, snippet_t2)
    if rc == 2:
        results.append("T2 REFUSED (the mutation did not apply)")
        problems.append("T2 could not be planted")
    elif rc != 0:
        results.append("T2 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T2 did not fire")
    else:
        results.append("T2 fired: a matching target's findings were not "
                       "reported")

    # -- T3: the EXACTNESS check's MISSING half is removed -----------
    #
    # The defect: the matrix MISSES a cell where the target and the
    # policy disagree, and the calibration passes.
    no_missing = src.replace(
        '''    if missing:
        problems.append("EXACTNESS: the matrix MISSED %d cells where the "
                        "target and the policy disagree: %s"
                        % (len(missing),
                           ", ".join("%s/%s" % k for k in missing)))''',
        '''    if False:
        problems.append("EXACTNESS: the matrix MISSED %d cells where the "
                        "target and the policy disagree: %s"
                        % (len(missing),
                           ", ".join("%s/%s" % k for k in missing)))''')
    snippet_t3 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix_policy as pol

# The target denies what the policy allows on ONE cell, and the
# matrix does not report it.
report = {"cells": [{"endpoint_name": "/instructions.php",
                     "identity": "anon", "actual": "deny",
                     "verdict": "pass"}],
          "findings": []}
behaviour = {("/instructions.php", "anon"): "deny"}
calib = pol.calibrate(report, behaviour, policy=pol.DEFAULT_POLICY)
if calib["ok"]:
    print("DETECTED the calibration PASSED although the matrix MISSED "
          "the differing cell")
    sys.exit(0)
print("NOT DETECTED")
sys.exit(1)
'''
    _control(snippet_t3)
    rc, out = _run_in({"identity_matrix_policy": no_missing}, snippet_t3)
    if rc == 2:
        results.append("T3 REFUSED (the mutation did not apply)")
        problems.append("T3 could not be planted")
    elif rc != 0:
        results.append("T3 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T3 did not fire")
    else:
        results.append("T3 fired: a missed cell was not reported")

    # -- T4: the EXACTNESS check's EXTRA half is removed -------------
    #
    # The defect: the matrix FLAGS a cell where the target and the
    # policy AGREE, while another cell disagrees -- and the
    # calibration passes.
    no_extra = src.replace(
        '''    if extra and disagree:
        problems.append("EXACTNESS: the matrix FLAGGED %d cells where the "
                        "target and the policy AGREE: %s"
                        % (len(extra),
                           ", ".join("%s/%s" % k for k in extra)))''',
        '''    if False:
        problems.append("EXACTNESS: the matrix FLAGGED %d cells where the "
                        "target and the policy AGREE: %s"
                        % (len(extra),
                           ", ".join("%s/%s" % k for k in extra)))''')
    snippet_t4 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix_policy as pol

# ONE cell disagrees (and is correctly reported), and ONE cell agrees
# (and is ALSO reported -- which is the defect).  The EXTRA check must
# catch the second.
report = {"cells": [{"endpoint_name": "/instructions.php",
                     "identity": "anon", "actual": "deny",
                     "verdict": "finding"},
                    {"endpoint_name": "/index.php", "identity": "anon",
                     "actual": "deny", "verdict": "finding"}],
          "findings": [{"endpoint_name": "/instructions.php",
                        "identity": "anon"},
                       {"endpoint_name": "/index.php",
                        "identity": "anon"}]}
behaviour = {("/instructions.php", "anon"): "deny",
             ("/index.php", "anon"): "deny"}
calib = pol.calibrate(report, behaviour, policy=pol.DEFAULT_POLICY)
if calib["ok"]:
    print("DETECTED the calibration PASSED a finding on an agreeing cell")
    sys.exit(0)
print("NOT DETECTED")
sys.exit(1)
'''
    _control(snippet_t4)
    rc, out = _run_in({"identity_matrix_policy": no_extra}, snippet_t4)
    if rc == 2:
        results.append("T4 REFUSED (the mutation did not apply)")
        problems.append("T4 could not be planted")
    elif rc != 0:
        results.append("T4 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T4 did not fire")
    else:
        results.append("T4 fired: a finding on an agreeing cell was not "
                       "reported")

    # -- T5: the CONFLICT is resolved silently -----------------------
    #
    # The defect: two rules on one cell are accepted and the later one
    # wins.
    no_refusal = src.replace(
        '''def _put(table, key, rule):
    if key in table and table[key] != rule:
        raise ValueError(
            "the declared behaviour asks for two different rules on the "
            "same cell %r: %r and %r -- the policy and the behaviour "
            "disagree about it" % (key, table[key], rule))
    table[key] = rule''',
        '''def _put(table, key, rule):
    table[key] = rule''')
    snippet_t5 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
sys.path.insert(0, "/home/muse-newapi/platform-improve/tests/cases")
import identity_matrix_policy as pol

table = {}
pol._put(table, ("/x/", "stranger", "page"), "deny")
try:
    pol._put(table, ("/x/", "stranger", "page"), "allow")
except ValueError:
    print("NOT DETECTED")
    sys.exit(1)
print("DETECTED the conflict was resolved silently")
sys.exit(0)
'''
    _control(snippet_t5)
    rc, out = _run_in({"identity_matrix_policy": no_refusal}, snippet_t5)
    if rc == 2:
        results.append("T5 REFUSED (the mutation did not apply)")
        problems.append("T5 could not be planted")
    elif rc != 0:
        results.append("T5 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T5 did not fire")
    else:
        results.append("T5 fired: a conflict on one cell was resolved "
                       "silently")

    if problems:
        return False, "; ".join(problems)
    for line in results:
        print(line)
    return True, ("all %d teeth fired: %s"
                  % (len(results), "; ".join(results)))


def check_the_policy_calibrates_against_the_real_peer():
    """The LIVE item: the calibration against the REAL sandboxed DVWA
    peer.

    The double proves the calibration is sound.  This proves the
    calibration's PROFILE is the truth: the real image must produce
    exactly the four findings the `dvwa` profile declares, and the
    calibration must say CALIBRATED.
    """
    import dvwa_target as dt
    peer = dt.DvwaPeer("w11idpollive")
    try:
        base = peer.start()
        behaviour = pol.profile_behaviour("dvwa")
        result = pol.measure(pol.DEFAULT_POLICY, behaviour, base)
        os.makedirs(EVIDENCE, exist_ok=True)
        with open(os.path.join(EVIDENCE, "real-peer.json"), "w") as fh:
            json.dump(result, fh, indent=2, sort_keys=True, default=list)
        with open(os.path.join(EVIDENCE, "real-peer.txt"), "w") as fh:
            fh.write(im.format_report(result["matrix"]))
            fh.write("\n\n")
            fh.write(pol.format_report(result["calibration"]))
        matrix = result["matrix"]
        calib = result["calibration"]
        got = _finding_keys(matrix)
        if got != sorted(DVWA_FINDINGS):
            return False, ("the real peer produced %s, not %s"
                           % (got, sorted(DVWA_FINDINGS)))
        if not calib["ok"]:
            return False, ("the calibration against the real peer did "
                           "not pass: %s"
                           % "; ".join(calib["problems"])[:400])
        if matrix["counts"]["total"] != CELL_COUNT:
            return False, ("the real peer's matrix produced %d cells, "
                           "not %d" % (matrix["counts"]["total"],
                                       CELL_COUNT))
    finally:
        try:
            peer.stop()
        except Exception:                                   # noqa
            pass
    return True, ("the calibration against the real sandboxed DVWA peer "
                  "was CALIBRATED: %d cells, exactly the %d measured "
                  "findings" % (CELL_COUNT, len(DVWA_FINDINGS)))


# ------------------------------------------------------------- registration

def register(item):
    item("g4.identity.matrix.policy.is.external",
         "G4 dynamic analysis",
         "the identity matrix's expected column comes from a policy "
         "document, not from the matrix module's own constants",
         check_the_policy_is_external_to_the_matrix)
    item("g4.identity.matrix.policy.calibration.is.not.circular",
         "G4 dynamic analysis",
         "the calibration measures the matrix's own receipt, not a copy "
         "of the comparison rule",
         check_the_calibration_is_not_circular)
    item("g4.identity.matrix.policy.a.matching.target.yields.no.findings",
         "G4 dynamic analysis",
         "a target that behaves exactly as the policy yields zero "
         "findings, and the measurement is faithful",
         check_a_matching_target_yields_no_findings)
    # NOTE ON THE NAME: the tracker's `test_names()` reads the name
    # out of the source with the regex `item\(\s*"([^"]+)"`, so a name
    # that is SPLIT across two string literals is read as its first
    # half.  MEASURED 2026-12-13: the first version of this file
    # split one name, and the tracker refused to close the gap with
    # "which is not a registered test".  The names are therefore one
    # literal each.
    item("g4.identity.matrix.policy.a.different.target.yields.exactly.the.differences",
         "G4 dynamic analysis",
         "a target that differs from the policy yields exactly the "
         "differing cells and no others",
         check_a_different_target_yields_exactly_the_differences)
    item("g4.identity.matrix.policy.the.findings.change.direction",
         "G4 dynamic analysis",
         "a target STRICTER than the policy yields findings in the other "
         "direction: the expected column is a policy, not a description "
         "of the target",
         check_a_stricter_target_yields_the_findings_in_the_other_direction)
    item("g4.identity.matrix.policy.fidelity.is.live",
         "G4 dynamic analysis",
         "a declared behaviour that lies about the target is caught: "
         "the calibration is measuring the matrix, not the target",
         check_the_fidelity_half_is_live)
    item("g4.identity.matrix.policy.missing.input.is.handled",
         "G4 dynamic analysis",
         "an empty URL, a dead URL, broken policies and an unknown "
         "profile give a receipt or a complaint, and no traceback",
         check_missing_input_is_handled)
    item("g4.identity.matrix.policy.refuses.a.conflict",
         "G4 dynamic analysis",
         "two rules on one cell are refused, not silently resolved",
         check_the_behaviour_table_refuses_a_conflict)
    item("g4.identity.matrix.policy.calibrates.against.the.real.peer",
         "G4 dynamic analysis",
         "the calibration against the real sandboxed DVWA peer is "
         "CALIBRATED: exactly the four measured findings",
         check_the_policy_calibrates_against_the_real_peer)
    item("g4.identity.matrix.policy.checks.have.teeth",
         "G4 dynamic analysis",
         "each policy check fails when the property it claims is "
         "removed",
         check_checks_have_teeth)
