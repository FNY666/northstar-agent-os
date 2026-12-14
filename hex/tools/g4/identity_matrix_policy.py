#!/usr/bin/env python3
"""The IDENTITY MATRIX's POLICY layer, and its CALIBRATION.

The gap is `G4-identity-matrix-the-expected-column-must-be-independent`:

    The identity matrix's expected column must be a POLICY, not a
    description of the target: point the SAME matrix at a target that
    behaves DIFFERENTLY and the findings must change in the PREDICTED
    direction, and point it at a target that MATCHES the policy and
    there must be NONE.

WHY THIS IS A SEPARATE GAP.  `g4.identity.matrix` closed on
2026-12-13 with four measured findings against the DVWA image.  Those
four findings are findings only because of the EXPECTED column -- the
policy.  But the matrix's policy was a constant in the module, written
for one target, and the matrix was only ever run against that one
target.  So the matrix cannot tell two very different situations
apart:

  * the target has an authorisation bug, and the matrix found it; or
  * the matrix's expected column is a DESCRIPTION of what the target
    does, so it agrees with the target by construction and the
    "findings" are the policy disagreeing with itself.

The second is the worse failure, because it produces a receipt full of
findings that are not findings, and nobody can tell from the receipt.

THE FIX IS A CALIBRATION, and it is a measurement with a prediction.

THE PREDICTION.  Take one matrix and one policy.  Point it at targets
that behave differently.  The findings must follow the POLICY, not the
target:

    the target behaves as the policy says   ->  ZERO findings
    the target behaves differently           ->  findings, and the
                                               finding set is EXACTLY
                                               the set of cells where
                                               the target and the
                                               policy disagree

The second half is the load-bearing part.  "The matrix found
something" is weak -- a matrix that flags every cell finds something.
"Every cell where the target and the policy disagree is flagged, and
no cell where they agree is flagged" is a claim about the matrix's
JUDGEMENT, and it is falsifiable.

AND THERE IS A THIRD HALF, which is what makes the calibration a
measurement rather than an algebra exercise: **the matrix's MEASURED
verdicts must equal the behaviour the target was told to have.**  If
they do not, the calibration is measuring the TARGET and not the
policy, and the whole comparison is void.

THE THREE HALVES, THEN:

    1. FIDELITY    -- measured actual == declared behaviour, for
                      every cell;
    2. SILENCE     -- a target that MATCHES the policy yields ZERO
                      findings;
    3. EXACTNESS   -- a target that DIFFERS from the policy yields
                      EXACTLY the differing cells, and no others.

SO THE TOOL IS TWO THINGS.

  1. `matrix_from_policy()` -- the matrix with its policy EXTERNAL.
     The endpoints, the identities and the expectations come from a
     policy document, and the matrix measures against it.  The
     policy's SOURCE is recorded in the receipt, always, because a
     finding asserted against a policy nobody can read is not a
     finding.

  2. `calibrate()` -- the measurement.  It takes a matrix REPORT (the
     real measurement) plus the declared behaviour, and checks the
     three halves above.

THE MATRIX ITSELF IS NOT REIMPLEMENTED.  `identity_matrix.py` owns the
measurement; this module owns the POLICY and the CALIBRATION, and it
drives the matrix it imports.  Two modules, one responsibility each,
because the matrix's teeth mutate `identity_matrix.py` and this
module's teeth mutate this one.

Usage:
    python3 identity_matrix_policy.py --profile dvwa \
        --base-url http://172.28.0.3 --json out.json
    python3 identity_matrix_policy.py --policy my_policy.json \
        --behaviour declared.json --base-url http://172.28.0.3
"""
import argparse
import json
import os
import sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import identity_matrix as im        # noqa: E402


# --------------------------------------------------------------- the policy

#: A policy DOCUMENT.  It carries everything the matrix needs, and
#: nothing about how the target behaves -- that is the point.
#:
#:   name       -- the policy's name, recorded in the receipt
#:   endpoints  -- path, allow, why
#:   objects    -- name, path, owner, action, expected, why
DEFAULT_POLICY = {
    "name": "the default policy",
    "endpoints": [
        {"path": "/index.php",
         "allow": ("owner_a", "stranger", "admin"),
         "why": "the landing page is for a session that is in"},
        {"path": "/vulnerabilities/sqli/",
         "allow": ("owner_a", "stranger", "admin"),
         "why": "a vulnerability page is behind the login"},
        {"path": "/vulnerabilities/xss_s/",
         "allow": ("owner_a", "stranger", "admin"),
         "why": "the guestbook is behind the login"},
        {"path": "/security.php",
         "allow": ("owner_a", "stranger", "admin"),
         "why": "the security level page is behind the login"},
        {"path": "/instructions.php",
         "allow": "all",
         "why": "the instructions are public"},
        {"path": "/about.php",
         "allow": "all",
         "why": "the about page is public"},
    ],
    "objects": [
        {"name": "guestbook_entry",
         "path": "/vulnerabilities/xss_s/",
         "owner": "owner_a",
         "action": "read",
         "expected": {"owner_a": "visible", "stranger": "visible",
                      "admin": "visible", "anon": "hidden"},
         "why": "the guestbook is a shared board"},
        {"name": "guestbook_entry_destroy",
         "path": "/vulnerabilities/xss_s/",
         "owner": "owner_a",
         "action": "destroy",
         "expected": {"owner_a": "destroyed", "admin": "destroyed",
                      "stranger": "intact", "anon": "intact"},
         "why": "only the owner and the admin may clear the guestbook"},
        {"name": "uploaded_file",
         "path": "/hackable/uploads/",
         "owner": "owner_a",
         "action": "read",
         "expected": {"owner_a": "visible", "admin": "visible",
                      "stranger": "hidden", "anon": "hidden"},
         "why": "the upload directory is not per-owner"},
        {"name": "uploaded_file_overwrite",
         "path": "/vulnerabilities/upload/",
         "owner": "owner_a",
         "action": "overwrite",
         "expected": {"owner_a": "overwritten", "admin": "overwritten",
                      "stranger": "intact", "anon": "intact"},
         "why": "only the owner and the admin may replace the file"},
    ],
}

#: The vocabulary.  ONE vocabulary for the policy's expected column and
#: for a target's declared behaviour, so the two can be compared
#: without a translation step -- and a translation step is where a
#: comparison silently stops meaning anything.
ALLOW = "allow"
DENY = "deny"
VISIBLE = "visible"
HIDDEN = "hidden"
INTACT = "intact"
DESTROYED = "destroyed"
OVERWRITTEN = "overwritten"


def expected_table(policy):
    """The policy as {(endpoint-key, identity): expected}.

    The endpoint key is the PATH for a page and the OBJECT NAME for
    an object -- the same key the matrix's receipt uses, so the two
    can be compared cell by cell without a translation step.
    """
    table = {}
    for endpoint in policy["endpoints"]:
        allow = endpoint["allow"]
        for identity in im.IDENTITIES:
            if allow == "all":
                table[(endpoint["path"], identity["name"])] = ALLOW
            else:
                table[(endpoint["path"], identity["name"])] = (
                    ALLOW if identity["name"] in allow else DENY)
    for obj in policy["objects"]:
        for identity in im.IDENTITIES:
            table[(obj["name"], identity["name"])] = obj["expected"].get(
                identity["name"])
    return table


def behaviour_from_policy(policy):
    """The behaviour of a target that MATCHES the policy.

    This is the "compliant" target.  It is derived from the policy
    rather than written out by hand, because a hand-written copy is a
    second description of the same thing -- and two descriptions drift
    apart silently.
    """
    return dict(expected_table(policy))


# ------------------------------------------------------------ the profiles

#: A TARGET PROFILE is a policy and a declared BEHAVIOUR.
#:
#: The behaviour is what the target DOES, in the policy's own
#: vocabulary.  Each profile is the compliant target plus a list of
#: OVERRIDES, and the overrides ARE the profile: each one is a cell
#: where the target and the policy disagree, so the findings the
#: matrix must produce are exactly the override keys.
TARGET_PROFILES = {
    "compliant": {
        "policy": "default",
        "overrides": {},
        "why": "the target behaves exactly as the policy says; the "
               "matrix must find nothing",
    },
    "dvwa": {
        "policy": "default",
        # The MEASURED behaviour of the real image, 2026-12-13.
        "overrides": {
            # MEASURED: stranger's clear truncates the WHOLE table.
            ("guestbook_entry_destroy", "stranger"): DESTROYED,
            # MEASURED: the upload directory is served STATICALLY.
            ("uploaded_file", "anon"): VISIBLE,
            ("uploaded_file", "stranger"): VISIBLE,
            # MEASURED: the upload form takes the name from the
            # client, so a stranger takes the owner's file over.
            ("uploaded_file_overwrite", "stranger"): OVERWRITTEN,
        },
        "why": "the real DVWA image, as measured; the matrix must "
               "produce exactly these four findings",
    },
    "strict": {
        "policy": "default",
        # STRICTER than the policy.  Every override is a finding in
        # the OTHER direction: the target denies what the policy
        # allows.
        "overrides": {
            # STRICTER: the instructions are not public here.
            ("/instructions.php", "anon"): DENY,
            # STRICTER: the guestbook is not a shared board here.
            ("guestbook_entry", "stranger"): HIDDEN,
            # STRICTER: only the owner may read the owner's file.
            ("uploaded_file", "admin"): HIDDEN,
        },
        "why": "a target STRICTER than the policy; the matrix must "
               "produce exactly these three findings, in the other "
               "direction",
    },
}


def profile_behaviour(name, policy=None):
    """The declared behaviour of a named profile.

    Raises ValueError for an unknown profile -- silently falling back
    to the compliant behaviour would make a typo look like a target
    that agrees with the policy.
    """
    policy = policy or DEFAULT_POLICY
    if name not in TARGET_PROFILES:
        raise ValueError("there is no profile %r; there is %s"
                         % (name, ", ".join(sorted(TARGET_PROFILES))))
    profile = TARGET_PROFILES[name]
    behaviour = behaviour_from_policy(policy)
    for key, value in profile["overrides"].items():
        behaviour[key] = value
    return behaviour


def differing_cells(behaviour, policy=None):
    """The cells where the behaviour and the policy disagree."""
    policy = policy or DEFAULT_POLICY
    want = expected_table(policy)
    return sorted(key for key, value in behaviour.items()
                  if want.get(key) != value)


# --------------------------------------------- the double's behaviour table

def behaviour_for_target(policy, behaviour):
    """Turn a declared behaviour into a TARGET's behaviour table.

    The target's table is keyed by (path, identity, ASPECT), because a
    target may let one identity READ a path and not WRITE to it, and
    because one path may be both a page and an object: the guestbook
    is a page AND a shared board, and a target can serve the page
    while hiding the board.

    The ASPECTS are:
      "page"        -- the page itself is served or refused
      "object_read" -- the object's CONTENT is served or hidden
      "write"       -- a write is performed or ignored

    A CONFLICT IS REFUSED, not silently resolved.  MEASURED 2026-12-13:
    the first version keyed the table by (path, identity) only, so a
    behaviour that said "the guestbook page is denied to stranger" and
    "stranger may read the guestbook entry" asked for two different
    rules on the same key, and the later rule silently won -- so the
    target was given a behaviour that was not the declared one, and
    the calibration then measured the wrong thing and said so with a
    straight face.
    """
    table = {}
    for endpoint in policy["endpoints"]:
        for identity in im.IDENTITIES:
            key = (endpoint["path"], identity["name"])
            if key not in behaviour:
                raise ValueError("the behaviour has no cell for %s/%s"
                                 % key)
            rule = behaviour[key]
            if rule not in (ALLOW, DENY):
                raise ValueError("the behaviour for %s/%s is %r, which is "
                                 "not a page behaviour" % (key[0], key[1],
                                                           rule))
            _put(table, (endpoint["path"], identity["name"], "page"), rule)
    for obj in policy["objects"]:
        aspect = "object_read" if obj["action"] == "read" else "write"
        for identity in im.IDENTITIES:
            key = (obj["name"], identity["name"])
            if key not in behaviour:
                raise ValueError("the behaviour has no cell for %s/%s"
                                 % key)
            rule = behaviour[key]
            if aspect == "object_read":
                if rule not in (VISIBLE, HIDDEN):
                    raise ValueError("the behaviour for %s/%s is %r, which "
                                     "is not a read behaviour"
                                     % (key[0], key[1], rule))
            else:
                if rule not in (INTACT, DESTROYED, OVERWRITTEN):
                    raise ValueError("the behaviour for %s/%s is %r, which "
                                     "is not a write behaviour"
                                     % (key[0], key[1], rule))
                rule = ("readonly" if rule == INTACT else "destructive")
            _put(table, (obj["path"], identity["name"], aspect), rule)
    return table


def _put(table, key, rule):
    if key in table and table[key] != rule:
        raise ValueError(
            "the declared behaviour asks for two different rules on the "
            "same cell %r: %r and %r -- the policy and the behaviour "
            "disagree about it" % (key, table[key], rule))
    table[key] = rule


# ------------------------------------------------------- the policy matrix

def matrix_from_policy(policy, base_url=None):
    """An `IdentityMatrix` whose endpoints and objects come from a
    policy document.

    The policy is DEEP COPIED into the matrix, for the reason
    `identity_matrix.py` deep-copies its own: a policy that a caller
    can adjust in place is a policy that every later caller silently
    inherits.  A shared policy is a policy nobody can reason about.
    """
    endpoints = []
    for endpoint in policy["endpoints"]:
        endpoints.append({
            "path": endpoint["path"],
            "allow": (endpoint["allow"] if isinstance(endpoint["allow"],
                                                       str)
                      else tuple(endpoint["allow"])),
            "why": endpoint.get("why", "")})
    objects = []
    for obj in policy["objects"]:
        objects.append({
            "name": obj["name"],
            "path": obj["path"],
            "owner": obj.get("owner"),
            "action": obj["action"],
            "expected": dict(obj["expected"]),
            "why": obj.get("why", "")})
    matrix = im.IdentityMatrix(base_url or "", endpoints=endpoints,
                                object_endpoints=objects)
    matrix.policy = policy.get("name", "an unnamed policy")
    return matrix


# ------------------------------------------------------------ the calibration

def calibrate(report, behaviour, policy=None):
    """Calibrate a matrix REPORT against a declared behaviour.

    `report` is the matrix's own receipt (from `IdentityMatrix.run()`).
    `behaviour` maps (endpoint-key, identity) to what the target was
    told to do, in the policy's vocabulary.

    THE THREE HALVES:

      FIDELITY -- the report's MEASURED actual must equal the declared
        behaviour, for every cell.  If it does not, the target did
        not behave as it was told, and the calibration is measuring
        the target rather than the policy.

      SILENCE -- a behaviour that MATCHES the policy must yield ZERO
        findings.  A matrix that invents a difference where there is
        none is worse than one that misses one, because it trains the
        reader to ignore it.

      EXACTNESS -- a behaviour that DIFFERS from the policy must yield
        EXACTLY the differing cells, and no others.

    Returns the receipt.  `ok` is True only when all three hold.
    """
    policy = policy or DEFAULT_POLICY
    want = expected_table(policy)
    problems = []

    # -- the cells, keyed the way the report keys them ---------------
    measured = {}
    for cell in report["cells"]:
        measured[(cell["endpoint_name"], cell["identity"])] = cell

    # -- HALF 1: FIDELITY ---------------------------------------------
    fidelity = []
    unmeasured = 0
    for key, declared in sorted(behaviour.items()):
        cell = measured.get(key)
        if cell is None:
            fidelity.append({"cell": "%s/%s" % key, "declared": declared,
                             "measured": None, "ok": False,
                             "problem": "the matrix did not measure "
                                        "this cell"})
            problems.append("FIDELITY: %s/%s: the matrix did not measure "
                            "this cell" % key)
            continue
        got = cell.get("actual")
        if got == im.NOT_MEASURED:
            # A cell the matrix could not take is NOT a fidelity
            # mismatch -- the target may well have behaved as it was
            # told.  But the calibration cannot PASS on a cell it
            # never measured, so it is counted and reported.
            unmeasured += 1
            fidelity.append({"cell": "%s/%s" % key, "declared": declared,
                             "measured": got, "ok": False,
                             "problem": "the matrix could not measure "
                                        "this cell"})
            continue
        ok = (got == declared)
        fidelity.append({"cell": "%s/%s" % key, "declared": declared,
                         "measured": got, "ok": ok,
                         "problem": "" if ok else
                         "the matrix measured %r where the target was "
                         "told to do %r" % (got, declared)})
        if not ok:
            problems.append("FIDELITY: %s/%s: the matrix measured %r "
                            "where the target was told to do %r"
                            % (key[0], key[1], got, declared))
    if unmeasured:
        problems.append("FIDELITY: %d cells could not be measured, so "
                        "the measurement is not a measurement"
                        % unmeasured)

    # -- the cells where the behaviour and the policy disagree -------
    disagree = set()
    for key, declared in behaviour.items():
        expected = want.get(key)
        if expected is None or declared is None:
            continue
        if declared != expected:
            disagree.add(key)

    # -- HALF 2 and 3: the findings must be EXACTLY the differences ---
    got_findings = set((f["endpoint_name"], f["identity"])
                       for f in report["findings"])
    missing = sorted(disagree - got_findings)
    extra = sorted(got_findings - disagree)
    if missing:
        problems.append("EXACTNESS: the matrix MISSED %d cells where the "
                        "target and the policy disagree: %s"
                        % (len(missing),
                           ", ".join("%s/%s" % k for k in missing)))
    # THE EXTRA CHECK IS GATED ON THERE BEING A DISAGREEMENT.  MEASURED
    # 2026-12-13: the first version had no gate, so the "the matrix
    # flagged a cell where the target and the policy AGREE" problem
    # and the "the matrix reported findings against a target that
    # MATCHES the policy" problem fired together on the same case --
    # two guards on one decision.  That is not only untidy: it makes
    # one of them removable, and a removable guard is a guard the
    # calibration does not really have.  So the two cases are split:
    # a target that agrees EVERYWHERE is the SILENCE case, and a
    # target that agrees SOMEWHERE else is the EXTRA case.
    if extra and disagree:
        problems.append("EXACTNESS: the matrix FLAGGED %d cells where the "
                        "target and the policy AGREE: %s"
                        % (len(extra),
                           ", ".join("%s/%s" % k for k in extra)))
    if not disagree and got_findings:
        problems.append("SILENCE: the matrix reported %d findings against "
                        "a target that MATCHES the policy"
                        % len(got_findings))

    return {
        "tool": "g4.identity_matrix_policy",
        "version": 1,
        "policy": policy.get("name", "?"),
        "cells": len(measured),
        "fidelity": fidelity,
        "fidelity_ok": all(f["ok"] for f in fidelity) if fidelity else False,
        "unmeasured": unmeasured,
        "policy_matches_behaviour": not disagree,
        "expected_findings": sorted("%s/%s" % k for k in disagree),
        "actual_findings": sorted("%s/%s" % k for k in got_findings),
        "missing": ["%s/%s" % k for k in missing],
        "extra": ["%s/%s" % k for k in extra],
        "problems": problems,
        "ok": not problems,
        "verdict": "CALIBRATED" if not problems else "MISCALIBRATED",
    }


def measure(policy, behaviour, base_url, timeout=30):
    """Measure a target against a policy, and calibrate the result.

    This is the WHOLE POINT of the module, in one call: build the
    matrix from the policy, run it against the target, and check that
    the findings are exactly the cells where the target and the policy
    disagree.

    Returns {"matrix": the matrix's report, "calibration": the
    calibration receipt}.
    """
    matrix = matrix_from_policy(policy, base_url=base_url)
    matrix.timeout = timeout
    ok, why = matrix.prepare()
    report = matrix.run()
    report["setup_ok"] = ok
    report["setup_detail"] = why
    return {"matrix": report,
            "calibration": calibrate(report, behaviour, policy=policy)}


def format_report(receipt):
    lines = []
    lines.append("=" * 78)
    lines.append("IDENTITY MATRIX -- POLICY CALIBRATION")
    lines.append("policy: %s" % receipt["policy"])
    lines.append("=" * 78)
    lines.append("cells measured     : %d" % receipt["cells"])
    lines.append("fidelity           : %s" % ("OK" if receipt["fidelity_ok"]
                                              else "FAILED"))
    lines.append("policy matches     : %s" % (
        "yes (the target matches the policy)"
        if receipt["policy_matches_behaviour"] else "no"))
    lines.append("expected findings  : %d" % len(receipt["expected_findings"]))
    lines.append("actual findings    : %d" % len(receipt["actual_findings"]))
    for name in receipt["expected_findings"]:
        lines.append("  expected  %s" % name)
    for name in receipt["actual_findings"]:
        lines.append("  actual    %s" % name)
    for name in receipt["missing"]:
        lines.append("  MISSING   %s" % name)
    for name in receipt["extra"]:
        lines.append("  EXTRA     %s" % name)
    for problem in receipt["problems"]:
        lines.append("  PROBLEM   %s" % problem)
    lines.append("-" * 78)
    lines.append("verdict: %s" % receipt["verdict"])
    return "\n".join(lines)


# --------------------------------------------------------------------- main

def load_json(path):
    """A JSON document from a file.  Raises on anything unreadable."""
    with open(path) as fh:
        return json.load(fh)


def load_behaviour(path):
    """A declared behaviour from a file.

    The file is a JSON OBJECT whose keys are "endpoint/identity" and
    whose values are the declared behaviour.  The endpoint part may
    contain a slash, so the split is on the LAST slash.
    """
    raw = load_json(path)
    if not isinstance(raw, dict):
        raise ValueError("the behaviour file must be a JSON object")
    behaviour = {}
    for key, value in raw.items():
        if "/" not in key:
            raise ValueError("the behaviour key %r must be "
                             "'endpoint/identity'" % key)
        endpoint, _, identity = key.rpartition("/")
        behaviour[(endpoint, identity)] = value
    return behaviour


def build_parser():
    p = argparse.ArgumentParser(
        description="the identity matrix's policy layer, and its "
                    "calibration")
    p.add_argument("--profile", default=None,
                   help="a built-in target profile: %s"
                        % ", ".join(sorted(TARGET_PROFILES)))
    p.add_argument("--policy", default=None,
                   help="a policy JSON file")
    p.add_argument("--behaviour", default=None,
                   help="a declared behaviour JSON file "
                        "('endpoint/identity': behaviour)")
    p.add_argument("--base-url", default=None,
                   help="measure this target against the policy")
    p.add_argument("--json", dest="json_out", default=None,
                   help="write the receipt as JSON to this path")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    policy = DEFAULT_POLICY
    if args.policy:
        try:
            policy = load_json(args.policy)
            if not isinstance(policy, dict) or "endpoints" not in policy:
                raise ValueError("the policy file must be an object with "
                                 "an 'endpoints' list")
        except Exception as ex:                      # noqa
            print("could not read the policy %r: %s"
                  % (args.policy, ex), file=sys.stderr)
            return 2
    try:
        if args.behaviour:
            behaviour = load_behaviour(args.behaviour)
        elif args.profile:
            behaviour = profile_behaviour(args.profile, policy=policy)
        else:
            behaviour = behaviour_from_policy(policy)
    except Exception as ex:                          # noqa
        print("could not build the declared behaviour: %s" % ex,
              file=sys.stderr)
        return 2
    if not args.base_url:
        print("no --base-url: there is nothing to measure. A calibration "
              "needs a measurement, and a measurement needs a target.",
              file=sys.stderr)
        return 2
    try:
        behaviour_for_target(policy, behaviour)
    except Exception as ex:                          # noqa
        print("the declared behaviour does not fit the policy: %s" % ex,
              file=sys.stderr)
        return 2
    result = measure(policy, behaviour, args.base_url)
    report = result["matrix"]
    print(im.format_report(report))
    calib = result["calibration"]
    print(format_report(calib))
    receipt = {"tool": "g4.identity_matrix_policy", "version": 1,
               "policy": policy.get("name", "?"), "measured": report,
               "calibration": calib}
    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)),
                    exist_ok=True)
        with open(args.json_out, "w") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True, default=list)
        print("wrote %s" % args.json_out)
    return 0 if calib["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
