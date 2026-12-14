#!/usr/bin/env python3
"""G6 -- the VALIDATION GATE: candidate / reproduced / falsified.

The gap (work/gaps.jsonl):

    G6-validation-gate-three-state-findings
    "Validation gate: every finding is candidate / reproduced /
     falsified; only reproduced findings enter the verified bucket"

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
A scanner's output is a CANDIDATE, not a finding.  It says "this
string looks like a credential", "this call reaches a crypto
primitive", "this APK has an exported component".  Each of those is a
hypothesis produced by a matcher, and the matcher can be wrong:

  * a secret HUNT matches a string that is a public constant;
  * a crypto CALL matches a call that is not on any path the app
    takes;
  * an EXPORTED-component check matches an intent filter that is not
    actually reachable.

So a pipeline that puts a candidate straight into the verified bucket
reports unverified things as verified, and a reader has no way to tell
which is which -- the report is then worth nothing, because it cannot
be trusted at any level.

So there is a GATE, and it has three states:

    CANDIDATE     a matcher proposed it and nothing has checked it yet
    REPRODUCED    a deterministic check CONFIRMED it, and the check's
                  evidence is recorded
    FALSIFIED     a deterministic check REFUTED it, and the check's
                  evidence is recorded

and the rule that makes the gate worth having:

    ONLY A REPRODUCED FINDING ENTERS THE VERIFIED BUCKET.

A candidate is NOT verified.  A falsified finding is not verified
either -- it is not merely "not verified", it is KNOWN NOT TO HOLD,
and it is kept in the report with that mark, so the reader can see
that the matcher was wrong (which is evidence about the matcher).

THE CHECKS ARE THE INSTRUMENT
-----------------------------
A finding names a CHECK -- a deterministic function of the artifact --
and the gate RUNS that check.  It never reads the finding's own
assertion of its status.  A finding whose check cannot run -- unknown
check name, missing artifact -- is NOT promoted to REPRODUCED and NOT
demoted to FALSIFIED: it stays a CANDIDATE, with the reason.

That last point is the whole design.  A gate that promotes on a
missing check is a gate that manufactures findings; a gate that
demotes on a missing check is a gate that manufactures dismissals.
Neither is acceptable, so an unrunnable check leaves the finding where
it was and says why.

THE VERIFIED BUCKET
-------------------
The report carries a `verified` list -- the REPRODUCED findings, and
ONLY those.  It is what a consumer may act on.  The candidate and
falsified lists are kept beside it, so the report shows the work, not
just the survivors.

THE TEETH
---------
  1. THE FINDING'S OWN STATUS IS BELIEVED.  Reverted: a finding that
     says "reproduced" is promoted without any check running.
  2. A CANDIDATE ENTERS THE VERIFIED BUCKET.  Reverted: the verified
     list holds candidates.
  3. A FALSIFIED FINDING IS DROPPED.  Reverted: the falsified list is
     empty, so the reader cannot see that the matcher was wrong.
  4. AN UNRUNNABLE CHECK PROMOTES.  Reverted: a finding whose check
     cannot run is promoted to REPRODUCED.

Usage:
    python3 g6_validation_gate.py --findings findings.json \
        --root <artifact root> [--json out.json]

Exit codes:
  0    -> exit 0   the gate ran
  2    -> exit 2   a required argument is missing, or a required path
                    does not exist

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 20): `--findings` was opened with a bare
`open()`, so a findings file that does not exist produced

    FileNotFoundError: [Errno 2] No such file or directory: '/nope/f.json'

as a TRACEBACK.

MEASURED 2026-12-14 (round 20): a `--root` that does not exist was
NOT an error at all -- the gate printed an empty report and exited 0,
so a gate that checked NOTHING looked exactly like a gate that found
nothing.  The gate's whole job is to decide what is REPRODUCED, and
a gate that read no artifact reproduced nothing.
"""
import argparse
import json
import os
import re
import sys

CANDIDATE = "CANDIDATE"
REPRODUCED = "REPRODUCED"
FALSIFIED = "FALSIFIED"
STATES = (CANDIDATE, REPRODUCED, FALSIFIED)


def _read(path):
    with open(path, "r", errors="replace") as fh:
        return fh.read()


# ------------------------------------------------------------- the checks
#
# Each check is (name, callable).  The callable gets the artifact root
# and the finding, and returns:
#     True   -- the check CONFIRMS the finding
#     False  -- the check REFUTES the finding
#     None   -- the check could not run

def _check_literal_present(root, finding):
    """The literal occurs in the file the finding names."""
    rel = finding.get("file")
    value = finding.get("value")
    if not rel or value is None:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', _read(path)):
        if m.group(1) == value:
            return True
    return False


def _check_literal_contains(root, finding):
    """The value occurs INSIDE a string literal in the file.

    A whole-literal match is too strict for real code: a credential is
    very often embedded in a larger string --

        "API Key: 123secretapikey123\\nAPI User name: diva"

    -- where the literal is the whole message, not the secret.  This
    check confirms the secret is there, inside a literal.
    """
    rel = finding.get("file")
    value = finding.get("value")
    if not rel or value is None:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', _read(path)):
        if value in m.group(1):
            return True
    return False


def _check_literal_absent(root, finding):
    """The literal does NOT occur in the file the finding names."""
    rel = finding.get("file")
    value = finding.get("value")
    if not rel or value is None:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', _read(path)):
        if m.group(1) == value:
            return False
    return True


def _check_call_present(root, finding):
    """The call occurs in the file the finding names."""
    rel = finding.get("file")
    name = finding.get("value")
    if not rel or not name:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    text = _read(path)
    if re.search(r"\b%s\s*\(" % re.escape(name), text):
        return True
    return False


def _check_call_absent(root, finding):
    """The call does NOT occur in the file the finding names."""
    rel = finding.get("file")
    name = finding.get("value")
    if not rel or not name:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    text = _read(path)
    if re.search(r"\b%s\s*\(" % re.escape(name), text):
        return False
    return True


def _check_file_exists(root, finding):
    """The file the finding names exists."""
    rel = finding.get("file")
    if not rel:
        return None
    return os.path.isfile(os.path.join(root, rel))


def _check_file_absent(root, finding):
    """The file the finding names does NOT exist."""
    rel = finding.get("file")
    if not rel:
        return None
    return not os.path.isfile(os.path.join(root, rel))


def _check_string_in_file(root, finding):
    """A plain substring occurs in the file the finding names.

    This is the WEAK check, and it is here on purpose: it is the check
    a matcher would use, and it is what the gate has to hold to a
    standard.  A substring match is not a secret match.
    """
    rel = finding.get("file")
    value = finding.get("value")
    if not rel or value is None:
        return None
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return None
    return value in _read(path)


def _check_never(root, finding):
    """A check that always REFUTES -- for the falsified bucket."""
    return False


def _check_always(root, finding):
    """A check that always CONFIRMS -- for the reproduced bucket."""
    return True


CHECKS = {
    "literal_present": _check_literal_present,
    "literal_contains": _check_literal_contains,
    "literal_absent": _check_literal_absent,
    "call_present": _check_call_present,
    "call_absent": _check_call_absent,
    "file_exists": _check_file_exists,
    "file_absent": _check_file_absent,
    "string_in_file": _check_string_in_file,
    "never": _check_never,
    "always": _check_always,
}


# ------------------------------------------------------------- the gate

def run_gate(findings, root):
    """Run every finding through its check.

    The finding's OWN status field is recorded and NEVER obeyed.  The
    gate's verdict is the CHECK's verdict.
    """
    out = []
    for finding in findings:
        fid = finding.get("id")
        check_name = finding.get("check")
        stated = finding.get("status")          # recorded, never obeyed
        rec = {
            "id": fid,
            "file": finding.get("file"),
            "value": finding.get("value"),
            "evidence": finding.get("evidence"),
            "stated_status": stated,
            "check": check_name,
        }
        if not check_name:
            rec["state"] = CANDIDATE
            rec["reason"] = "the finding names no check, so nothing can " \
                            "decide it"
            rec["decided_by"] = None
            out.append(rec)
            continue
        if check_name not in CHECKS:
            rec["state"] = CANDIDATE
            rec["reason"] = ("unknown check %r -- the gate cannot run it, "
                             "so the finding stays a candidate" % check_name)
            rec["decided_by"] = None
            out.append(rec)
            continue
        try:
            verdict = CHECKS[check_name](root, finding)
        except Exception as exc:
            rec["state"] = CANDIDATE
            rec["reason"] = ("the check %r raised %s: %s"
                             % (check_name, type(exc).__name__, exc))
            rec["decided_by"] = None
            out.append(rec)
            continue
        if verdict is None:
            rec["state"] = CANDIDATE
            rec["reason"] = ("the check %r could not run -- the artifact it "
                             "needs is missing, so the finding stays a "
                             "candidate" % check_name)
            rec["decided_by"] = None
        elif verdict:
            rec["state"] = REPRODUCED
            rec["reason"] = "the check %r confirmed the finding" % check_name
            rec["decided_by"] = "check:%s" % check_name
        else:
            rec["state"] = FALSIFIED
            rec["reason"] = "the check %r refuted the finding" % check_name
            rec["decided_by"] = "check:%s" % check_name
        out.append(rec)
    return out


def build_report(findings, root):
    """The gate's report, including the VERIFIED bucket."""
    decided = run_gate(findings, root)
    candidates = [f for f in decided if f["state"] == CANDIDATE]
    reproduced = [f for f in decided if f["state"] == REPRODUCED]
    falsified = [f for f in decided if f["state"] == FALSIFIED]
    # ONLY the reproduced findings enter the verified bucket.  A
    # candidate is not verified, and a falsified finding is KNOWN NOT
    # TO HOLD -- neither may be acted on.
    verified = [f["id"] for f in reproduced]
    return {
        "root": root,
        "findings": decided,
        "counts": {CANDIDATE: len(candidates),
                   REPRODUCED: len(reproduced),
                   FALSIFIED: len(falsified)},
        "candidates": [f["id"] for f in candidates],
        "reproduced": [f["id"] for f in reproduced],
        "falsified": [f["id"] for f in falsified],
        "verified": verified,
        "stated_disagreements": [f["id"] for f in decided
                                 if f.get("stated_status") and
                                 f["stated_status"] != f["state"]],
        "ok": (len(reproduced) > 0 and len(candidates) > 0),
    }


def format_report(report):
    out = []
    out.append("VALIDATION GATE")
    out.append("  root     : %s" % report["root"])
    out.append("  states   : %s" % report["counts"])
    out.append("  VERIFIED : %s" % report["verified"])
    out.append("")
    for f in report["findings"]:
        out.append("  %-22s %-11s %s" % (f["id"], f["state"],
                                          f.get("check")))
        out.append("      reason: %s" % f["reason"])
        if f.get("stated_status") and \
                f["stated_status"] != f["state"]:
            out.append("      stated: %s (recorded, NOT obeyed)"
                       % f["stated_status"])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G6 validation gate: candidate / reproduced / "
                    "falsified.  Only reproduced findings enter the "
                    "verified bucket.")
    ap.add_argument("--findings", required=True,
                    help="a JSON file of findings")
    ap.add_argument("--root", required=True,
                    help="the artifact root the checks read")
    ap.add_argument("--json", default=None,
                    help="write the report as JSON here")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.findings):
        # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
        print("cannot read the findings file %s: no such file"
              % args.findings)
        print("the findings file holds the list of findings, as JSON; "
              "it is a caller-typed path")
        return 2
    if not os.path.exists(args.root):
        # MEASURED 2026-12-14 (round 20): this was NOT an error -- the
        # gate printed an empty report and exited 0, so a gate that
        # checked nothing looked like a gate that found nothing.
        print("no such artifact root: %s" % args.root)
        print("the root is the tree the checks read; a gate that reads "
              "no artifact reproduces nothing")
        return 2
    try:
        with open(args.findings, encoding="utf-8") as fh:
            findings = json.load(fh)
    except OSError as ex:
        print("cannot read the findings file %s: %s" % (args.findings, ex))
        return 2
    except ValueError as ex:
        print("the findings file %s is not JSON: %s" % (args.findings, ex))
        return 2
    report = build_report(findings, args.root)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
