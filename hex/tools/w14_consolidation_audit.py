#!/usr/bin/env python3
"""The ledger / registry / suite CONSISTENCY audit.

WHY THIS EXISTS
---------------
The platform's own rule is that a gap is CLOSED only when it names a
registered regression test that PASSES.  The tracker enforces that at
the moment of closure -- it re-runs the named test and refuses if it
does not pass.  But the closure is a POINT IN TIME.  Nothing checks
that the ledger still agrees with the suite weeks later:

  * the evidence test can be RENAMED or DELETED, leaving the gap
    naming a test that no longer exists -- the ledger still says
    CLOSED;
  * the evidence test can start FAILING, and the ledger still says
    CLOSED;
  * the registry can gain a tool whose adapter points at a script that
    does not exist, and the catalogue says the tool is dispatchable;
  * a gap can carry a `closed_by` while its status is OPEN, or carry
    NEITHER, so no one can tell whether it was ever verified.

A CLOSED label that has drifted from the suite is a CLAIM, and the
whole point of this platform is that a number in a ledger must be a
measurement.

WHAT IT CHECKS
--------------
  1. LEDGER <-> SUITE: every CLOSED gap names a test that EXISTS in
     the suite, and that test's LAST MEASURED verdict is PASS.  The
     verdicts come from a suite run's own results JSON -- the same
     instrument the tracker uses -- not from a re-implementation.
  2. LEDGER <-> REGISTRY: every registered tool has an adapter, a
     gate, a title, a description, a callable adapter, and an adapter
     that references a tool script that EXISTS on disk.
  3. LEDGER HYGIENE: an OPEN gap carries no `closed_by`; a CLOSED gap
     carries one; no two gaps share a `closed_by` unless they are the
     SAME gap text (a shared test across two different claims is a
     smell, and it is reported).

THE OUTPUT IS A REPORT, NOT A FIX
---------------------------------
The audit reports drift.  It does not rewrite the ledger: closing a
gap is a decision that goes through the tracker, and this tool must
not be a second, quieter way to change the ledger's verdicts.
"""
import argparse
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAPS = os.path.join(BASE, "work", "gaps.jsonl")
TESTS = os.path.join(BASE, "tests", "cases")
RESULTS = os.path.join(BASE, "work", ".w14_consolidation_results.json")
OUT = os.path.join(BASE, "work", "w14_consolidation.json")


class AuditError(Exception):
    """The audit could not be performed."""


# --------------------------------------------------------------- the ledger

def load_ledger(path=GAPS):
    """The ledger rows, in file order."""
    rows = []
    if not os.path.isfile(path):
        raise AuditError("the ledger is missing: %s" % path)
    with open(path, errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError as ex:
                raise AuditError("the ledger's line %d does not parse: %s"
                                 % (lineno, ex))
    return rows


def registered_tests(cases_dir=TESTS):
    """Every test name the suite registers, and where it lives."""
    names = {}
    if not os.path.isdir(cases_dir):
        raise AuditError("the suite's case directory is missing: %s"
                         % cases_dir)
    for fn in sorted(os.listdir(cases_dir)):
        if not fn.endswith(".py"):
            continue
        path = os.path.join(cases_dir, fn)
        with open(path, errors="replace") as fh:
            src = fh.read()
        for m in re.finditer(r'item\(\s*"([^"]+)"', src):
            names.setdefault(m.group(1), fn)
    return names


def load_results(path=RESULTS):
    """The suite's per-item verdicts, from the suite's own results JSON."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    out = {}
    for r in payload.get("results", []):
        out[r.get("name", "")] = r.get("status", "")
    return out


def load_results_merged(paths):
    """Merge several results JSONs, LATER files winning.

    The ledger grows while the audit runs -- another window closes a gap
    and the gap's evidence test is then not in the FIRST run's --only
    list, so the first run never reached it.  A missing verdict is not
    a FAIL, but it is also not a PASS, and reporting it as either would
    be a claim about a test that was never measured.  So the merge
    lets a later, narrower measurement fill the hole, and the paths
    are given in the order they should win.
    """
    merged = {}
    for path in paths:
        got = load_results(path)
        if got:
            merged.update(got)
    return merged or None


# ------------------------------------------------------------- the registry

def registry_report(registry_module=None):
    """The registry's own structure, read through its own module.

    `registry_module` lets a caller substitute the module -- the
    teeth test substitutes a CRAFTED registry whose adapter names a
    script that does not exist, so the script check can be shown able
    to fire.  With no argument the real registry is imported.
    """
    if registry_module is None:
        if BASE not in sys.path:
            sys.path.insert(0, BASE)
        import hexapi.registry as registry_module

    tools = registry_module.all_tools()
    problems = []
    seen = {}
    for t in tools:
        if t.tool_id in seen:
            problems.append({"tool_id": t.tool_id,
                             "problem": "the id is registered TWICE"})
        seen[t.tool_id] = True
        if t.adapter is None:
            problems.append({"tool_id": t.tool_id,
                             "problem": "no adapter"})
        elif not callable(t.adapter):
            problems.append({"tool_id": t.tool_id,
                             "problem": "the adapter is not callable"})
        if not t.gate:
            problems.append({"tool_id": t.tool_id, "problem": "no gate"})
        if not getattr(t, "title", ""):
            problems.append({"tool_id": t.tool_id, "problem": "no title"})
        if not getattr(t, "description", ""):
            problems.append({"tool_id": t.tool_id,
                             "problem": "no description"})
        # The adapter's own script must exist on disk.  `_py` resolves
        # under tools/ and `_work_py` under work/ -- both are the
        # registry's own resolvers, so this is the registry's own
        # contract, not a re-implementation of it.
        #
        # The word boundary matters: `_work_py("x")` also CONTAINS
        # `_py("x")`, so a plain substring match would look for the
        # script under tools/ when it lives under work/ -- a false
        # positive that would send someone hunting for a file that is
        # really there.
        #
        # BOTH quote styles are matched.  MEASURED 2026-12-13: the
        # first version of this check matched only `_py("...")`, so an
        # adapter written as `_py('...')` would name a missing script
        # and the audit would not report it -- a check that only fires
        # on one spelling is a check that can be silenced by
        # reformatting.
        import inspect
        try:
            src = inspect.getsource(t.adapter)
        except (OSError, TypeError):
            src = ""
        for m in re.finditer(r'(?<![\w])_py\(\s*["\']([^"\']+)["\']', src):
            rel = os.path.join("tools", m.group(1))
            if not os.path.isfile(os.path.join(BASE, rel)):
                problems.append({"tool_id": t.tool_id,
                                 "problem": "the adapter names a tool script "
                                            "that does not exist: %s" % rel})
        for m in re.finditer(r'(?<![\w])_work_py\(\s*["\']([^"\']+)["\']',
                             src):
            rel = os.path.join("work", m.group(1))
            if not os.path.isfile(os.path.join(BASE, rel)):
                problems.append({"tool_id": t.tool_id,
                                 "problem": "the adapter names a work script "
                                            "that does not exist: %s" % rel})
    return {"tool_count": len(tools), "problems": problems}


# ------------------------------------------------------------- the checks

def audit_ledger(ledger, names, verdicts):
    """The ledger against the suite's registered names and verdicts.

    Returns (drift, shared).  `drift` is an INCONSISTENCY: a CLOSED gap
    whose evidence test does not exist, does not pass, or is not named;
    an OPEN gap that names a test.  `shared` is INFORMATION: two
    DIFFERENT gap texts naming one test.  That is not automatically an
    inconsistency -- one test can legitimately carry two claims (the
    measured case is `g4.plt.capture.point.offset...`, which closes both
    "the offset is the file offset" and "a capture point was closed on a
    derivation that was never exercised", because the test's own TEETH
    -- it reverts the tool to report the vaddr and requires the case to
    FAIL -- are exactly what proves the second claim).  So a shared
    test is REPORTED for a human to read, not counted as drift.
    """
    drift = []
    shared = {}
    for g in ledger:
        gid = g.get("id", "?")
        status = g.get("status", "?")
        closed_by = g.get("closed_by", "") or ""
        if status == "CLOSED" and not closed_by:
            drift.append({"id": gid, "problem": "CLOSED but names no test"})
        if status == "OPEN" and closed_by:
            drift.append({"id": gid, "problem": "OPEN but names the test %r"
                                                    % closed_by})
        if status == "CLOSED":
            # The two evidence checks are on DIFFERENT axes and are
            # deliberately NOT nested in each other:
            #
            #   axis 1  the evidence test EXISTS in the suite
            #   axis 2  the evidence test PASSED in the last measurement
            #
            # If they were nested, one would be REDUNDANT: removing the
            # outer one would leave the inner one standing, and the
            # check would be unfalsifiable by the very mutation that is
            # supposed to expose it.  So each is reported on its own,
            # and a gap that is wrong on both axes is reported twice --
            # which is the truth: it is wrong twice.
            if closed_by in names:
                if verdicts is not None:
                    v = verdicts.get(closed_by)
                    if v is None:
                        drift.append({"id": gid,
                                      "problem": "the suite run did not "
                                                 "reach %r" % closed_by})
                    elif v != "PASS":
                        drift.append({"id": gid,
                                      "problem": "CLOSED on %r, whose last "
                                                 "measured verdict is %s"
                                                 % (closed_by, v)})
            elif closed_by:
                drift.append({"id": gid,
                              "problem": "CLOSED on %r, which is NOT a "
                                         "registered test" % closed_by})
        if closed_by:
            shared.setdefault(closed_by, []).append(gid)
    shared_findings = []
    for test, ids in sorted(shared.items()):
        if len(ids) < 2:
            continue
        texts = {g.get("missing", "") for g in ledger
                 if g.get("closed_by") == test}
        shared_findings.append({
            "test": test, "gaps": ids,
            "distinct_claims": len(texts)})
    return drift, shared_findings


def summarise(ledger, names, verdicts, registry):
    closed = [g for g in ledger if g.get("status") == "CLOSED"]
    open_ = [g for g in ledger if g.get("status") == "OPEN"]
    other = [g for g in ledger
             if g.get("status") not in ("CLOSED", "OPEN")]
    drift, shared = audit_ledger(ledger, names, verdicts)
    return {
        "gaps_total": len(ledger),
        "gaps_closed": len(closed),
        "gaps_open": len(open_),
        "gaps_other_status": [g.get("id") for g in other],
        "registered_tests": len(names),
        "evidence_tests": len({g.get("closed_by") for g in closed
                               if g.get("closed_by")}),
        "verdicts_measured": verdicts is not None,
        "verdicts_seen": len(verdicts or {}),
        "registry_tools": registry["tool_count"],
        "registry_problems": registry["problems"],
        "drift": drift,
        "shared_evidence_tests": shared,
        "clean": not drift and not registry["problems"],
        "open_gaps": [{"id": g.get("id"), "gate": g.get("gate"),
                       "blocked_by": g.get("blocked_by", "")}
                      for g in open_],
    }


def format_report(report):
    lines = []
    lines.append("ledger / registry / suite consistency audit")
    lines.append("  gaps        : %d total, %d closed, %d open"
                 % (report["gaps_total"], report["gaps_closed"],
                    report["gaps_open"]))
    lines.append("  tests       : %d registered, %d distinct evidence tests"
                 % (report["registered_tests"], report["evidence_tests"]))
    if report["verdicts_measured"]:
        lines.append("  verdicts    : %d measured in the suite run"
                     % report["verdicts_seen"])
    else:
        lines.append("  verdicts    : NOT MEASURED (no results JSON)")
    lines.append("  registry    : %d tools, %d structural problem(s)"
                 % (report["registry_tools"],
                    len(report["registry_problems"])))
    for p in report["registry_problems"]:
        lines.append("      %s: %s" % (p["tool_id"], p["problem"]))
    lines.append("  drift       : %d finding(s)" % len(report["drift"]))
    for d in report["drift"]:
        lines.append("      %s: %s" % (d["id"], d["problem"]))
    if report["shared_evidence_tests"]:
        lines.append("  shared      : %d evidence test(s) carry more than "
                     "one claim (informational)" %
                     len(report["shared_evidence_tests"]))
        for s in report["shared_evidence_tests"]:
            lines.append("      %s -> %s (%d distinct claim texts)"
                         % (s["test"], ", ".join(s["gaps"]),
                            s["distinct_claims"]))
    lines.append("  verdict     : %s"
                 % ("CLEAN" if report["clean"] else "DRIFT FOUND"))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--gaps", default=GAPS)
    ap.add_argument("--results", action="append", default=None,
                    help="a suite results JSON; repeat to merge several, "
                         "later ones winning")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--no-verdicts", action="store_true",
                    help="check the ledger's STRUCTURE only, without the "
                         "suite's measured verdicts")
    args = ap.parse_args(argv)
    try:
        ledger = load_ledger(args.gaps)
        names = registered_tests()
        if args.no_verdicts:
            verdicts = None
        else:
            paths = args.results or [RESULTS]
            verdicts = load_results_merged(paths)
        registry = registry_report()
    except AuditError as ex:
        print("REFUSED: %s" % ex)
        return 2
    report = summarise(ledger, names, verdicts, registry)
    report["generated"] = "%s" % args.out
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
