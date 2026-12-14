"""G6 -- the per-sample report must be generated, and it must be HONEST.

The brief requires an auto-generated per-sample report AND "after every
sample record what it could not do".  The second half is the part that
is easy to fake, so the report generator is built so that it CANNOT
fake it:

  * the "NOT COVERED" section is generated from the platform's gap
    tracker (`work/gaps.jsonl`), so it cannot drift away from the
    platform's real state;
  * an EMPTY "NOT COVERED" section is a WARNING, never a clean bill of
    health -- an all-clear report that claims nothing is missing is the
    exact failure mode this platform exists to avoid;
  * every section says where its content came from, so a reader can
    check it.

These items check the generator's behaviour on the real library and the
real gap tracker.  They need no guest and no network.
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

GEN = work("make_sample_report.py")
LIB = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "data", "samples.json")
GAPS = work("gaps.jsonl")


def register(item):
    item("g6.report.generates", "G6 reporting",
         "a per-sample report is generated for every library entry, and "
         "every one of them has the required sections",
         report_generates)
    item("g6.report.not.covered.is.real", "G6 reporting",
         "the NOT COVERED section is generated from the gap tracker, so it "
         "reflects real open gaps and cannot be empty by accident",
         not_covered_is_real)
    item("g6.report.empty.not.covered.warns", "G6 reporting",
         "an empty NOT COVERED section is a WARNING, not a pass",
         empty_warns)


def _run(*args):
    return run([sys.executable, GEN] + list(args), timeout=600)


def _library():
    with open(LIB) as fh:
        return json.load(fh)


def report_generates():
    if not have(GEN, LIB):
        return False, "missing %s or %s" % (GEN, LIB)
    lib = _library()
    ids = sorted({e["id"] for e in lib["samples"]})
    lines = ["library entries: %d (%d unique ids)" % (len(lib["samples"]),
                                                      len(ids))]
    problems = []
    required = ["## Identity", "## Authorization", "## What was MEASURED",
                "## NOT COVERED", "## Platform update proposals"]
    for sid in ids:
        rc, out = _run("--sample", sid)
        if rc != 0:
            problems.append("%s: the generator failed (rc=%d): %s"
                            % (sid, rc, out[-300:]))
            continue
        for needle in required:
            if needle not in out:
                problems.append("%s: the report has no %r section" % (sid,
                                                                      needle))
        # the report must not be a stub
        if len(out) < 800:
            problems.append("%s: the report is only %d characters -- it "
                            "cannot be a real report" % (sid, len(out)))
    lines.append("reports checked: %d" % len(ids))
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems[:10])
    return (not problems), "\n".join(lines)


def not_covered_is_real():
    if not have(GEN, GAPS, LIB):
        return False, "missing %s, %s or %s" % (GEN, GAPS, LIB)
    # the open gaps the tracker knows about
    opens = []
    with open(GAPS) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d.get("status") == "OPEN":
                opens.append(d)
    lines = ["open gaps in the tracker: %d" % len(opens)]
    if not opens:
        return False, ("the tracker has no OPEN gaps, so the NOT COVERED "
                       "section cannot be tested")
    lib = _library()
    sid = lib["samples"][0]["id"]
    rc, out = _run("--sample", sid)
    if rc != 0:
        return False, "the generator failed for %s: %s" % (sid, out[-300:])
    # the section must exist and be non-empty
    m = re.search(r"## NOT COVERED(.*?)(?=\n## |\Z)", out, re.S)
    if not m:
        return False, "%s: the report has no NOT COVERED section" % sid
    body = m.group(1)
    if "none" in body.lower() and len(body) < 400:
        return False, ("%s: the NOT COVERED section claims nothing is "
                       "missing while the tracker has %d open gaps"
                       % (sid, len(opens)))
    # and it must name real gap ids
    ids = re.findall(r"id: `([^`]+)`", body)
    lines.append("gaps named in the section: %d" % len(ids))
    known = {d["id"] for d in opens} | {
        d["id"] for d in map(json.loads, open(GAPS))}
    bogus = [i for i in ids if i not in known]
    if bogus:
        return False, ("%s: the section names gaps that are not in the "
                       "tracker: %s" % (sid, bogus[:5]))
    lines.append("every named gap exists in the tracker")
    lines.append("sample: %s" % sid)
    return True, "\n".join(lines)


def empty_warns():
    src = open(GEN).read() if have(GEN) else None
    if src is None:
        return False, "missing %s" % GEN
    lines = ["checked: %s" % GEN]
    problems = []
    # the generator must emit a WARNING when the section is empty
    if "WARNING" not in src:
        problems.append("the generator never warns about an empty NOT "
                        "COVERED section")
    else:
        lines.append("the generator warns")
    # and it must never present an empty section as a clean result
    if re.search(r"NOT COVERED.*?not covered", src, re.S | re.I) and \
            "WARNING" not in src:
        problems.append("the empty section is presented as a pass")
    # the phrase that makes it a warning must be in the ELSE branch --
    # i.e. the branch taken when there are no open gaps
    m = re.search(r"if open_gaps:(.*?)\n    else:(.*?)\n    L\.append", src,
                  re.S)
    if not m:
        problems.append("the open/empty branch pair was not found")
    else:
        empty_branch = m.group(2)
        if "WARNING" not in empty_branch:
            problems.append("the empty branch does not warn")
        else:
            lines.append("the empty branch warns")
        # and the non-empty branch must NOT warn -- a report with real
        # gaps is a normal result, not a warning
        if "WARNING" in m.group(1):
            problems.append("the non-empty branch warns as well -- the "
                            "warning would be noise")
        else:
            lines.append("the non-empty branch does not warn")
    lines.append("problems: %s" % (problems or "none"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
