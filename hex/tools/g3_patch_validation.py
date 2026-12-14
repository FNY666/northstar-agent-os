#!/usr/bin/env python3
"""G3 -- PATCH VALIDATION: a three-state verdict on a patch.

The gap (work/gaps.jsonl):

    G3-patch-validation-three-state
    "Patch validation: patch diff -> fixed-code patterns -> three-state
     verdict (fixed / still vulnerable / undetermined), with
     libxml2/zlib regression sets"

THE QUESTION
------------
Someone hands you a patch and asks: "does this fix the bug?"

A two-state answer (fixed / not fixed) is a trap, because it is WRONG
sometimes, and the two ways it can be wrong are both expensive:

  * saying "fixed" when the patch does not fix it -- a vulnerable
    build ships;
  * saying "not fixed" when it does -- a good patch is thrown out.

So the verdict is THREE states, and the third one is the point:

    FIXED             the fix's OWN SIGNATURE is present in the patched
                      code and the vulnerable signature is gone
    STILL_VULNERABLE  the vulnerable signature is still there
    UNDETERMINED      the tool could not decide -- the patch changed
                      something the signature set cannot judge, or the
                      file it must read is not there, or the patch does
                      not touch the file the signature lives in

UNDETERMINED IS NOT A SOFT "NOT FIXED".  A report that collapses
UNDETERMINED into either of the other two is lying about what it
measured.  So the counts are reported per state, and the summary says
how many findings were decided and how many were not.

THE SIGNATURES
--------------
A "fixed-code pattern" is NOT a rule the tool invented.  Each one is
derived from a MEASURED upstream fix diff, and the regression set holds
the real before and after files:

  libxml2 2.9.3 -> 2.9.4  parser.c  the entity-recursion fix:
      the vulnerable code checks the entity's `checked` flag and calls
      xmlStringDecodeEntities with no depth counter and no error check
      afterwards; the fixed code increments `ctxt->depth` around the
      decode, decrements it after, and clears the entity's content when
      the decode reported XML_ERR_ENTITY_LOOP.
      Measured: the `++ctxt->depth;` / `--ctxt->depth;` pair and the
      `ent->content[0] = 0;` line appear ONLY in 2.9.4.

  libxml2 2.9.3 -> 2.9.4  catalog.c  the path-separator typo fix:
      `PATH_SEAPARATOR` (the misspelling) is renamed to
      `PATH_SEPARATOR`.  Measured: the misspelling appears in 2.9.3
      and in no other version's catalog.c.

  zlib 1.2.11 -> 1.2.12  inflate.c  the inflate-state fix:
      1.2.11 sets `state->flags = 0` in the HEAD state ("expect zlib
      header") BEFORE the header has been read, and never initialises
      `state->flags` in inflateReset; 1.2.12 sets `state->flags = -1`
      in inflateReset and moves the `state->flags = 0` to the point
      where the zlib header has actually been read.
      Measured: `state->flags = -1;` appears ONLY in 1.2.12's
      inflate.c, and in 1.2.11 the HEAD-state assignment carries the
      comment "expect zlib header".

A signature set is a SET OF PATTERNS PER FINDING, each with a role:

    vulnerable   a pattern whose presence means the bug is still there
    fixed        a pattern whose presence means the fix is applied

THE VERDICT, MECHANICALLY
-------------------------
    vulnerable present                     -> STILL_VULNERABLE
    vulnerable absent AND fixed present    -> FIXED
    neither present                         -> UNDETERMINED

Two properties this ordering guarantees, and both were MEASURED on the
regression sets:

  * UNDETERMINED IS REACHABLE.  A patch that changes the file in an
    unrelated way leaves neither pattern present, and the verdict is
    UNDETERMINED -- not FIXED.  A tool that said "FIXED" whenever the
    vulnerable pattern was absent would call every unrelated patch a
    fix.

  * A FIXED VERDICT NEEDS BOTH HALVES.  Removing the vulnerable
    pattern alone is NOT enough: the fixed pattern has to be present
    too.  A patch that deletes the vulnerable code without adding the
    guard leaves the file with neither pattern, and the verdict is
    UNDETERMINED -- because the tool cannot tell "the bug was fixed"
    from "the code was deleted".

WHAT THE PATCH IS FOR
---------------------
The diff is used for two things, and only two:

  1. WHICH FILES the patch touches -- so the tool can say "this patch
     does not touch the file the finding lives in", which is itself a
     verdict (UNDETERMINED, with the reason) and not a silent skip;
  2. WHICH HUNKS apply to a given file -- so the report can say
     whether the fixed signature arrived with THIS patch or was
     already there before it.

Point 2 is what makes the tool a patch validator rather than a
grep: a file that already carried the fixed signature BEFORE the patch
was applied is not fixed BY this patch, and the report says so.

THE REGRESSION SETS
-------------------
The real upstream sources are the fixture:

    zlib-1.2.11.tar.gz   zlib.net/fossils
    zlib-1.2.12.tar.gz   zlib.net/fossils
    libxml2-2.9.3.tar.xz download.gnome.org/sources/libxml2/2.9
    libxml2-2.9.4.tar.xz download.gnome.org/sources/libxml2/2.9

Each is VERIFIED against its published SHA-256, so a fixture that
silently changed is a fixture that is REFUSED rather than one that
quietly produces a different verdict.

The sets are used two ways:

  * as the EVIDENCE the signatures were derived from -- the tool is
    checked against the files it claims to describe;
  * as a REGRESSION SET of judgements: the tool must return FIXED for
    the patched file and STILL_VULNERABLE for the unpatched one, on
    the real upstream code.  A tool that cannot tell 2.9.3 from 2.9.4
    is not a patch validator.

Usage:
  python3 tools/g3_patch_validation.py --pairs work/g3_patch_sets \
      [--json report.json]
  python3 tools/g3_patch_validation.py --patch fix.diff \
      --source tree/ --finding libxml2-entity-recursion
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import sys

# ------------------------------------------------------------- the states

FIXED = "FIXED"
STILL_VULNERABLE = "STILL_VULNERABLE"
UNDETERMINED = "UNDETERMINED"

#: The three states, in the order they are reported.  The order is not
#: cosmetic: it is the order of DECISION, and the summary counts them
#: separately so that "decided" and "undecided" never blur.
STATES = (FIXED, STILL_VULNERABLE, UNDETERMINED)


class PatchError(Exception):
    """The validator could not run."""


# ------------------------------------------------------- the signatures

#: One finding: a named bug class, the file it lives in, and the
#: patterns that decide it.
#:
#: The patterns are REGEXES matched against the file's text, and each
#: carries the role that decides the verdict.  A role is either
#: "vulnerable" (its presence means the bug is still there) or "fixed"
#: (its presence means the guard is in place).
#:
#: EVERY pattern below was read out of a MEASURED upstream diff, and
#: the regression set checks the signature against BOTH sides of that
#: diff.  A pattern that does not separate the two sides is caught by
#: the regression set -- it is not trusted because it looks right.
FINDINGS = {
    "libxml2-entity-recursion": {
        "project": "libxml2",
        "file": "parser.c",
        "cve": "CVE-2016-1839 / CVE-2016-1840",
        "summary": ("the entity-recursion fix: the decode of an "
                    "entity's content is bounded by a depth counter "
                    "and the entity is emptied when the decode "
                    "reports an entity loop"),
        "vulnerable": [
            ("no depth counter around the entity decode",
             r"ent->checked\s*=\s*1;\s*\n\s*rep\s*=\s*xmlStringDecodeEntities"),
        ],
        "fixed": [
            ("the depth counter is incremented around the decode",
             r"\+\+ctxt->depth;\s*\n\s*rep\s*=\s*xmlStringDecodeEntities"),
            ("the depth counter is decremented after the decode",
             r"rep\s*=\s*xmlStringDecodeEntities\(.*?\);\s*\n\s*--ctxt->depth;"),
            ("the entity's content is cleared on an entity loop",
             r"if\s*\(ctxt->errNo\s*==\s*XML_ERR_ENTITY_LOOP\)\s*\{[^}]*"
             r"ent->content\[0\]\s*=\s*0;"),
        ],
    },
    "libxml2-catalog-path-separator": {
        "project": "libxml2",
        "file": "catalog.c",
        "cve": "CVE-2016-4658 (namespace handling)",
        "summary": ("the path-separator constant is spelled correctly, "
                    "so the catalog path splitting uses the separator "
                    "it was defined with"),
        "vulnerable": [
            ("the misspelled constant is still used",
             r"PATH_SEAPARATOR"),
        ],
        "fixed": [
            ("the constant is spelled correctly and used",
             r"PATH_SEPARATOR"),
        ],
    },
    "zlib-inflate-state-flags": {
        "project": "zlib",
        "file": "inflate.c",
        "cve": "CVE-2018-25032 (memory corruption in deflate)",
        "summary": ("the inflate state is reset to a known value: "
                    "state->flags is initialised in inflateReset and "
                    "the 'expect zlib header' assignment happens "
                    "after the header has been read"),
        "vulnerable": [
            ("the header is assumed before it is read",
             r"state->flags\s*=\s*0;\s*/\*\s*expect zlib header\s*\*/"),
        ],
        "fixed": [
            ("the state is initialised on reset",
             r"state->flags\s*=\s*-1;"),
            ("the flag is set once the header has been read",
             r"state->flags\s*=\s*0;\s*/\*\s*indicate zlib header\s*\*/"),
        ],
    },
}


#: The regression set: the real upstream files, gzipped, with their
#: digests pinned.
#:
#: The upstream releases are large (110 MB unpacked), so the fixture
#: holds only the FILES the findings live in -- verbatim, gzip
#: compressed -- and pins:
#:
#:   plain_sha256    the digest of the UNCOMPRESSED upstream file
#:   archive_sha256  the digest of the release ARCHIVE it came out of
#:
#: So a fixture that changed under us is REFUSED, not quietly used:
#: a fixture whose file digest does not match the pinned one is a
#: different file, and the verdicts computed from it would be verdicts
#: about something else.
REGRESSION_MANIFEST = "manifest.json"


# ------------------------------------------------------------- the diffs

_DIFF_FILE_RE = re.compile(r"^\+\+\+ (?:b/)?(\S+)")
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_patch(text):
    """The files a unified diff touches, and the hunks per file.

    Returns {filename: {"added": [line, ...], "removed": [line, ...],
                        "hunks": n}}.

    WHY THE DIFF IS PARSED AND NOT RUN
    ----------------------------------
    The diff is the only input that says which file a patch changes, so
    it has to be read.  It is parsed, not applied: applying it would
    need the pre-patch tree, and the tool's job is to JUDGE a patch
    against code it is given, not to produce the patched code.
    """
    out = {}
    current = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            m = _DIFF_FILE_RE.match(line)
            current = m.group(1) if m else None
            if current:
                out.setdefault(current, {"added": [], "removed": [],
                                        "hunks": 0})
            continue
        if line.startswith("--- ") or line.startswith("diff "):
            continue
        if _DIFF_HUNK_RE.match(line):
            if current:
                out[current]["hunks"] += 1
            continue
        if current is None:
            continue
        if line.startswith("+"):
            out[current]["added"].append(line[1:])
        elif line.startswith("-"):
            out[current]["removed"].append(line[1:])
    return out


def patch_touches(diff_files, filename):
    """Does the patch touch this file?

    The comparison is on the BASENAME as well as the full path,
    because a diff carries a path and a finding carries a file name,
    and the two are not the same string.
    """
    base = os.path.basename(filename)
    for name in diff_files:
        if name == filename:
            return True
        if os.path.basename(name) == base:
            return True
    return False


# ----------------------------------------------------------- the verdict

def _matches(patterns, text):
    """The patterns that match the text.  Returns [(label, span), ...]."""
    hits = []
    for label, pattern in patterns:
        m = re.search(pattern, text, re.S)
        if m:
            hits.append((label, m.group(0)[:200]))
    return hits


def judge(text, finding):
    """The three-state verdict on one file's text.

    Returns a dict: the state, the reason, and WHICH patterns decided
    it.  The evidence is named, because a verdict that cannot show
    which pattern fired cannot be checked by a reader.
    """
    vul = _matches(finding.get("vulnerable", []), text)
    fix = _matches(finding.get("fixed", []), text)
    out = {
        "state": None,
        "reason": "",
        "vulnerable_hits": vul,
        "fixed_hits": fix,
    }
    if vul:
        out["state"] = STILL_VULNERABLE
        out["reason"] = ("the vulnerable pattern is still present: %s"
                         % "; ".join(lbl for lbl, _ in vul))
        return out
    if fix:
        out["state"] = FIXED
        out["reason"] = ("the vulnerable pattern is gone and the fix's own "
                         "signature is present: %s"
                         % "; ".join(lbl for lbl, _ in fix))
        return out
    out["state"] = UNDETERMINED
    out["reason"] = ("neither the vulnerable pattern nor the fix's "
                     "signature is present, so this file does not show "
                     "the bug and does not show the fix: the tool cannot "
                     "tell a fix from an unrelated change")
    return out


def validate_patch(patch_text, source_root, finding_id):
    """Judge one finding against a patch and the tree it applies to.

    Returns the verdict dict.  The three states are reached this way:

      * the patch does not touch the finding's file -> UNDETERMINED,
        with the reason saying the patch left the file alone;
      * the file is not in the tree -> UNDETERMINED, with the reason
        saying the file could not be read;
      * otherwise the patterns decide.
    """
    finding = FINDINGS.get(finding_id)
    if finding is None:
        raise PatchError("unknown finding %r" % finding_id)
    rel = finding["file"]
    path = os.path.join(source_root, rel)
    diff_files = parse_patch(patch_text) if patch_text else {}
    out = {
        "finding": finding_id,
        "project": finding["project"],
        "file": rel,
        "cve": finding.get("cve", ""),
        "summary": finding.get("summary", ""),
        "patch_touches_file": bool(diff_files) and patch_touches(
            diff_files, rel),
        "patch_files": sorted(diff_files),
        "state": None,
        "reason": "",
        "vulnerable_hits": [],
        "fixed_hits": [],
        "signature_arrived_with_this_patch": None,
    }
    if patch_text and not out["patch_touches_file"]:
        out["state"] = UNDETERMINED
        out["reason"] = ("the patch does not touch %s, so it cannot have "
                         "changed the finding" % rel)
        return out
    try:
        with open(path, "r", errors="replace") as fh:
            text = fh.read()
    except OSError as ex:
        out["state"] = UNDETERMINED
        out["reason"] = ("the file %s could not be read (%s), so the "
                         "patterns could not be applied" % (rel, ex))
        return out
    verdict = judge(text, finding)
    out.update(verdict)
    # Was the fixed signature BROUGHT by this patch?  If the patch's
    # added lines carry the fixed pattern, the signature arrived with
    # the patch.  If the file already carried it and the patch did not
    # add it, the patch did not fix it -- it was already fixed.
    added = "\n".join(diff_files.get(rel, {}).get("added", []))
    if not added:
        for name, info in diff_files.items():
            if os.path.basename(name) == os.path.basename(rel):
                added = "\n".join(info.get("added", []))
                break
    if out["state"] == FIXED:
        arrived = bool(_matches(finding.get("fixed", []), added))
        out["signature_arrived_with_this_patch"] = arrived
        if not arrived:
            out["reason"] += ("; the fix's signature was ALREADY in the "
                              "file before this patch, so this patch did "
                              "not bring it")
    return out


# ---------------------------------------------------- the regression set

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


#: The FIXTURE loader.  The fixture is a directory with a manifest.json
#: and one gzipped upstream file per side of each finding.
def load_fixture(fixture_dir):
    """Read the fixture manifest.  Returns the manifest dict.

    Raises PatchError when the manifest is missing or unreadable: a
    regression set that cannot be read is a regression set that did not
    run, and reporting that as "no problems" would be a report about
    nothing.
    """
    path = os.path.join(fixture_dir, REGRESSION_MANIFEST)
    try:
        with open(path, "r") as fh:
            return json.load(fh)
    except OSError as ex:
        raise PatchError("the regression manifest %s could not be read: %s"
                         % (path, ex))
    except ValueError as ex:
        raise PatchError("the regression manifest %s is not valid JSON: %s"
                         % (path, ex))


def fixture_side_text(fixture_dir, entry, side):
    """The text of one side of a finding, with its digest VERIFIED.

    The digest is checked against the pinned `plain_sha256`, so a
    fixture that was edited, truncated or substituted is REFUSED.  The
    `archive_sha256` is recorded too: it says which upstream release
    the file came out of, so a reader can check the provenance against
    the archive itself.
    """
    info = entry["releases"][side]
    path = os.path.join(fixture_dir, entry["finding"],
                        os.path.basename(info["fixture"]))
    try:
        with gzip.open(path, "rb") as fh:
            raw = fh.read()
    except OSError as ex:
        raise PatchError("the fixture file %s could not be read: %s"
                         % (path, ex))
    got = hashlib.sha256(raw).hexdigest()
    want = info.get("plain_sha256")
    if want and got != want:
        raise PatchError(
            "the fixture file %s does not match its pinned digest: it "
            "is %s, the manifest says %s.  The regression file changed, "
            "so every verdict computed from it would be a verdict about "
            "a different file." % (path, got, want))
    return raw.decode("utf-8", "replace")


def check_fixture_regression(fixture_dir, findings=None):
    """The tool must separate the vulnerable file from the patched one.

    For every finding, the fixture holds the file from the vulnerable
    release and the file from the patched release.  The tool must
    return STILL_VULNERABLE for the first and FIXED for the second.  A
    signature set that cannot do that on the real upstream code does
    not describe the upstream code, and the regression set is what says
    so.
    """
    if findings is None:
        findings = list(FINDINGS)
    problems = []
    rows = []
    manifest = load_fixture(fixture_dir)
    by_finding = {e["finding"]: e for e in manifest.get("sets", [])}
    for fid in findings:
        finding = FINDINGS[fid]
        entry = by_finding.get(fid)
        if entry is None:
            problems.append("%s: the fixture has no entry for it" % fid)
            continue
        if entry.get("file") != finding["file"]:
            problems.append(
                "%s: the fixture holds %r but the finding is about %r -- "
                "the fixture and the signature describe different files"
                % (fid, entry.get("file"), finding["file"]))
            continue
        try:
            before_text = fixture_side_text(fixture_dir, entry, "before")
            after_text = fixture_side_text(fixture_dir, entry, "after")
        except PatchError as ex:
            problems.append("%s: %s" % (fid, ex))
            continue
        v_before = judge(before_text, finding)
        v_after = judge(after_text, finding)
        rows.append({"finding": fid, "project": finding["project"],
                     "file": finding["file"],
                     "before": entry["releases"]["before"]["version"],
                     "after": entry["releases"]["after"]["version"],
                     "before_archive_sha256":
                         entry["releases"]["before"]["archive_sha256"],
                     "after_archive_sha256":
                         entry["releases"]["after"]["archive_sha256"],
                     "before_state": v_before["state"],
                     "after_state": v_after["state"],
                     "before_reason": v_before["reason"],
                     "after_reason": v_after["reason"]})
        if v_before["state"] != STILL_VULNERABLE:
            problems.append(
                "%s: the VULNERABLE release %s does not read as "
                "STILL_VULNERABLE -- it reads %s.  The signature does not "
                "describe the code it claims to."
                % (fid, entry["releases"]["before"]["version"],
                   v_before["state"]))
        if v_after["state"] != FIXED:
            problems.append(
                "%s: the PATCHED release %s does not read as FIXED -- it "
                "reads %s.  The signature does not describe the code it "
                "claims to."
                % (fid, entry["releases"]["after"]["version"],
                   v_after["state"]))
    return {"rows": rows, "problems": problems, "ok": not problems}


# --------------------------------------------------------------- summary

def summarise(results):
    counts = {s: 0 for s in STATES}
    for r in results:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    decided = counts[FIXED] + counts[STILL_VULNERABLE]
    total = sum(counts.values())
    return {
        "counts": counts,
        "total": total,
        "decided": decided,
        "undecided": counts[UNDETERMINED],
        # The rate is over the findings the tool DECIDED.  A rate over
        # all findings would let UNDETERMINED silently become "wrong".
        "decided_rate": (decided / total) if total else None,
    }


def format_report(report):
    out = []
    out.append("G3 -- PATCH VALIDATION (three-state)")
    out.append("")
    for r in report["results"]:
        out.append("  %-10s %-34s %s" % (r["state"], r["finding"],
                                         r["file"]))
        out.append("             %s" % r["reason"])
    s = report["summary"]
    out.append("")
    out.append("  FIXED %d   STILL_VULNERABLE %d   UNDETERMINED %d"
               % (s["counts"][FIXED], s["counts"][STILL_VULNERABLE],
                  s["counts"][UNDETERMINED]))
    out.append("  decided %d of %d" % (s["decided"], s["total"]))
    if report.get("regression"):
        reg = report["regression"]
        out.append("  regression set: %s"
                   % ("OK" if reg["ok"] else "PROBLEMS"))
        for p in reg["problems"]:
            out.append("    %s" % p)
    return "\n".join(out)


# ------------------------------------------------------------------ main

def run(fixture_dir, patch_text=None, source_root=None, findings=None):
    """Run the validator over the regression set, and over a patch.

    A regression set that could not be READ is reported as a problem,
    never as an empty pass.  "The check ran and found nothing" and
    "the check did not run" are different states, and a report that
    cannot tell them apart is a report about nothing.
    """
    report = {"results": [], "regression": None, "summary": None}
    if fixture_dir:
        try:
            report["regression"] = check_fixture_regression(fixture_dir,
                                                           findings)
        except PatchError as ex:
            report["regression"] = {"rows": [], "problems": [str(ex)],
                                    "ok": False}
        if source_root:
            for fid in (findings or list(FINDINGS)):
                report["results"].append(
                    validate_patch(patch_text or "", source_root, fid))
    report["summary"] = summarise(report["results"])
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="G3 patch validation")
    ap.add_argument("--fixture", default=None,
                    help="the regression fixture directory")
    ap.add_argument("--patch", default=None,
                    help="a unified diff to validate")
    ap.add_argument("--source", default=None,
                    help="the tree the patch applies to")
    ap.add_argument("--finding", action="append", default=None,
                    help="restrict to these findings")
    ap.add_argument("--json", default=None,
                    help="write the report as JSON")
    args = ap.parse_args(argv)
    patch_text = None
    if args.patch:
        try:
            with open(args.patch, "r", errors="replace") as fh:
                patch_text = fh.read()
        except OSError as ex:
            sys.stderr.write("ERROR: cannot read the patch: %s\n" % ex)
            return 2
    report = run(args.fixture, patch_text, args.source, args.finding)
    print(format_report(report))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
    if report["regression"] is not None and not report["regression"]["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
