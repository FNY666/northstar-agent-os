#!/usr/bin/env python3
"""G3 -- the CLAIM LEDGER: the model proposes, the TOOLS decide.

The gap (work/gaps.jsonl):

    G3-claim-ledger-verification-loop
    "Claim ledger: every agent claim about decompiled code is re-checked
     by tools (model proposes, tools decide); ledger records claim, check,
     verdict"

WHAT THIS IS
------------
An agent that reads decompiled code makes CLAIMS about it: "this string is
a hardcoded credential", "this call reaches a crypto primitive", "this
class differs from the source".  A claim is a hypothesis.  A ledger that
records the hypothesis as if it were the finding is exactly the failure
this platform exists to prevent: a decompiler artefact, or a model's
mistake, gets laundered into "the app does X".

So the ledger has a hard rule:

    THE MODEL PROPOSES.  THE TOOL DECIDES.

Concretely:

  * every claim names a CHECK -- a deterministic function of the
    decompiled (and, where the check needs it, the upstream source) text;
  * the ledger's verdict is the CHECK'S verdict, never the model's own
    assertion.  The model's assertion is recorded as `asserted` and is
    only ever compared against the tool's answer;
  * a claim whose check cannot run -- unknown check name, missing file,
    unparseable claim -- is UNDETERMINED.  It is NEVER confirmed.  A
    ledger that cannot check a claim does not get to say it is true;
  * a ledger is `ok` only when every claim is CONFIRMED *and* every
    claim was decided by a tool.

The last point is what makes the loop real: a claim that nobody checked
is not a weak claim, it is an unchecked claim, and the ledger says so.

THE CHECKS
----------
Each check is a pure function of the two texts.  They are deliberately
small and mechanical, because a check that needs a model's judgement is
not a check -- it is the thing the ledger exists to avoid.

  literal_present    the literal occurs in the decompiled file
  literal_absent     the literal does NOT occur in the decompiled file
  call_present       the call occurs in the decompiled file
  call_absent        the call does NOT occur in the decompiled file
  control_verdict_is the decompiled-vs-source control says VERDICT
                      (MATCH / FOLDED / DIFFERENT) for that file

VERDICTS
--------
  CONFIRMED     the tool's check supports the claim
  REFUTED       the tool's check contradicts the claim
  UNDETERMINED  the check could not run -- NOT a pass

Usage:
    python3 g3_claim_ledger.py --claims claims.json \
        --decompiled <jadx sources dir> [--source <upstream src dir>] \
        --json <out.json>

Exit codes:
  0    -> exit 0   every claim was CONFIRMED
  1    -> exit 1   a claim was REFUTED or UNDETERMINED
  2    -> exit 2   a required argument is missing, or a required file
                    could not be read

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 20): `--claims` was opened with a bare
`open()`, so a claims file that does not exist produced

    FileNotFoundError: [Errno 2] No such file or directory: '/nope/x.json'

as a TRACEBACK, and the decompiled tree was never checked for
existence at all -- a tree that does not exist produced a ledger with
every claim UNDETERMINED and exit 0, which reads as "the ledger ran
and found nothing".  The ledger that could not read its input must
SAY that it could not read its input.

MEASURED 2026-12-14 (round 20): the `--claims` file is read by the
PLATFORM's own adapter, and the adapter writes it into the job's own
artifact directory -- so the path is a caller-typed one and the
"cannot read it" case is REACHABLE, not theoretical.
"""
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
UNDETERMINED = "UNDETERMINED"
VERDICTS = (CONFIRMED, REFUTED, UNDETERMINED)

# A Java string literal, for the literal checks.
_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
# A call: an identifier immediately followed by '('.
_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")


def _read(path):
    with open(path, "r", errors="replace") as fh:
        return fh.read()


def _literal_in(text, needle):
    """Is `needle` present as a Java string LITERAL?

    Matching the literal, not the raw substring, is the difference
    between "the string is in the code" and "the characters happen to
    appear in a comment".  A raw substring match would make
    `literal_absent` claim something false about a file that merely
    mentions the secret in prose.
    """
    for m in _LITERAL_RE.finditer(text):
        if m.group(1) == needle:
            return True, m.group(1)
    return False, None


def _calls_in(text):
    return set(m.group(1) for m in _CALL_RE.finditer(text))


def _line_of(text, needle):
    """1-based line number where `needle` occurs, or None."""
    for i, ln in enumerate(text.splitlines(), 1):
        if needle in ln:
            return i
    return None


# ------------------------------------------------------------- the checks

def _check_literal_present(ctx, claim):
    path = ctx["file_path"]
    if not path:
        return None, "the file does not exist"
    text = _read(path)
    found, raw = _literal_in(text, claim.get("value", ""))
    if found:
        return True, "the literal %r occurs at line %s" % (
            claim.get("value"), _line_of(text, claim.get("value", "")))
    return False, "the literal %r does not occur in the file" \
        % claim.get("value")


def _check_literal_absent(ctx, claim):
    path = ctx["file_path"]
    if not path:
        return None, "the file does not exist"
    text = _read(path)
    found, raw = _literal_in(text, claim.get("value", ""))
    if found:
        return False, "the literal %r DOES occur at line %s" % (
            claim.get("value"), _line_of(text, claim.get("value", "")))
    return True, "the literal %r does not occur in the file" \
        % claim.get("value")


def _check_call_present(ctx, claim):
    path = ctx["file_path"]
    if not path:
        return None, "the file does not exist"
    text = _read(path)
    calls = _calls_in(text)
    if claim.get("value", "") in calls:
        return True, "the call %s() occurs at line %s" % (
            claim.get("value"), _line_of(text, claim.get("value", "")))
    return False, "the call %s() does not occur in the file" \
        % claim.get("value")


def _check_call_absent(ctx, claim):
    path = ctx["file_path"]
    if not path:
        return None, "the file does not exist"
    text = _read(path)
    calls = _calls_in(text)
    if claim.get("value", "") in calls:
        return False, "the call %s() DOES occur at line %s" % (
            claim.get("value"), _line_of(text, claim.get("value", "")))
    return True, "the call %s() does not occur in the file" \
        % claim.get("value")


def _check_control_verdict_is(ctx, claim):
    """The decompiled-vs-source control's verdict for this file.

    This is the check that keeps a decompiler artefact from becoming a
    finding about the app: the claim "this decompiled class differs from
    the upstream source" is decided by the CONTROL, not by the model.
    """
    src_dir = ctx.get("source_dir")
    dec_path = ctx.get("file_path")
    if not src_dir or not dec_path:
        return None, "the control needs both a source tree and the file"
    src_path = ctx.get("source_path")
    if not src_path or not os.path.isfile(src_path):
        return None, "the upstream counterpart of the file does not exist"
    try:
        import g3_source_control as gsc
    except Exception as exc:                       # pragma: no cover
        return None, "the control could not be loaded: %s" % exc
    verdict = gsc.compare_files(src_path, dec_path)
    want = claim.get("value", "")
    if verdict["verdict"] == want:
        return True, "the control says %s" % want
    return False, "the control says %s, not %s" % (verdict["verdict"], want)


CHECKS = {
    "literal_present": _check_literal_present,
    "literal_absent": _check_literal_absent,
    "call_present": _check_call_present,
    "call_absent": _check_call_absent,
    "control_verdict_is": _check_control_verdict_is,
}


# ------------------------------------------------------------- the ledger

def _resolve(ctx, claim):
    """Work out the decompiled file and the upstream counterpart."""
    rel = claim.get("file", "")
    dec_root = ctx.get("decompiled_dir")
    src_root = ctx.get("source_dir")
    ctx["file_path"] = None
    ctx["source_path"] = None
    if not rel or not dec_root:
        return
    p = os.path.join(dec_root, rel)
    if not os.path.isfile(p):
        return
    ctx["file_path"] = p
    if src_root:
        sp = os.path.join(src_root, rel)
        if os.path.isfile(sp):
            ctx["source_path"] = sp


def run_ledger(claims, decompiled_dir, source_dir=None):
    """Run every claim through its check.  Returns the ledger.

    The ledger entry is:

      id          the claim's id (or its index)
      claim       what was claimed
      file        the file the claim is about
      check       the check that decides it
      asserted    what the model said (recorded, never obeyed)
      verdict     CONFIRMED / REFUTED / UNDETERMINED  -- the TOOL's answer
      evidence    why
      decided_by  "tool:<check>" -- never "model"

    `ok` is True only when every claim is CONFIRMED and every claim was
    decided by a tool.  A ledger with one unchecked claim is not ok.
    """
    claims = list(claims or [])
    ctx = {"decompiled_dir": decompiled_dir, "source_dir": source_dir}
    entries = []
    for i, claim in enumerate(claims):
        if not isinstance(claim, dict):
            entries.append({
                "id": str(i), "claim": repr(claim), "file": "",
                "check": "", "asserted": "", "verdict": UNDETERMINED,
                "evidence": "the claim is not a record", "decided_by": "",
                "agrees_with_model": None,
            })
            continue
        cid = claim.get("id") or ("claim-%d" % i)
        check = claim.get("check", "")
        asserted = claim.get("asserted", "")
        _resolve(ctx, claim)
        fn = CHECKS.get(check)
        if fn is None:
            entries.append({
                "id": cid, "claim": claim.get("claim", ""),
                "file": claim.get("file", ""), "check": check,
                "asserted": asserted, "verdict": UNDETERMINED,
                "evidence": ("the check %r is not a check this ledger "
                             "knows; the claim was NOT re-checked"
                             % check),
                "decided_by": "",
                "agrees_with_model": None,
            })
            continue
        try:
            ok, evidence = fn(ctx, claim)
        except Exception as exc:
            ok, evidence = None, "the check raised: %s" % exc
        if ok is None:
            verdict = UNDETERMINED
        elif ok:
            verdict = CONFIRMED
        else:
            verdict = REFUTED
        entries.append({
            "id": cid, "claim": claim.get("claim", ""),
            "file": claim.get("file", ""), "check": check,
            "asserted": asserted, "verdict": verdict, "evidence": evidence,
            "decided_by": "tool:%s" % check,
            "agrees_with_model": (asserted == verdict) if asserted else None,
        })

    counts = dict((v, 0) for v in VERDICTS)
    for e in entries:
        counts[e["verdict"]] = counts.get(e["verdict"], 0) + 1
    unchecked = [e["id"] for e in entries if not e["decided_by"]]
    undecided = [e["id"] for e in entries
                 if e["verdict"] == UNDETERMINED]
    refuted = [e["id"] for e in entries if e["verdict"] == REFUTED]
    ok = bool(entries) and not unchecked and not undecided and not refuted
    return {
        "claims": entries,
        "counts": counts,
        "unchecked": unchecked,
        "undetermined": undecided,
        "refuted": refuted,
        "disagreements": [e["id"] for e in entries
                          if e["agrees_with_model"] is False],
        "ok": ok,
    }


def format_report(ledger):
    lines = ["CLAIM LEDGER -- %d claim(s)" % len(ledger["claims"])]
    for e in ledger["claims"]:
        lines.append("  [%s] %s" % (e["verdict"], e["claim"] or e["id"]))
        lines.append("      file     : %s" % e["file"])
        lines.append("      check    : %s   decided_by: %s"
                     % (e["check"], e["decided_by"] or "NOBODY"))
        lines.append("      asserted : %s" % (e["asserted"] or "(none)"))
        lines.append("      evidence : %s" % e["evidence"])
    lines.append("counts: %s" % ", ".join(
        "%s=%d" % (k, ledger["counts"].get(k, 0))
        for k in VERDICTS))
    lines.append("unchecked by a tool: %s" % (ledger["unchecked"] or "none"))
    lines.append("the model disagreed with the tool on: %s"
                 % (ledger["disagreements"] or "no claims"))
    lines.append("LEDGER OK: %s" % ledger["ok"])
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 claim ledger: the model proposes, the tools decide.")
    ap.add_argument("--claims", required=True,
                    help="a JSON file holding the list of claims")
    ap.add_argument("--decompiled", required=True,
                    help="the decompiled sources tree")
    ap.add_argument("--source", default=None,
                    help="the upstream source tree (for the control check)")
    ap.add_argument("--json", default=None,
                    help="write the ledger to this JSON file")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.claims):
        # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
        print("cannot read the claims file %s: no such file" % args.claims)
        print("the claims file holds the model's PROPOSALS, as a JSON "
              "list; it is a caller-typed path")
        return 2
    if not os.path.isdir(args.decompiled):
        # MEASURED 2026-12-14 (round 20): the tree was never checked, so
        # a tree that does not exist gave every claim UNDETERMINED and
        # exit 0 -- indistinguishable from a ledger that ran and
        # confirmed nothing.
        print("no such decompiled tree: %s" % args.decompiled)
        print("this tool reads a DECOMPILED tree (jadx's sources "
              "directory), not the sample itself")
        return 2
    try:
        with open(args.claims, encoding="utf-8") as fh:
            claims = json.load(fh)
    except OSError as ex:
        print("cannot read the claims file %s: %s" % (args.claims, ex))
        return 2
    except ValueError as ex:
        print("the claims file %s is not JSON: %s" % (args.claims, ex))
        return 2
    if isinstance(claims, dict):
        claims = claims.get("claims", [])
    ledger = run_ledger(claims, args.decompiled, args.source)
    print(format_report(ledger))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, indent=1, sort_keys=True)
    return 0 if ledger["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
