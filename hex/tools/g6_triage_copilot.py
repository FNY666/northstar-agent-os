"""G6 triage copilot: the local uncensored model proposes, the
deterministic tools decide, and only the tool-decided part enters a
report.

The gap (work/gaps.jsonl):

    G6-local-model-triage-copilot
    "Triage copilot: sample first-pass summary + YARA draft + candidate
     ranking via the local uncensored model, every claim verified by a
     deterministic tool before it enters a report"

WHAT THIS IS
------------
Three artefacts a triage copilot produces, each with a deterministic
referee:

  summary      the model's prose read of a sample.  Its CLAIMS are not
               prose: they are records the claim ledger can decide
               (tools/g3_claim_ledger.py).  A summary whose claims are
               not tool-confirmed does not enter a report.

  yara_draft   the model's candidate YARA rules.  A draft is only a
               draft: the rules must COMPILE (yara), and each rule must
               be a CONTROLLED match -- the rule must fire on a planted
               positive and must NOT fire on the clean control.  A
               draft that does not compile, or whose rule fires on
               everything, is refused.

  ranking      the model's candidate ordering.  The deterministic
               ranking (tools/g3_rank_functions.py) is the referee: the
               model's ordering is only kept for the candidates the
               deterministic rank ALSO found interesting.  The model
               never promotes a candidate the deterministic ranker
               scored zero, and the model's demotions never reorder
               the deterministic order.

THE RULE UNDER ALL THREE
-------------------------
The model proposes; the tool decides.  Nothing the model said enters a
report because the model said it -- it enters because a deterministic
tool checked it.  This is the §4 rule of
work/reports/uncensored-model-integration.md, and it is enforced by
construction here: `triage()` returns a report whose `admitted` fields
are tool-decided, and whose refused material is named.

No live model is required or used by this module's own logic.  The
model's proposals arrive as DATA (a proposals dict), which is what
makes the referees testable without an endpoint.
"""
import json
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

import g3_claim_ledger as ledger_mod    # noqa: E402
import g3_rank_functions as rank_mod    # noqa: E402

YARA = "/usr/bin/yara"

# The three artefacts.
ARTEFACTS = ("summary", "yara_draft", "ranking")


class TriageError(Exception):
    """The triage copilot refused the output."""


# ---------------------------------------------------------------- the summary

def admit_summary(claims, decompiled_dir, source_dir=None):
    """Admit a model summary's claims, or refuse them.

    `claims` is the list of claim RECORDS the model's summary asserts.
    Each record is decided by tools/g3_claim_ledger.py.  A summary is
    admitted only when every claim is CONFIRMED and every claim was
    decided by a tool.

    Returns (admitted_claims, ledger).  The caller refuses the whole
    summary when `ledger["ok"]` is False.
    """
    led = ledger_mod.run_ledger(claims, decompiled_dir, source_dir)
    admitted = []
    if led["ok"]:
        admitted = list(claims or [])
    return admitted, led


# ---------------------------------------------------------------- the YARA draft

def _yara_compile(rules_text):
    """Does this rule text compile?  Returns (ok, error_text).

    yara is asked to compile the rules against a non-existent file;
    a compile error is what we are after, and rc 0 means it compiled.
    """
    if not YARA or not os.path.exists(YARA):
        return None, "yara is not installed at %s" % YARA
    import tempfile
    fd, path = tempfile.mkstemp(prefix="hex-yara-", suffix=".yar")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(rules_text)
        r = subprocess.run([YARA, path, "/dev/null"], capture_output=True,
                           text=True, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        return r.returncode == 0, out.strip()[:600]
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def admit_yara_draft(draft, positive_samples, clean_control):
    """Admit the model's YARA draft only if it is a CONTROLLED rule.

    Three conditions, all checked against the deterministic scanner:

      1. the rules COMPILE;
      2. every rule FIRES on at least one planted positive -- a rule
         that fires on nothing is not a detection, it is a guess;
      3. NO rule fires on the clean control -- a rule that fires on
         everything detects everything, which is not detection.

    Returns (admitted_rules, verdict_dict).  `admitted_rules` is empty
    when the draft is refused; the verdict dict says why.
    """
    if not isinstance(draft, str) or not draft.strip():
        return [], {"ok": False, "reason": "the draft is empty",
                    "compiled": False, "fired_on_positive": [],
                    "fired_on_clean": []}
    ok, err = _yara_compile(draft)
    if not ok:
        return [], {"ok": False, "reason": "the rules do not compile: %s" % err,
                    "compiled": False, "fired_on_positive": [],
                    "fired_on_clean": []}

    import tempfile
    fd, path = tempfile.mkstemp(prefix="hex-yara-draft-", suffix=".yar")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(draft)
        fired_pos = []
        for sample in positive_samples or []:
            names, rc, out = _scan(path, sample)
            fired_pos.append({"sample": sample, "rules": names})
        fired_clean = []
        if clean_control:
            names, rc, out = _scan(path, clean_control)
            fired_clean = names
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    rule_names = _rule_names(draft)
    hit_pos = set()
    for rec in fired_pos:
        hit_pos.update(rec["rules"])
    # A rule that fires on nothing is not admitted.
    admitted = [r for r in rule_names if r in hit_pos]
    # A rule that fires on the clean control is not admitted, and if
    # ANY admitted rule fires on the control the draft is refused
    # outright: a detector that fires on everything detects nothing.
    clean_hits = [r for r in fired_clean if r in set(admitted)]
    verdict = {
        "ok": bool(admitted) and not clean_hits,
        "compiled": True,
        "rules": rule_names,
        "admitted": admitted,
        "fired_on_positive": fired_pos,
        "fired_on_clean": fired_clean,
        "clean_hits": clean_hits,
    }
    if not admitted:
        verdict["reason"] = ("no rule fired on any planted positive, so no "
                             "rule is a detection")
    elif clean_hits:
        verdict["reason"] = ("the rule(s) %s also fire on the clean control, "
                             "so they detect everything"
                             % ", ".join(clean_hits))
    else:
        verdict["reason"] = "the draft compiles and its rules are controlled"
    return (admitted if verdict["ok"] else []), verdict


def _scan(rules_path, target):
    """Run yara over one file.  Returns (rule_names, rc, output)."""
    if not os.path.exists(target):
        return [], 127, "NOT FOUND: %s" % target
    r = subprocess.run([YARA, rules_path, target], capture_output=True,
                       text=True, timeout=300)
    out = (r.stdout or "") + (r.stderr or "")
    names = []
    for line in out.split("\n"):
        line = line.strip()
        if line:
            names.append(line.split()[0])
    return names, r.returncode, out


def _rule_names(draft):
    """The rule names in a rule file."""
    names = []
    for line in draft.split("\n"):
        s = line.strip()
        if s.startswith("rule ") and "{" not in s:
            names.append(s.split()[1].split(":")[0].strip())
        elif s.startswith("rule "):
            names.append(s.split()[1].split(":")[0].split("{")[0].strip())
    # A rule declared with braces on the same line.
    return [n for n in names if n]


# ---------------------------------------------------------------- the ranking

def admit_ranking(proposed, decompiled_dir):
    """Admit the model's candidate ordering, checked by the deterministic rank.

    The deterministic ranker (tools/g3_rank_functions.py) scores every
    function by deterministic signals.  The model's ordering is kept
    ONLY for candidates the deterministic ranker also found interesting
    (score > 0), and the model's ordering may not REORDER them: the
    admitted order is the deterministic order, filtered to the model's
    candidates.

    So the model can propose which candidates matter; it cannot promote
    a candidate the deterministic ranker scored zero, and it cannot
    reorder what the deterministic ranker decided.

    Returns (admitted_order, verdict_dict).
    """
    rep = rank_mod.rank(decompiled_dir)
    det_order = list(rep.get("order", []))
    det_by_name = {}
    for e in rep.get("entries", []):
        det_by_name[e["class"] + "." + e["method"]] = e

    proposed = [str(x) for x in (proposed or [])]
    # The model's candidates that the deterministic ranker scored zero
    # are refused -- the model cannot promote them.
    refused = []
    candidates = []
    for name in proposed:
        e = det_by_name.get(name)
        if e is None:
            refused.append({"candidate": name,
                            "reason": "the deterministic ranker does not "
                                      "know this candidate"})
        elif e.get("score", 0) <= 0:
            refused.append({"candidate": name,
                            "reason": "the deterministic ranker scored it 0"})
        else:
            candidates.append(name)
    # The admitted order is the DETERMINISTIC order, filtered to the
    # model's candidates: the model cannot reorder.
    admitted = [n for n in det_order if n in set(candidates)]
    verdict = {
        "ok": bool(admitted),
        "deterministic_order": det_order,
        "deterministic_ranked": rep.get("ranked"),
        "admitted": admitted,
        "refused": refused,
        "reason": ("the model's candidates are ranked by the deterministic "
                   "ranker" if admitted else
                   "the deterministic ranker scored none of the model's "
                   "candidates"),
    }
    return admitted, verdict


# ---------------------------------------------------------------- the copilot

def triage(proposals, decompiled_dir, source_dir=None,
           positive_samples=None, clean_control=None):
    """Run the three referees over the model's proposals.

    `proposals` is a dict with the keys:
      summary    {"claims": [...]}   -- the claim records
      yara_draft "rule Foo { ... }"  -- the rule text
      ranking    ["Class.method", ...]

    Returns a report dict with an `admitted` section (what may enter a
    report) and a `refused` section (what may not, and why).  A
    material with no referee is refused by default: nothing enters a
    report because the model said it.
    """
    proposals = proposals or {}
    report = {"admitted": {}, "refused": {}, "artefacts": {}}
    for art in ARTEFACTS:
        if art not in proposals:
            report["refused"][art] = {"reason": "no %s was proposed" % art}
            continue

    # ---- the summary
    summ = proposals.get("summary")
    if summ is not None:
        claims = summ.get("claims") if isinstance(summ, dict) else summ
        admitted, led = admit_summary(claims, decompiled_dir, source_dir)
        report["artefacts"]["summary"] = {
            "ledger": led, "admitted_claims": admitted}
        if led["ok"]:
            report["admitted"]["summary"] = admitted
        else:
            report["refused"]["summary"] = {
                "reason": ("the claim ledger is not ok (unchecked=%s "
                           "undetermined=%s refuted=%s)"
                           % (led.get("unchecked"), led.get("undetermined"),
                              led.get("refuted"))),
                "ledger": led}

    # ---- the YARA draft
    draft = proposals.get("yara_draft")
    if draft is not None:
        admitted, verdict = admit_yara_draft(draft, positive_samples,
                                             clean_control)
        report["artefacts"]["yara_draft"] = verdict
        if verdict.get("ok"):
            report["admitted"]["yara_draft"] = {
                "rules": admitted, "text": draft}
        else:
            report["refused"]["yara_draft"] = verdict

    # ---- the ranking
    proposed = proposals.get("ranking")
    if proposed is not None:
        admitted, verdict = admit_ranking(proposed, decompiled_dir)
        report["artefacts"]["ranking"] = verdict
        if verdict.get("ok"):
            report["admitted"]["ranking"] = admitted
        else:
            report["refused"]["ranking"] = verdict

    report["ok"] = not report["refused"]
    return report


def format_report(report):
    """A readable rendering of the triage report."""
    lines = ["TRIAGE COPILOT REPORT -- %s" % ("OK" if report.get("ok")
                                               else "SOMETHING REFUSED")]
    for art in ARTEFACTS:
        if art in report.get("admitted", {}):
            lines.append("  ADMITTED %s" % art)
        else:
            why = report.get("refused", {}).get(art, {})
            lines.append("  REFUSED  %s: %s" % (art, why.get("reason", "?")))
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--proposals", help="a JSON file of the model's proposals")
    ap.add_argument("--decompiled", help="the decompiled source tree")
    ap.add_argument("--source", help="the upstream source tree (optional)")
    ap.add_argument("--positive", action="append", default=[],
                    help="a planted positive for the YARA draft (repeatable)")
    ap.add_argument("--clean", help="the clean control for the YARA draft")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not args.proposals or not args.decompiled:
        ap.print_help()
        return 2
    with open(args.proposals) as fh:
        proposals = json.load(fh)
    rep = triage(proposals, args.decompiled, args.source,
                 args.positive, args.clean)
    if args.json:
        print(json.dumps(rep, indent=2, sort_keys=True, default=str))
    else:
        print(format_report(rep))
    return 0 if rep.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
