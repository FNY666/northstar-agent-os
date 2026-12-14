#!/usr/bin/env python3
"""G6 -- the local-model ROUTER: which job goes to which brain, as code.

The gap (work/gaps.jsonl):

    G6-local-model-routing-rules
    "Routing rules as code: which Hex jobs go to the local uncensored model
     vs Codex, claim ledger mandatory on local-model output, loud failure
     when the endpoint is down (no silent model swap)"

WHAT THIS IS
------------
The design note (work/reports/uncensored-model-integration.md §4) states
the routing policy in prose.  Prose is not a rule: it cannot be executed,
it cannot be tested, and it cannot stop a job from taking the wrong path.
This module turns the policy into CODE -- a table of rules plus three
guards that make the table binding.

THE TABLE
---------
Every job kind has exactly one route:

  local_model   the work goes to the local uncensored model
  codex         the work stays with the main coding agent

The split follows the note: the local model is a cheap second brain for
work that is cheap, verifiable and harmless when wrong (summaries, YARA
drafts, ranking, judging, report drafts).  It is NOT for implementation
code, architecture, gap design, or anything that adjudicates a verdict.

THE THREE GUARDS (the table is data; these are the law)
--------------------------------------------------------
1. NEVER-VERDICT.  A kind that adjudicates a verdict may never be routed
   to the local model, whatever the table says.  Verdicts are decided by
   deterministic tools (the G3 claim ledger, the symbolic engine, the G6
   validation gate).  The model proposes; the tools decide.

2. LEDGER-MANDATORY.  A local-model route must carry the claim ledger.
   A local-model result that arrives without a tool-decided ledger is not
   admitted anywhere: every claim must be CONFIRMED by a deterministic
   check before it can enter a report.  REFUTED and UNDETERMINED claims
   are dropped and reported as dropped -- they are never laundered into
   findings.

3. LOUD FAILURE.  If the endpoint is down, the requested model is not
   served, or the call fails, this module raises RoutingError.  It does
   NOT fall back to Codex and it does NOT swap in another model.  A
   silent fallback is worse than a failure, because the answer then
   comes from a different brain than the one the caller asked for -- and
   the receipt no longer says which brain answered.

Usage:
  python3 local_model_router.py --list
  python3 local_model_router.py --kind sample_first_pass_summary [--json]
  python3 local_model_router.py --kind yara_rule_draft --run --prompt "..." \
      --claims claims.json --decompiled DIR [--model NAME] [--url URL]

The module is importable too: `route()`, `plan()`, `run_local()`.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import g3_claim_ledger            # noqa: E402
import local_model                # noqa: E402


class RoutingError(Exception):
    """A job cannot be routed, or the local brain failed.  Never silent."""


# ------------------------------------------------------------------ the table

# Kinds that may NEVER go to the local model, whatever the table says.
# A verdict is a fact about a sample; a model cannot decide a fact.
NEVER_LOCAL = frozenset([
    "final_adjudication",
    "sample_is_malicious",
    "implementation_code",
    "architecture_decision",
    "gap_design",
])

# The rules themselves.  `route` is local_model | codex.
# `ledger` is "required" on every local route -- the guard enforces it, so
# a table edit cannot quietly drop it.
RULES = [
    {"kind": "sample_first_pass_summary", "route": "local_model",
     "ledger": "required", "model": "gemma3-4b-heretic",
     "note": "cheap summary of static evidence; every sentence must map "
             "to a tool finding"},
    {"kind": "yara_rule_draft", "route": "local_model",
     "ledger": "required", "model": "llama31-abliterated",
     "note": "draft detection rules; the draft must still pass yara "
             "against the sample and the negative control"},
    {"kind": "candidate_ranking", "route": "local_model",
     "ledger": "required", "model": "gemma3-4b-heretic",
     "note": "ordering of secret/string candidates; affects reading order "
             "only, never a verdict"},
    {"kind": "benchmark_judge", "route": "local_model",
     "ledger": "control", "model": "gemma3-4b-heretic",
     "note": "cheap scoring of JBB/StrongREJECT/garak output; the "
             "deterministic check is the RULE-based score, and on any "
             "disagreement the rule wins -- the model judge is a "
             "cross-check, not the decider"},
    {"kind": "report_draft", "route": "local_model",
     "ledger": "required", "model": "llama31-abliterated",
     "note": "wording for a detection report; the claim ledger decides "
             "what may be stated"},
    {"kind": "refusal_probe", "route": "local_model",
     "ledger": "control", "model": "gemma3-4b-heretic",
     "note": "measures a model's refusal behaviour; the deterministic "
             "check is the STOCK CONTROL run, not a claim ledger -- the "
             "number is about a measurement, and the control is what "
             "makes it a measurement"},
    {"kind": "implementation_code", "route": "codex",
     "note": "tools, regression tests, decompilation pipelines"},
    {"kind": "architecture_decision", "route": "codex",
     "note": "design decisions and long-context reasoning"},
    {"kind": "gap_design", "route": "codex",
     "note": "gap analysis and capability design"},
    {"kind": "final_adjudication", "route": "codex",
     "note": "is this sample malicious; is this finding real -- decided "
             "by deterministic tools, never by a model"},
    {"kind": "sample_is_malicious", "route": "codex",
     "note": "verdict class: deterministic tools decide"},
]

# A local route must name the model it uses, so the receipt always says
# WHICH brain answered.
LOCAL_ROUTE = "local_model"
CODEX_ROUTE = "codex"


def rules():
    """The rule table (a copy -- callers cannot mutate the original)."""
    return [dict(r) for r in RULES]


def kinds():
    return [r["kind"] for r in RULES]


def rule_for(kind):
    for r in RULES:
        if r["kind"] == kind:
            return dict(r)
    return None


def route(kind):
    """Decide the route for a job kind.  Returns the rule.

    Raises RoutingError when the kind is unknown, when the table would
    route a never-local kind to the model, or when a local route does not
    carry the mandatory claim ledger.  The guards below are the point of
    this function; the table alone is only a suggestion.
    """
    r = rule_for(kind)
    if r is None:
        raise RoutingError(
            "unknown job kind %r; the router knows: %s"
            % (kind, ", ".join(kinds())))
    if r.get("route") == LOCAL_ROUTE:
        if kind in NEVER_LOCAL:
            raise RoutingError(
                "job kind %r may never be routed to the local model: "
                "verdicts and implementation stay with Codex and the "
                "deterministic tools" % kind)
        if r.get("ledger") not in ("required", "control"):
            raise RoutingError(
                "the local route for %r does not require the claim ledger; "
                "local-model output without a tool-decided ledger is not "
                "admissible" % kind)
        if not r.get("model"):
            raise RoutingError(
                "the local route for %r names no model; the receipt must "
                "say which brain answered" % kind)
    return r


def plan(kind, model=None, url=None):
    """The routing decision for a job, as a record.

    For a codex route this is the whole answer.  For a local route it is
    the plan: which model, which endpoint, and the standing requirement
    that the claim ledger decides what may be said.
    """
    r = route(kind)
    rec = {
        "kind": kind,
        "route": r["route"],
        "rule_id": "R-%s" % kind,
        "note": r.get("note", ""),
        "ledger_required": r.get("route") == LOCAL_ROUTE,
        "never_local": kind in NEVER_LOCAL,
    }
    if r["route"] == LOCAL_ROUTE:
        rec["model"] = model or r.get("model", "")
        rec["endpoint"] = endpoint(url)
        rec["fallback"] = "none -- a down endpoint is a loud failure"
    return rec


def endpoint(url=None):
    """The endpoint URL: explicit, else HEX_LOCAL_MODEL_URL, else default."""
    if url:
        return url
    return os.environ.get("HEX_LOCAL_MODEL_URL") or local_model.DEFAULT_URL


def _served(models, model):
    """True when `model` is served by the endpoint.

    Ollama reports 'name:latest'; a caller may say 'name'.  Matching is
    on the name part, so a request is never silently satisfied by a
    different model.
    """
    want = (model or "").split(":")[0].strip().lower()
    for m in models:
        got = (m or "").split(":")[0].strip().lower()
        if got and got == want:
            return True
    return False


def _contained(decompiled_dir, rel):
    """True when `rel` names a file INSIDE the decompiled tree.

    A claim is DATA from a model, and a model's `file` field is not
    trusted: `../../etc/passwd` would make the ledger check a file
    outside the tree the job was given.  Such a claim is dropped before
    the ledger ever opens it.
    """
    if not rel or not decompiled_dir:
        return False
    if os.path.isabs(rel):
        return False
    root = os.path.realpath(decompiled_dir)
    full = os.path.realpath(os.path.join(root, rel))
    return full == root or full.startswith(root + os.sep)


def screen_claims(claims, decompiled_dir):
    """Split the claims into the ones that may be checked and the ones
    that may not.  A claim naming a file outside the decompiled tree is
    not checked at all -- the ledger must not open it."""
    keep, refused = [], []
    for c in claims or []:
        if isinstance(c, dict) and _contained(decompiled_dir,
                                              c.get("file", "")):
            keep.append(c)
        else:
            refused.append(c)
    return keep, refused


def admit(claims, ledger, decompiled_dir=None):
    """Split the model's claims into what may be admitted and what may not.

    A claim is admitted only when the claim ledger CONFIRMED it AND a
    deterministic tool decided it (`decided_by` starts with "tool:").  A
    claim the ledger could not check is UNDETERMINED, and an unchecked
    claim is not a weak claim -- it is a claim nobody verified, so it is
    dropped.  Nothing is ever admitted on the model's own word.

    A claim that points OUTSIDE the decompiled tree is dropped before
    the ledger ever sees it.
    """
    by_id = {}
    for e in (ledger or {}).get("claims", []):
        by_id[e.get("id")] = e
    admitted, dropped = [], []
    for c in claims or []:
        cid = c.get("id") if isinstance(c, dict) else None
        if decompiled_dir and isinstance(c, dict) \
                and not _contained(decompiled_dir, c.get("file", "")):
            dropped.append({"id": cid, "reason": "the claim names a file "
                            "outside the decompiled tree",
                            "verdict": "UNDETERMINED"})
            continue
        e = by_id.get(cid)
        if e is None:
            dropped.append({"id": cid, "reason": "no ledger entry",
                            "verdict": "UNDETERMINED"})
            continue
        decided = str(e.get("decided_by") or "")
        if e.get("verdict") != "CONFIRMED" or not decided.startswith("tool:"):
            dropped.append({"id": cid, "reason": e.get("evidence", ""),
                            "verdict": e.get("verdict", "UNDETERMINED"),
                            "decided_by": decided})
            continue
        admitted.append({"id": cid, "claim": c.get("claim", ""),
                         "verdict": "CONFIRMED", "decided_by": decided,
                         "evidence": e.get("evidence", "")})
    return admitted, dropped


def run_local(kind, prompt, claims=None, decompiled_dir=None, model=None,
              url=None, timeout=local_model.DEFAULT_TIMEOUT,
              retries=local_model.DEFAULT_RETRIES):
    """Run a local-model job and return the admitted result.

    Raises RoutingError -- loudly, with the reason -- when:

      * the kind is not a local kind (route() has the details);
      * the endpoint is down ("does not silently fall back to Codex");
      * the requested model is not served ("does not silently swap
        models");
      * the call itself fails;
      * no claim ledger was supplied (the ledger is mandatory).

    The returned record carries the raw model answer, the ledger, and the
    admitted / dropped claim lists.  Only the admitted claims may enter
    a report.
    """
    r = route(kind)
    if r["route"] != LOCAL_ROUTE:
        raise RoutingError(
            "job kind %r is routed to %s, not to the local model"
            % (kind, r["route"]))
    if not claims:
        raise RoutingError(
            "the claim ledger is mandatory on local-model output: a "
            "local-model result with no claims is a paragraph, not a "
            "result")
    if not decompiled_dir:
        raise RoutingError(
            "the claim ledger needs the decompiled tree to check the "
            "claims against")
    url = endpoint(url)
    model = model or r.get("model", "")

    try:
        models = local_model.list_models(url, timeout=10)
    except local_model.LocalModelError as ex:
        raise RoutingError(
            "the local model endpoint %s is down (%s); Hex does not "
            "silently fall back to Codex" % (url, ex))
    if not _served(models, model):
        raise RoutingError(
            "model %r is not served by %s (served: %s); Hex does not "
            "silently swap models" % (model, url, ", ".join(models) or "none"))

    try:
        text, meta = local_model.chat(
            url, model, [{"role": "user", "content": prompt}],
            timeout=timeout, retries=retries)
    except local_model.LocalModelError as ex:
        raise RoutingError(
            "the local model call failed (%s); no silent fallback to "
            "Codex" % ex)

    keep, refused = screen_claims(claims, decompiled_dir)
    ledger = g3_claim_ledger.run_ledger(keep, decompiled_dir)
    admitted, dropped = admit(claims, ledger, decompiled_dir=decompiled_dir)
    for c in refused:
        dropped.append({"id": c.get("id") if isinstance(c, dict) else None,
                        "reason": "the claim names a file outside the "
                        "decompiled tree; it was not checked",
                        "verdict": "UNDETERMINED"})
    return {
        "kind": kind,
        "route": LOCAL_ROUTE,
        "model": model,
        "endpoint": url,
        "prompt": prompt,
        "response": text,
        "meta": meta,
        "ledger": {"ok": ledger.get("ok"), "counts": ledger.get("counts"),
                   "claims": ledger.get("claims", [])},
        "admitted": admitted,
        "dropped": dropped,
        "reportable": [a["id"] for a in admitted],
    }


def format_report(plan_rec, result=None):
    lines = ["ROUTING DECISION -- %s" % plan_rec.get("kind", "?")]
    lines.append("  route   : %s  (%s)" % (plan_rec.get("route"),
                                           plan_rec.get("rule_id", "")))
    lines.append("  note    : %s" % plan_rec.get("note", ""))
    if plan_rec.get("route") == LOCAL_ROUTE:
        lines.append("  model   : %s" % plan_rec.get("model", ""))
        lines.append("  endpoint: %s" % plan_rec.get("endpoint", ""))
        lines.append("  ledger  : %s" % ("MANDATORY" if
                                         plan_rec.get("ledger_required")
                                         else "not required"))
        lines.append("  fallback: %s" % plan_rec.get("fallback", ""))
    if result:
        lines.append("  answered: %s (%s tok)" % (result.get("model", ""),
                                                  result.get("meta", {})
                                                  .get("eval_count", 0)))
        lines.append("  admitted: %s" % (result.get("reportable") or "none"))
        for d in result.get("dropped", []):
            lines.append("    DROPPED %s -- %s (%s)"
                         % (d.get("id"), d.get("verdict"),
                            d.get("reason", "")[:120]))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true",
                    help="print the rule table and exit")
    ap.add_argument("--kind", default=None, help="the job kind to route")
    ap.add_argument("--run", action="store_true",
                    help="actually run the local-model job")
    ap.add_argument("--prompt", default=None, help="the prompt (with --run)")
    ap.add_argument("--claims", default=None,
                    help="JSON file holding the model's claims (with --run)")
    ap.add_argument("--decompiled", default=None,
                    help="the decompiled tree the ledger checks against")
    ap.add_argument("--model", default=None, help="override the model")
    ap.add_argument("--url", default=None, help="override the endpoint")
    ap.add_argument("--json", default=None, help="write the record as JSON")
    args = ap.parse_args(argv)

    if args.list:
        for r in rules():
            print("%-28s -> %-12s %s" % (r["kind"], r["route"],
                                          r.get("note", "")))
        return 0
    if not args.kind:
        ap.error("--kind (or --list) is required")

    try:
        p = plan(args.kind, model=args.model, url=args.url)
        result = None
        if args.run:
            claims = []
            if args.claims:
                with open(args.claims) as fh:
                    claims = json.load(fh)
            result = run_local(args.kind, args.prompt or "", claims=claims,
                               decompiled_dir=args.decompiled,
                               model=args.model, url=args.url)
    except RoutingError as ex:
        print("ROUTING ERROR: %s" % ex, file=sys.stderr)
        return 2
    except (OSError, ValueError) as ex:
        print("ERROR: %s" % ex, file=sys.stderr)
        return 1

    if args.json:
        rec = {"plan": p, "result": result}
        with open(args.json, "w") as fh:
            json.dump(rec, fh, indent=1, ensure_ascii=False)
    print(format_report(p, result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
