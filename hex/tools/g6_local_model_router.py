"""G6 routing rules as code: which Hex jobs go to the local uncensored
model, which stay with Codex, and what must accompany local output.

The rules are not prose.  They are a table in this file, and the table is
the single source of truth for where a job goes:

  * LOCAL  -- cheap, verifiable, non-fatal-if-wrong work: triage
    summaries, YARA drafts, probe targets, cheap judges, report drafts,
    candidate ranking.
  * CODEX  -- implementation code, architecture decisions, gap design,
    anything needing long-context reasoning.
  * TOOL   -- adjudication.  Whether a sample is malicious, whether a
    vulnerability is real, whether a finding holds: decided by
    deterministic tools, NEVER by a model.  Project Ire's lesson -- the
    LLM is the investigator, not the adjudicator.

Three hard constraints make this a router and not a config file:

  1. CLAIM LEDGER MANDATORY.  Any local-model output that enters a
     report must carry a claim ledger: the model name, the prompt, and
     the deterministic verification result for each claim.  The model
     proposes; the tool decides.  Output without a ledger is REFUSED --
     it is not returned with a warning, it is not accepted with a flag,
     it is refused.

  2. NO SILENT MODEL SWAP.  When the local endpoint is down, this tool
     raises.  It does not fall back to Codex, does not swap to another
     model, does not return a degraded answer.  Swapping without saying
     so means passing off another brain's answer as the named model's
     answer.

  3. ADJUDICATION IS NOT A ROUTABLE JOB.  A job in the adjudication
     class is refused by the router, because routing it to a model is
     exactly the thing this table exists to prevent.

The module is import-safe and has no third-party dependencies.  The
local model client (tools/local_model.py) and the claim ledger
(tools/g3_claim_ledger.py) are siblings under tools/.

    python3 tools/g6_local_model_router.py --route report_draft
    python3 tools/g6_local_model_router.py --table
"""
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

import local_model                      # noqa: E402  (sibling under tools/)
import g3_claim_ledger as ledger_mod     # noqa: E402

LOCAL = "local"
CODEX = "codex"
TOOL = "tool"
TARGETS = (LOCAL, CODEX, TOOL)


class RoutingError(Exception):
    """The router refused the job.

    ``target`` names where the job WAS headed, so a refusal can say
    what it refused without guessing.
    """

    def __init__(self, reason, target="", job=""):
        super(RoutingError, self).__init__(reason)
        self.reason = reason
        self.target = target
        self.job = job


class EndpointDown(RoutingError):
    """The local endpoint could not serve the job.

    This is loud on purpose.  There is no fallback: the caller must see
    that the local model did not answer.
    """

    def __init__(self, reason, job=""):
        RoutingError.__init__(self, reason, target=LOCAL, job=job)
        self.retryable = True


class LedgerMissing(RoutingError):
    """Local output arrived without the claim ledger it must carry."""

    def __init__(self, reason, job=""):
        RoutingError.__init__(self, reason, target=LOCAL, job=job)


# ------------------------------------------------------------- the table

# job name -> (target, why).  The table is CLOSED: a job that is not in
# it is not routable, and routing it raises.  An open table would let
# an unknown job land on a model by default, which is the exact
# failure this router is meant to prevent.
ROUTES = {
    # ---- local uncensored model: cheap, verifiable, wrong is survivable
    "triage_summary": (LOCAL, "cheap summary of a sample's behaviour"),
    "yara_draft": (LOCAL, "candidate rules a deterministic scanner then checks"),
    "probe_target": (LOCAL, "a candidate probe target a human/sandbox confirms"),
    "cheap_judge": (LOCAL, "a cheap opinion; the tool still decides"),
    "report_draft": (LOCAL, "a report draft whose claims go through the ledger"),
    "candidate_rank": (LOCAL, "ordering candidates by a cheap criterion"),

    # ---- Codex: implementation, architecture, long-context reasoning
    "implement_code": (CODEX, "implementation code"),
    "architecture_decision": (CODEX, "architecture decisions"),
    "gap_design": (CODEX, "gap design"),
    "long_context_reasoning": (CODEX, "anything needing long-context reasoning"),

    # ---- adjudication: deterministic tools decide, always
    "sample_is_malicious": (TOOL, "adjudication is decided by tools, not models"),
    "vulnerability_is_real": (TOOL, "adjudication is decided by tools, not models"),
    "finding_holds": (TOOL, "adjudication is decided by tools, not models"),
}


def route(job):
    """Return (target, why) for `job`.  Raises RoutingError if unknown.

    An unknown job is refused rather than defaulted.  Defaulting would
    mean every job not on the list silently becomes a model job.
    """
    entry = ROUTES.get(job)
    if entry is None:
        raise RoutingError(
            "the job %r is not on the routing table; the table is closed, so "
            "an unrouted job is refused rather than guessed" % (job,),
            target="", job=job)
    target, why = entry
    if target not in TARGETS:
        raise RoutingError(
            "the routing table sends %r to the unknown target %r" % (job, target),
            target=target, job=job)
    return target, why


def is_routable(job):
    """Is `job` on the table?"""
    return job in ROUTES


def table():
    """The routing table as a JSON-able structure."""
    return {
        "jobs": [{"job": j, "target": t, "why": w}
                 for j, (t, w) in sorted(ROUTES.items())],
        "targets": list(TARGETS),
        "ledger_mandatory_on": [LOCAL],
        "silent_model_swap_allowed": False,
    }


# ------------------------------------------------------------- the ledger gate

def require_ledger(record, job=""):
    """Refuse a local-model record that does not carry a passed ledger.

    `record` is the local model's output record: it must carry a
    non-empty `claims` list AND a ledger whose `ok` is True.  Anything
    else raises LedgerMissing.

    The ledger's `ok` is the TOOL's verdict -- every claim CONFIRMED and
    every claim decided by a tool.  A model asserting its own truth
    does not make `ok` true; only a tool run does.  This function
    accepts a ledger result that was produced by tools/g3_claim_ledger.py
    (run_ledger), or an equivalent dict with the same shape.
    """
    if not isinstance(record, dict):
        raise LedgerMissing(
            "the local model returned %r instead of a record, so it carries "
            "no claim ledger" % (type(record).__name__,), job=job)
    claims = record.get("claims")
    if not claims:
        raise LedgerMissing(
            "the local model output carries no claims, so there is nothing "
            "for a claim ledger to decide; the output is refused", job=job)
    led = record.get("ledger")
    if not isinstance(led, dict):
        raise LedgerMissing(
            "the local model output carries no claim ledger; local output "
            "must be decided by the tool, not accepted on the model's word",
            job=job)
    if not led.get("ok"):
        raise LedgerMissing(
            "the claim ledger is not ok (unchecked=%s undetermined=%s "
            "refuted=%s); the local output is refused"
            % (led.get("unchecked"), led.get("undetermined"),
               led.get("refuted")), job=job)
    for entry in led.get("claims", []):
        if not str(entry.get("decided_by", "")).startswith("tool:"):
            raise LedgerMissing(
                "the claim %r was decided by %r, not by a tool; the ledger "
                "must be tool-decided" % (entry.get("id"),
                                          entry.get("decided_by") or "nobody"),
                job=job)
    return led


def build_record(job, model, prompt, text, claims, decompiled_dir,
                 source_dir=None):
    """Build a local-model record with a REAL tool-run claim ledger.

    The ledger is produced by tools/g3_claim_ledger.py's run_ledger over
    `claims` against the decompiled tree.  The model's assertion is
    recorded but never obeyed.
    """
    led = ledger_mod.run_ledger(claims, decompiled_dir, source_dir)
    return {
        "job": job,
        "model": model,
        "prompt": prompt,
        "response": text,
        "claims": list(claims or []),
        "ledger": led,
        "ledger_ok": bool(led.get("ok")),
    }


# ------------------------------------------------------------- the loud failure

def run_local_job(job, model, prompt, claims, decompiled_dir, source_dir=None,
                  url=None, timeout=local_model.DEFAULT_TIMEOUT,
                  retries=local_model.DEFAULT_RETRIES, num_predict=200,
                  temperature=0.7):
    """Run a job on the LOCAL model, or raise loudly.

    The endpoint being down raises EndpointDown.  There is NO fallback
    to Codex and no parameter to ask for one: this function has exactly
    two outcomes, a tool-verified record, or an exception.  Swapping
    models without saying so means passing off another brain's answer
    as the named model's answer, so the swap does not exist here -- not
    behind a flag, not at all.

    On success the record carries a tool-run claim ledger, and the
    ledger gate is applied BEFORE the record is returned: a local
    output whose ledger is not ok is refused, not returned.
    """
    endpoint = url or os.environ.get("HEX_LOCAL_MODEL_URL",
                                     local_model.DEFAULT_URL)
    try:
        text, meta = local_model.chat(
            endpoint, model, [{"role": "user", "content": prompt}],
            num_predict=num_predict, temperature=temperature,
            timeout=timeout, retries=retries)
    except local_model.LocalModelError as exc:
        # The ONLY outcome of a dead endpoint.  No fallback, no swap.
        raise EndpointDown(
            "the local endpoint %s could not serve the job %r: %s; the "
            "router does NOT fall back to another model"
            % (endpoint, job, exc), job=job)

    record = build_record(job, model, prompt, text, claims,
                          decompiled_dir, source_dir)
    record["target"] = LOCAL
    record["swapped"] = False
    record["meta"] = meta
    record["url"] = endpoint
    # The ledger gate runs BEFORE the record is returned: output that
    # cannot be tool-decided is refused, not handed on.
    require_ledger(record, job=job)
    return record


def describe(job):
    """A human-readable description of where a job goes."""
    target, why = route(job)
    return "%s -> %s (%s)" % (job, target, why)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--route", metavar="JOB",
                    help="print where a job goes")
    ap.add_argument("--table", action="store_true",
                    help="print the whole routing table as JSON")
    args = ap.parse_args(argv)
    if args.table:
        print(json.dumps(table(), indent=2, sort_keys=True))
        return 0
    if args.route:
        try:
            print(describe(args.route))
        except RoutingError as exc:
            sys.stderr.write("refused: %s\n" % exc)
            return 2
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
