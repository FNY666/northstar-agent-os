#!/usr/bin/env python3
"""G6 -- the CTEM LOOP ENGINE: work runs as a state machine, not one-off scans.

The gap (work/gaps.jsonl):

    G6-ctem-loop-engine
    "CTEM loop engine: work runs as a Scope-Discover-Prioritize-Validate-
     Mobilize state machine, not one-off scans"

WHAT THIS IS FOR
----------------
One-off scans are the failure mode this exists to replace.  A scan is
run, its output is read, and the next thing is chosen by whatever the
person read most recently.  Nothing records that a scan was ALREADY
run, so it is run again; nothing records that its result was ALREADY
judged, so it is judged again; and the work has no state, so a run that
stops halfway leaves no trace of where it stopped.

This engine is a STATE MACHINE over five stages:

    SCOPE -> DISCOVER -> PRIORITIZE -> VALIDATE -> MOBILIZE

and the point is that the transitions are EARNED:

  * each stage may only run when the PREVIOUS stage's output exists and
    passes that stage's own guard -- a discoverer that finds nothing
    does not unlock the prioritizer, and a prioritizer whose list
    cannot be validated does not unlock the validator;
  * every stage records what it did, what it produced, and WHY it was
    allowed to run (the receipt from the stage before);
  * a stage that runs out of order is REFUSED, with the reason -- the
    engine is the only thing that may move the work forward, so an
    out-of-order stage cannot silently contribute.

THE STATE IS THE POINT
----------------------
A run's state is a durable record: the stage reached, the outputs of
every stage so far, and the receipts.  Re-running the engine on the same
scope does NOT re-run the stages: it resumes at the first stage whose
output is missing, which is exactly what a loop does and exactly what
one-off scans do not.

THE FIVE STAGES, AND WHAT EACH ONE GUARDS
-----------------------------------------
  SCOPE       names WHAT is in play and what is out of scope.  Guard:
              the scope must be non-empty and must name at least one
              asset -- an empty scope is not a scope, it is an absence.
  DISCOVER   produces CANDIDATE findings from the scope.  Guard: every
              candidate must carry the evidence it was found from; a
              candidate with no evidence is a guess and is refused.
  PRIORITIZE turns candidates into an ORDERED queue.  Guard: the order
              must be derived from the candidates' own scores -- a
              queue whose order cannot be recomputed from its input is
              a hand-written queue.
  VALIDATE   decides each prioritised candidate in three states
              (VALIDATED / REJECTED / UNDETERMINED).  Guard: a verdict
              must name the check that produced it.
  MOBILIZE   turns validated findings into ACTIONS.  Guard: an action
              may only exist for a VALIDATED finding -- a rejected or
              undetermined finding mobilises nothing.

THE FIVE STATES ARE NOT SYMMETRIC
---------------------------------
VALIDATED and REJECTED are facts.  UNDETERMINED is the absence of a
fact, and it is NOT a soft "validated".  An action may not be raised on
an UNDETERMINED finding: the engine says "we do not know", and a
"we do not know" that raises an action is a guess wearing a badge.

THE LOOP
--------
The loop is: run the stages that are unlocked, and if the MOBILIZE
stage produced actions, feed them back as the next scope.  The engine
records how many iterations it took and whether the work CONVERGED (the
scope stopped changing) -- a loop that never converges is a loop that
has not found its end, and the engine says so rather than stopping
quietly.

Usage:
    python3 g6_ctem_engine.py --scope scope.json --outdir out/ [--json out.json]
    python3 g6_ctem_engine.py --resume state.json --outdir out/

Input: a JSON scope file:
    {"assets": ["http://10.0.0.5/"], "candidates": [...], "max_iterations": 3}

The module is importable too: `CtemEngine`, `StageError`, `run_engine`.
"""
import argparse
import json
import os
import sys


class StageError(Exception):
    """A stage was refused, or a stage's own guard failed."""


class OrderError(StageError):
    """A stage was asked to run before the work reached it."""


# ------------------------------------------------------------------ stages

#: The five stages, in order.  The order IS the loop's shape.
STAGES = ("SCOPE", "DISCOVER", "PRIORITIZE", "VALIDATE", "MOBILIZE")

#: What each stage may need from the stage before it.  A stage may run
#: when the stage before it produced a receipt; this table says WHICH
#: output that receipt must cover.
PREREQUISITE = {
    "SCOPE": None,
    "DISCOVER": "scope",
    "PRIORITIZE": "candidates",
    "VALIDATE": "queue",
    "MOBILIZE": "verdicts",
}


def _receipt(stage, **fields):
    """The record a stage leaves behind.  It says WHAT it did and WHY
    it was allowed to run."""
    r = {"stage": stage, "ok": True}
    r.update(fields)
    return r


# ------------------------------------------------------------------- SCOPE

def stage_scope(state):
    """Name what is in play.  Guard: a non-empty scope naming at least
    one asset.

    An empty scope is not a scope, it is an absence -- and an engine
    that accepts one would report "no work to do" for a run that never
    looked at anything.
    """
    scope = state.get("scope_input") or {}
    assets = [a for a in (scope.get("assets") or []) if str(a).strip()]
    if not assets:
        raise StageError("the scope names no asset: a scope with no asset "
                          "is an absence, not a scope")
    out_of_scope = [a for a in (scope.get("out_of_scope") or [])
                    if str(a).strip()]
    # An asset that is also out of scope is a contradiction, and a
    # contradiction silently dropped is a contradiction nobody sees.
    clash = sorted(set(assets) & set(out_of_scope))
    if clash:
        raise StageError("the scope lists %s as both in and out of scope"
                         % ", ".join(clash))
    state["scope"] = {"assets": assets, "out_of_scope": out_of_scope}
    return _receipt("SCOPE", assets=len(assets),
                    out_of_scope=len(out_of_scope))


# --------------------------------------------------------------- DISCOVER

def stage_discover(state):
    """Produce candidates from the scope.  Guard: every candidate must
    carry the evidence it was found from.

    A candidate with no evidence is a guess, and a guess in the queue
    is a guess that gets prioritised, validated and mobilised as if it
    were a finding.
    """
    scope = state.get("scope")
    if not scope:
        raise OrderError("DISCOVER ran before SCOPE: no scope to discover "
                         "in")
    scope_input = state.get("scope_input") or {}
    raw = scope_input.get("candidates")
    if raw is None:
        raw = state.get("candidates")
    candidates = []
    for c in (raw or []):
        if not isinstance(c, dict):
            raise StageError("a candidate is not a record: %r" % (c,))
        evid = c.get("evidence")
        if not evid:
            raise StageError("the candidate %r carries no evidence: a "
                             "candidate with no evidence is a guess"
                             % (c.get("id") or c.get("title") or "?"))
        # The evidence must be REAL: a string or a non-empty list.
        if isinstance(evid, (list, tuple, dict)):
            if not evid:
                raise StageError("the candidate %r carries empty evidence"
                                 % (c.get("id") or c.get("title") or "?"))
        candidates.append({
            "id": str(c.get("id") or ""),
            "title": str(c.get("title") or c.get("id") or ""),
            "asset": str(c.get("asset") or (scope["assets"][0] if
                                           scope["assets"] else "")),
            "evidence": evid,
            "score": c.get("score"),
            "kind": str(c.get("kind") or "generic"),
        })
    if not candidates:
        raise StageError("the discovery produced no candidate: nothing to "
                          "prioritise")
    state["candidates"] = candidates
    return _receipt("DISCOVER", candidates=len(candidates),
                    assets=len(scope["assets"]))


# ------------------------------------------------------------- PRIORITIZE

def _score_of(candidate):
    """A candidate's own score.  A candidate with no score scores 0 --
    it is not ranked above a candidate that HAS one."""
    s = candidate.get("score")
    try:
        return float(s)
    except (TypeError, ValueError):
        return 0.0


def _order_key(candidate):
    """The sort key, derived from the candidate's own fields.

    The key is (score, id).  The id is the tie-break so the order is
    TOTAL and reproducible: two runs over the same candidates produce
    the same queue, byte for byte.
    """
    return (-_score_of(candidate), str(candidate.get("id") or ""))


def stage_prioritize(state):
    """Turn candidates into an ordered queue.  Guard: the order must be
    recomputable from the candidates' own scores.

    A queue whose order cannot be recomputed from its input is a hand-
    written queue, and a hand-written queue is a preference with no
    evidence.
    """
    candidates = state.get("candidates")
    if not candidates:
        raise OrderError("PRIORITIZE ran before DISCOVER: no candidates to "
                         "prioritise")
    ordered = sorted(candidates, key=_order_key)
    state["queue"] = ordered
    state["queue_order"] = [
        {"id": c.get("id"), "score": _score_of(c)} for c in ordered]
    return _receipt("PRIORITIZE", queued=len(ordered),
                    top=(ordered[0].get("id") if ordered else None))


def recompute_order(candidates):
    """The queue order, recomputed from the candidates alone.

    This is the CHECK on the prioritizer: recompute the order from the
    input and compare it with the order the stage produced.  If they
    differ, the order was not derived from the candidates.
    """
    return [{"id": c.get("id"), "score": _score_of(c)}
            for c in sorted(candidates or [], key=_order_key)]


# ---------------------------------------------------------------- VALIDATE

#: The three validation states.  UNDETERMINED is NOT a soft VALIDATED.
VALIDATED = "VALIDATED"
REJECTED = "REJECTED"
UNDETERMINED = "UNDETERMINED"
VERDICTS = (VALIDATED, REJECTED, UNDETERMINED)


def stage_validate(state):
    """Decide each prioritised candidate.  Guard: a verdict must name
    the check that produced it.

    A verdict without a check is a claim, and the claim ledger's rule
    applies here too: something decides, and the decision says what.
    """
    queue = state.get("queue")
    if not queue:
        raise OrderError("VALIDATE ran before PRIORITIZE: no queue to "
                         "validate")
    checks = state.get("checks") or {}
    verdicts = []
    for c in queue:
        cid = str(c.get("id") or "")
        check = checks.get(cid)
        if not check:
            # No check ran: the state is UNDETERMINED, with the reason.
            verdicts.append({"id": cid, "verdict": UNDETERMINED,
                             "check": None,
                             "reason": "no check ran for this candidate"})
            continue
        if isinstance(check, dict):
            v = str(check.get("verdict") or "").upper()
            reason = check.get("reason") or ""
            named = check.get("check") or ""
        else:
            v = str(check).upper()
            reason = ""
            named = "external-check"
        if v not in VERDICTS:
            raise StageError("the check for %s reported %r, which is not "
                             "one of the three states" % (cid, v))
        if not named:
            raise StageError("the verdict for %s names no check: a verdict "
                             "without a check is a claim" % cid)
        verdicts.append({"id": cid, "verdict": v, "check": named,
                         "reason": reason})
    state["verdicts"] = verdicts
    counts = {v: 0 for v in VERDICTS}
    for v in verdicts:
        counts[v["verdict"]] += 1
    return _receipt("VALIDATE", verdicts=len(verdicts), **counts)


# --------------------------------------------------------------- MOBILIZE

def stage_mobilize(state):
    """Turn validated findings into actions.  Guard: an action may only
    exist for a VALIDATED finding.

    An UNDETERMINED finding mobilises nothing: the engine said "we do
    not know", and raising an action on it is a guess wearing a badge.
    """
    verdicts = state.get("verdicts")
    if not verdicts:
        raise OrderError("MOBILIZE ran before VALIDATE: no verdicts to "
                         "mobilise")
    by_id = {str(c.get("id") or ""): c for c in (state.get("queue") or [])}
    actions = []
    refused = []
    for v in verdicts:
        cid = str(v.get("id") or "")
        if v.get("verdict") != VALIDATED:
            refused.append({"id": cid, "verdict": v.get("verdict"),
                            "reason": v.get("reason") or
                            "only a VALIDATED finding mobilises"})
            continue
        c = by_id.get(cid) or {}
        actions.append({
            "id": cid,
            "asset": c.get("asset") or "",
            "title": c.get("title") or cid,
            "kind": c.get("kind") or "generic",
            "evidence": c.get("evidence"),
            "decided_by": v.get("check"),
        })
    state["actions"] = actions
    state["refused_actions"] = refused
    return _receipt("MOBILIZE", actions=len(actions),
                    refused=len(refused))


# ------------------------------------------------------------------ engine

class CtemEngine:
    """The state machine.

    `state` is the durable record.  `run()` advances it through the
    stages, each one only if the stage before it produced its receipt.
    """

    def __init__(self, state=None):
        self.state = dict(state or {})
        self.state.setdefault("receipts", [])
        self.state.setdefault("stage_reached", None)

    # -- the order is the rule ------------------------------------------------
    def next_stage(self):
        """The next stage, or None when the loop is done."""
        done = set(r.get("stage") for r in self.state["receipts"])
        for s in STAGES:
            if s not in done:
                return s
        return None

    def can_run(self, stage):
        """Why the stage may (not) run.  Returns (bool, reason)."""
        if stage not in STAGES:
            return False, "%r is not a stage" % stage
        done = [r.get("stage") for r in self.state["receipts"]]
        if stage in done:
            return False, "%s already ran" % stage
        idx = STAGES.index(stage)
        if idx == 0:
            return True, "the first stage needs nothing"
        prereq = STAGES[idx - 1]
        key = PREREQUISITE.get(stage)
        receipt = None
        for r in self.state["receipts"]:
            if r.get("stage") == prereq:
                receipt = r
        # --- THE ORDER GUARD -------------------------------------------
        # EVERY stage before this one must have run.  Checking only the
        # IMMEDIATE predecessor is not enough: a state with SCOPE and
        # PRIORITIZE but no DISCOVER would unlock VALIDATE, and the
        # order would be a suggestion rather than a rule.
        # MEASURED 2026-12-11: the guard checked only STAGES[idx-1], so
        # a skipped middle stage was invisible.
        missing = [s for s in STAGES[:idx] if s not in done]
        if missing:
            return False, ("%s cannot run: %s did not run"
                           % (stage, ", ".join(missing)))
        receipt = None
        for r in self.state["receipts"]:
            if r.get("stage") == prereq:
                receipt = r
        if receipt is None or not receipt.get("ok"):
            return False, ("%s cannot run: %s left no usable receipt"
                           % (stage, prereq))
        # --- end of the order guard ------------------------------------
        # A prerequisite that ran and produced NOTHING unlocks nothing.
        if key and not self.state.get(key):
            return False, ("%s cannot run: %s produced no %s"
                           % (stage, prereq, key))
        return True, "%s is unlocked by %s" % (stage, prereq)

    def run_stage(self, stage):
        """Run one stage, if the order allows it."""
        ok, reason = self.can_run(stage)
        if not ok:
            raise OrderError("%s: %s" % (stage, reason))
        fn = _STAGE_FNS[stage]
        receipt = fn(self.state)
        receipt["because"] = reason
        self.state["receipts"].append(receipt)
        self.state["stage_reached"] = stage
        return receipt

    def run(self):
        """Run every stage that is unlocked, in order."""
        while True:
            stage = self.next_stage()
            if stage is None:
                break
            self.run_stage(stage)
        return self.state


_STAGE_FNS = {
    "SCOPE": stage_scope,
    "DISCOVER": stage_discover,
    "PRIORITIZE": stage_prioritize,
    "VALIDATE": stage_validate,
    "MOBILIZE": stage_mobilize,
}


# ------------------------------------------------------------------- loop

def _scope_signature(scope_input):
    """The fingerprint of a scope: what the work is looking at.

    Two iterations with the same signature are looking at the same
    thing, so the loop has converged.  The signature is taken from the
    scope INPUT -- the assets the next iteration will scope to -- so it
    is known BEFORE the iteration runs, and not only after.
    """
    scope_input = scope_input or {}
    return json.dumps({
        "assets": sorted(str(a) for a in (scope_input.get("assets") or [])),
        "out_of_scope": sorted(str(a) for a in
                               (scope_input.get("out_of_scope") or [])),
    }, sort_keys=True)


def run_engine(scope_input, checks=None, candidates=None, max_iterations=3):
    """Run the loop.

    `scope_input`   the scope: {"assets": [...], "out_of_scope": [...]}
    `checks`        {candidate id: {"verdict": ..., "check": ..., ...}}
                    -- the checks the VALIDATE stage decides from.  A
                    candidate with no check is UNDETERMINED.
    `candidates`    the candidates the DISCOVER stage finds.
    `max_iterations` how many times the loop may feed its actions back
                    as the next scope.

    Returns the report:
      {
        "state":      the durable state,
        "iterations": how many iterations it took,
        "converged":  whether the scope stopped changing,
        "actions":    the mobilised actions,
        "verdicts":   the three-state verdicts,
        "receipts":   the last iteration's stage receipts, in order,
        "history":    every iteration's receipts and actions,
      }
    """
    state = {"scope_input": dict(scope_input or {}),
             "checks": dict(checks or {}),
             "receipts": [], "history": []}
    if candidates is not None:
        state["scope_input"]["candidates"] = candidates
    engine = CtemEngine(state)
    iterations = 0
    converged = False
    seen = set()
    actions = []
    last = None
    while True:
        if iterations >= max(1, int(max_iterations or 1)):
            break
                # apply the narrowing the previous iteration prepared
        pending = engine.state.pop("_pending", None)
        if pending:
            engine.state["scope_input"] = dict(engine.state["scope_input"])
            engine.state["scope_input"]["assets"] = pending["assets"]
            engine.state["scope_input"]["candidates"] = pending["candidates"]
            # the per-iteration outputs are cleared; the PREVIOUS
            # iteration's receipts and outputs are kept in the history.
            engine.state["candidates"] = []
            engine.state["queue"] = []
            engine.state["queue_order"] = []
            engine.state["verdicts"] = []
            engine.state["actions"] = []
            engine.state["refused_actions"] = []
            engine.state["receipts"] = []
        # The signature is of the scope THIS iteration will scope to, so
        # the convergence check sees the narrowed scope, not the one
        # before it.
        sig = _scope_signature(engine.state["scope_input"])
        if sig in seen:
            # the scope did not change: the work is looking at the same
            # thing it looked at last time, so the loop has converged.
            converged = True
            break
        seen.add(sig)
        iterations += 1
        engine.run()
        actions = engine.state.get("actions") or []
        last = {
            "iteration": iterations,
            "scope": _scope_signature(engine.state["scope_input"]),
            "receipts": list(engine.state.get("receipts") or []),
            "actions": list(actions),
            "verdicts": list(engine.state.get("verdicts") or []),
            "candidates": list(engine.state.get("candidates") or []),
            "queue": list(engine.state.get("queue") or []),
        }
        engine.state["history"].append(last)
        # the LAST iteration's outputs stay in the state: the state is
        # the durable record of where the work got to.
        engine.state["last_verdicts"] = list(last["verdicts"])
        engine.state["last_candidates"] = list(last["candidates"])
        engine.state["last_queue"] = list(last["queue"])
        engine.state["last_refused_actions"] = list(
            engine.state.get("refused_actions") or [])
        if not actions:
            break
        # FEED BACK: the next scope is the assets the actions touch, and
        # the next iteration re-discovers over that narrowed scope.  If
        # no candidate survives the narrowing, the work has run out of
        # scope -- it has converged, and the loop says so.
        next_assets = []
        for a in actions:
            if a.get("asset") and a["asset"] not in next_assets:
                next_assets.append(a["asset"])
        normalised = engine.state.get("candidates") or []
        remaining = [c for c in normalised
                     if (c.get("asset") or "") in next_assets]
        if not remaining:
            converged = True
            break
        # The narrowing is PREPARED here, but it is not APPLIED until the
        # next iteration actually runs: a run that stops at the
        # iteration limit must leave the state saying where it got to,
        # not saying that the last iteration's outputs were thrown away.
        pending = {"assets": next_assets, "candidates": remaining}
        engine.state["_pending"] = pending
    return {
        "state": engine.state,
        "iterations": iterations,
        "converged": converged,
        "actions": actions,
        "verdicts": engine.state.get("last_verdicts") or [],
        "candidates": engine.state.get("last_candidates") or [],
        "queue": engine.state.get("last_queue") or [],
        "refused_actions": engine.state.get("last_refused_actions") or [],
        "receipts": last.get("receipts") if last else [],
        "history": engine.state.get("history") or [],
        "stages_run": [r.get("stage") for r in (last or {}).get("receipts")
                       or []],
    }


def format_report(report):
    lines = ["CTEM LOOP ENGINE"]
    lines.append("  stages run : %s" % " -> ".join(report["stages_run"]))
    lines.append("  iterations : %d   converged: %s"
                 % (report["iterations"], report["converged"]))
    counts = {v: 0 for v in VERDICTS}
    for v in report["verdicts"]:
        counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
    lines.append("  verdicts   : VALIDATED %d, REJECTED %d, UNDETERMINED %d"
                 % (counts[VALIDATED], counts[REJECTED],
                    counts[UNDETERMINED]))
    lines.append("  actions    : %d" % len(report["actions"]))
    for a in report["actions"]:
        lines.append("    - %s [%s] %s" % (a.get("id"), a.get("kind"),
                                           a.get("title")))
    for r in report["receipts"]:
        lines.append("  receipt %-10s because: %s"
                     % (r.get("stage"), r.get("because")))
    return "\n".join(lines)


# -------------------------------------------------------------------- CLI

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scope", default=None,
                    help="a JSON scope file")
    ap.add_argument("--checks", default=None,
                    help="a JSON file of {candidate id: {verdict, check}}")
    ap.add_argument("--candidates", default=None,
                    help="a JSON file of candidates")
    ap.add_argument("--max-iterations", type=int, default=3)
    ap.add_argument("--outdir", default=None,
                    help="write the state and the report here")
    ap.add_argument("--json", default=None,
                    help="write the report to this JSON file")
    args = ap.parse_args(argv)

    try:
        scope = {}
        if args.scope:
            with open(args.scope, "r", encoding="utf-8") as fh:
                scope = json.load(fh)
        checks = {}
        if args.checks:
            with open(args.checks, "r", encoding="utf-8") as fh:
                checks = json.load(fh)
        candidates = None
        if args.candidates:
            with open(args.candidates, "r", encoding="utf-8") as fh:
                candidates = json.load(fh)
    except (OSError, ValueError) as ex:
        print("CTEM ERROR: %s" % ex, file=sys.stderr)
        return 2

    try:
        report = run_engine(scope, checks=checks, candidates=candidates,
                            max_iterations=args.max_iterations)
    except StageError as ex:
        print("CTEM REFUSED: %s" % ex, file=sys.stderr)
        return 3

    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True)
        with open(os.path.join(args.outdir, "ctem-state.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(report["state"], fh, indent=1, ensure_ascii=False)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
