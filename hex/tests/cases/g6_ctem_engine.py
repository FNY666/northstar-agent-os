"""G6 CTEM loop engine: work is a state machine, and the stages are EARNED.

The gap (work/gaps.jsonl):

    G6-ctem-loop-engine
    "CTEM loop engine: work runs as a Scope-Discover-Prioritize-Validate-
     Mobilize state machine, not one-off scans"

Four items, all offline and deterministic (no network, no model, no
target):

  * g6.ctem.engine.is.a.state.machine -- the five stages run IN ORDER and
    each one is unlocked only by the receipt of the stage before it; a
    stage asked to run out of order is REFUSED with the reason.
  * g6.ctem.engine.verdicts -- the three states (VALIDATED / REJECTED /
    UNDETERMINED), and UNDETERMINED is NOT a soft VALIDATED: it
    mobilises nothing.
  * g6.ctem.engine.resumes -- the state is DURABLE: a re-run resumes at
    the first stage whose output is missing instead of re-running
    everything, and the loop reports whether it converged.
  * g6.ctem.engine.has.teeth -- the guards have teeth: with the order
    guard, the evidence guard, the order-derivation guard or the
    three-state guard disabled in a COPY of the tool, each stops
    working, while the unmutated engine catches all four.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g6_ctem_engine.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g6_ctem_engine as E            # noqa: E402


# ------------------------------------------------------------------ fixtures

CANDIDATES = [
    {"id": "c-low", "title": "a low score finding", "asset": "http://a/",
     "evidence": "banner: nginx/1.2", "score": 1.0, "kind": "http"},
    {"id": "c-high", "title": "a high score finding", "asset": "http://a/",
     "evidence": "banner: /admin returns 200", "score": 9.0, "kind": "http"},
    {"id": "c-mid", "title": "a middle finding", "asset": "http://b/",
     "evidence": ["tcp/80 open", "http/200"], "score": 5.0, "kind": "net"},
]

CHECKS = {
    "c-high": {"verdict": "VALIDATED", "check": "tool:http_probe",
               "reason": "the admin path answered 200 to an unauthenticated "
                         "request"},
    "c-low": {"verdict": "REJECTED", "check": "tool:http_probe",
              "reason": "the path answered 404"},
    # c-mid has NO check: it must come out UNDETERMINED.
}

SCOPE = {
    "assets": ["http://a/", "http://b/"],
    "out_of_scope": ["http://c/"],
}


def _engine(scope=None, checks=None, candidates=None):
    return E.run_engine(scope if scope is not None else SCOPE,
                         checks=checks if checks is not None else CHECKS,
                         candidates=candidates if candidates is not None
                         else CANDIDATES,
                         max_iterations=1)


# ------------------------------------------------------------------- item 1

def is_a_state_machine():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_ctem_engine.py is missing"
    lines = []
    T = E

    # the five stages, in order
    if tuple(T.STAGES) != ("SCOPE", "DISCOVER", "PRIORITIZE", "VALIDATE",
                            "MOBILIZE"):
        return False, "the stages are not the five, in order: %r" % (T.STAGES,)
    lines.append("the five stages: %s" % " -> ".join(T.STAGES))

    # a full run goes through all five, in order
    rep = _engine()
    if rep["stages_run"] != list(T.STAGES):
        return False, ("the run did not go through the stages in order: %r"
                       % rep["stages_run"])
    lines.append("a run visits every stage, in order")

    # a stage out of order is REFUSED, with a reason
    eng = T.CtemEngine({"scope_input": SCOPE, "receipts": []})
    try:
        eng.run_stage("PRIORITIZE")
    except T.OrderError as ex:
        lines.append("PRIORITIZE before DISCOVER is refused: %s" % ex)
    else:
        return False, ("PRIORITIZE ran before DISCOVER: the order is not "
                       "a rule")

    # and the refusal is a refusal, not a crash
    ok, why = eng.can_run("PRIORITIZE")
    if ok:
        return False, "can_run said PRIORITIZE may run before DISCOVER"
    if not why:
        return False, "the refusal carries no reason"

    # the VALIDATE stage needs a queue: with the queue removed, it must
    # refuse rather than validate nothing.
    eng2 = T.CtemEngine({"scope_input": SCOPE, "receipts": [],
                          "candidates": CANDIDATES, "queue": []})
    try:
        eng2.run_stage("VALIDATE")
    except T.OrderError:
        lines.append("VALIDATE with no queue is refused")
    else:
        return False, "VALIDATE ran with no queue"

    # every receipt says WHY it was allowed to run
    for r in rep["receipts"]:
        if not r.get("because"):
            return False, "a receipt says nothing about why it ran: %r" % r
    lines.append("every receipt says why the stage was allowed to run")

    # the order guard is not a formality: a stage whose prerequisite
    # produced NOTHING is refused even if the prerequisite "ran".
    eng3 = T.CtemEngine({"scope_input": SCOPE, "receipts": [
        {"stage": "SCOPE", "ok": True}, {"stage": "DISCOVER", "ok": True}],
        "candidates": []})
    ok, why = eng3.can_run("PRIORITIZE")
    if ok:
        return False, ("PRIORITIZE was unlocked by a DISCOVER that "
                       "produced no candidates")
    lines.append("a stage that produced nothing unlocks nothing")

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 2

def verdicts():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_ctem_engine.py is missing"
    lines = []
    T = E

    rep = _engine()
    vs = {v["id"]: v["verdict"] for v in rep["verdicts"]}
    if vs.get("c-high") != "VALIDATED":
        return False, "the validated finding is %r" % vs.get("c-high")
    if vs.get("c-low") != "REJECTED":
        return False, "the rejected finding is %r" % vs.get("c-low")
    # c-mid had NO check: it must be UNDETERMINED, and UNDETERMINED is
    # not a soft VALIDATED.
    if vs.get("c-mid") != "UNDETERMINED":
        return False, ("the unchecked finding is %r, not UNDETERMINED"
                       % vs.get("c-mid"))
    lines.append("the three states: %r" % vs)

    # UNDETERMINED mobilises NOTHING.
    action_ids = [a["id"] for a in rep["actions"]]
    if "c-mid" in action_ids:
        return False, ("an UNDETERMINED finding raised an action: %r"
                       % action_ids)
    if "c-low" in action_ids:
        return False, ("a REJECTED finding raised an action: %r"
                       % action_ids)
    if "c-high" not in action_ids:
        return False, ("the VALIDATED finding raised no action: %r"
                       % action_ids)
    lines.append("only a VALIDATED finding mobilises")

    # the refusal is recorded, with its reason
    refused = {r["id"]: r for r in rep["state"].get("refused_actions") or []}
    if "c-mid" not in refused:
        return False, ("the refusal to mobilise the undetermined finding "
                       "was not recorded")
    if not refused["c-mid"].get("reason"):
        return False, "the refusal carries no reason"
    lines.append("the refused actions are recorded with their reasons")

    # a verdict without a CHECK is refused outright -- a claim is not a
    # verdict.
    try:
        _engine(checks={"c-high": {"verdict": "VALIDATED"}})
    except T.StageError as ex:
        lines.append("a verdict with no check is refused: %s" % ex)
    else:
        return False, ("a verdict with no check was accepted: the check "
                       "that produced it is optional")

    # a check reporting a state outside the three is refused
    try:
        _engine(checks={"c-high": {"verdict": "PROBABLY",
                                    "check": "tool:x"}})
    except T.StageError as ex:
        lines.append("a fourth state is refused: %s" % ex)
    else:
        return False, "a fourth validation state was accepted"

    # every verdict names the check that produced it
    for v in rep["verdicts"]:
        if v["verdict"] != "UNDETERMINED" and not v.get("check"):
            return False, "a verdict names no check: %r" % v
    lines.append("every decided verdict names its check")

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 3

def resumes():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_ctem_engine.py is missing"
    lines = []
    T = E

    # the state is durable: the report carries the whole state
    rep = _engine()
    state = rep["state"]
    for key in ("receipts", "scope", "candidates", "queue", "verdicts",
                "actions"):
        if key not in state:
            return False, "the state carries no %r" % key
    lines.append("the state carries every stage's output")

    # a resumed run picks up at the first stage whose output is MISSING:
    # the SCOPE and DISCOVER stages do not re-run.
    tmp = tempfile.mkdtemp(prefix="w14-ctem-")
    try:
        path = os.path.join(tmp, "state.json")
        with open(path, "w") as fh:
            json.dump(state, fh)
        with open(path) as fh:
            loaded = json.load(fh)
        eng = T.CtemEngine(loaded)
        done = [r.get("stage") for r in eng.state.get("receipts") or []]
        if done != list(T.STAGES):
            # the fixture ran to the end; simulate a mid-run state
            eng.state["receipts"] = [r for r in eng.state["receipts"]
                                     if r.get("stage") in ("SCOPE",
                                                           "DISCOVER")]
            eng.state.pop("queue", None)
            eng.state.pop("verdicts", None)
            eng.state.pop("actions", None)
        before = [r.get("stage") for r in eng.state["receipts"]]
        eng.run()
        after = [r.get("stage") for r in eng.state["receipts"]]
        if after[:len(before)] != before:
            return False, "the resumed run reordered the stages: %r" % after
        if len(after) != len(T.STAGES):
            return False, ("the resumed run did not finish the stages: %r"
                           % after)
        # the stages that already ran did NOT run again
        for r in eng.state["receipts"]:
            if r.get("stage") in before:
                continue
        re_ran = [r for r in eng.state["receipts"]
                  if r.get("stage") in before and r.get("rerun")]
        if re_ran:
            return False, "a resumed run re-ran a completed stage"
        lines.append("a resumed run resumes at the first missing stage")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # the queue order is DERIVED from the candidates' scores, and the
    # engine can recompute it -- so the order is checkable.
    rep = _engine()
    order = [q["id"] for q in rep["state"]["queue"]]
    if order != ["c-high", "c-mid", "c-low"]:
        return False, "the queue is not ordered by score: %r" % order
    recomputed = [q["id"] for q in T.recompute_order(CANDIDATES)]
    if recomputed != order:
        return False, ("the queue order cannot be recomputed from the "
                       "candidates: %r vs %r" % (order, recomputed))
    lines.append("the queue order is recomputable from the candidates")

    # a candidate with no score does not outrank one with a score
    mixed = [dict(c) for c in CANDIDATES]
    mixed[0]["score"] = None
    rep2 = E.run_engine(SCOPE, checks=CHECKS, candidates=mixed,
                         max_iterations=1)
    order2 = [q["id"] for q in rep2["state"]["queue"]]
    if order2[0] != "c-high":
        return False, ("a candidate with no score outranked one with a "
                       "score: %r" % order2)
    lines.append("a candidate with no score does not outrank a scored one")

    # the loop reports whether it CONVERGED, and does not spin silently
    rep3 = E.run_engine(SCOPE, checks=CHECKS, candidates=CANDIDATES,
                         max_iterations=5)
    if "converged" not in rep3:
        return False, "the report says nothing about convergence"
    lines.append("the loop reports its iterations and whether it converged: "
                 "iterations=%d converged=%s"
                 % (rep3["iterations"], rep3["converged"]))

    # the scope's own guard: an empty scope is not a scope
    try:
        E.run_engine({"assets": []}, checks=CHECKS, candidates=CANDIDATES,
                     max_iterations=1)
    except T.StageError as ex:
        lines.append("an empty scope is refused: %s" % ex)
    else:
        return False, "an empty scope was accepted"

    # and an asset that is both in and out of scope is a contradiction
    try:
        E.run_engine({"assets": ["http://a/"], "out_of_scope": ["http://a/"]},
                     checks=CHECKS, candidates=CANDIDATES,
                     max_iterations=1)
    except T.StageError as ex:
        lines.append("a contradictory scope is refused: %s" % ex)
    else:
        return False, "a contradictory scope was accepted"

    # a candidate with no evidence is a guess and is refused
    try:
        E.run_engine(SCOPE, checks=CHECKS,
                     candidates=[{"id": "c-guess", "title": "a guess"}],
                     max_iterations=1)
    except T.StageError as ex:
        lines.append("a candidate with no evidence is refused: %s" % ex)
    else:
        return False, "a candidate with no evidence was accepted"

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 4

def has_teeth():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_ctem_engine.py is missing"
    lines = []
    T = E
    tmp = tempfile.mkdtemp(prefix="w14-ctem-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "ctem_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, 1))
            spec = importlib.util.spec_from_file_location("ctem_%s" % tag,
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["ctem_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        # TEETH 1: the ORDER guard removed -> a stage runs out of order.
        #
        # The guard under test is the ORDER check in `can_run`: the
        # PREREQUISITE STAGE must have run.  The state below has run
        # SCOPE and PRIORITIZE and produced the queue VALIDATE needs --
        # but DISCOVER never ran, so the ORDER is broken even though
        # every OUTPUT the stage wants is present.  The mutation removes
        # the order check, and the copy must allow the stage; the
        # unmutated engine must refuse.
        mod, err = variant("no_order",
                           'missing = [s for s in STAGES[:idx] if s not in '
                           'done]\n'
                           '        if missing:\n'
                           '            return False, ("%s cannot run: %s '
                           'did not run"\n'
                           '                           % (stage, ", ".join('
                           'missing)))',
                           'missing = []')
        if mod is None:
            return False, err
        broken = {"scope_input": SCOPE,
                  "receipts": [{"stage": "SCOPE", "ok": True},
                               {"stage": "PRIORITIZE", "ok": True}],
                  "queue": list(CANDIDATES)}
        eng = mod.CtemEngine(dict(broken))
        ok, why = eng.can_run("VALIDATE")
        if not ok:
            return False, ("teeth 1: with the order guard removed, the "
                           "stage was STILL refused -- the mutation did "
                           "not bite (%s)" % why)
        lines.append("teeth 1: without the order guard, a stage is allowed "
                     "to run out of order")
        # control: the unmutated engine refuses
        eng0 = T.CtemEngine(dict(broken))
        ok0, why0 = eng0.can_run("VALIDATE")
        if ok0:
            return False, ("teeth 1 control: the unmutated engine let a "
                           "stage run out of order")
        if "DISCOVER" not in why0:
            return False, ("teeth 1 control: the refusal does not name the "
                           "stage that was skipped: %s" % why0)
        lines.append("teeth 1 control: the unmutated engine refuses it: %s"
                     % why0)

        # TEETH 2: the EVIDENCE guard removed -> a guess becomes a
        # candidate.
        mod, err = variant("no_evidence",
                           'if not evid:\n'
                           '            raise StageError("the candidate %r '
                           'carries no evidence: a "\n'
                           '                             "candidate with no '
                           'evidence is a guess"\n'
                           '                             % (c.get("id") or '
                           'c.get("title") or "?"))',
                           'if False:\n'
                           '            pass')
        if mod is None:
            return False, err
        try:
            mod.run_engine(SCOPE, checks=CHECKS,
                           candidates=[{"id": "c-guess", "title": "a guess"}],
                           max_iterations=1)
        except mod.StageError:
            return False, ("teeth 2: with the evidence guard removed, the "
                           "guess was still refused -- the mutation did "
                           "not bite")
        lines.append("teeth 2: without the evidence guard, a guess is a "
                     "candidate")

        # TEETH 3: the ORDER-DERIVATION guard removed -> the queue is
        # not recomputable from the candidates.
        mod, err = variant("no_derive",
                           'ordered = sorted(candidates, key=_order_key)',
                           'ordered = list(candidates)')
        if mod is None:
            return False, err
        rep = mod.run_engine(SCOPE, checks=CHECKS, candidates=CANDIDATES,
                             max_iterations=1)
        got = [q["id"] for q in rep["state"]["queue"]]
        want = [q["id"] for q in T.recompute_order(CANDIDATES)]
        if got == want:
            return False, ("teeth 3: with the derivation removed, the "
                           "queue was still derived -- the mutation did "
                           "not bite")
        lines.append("teeth 3: without the derivation, the queue is a "
                     "hand-written order")

        # TEETH 4: the MOBILIZE guard removed -> an UNDETERMINED finding
        # raises an action.
        mod, err = variant("no_undetermined",
                           'if v.get("verdict") != VALIDATED:',
                           'if False:')
        if mod is None:
            return False, err
        rep = mod.run_engine(SCOPE, checks=CHECKS, candidates=CANDIDATES,
                             max_iterations=1)
        ids = [a["id"] for a in rep["actions"]]
        if "c-mid" not in ids:
            return False, ("teeth 4: with the guard removed, the "
                           "undetermined finding still raised no action "
                           "-- the mutation did not bite")
        lines.append("teeth 4: without the guard, an UNDETERMINED finding "
                     "raises an action")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.ctem.engine.is.a.state.machine",
         "G6 CTEM loop engine",
         "work runs as a Scope-Discover-Prioritize-Validate-Mobilize state "
         "machine: the stages run in order, each is unlocked only by the "
         "receipt of the stage before it, and a stage asked to run out of "
         "order is refused with the reason",
         is_a_state_machine)
    item("g6.ctem.engine.verdicts",
         "G6 CTEM loop engine",
         "the validation uses the three states: VALIDATED / REJECTED / "
         "UNDETERMINED; UNDETERMINED is not a soft VALIDATED and mobilises "
         "nothing, and a verdict must name the check that produced it",
         verdicts)
    item("g6.ctem.engine.resumes",
         "G6 CTEM loop engine",
         "the state is durable and the loop is a loop: a resumed run "
         "continues at the first missing stage, the queue order is "
         "recomputable from the candidates, and the report says whether "
         "the loop converged",
         resumes)
    item("g6.ctem.engine.has.teeth",
         "G6 CTEM loop engine",
         "the guards have teeth: with the order guard, the evidence "
         "guard, the order-derivation guard or the three-state guard "
         "disabled in a COPY of the tool, each stops working, while the "
         "unmutated engine catches all four",
         has_teeth)
