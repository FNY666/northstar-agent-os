#!/usr/bin/env python3
"""G3 -- the LAYERED EVIDENCE MODEL: a finding carries its layer.

The gap (work/gaps.jsonl):

    G3-layered-evidence-model-decompile
    "Layered evidence model: decompile findings carry their layer (IR
     level, tool, confidence) so later steps know what evidence backs
     each claim"

WHAT THIS IS FOR
----------------
A decompilation finding is not one thing.  "this class calls
`Cipher.getInstance`" can come from the DEX's own disassembly, from a
control-flow graph, from a decompiler's reconstruction, from a
model's reading of the reconstructed text, or from a heuristic pattern
match.  Those are not equally strong, and a report that prints them all
as the same kind of sentence has thrown away the only thing that would
let a reader judge it.

So a finding carries its LAYER:

    the IR level    -- how close to the original bytes the evidence is
    the tool        -- who produced it
    the confidence  -- how strong that evidence is

and the layer is what decides how much the finding may be asserted.  A
finding at a weak layer may not be published as a fact about the app;
it may only be published as a hypothesis to be re-checked.  That is
exactly the claim ledger's rule (the model proposes, the tools decide),
and this tool supplies the layer that says which claims are eligible to
be promoted.

THE LAYERS
----------
Ordered strongest to weakest.  The order is the point: a layer is not a
label, it is a position on a scale of what the evidence can support.

  0  BYTES        the raw bytes of the artefact.  Nothing is inferred.
  1  DISASSEMBLY  instructions recovered from the bytes.
  2  IR           a control-flow graph or an SSA form.  Structure is
                  recovered, not just text.
  3  DECOMPILED   a decompiler's reconstruction of the IR.  Names and
                  control flow are the tool's GUESS.
  4  SEMANTIC     a pattern/taint rule over the IR.  A rule fires, it
                  does not read.
  5  HEURISTIC    a name match, a string match, a similarity score.
  6  MODEL        a model's reading of any of the above.  A hypothesis.

THE RULE
--------
    A finding may be ASSERTED only if its layer is at least STRONGEST.

and STRONGEST is a property of the consumer, not of the tool.  A G3
report may assert a DECOMPILED-layer finding; a G2 triage summary may
not.  So the tool takes the required layer as an argument and says
which findings qualify.

What each layer may assert is explicit, and it is what makes the model
checkable:

  BYTES / DISASSEMBLY / IR   the raw fact is established ("this class
                             calls getInstance", "this string is at
                             this offset")
  DECOMPILED                 the operation is established, but the
                             NAMES and the control flow are the
                             decompiler's reconstruction
  SEMANTIC / HEURISTIC       a PATTERN fired; the finding is about the
                             pattern, not about the app's intent
  MODEL                      a hypothesis, never a fact

CONFIDENCE
----------
A confidence is a NUMBER that must be justified by the layer and by the
check that ran.  It is never free-floating: `confidence_for()` derives
it from the layer and the check's outcome, and a finding whose
confidence is asserted rather than derived is rejected.

Usage:
    python3 g3_evidence_layers.py --findings findings.json \
        [--require DECOMPILED] [--json out.json]

Exit codes:
  0    -> exit 0   every finding is well-formed and assertable
  1    -> exit 1   a finding is not assertable at the required layer
  2    -> exit 2   a required argument is missing, or the findings file
                    could not be read

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 20): `--findings` was opened with a bare
`open()`, so a findings file that does not exist produced

    FileNotFoundError: [Errno 2] No such file or directory: '/nope/f.json'

as a TRACEBACK.  The findings file is written by the PLATFORM's own
adapter into the job's artifact directory from a caller-typed value,
so this is REACHABLE, not theoretical.
"""
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

# The layers, strongest first.
BYTES = "BYTES"
DISASSEMBLY = "DISASSEMBLY"
IR = "IR"
DECOMPILED = "DECOMPILED"
SEMANTIC = "SEMANTIC"
HEURISTIC = "HEURISTIC"
MODEL = "MODEL"

LAYERS = (BYTES, DISASSEMBLY, IR, DECOMPILED, SEMANTIC, HEURISTIC, MODEL)
LAYER_INDEX = dict((l, i) for i, l in enumerate(LAYERS))

# What each layer is allowed to assert, and what it is not.
#   may_assert -- the kind of sentence this layer supports
#   may_not    -- the kind of sentence this layer must NOT support
LAYER_RULES = {
    BYTES: ("the bytes contain a literal / a byte sequence",
            "a method call exists"),
    DISASSEMBLY: ("an instruction sequence performs an operation",
                  "the operation's NAME is the source's name"),
    IR: ("the control-flow graph reaches a node",
         "the decompiled text is the source's text"),
    DECOMPILED: ("the reconstructed code performs the operation",
                 "the reconstructed NAMES are the source's names"),
    SEMANTIC: ("a rule fired over the IR",
               "the app's INTENT is the rule's meaning"),
    HEURISTIC: ("a pattern matched",
                "the match means the app does the thing"),
    MODEL: ("a hypothesis",
            "a fact about the app"),
}

# The confidence a layer carries, before the check's outcome is applied.
# These are numbers that must be justified, and the justification is the
# layer: a MODEL finding is 0.1 because a model's reading is 0.1 of a
# fact, not because anyone voted.
LAYER_CONFIDENCE = {
    BYTES: 1.00,
    DISASSEMBLY: 0.95,
    IR: 0.90,
    DECOMPILED: 0.70,
    SEMANTIC: 0.60,
    HEURISTIC: 0.40,
    MODEL: 0.10,
}

# The confidence a finding keeps when its check FAILED to confirm it.
UNCONFIRMED_CONFIDENCE = 0.0


class FindingError(Exception):
    """A finding that is not well-formed."""


def confidence_for(layer, confirmed):
    """The confidence of a finding at `layer` whose check `confirmed`.

    Two multiplicative facts:
      * the layer's own confidence, which is what the evidence is worth
        before anything is checked;
      * the check's outcome, which is worth 1.0 when the tool confirmed
        the claim and 0.0 when it did not.

    A finding whose confidence was set by hand is not accepted by
    `validate_finding` -- the number must be DERIVED from the layer.
    """
    if layer not in LAYER_CONFIDENCE:
        raise FindingError("unknown layer: %r" % layer)
    base = LAYER_CONFIDENCE[layer]
    return round(base if confirmed else base * UNCONFIRMED_CONFIDENCE, 4)


def layer_of(finding):
    """The finding's layer, or None."""
    return finding.get("layer")


def may_assert(layer, claim_type):
    """May a finding at `layer` assert a `claim_type`?

    `claim_type` is one of "fact" (the thing happened), "name" (the
    names are the source's), "intent" (the app meant it) or "hypothesis".
    The rule is per layer, and it is what stops a heuristic or a model's
    reading being published as a fact.
    """
    if layer not in LAYER_RULES:
        raise FindingError("unknown layer: %r" % layer)
    may, may_not = LAYER_RULES[layer]
    if claim_type == "fact":
        return layer in (BYTES, DISASSEMBLY, IR, DECOMPILED)
    if claim_type == "name":
        return layer in (BYTES, DISASSEMBLY, IR)
    if claim_type == "intent":
        return layer in (BYTES, DISASSEMBLY)
    if claim_type == "hypothesis":
        return True
    raise FindingError("unknown claim type: %r" % claim_type)


def validate_finding(finding, require=None):
    """Validate ONE finding.  Returns (ok, problems, normalised).

    A finding is well-formed only if it carries:
      * a layer from the known set;
      * the tool that produced it;
      * a claim of a known type;
      * a confidence that EQUALS the derived confidence -- a hand-set
        number is a defect, not a finding.

    `require` is the minimum layer the consumer accepts.  A finding
    below it is well-formed but NOT ASSERTABLE, and the normalised entry
    says so.
    """
    problems = []
    layer = finding.get("layer")
    if layer not in LAYER_INDEX:
        problems.append("the finding has no usable layer: %r" % layer)
        layer = None
    if not finding.get("tool"):
        problems.append("the finding does not name the tool that "
                        "produced it")
    claim_type = finding.get("claim_type")
    if claim_type not in ("fact", "name", "intent", "hypothesis"):
        problems.append("the finding has no usable claim type: %r"
                        % claim_type)
        claim_type = None

    confirmed = finding.get("confirmed")
    if confirmed is None:
        problems.append("the finding does not record whether its check "
                        "confirmed it")
        confirmed = False
    else:
        confirmed = bool(confirmed)

    derived = None
    if layer is not None:
        derived = confidence_for(layer, confirmed)
        given = finding.get("confidence")
        if given is None:
            problems.append("the finding carries no confidence")
        elif abs(float(given) - derived) > 1e-9:
            problems.append("the finding's confidence %r is not derived "
                            "from its layer and its check: the derived "
                            "value is %r" % (given, derived))

    assertable = True
    if layer is not None and claim_type is not None:
        if not may_assert(layer, claim_type):
            problems.append("a %s-layer finding may not assert a %r"
                            % (layer, claim_type))
            assertable = False

    # A finding whose check REFUTED it may not be asserted at all, at any
    # layer.  Its confidence is 0, so there is nothing to assert; and a
    # refuted finding that is still publishable is how a refutation gets
    # turned back into a finding downstream.
    if not confirmed:
        problems.append("the check REFUTED this finding, so it may not "
                        "be asserted")
        assertable = False

    below = False
    if require is not None and layer is not None:
        if LAYER_INDEX[layer] > LAYER_INDEX.get(require, len(LAYERS)):
            below = True
            problems.append("the %s layer is below the required %s"
                            % (layer, require))

    normalised = {
        "id": finding.get("id", ""),
        "claim": finding.get("claim", ""),
        "layer": layer,
        "tool": finding.get("tool", ""),
        "claim_type": claim_type,
        "confidence": derived,
        "assertable": assertable and not below,
        "problems": problems,
    }
    return (not problems), problems, normalised


def run_model(findings, require=None):
    """Run every finding through the layer model.

    Returns:
      findings     -- the normalised entries
      ok           -- True only when EVERY finding is well-formed and
                      assertable at the required layer
      assertable   -- the ids that may be asserted
      blocked      -- the ids that may not, with the reason
      problems     -- every problem, keyed by id
    """
    findings = list(findings or [])
    out = []
    problems = {}
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            f = {"id": str(i), "claim": repr(f)}
        fid = f.get("id") or ("finding-%d" % i)
        f = dict(f)
        f.setdefault("id", fid)
        ok, probs, norm = validate_finding(f, require)
        out.append(norm)
        if probs:
            problems[fid] = probs
    assertable = [n["id"] for n in out if n["assertable"]]
    blocked = [n["id"] for n in out if not n["assertable"]]
    return {
        "findings": out,
        "ok": bool(out) and not problems,
        "assertable": assertable,
        "blocked": blocked,
        "problems": problems,
        "required_layer": require,
        "counts": dict((l, sum(1 for n in out if n["layer"] == l))
                       for l in LAYERS),
    }


def format_report(model):
    lines = ["LAYERED EVIDENCE MODEL -- %d finding(s)%s"
             % (len(model["findings"]),
                "" if model["required_layer"] is None
                else ", required layer %s" % model["required_layer"])]
    for n in model["findings"]:
        lines.append("  [%s] %s" % ("ASSERTABLE" if n["assertable"]
                                     else "BLOCKED", n["claim"] or n["id"]))
        lines.append("      layer     : %s" % n["layer"])
        lines.append("      tool      : %s" % n["tool"])
        lines.append("      claim type: %s" % n["claim_type"])
        lines.append("      confidence: %s" % n["confidence"])
        for p in n["problems"]:
            lines.append("      PROBLEM   : %s" % p)
    lines.append("counts: %s" % ", ".join(
        "%s=%d" % (k, v) for k, v in model["counts"].items() if v))
    lines.append("assertable: %s" % (model["assertable"] or "none"))
    lines.append("blocked   : %s" % (model["blocked"] or "none"))
    lines.append("MODEL OK: %s" % model["ok"])
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 layered evidence model: a finding carries its layer.")
    ap.add_argument("--findings", required=True,
                    help="a JSON file holding the list of findings")
    ap.add_argument("--require", default=None,
                    help="the minimum layer the consumer accepts")
    ap.add_argument("--json", default=None,
                    help="write the model to this JSON file")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.findings):
        # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
        print("cannot read the findings file %s: no such file"
              % args.findings)
        print("the findings file holds the list of findings, as JSON; "
              "it is a caller-typed path")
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
    if isinstance(findings, dict):
        findings = findings.get("findings", [])
    model = run_model(findings, args.require)
    print(format_report(model))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(model, fh, indent=1, sort_keys=True)
    return 0 if model["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
