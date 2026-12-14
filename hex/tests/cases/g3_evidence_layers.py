"""G3 -- the LAYERED EVIDENCE MODEL, and its teeth.

The gap (work/gaps.jsonl):

    G3-layered-evidence-model-decompile
    "Layered evidence model: decompile findings carry their layer (IR
     level, tool, confidence) so later steps know what evidence backs
     each claim"

WHAT IS GUARDED
---------------
A decompilation finding is not one kind of thing.  The same sentence --
"this class calls getInstance" -- can come from raw bytes, from a
disassembly, from an IR, from a decompiler's reconstruction, from a
pattern rule, or from a model reading the reconstruction.  Those are not
equally strong, and a report that prints them as the same kind of
sentence has thrown away what a reader needs in order to judge it.

So a finding carries its LAYER (IR level, tool, confidence), and the
layer decides what the finding may assert:

    a BYTES/DISASSEMBLY/IR/DECOMPILED finding may assert a FACT;
    only BYTES/DISASSEMBLY/IR may assert a NAME;
    only BYTES/DISASSEMBLY may assert INTENT;
    a MODEL finding is a hypothesis, never a fact.

Three items:

  g3.evidence.layers.verdict    -- the model reaches the right verdict,
                                   and the confidence is DERIVED
  g3.evidence.layers.has.teeth  -- the model FAILS when the property it
                                   claims to check is removed
  g3.evidence.layers.is.a.gate.step -- the model is a REGISTERED tool the
                                   API can dispatch

THE TEETH (the property has three parts, and each can be lost)
---------------------------------------------------------------
  1. THE LAYER IS IGNORED.  If `may_assert` always says yes, a
     MODEL-layer finding is published as a fact about the app.  That is
     the whole failure the layer model exists to prevent, so it is
     planted.
  2. THE CONFIDENCE IS FREE-FLOATING.  If a finding may carry any
     confidence it likes, then a MODEL reading can claim 0.99.  The
     model requires the confidence to EQUAL the derived one, so a
     hand-set number is a defect.
  3. A FINDING BELOW THE REQUIRED LAYER IS ASSERTED ANYWAY.  If the
     consumer's required layer is ignored, a G2 triage summary can
     assert a MODEL-layer hypothesis.

Every revert is applied to a COPY of the module, never the live tool.
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import work                                # noqa: E402
import g3_evidence_layers as ev                         # noqa: E402


# The findings a G3 report about the DIVA sample actually holds.  They
# are deliberately mixed in strength, because a report that only holds
# strong findings has not been tested.
FINDINGS = [
    # a fact straight out of the decompiled code
    {"id": "f-decompiled-fact",
     "claim": "HardcodeActivity compares the input against a string "
              "literal",
     "layer": ev.DECOMPILED, "tool": "jadx", "claim_type": "fact",
     "confirmed": True, "confidence": 0.70},
    # the same sentence, but it came from a pattern match
    {"id": "f-heuristic-fact",
     "claim": "HardcodeActivity compares the input against a string "
              "literal",
     "layer": ev.HEURISTIC, "tool": "yara-rule", "claim_type": "fact",
     "confirmed": True, "confidence": 0.40},
    # a model's reading, which is a hypothesis
    {"id": "f-model-fact",
     "claim": "the app stores the vendor key insecurely",
     "layer": ev.MODEL, "tool": "agent", "claim_type": "fact",
     "confirmed": True, "confidence": 0.10},
    # a name: only a byte-level or IR-level finding may assert a NAME
    {"id": "f-decompiled-name",
     "claim": "the method is named access",
     "layer": ev.DECOMPILED, "tool": "jadx", "claim_type": "name",
     "confirmed": True, "confidence": 0.70},
    # a fact the check REFUTED
    {"id": "f-refuted",
     "claim": "the class calls Cipher.getInstance",
     "layer": ev.DECOMPILED, "tool": "jadx", "claim_type": "fact",
     "confirmed": False, "confidence": 0.0},
    # a HYPOTHESIS at a weak layer: the layer's own rule permits a
    # hypothesis at any layer, so the ONLY thing that can block it is
    # the consumer's required layer.
    {"id": "f-weak-hypothesis",
     "claim": "the vendor key may be reused by a sibling challenge",
     "layer": ev.HEURISTIC, "tool": "yara-rule", "claim_type": "hypothesis",
     "confirmed": True, "confidence": 0.40},
    # the strongest layer
    {"id": "f-bytes",
     "claim": "the string 'vendorsecretkey' is in the DEX's string pool",
     "layer": ev.BYTES, "tool": "dexdump", "claim_type": "fact",
     "confirmed": True, "confidence": 1.0},
]


def register(item):
    item("g3.evidence.layers.verdict",
         "G3 decompilation",
         "the layered evidence model carries each finding's layer, tool "
         "and DERIVED confidence, and blocks the findings whose layer may "
         "not assert what they assert",
         layers_verdict)
    item("g3.evidence.layers.has.teeth",
         "G3 decompilation",
         "the layered evidence model FAILS when the property it claims to "
         "check is removed -- ignoring the layer, a free-floating "
         "confidence, and a finding below the required layer being "
         "asserted are all caught",
         layers_has_teeth)
    item("g3.evidence.layers.is.a.gate.step",
         "G3 decompilation",
         "the layered evidence model is a real gate step: it is a "
         "REGISTERED tool the API can dispatch",
         layers_is_a_gate_step)


# --------------------------------------------------------------- item 1

def layers_verdict():
    """The model's verdicts on the sample findings."""
    lines = []
    ok = True

    model = ev.run_model(FINDINGS, require=ev.DECOMPILED)
    lines.append(ev.format_report(model))
    by_id = dict((n["id"], n) for n in model["findings"])

    def want(fid, assertable, why):
        nonlocal ok
        n = by_id.get(fid)
        if n is None:
            lines.append("FAIL: no entry for %r" % fid)
            ok = False
            return
        if bool(n["assertable"]) != assertable:
            lines.append("FAIL: %s: assertable=%s, expected %s (%s)"
                         % (fid, n["assertable"], assertable, why))
            ok = False
        else:
            lines.append("%s -> assertable=%s (%s)"
                         % (fid, n["assertable"], why))

    want("f-decompiled-fact", True,
         "a DECOMPILED finding may assert a fact, and it is at the "
         "required layer")
    want("f-bytes", True, "a BYTES finding is the strongest layer")
    want("f-heuristic-fact", False,
         "a HEURISTIC finding may not assert a fact")
    want("f-model-fact", False,
         "a MODEL finding is a hypothesis, never a fact")
    want("f-decompiled-name", False,
         "a DECOMPILED finding may not assert a NAME -- the name is the "
         "decompiler's guess")
    want("f-refuted", False,
         "the check REFUTED it, so its confidence is 0 and it may not "
         "be asserted")

    # The confidence must be DERIVED, not asserted.
    if by_id["f-decompiled-fact"]["confidence"] != ev.confidence_for(
            ev.DECOMPILED, True):
        lines.append("FAIL: the DECOMPILED confidence is not the derived "
                     "one")
        ok = False
    if by_id["f-refuted"]["confidence"] != 0.0:
        lines.append("FAIL: a refuted finding's confidence is %r, not 0"
                     % by_id["f-refuted"]["confidence"])
        ok = False
    else:
        lines.append("a refuted finding's confidence is 0")

    # A hand-set confidence must be REJECTED.
    tampered = dict(FINDINGS[0])
    tampered["confidence"] = 0.99
    tok, tprobs, tnorm = ev.validate_finding(tampered, ev.DECOMPILED)
    if tok:
        lines.append("FAIL: a finding with a hand-set confidence of 0.99 "
                     "was accepted")
        ok = False
    else:
        lines.append("a hand-set confidence of 0.99 is rejected: %s"
                     % tprobs[0][:110])

    # A finding with no layer must be rejected.
    nolayer = dict(FINDINGS[0])
    nolayer.pop("layer")
    nok, nprobs, _nn = ev.validate_finding(nolayer, ev.DECOMPILED)
    if nok:
        lines.append("FAIL: a finding with no layer was accepted")
        ok = False
    else:
        lines.append("a finding with no layer is rejected: %s"
                     % nprobs[0][:110])

    # The model as a whole is not ok -- some findings are blocked.
    if model["ok"]:
        lines.append("FAIL: the model says ok, but it holds blocked "
                     "findings")
        ok = False
    else:
        lines.append("the model is not ok, correctly: %d finding(s) are "
                     "blocked" % len(model["blocked"]))

    return ok, "\n".join(lines)


# --------------------------------------------------------------- item 2

def _load(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def layers_has_teeth():
    """Revert the property in a COPY and require the model to exhibit it."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g3-evidence-layers-teeth-")
    try:
        src = open(ev.__file__, encoding="utf-8").read()

        # -- revert 1: the layer is ignored ------------------------------
        r1 = src.replace(
            "    if claim_type == \"fact\":\n"
            "        return layer in (BYTES, DISASSEMBLY, IR, DECOMPILED)\n"
            "    if claim_type == \"name\":\n"
            "        return layer in (BYTES, DISASSEMBLY, IR)\n"
            "    if claim_type == \"intent\":\n"
            "        return layer in (BYTES, DISASSEMBLY)\n",
            "    if claim_type in (\"fact\", \"name\", \"intent\"):\n"
            "        return True\n")
        if r1 == src:
            lines.append("FAIL: revert 1 did not match -- the layer rules "
                         "have changed shape")
            return False, "\n".join(lines)
        p1 = os.path.join(tmp, "ignores_layer.py")
        open(p1, "w").write(r1)
        m1 = _load(p1, "layers_ignores_layer")
        # NO required layer here, so the ONLY thing that can block the
        # finding is the layer's own rule about what it may assert.
        l1 = m1.run_model(FINDINGS, require=None)
        by_id = dict((n["id"], n) for n in l1["findings"])
        lines.append("revert 1 (ignore the layer): f-decompiled-name -> "
                     "assertable=%s" % by_id["f-decompiled-name"]["assertable"])
        lines.append("revert 1 (ignore the layer): f-model-fact -> "
                     "assertable=%s" % by_id["f-model-fact"]["assertable"])
        if not by_id["f-decompiled-name"]["assertable"]:
            lines.append("FAIL: the reverted model still blocked a "
                         "DECOMPILED finding from asserting a NAME -- "
                         "the revert did not remove the property")
            return False, "\n".join(lines)
        lines.append("  the reverted model let a DECOMPILED-layer "
                     "finding assert a NAME -- that is the defect")

        # -- revert 2: the confidence is free-floating --------------------
        r2 = src.replace(
            "        elif abs(float(given) - derived) > 1e-9:\n",
            "        elif False:\n")
        if r2 == src:
            lines.append("FAIL: revert 2 did not match -- the confidence "
                         "check has changed shape")
            return False, "\n".join(lines)
        p2 = os.path.join(tmp, "free_confidence.py")
        open(p2, "w").write(r2)
        m2 = _load(p2, "layers_free_confidence")
        tampered = dict(FINDINGS[0])
        tampered["confidence"] = 0.99
        tok, tprobs, _t = m2.validate_finding(tampered, m2.DECOMPILED)
        lines.append("revert 2 (free confidence): a 0.99 confidence on a "
                     "DECOMPILED finding -> accepted=%s" % tok)
        if not tok:
            lines.append("FAIL: the reverted model still rejected the "
                         "hand-set confidence -- the revert did not remove "
                         "the property")
            return False, "\n".join(lines)
        lines.append("  the reverted model accepted a hand-set confidence "
                     "-- that is the defect")

        # -- revert 3: the required layer is ignored ----------------------
        r3 = src.replace(
            "        if LAYER_INDEX[layer] > LAYER_INDEX.get(require, len(LAYERS)):\n",
            "        if False:\n")
        if r3 == src:
            lines.append("FAIL: revert 3 did not match -- the required "
                         "layer check has changed shape")
            return False, "\n".join(lines)
        p3 = os.path.join(tmp, "ignores_required.py")
        open(p3, "w").write(r3)
        m3 = _load(p3, "layers_ignores_required")
        # The required layer is IR here, and the target finding is a
        # HYPOTHESIS at a HEURISTIC layer: the layer's own rule permits
        # a hypothesis at ANY layer, so only the required-layer rule can
        # block it.
        l3 = m3.run_model(FINDINGS, require=m3.IR)
        by_id3 = dict((n["id"], n) for n in l3["findings"])
        lines.append("revert 3 (ignore the required layer): "
                     "f-weak-hypothesis -> assertable=%s"
                     % by_id3["f-weak-hypothesis"]["assertable"])
        if not by_id3["f-weak-hypothesis"]["assertable"]:
            lines.append("FAIL: the reverted model still blocked the "
                         "below-layer finding -- the revert did not "
                         "remove the property")
            return False, "\n".join(lines)
        lines.append("  the reverted model asserted a finding below the "
                     "required layer -- that is the defect")

        # -- and the LIVE model must still hold all three ------------------
        live = ev.run_model(FINDINGS, require=ev.DECOMPILED)
        live_by_id = dict((n["id"], n) for n in live["findings"])
        for fid, expect in (("f-model-fact", False),
                            ("f-heuristic-fact", False),
                            ("f-decompiled-name", False),
                            ("f-refuted", False),
                            ("f-decompiled-fact", True),
                            ("f-bytes", True)):
            if bool(live_by_id[fid]["assertable"]) != expect:
                lines.append("FAIL: the live model's %s is assertable=%s, "
                             "expected %s" % (fid,
                                              live_by_id[fid]["assertable"],
                                              expect))
                return False, "\n".join(lines)
        lines.append("the live model holds all three properties")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 3

def layers_is_a_gate_step():
    """The model must be a REGISTERED tool the API can dispatch."""
    lines = []
    base = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    sys.path.insert(0, base)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g3.evidence_layers")
    if tool is None:
        return False, ("the evidence model is not a registered tool: "
                       "g3.evidence_layers is not in the registry")
    lines.append("the tool is registered: %s (gate %s)"
                 % (tool.tool_id, tool.gate))
    if tool.gate != "G3":
        lines.append("FAIL: the tool's gate is %r, expected G3" % tool.gate)
        return False, "\n".join(lines)
    if tool.adapter is None:
        lines.append("FAIL: the tool has no adapter, so the API cannot "
                     "dispatch it")
        return False, "\n".join(lines)
    lines.append("the tool has an adapter, so the API can dispatch it")

    import inspect
    src = inspect.getsource(tool.adapter)
    if "shell=True" in src:
        lines.append("FAIL: the adapter uses shell=True")
        return False, "\n".join(lines)
    lines.append("the adapter builds a bounded argv and uses no shell")

    tmp = tempfile.mkdtemp(prefix="g3-evidence-layers-api-")
    try:
        findings_path = os.path.join(tmp, "findings.json")
        with open(findings_path, "w") as fh:
            json.dump(FINDINGS, fh)
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        res = tool.adapter(tool, {"findings": findings_path,
                                   "require": ev.DECOMPILED},
                           {"path": work("samples")}, outdir)
        lines.append("the adapter returned: %s"
                     % json.dumps(res, sort_keys=True)[:500])
        receipt = os.path.join(outdir, "g3-evidence-layers.json")
        if not os.path.isfile(receipt):
            lines.append("FAIL: the adapter wrote no JSON receipt")
            return False, "\n".join(lines)
        with open(receipt) as fh:
            model = json.load(fh)
        if len(model.get("findings", [])) != len(FINDINGS):
            lines.append("FAIL: the receipt holds %d findings, expected %d"
                         % (len(model.get("findings", [])), len(FINDINGS)))
            return False, "\n".join(lines)
        lines.append("the adapter wrote a model with %d findings"
                     % len(model["findings"]))

        # The Android gate runner must run the model, or it is a script
        # nobody calls -- documentation, not a gate.
        runner = os.path.join(base, "tools", "run_android_gates.sh")
        if not os.path.exists(runner):
            lines.append("FAIL: the Android gate runner is missing: %s"
                         % runner)
            return False, "\n".join(lines)
        with open(runner) as fh:
            body = fh.read()
        if "g3_evidence_layers.py" not in body:
            lines.append("FAIL: the Android gate runner does not run the "
                         "evidence model")
            return False, "\n".join(lines)
        lines.append("the Android gate runner runs the evidence model")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
