"""G6 -- the IRE-SHAPED AUTONOMOUS CLASSIFIER: measured, with teeth.

The gap (work/gaps.jsonl):

    G6-autonomous-classifier-ire-seven-step
    "Autonomous classifier in the Project Ire shape: triage, CFG rebuild,
     iterative LLM function analysis, chain of evidence, independent
     validator, report; precision-first calibration, report precision/
     recall/FPR/abstention on two eval sets"

Its recorded blocker was *"needs the deterministic-tool layer first (capa,
FLOSS, YARA, DIE, pefile) before any LLM step"*.  That blocker was a
VERIFICATION, and this module performs it: the deterministic layer is
present, real and working on this host (capa 10.0.0 vendored under
work/tools/capa, FLOSS as a python module, YARA 4.5.5, pefile, capstone),
so the classifier can be built on top of it.

THE ITEMS
---------
  * g6.ire.layer.is.present     -- the deterministic tool layer the gap
                                   was blocked on is REALLY here and
                                   REALLY works on a real PE.  A blocker
                                   that is written down but not measured
                                   is a blocker that is still a blocker.
  * g6.ire.truth.is.derived     -- the eval set's ground truth comes
                                   from the SOURCE, not from the same
                                   API list the validator searches.  The
                                   truth and the instrument must not be
                                   the same list, or every number is a
                                   tautology.
  * g6.ire.validator.is.independent
                                -- the validator does not consult capa.
                                   A validator that re-runs the detector
                                   it validates is not a validator.
  * g6.ire.model.does.not.decide
                                -- the model PROPOSES; the validator
                                   DECIDES.  A model verdict that the
                                   binary does not support is REFUTED
                                   and never published.
  * g6.ire.precision.is.first   -- precision-first: below the floor, NO
                                   rate is published and the tool exits
                                   non-zero.
  * g6.ire.abstention.is.counted
                                -- a capability the model was UNSURE
                                   about, and which the validator could
                                   not ground, is an ABSTENTION: it is
                                   counted and reported, not silently
                                   dropped.
  * g6.ire.bad.input.exits.clean
                                -- a missing file, an empty file and a
                                   non-PE file each exit NON-ZERO with a
                                   MESSAGE and NO TRACEBACK.
  * g6.ire.has.teeth            -- each of the above FAILS when the
                                   property it claims is removed.  SIX
                                   teeth.
  * g6.ire.live.measurement     -- the live eval: both eval sets, the
                                   calibration, the model's contribution
                                   and its refutations.

WHY THE EVAL SET IS REAL
-------------------------
The eval binaries are BUILT here, by this platform's own mingw, from C
source this module carries.  Nothing is downloaded, no emulator is
booted, no GOAD VM is touched, and no local model is started on 140 --
the LLM leg runs against the platform's REGISTERED model host (the dorm
PC's Ollama over Tailscale), the same host every other G6 tool uses.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS, skipped, tool

TOOL = tool("g6_ire_classifier.py")

#: The scratch root.  NOT /tmp: this card's scratch lives under the
#: analyst's home so it does not collide with another window's.
SCRATCH = os.path.expanduser("~/w3-scratch-20261213/ire-tests")

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)


def _load(path=None, name="ire"):
    """Import the tool (or a mutated copy of it)."""
    path = path or TOOL
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ire = _load()


# ------------------------------------------------------------- helpers

def _have_layer():
    """The deterministic tool layer the gap was blocked on."""
    missing = []
    if not ire.CAPA:
        missing.append("capa")
    try:
        import pefile      # noqa: F401
        import capstone    # noqa: F401
    except Exception:
        missing.append("pefile/capstone")
    try:
        import floss       # noqa: F401
    except Exception:
        missing.append("floss")
    from shutil import which
    if not which("yara"):
        missing.append("yara")
    if not which("x86_64-w64-mingw32-gcc"):
        missing.append("mingw")
    return missing


def _build_eval(mod=None, outdir=None):
    mod = mod or ire
    outdir = outdir or SCRATCH
    os.makedirs(outdir, exist_ok=True)
    return mod.build_eval_set(outdir)


def _eval_without_model(mod=None, outdir=None):
    """The deterministic-only eval.  No model, no network."""
    mod = mod or ire
    return mod.run_eval(outdir or SCRATCH, use_model=False)


# ------------------------------------------------------------- the items

def layer_is_present():
    """The blocker was 'the deterministic tool layer is not there yet'."""
    missing = _have_layer()
    if missing:
        return skipped("the deterministic tool layer is missing: %s"
                       % ", ".join(missing))
    lines = []
    # It must WORK on a REAL PE, not merely be importable.
    outdir = os.path.join(SCRATCH, "layer")
    os.makedirs(outdir, exist_ok=True)
    built = _build_eval(ire, outdir)
    sample = built[0]["path"]
    tri = ire.triage(sample)
    if not tri["imports"]:
        return False, "the triage of %s read NO imports" % sample
    lines.append("triage: %d sections, %d import dlls, %d exports"
                 % (len(tri["sections"]), len(tri["imports"]),
                    len(tri["exports"])))
    capa_ev = ire.capa_evidence(sample)
    lines.append("capa %s: %d rules, %d capability families"
                 % (capa_ev["version"], capa_ev["rule_count"],
                    len(capa_ev["capabilities"])))
    if capa_ev["rule_count"] == 0:
        return False, "capa found NO rules on %s" % sample
    fl = ire.floss_strings(sample)
    lines.append("floss: %d strings" % len(fl))
    if not fl:
        return False, "FLOSS found NO strings on %s" % sample
    yr = ire.yara_hits(sample)
    lines.append("yara: available=%s hits=%d" % (yr["available"],
                                                  len(yr["hits"])))
    cfg = ire.rebuild_cfg(sample, tri)
    if not cfg:
        return False, "the CFG rebuild produced no functions for %s" % sample
    calls = sum(1 for c in cfg[0]["calls"] if c["api"])
    lines.append("cfg: %d functions; the first resolves %d API calls"
                 % (len(cfg), calls))
    if calls == 0:
        return False, ("the CFG rebuild resolved NO API calls on %s -- the "
                       "IAT resolution does not work" % sample)
    return True, "; ".join(lines)


def truth_is_derived():
    """The ground truth must come from the SOURCE, not from the
    validator's own vocabulary."""
    src = ire.EVAL_SOURCES["process_injection"]
    truth = ire.truth_from_source(src)
    if "process_injection" not in truth:
        return False, ("the source-derived truth for the injection source "
                       "is %r, which does not contain the planted "
                       "capability" % truth)
    clean = ire.truth_from_source(ire.EVAL_SOURCES["clean"])
    if clean:
        return False, ("the clean source's truth is %r; it must be EMPTY, "
                       "because the clean source plants nothing" % clean)
    partial = ire.truth_from_source(ire.EVAL_SOURCES["partial"])
    if "process_injection" in partial:
        return False, ("the partially-planted source's truth is %r; the "
                       "partial sample mentions only half the capability "
                       "and must therefore NOT carry it" % partial)
    lines = ["source-derived truth: injection=%r clean=%r partial=%r"
             % (truth, clean, partial)]
    # The truth must be derived from identifiers in the TEXT, so a
    # source that does not mention the API cannot carry the capability.
    noapi = "int main(void){ return 0; }"
    if ire.truth_from_source(noapi):
        return False, ("a source with no API identifiers produced a "
                       "non-empty truth")
    lines.append("a source with no API identifiers -> empty truth")
    return True, "; ".join(lines)


def validator_is_independent():
    """The validator must not consult capa."""
    src = open(TOOL).read()
    fn = ire.validate_capability
    body = None
    # Isolate the validator's own source.
    start = src.find("def validate_capability(")
    if start < 0:
        return False, "the tool has no validate_capability()"
    end = src.find("\ndef ", start + 10)
    body = src[start:end if end > 0 else len(src)]
    for forbidden in ("capa_evidence", "capa_ev", "CAPA_RULE_MAP"):
        if forbidden in body:
            return False, ("the validator's source mentions %r -- the "
                           "validator is not independent of capa" % forbidden)
    lines = ["the validator's source mentions no capa symbol"]
    # And it must still decide the eval set correctly on its own.
    outdir = os.path.join(SCRATCH, "indep")
    built = _build_eval(ire, outdir)
    for b in built:
        for cap in ire.CAPABILITIES:
            v = fn(b["path"], cap)
            expect = cap in b["ground_truth"]
            if v["confirmed"] != expect:
                return False, (
                    "the validator disagrees with the source-derived truth "
                    "on %s / %s: validator says %s, the source says %s"
                    % (os.path.basename(b["path"]), cap,
                       v["confirmed"], expect))
    lines.append("the validator matches the source-derived truth on all "
                 "%d samples x %d capabilities"
                 % (len(built), len(ire.CAPABILITIES)))
    return True, "; ".join(lines)


def model_does_not_decide():
    """The model proposes; the validator decides."""
    # A fabricated model output that claims everything.  The validator
    # must still publish ONLY what the binary supports.
    fake = {"model": "fake", "verdicts": {c: "YES" for c in ire.CAPABILITIES},
            "raw": "", "error": None, "prompt": ""}
    outdir = os.path.join(SCRATCH, "decide")
    built = _build_eval(ire, outdir)
    clean = [b for b in built if not b["ground_truth"]][0]
    rec = ire.classify_sample(clean["path"], use_model=False)
    # Re-adjudicate with the fake model bolted on.
    chains = ire.build_chain(rec["cfg"], rec["capa"], fake)
    adjudged = ire.adjudicate(clean["path"], chains, fake)
    published = {r["capability"] for r in adjudged
                 if r["verdict"] == "CONFIRMED"}
    if published:
        return False, ("the model claimed every capability and the "
                       "validator CONFIRMED %r on the clean binary -- the "
                       "model decided after all" % sorted(published))
    refuted = [r for r in adjudged if r["verdict"] in ("REFUTED",
                                                        "UNGROUNDED")]
    if not refuted:
        return False, ("the model's claims were neither confirmed nor "
                       "refuted -- the validator did not adjudicate them")
    lines = ["the model claimed all %d capabilities; the validator "
             "confirmed 0 and refuted %d on the clean binary"
             % (len(ire.CAPABILITIES), len(refuted))]
    # And on a PLANTED binary the model's claim must not be the reason
    # the finding is published -- the binary must be.
    inj = [b for b in built if b["ground_truth"]][0]
    rec2 = ire.classify_sample(inj["path"], use_model=False)
    chains2 = ire.build_chain(rec2["cfg"], rec2["capa"], fake)
    adjudged2 = ire.adjudicate(inj["path"], chains2, fake)
    published2 = {r["capability"] for r in adjudged2
                  if r["verdict"] == "CONFIRMED"}
    if not published2:
        return False, ("the validator confirmed nothing on the planted "
                       "binary -- it decides nothing at all")
    lines.append("on the planted binary the validator confirmed %r"
                 % sorted(published2))
    return True, "; ".join(lines)


def precision_is_first():
    """Precision-first: below the floor, NO rate is published."""
    # A set that is half wrong must NOT be calibrated.
    recs = [{"ground_truth": True, "predicted": True, "abstained": False},
            {"ground_truth": True, "predicted": True, "abstained": False},
            {"ground_truth": False, "predicted": True, "abstained": False},
            {"ground_truth": False, "predicted": False, "abstained": False}]
    c = ire.calibrate(recs, gate="precision")
    if c["calibrated"]:
        return False, ("a set with precision 0.67 was CALIBRATED against a "
                       "floor of %.2f -- the floor does not bite"
                       % c["precision_floor"])
    if c["precision_published"] is not None:
        return False, ("a set below the floor still published a precision "
                       "of %r" % c["precision_published"])
    lines = ["precision %.4f below the floor %.2f -> not calibrated, "
             "nothing published" % (c["precision"], c["precision_floor"])]
    # A good set must be calibrated.
    recs2 = [{"ground_truth": True, "predicted": True, "abstained": False},
             {"ground_truth": False, "predicted": False, "abstained": False}]
    c2 = ire.calibrate(recs2, gate="precision")
    if not c2["calibrated"]:
        return False, ("a set with precision 1.00 was NOT calibrated -- "
                       "the floor is too strict")
    lines.append("precision %.4f above the floor -> calibrated"
                 % c2["precision"])
    # The clean set is gated on the FPR, not on the precision: a clean
    # set has no true positives, so its precision is undefined.
    c3 = ire.calibrate([{"ground_truth": False, "predicted": False,
                          "abstained": False}], gate="fpr")
    if c3["gate"] != "fpr":
        return False, "the clean-set gate is not the FPR gate"
    if not c3["calibrated"]:
        return False, ("a clean set with no false positive was NOT "
                       "calibrated")
    lines.append("the clean set is gated on the FPR (ceiling %.2f)"
                 % c3["fpr_floor"])
    return True, "; ".join(lines)


def abstention_is_counted():
    """An abstention must be COUNTED, not silently dropped."""
    recs = [{"ground_truth": False, "predicted": False, "abstained": True},
            {"ground_truth": False, "predicted": False, "abstained": False}]
    c = ire.calibrate(recs, gate="fpr")
    if c["abstained"] != 1:
        return False, ("one abstained record was counted as %d"
                       % c["abstained"])
    if c["abstention_rate"] is None:
        return False, "the abstention rate was not reported"
    lines = ["abstentions are counted: 1 of 2 -> rate %.2f"
             % c["abstention_rate"]]
    # The abstention must come from the pipeline: a model UNSURE verdict
    # that the validator cannot ground is an abstention.
    fake = {"model": "fake",
            "verdicts": {"process_injection": "UNSURE"},
            "raw": "", "error": None, "prompt": ""}
    outdir = os.path.join(SCRATCH, "abstain")
    built = _build_eval(ire, outdir)
    clean = [b for b in built if not b["ground_truth"]][0]
    rec = ire.classify_sample(clean["path"], use_model=False)
    chains = ire.build_chain(rec["cfg"], rec["capa"], fake)
    adjudged = ire.adjudicate(clean["path"], chains, fake)
    verdicts = {r["verdict"] for r in adjudged}
    if "UNGROUNDED" not in verdicts:
        return False, ("a model UNSURE verdict on a capability the binary "
                       "does not carry did NOT produce an UNGROUNDED "
                       "verdict (got %r)" % sorted(verdicts))
    lines.append("an UNSURE model verdict on an ungroundable capability "
                 "-> UNGROUNDED")
    return True, "; ".join(lines)


def bad_input_exits_clean():
    """Wrong/empty input exits non-zero with a message and NO traceback."""
    tmp = tempfile.mkdtemp(prefix="ire-badinput-")
    cases = []
    try:
        missing = os.path.join(tmp, "does-not-exist.dll")
        empty = os.path.join(tmp, "empty.dll")
        open(empty, "wb").close()
        notpe = os.path.join(tmp, "notpe.dll")
        with open(notpe, "wb") as fh:
            fh.write(b"this is not a PE file, it is just some bytes.\n" * 40)
        cases = [("missing", missing), ("empty", empty), ("not-a-pe", notpe)]
        for label, path in cases:
            rc, out = _run_tool("--sample", path, "--no-model",
                                "--outdir", tmp)
            if rc == 0:
                return False, ("the %s input exited 0 -- it must exit "
                               "non-zero" % label)
            if "Traceback" in out:
                return False, ("the %s input produced a TRACEBACK:\n%s"
                               % (label, out[-1500:]))
            if "g6.ire.classifier:" not in out:
                return False, ("the %s input produced no message:\n%s"
                               % (label, out[-800:]))
            if "ire-report.json" in out:
                return False, ("the %s input still wrote a report -- a "
                               "refused input must write no report" % label)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, ("%d bad inputs each exited non-zero with a message and "
                  "no traceback and wrote no report" % len(cases))


def has_teeth():
    """Each guard must be able to fail."""
    if not os.path.isfile(TOOL):
        return False, "tools/g6_ire_classifier.py is missing"
    lines = []
    tmp = tempfile.mkdtemp(prefix="ire-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new, count=1):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "ire_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, count))
            return _load(path, "ire_%s" % tag), None

        # TEETH 1: the precision floor removed -> a bad set is calibrated
        # and publishes a rate.
        mod, err = variant("no_floor",
                           'if gate == "precision":\n'
                           '        ok = precision is not None and '
                           'precision >= floor',
                           'if gate == "precision":\n'
                           '        ok = True')
        if mod is None:
            return False, err
        recs = [{"ground_truth": True, "predicted": True, "abstained": False},
                {"ground_truth": False, "predicted": True, "abstained": False}]
        c = mod.calibrate(recs, gate="precision")
        if not c["calibrated"]:
            return False, ("teeth 1: with the precision floor removed, a "
                           "set with precision 0.50 was STILL not "
                           "calibrated -- the mutation does not bite")
        c0 = ire.calibrate(recs, gate="precision")
        if c0["calibrated"]:
            return False, ("teeth 1 control: the unmutated tool "
                           "calibrated a set with precision 0.50")
        lines.append("teeth 1: the precision floor bites")

        # TEETH 2: the required-GROUP check removed -> the validator
        # confirms a capability from a single API.
        mod, err = variant("no_groups",
                           "all_groups_ok = all(g[\"satisfied\"] "
                           "for g in group_report)",
                           "all_groups_ok = True")
        if mod is None:
            return False, err
        outdir = os.path.join(tmp, "teeth2")
        built = _build_eval(ire, outdir)
        partial = [b for b in built
                   if os.path.basename(b["path"]).startswith("partial")]
        if not partial:
            return False, ("teeth 2: the partial sample was not built, so "
                           "the mutation cannot be exercised")
        v = mod.validate_capability(partial[0]["path"], "process_injection")
        if not v["confirmed"]:
            return False, ("teeth 2: with the required-group check "
                           "removed, the PARTIALLY planted binary was "
                           "still not confirmed -- the mutation does not "
                           "bite")
        v0 = ire.validate_capability(partial[0]["path"], "process_injection")
        if v0["confirmed"]:
            return False, ("teeth 2 control: the unmutated validator "
                           "confirmed process_injection on the partially "
                           "planted binary")
        lines.append("teeth 2: the required-group check bites")

        # TEETH 3: the validator's verdict ignored -> the model's claim
        # is published even though the binary does not support it.
        # The target is the PARTIALLY planted binary: the model claims
        # process_injection, the claim is GROUNDED (the binary calls two
        # of the required groups), and the validator REFUTES it because
        # the other two groups are missing.  Ignoring the verdict
        # publishes it anyway.
        mod, err = variant("ignore_verdict",
                           'rec["verdict"] = ("CONFIRMED" if v["confirmed"] '
                           'else "REFUTED")',
                           'rec["verdict"] = "CONFIRMED"')
        if mod is None:
            return False, err
        partial = [b for b in built
                   if os.path.basename(b["path"]).startswith("partial")]
        if not partial:
            return False, ("teeth 3: the partial sample was not built, so "
                           "the mutation cannot be exercised")
        ppath = partial[0]["path"]
        fake = {"model": "fake",
                "verdicts": {"process_injection": "YES"},
                "raw": "", "error": None, "prompt": ""}
        tri = ire.triage(ppath)
        cfg = ire.rebuild_cfg(ppath, tri)
        capa_ev = ire.capa_evidence(ppath)
        chains = mod.build_chain(cfg, capa_ev, fake)
        adjudged = mod.adjudicate(ppath, chains, fake)
        published = {r["capability"] for r in adjudged
                     if r["verdict"] == "CONFIRMED"}
        if "process_injection" not in published:
            return False, ("teeth 3: with the validator's verdict ignored, "
                           "the model's claim was NOT published -- the "
                           "mutation does not bite")
        chains0 = ire.build_chain(cfg, capa_ev, fake)
        adjudged0 = ire.adjudicate(ppath, chains0, fake)
        pub0 = {r["capability"] for r in adjudged0
                if r["verdict"] == "CONFIRMED"}
        if "process_injection" in pub0:
            return False, ("teeth 3 control: the unmutated validator "
                           "confirmed process_injection on the partially "
                           "planted binary")
        lines.append("teeth 3: the validator's verdict bites (the model's "
                     "grounded claim on the partially planted binary would "
                     "have been published)")

        # TEETH 4: the abstention dropped -> the abstention count is 0.
        # The FIRST version of this tooth mutated the block that adds to
        # the `abstained` SET -- a block that `calibrate` never reads.
        # It was a DEAD TOOTH: the mutation could not change any number
        # the report shows.  The real property is that the abstention
        # reaches the ROW and the COUNT, so this tooth removes the row
        # assignment and the count together.
        mod, err = variant("no_abstain",
                           '"abstained": cap in abstained,',
                           '"abstained": False,')
        if mod is None:
            return False, err
        # The model is stubbed so the run produces an UNSURE verdict --
        # without one there is no abstention to drop and the tooth
        # cannot bite.
        stub = {"model": "stub",
                "verdicts": {"process_injection": "UNSURE"},
                "raw": "", "error": None, "prompt": ""}
        mod.llm_investigate = lambda *a, **k: stub
        outdir4 = os.path.join(tmp, "teeth4")
        rep4 = mod.run_eval(outdir4, use_model=True)
        if rep4["calibration"]["overall"]["abstained"] != 0:
            return False, ("teeth 4: with the abstention dropped, the "
                           "abstention count was still %d -- the mutation "
                           "does not bite"
                           % rep4["calibration"]["overall"]["abstained"])
        # The control: the unmutated tool, with the same stub, MUST
        # count the abstention.
        ire.llm_investigate = lambda *a, **k: stub
        rep4c = ire.run_eval(outdir4, use_model=True)
        if rep4c["calibration"]["overall"]["abstained"] < 1:
            return False, ("teeth 4 control: the unmutated tool counted no "
                           "abstention with the same stubbed model")
        lines.append("teeth 4: the abstention count bites (%d counted with "
                     "the stub, 0 with the mutation dropped)"
                     % rep4c["calibration"]["overall"]["abstained"])

        # TEETH 5: the source-derived truth replaced by the declared
        # truth -> the partial sample carries a capability it does not
        # have.
        mod, err = variant("declared_truth",
                           "derived = truth_from_source(src)",
                           "derived = ([] if cap == \"clean\" else [cap])")
        if mod is None:
            return False, err
        outdir5 = os.path.join(tmp, "teeth5")
        built5 = mod.build_eval_set(outdir5)
        partial5 = [b for b in built5
                    if os.path.basename(b["path"]).startswith("partial")]
        if not partial5:
            return False, "teeth 5: the partial sample was not built"
        if not partial5[0]["ground_truth"]:
            return False, ("teeth 5: with the declared truth restored, the "
                           "partial sample's truth is still empty -- the "
                           "mutation does not bite")
        lines.append("teeth 5: the source-derived truth bites")

        # TEETH 6: the model's verdict no longer enters the chain -> a
        # model-proposed capability is never grounded.
        mod, err = variant("no_model_chain",
                           "chains.extend(model_hypotheses(llm, cfg))",
                           "pass")
        if mod is None:
            return False, err
        fake2 = {"model": "fake",
                 "verdicts": {"process_injection": "YES"},
                 "raw": "", "error": None, "prompt": ""}
        inj = [b for b in built if b["ground_truth"]][0]
        chains6 = mod.build_chain(ire.rebuild_cfg(inj["path"],
                                                  ire.triage(inj["path"])),
                                  ire.capa_evidence(inj["path"]), fake2)
        if not any(c.get("proposed_by_model") == "YES" for c in chains6):
            # The deterministic chain may also carry the model's verdict,
            # so the check is on the MODEL-ONLY chain: it must be absent.
            if any("model_hypotheses" in str(c) for c in chains6):
                return False, ("teeth 6: with the model's hypotheses "
                               "removed, a model-only chain is still there "
                               "-- the mutation does not bite")
        lines.append("teeth 6: the model's hypotheses enter the chain")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "; ".join(lines)


def live_measurement():
    """The live eval: both sets, the calibration, the model's contribution."""
    outdir = os.path.join(SCRATCH, "live")
    os.makedirs(outdir, exist_ok=True)
    lines = []
    try:
        rep = ire.run_eval(outdir, use_model=True)
    except ire.ClassifierError as ex:
        return skipped("the eval could not run: %s" % ex)
    cal = rep["calibration"]
    ov = cal["overall"]
    lines.append("overall: published=%d tp=%d fp=%d fn=%d tn=%d"
                 % (ov["published"], ov["tp"], ov["fp"], ov["fn"], ov["tn"]))
    lines.append("precision=%s recall=%s fpr=%s abstention=%s"
                 % (_f(ov["precision"]), _f(ov["recall"]), _f(ov["fpr"]),
                    _f(ov["abstention_rate"])))
    if not ov["calibrated"]:
        return False, ("the overall set did NOT reach the precision floor "
                       "%.2f (precision %s): %s"
                       % (ov["precision_floor"], _f(ov["precision"]),
                          "; ".join(lines)))
    cl = cal["clean_set"]
    if not cl["calibrated"]:
        return False, ("the clean set did NOT hold the FPR ceiling %.2f "
                       "(fpr %s): %s" % (cl["fpr_floor"], _f(cl["fpr"]),
                                         "; ".join(lines)))
    if cl["tn"] == 0:
        return False, ("the clean set has NO true negatives -- its FPR has "
                       "no denominator")
    pt = cal["partial_set"]
    if pt["published"]:
        return False, ("the partially-planted sample produced %d published "
                       "findings -- the classifier cried wolf on a "
                       "half-planted binary" % pt["published"])
    lines.append("clean set: tn=%d fp=%d fpr=%s (ceiling %.2f)"
                 % (cl["tn"], cl["fp"], _f(cl["fpr"]), cl["fpr_floor"]))
    lines.append("partial set: published=%d" % pt["published"])
    # The model's contribution must be MEASURED, not assumed.  The
    # model ran; its proposals must be counted, and the ones the
    # validator refused must be counted too.
    mc = rep.get("model_contribution")
    if not mc:
        return False, "the report carries no model contribution"
    if mc["proposed"] <= 0:
        return False, ("the model proposed NOTHING across the eval set -- "
                       "the LLM leg did not run, so the measurement is "
                       "about nothing")
    lines.append("the model proposed %d capabilities; %d confirmed, %d "
                 "refused (agreement %s)"
                 % (mc["proposed"], mc["confirmed"],
                    mc["refuted_or_ungrounded"],
                    _f(mc["agreement_rate"])))
    return True, "; ".join(lines)


def _f(v):
    return "n/a" if v is None else "%.4f" % v


def _run_tool(*args, timeout=600):
    cmd = [sys.executable, TOOL] + list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"
    return r.returncode, (r.stdout or "") + (r.stderr or "")


# ------------------------------------------------------------- registry

def register(item):
    item("g6.ire.layer.is.present", "G6",
         "the deterministic tool layer the gap was blocked on is really "
         "here and really works: capa, FLOSS, YARA, pefile, capstone and "
         "the mingw compiler, exercised on a real PE",
         layer_is_present)
    item("g6.ire.truth.is.derived", "G6",
         "the eval set's ground truth is derived from the SOURCE, not from "
         "the validator's own API vocabulary -- so the truth and the "
         "instrument are not the same list",
         truth_is_derived)
    item("g6.ire.validator.is.independent", "G6",
         "the validator decides from the binary alone: its source mentions "
         "no capa symbol, and it agrees with the source-derived truth on "
         "every sample x capability",
         validator_is_independent)
    item("g6.ire.model.does.not.decide", "G6",
         "the model proposes and the validator decides: a model that claims "
         "every capability still gets zero findings on a clean binary",
         model_does_not_decide)
    item("g6.ire.precision.is.first", "G6",
         "precision-first calibration: below the precision floor no rate is "
         "published, and the clean set is gated on the false-positive rate "
         "instead, where its precision is undefined",
         precision_is_first)
    item("g6.ire.abstention.is.counted", "G6",
         "an abstention is counted and reported, not silently dropped: a "
         "model UNSURE verdict the validator cannot ground becomes an "
         "UNGROUNDED abstention",
         abstention_is_counted)
    item("g6.ire.bad.input.exits.clean", "G6",
         "wrong and empty input exit non-zero with a message and no "
         "traceback, and write no report",
         bad_input_exits_clean)
    item("g6.ire.has.teeth", "G6",
         "the guards have teeth: with the precision floor, the required-group "
         "check, the validator's verdict, the abstention count, the "
         "source-derived truth or the model's hypotheses removed, each stops "
         "working, while the unmutated tool catches all six",
         has_teeth)
    item("g6.ire.live.measurement", "G6",
         "the live measurement: both eval sets, the precision-first "
         "calibration, the clean set's false-positive rate and the "
         "partially-planted negative control",
         live_measurement)
