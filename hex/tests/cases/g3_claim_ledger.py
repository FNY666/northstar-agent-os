"""G3 -- the CLAIM LEDGER, and its teeth.

The gap (work/gaps.jsonl):

    G3-claim-ledger-verification-loop
    "Claim ledger: every agent claim about decompiled code is re-checked
     by tools (model proposes, tools decide); ledger records claim, check,
     verdict"

WHAT IS GUARDED
---------------
The rule is that the MODEL PROPOSES and the TOOL DECIDES.  The failure
this catches is a claim that nobody checked being written down as a
finding -- which is how a decompiler artefact, or a model's mistake,
becomes a statement about the app.

Three items:

  g3.claim.ledger.verdict      -- the ledger decides on the real sample,
                                  including a claim the tool REFUTES
  g3.claim.ledger.has.teeth    -- the ledger FAILS when the property it
                                  claims is removed
  g3.claim.ledger.is.a.gate.step -- the ledger is a REGISTERED tool the
                                  API can dispatch

THE TEETH (measured, and they are the whole point)
---------------------------------------------------
A ledger that merely records what the model said is not a ledger, it is
a transcript.  So the teeth item plants the three ways the property can
be lost and requires the ledger to NOTICE:

  1. THE MODEL'S ASSERTION IS OBEYED.  If the ledger copies `asserted`
     into the verdict, a wrong claim is CONFIRMED.  Reverted: the
     REFUTED verdicts become CONFIRMED, and the ledger's `ok` flips.
  2. AN UNCHECKABLE CLAIM IS CONFIRMED.  If an unknown check name, or a
     missing file, defaults to CONFIRMED, then a claim nobody checked
     is a claim that passed.  Reverted: the UNDETERMINED verdicts
     become CONFIRMED.
  3. A CONTROL THAT DECIDES NOTHING PASSES.  If the ledger says "the
     claim holds" when it compared NOTHING -- e.g. the file does not
     exist -- that is a control that verifies nothing reporting that it
     verified everything.  Reverted: a claim about a file that is not
     there is CONFIRMED instead of UNDETERMINED.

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

from _common import work, skipped                       # noqa: E402
import g3_claim_ledger as ledger_mod                     # noqa: E402


DECOMPILED = os.path.join(work("samples", "round4", "diva", "gates",
                                "sources", "jakhar", "aseem", "diva"))
SOURCE = os.path.join(work("samples", "round4", "diva", "diva-android",
                            "app", "src", "main", "java", "jakhar",
                            "aseem", "diva"))

# The claims the platform makes about the DIVA sample.  These are the
# real ones -- the hardcoded vendor key is in the decompiled code, and
# the NotesProvider file is constant-folded, not different.
REAL_CLAIMS = [
    {"id": "hc-secret",
     "claim": "HardcodeActivity compares the input against a hardcoded "
              "secret",
     "file": "HardcodeActivity.java",
     "check": "literal_present",
     "value": "vendorsecretkey",
     "asserted": "CONFIRMED"},
    {"id": "hc-no-secret",
     "claim": "HardcodeActivity holds no hardcoded secret",
     "file": "HardcodeActivity.java",
     "check": "literal_absent",
     "value": "vendorsecretkey",
     "asserted": "CONFIRMED"},
    {"id": "notes-folded",
     "claim": "NotesProvider differs from the upstream source beyond "
              "constant folding",
     "file": "NotesProvider.java",
     "check": "control_verdict_is",
     "value": "DIFFERENT",
     "asserted": "CONFIRMED"},
    {"id": "notes-verdict",
     "claim": "NotesProvider differs from the upstream source only by "
              "constant folding",
     "file": "NotesProvider.java",
     "check": "control_verdict_is",
     "value": "FOLDED",
     "asserted": "CONFIRMED"},
    {"id": "unknown-check",
     "claim": "something nobody knows how to check",
     "file": "HardcodeActivity.java",
     "check": "vibes",
     "asserted": "CONFIRMED"},
    {"id": "missing-file",
     "claim": "a claim about a file that is not there",
     "file": "NoSuchClass.java",
     "check": "literal_present",
     "value": "anything",
     "asserted": "CONFIRMED"},
]


def register(item):
    item("g3.claim.ledger.verdict",
         "G3 decompilation",
         "the claim ledger decides every claim with a tool: it CONFIRMS "
         "the claim the tool supports, REFUTES the ones the tool "
         "contradicts, and refuses to confirm a claim it cannot check",
         ledger_verdict)
    item("g3.claim.ledger.has.teeth",
         "G3 decompilation",
         "the claim ledger FAILS when the property it claims to check is "
         "removed -- obeying the model's assertion, defaulting an "
         "unchecked claim to CONFIRMED, and passing a control that "
         "compared nothing are all caught",
         ledger_has_teeth)
    item("g3.claim.ledger.is.a.gate.step",
         "G3 decompilation",
         "the claim ledger is a real gate step: it is a REGISTERED tool "
         "the API can dispatch",
         ledger_is_a_gate_step)


# ------------------------------------------------------- the synthetic tree

_SYNTH_CLASS = """package synthetic;

public class Widget {
    public void check(String s) {
        if (s.equals("s3cr3t")) {
            doWork(s);
        }
    }

    private void doWork(String s) {
    }
}
"""


def _synthetic_tree(tmp):
    """A tiny decompiled/source tree pair, so the teeth do not need the
    DIVA sample.

    Both sides hold the SAME class, so the control says MATCH -- a claim
    that the file differs from the source is REFUTED by the control.
    """
    dec = os.path.join(tmp, "synthetic-dec")
    src = os.path.join(tmp, "synthetic-src")
    for d in (dec, src):
        os.makedirs(os.path.join(d, "synthetic"), exist_ok=True)
        with open(os.path.join(d, "synthetic", "Widget.java"), "w") as fh:
            fh.write(_SYNTH_CLASS)
    return dec, src


def _synthetic_claims(src_tree):
    """Claims about the synthetic tree.

    `wrong-claim` is asserted CONFIRMED by the model and is FALSE: the
    literal IS in the file, so `literal_absent` refutes it.  It is the
    revert-1 target.
    """
    return [
        {"id": "right-claim",
         "claim": "the class holds the secret literal",
         "file": "synthetic/Widget.java",
         "check": "literal_present",
         "value": "s3cr3t",
         "asserted": "CONFIRMED"},
        {"id": "wrong-claim",
         "claim": "the class holds no secret literal",
         "file": "synthetic/Widget.java",
         "check": "literal_absent",
         "value": "s3cr3t",
         "asserted": "CONFIRMED"},
        {"id": "unknown-check",
         "claim": "a claim nobody knows how to check",
         "file": "synthetic/Widget.java",
         "check": "vibes",
         "asserted": "CONFIRMED"},
        {"id": "missing-file",
         "claim": "a claim about a file that is not there",
         "file": "NoSuchClass.java",
         "check": "literal_present",
         "value": "anything",
         "asserted": "CONFIRMED"},
    ]


# --------------------------------------------------------------- item 1

def ledger_verdict():
    """The ledger's verdicts on the real sample.

    SKIPPED, not failed, when the sample is not on this host: the DIVA
    sample is not part of the platform's committed material, and a
    missing sample is not a closure -- but it is also not a defect in
    the ledger.  The ledger's TEETH are still exercised on a synthetic
    tree, so the property is guarded on every host.
    """
    if not os.path.isdir(DECOMPILED):
        return skipped("the DIVA decompiled tree is not on this host: %s"
                       % DECOMPILED)
    if not os.path.isdir(SOURCE):
        return skipped("the DIVA upstream source tree is not on this "
                       "host: %s" % SOURCE)

    led = ledger_mod.run_ledger(REAL_CLAIMS, DECOMPILED, SOURCE)
    lines = [ledger_mod.format_report(led)]
    by_id = dict((e["id"], e) for e in led["claims"])

    ok = True

    def want(cid, verdict, why):
        nonlocal ok
        e = by_id.get(cid)
        if e is None:
            lines.append("FAIL: no ledger entry for %r" % cid)
            ok = False
            return
        if e["verdict"] != verdict:
            lines.append("FAIL: %s: verdict is %s, expected %s (%s)"
                         % (cid, e["verdict"], verdict, why))
            ok = False
        else:
            lines.append("%s -> %s (%s)" % (cid, verdict, why))

    # The claims the tools SUPPORT are confirmed.
    want("hc-secret", ledger_mod.CONFIRMED,
         "the literal is really in the decompiled file")
    want("notes-verdict", ledger_mod.CONFIRMED,
         "the control really says FOLDED for that file")

    # The claims the tools CONTRADICT are refuted -- this is the whole
    # point: the model asserted CONFIRMED and the tool overruled it.
    want("hc-no-secret", ledger_mod.REFUTED,
         "the literal IS in the file, so the model's assertion is wrong")
    want("notes-folded", ledger_mod.REFUTED,
         "the control says FOLDED, so the model's assertion is wrong")

    # The claims that CANNOT be checked are undetermined -- never
    # confirmed.
    want("unknown-check", ledger_mod.UNDETERMINED,
         "no such check exists, so nothing decided it")
    want("missing-file", ledger_mod.UNDETERMINED,
         "the file does not exist, so the check compared nothing")

    # Every claim that WAS decided must name the tool that decided it.
    # The unknown-check claim was decided by NOBODY, and saying so is the
    # point -- so it is the one entry allowed to have no decided_by.
    for e in led["claims"]:
        if e["id"] == "unknown-check":
            if e["decided_by"]:
                lines.append("FAIL: %s names a decider (%r) even though "
                             "no check knows how to check it"
                             % (e["id"], e["decided_by"]))
                ok = False
            continue
        if not e["decided_by"].startswith("tool:"):
            lines.append("FAIL: %s was decided by %r, not by a tool"
                         % (e["id"], e["decided_by"]))
            ok = False

    # The model disagreed with the tool on every claim it got wrong:
    # the two it asserted wrongly about facts, and the one it asserted
    # about something nobody could check.
    expect_dis = set(["hc-no-secret", "notes-folded", "missing-file"])
    if set(led["disagreements"]) != expect_dis:
        lines.append("FAIL: the disagreements are %s, expected %s"
                     % (led["disagreements"], sorted(expect_dis)))
        ok = False
    else:
        lines.append("the model disagreed with the tool on exactly the "
                     "three wrong claims: %s" % sorted(expect_dis))

    # The ledger is NOT ok, because not every claim is confirmed.
    if led["ok"]:
        lines.append("FAIL: the ledger says ok, but it holds refuted and "
                     "undetermined claims")
        ok = False
    else:
        lines.append("the ledger is not ok, correctly: it holds %d "
                     "refuted and %d undetermined claims"
                     % (len(led["refuted"]), len(led["undetermined"])))

    return ok, "\n".join(lines)


# --------------------------------------------------------------- item 2

def _copy_module(tmp, name="broken_ledger.py"):
    """Copy the ledger module so a revert never touches the live tool."""
    src = ledger_mod.__file__
    dst = os.path.join(tmp, name)
    shutil.copy(src, dst)
    return dst


def _load(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def ledger_has_teeth():
    """Revert the property in a COPY and require the ledger to notice.

    The teeth are exercised on a SYNTHETIC tree, so the property is
    guarded on every host -- including a host that does not have the
    DIVA sample.  The synthetic tree holds a class with a known literal
    and a known call, so the literal and call checks have something
    true to find and something false to find.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="g3-claim-ledger-teeth-")
    dec, src_tree = _synthetic_tree(tmp)
    claims = _synthetic_claims(src_tree)
    try:
        src = open(ledger_mod.__file__, encoding="utf-8").read()

        # -- revert 1: the ledger obeys the model's assertion -----------
        r1 = src.replace(
            "        if ok is None:\n"
            "            verdict = UNDETERMINED\n"
            "        elif ok:\n"
            "            verdict = CONFIRMED\n"
            "        else:\n"
            "            verdict = REFUTED\n",
            "        if asserted in VERDICTS:\n"
            "            verdict = asserted\n"
            "        elif ok is None:\n"
            "            verdict = UNDETERMINED\n"
            "        elif ok:\n"
            "            verdict = CONFIRMED\n"
            "        else:\n"
            "            verdict = REFUTED\n")
        if r1 == src:
            lines.append("FAIL: revert 1 did not match -- the ledger's "
                         "verdict rule has changed shape")
            return False, "\n".join(lines)
        p1 = os.path.join(tmp, "obeys_model.py")
        open(p1, "w").write(r1)
        m1 = _load(p1, "ledger_obeys_model")
        l1 = m1.run_ledger(claims, dec, src_tree)
        by_id = dict((e["id"], e) for e in l1["claims"])
        lines.append("revert 1 (obey the model): wrong-claim -> %s"
                     % by_id["wrong-claim"]["verdict"])
        if by_id["wrong-claim"]["verdict"] != m1.CONFIRMED:
            lines.append("FAIL: the reverted ledger did NOT obey the "
                         "model -- the revert did not remove the property, "
                         "so this control proves nothing")
            return False, "\n".join(lines)
        lines.append("  the reverted ledger confirmed a claim the tool "
                     "REFUTED -- that is the defect")

        # -- revert 2: an unchecked claim defaults to CONFIRMED ---------
        r2 = src.replace(
            "            entries.append({\n"
            "                \"id\": cid, \"claim\": claim.get(\"claim\", \"\"),\n"
            "                \"file\": claim.get(\"file\", \"\"), \"check\": check,\n"
            "                \"asserted\": asserted, \"verdict\": UNDETERMINED,\n",
            "            entries.append({\n"
            "                \"id\": cid, \"claim\": claim.get(\"claim\", \"\"),\n"
            "                \"file\": claim.get(\"file\", \"\"), \"check\": check,\n"
            "                \"asserted\": asserted, \"verdict\": CONFIRMED,\n")
        if r2 == src:
            lines.append("FAIL: revert 2 did not match -- the ledger's "
                         "unknown-check branch has changed shape")
            return False, "\n".join(lines)
        p2 = os.path.join(tmp, "unchecked_is_confirmed.py")
        open(p2, "w").write(r2)
        m2 = _load(p2, "ledger_unchecked_confirmed")
        l2 = m2.run_ledger(claims, dec, src_tree)
        by_id2 = dict((e["id"], e) for e in l2["claims"])
        lines.append("revert 2 (unchecked -> CONFIRMED): unknown-check -> %s"
                     % by_id2["unknown-check"]["verdict"])
        if by_id2["unknown-check"]["verdict"] != m2.CONFIRMED:
            lines.append("FAIL: the reverted ledger did NOT confirm an "
                         "uncheckable claim -- the revert did not remove "
                         "the property")
            return False, "\n".join(lines)
        lines.append("  the reverted ledger confirmed a claim nobody "
                     "checked -- that is the defect")

        # -- revert 3: a control that compared nothing passes -----------
        # The missing-file claim asks for a literal in a file that is not
        # there.  Revert the "could not run" path to a pass.
        r3 = src.replace(
            "        if ok is None:\n"
            "            verdict = UNDETERMINED\n",
            "        if ok is None:\n"
            "            verdict = CONFIRMED\n")
        if r3 == src:
            lines.append("FAIL: revert 3 did not match -- the ledger's "
                         "undetermined rule has changed shape")
            return False, "\n".join(lines)
        p3 = os.path.join(tmp, "vacuous_passes.py")
        open(p3, "w").write(r3)
        m3 = _load(p3, "ledger_vacuous_passes")
        l3 = m3.run_ledger(claims, dec, src_tree)
        by_id3 = dict((e["id"], e) for e in l3["claims"])
        lines.append("revert 3 (compared nothing -> CONFIRMED): "
                     "missing-file -> %s"
                     % by_id3["missing-file"]["verdict"])
        if by_id3["missing-file"]["verdict"] != m3.CONFIRMED:
            lines.append("FAIL: the reverted ledger did NOT confirm the "
                         "vacuous claim -- the revert did not remove the "
                         "property")
            return False, "\n".join(lines)
        lines.append("  the reverted ledger confirmed a claim it compared "
                     "NOTHING against -- that is the defect")

        # -- and the LIVE ledger must still hold all three properties ----
        live = ledger_mod.run_ledger(claims, dec, src_tree)
        live_by_id = dict((e["id"], e) for e in live["claims"])
        for cid, verdict in (("wrong-claim", ledger_mod.REFUTED),
                             ("unknown-check", ledger_mod.UNDETERMINED),
                             ("missing-file", ledger_mod.UNDETERMINED)):
            if live_by_id[cid]["verdict"] != verdict:
                lines.append("FAIL: the live ledger's %s is %s, expected %s"
                             % (cid, live_by_id[cid]["verdict"], verdict))
                return False, "\n".join(lines)
        lines.append("the live ledger holds all three properties: it "
                     "refutes what the tool refutes and leaves the "
                     "uncheckable undetermined")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 3

def ledger_is_a_gate_step():
    """The ledger must be a REGISTERED tool the API can dispatch."""
    if not os.path.isdir(DECOMPILED):
        return skipped("the DIVA decompiled tree is not on this host: %s"
                       % DECOMPILED)
    import hexapi.registry as registry
    tool = registry.get("g3.claim_ledger")
    lines = []
    if tool is None:
        return False, ("the ledger is not a registered tool: g3.claim_ledger "
                       "is not in the registry")
    lines.append("the tool is registered: %s (gate %s)" %
                 (tool.tool_id, tool.gate))
    if tool.gate != "G3":
        lines.append("FAIL: the tool's gate is %r, expected G3" % tool.gate)
        return False, "\n".join(lines)
    if tool.adapter is None:
        lines.append("FAIL: the tool has no adapter, so the API cannot "
                     "dispatch it")
        return False, "\n".join(lines)
    lines.append("the tool has an adapter, so the API can dispatch it")

    # And it must actually work through the adapter.
    tmp = tempfile.mkdtemp(prefix="g3-claim-ledger-api-")
    try:
        claims_path = os.path.join(tmp, "claims.json")
        with open(claims_path, "w") as fh:
            json.dump(REAL_CLAIMS, fh)
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        res = tool.adapter(tool, {"claims": claims_path,
                                   "source_dir": SOURCE},
                           {"path": DECOMPILED}, outdir)
        lines.append("the adapter returned: %s"
                     % json.dumps(res, sort_keys=True)[:600])
        if res.get("exit_code") not in (0, 1):
            lines.append("FAIL: the adapter's exit code is %r"
                         % res.get("exit_code"))
            return False, "\n".join(lines)
        ledger_file = os.path.join(outdir, "g3-claim-ledger.json")
        if not os.path.isfile(ledger_file):
            lines.append("FAIL: the adapter wrote no ledger JSON")
            return False, "\n".join(lines)
        with open(ledger_file) as fh:
            led = json.load(fh)
        if len(led.get("claims", [])) != len(REAL_CLAIMS):
            lines.append("FAIL: the ledger holds %d claims, expected %d"
                         % (len(led.get("claims", [])), len(REAL_CLAIMS)))
            return False, "\n".join(lines)
        lines.append("the adapter wrote a ledger with %d claims"
                     % len(led["claims"]))

        # The Android gate runner must run the ledger, or it is a script
        # nobody calls -- documentation, not a gate.
        base = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))
        runner = os.path.join(base, "tools", "run_android_gates.sh")
        if not os.path.exists(runner):
            lines.append("FAIL: the Android gate runner is missing: %s"
                         % runner)
            return False, "\n".join(lines)
        with open(runner) as fh:
            body = fh.read()
        if "g3_claim_ledger.py" not in body:
            lines.append("FAIL: the Android gate runner does not run the "
                         "claim ledger")
            return False, "\n".join(lines)
        lines.append("the Android gate runner runs the claim ledger")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
