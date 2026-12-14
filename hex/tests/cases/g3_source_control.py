"""G3 -- the decompiled-vs-source control, and its teeth.

Proposal P29 (notes/round4-diva-gates.md, finding 4):

    "G3 must include the decompiled-vs-source control.  Comparing jadx
     output against the upstream source (token-level) is what
     distinguishes 'this is the app's behaviour' from 'this is a
     decompiler artefact'."

Two items:

  g3.source.control.verdict      -- the control reaches the right
                                    verdict on the real DIVA sample, and
                                    the verdict is stable.
  g3.source.control.has.teeth     -- the control FAILS when the property
                                    it claims to check is removed.

The second item is the one that matters.  A control that always says
PASS is worse than no control, because it launders a decompiler
artefact into a finding about the app.  So the teeth item plants a
DIFFERENCE that is not folding and requires the control to call it
DIFFERENT, and it plants a real fold and requires it to call it FOLDED.

The planted cases are the ones that were MEASURED while the control was
being written (2026-12-10):

  * a CHANGED LITERAL -- "p4ssw0rd" -> "p4ssw0rd2" -- must be DIFFERENT.
    A containment-based fold rule would call this FOLDED, because
    "p4ssw0rd" IS a substring of "p4ssw0rd2".  That is the trap this
    control has to avoid, so the trap is planted.
  * a DROPPED CALL -- the decompiled side loses a call the source has.
    Must be DIFFERENT: a missing operation is not folding.
  * a "//" INSIDE a string literal -- a naive comment stripper eats the
    rest of the line and invents a difference.  Must be MATCH.
  * a call name INSIDE a string literal -- the word "notes" in
    "CREATE TABLE notes (...)" is not a call.  Must be MATCH.
  * an explicit empty CONSTRUCTOR -- jadx drops it, the source has it.
    Must be FOLDED, not DIFFERENT: it is a difference in form.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import sample, work                        # noqa: E402
import g3_source_control as gsc                         # noqa: E402


# The real sample: jadx output and the upstream source it came from.
DECOMPILED = os.path.join(work("samples", "round4", "diva", "gates",
                                "sources", "jakhar", "aseem", "diva"))
SOURCE = os.path.join(work("samples", "round4", "diva", "diva-android",
                            "app", "src", "main", "java", "jakhar",
                            "aseem", "diva"))


def register(item):
    item("g3.source.control.verdict",
         "G3 decompilation",
         "the decompiled-vs-source control reaches the right verdict on "
         "the real DIVA sample: the decompiled code carries the source's "
         "behaviour, and the one differing file is constant folding",
         control_verdict)
    item("g3.source.control.has.teeth",
         "G3 decompilation",
         "the decompiled-vs-source control FAILS when the property it "
         "claims to check is removed -- a changed literal, a dropped "
         "call and a naive comment stripper are all caught",
         control_has_teeth)
    item("g3.source.control.is.a.gate.step",
         "G3 decompilation",
         "the control is a real gate step: it is a REGISTERED tool the "
         "API can dispatch, and the Android gate runner runs it",
         control_is_a_gate_step)


# --------------------------------------------------------------- item 1

def control_verdict():
    """Run the control over the real DIVA sample and check the verdict.

    The expectation is the MEASURED one, not a hoped-for one:
      * at least 18 files MATCH,
      * the one file that differs (NotesProvider) is FOLDED, because the
        compiler folded the SQL statements and the CONTENT_URI,
      * NO file is DIFFERENT -- i.e. the decompiled code carries the
        source's behaviour,
      * R.java is GENERATED (it has no upstream counterpart).
    """
    if not os.path.isdir(DECOMPILED):
        return False, "missing decompiled tree: %s" % DECOMPILED
    if not os.path.isdir(SOURCE):
        return False, "missing upstream source tree: %s" % SOURCE

    report = gsc.run_control(DECOMPILED, SOURCE)
    lines = ["decompiled: %s" % DECOMPILED,
             "source    : %s" % SOURCE,
             "verdicts: %s" % ", ".join(
                 "%s=%d" % (k, v) for k, v in sorted(report["verdicts"].items()))]

    ok = True

    matched = [e["name"] for e in report["files"]
               if e["verdict"] == gsc.MATCH]
    lines.append("MATCH files: %d %s" % (len(matched), matched))
    if len(matched) < 18:
        lines.append("FAIL: expected at least 18 MATCH files, got %d"
                     % len(matched))
        ok = False

    differing = [e["name"] for e in report["files"]
                 if e["verdict"] == gsc.DIFFERENT]
    lines.append("DIFFERENT files: %d %s" % (len(differing), differing))
    if differing:
        lines.append("FAIL: the decompiled code differs from the source "
                     "beyond folding, so a G3 finding about this sample "
                     "would be a decompiler artefact")
        ok = False

    folded = [e["name"] for e in report["files"]
              if e["verdict"] == gsc.FOLDED]
    lines.append("FOLDED files: %d %s" % (len(folded), folded))
    if "NotesProvider" not in folded:
        lines.append("FAIL: NotesProvider was expected to be FOLDED "
                     "(the compiler folds its SQL statements); got %s"
                     % (folded or "no FOLDED file"))
        ok = False

    generated = [e["name"] for e in report["files"]
                 if e["verdict"] == gsc.GENERATED]
    lines.append("GENERATED files: %d %s" % (len(generated), generated))
    if "R" not in generated:
        lines.append("FAIL: R.java should be GENERATED (no upstream "
                     "counterpart), got %s" % (generated or "none"))
        ok = False

    if not report["ok"]:
        lines.append("FAIL: the control's own ok flag is false")
        ok = False

    # The verdict must be STABLE: the same inputs must give the same
    # report, byte for byte, with no timestamp anywhere in it.
    again = gsc.run_control(DECOMPILED, SOURCE)
    if again != report:
        lines.append("FAIL: the report is not a pure function of the "
                     "inputs -- it changed between two identical runs")
        ok = False
    else:
        lines.append("the report is stable across two runs")

    return ok, "\n".join(lines)


# --------------------------------------------------------------- item 2

def control_has_teeth():
    """Plant the differences the control must catch, and require it to.

    Every case below is a REAL difference that a naive control would
    miss.  The control is the instrument under test, so each case calls
    THE SAME instrument the passing check calls -- `compare_text` -- and
    not a re-implementation of the rule.
    """
    lines = []
    ok = True

    def check(name, source, decompiled, want, note):
        """The instrument: compare_text, the same call the verdict uses."""
        got = gsc.compare_text(source, decompiled)["verdict"]
        lines.append("%-38s want=%-9s got=%-9s %s"
                     % (name, want, got, "OK" if got == want else "FAIL"))
        if got != want:
            lines.append("  FAIL: %s" % note)
        return got == want

    # -- 1. a CHANGED LITERAL.  The trap a containment rule falls into.
    ok &= check(
        "changed literal",
        'class A { String s = "p4ssw0rd"; }',
        'class A { String s = "p4ssw0rd2"; }',
        gsc.DIFFERENT,
        '"p4ssw0rd" IS a substring of "p4ssw0rd2", so a containment-based '
        "fold rule would have called this FOLDED and published a changed "
        "secret as a faithful decompilation")

    # -- 2. a DROPPED CALL.  A missing operation is never folding.
    ok &= check(
        "dropped call",
        'class A { void f() { encrypt("x"); } }',
        'class A { void f() { } }',
        gsc.DIFFERENT,
        "the decompiled code lost an operation the source has")

    # -- 3. an ADDED CALL.
    ok &= check(
        "added call",
        'class A { void f() { } }',
        'class A { void f() { exfiltrate("x"); } }',
        gsc.DIFFERENT,
        "the decompiled code has an operation the source does not")

    # -- 4. "//" INSIDE a string literal.  A naive comment stripper eats
    #       the rest of the line and invents a difference.
    ok &= check(
        "slash-slash inside a string",
        'class A { String u = "http://payatu.com"; }',
        'class A { String u = "http://payatu.com"; }',
        gsc.MATCH,
        "a comment stripper that ignores string literals would report a "
        "difference that is not there")

    # -- 5. a call NAME inside a string literal.
    ok &= check(
        "call name inside a string",
        'class A { void f() { exec("CREATE TABLE notes (id)"); } }',
        'class A { void f() { exec("CREATE TABLE notes (id)"); } }',
        gsc.MATCH,
        "the word 'notes' inside the SQL literal is not a call")

    # -- 6. an explicit empty CONSTRUCTOR.  jadx drops it; that is a
    #       difference in FORM, so the verdict must not read as
    #       DIFFERENT -- but it must be RECORDED, so the receipt can
    #       say the decompiler normalised the constructor away.
    ok &= check(
        "explicit empty constructor",
        'class A { public A() { } }',
        'class A { }',
        gsc.MATCH,
        "the decompiler normalises an explicit empty constructor away, "
        "and that is not a behavioural difference")
    dropped = gsc.compare_text('class A { public A() { } }',
                               'class A { }')["dropped_constructors"]
    lines.append("%-38s want=%-9s got=%-9s %s"
                 % ("dropped constructor recorded", "A", dropped,
                    "OK" if dropped == ["A"] else "FAIL"))
    if dropped != ["A"]:
        lines.append("  FAIL: the dropped empty constructor was not "
                     "recorded, so the receipt cannot say the decompiler "
                     "normalised it away")
        ok = False

    # -- 6b. a constructor WITH A BODY is a real difference: the body
    #        does something the decompiled side does not.
    ok &= check(
        "constructor with a body",
        'class A { public A() { init(); } }',
        'class A { }',
        gsc.DIFFERENT,
        "the constructor's body was dropped, and that IS behaviour")

    # -- 7. a REAL constant fold: the source concatenates, the DEX holds
    #       one folded literal.  This must be FOLDED, not DIFFERENT.
    ok &= check(
        "real constant fold",
        'class A { String s = "CREATE TABLE " + "notes" + " (" + "id)"; }',
        'class A { String s = "CREATE TABLE notes (id)"; }',
        gsc.FOLDED,
        "this is the shape the control exists to recognise")

    # -- 8. the same fold, but with the SOURCE's literal CHANGED.  A
    #       reconstruction cannot consume the changed tail, so it must
    #       be DIFFERENT even though most of the literal matches.
    ok &= check(
        "fold with a changed tail",
        'class A { String s = "CREATE TABLE " + "notes" + " (" + "id)"; }',
        'class A { String s = "CREATE TABLE notes (id2)"; }',
        gsc.DIFFERENT,
        "the folded literal's tail is not the source's, so the fold does "
        "not reconstruct")

    # -- 9. a changed literal that is NOT a substring of the original.
    ok &= check(
        "changed literal, unrelated",
        'class A { String s = "https://example.com/api"; }',
        'class A { String s = "https://evil.example.net/api"; }',
        gsc.DIFFERENT,
        "the decompiled code talks to a different host")

    # -- 10. a rename of a LOCAL variable is not a difference.
    ok &= check(
        "local variable renamed",
        'class A { void f() { String pwd = get(); use(pwd); } }',
        'class A { void f() { String editText2 = get(); use(editText2); } }',
        gsc.MATCH,
        "variable names are not behaviour")

    # -- 11. the control must not be vacuous: an EMPTY pair is a MATCH
    #        (there is nothing to differ), and a real difference must
    #        still be caught after that.
    empty = gsc.compare_text("", "")["verdict"]
    lines.append("%-38s want=%-9s got=%-9s %s"
                 % ("empty pair", gsc.MATCH, empty,
                    "OK" if empty == gsc.MATCH else "FAIL"))
    if empty != gsc.MATCH:
        ok = False

    # -- 11b. a control that compares NOTHING must FAIL, not PASS.
    #        MEASURED (2026-12-10): the first version of the tool
    #        reported "PASS -- the decompiled code carries the source's
    #        behaviour" when pointed at a directory that does not exist,
    #        because it compared zero files and found zero differences.
    #        That launders "we did not check" into "we checked and it is
    #        fine", which is worse than no control at all.
    import tempfile
    import shutil
    tmp = tempfile.mkdtemp(prefix="g3-vacuous-")
    try:
        vac = gsc.run_control(tmp, tmp)
        lines.append("%-38s want=%-9s got=%-9s %s"
                     % ("vacuous run", gsc.DIFFERENT,
                        "FAIL" if not vac["ok"] else "PASS",
                        "OK" if not vac["ok"] else "FAIL"))
        if vac["ok"]:
            lines.append("  FAIL: a control that compared nothing reported "
                         "PASS")
            ok = False
        if not vac.get("vacuous"):
            lines.append("  FAIL: the vacuous run was not flagged as "
                         "vacuous")
            ok = False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # -- 12. the instrument must be able to fail: a deliberately broken
    #        copy of the instrument, with the fold rule replaced by the
    #        containment rule, MUST report DIFFERENT for the changed
    #        literal.  If the broken copy reports FOLDED, then the real
    #        control's verdict on that case is not coming from the
    #        property the control claims to check.
    def broken_compare(source, decompiled):
            s_lit, s_call = gsc.tokens(source)
            d_lit, d_call = gsc.tokens(decompiled)
            missing = sorted(s_lit - d_lit)
            extra = sorted(d_lit - s_lit)
            # the containment rule the control deliberately does NOT use
            folded = bool(missing) and all(
                any(m in d for m in missing) for d in extra)
            if missing or extra or (s_call - d_call) or (d_call - s_call):
                return {"verdict": gsc.FOLDED if folded else gsc.DIFFERENT}
            return {"verdict": gsc.MATCH}

    real = gsc.compare_text('class A { String s = "p4ssw0rd"; }',
                             'class A { String s = "p4ssw0rd2"; }')["verdict"]
    broken = broken_compare('class A { String s = "p4ssw0rd"; }',
                            'class A { String s = "p4ssw0rd2"; }')["verdict"]
    lines.append("%-38s want=%-9s got=%-9s %s"
                 % ("real instrument", gsc.DIFFERENT, real,
                    "OK" if real == gsc.DIFFERENT else "FAIL"))
    lines.append("%-38s want=%-9s got=%-9s %s"
                 % ("broken instrument (containment)", gsc.FOLDED, broken,
                    "OK" if broken == gsc.FOLDED else "FAIL"))
    if real != gsc.DIFFERENT:
        lines.append("  FAIL: the real instrument did not report the "
                     "changed literal as DIFFERENT")
        ok = False
    if broken != gsc.FOLDED:
        lines.append("  FAIL: the broken instrument did not report the "
                     "changed literal as FOLDED, so it is not the "
                     "containment rule and this control proves nothing")
        ok = False
    if real == broken:
        lines.append("  FAIL: the real instrument and the broken one "
                     "agree, so the real verdict is not coming from the "
                     "property under test")
        ok = False

    return ok, "\n".join(lines)


# --------------------------------------------------------------- item 3

def control_is_a_gate_step():
    """The control must be reachable as a GATE STEP, not just a script.

    Two things make it a gate step:

      1. it is a REGISTERED tool, so the API can dispatch it (and the
         API's own rules -- bounded argv, no shell string -- apply to
         it), and
      2. the Android gate runner actually RUNS it.

    A control that exists as a script nobody calls is documentation, not
    a gate.
    """
    import json
    import subprocess
    import tempfile

    lines = []
    ok = True

    base = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    sys.path.insert(0, base)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g3.source_control")
    if tool is None:
        return False, ("the control is not a registered tool: the API "
                       "cannot dispatch it, so it is not a gate step")
    lines.append("registered tool: %s gate=%s target_kinds=%s"
                 % (tool.tool_id, tool.gate, list(tool.target_kinds)))
    if tool.gate != "G3":
        lines.append("FAIL: the tool's gate is %s, expected G3" % tool.gate)
        ok = False
    if tool.adapter is None:
        lines.append("FAIL: the tool has no adapter")
        return False, "\n".join(lines)

    # The adapter must build a fixed argv and must not take a shell
    # string -- the same rule the API's own bounded-registry item checks.
    import inspect
    src = inspect.getsource(tool.adapter)
    lines.append("adapter argv-built=%s shell=%s"
                 % ("argv" in src, "shell=True" in src))
    if "shell=True" in src:
        lines.append("FAIL: the adapter uses shell=True")
        ok = False

    # The parameter schema must REJECT a call with no source tree: the
    # control without an upstream tree has nothing to compare against,
    # and a control that runs without its other half is worse than no
    # control.
    try:
        tool.validate({}, "directory")
        lines.append("FAIL: a request with no source_dir was accepted")
        ok = False
    except Exception as ex:
        lines.append("a request with no source_dir is rejected: %s"
                     % str(ex)[:120])

    # And the adapter must actually RUN, through the registry, on the
    # real sample -- producing the JSON receipt and the verdict.
    tmp = tempfile.mkdtemp(prefix="g3-source-control-")
    try:
        out = tool.adapter(tool, {"source_dir": SOURCE},
                           {"path": DECOMPILED}, tmp)
        lines.append("adapter summary: %s" % out.get("summary"))
        if out.get("verdict") != "PASS":
            lines.append("FAIL: the adapter's verdict is %r, expected PASS"
                         % out.get("verdict"))
            ok = False
        receipt = os.path.join(tmp, "g3-source-control.json")
        if not os.path.exists(receipt):
            lines.append("FAIL: the adapter wrote no JSON receipt")
            ok = False
        else:
            with open(receipt) as fh:
                report = json.load(fh)
            lines.append("receipt verdicts: %s" % report.get("verdicts"))
            if report.get("verdicts", {}).get("DIFFERENT", 0) != 0:
                lines.append("FAIL: the receipt reports a DIFFERENT file")
                ok = False
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    # The Android gate runner must run the control.
    runner = os.path.join(base, "tools", "run_android_gates.sh")
    if not os.path.exists(runner):
        lines.append("FAIL: the Android gate runner is missing: %s" % runner)
        ok = False
    else:
        with open(runner) as fh:
            body = fh.read()
        if "g3_source_control.py" not in body:
            lines.append("FAIL: the Android gate runner does not run the "
                         "control")
            ok = False
        else:
            lines.append("the Android gate runner runs the control")

    return ok, "\n".join(lines)
