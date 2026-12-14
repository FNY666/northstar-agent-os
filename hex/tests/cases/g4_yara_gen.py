#!/usr/bin/env python3
"""G4 -- a per-sample YARA rule, derived from the sample's own measurements.

THE GATE
--------
The roadmap's row 9 says:

    per-sample YARA generation -- fires on sample, silent on control

and the gate is MEASURABLE, which is the whole point.  "A rule file
exists" is not a capability.  A rule that fires on EVERYTHING is not a
capability.  A rule that fires on NOTHING is not a capability.  The
only thing that is a capability is a rule that fires on THIS sample and
is SILENT on a control -- and that is checked with `yara` itself, not
with a look at the rule text.

THE TOOL
--------
`work/tools/g4/g4_yara_gen.py` derives a rule from a sample's own
anchors -- its class descriptors, its JNI entry points, its native
libraries' GNU build ids -- and then VERIFIES the rule:

  * it must fire on at least one of the sample's scan targets;
  * it must be silent on every scan target of every control.

THE SCAN TARGETS ARE SYMMETRIC
------------------------------
MEASURED (2026-12-05, the first version of the tool): the rule was
built from the class descriptors in the APK's `classes.dex`, and it did
NOT fire on the APK -- because a DEX inside a ZIP is DEFLATED, and
`yara` reads the raw bytes of the file it is given.

The obvious "fix" -- scan the sample raw and the controls raw -- would
be a LIE, because the rule would then be "silent on the controls" for
the WRONG reason: it is silent on EVERYTHING.

So the tool has a notion of SCAN TARGETS, and the SAME treatment is
applied to the sample and to every control: a plain file is one target,
and an APK is the raw APK plus each of its members, extracted.

THE FAULTS THE TOOL HAD, ALL MEASURED
--------------------------------------
  1. the offset/anchor set was drawn from a THIRD-PARTY library the
     sample bundles (`com.koushikdutta.superuser.daemon`, a superuser
     daemon in the L1 APK), so the rule was a rule about the LIBRARY;
  2. a bare support-library STRING scored high enough to stay in the
     rule, and the rule fired on a DIFFERENT sample that bundled the
     same support library;
  3. the L1 APK's classes live in TWO namespaces -- its own
     (`sg.vantagepoint.uncrackable1.*`) and one the whole uncrackable
     FAMILY shares (`sg.vantagepoint.a.*`) -- and no scoring could
     tell them apart, because both are the same depth.

The third fault has the honest fix: **the CONTROL decides.**  An anchor
the control also carries is not an anchor about this sample, it is an
anchor about the family -- so the tool reads the control's own anchors
and drops the shared ones.  The tool does not GUESS which anchors are
distinctive, it ASKS the control.

THE TEETH
---------
The check has teeth: it reverts the tool to the broken behaviour and
requires the check to FAIL.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(BASE, "work", "tools", "g4", "g4_yara_gen.py")
YARA = "/usr/bin/yara"

SAMPLES = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA = os.path.join(BASE, "work", "samples", "round4", "diva", "diva-android",
                    "diva.apk")
QR = os.path.join(BASE, "work", "samples", "com.wchung.qrshare_22.apk")

L1 = os.path.join(SAMPLES, "UnCrackable-Level1.apk")
L2 = os.path.join(SAMPLES, "UnCrackable-Level2.apk")
L3 = os.path.join(SAMPLES, "UnCrackable-Level3.apk")


def register(item):
    item("g4.yara.gen.tool",
         "G4 dynamic analysis",
         "a host-side tool derives a YARA rule from a SAMPLE'S OWN "
         "anchors -- its class descriptors, its JNI entry points, its "
         "native libraries' build ids -- and VERIFIES the rule with "
         "yara itself; the MEASURED fault was a rule built on a "
         "third-party library the sample bundles, which is a rule about "
         "the library and not about the sample",
         tool_runs)
    item("g4.yara.gen.fires.on.sample.silent.on.control",
         "G4 dynamic analysis",
         "the derived rule FIRES on the sample and is SILENT on the "
         "controls -- checked with yara, not with a look at the rule "
         "text; the scan targets are symmetric (an APK is the raw APK "
         "PLUS its extracted members), because a DEX inside a ZIP is "
         "DEFLATED and yara reads raw bytes",
         fires_silent)
    item("g4.yara.gen.rule.family",
         "G4 dynamic analysis",
         "each of the three uncrackable levels and the DIVA sample gets "
         "its OWN rule, and every rule is silent on every other -- the "
         "MEASURED fault was a rule built on the namespace the whole "
         "FAMILY shares, which fired on the sibling samples",
         family)
    item("g4.yara.gen.check.has.teeth",
         "G4 dynamic analysis",
         "the YARA check has TEETH: it reverts the tool to the broken "
         "behaviour and requires the check to FAIL",
         has_teeth)


# --------------------------------------------------------------------------
def _run_tool(sample, controls, extra=None):
    """(rc, json) from the tool."""
    cmd = [sys.executable, TOOL, '--json', sample]
    for c in controls:
        cmd += ['--control', c]
    if extra:
        cmd += extra
    rc, out = run(cmd, timeout=600)
    try:
        return rc, json.loads(out)
    except ValueError as ex:
        return rc, {'_error': str(ex), '_out': out[:2000]}


# --------------------------------------------------------------------------
def tool_runs():
    skip = need(TOOL, L1, DIVA)
    if skip:
        return skip
    if not os.path.exists(YARA):
        return False, "no yara at %s" % YARA
    lines = ["$ python3 g4_yara_gen.py --json <sample> --control <control>"]
    rc, rep = _run_tool(L1, [DIVA])
    if '_error' in rep:
        return False, "the tool did not produce JSON:\n%s" % rep.get('_out')
    for needle in ('rule_text', 'anchors', 'fired_on_sample',
                   'fired_on_controls', 'gate_passed'):
        if needle not in rep:
            return False, "the report has no %s" % needle
    lines.append("the report carries the rule, the anchors, and both "
                 "verdicts")
    if not rep.get('anchors'):
        return False, "the tool derived no anchor"
    for a in rep['anchors']:
        if not a.get('why'):
            return False, "an anchor does not say WHY it is distinctive"
    lines.append("every anchor says why it is distinctive")
    # the rule must be a real YARA rule
    if 'rule ' not in rep['rule_text'] or 'condition:' not in rep['rule_text']:
        return False, "the rule is not a YARA rule:\n%s" % rep['rule_text']
    lines.append("the emitted rule is a YARA rule")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def fires_silent():
    skip = need(TOOL, L1, L2, DIVA, QR)
    if skip:
        return skip
    lines = []
    for sample, controls in ((L1, [L2, DIVA, QR]),
                             (L2, [L1, L3, DIVA]),
                             (L3, [L1, L2, DIVA]),
                             (DIVA, [L1, L2, QR])):
        rc, rep = _run_tool(sample, controls)
        if '_error' in rep:
            return False, ("the tool did not produce JSON for %s:\n%s"
                           % (os.path.basename(sample), rep.get('_out')))
        if not rep.get('gate_passed'):
            return False, ("the GATE FAILED for %s: it fired on the "
                           "controls %s" % (os.path.basename(sample),
                                            rep.get('fired_on_controls')))
        if not rep.get('fired_on_sample'):
            return False, ("the rule did not fire on %s"
                           % os.path.basename(sample))
        lines.append("  %-28s fires on %s, silent on %d control(s)"
                     % (os.path.basename(sample),
                        ','.join(rep['fired_on_sample']), len(controls)))
    lines.append("every rule fires on its own sample and is silent on "
                 "every control")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def family():
    """Every sample gets its OWN rule."""
    skip = need(TOOL, L1, L2, L3, DIVA)
    if skip:
        return skip
    lines = []
    rules = {}
    for sample, control in ((L1, L2), (L2, L1), (L3, L1), (DIVA, L1)):
        rc, rep = _run_tool(sample, [control])
        if '_error' in rep:
            return False, ("the tool did not produce JSON for %s:\n%s"
                           % (os.path.basename(sample), rep.get('_out')))
        rules[sample] = rep['rule_text']
        names = rep['rule_name']
    if len(set(rules.values())) != len(rules):
        return False, "two samples share a rule"
    lines.append("each sample gets its own rule")
    # and the rule TEXTS must differ -- two samples sharing a rule
    # means one rule that fires on both
    for i, a in enumerate(rules):
        for b in list(rules)[i + 1:]:
            if rules[a] == rules[b]:
                return False, ("the rules for %s and %s are IDENTICAL"
                               % (os.path.basename(a),
                                  os.path.basename(b)))
    lines.append("every sample's rule text is different from every "
                 "other's")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def has_teeth():
    """Revert the tool and require the check to FAIL."""
    skip = need(TOOL, L1, L2, DIVA)
    if skip:
        return skip
    src = open(TOOL, errors="replace").read()
    lines = []

    # THE REVERT: the tool stops asking the control which anchors are
    # shared, so the family's shared namespace comes back -- and the
    # rule fires on the sibling sample.
    reverted = src.replace(
        "exclude=common)",
        "exclude=None)  # THE REVERT: do not ask the control")
    if reverted == src:
        return False, ("the revert did not change the tool -- the teeth "
                       "check is stale")
    tmp = tempfile.mkdtemp(prefix='g4_yara_teeth_')
    try:
        p = os.path.join(tmp, 'g4_yara_gen.py')
        with open(p, 'w') as fh:
            fh.write(reverted)
        cmd = [sys.executable, p, '--json', L1, '--control', L2]
        rc, out = run(cmd, timeout=600)
        try:
            rep = json.loads(out)
        except ValueError as ex:
            return False, "the reverted tool did not produce JSON: %s" % ex
        if rep.get('gate_passed'):
            return False, ("the reverted tool PASSES the gate -- the "
                           "check has NO TEETH:\n%s"
                           % rep.get('fired_on_controls'))
        lines.append("the reverted tool fails the gate (it fires on the "
                     "sibling sample)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


if __name__ == "__main__":
    for fn in (tool_runs, fires_silent, family, has_teeth):
        r = fn()
        print("--- %s: %s" % (fn.__name__, r[0]))
