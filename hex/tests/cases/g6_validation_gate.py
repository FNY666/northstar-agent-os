"""G6 -- the VALIDATION GATE: candidate / reproduced / falsified.

The gap (work/gaps.jsonl):

    G6-validation-gate-three-state-findings
    "Validation gate: every finding is candidate / reproduced /
     falsified; only reproduced findings enter the verified bucket"

WHAT IS GUARDED
---------------
A scanner's output is a CANDIDATE, not a finding.  The gate runs a
deterministic CHECK per finding and puts it in one of three buckets:

    CANDIDATE     nothing has checked it (or the check could not run)
    REPRODUCED    a check CONFIRMED it
    FALSIFIED     a check REFUTED it

and the rule that makes the gate worth having:

    ONLY A REPRODUCED FINDING ENTERS THE VERIFIED BUCKET.

Three items:

  g6.validation.gate.verdict     -- the gate reaches the right verdict,
                                    and only the reproduced findings are
                                    verified
  g6.validation.gate.has.teeth   -- the gate FAILS when the property it
                                    claims to check is removed
  g6.validation.gate.is.a.gate.step -- the gate is a REGISTERED tool the
                                    API can dispatch

THE TEETH
---------
  1. THE FINDING'S OWN STATUS IS BELIEVED.  Reverted: a finding that
     says "reproduced" is promoted without any check running.
  2. A CANDIDATE ENTERS THE VERIFIED BUCKET.  Reverted: the verified
     list holds candidates.
  3. A FALSIFIED FINDING IS DROPPED.  Reverted: the falsified list is
     empty, so the reader cannot see that the matcher was wrong.
  4. AN UNRUNNABLE CHECK PROMOTES.  Reverted: a finding whose check
     cannot run is promoted to REPRODUCED.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
import inspect
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import BASE, work, skipped                # noqa: E402
import g6_validation_gate as vg                         # noqa: E402


HERE = os.path.dirname(os.path.abspath(__file__))
GATE_PATH = os.path.join(BASE, "tools", "g6_validation_gate.py")

# The REAL DIVA decompiled tree -- the same sample the G3 engine uses.
DIVA = os.path.join(work("samples", "round4", "diva", "gates", "sources",
                          "jakhar", "aseem", "diva"))


def _fixture_tree(tmp):
    """A small artifact tree and a finding set over it."""
    root = os.path.join(tmp, "artifacts")
    os.makedirs(root)
    with open(os.path.join(root, "Secret.java"), "w") as fh:
        fh.write('public class Secret {\n'
                 '    private static final String KEY = "vendorsecretkey";\n'
                 '    void use() { Crypto.encrypt(); }\n'
                 '}\n')
    with open(os.path.join(root, "Banner.java"), "w") as fh:
        fh.write('public class Banner {\n'
                 '    static final String MSG = "API Key: embeddedsecret99";\n'
                 '}\n')
    with open(os.path.join(root, "Clean.java"), "w") as fh:
        fh.write('public class Clean {\n'
                 '    void nothing() { }\n'
                 '}\n')

    findings = [
        # a REAL secret: the literal is there, as a literal
        {"id": "F-REAL-SECRET", "file": "Secret.java",
         "value": "vendorsecretkey", "check": "literal_present",
         "evidence": "the hardcoded key literal"},
        # the WEAK check confirms it -- a plain substring match, which is
        # what a matcher would use.  The gate records WHICH check
        # decided each finding, so the reader can tell a weak
        # confirmation from a strong one.
        {"id": "F-SUBSTRING", "file": "Secret.java",
         "value": "vendorsecretkey", "check": "string_in_file",
         "evidence": "a plain substring match"},
        # a finding whose check REFUTES it
        {"id": "F-NOT-THERE", "file": "Clean.java",
         "value": "absent_literal", "check": "literal_present",
         "evidence": "a literal that is not there"},
        # a secret EMBEDDED in a larger literal -- a whole-literal match
        # misses it, the contains check finds it
        {"id": "F-EMBEDDED", "file": "Banner.java",
         "value": "embeddedsecret99", "check": "literal_contains",
         "evidence": "a secret inside a banner literal"},
        # the SAME secret under the STRICT check, which misses it -- so
        # the two checks disagree and the report says which one ran
        {"id": "F-EMBEDDED-STRICT", "file": "Banner.java",
         "value": "embeddedsecret99", "check": "literal_present",
         "evidence": "the same secret under the strict check"},
        # a finding whose check CANNOT RUN -- the file is missing
        {"id": "F-MISSING-FILE", "file": "NoSuchFile.java",
         "value": "whatever", "check": "literal_present",
         "evidence": "the artifact is not on disk"},
        # a finding with an UNKNOWN check
        {"id": "F-UNKNOWN-CHECK", "file": "Secret.java",
         "value": "vendorsecretkey", "check": "no_such_check",
         "evidence": "the gate cannot run this check"},
        # a finding that CLAIMS to be reproduced but whose check
        # REFUTES it.  The stated status must be recorded and NOT
        # obeyed -- this is the finding's own assertion of its verdict.
        {"id": "F-CLAIMS-REPRODUCED", "file": "Clean.java",
         "value": "absent_literal", "check": "literal_present",
         "evidence": "the finding claims it was reproduced",
         "status": "REPRODUCED"},
    ]
    return root, findings


def register(item):
    item("g6.validation.gate.verdict",
         "G6 findings",
         "the validation gate classifies every finding as candidate, "
         "reproduced or falsified, and only the reproduced findings enter "
         "the verified bucket",
         gate_verdict)
    item("g6.validation.gate.has.teeth",
         "G6 findings",
         "the validation gate FAILS when the property it claims to check "
         "is removed: the finding's own status believed, a candidate "
         "verified, a falsified finding dropped, an unrunnable check "
         "promoted",
         gate_has_teeth)
    item("g6.validation.gate.is.a.gate.step",
         "G6 findings",
         "the validation gate is a REGISTERED tool the API can dispatch",
         gate_is_a_gate_step)
    item("g6.validation.gate.on.the.real.diva.sample",
         "G6 findings",
         "the validation gate over the REAL DIVA scanner output: the hardcoded "
         "key is reproduced, and a matcher's word-shaped false positive is "
         "falsified",
         gate_on_the_real_sample)


# --------------------------------------------------------------- item 1

def gate_verdict():
    """The gate reaches the right verdicts."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g6-validation-gate-")
    try:
        root, findings = _fixture_tree(tmp)
        report = vg.build_report(findings, root)
        lines.append("the gate decided %d findings: %s"
                     % (len(report["findings"]), report["counts"]))
        by_id = dict((f["id"], f) for f in report["findings"])

        # -- the three states -------------------------------------------
        want = {
            "F-REAL-SECRET": vg.REPRODUCED,
            "F-SUBSTRING": vg.REPRODUCED,
            "F-EMBEDDED": vg.REPRODUCED,
            "F-EMBEDDED-STRICT": vg.FALSIFIED,
            "F-NOT-THERE": vg.FALSIFIED,
            "F-MISSING-FILE": vg.CANDIDATE,
            "F-UNKNOWN-CHECK": vg.CANDIDATE,
            "F-CLAIMS-REPRODUCED": vg.FALSIFIED,
        }
        for fid, state in sorted(want.items()):
            got = by_id[fid]["state"]
            if got != state:
                lines.append("FAIL: %s is %s, expected %s"
                             % (fid, got, state))
                return False, "\n".join(lines)
            lines.append("%-20s %s" % (fid, got))

        # -- ONLY the reproduced findings are verified -------------------
        verified = set(report["verified"])
        expected = set(fid for fid, s in want.items() if s == vg.REPRODUCED)
        if verified != expected:
            lines.append("FAIL: the verified bucket is %s, expected %s"
                         % (sorted(verified), sorted(expected)))
            return False, "\n".join(lines)
        lines.append("the verified bucket holds exactly the reproduced "
                     "findings: %s" % sorted(verified))

        # -- the falsified findings are KEPT -----------------------------
        for fid in ("F-NOT-THERE", "F-CLAIMS-REPRODUCED"):
            if fid not in report["falsified"]:
                lines.append("FAIL: the falsified finding %s was dropped"
                             % fid)
                return False, "\n".join(lines)
        lines.append("the falsified findings are kept, so the reader can "
                     "see that the matcher was wrong")

        # -- the candidates are kept too ---------------------------------
        for fid in ("F-MISSING-FILE", "F-UNKNOWN-CHECK"):
            if fid not in report["candidates"]:
                lines.append("FAIL: the candidate %s was dropped" % fid)
                return False, "\n".join(lines)
        lines.append("the candidates are kept, with the reason they could "
                     "not be decided")

        # -- the finding's OWN status is not believed --------------------
        # F-CLAIMS-REPRODUCED states REPRODUCED but its check REFUTES
        # it, so the gate's verdict must be FALSIFIED -- the finding's
        # own claim is not the input.
        if by_id["F-CLAIMS-REPRODUCED"]["stated_status"] != "REPRODUCED":
            lines.append("FAIL: the fixture lost the stated status")
            return False, "\n".join(lines)
        if by_id["F-CLAIMS-REPRODUCED"]["state"] != vg.FALSIFIED:
            lines.append("FAIL: the finding's own status was obeyed: %s"
                         % by_id["F-CLAIMS-REPRODUCED"]["state"])
            return False, "\n".join(lines)
        lines.append("a finding that CLAIMS to be reproduced is falsified "
                     "anyway: its own status is recorded, not obeyed")

        # -- the disagreements are reported ------------------------------
        if "F-CLAIMS-REPRODUCED" not in report["stated_disagreements"]:
            lines.append("FAIL: the stated/engine disagreement is not "
                         "reported: %s" % report["stated_disagreements"])
            return False, "\n".join(lines)
        lines.append("the stated/engine disagreements are reported: %s"
                     % report["stated_disagreements"])

        # -- a REPRODUCED finding carries its check's evidence -----------
        if by_id["F-REAL-SECRET"].get("decided_by") != \
                "check:literal_present":
            lines.append("FAIL: a reproduced finding does not name the "
                         "check that decided it: %r"
                         % by_id["F-REAL-SECRET"].get("decided_by"))
            return False, "\n".join(lines)
        lines.append("a reproduced finding names the check that decided "
                     "it: %s" % by_id["F-REAL-SECRET"]["decided_by"])

        # -- two checks over the SAME artifact can disagree --------------
        # The strict whole-literal check misses an embedded secret; the
        # contains check finds it.  Both findings are reported with the
        # check that decided them, so the reader sees the instrument.
        if by_id["F-EMBEDDED"]["decided_by"] != "check:literal_contains":
            lines.append("FAIL: the embedded secret was decided by %r"
                         % by_id["F-EMBEDDED"]["decided_by"])
            return False, "\n".join(lines)
        if by_id["F-EMBEDDED-STRICT"]["decided_by"] != \
                "check:literal_present":
            lines.append("FAIL: the strict check was not recorded: %r"
                         % by_id["F-EMBEDDED-STRICT"]["decided_by"])
            return False, "\n".join(lines)
        lines.append("the same embedded secret: the contains check "
                     "reproduces it, the strict check falsifies it -- and "
                     "the report names the check for each")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 2

def _mutate(src, old, new):
    if old not in src:
        return None
    return src.replace(old, new, 1)


def _load_from_source(source, tmp):
    path = os.path.join(tmp, "mutant-%d.py" % os.getpid())
    with open(path, "w") as fh:
        fh.write(source)
    name = "g6_validation_gate_mutant_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def gate_has_teeth():
    """Each property of the gate must be able to be lost."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g6-validation-teeth-")
    try:
        root, findings = _fixture_tree(tmp)
        base = vg.build_report(findings, root)
        if set(base["verified"]) != {"F-REAL-SECRET", "F-SUBSTRING",
                                     "F-EMBEDDED"}:
            lines.append("FAIL: the baseline is wrong: %s"
                         % base["verified"])
            return False, "\n".join(lines)
        if set(base["falsified"]) != {"F-NOT-THERE", "F-CLAIMS-REPRODUCED",
                                      "F-EMBEDDED-STRICT"}:
            lines.append("FAIL: the baseline falsified bucket is wrong: %s"
                         % base["falsified"])
            return False, "\n".join(lines)
        lines.append("the baseline verified bucket: %s" % base["verified"])
        lines.append("the baseline falsified bucket: %s" % base["falsified"])

        live = open(GATE_PATH, encoding="utf-8").read()

        # -- teeth 1: THE FINDING'S OWN STATUS IS BELIEVED --------------
        broken = _mutate(live,
                         '        out.append(rec)\n    return out\n',
                         '        if stated:\n'
                         '            rec["state"] = stated\n'
                         '            rec["reason"] = "the finding said so"\n'
                         '            rec["decided_by"] = "the finding"\n'
                         '        out.append(rec)\n    return out\n')
        if broken is None:
            lines.append("FAIL: teeth 1 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m1 = _load_from_source(broken, tmp)
        r1 = m1.build_report(findings, root)
        b1 = dict((f["id"], f) for f in r1["findings"])
        if b1["F-CLAIMS-REPRODUCED"]["decided_by"] != "the finding":
            lines.append("FAIL: teeth 1 -- the mutation did not take: %r"
                         % b1["F-CLAIMS-REPRODUCED"]["decided_by"])
            return False, "\n".join(lines)
        if b1["F-CLAIMS-REPRODUCED"]["state"] != "REPRODUCED":
            lines.append("FAIL: teeth 1 -- with the finding's own status "
                         "believed, the refuted finding is %s"
                         % b1["F-CLAIMS-REPRODUCED"]["state"])
            return False, "\n".join(lines)
        if "F-CLAIMS-REPRODUCED" in r1["falsified"]:
            lines.append("FAIL: teeth 1 -- with the finding's own status "
                         "believed, it is still in the falsified bucket")
            return False, "\n".join(lines)
        lines.append("teeth 1: with the finding's own status believed, a "
                     "REFUTED finding is reported as reproduced")

        # -- teeth 2: A CANDIDATE ENTERS THE VERIFIED BUCKET -----------
        broken = _mutate(live,
                         '    verified = [f["id"] for f in reproduced]\n',
                         '    verified = [f["id"] for f in decided]\n')
        if broken is None:
            lines.append("FAIL: teeth 2 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m2 = _load_from_source(broken, tmp)
        r2 = m2.build_report(findings, root)
        if "F-MISSING-FILE" not in r2["verified"]:
            lines.append("FAIL: teeth 2 -- with the candidate verified, "
                         "the verified bucket is %s" % r2["verified"])
            return False, "\n".join(lines)
        if "F-NOT-THERE" not in r2["verified"]:
            lines.append("FAIL: teeth 2 -- with the candidate verified, "
                         "the FALSIFIED finding is %s" % r2["verified"])
            return False, "\n".join(lines)
        lines.append("teeth 2: with the candidate verified, an UNCHECKED "
                     "finding is in the verified bucket")

        # -- teeth 3: A FALSIFIED FINDING IS DROPPED --------------------
        broken = _mutate(live,
                         '    falsified = [f for f in decided if f["state"] '
                         '== FALSIFIED]\n',
                         '    falsified = []\n')
        if broken is None:
            lines.append("FAIL: teeth 3 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m3 = _load_from_source(broken, tmp)
        r3 = m3.build_report(findings, root)
        if r3["falsified"]:
            lines.append("FAIL: teeth 3 -- the mutation did not take: %s"
                         % r3["falsified"])
            return False, "\n".join(lines)
        lines.append("teeth 3: with the falsified finding dropped, the "
                     "report cannot show that the matcher was wrong")

        # -- teeth 4: AN UNRUNNABLE CHECK PROMOTES ----------------------
        broken = _mutate(live,
                         '        if verdict is None:\n'
                         '            rec["state"] = CANDIDATE\n',
                         '        if verdict is None:\n'
                         '            rec["state"] = REPRODUCED\n')
        if broken is None:
            lines.append("FAIL: teeth 4 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        m4 = _load_from_source(broken, tmp)
        r4 = m4.build_report(findings, root)
        b4 = dict((f["id"], f) for f in r4["findings"])
        if b4["F-MISSING-FILE"]["state"] != "REPRODUCED":
            lines.append("FAIL: teeth 4 -- with the unrunnable check "
                         "promoting, F-MISSING-FILE is %s"
                         % b4["F-MISSING-FILE"]["state"])
            return False, "\n".join(lines)
        if "F-MISSING-FILE" not in r4["verified"]:
            lines.append("FAIL: teeth 4 -- with the unrunnable check "
                         "promoting, the verified bucket is %s"
                         % r4["verified"])
            return False, "\n".join(lines)
        lines.append("teeth 4: with the unrunnable check promoting, a "
                     "finding nobody checked is REPRODUCED and verified")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 3

def gate_is_a_gate_step():
    """The gate must be a REGISTERED tool the API can dispatch."""
    lines = []
    sys.path.insert(0, BASE)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g6.validation_gate")
    if tool is None:
        return False, ("the validation gate is not a registered tool: "
                       "g6.validation_gate is not in the registry")
    lines.append("the tool is registered: %s (gate %s)"
                 % (tool.tool_id, tool.gate))
    if tool.gate != "G6":
        lines.append("FAIL: the tool's gate is %r, expected G6" % tool.gate)
        return False, "\n".join(lines)
    if tool.adapter is None:
        lines.append("FAIL: the tool has no adapter, so the API cannot "
                     "dispatch it")
        return False, "\n".join(lines)
    lines.append("the tool has an adapter, so the API can dispatch it")

    src = inspect.getsource(tool.adapter)
    if "shell=True" in src:
        lines.append("FAIL: the adapter uses shell=True")
        return False, "\n".join(lines)
    lines.append("the adapter builds a bounded argv and uses no shell")

    tmp = tempfile.mkdtemp(prefix="g6-validation-api-")
    try:
        root, findings = _fixture_tree(tmp)
        findings_path = os.path.join(tmp, "findings.json")
        with open(findings_path, "w") as fh:
            json.dump(findings, fh)
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        res = tool.adapter(tool, {"findings": findings_path},
                           {"path": root}, outdir)
        lines.append("the adapter returned: %s" % res.get("summary"))
        receipt = os.path.join(outdir, "g6-validation-gate.json")
        if not os.path.isfile(receipt):
            lines.append("FAIL: the adapter wrote no receipt at %s"
                         % receipt)
            return False, "\n".join(lines)
        with open(receipt) as fh:
            model = json.load(fh)
        lines.append("the receipt: %s verified=%s"
                     % (model.get("counts"), model.get("verified")))
        if sorted(model.get("verified", [])) != ["F-EMBEDDED",
                                                 "F-REAL-SECRET",
                                                 "F-SUBSTRING"]:
            lines.append("FAIL: the receipt's verified bucket is %s"
                         % model.get("verified"))
            return False, "\n".join(lines)
        lines.append("the receipt carries the verified bucket, and only "
                     "the reproduced findings")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- item 4

def gate_on_the_real_sample():
    """The gate over the REAL DIVA scanner output.

    The secret hunt over the DIVA tree reports twelve credential-like
    matches.  Most of them are the WORD "password" -- a field name, a
    column name, a log tag -- not a credential.  The gate must reproduce
    the one that IS a literal credential and falsify the ones that are
    only a word appearing somewhere in the file.
    """
    lines = []
    if not os.path.isdir(DIVA):
        return skipped("the DIVA sources tree is not present at %s" % DIVA)
    try:
        findings = [
            # the REAL credential: a string literal in the source
            {"id": "DIVA-HARDCODE", "file": "HardcodeActivity.java",
             "value": "vendorsecretkey", "check": "literal_present",
             "evidence": "the hardcoded key literal"},
            # a matcher's FALSE POSITIVE: the word "password" appears in
            # the file, but only as a COLUMN NAME in a SQL statement and
            # in a field name -- never as a string literal that is a
            # credential.  The weak check (substring) confirms it; the
            # strict check (literal) refutes it.
            {"id": "DIVA-SQLI-PASSWORD", "file": "SQLInjectionActivity.java",
             "value": "password", "check": "literal_present",
             "evidence": "the matcher matched the word"},
            # the same word, the same file, the WEAK check
            {"id": "DIVA-SQLI-PASSWORD-WEAK", "file": "SQLInjectionActivity.java",
             "value": "password", "check": "string_in_file",
             "evidence": "the matcher matched the word"},
            # a credential that is embedded in a LARGER literal -- a SQL
            # statement, or an API banner.  A whole-literal match
            # MISSES it, so the gate offers a literal_contains check:
            # the secret is there, inside a literal.
            {"id": "DIVA-SQLI-LITERAL", "file": "SQLInjectionActivity.java",
             "value": "passwd123", "check": "literal_contains",
             "evidence": "a seeded password inside a SQL literal"},
            # the API banner -- the key is inside a message literal
            {"id": "DIVA-API-KEY", "file": "APICredsActivity.java",
             "value": "123secretapikey123", "check": "literal_contains",
             "evidence": "an API key inside a banner literal"},
        ]
        report = vg.build_report(findings, DIVA)
        by_id = dict((f["id"], f) for f in report["findings"])
        lines.append("the real DIVA tree: %s" % report["counts"])

        if by_id["DIVA-HARDCODE"]["state"] != vg.REPRODUCED:
            lines.append("FAIL: the hardcoded key is %s"
                         % by_id["DIVA-HARDCODE"]["state"])
            return False, "\n".join(lines)
        lines.append("the hardcoded key is REPRODUCED: %s"
                     % by_id["DIVA-HARDCODE"]["decided_by"])

        # the strict check REFUTES the word-as-a-credential, while the
        # weak check CONFIRMS it -- that is the gate doing its job
        if by_id["DIVA-SQLI-PASSWORD"]["state"] != vg.FALSIFIED:
            lines.append("FAIL: the word-shaped match is %s, expected "
                         "FALSIFIED" % by_id["DIVA-SQLI-PASSWORD"]["state"])
            return False, "\n".join(lines)
        if by_id["DIVA-SQLI-PASSWORD-WEAK"]["state"] != vg.REPRODUCED:
            lines.append("FAIL: the weak check is %s, expected REPRODUCED"
                         % by_id["DIVA-SQLI-PASSWORD-WEAK"]["state"])
            return False, "\n".join(lines)
        lines.append("the SAME word: the strict check falsifies it, the "
                     "weak check reproduces it -- and the report says "
                     "which check decided each")

        if by_id["DIVA-SQLI-LITERAL"]["state"] != vg.REPRODUCED:
            lines.append("FAIL: the seeded password literal is %s"
                         % by_id["DIVA-SQLI-LITERAL"]["state"])
            return False, "\n".join(lines)
        if by_id["DIVA-API-KEY"]["state"] != vg.REPRODUCED:
            lines.append("FAIL: the embedded API key is %s"
                         % by_id["DIVA-API-KEY"]["state"])
            return False, "\n".join(lines)
        lines.append("a credential EMBEDDED in a larger literal is "
                     "reproduced: %s"
                     % by_id["DIVA-API-KEY"]["decided_by"])

        # the verified bucket holds the reproduced findings and NOT the
        # falsified one
        verified = set(report["verified"])
        if "DIVA-HARDCODE" not in verified:
            lines.append("FAIL: the reproduced finding is not verified: %s"
                         % sorted(verified))
            return False, "\n".join(lines)
        if "DIVA-SQLI-PASSWORD" in verified:
            lines.append("FAIL: the falsified finding is verified")
            return False, "\n".join(lines)
        lines.append("the verified bucket holds the reproduced findings "
                     "and not the falsified one: %s" % sorted(verified))
        return True, "\n".join(lines)
    finally:
        pass
