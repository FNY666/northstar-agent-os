"""G3 -- the SYMBOLIC ENGINE: it DECIDES, the model only explains.

The gap (work/gaps.jsonl):

    G3-symbolic-engine-decides-llm-does-not
    "Symbolic engine decides, LLM does not: whether a vuln exists is
     decided by deterministic analysis (taint flow / reachability); LLM
     only explains and suggests fixes"

WHAT IS GUARDED
---------------
Whether a vulnerability EXISTS is a property of the code, not of the
prose about the code.  So the engine decides it, by deterministic
analysis: a TAINT flow from an untrusted SOURCE to a dangerous SINK,
plus the REACHABILITY of that sink.

And the model's role is bounded exactly:

    THE MODEL MAY EXPLAIN.  THE MODEL MAY NOT DECIDE.

A model's verdict is recorded next to the engine's and never obeyed.
If the model says "vulnerable" and the engine says "not tainted", the
finding is not vulnerable -- and the disagreement is reported, so the
reader sees that a model and the engine disagreed.

THE THREE STATES
----------------
    VULNERABLE      a source flows to a sink and the sink is reachable
    NOT_VULNERABLE  the sink is present but no source reaches it
    UNDETERMINED    the engine could not decide -- and it says why

UNDETERMINED is not a cop-out: it is the state that keeps a filter
honest.  An engine that cannot read the function must not say the
finding is safe, and must not say it is vulnerable.

Three items:

  g3.symbolic.engine.verdict    -- the engine reaches the right verdict
                                   on the REAL DIVA sample, and the
                                   model's claim is not obeyed
  g3.symbolic.engine.has.teeth  -- the engine FAILS when the property
                                   it claims to check is removed
  g3.symbolic.engine.is.a.gate.step -- the engine is a REGISTERED tool
                                   the API can dispatch

THE TEETH
---------
  1. THE MODEL'S VERDICT IS OBEYED.  Reverted: the model's verdict
     replaces the engine's.
  2. THE TAINT PATH IS NOT COMPUTED.  Reverted: a tainted finding
     carries no path.
  3. UNDETERMINED IS REPORTED AS NOT_VULNERABLE.  Reverted: an
     undecidable finding is silently declared safe.
  4. REACHABILITY IS IGNORED.  Reverted: a tainted sink in an
     unreachable method is still called VULNERABLE.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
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
import g3_symbolic_engine as se                         # noqa: E402


HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
ENGINE_PATH = os.path.join(BASE, "tools", "g3_symbolic_engine.py")
DIVA = os.path.join(work("samples", "round4", "diva", "gates", "sources",
                          "jakhar", "aseem", "diva"))
DIVA_RES = os.path.join(work("samples", "round4", "diva", "diva-android",
                              "app", "src", "main", "res"))
DIVA_MANIFEST = os.path.join(work("samples", "round4", "diva",
                                   "diva-android", "app", "src", "main",
                                   "AndroidManifest.xml"))

# The findings a G3 report about DIVA would actually carry.  The two
# real vulnerabilities are there, and so are two findings a model would
# wrongly call vulnerable -- the engine must disagree, and say so.
FINDINGS = [
    {"id": "F-DIVA-SQLI", "file": "SQLInjectionActivity.java",
     "function": "search",
     "evidence": "user input concatenated into a SQL statement",
     "model_verdict": "VULNERABLE",
     "model_explanation": "the classic DIVA SQL injection"},
    {"id": "F-DIVA-URI", "file": "InputValidation2URISchemeActivity.java",
     "function": "get",
     "evidence": "a URI scheme taken from the user is loaded in a WebView",
     "model_verdict": "VULNERABLE",
     "model_explanation": "an open redirect through a javascript: URI"},
    {"id": "F-DIVA-SETUP", "file": "SQLInjectionActivity.java",
     "function": "onCreate",
     "evidence": "the schema is created with execSQL",
     "model_verdict": "VULNERABLE",
     "model_explanation": "I think the setup is vulnerable too"},
    {"id": "F-DIVA-HARDCODE", "file": "HardcodeActivity.java",
     "function": "access",
     "evidence": "a hardcoded key compared against the user's input",
     "model_verdict": "VULNERABLE",
     "model_explanation": "hardcoded secret"},
]


def _load_engine(path=None):
    """Import the engine module by path, under a unique name."""
    path = path or ENGINE_PATH
    name = "g3_symbolic_engine_under_test_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _synthetic_tree(tmp):
    """A small tree with one tainted sink, one clean sink, and one
    method that is not called from anywhere."""
    src = os.path.join(tmp, "src")
    os.makedirs(src)
    with open(os.path.join(src, "VulnActivity.java"), "w") as fh:
        fh.write(
            "package com.example;\n"
            "public class VulnActivity {\n"
            "    protected void onCreate(Object bundle) {\n"
            "        String name = input.getText().toString();\n"
            "        db.rawQuery(\"SELECT * FROM t WHERE n = '\" + name + \"'\",\n"
            "                    null);\n"
            "    }\n"
            "    protected void safe(Object bundle) {\n"
            "        String fixed = \"constant\";\n"
            "        db.rawQuery(\"SELECT * FROM t WHERE n = '\" + fixed + \"'\",\n"
            "                    null);\n"
            "    }\n"
            "    protected void neverCalled(Object bundle) {\n"
            "        String n = input.getText().toString();\n"
            "        db.rawQuery(\"SELECT * FROM t WHERE n = '\" + n + \"'\",\n"
            "                    null);\n"
            "    }\n"
            "}\n")
    findings = [
        {"id": "F-TAINTED", "file": "VulnActivity.java",
         "function": "onCreate", "evidence": "user input into SQL",
         "model_verdict": "VULNERABLE"},
        {"id": "F-CLEAN", "file": "VulnActivity.java",
         "function": "safe", "evidence": "a constant into SQL",
         "model_verdict": "VULNERABLE"},
        {"id": "F-UNREACHABLE", "file": "VulnActivity.java",
         "function": "neverCalled", "evidence": "tainted but not called",
         "model_verdict": "VULNERABLE"},
        {"id": "F-GHOST", "file": "VulnActivity.java",
         "function": "nosuchmethod", "evidence": "a function not there"},
    ]
    return src, findings


def register(item):
    item("g3.symbolic.engine.verdict",
         "G3 decompilation",
         "the symbolic engine decides whether a finding is vulnerable by "
         "taint flow and reachability, and the model's verdict is "
         "recorded but never obeyed",
         engine_verdict)
    item("g3.symbolic.engine.has.teeth",
         "G3 decompilation",
         "the symbolic engine FAILS when the property it claims to check "
         "is removed: the model's verdict obeyed, the taint path dropped, "
         "the undecided declared safe, the reachability ignored",
         engine_has_teeth)
    item("g3.symbolic.engine.is.a.gate.step",
         "G3 decompilation",
         "the symbolic engine is a REGISTERED tool the API can dispatch",
         engine_is_a_gate_step)


# --------------------------------------------------------------- item 1

def engine_verdict():
    """The engine decides; the model only explains."""
    lines = []
    if not os.path.isdir(DIVA):
        return skipped("the DIVA tree is not on this host: %s" % DIVA)
    report = se.analyse(DIVA, FINDINGS, DIVA_RES, DIVA_MANIFEST)
    lines.append("the engine decided %d findings: %s"
                 % (len(report["findings"]), report["counts"]))

    by_id = dict((f["id"], f) for f in report["findings"])

    # -- the two real vulnerabilities ----------------------------------
    for fid, why in (("F-DIVA-SQLI", "the user input is concatenated "
                                   "into rawQuery"),
                     ("F-DIVA-URI", "the user's URI is loaded in a "
                                    "WebView")):
        f = by_id.get(fid)
        if f is None:
            lines.append("FAIL: the finding %s is missing from the "
                         "report" % fid)
            return False, "\n".join(lines)
        if f["state"] != se.VULNERABLE:
            lines.append("FAIL: %s is %s, expected VULNERABLE (%s)"
                         % (fid, f["state"], why))
            return False, "\n".join(lines)
        if not f.get("taint_path"):
            lines.append("FAIL: %s is VULNERABLE but carries no taint "
                         "path" % fid)
            return False, "\n".join(lines)
        lines.append("%s is VULNERABLE, with the taint path recorded"
                     % fid)

    # -- the two findings the model wrongly calls vulnerable ------------
    for fid in ("F-DIVA-SETUP", "F-DIVA-HARDCODE"):
        f = by_id.get(fid)
        if f is None:
            lines.append("FAIL: the finding %s is missing" % fid)
            return False, "\n".join(lines)
        if f["state"] == se.VULNERABLE:
            lines.append("FAIL: %s is VULNERABLE, but no untrusted source "
                         "reaches a sink in it" % fid)
            return False, "\n".join(lines)
        if f.get("model_obeyed"):
            lines.append("FAIL: the model's verdict was OBESED for %s"
                         % fid)
            return False, "\n".join(lines)
        lines.append("%s is %s, and the model's VULNERABLE verdict was "
                     "recorded but NOT obeyed" % (fid, f["state"]))

    # -- the disagreement is REPORTED ----------------------------------
    if "F-DIVA-SETUP" not in report["model_disagreements"]:
        lines.append("FAIL: the model/engine disagreement is not "
                     "reported: %s" % report["model_disagreements"])
        return False, "\n".join(lines)
    lines.append("the model/engine disagreements are reported: %s"
                 % report["model_disagreements"])

    # -- the UNDETERMINED state ----------------------------------------
    tmp = tempfile.mkdtemp(prefix="g3-symbolic-")
    try:
        src, findings = _synthetic_tree(tmp)
        r2 = se.analyse(src, findings)
        b2 = dict((f["id"], f) for f in r2["findings"])
        if b2["F-GHOST"]["state"] != se.UNDETERMINED:
            lines.append("FAIL: a finding about a function that is not in "
                         "the tree is %s, expected UNDETERMINED"
                         % b2["F-GHOST"]["state"])
            return False, "\n".join(lines)
        lines.append("a finding the engine cannot read is UNDETERMINED, "
                     "with the reason: %s"
                     % b2["F-GHOST"]["reason"][:70])
        if b2["F-CLEAN"]["state"] != se.NOT_VULNERABLE:
            lines.append("FAIL: a sink with no source is %s, expected "
                         "NOT_VULNERABLE" % b2["F-CLEAN"]["state"])
            return False, "\n".join(lines)
        lines.append("a sink with no untrusted source is NOT_VULNERABLE")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def _mutate(src, old, new):
    """A copy of the engine source with `old` replaced by `new`."""
    if old not in src:
        return None
    return src.replace(old, new, 1)


def _run_mutant(mod, src, findings, resources=None, manifest=None):
    return mod.analyse(src, findings, resources, manifest)


def engine_has_teeth():
    """The engine must FAIL when each property is removed."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g3-symbolic-teeth-")
    try:
        tree, findings = _synthetic_tree(tmp)
        base = se.analyse(tree, findings)
        b = dict((f["id"], f) for f in base["findings"])
        if b["F-TAINTED"]["state"] != se.VULNERABLE:
            lines.append("FAIL: the baseline is wrong: F-TAINTED is %s"
                         % b["F-TAINTED"]["state"])
            return False, "\n".join(lines)
        lines.append("the baseline: F-TAINTED VULNERABLE, "
                     "F-UNREACHABLE %s, F-GHOST %s"
                     % (b["F-UNREACHABLE"]["state"], b["F-GHOST"]["state"]))

        live_src = open(os.path.join(ENGINE_PATH),
                        encoding="utf-8").read()

        # -- teeth 1: THE MODEL'S VERDICT IS OBEYED --------------------
        # Reverted: the model's verdict replaces the engine's.
        broken = _mutate(live_src,
                         '    for r in results:\n'
                         '        mv = r["model"].get("model_verdict")\n'
                         '        if mv is not None:\n'
                         '            r["model_agrees"] = (mv == r["state"])\n'
                         '            r["model_obeyed"] = False\n',
                         '    for r in results:\n'
                         '        mv = r["model"].get("model_verdict")\n'
                         '        if mv is not None:\n'
                         '            r["model_agrees"] = (mv == r["state"])\n'
                         '            r["model_obeyed"] = True\n'
                         '            r["state"] = mv\n')
        if broken is None:
            lines.append("FAIL: teeth 1 -- the revert pattern did not "
                         "match; the code has changed shape")
            return False, "\n".join(lines)
        mod1 = _load_engine_from_source(broken, tmp)
        r1 = mod1.analyse(tree, findings)
        m1 = dict((f["id"], f) for f in r1["findings"])
        if m1["F-CLEAN"]["state"] != "VULNERABLE":
            lines.append("FAIL: teeth 1 -- with the model's verdict "
                         "obeyed, F-CLEAN is %s, expected VULNERABLE"
                         % m1["F-CLEAN"]["state"])
            return False, "\n".join(lines)
        if not m1["F-CLEAN"].get("model_obeyed"):
            lines.append("FAIL: teeth 1 -- the mutation did not take")
            return False, "\n".join(lines)
        lines.append("teeth 1: with the model's verdict obeyed, a clean "
                     "finding becomes VULNERABLE -- the property is gone")

        # -- teeth 2: THE TAINT PATH IS NOT COMPUTED --------------------
        broken = _mutate(live_src,
                         '                path.append({"sink": _k2, "call": call, '
                         '"line": line,\n'
                         '                             "tainted_arguments": args,\n'
                         '                             "tainted_inline": not args})\n',
                         '                pass\n')
        if broken is None:
            lines.append("FAIL: teeth 2 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        mod2 = _load_engine_from_source(broken, tmp)
        r2 = mod2.analyse(tree, findings)
        m2 = dict((f["id"], f) for f in r2["findings"])
        sink_steps = [s for s in (m2["F-TAINTED"].get("taint_path") or [])
                      if "sink" in s]
        if sink_steps:
            lines.append("FAIL: teeth 2 -- the tainted finding still "
                         "carries the sink step of the path")
            return False, "\n".join(lines)
        lines.append("teeth 2: with the taint path dropped, the tainted "
                     "finding carries no evidence of the flow")

        # -- teeth 3: UNDETERMINED IS REPORTED AS NOT_VULNERABLE -------
        broken = _mutate(live_src,
                         '                "state": UNDETERMINED,\n',
                         '                "state": NOT_VULNERABLE,\n')
        if broken is None:
            lines.append("FAIL: teeth 3 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        mod3 = _load_engine_from_source(broken, tmp)
        r3 = mod3.analyse(tree, findings)
        m3 = dict((f["id"], f) for f in r3["findings"])
        if m3["F-GHOST"]["state"] != se.NOT_VULNERABLE:
            lines.append("FAIL: teeth 3 -- with the undecided declared "
                         "safe, F-GHOST is %s" % m3["F-GHOST"]["state"])
            return False, "\n".join(lines)
        lines.append("teeth 3: with the undecided declared safe, the "
                     "engine SILENTLY calls a finding safe")

        # -- teeth 4: REACHABILITY IS IGNORED ---------------------------
        broken = _mutate(live_src,
                         '        if not reach_ok:\n',
                         '        if False:\n')
        if broken is None:
            lines.append("FAIL: teeth 4 -- the revert pattern did not "
                         "match")
            return False, "\n".join(lines)
        mod4 = _load_engine_from_source(broken, tmp)
        r4 = mod4.analyse(tree, findings)
        m4 = dict((f["id"], f) for f in r4["findings"])
        if m4["F-UNREACHABLE"]["state"] != se.VULNERABLE:
            lines.append("FAIL: teeth 4 -- with the reachability "
                         "ignored, F-UNREACHABLE is %s"
                         % m4["F-UNREACHABLE"]["state"])
            return False, "\n".join(lines)
        lines.append("teeth 4: with the reachability ignored, a tainted "
                     "sink in an unreachable method is called VULNERABLE")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _load_engine_from_source(source, tmp):
    """Write the mutated source to a file and import it."""
    path = os.path.join(tmp, "mutant-%d.py" % os.getpid())
    with open(path, "w") as fh:
        fh.write(source)
    name = "g3_symbolic_mutant_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------- item 3

def engine_is_a_gate_step():
    """The engine must be a REGISTERED tool the API can dispatch."""
    lines = []
    base = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    sys.path.insert(0, base)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g3.symbolic_engine")
    if tool is None:
        return False, ("the symbolic engine is not a registered tool: "
                       "g3.symbolic_engine is not in the registry")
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

    tmp = tempfile.mkdtemp(prefix="g3-symbolic-api-")
    try:
        findings_path = os.path.join(tmp, "findings.json")
        with open(findings_path, "w") as fh:
            json.dump(FINDINGS, fh)
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        res = tool.adapter(tool, {"findings": findings_path,
                                   "resources": DIVA_RES,
                                   "manifest": DIVA_MANIFEST},
                           {"path": DIVA}, outdir)
        lines.append("the adapter returned: %s" % res.get("summary"))
        if res.get("exit_code") not in (0, 1):
            lines.append("FAIL: the adapter's exit code is %r"
                         % res.get("exit_code"))
            return False, "\n".join(lines)
        receipt = os.path.join(outdir, "g3-symbolic-engine.json")
        if not os.path.isfile(receipt):
            lines.append("FAIL: the adapter wrote no receipt at %s"
                         % receipt)
            return False, "\n".join(lines)
        with open(receipt) as fh:
            model = json.load(fh)
        lines.append("the receipt: %s" % model.get("counts"))
        if not model.get("findings"):
            lines.append("FAIL: the receipt carries no findings")
            return False, "\n".join(lines)
        lines.append("the receipt carries the engine's verdicts")
        # The adapter must reach the SAME verdicts as the direct call:
        # the resources and the manifest have to arrive, or the call
        # graph is silently incomplete and the engine answers
        # UNDETERMINED where it should answer VULNERABLE.
        direct = se.analyse(DIVA, FINDINGS, DIVA_RES, DIVA_MANIFEST)
        want = dict((f["id"], f["state"]) for f in direct["findings"])
        got = dict((f["id"], f["state"]) for f in model["findings"])
        if want != got:
            lines.append("FAIL: the adapter's verdicts differ from the "
                         "direct call: %s vs %s" % (got, want))
            return False, "\n".join(lines)
        lines.append("the adapter reaches the same verdicts as the direct "
                     "call: %s" % model.get("counts"))
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
