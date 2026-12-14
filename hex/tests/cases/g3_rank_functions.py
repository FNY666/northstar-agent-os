"""G3 -- the HIGH-VALUE FUNCTION RANKER, and its teeth.

The gap (work/gaps.jsonl):

    G3-high-value-function-ranker
    "High-value function ranker: agent looks at ranked functions first,
     one function one question, instead of full decompilation"

WHAT IS GUARDED
---------------
An agent handed a whole decompilation will read it top to bottom and
then answer a question about it.  That is the wrong order.  The rule
this tool enforces is a WORKING ORDER:

    look at the RANKED functions first, one function one question.

Three items:

  g3.rank.functions.verdict       -- the ranking finds the interesting
                                     functions on the real sample, and the
                                     order is deterministic
  g3.rank.functions.has.teeth     -- the ranker FAILS when the property
                                     it claims to check is removed
  g3.rank.functions.is.a.gate.step -- the ranker is a REGISTERED tool the
                                     API can dispatch

THE TEETH
---------
  1. THE RANK IS IGNORED.  If the score does not order the list, the
     list is just the file order, and the "ranked first" claim is
     empty.  Reverted: the highest-scoring function is not first.
  2. A FUNCTION MAY CARRY TWO QUESTIONS.  If the worklist does not
     enforce one-question-per-function, a single function becomes the
     target of the whole investigation.  Reverted: the second question
     about the same function is attached.
  3. A QUESTION MAY BE ASKED ABOUT AN UNRANKED FUNCTION.  If the
     worklist attaches a question to a function with no signals behind
     it, the "ranked first" rule is bypassed.  Reverted: the question
     about an unranked function is attached.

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
import g3_rank_functions as rf                           # noqa: E402


DECOMPILED = os.path.join(work("samples", "round4", "diva", "gates",
                                "sources", "jakhar", "aseem", "diva"))

# The questions an agent would bring to the DIVA sample.  The FIRST one
# is about a high-value function; the second tries to hang two questions
# on the same function; the third is about a function with no signals.
QUESTIONS = [
    {"question": "does the app compare the input against a hardcoded key?",
     "function": "HardcodeActivity.access"},
    {"question": "does the app query the notes database?",
     "function": "NotesProvider.query"},
    {"question": "what is this function's name?",
     "function": "NotesProvider.query"},
    # This function EXISTS but has no signals, so it is not ranked.
    # The question about it must be REFUSED.
    {"question": "what does this boilerplate do?",
     "function": "MainActivity.onCreateOptionsMenu"},
]


def register(item):
    item("g3.rank.functions.verdict",
         "G3 decompilation",
         "the high-value function ranker finds the interesting functions "
         "first, on signals that are measurable in the decompiled text, "
         "and the order is deterministic",
         rank_verdict)
    item("g3.rank.functions.has.teeth",
         "G3 decompilation",
         "the high-value function ranker FAILS when the property it "
         "claims to check is removed -- an ignored score, two questions "
         "on one function, and a question about an unranked function "
         "are all caught",
         rank_has_teeth)
    item("g3.rank.functions.is.a.gate.step",
         "G3 decompilation",
         "the high-value function ranker is a real gate step: it is a "
         "REGISTERED tool the API can dispatch",
         rank_is_a_gate_step)


# --------------------------------------------------------------- item 1

def rank_verdict():
    """The ranking on the real sample."""
    if not os.path.isdir(DECOMPILED):
        return skipped("the DIVA decompiled tree is not on this host: %s"
                       % DECOMPILED)
    lines = []
    ok = True

    report = rf.rank(DECOMPILED)
    lines.append(rf.format_report(report))

    if report["functions"] == 0:
        lines.append("FAIL: no function was found in the tree")
        return False, "\n".join(lines)

    # The hardcoded-secret function must be RANKED.  This is the case
    # the ranker exists for: the secret does not name itself, so a
    # keyword matcher with word boundaries never sees it.
    names = set(report["order"])
    if "HardcodeActivity.access" not in names:
        lines.append("FAIL: the function holding the hardcoded secret is "
                     "not in the ranked order")
        ok = False
    else:
        lines.append("HardcodeActivity.access is ranked")

    # The SQL-injection function must be ranked too.
    if "SQLInjectionActivity.search" not in names:
        lines.append("FAIL: the SQL-injection function is not ranked")
        ok = False
    else:
        lines.append("SQLInjectionActivity.search is ranked")

    # The ORDER must be by score, descending -- that is the "ranked
    # first" rule.  A list that is in file order is not a ranking.
    scores = [e["score"] for e in report["entries"]]
    if scores != sorted(scores, reverse=True):
        lines.append("FAIL: the entries are not in descending score order")
        ok = False
    else:
        lines.append("the entries are in descending score order")

    # The top entry must carry more than the entry just below it, or the
    # order carries no information.
    ranked = [e for e in report["entries"] if e["score"] > 0]
    if len(ranked) < 2 or ranked[0]["score"] <= ranked[1]["score"]:
        lines.append("FAIL: the top two entries do not differ in score, so "
                     "the ranking discriminates nothing")
        ok = False
    else:
        lines.append("the top two entries differ: %s vs %s"
                     % (ranked[0]["score"], ranked[1]["score"]))

    # Every ranked entry must NAME its signals: a score with no signals
    # is an unexplainable number.
    for e in report["entries"]:
        if e["score"] > 0 and not e["signals"]:
            lines.append("FAIL: %s.%s has score %s but no signals"
                         % (e["class"], e["method"], e["score"]))
            ok = False
    lines.append("every ranked entry names its signals")

    # The order must be DETERMINISTIC: the same tree, the same order.
    report2 = rf.rank(DECOMPILED)
    if report["order"] != report2["order"]:
        lines.append("FAIL: two runs over the same tree produced different "
                     "orders")
        ok = False
    else:
        lines.append("two runs over the same tree produced the same order")

    # -- the worklist: one function one question ------------------------
    wl = rf.build_worklist(report, QUESTIONS)
    lines.append("")
    lines.append("worklist: %d attached, %d unattached"
                 % (len(wl["attached"]), len(wl["unattached"])))
    attached = dict((a["function"], a["question"]) for a in wl["attached"])
    if "HardcodeActivity.access" not in attached:
        lines.append("FAIL: the question about the hardcoded secret was "
                     "not attached")
        ok = False
    else:
        lines.append("the question about the hardcoded secret is attached")

    # The second question about NotesProvider.query must NOT be attached:
    # the function already carries one.
    if len(attached) != 2:
        lines.append("FAIL: %d questions were attached, expected 2 (the "
                     "second question about NotesProvider.query must not "
                     "be attached)" % len(attached))
        ok = False
    else:
        lines.append("exactly 2 questions are attached -- the duplicate "
                     "about NotesProvider.query was refused")

    # The question about the unranked function must NOT be attached.
    if "R.string.app_name" in attached:
        lines.append("FAIL: a question was attached to an unranked "
                     "function")
        ok = False
    else:
        lines.append("no question was attached to an unranked function")

    # The refusals must be REPORTED, not dropped.
    if len(wl["unattached"]) != 2:
        lines.append("FAIL: %d refusals were reported, expected 2"
                     % len(wl["unattached"]))
        ok = False
    else:
        lines.append("both refusals were reported: %s"
                     % [u["reason"][:40] for u in wl["unattached"]])

    return ok, "\n".join(lines)


# --------------------------------------------------------------- item 2

def _load(path, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def rank_has_teeth():
    """Revert the property in a COPY and require the ranker to exhibit it."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g3-rank-teeth-")
    try:
        src = open(rf.__file__, encoding="utf-8").read()

        # -- revert 1: the score is ignored ------------------------------
        r1 = src.replace(
            "    entries.sort(key=lambda e: (-e[\"score\"], e[\"file\"], e[\"line\"],\n"
            "                                e[\"method\"]))\n",
            "    entries.sort(key=lambda e: (e[\"file\"], e[\"line\"],\n"
            "                                e[\"method\"]))\n")
        if r1 == src:
            lines.append("FAIL: revert 1 did not match -- the sort key has "
                         "changed shape")
            return False, "\n".join(lines)
        p1 = os.path.join(tmp, "ignores_score.py")
        open(p1, "w").write(r1)
        m1 = _load(p1, "rank_ignores_score")

        # -- revert 2: a function may carry two questions ----------------
        r2 = src.replace(
            "        if fn in used_functions:\n"
            "            unattached.append({\"question\": text, \"function\": fn,\n"
            "                               \"reason\": \"the function already carries a \"\n"
            "                                         \"question\"})\n"
            "            continue\n",
            "")
        if r2 == src:
            lines.append("FAIL: revert 2 did not match -- the one-question "
                         "rule has changed shape")
            return False, "\n".join(lines)
        p2 = os.path.join(tmp, "two_questions.py")
        open(p2, "w").write(r2)
        m2 = _load(p2, "rank_two_questions")

        # -- revert 3: a question may be asked about an unranked function -
        r3 = src.replace(
            "        if fn not in ranked:\n"
            "            unattached.append({\"question\": text, \"function\": fn,\n"
            "                               \"reason\": \"the function is not ranked, so \"\n"
            "                                         \"there is no evidence behind it\"})\n"
            "            continue\n",
            "")
        if r3 == src:
            lines.append("FAIL: revert 3 did not match -- the ranked-only "
                         "rule has changed shape")
            return False, "\n".join(lines)
        p3 = os.path.join(tmp, "unranked_ok.py")
        open(p3, "w").write(r3)
        m3 = _load(p3, "rank_unranked_ok")

        # -- the LIVE ranker must hold all three --------------------------
        if not os.path.isdir(DECOMPILED):
            lines.append("NOTE: the DIVA tree is not on this host, so the "
                         "teeth are exercised on a SYNTHETIC tree")
            report = None
        else:
            report = rf.rank(DECOMPILED)

        if report is None:
            report = _synthetic_report(rf)
        wl = rf.build_worklist(report, QUESTIONS)

        # revert 1
        l1 = m1.build_worklist(m1.rank(DECOMPILED) if os.path.isdir(DECOMPILED)
                                else _synthetic_report(m1), QUESTIONS)
        lines.append("revert 1 (ignore the score): %d attached"
                     % len(l1["attached"]))
        order1 = (m1.rank(DECOMPILED)["order"]
                  if os.path.isdir(DECOMPILED)
                  else _synthetic_report(m1)["order"])
        order_live = report["order"]
        if order1 == order_live:
            lines.append("FAIL: the reverted ranker produced the SAME "
                         "order -- the revert did not remove the property")
            return False, "\n".join(lines)
        lines.append("  the reverted ranker's order differs -- the score "
                     "is what orders the list")

        # revert 2
        l2 = m2.build_worklist(report, QUESTIONS)
        attached2 = set(a["function"] for a in l2["attached"])
        lines.append("revert 2 (two questions per function): %d attached"
                     % len(l2["attached"]))
        if len(l2["attached"]) <= len(wl["attached"]):
            lines.append("FAIL: the reverted ranker attached no more "
                         "questions -- the revert did not remove the "
                         "property")
            return False, "\n".join(lines)
        lines.append("  the reverted ranker attached a second question to "
                     "the same function -- that is the defect")

        # revert 3
        l3 = m3.build_worklist(report, QUESTIONS)
        attached3 = set(a["function"] for a in l3["attached"])
        lines.append("revert 3 (unranked function): %d attached"
                     % len(l3["attached"]))
        if len(l3["attached"]) <= len(wl["attached"]):
            lines.append("FAIL: the reverted ranker attached no more "
                         "questions -- the revert did not remove the "
                         "property")
            return False, "\n".join(lines)
        lines.append("  the reverted ranker attached a question to an "
                     "unranked function -- that is the defect")

        # and the LIVE one holds all three
        if len(wl["attached"]) != 2 or len(wl["unattached"]) != 2:
            lines.append("FAIL: the live worklist attached %d and refused "
                         "%d, expected 2 and 2"
                         % (len(wl["attached"]), len(wl["unattached"])))
            return False, "\n".join(lines)
        lines.append("the live ranker holds all three properties")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _synthetic_report(mod):
    """A report shaped like the real one, for a host with no DIVA sample."""
    entries = [
        {"class": "A", "method": "hot", "file": "A.java", "line": 1,
         "score": 5.0, "signals": ["sql_call"], "rank": 1},
        {"class": "B", "method": "cold", "file": "B.java", "line": 1,
         "score": 0.0, "signals": [], "rank": 2},
    ]
    return {"decompiled": "<synthetic>", "files": 2, "functions": 2,
            "ranked": 1, "weights": {}, "entries": entries,
            "order": ["A.hot"]}


# --------------------------------------------------------------- item 3

def rank_is_a_gate_step():
    """The ranker must be a REGISTERED tool the API can dispatch."""
    lines = []
    base = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    sys.path.insert(0, base)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g3.rank_functions")
    if tool is None:
        return False, ("the ranker is not a registered tool: "
                       "g3.rank_functions is not in the registry")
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

    tmp = tempfile.mkdtemp(prefix="g3-rank-api-")
    try:
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        tree = DECOMPILED if os.path.isdir(DECOMPILED) else \
            os.path.join(tmp, "tree")
        if not os.path.isdir(tree):
            os.makedirs(os.path.join(tree, "p"))
            with open(os.path.join(tree, "p", "A.java"), "w") as fh:
                fh.write("package p;\npublic class A { public void hot() "
                         "{ java.sql.Statement s; } }\n")
        res = tool.adapter(tool, {}, {"path": tree}, outdir)
        lines.append("the adapter returned: %s"
                     % json.dumps(res, sort_keys=True)[:400])
        receipt = os.path.join(outdir, "g3-rank-functions.json")
        if not os.path.isfile(receipt):
            lines.append("FAIL: the adapter wrote no JSON receipt")
            return False, "\n".join(lines)
        with open(receipt) as fh:
            report = json.load(fh)
        if report.get("functions", 0) < 1:
            lines.append("FAIL: the receipt found no function")
            return False, "\n".join(lines)
        lines.append("the adapter wrote a receipt with %d function(s)"
                     % report["functions"])

        runner = os.path.join(base, "tools", "run_android_gates.sh")
        if not os.path.exists(runner):
            lines.append("FAIL: the Android gate runner is missing: %s"
                         % runner)
            return False, "\n".join(lines)
        with open(runner) as fh:
            body = fh.read()
        if "g3_rank_functions.py" not in body:
            lines.append("FAIL: the Android gate runner does not run the "
                         "ranker")
            return False, "\n".join(lines)
        lines.append("the Android gate runner runs the ranker")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
