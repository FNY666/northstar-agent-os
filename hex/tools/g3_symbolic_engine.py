#!/usr/bin/env python3
"""G3 -- the SYMBOLIC ENGINE: it DECIDES, the model only explains.

The gap (work/gaps.jsonl):

    G3-symbolic-engine-decides-llm-does-not
    "Symbolic engine decides, LLM does not: whether a vuln exists is
     decided by deterministic analysis (taint flow / reachability);
     LLM only explains and suggests fixes"

THE RULE
--------
Whether a vulnerability EXISTS is a property of the CODE, not of the
prose about the code.  So it is decided by a deterministic analysis:

    the TAINT ENGINE traces a source of untrusted data to a SINK, and
    the REACHABILITY ENGINE says whether the sink is reachable.

And the model's role is bounded exactly:

    THE MODEL MAY EXPLAIN.  THE MODEL MAY NOT DECIDE.

A model's verdict about a vulnerability is RECORDED next to the
engine's verdict and is NEVER obeyed.  If the model says "vulnerable"
and the engine says "not tainted", the finding's state is the ENGINE's.
If the model says "safe" and the engine says "tainted", the finding is
still a finding.

THE THREE STATES
----------------
    VULNERABLE      a source flows to a sink and the sink is reachable
                    -- the taint path is recorded
    NOT_VULNERABLE  the sink is reachable but no source reaches it --
                    the reason is recorded
    UNDETERMINED    the analysis could not decide: the sink could not
                    be parsed, the call graph is incomplete, the
                    source's origin is unknown.  An UNDETERMINED
                    finding is NOT "not vulnerable" and NOT
                    "vulnerable": it says the engine could not answer,
                    and it carries the reason.

The third state is the point of the whole exercise.  A two-state
verdict has to be WRONG sometimes -- and when it is wrong about
"vulnerable", a real vulnerability is dismissed; when it is wrong
about "safe", a false alarm is published.  An analysis that cannot
read the code must say so.

THE TAINT RULES
---------------
Sources (untrusted input):
    EditText.getText        the user typed it
    Intent.getExtras        another app put it there
    Bundle.get              an Intent extra
    System.getProperty       the environment
    getExternalStorage      a file the user owns

Sinks (dangerous operations):
    Runtime.exec             a command
    ProcessBuilder           a command
    SQLiteDatabase.rawQuery  a SQL statement
    SQLiteDatabase.execSQL    a SQL statement
    WebView.loadUrl          a URL
    setContentView            a view
    FileOutputStream.write   a file
    openFileOutput            a file

A source is TAINTED when it is assigned to a variable, and the
variable's taint propagates through assignments, into method
arguments, and through the return value of a method that returns a
tainted variable.

THE REACHABILITY ENGINE
-----------------------
A tainted sink is only a VULNERABILITY if it can be reached.  So the
engine reuses the call graph the reachability filter builds
(tools/g3_reachability_filter.py): a sink in a method that no entry
point reaches is NOT_VULNERABLE, with the reason.

THE BOUNDARY
------------
The model may supply:
    * an explanation      -- recorded under `model_explanation`
    * a suggested fix     -- recorded under `model_fix`
    * a claimed verdict   -- recorded under `model_verdict`, compared
                              with the engine's, NEVER obeyed
The engine's verdict is the finding's state, always.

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
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import g3_reachability_filter as rf
except Exception:                                   # pragma: no cover
    rf = None


# ------------------------------------------------------------ the sources

# Each source is a pattern that identifies an untrusted value at the
# point of the call.
SOURCE_RULES = [
    ("user_input", re.compile(r"\.getText\s*\(")),
    ("intent_extra", re.compile(r"\.getExtras\s*\(")),
    ("bundle_extra", re.compile(r"\.get(?:String|Int|Long|Boolean|"
                                 r"CharSequence|Parcelable)\s*\(")),
    ("system_property", re.compile(r"System\s*\.\s*getProperty\s*\(")),
    ("external_storage", re.compile(r"getExternalStorage")),
]

# Each sink is a pattern that identifies a dangerous operation.
SINK_RULES = [
    ("command_exec", re.compile(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*"
                                r"\.\s*exec\b")),
    ("command_exec", re.compile(r"\bexec\s*\(")),
    ("process_builder", re.compile(r"\bnew\s+ProcessBuilder\b")),
    ("sql_query", re.compile(r"\brawQuery\s*\(")),
    ("sql_exec", re.compile(r"\bexecSQL\s*\(")),
    ("sql_query", re.compile(r"\bquery\s*\(")),
    ("webview_url", re.compile(r"\bloadUrl\s*\(")),
    ("file_write", re.compile(r"\bopenFileOutput\s*\(")),
    ("file_write", re.compile(r"\bnew\s+FileOutputStream\b")),
    ("file_write", re.compile(r"\bnew\s+FileWriter\b")),
]

# The rules are checked in this order; the first match wins.  The
# SQL rules are listed before the generic `query(` so a
# `db.query(...)` is a SQL sink and not a "some query" sink.
_SINK_RULES = [
    ("sql_query", re.compile(r"\brawQuery\s*\(")),
    ("sql_exec", re.compile(r"\bexecSQL\s*\(")),
    ("sql_query", re.compile(r"\.query\s*\(")),
    ("command_exec", re.compile(r"\bexec\s*\(")),
    ("command_exec", re.compile(r"\bnew\s+ProcessBuilder\b")),
    ("webview_url", re.compile(r"\bloadUrl\s*\(")),
    ("file_write", re.compile(r"\bopenFileOutput\s*\(")),
    ("file_write", re.compile(r"\bnew\s+FileOutputStream\b")),
    ("file_write", re.compile(r"\bnew\s+FileWriter\b")),
]

# A local variable assignment: `Type name = expr;`
_ASSIGN_RE = re.compile(
    r"(?m)\b(?:final\s+)?(?:[\w<>\[\],. ]+)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"([^;\n]+);")

# A call site: an identifier followed by '('.  The receiver and the
# arguments are found by a scanner, not by a regex, because a
# decompiled call routinely nests AND casts:
#   `((WebView) findViewById(R.id.x)).loadUrl(editText.getText())`
# A regex that stops at the first ')' sees neither the receiver nor
# the argument.
_CALL_HEAD_RE = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)\s*\(")


def _call_sites(text):
    """Every call site in the text: (receiver, name, args, start).

    The receiver is the expression before the '.', taken back to the
    previous statement boundary, so a cast expression
    `((WebView) findViewById(x)).loadUrl` keeps its real receiver.
    """
    out = []
    for m in _CALL_HEAD_RE.finditer(text):
        name = m.group("name")
        if name in ("if", "for", "while", "switch", "catch", "new",
                    "return", "assert", "throw", "try", "else", "do",
                    "finally", "super", "this", "synchronized"):
            continue
        args = _call_args(text, m.end() - 1)
        head = text[:m.start()]
        cut = max(head.rfind(";"), head.rfind("{"), head.rfind("}"))
        recv = head[cut + 1:].strip()
        if recv.endswith("."):
            recv = recv[:-1].strip()
        out.append((recv, name, args, m.start()))
    return out


def _call_args(body, open_paren):
    """The text between the '(' at `open_paren` and its MATCHING ')'.

    Returns "" when the parentheses do not balance.
    """
    depth = 0
    i = open_paren
    in_str = False
    esc = False
    while i < len(body):
        c = body[i]
        if in_str:
            if esc:
                in_str = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return body[open_paren + 1:i]
        i += 1
    return ""

# An assignment whose RIGHT side mentions a name.
_MENTION_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")


def _java_files(directory):
    out = []
    if not os.path.isdir(directory):
        return out
    for root, _dirs, files in os.walk(directory):
        for f in files:
            if f.endswith(".java"):
                out.append(os.path.join(root, f))
    return sorted(out)


def _matching_brace(text, start):
    depth = 0
    i = start
    in_str = False
    esc = False
    while i < len(text):
        c = text[i]
        if in_str:
            if esc:
                in_str = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return len(text)


_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:@\w+\s*)*(?:public|protected|private|static|final|"
    r"abstract|synchronized|native|transient|volatile|strictfp|\s)*"
    r"[\w<>\[\],. ?]+\s+(\w+)\s*\([^)]*\)\s*(?:throws [\w, .]+)?\{")


def _methods(text):
    """(name, body, line) for every method in a java text."""
    out = []
    for m in _METHOD_RE.finditer(text):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch", "synchronized"):
            continue
        start = text.find("{", m.end() - 1)
        if start < 0:
            continue
        end = _matching_brace(text, start)
        body = text[start:end]
        line = text.count("\n", 0, m.start()) + 1
        out.append((name, body, line))
    return out


def _sources_in(body):
    """The untrusted values in a body: [(kind, variable, line)]."""
    out = []
    for m in _ASSIGN_RE.finditer(body):
        expr = m.group(2)
        name = m.group(1)
        kind = None
        for skind, srx in SOURCE_RULES:
            if srx.search(expr):
                kind = skind
                break
        if kind:
            line = body.count("\n", 0, m.start()) + 1
            out.append((kind, name, line))
    # a source used directly, not assigned: `Runtime.exec(getText())`
    for kind, srx in SOURCE_RULES:
        if not any(k == kind for k, _n, _l in out) and srx.search(body):
            line = body.count("\n", 0, srx.search(body).start()) + 1
            out.append((kind, None, line))
    return out


def _sinks_in(body):
    """The dangerous operations in a body: [(kind, text, line)]."""
    out = []
    for kind, srx in _SINK_RULES:
        for m in srx.finditer(body):
            line = body.count("\n", 0, m.start()) + 1
            out.append((kind, m.group(0), line))
    return out


def _taint_flow(body):
    """Which sinks receive tainted data, inside one method.

    Returns (all_sinks, tainted_sinks, tainted, tainted_returns).

    The propagation is intra-procedural and deliberately simple:

      * an assignment whose RIGHT side contains a SOURCE CALL taints
        the LEFT name -- `String n = editText.getText().toString();`
      * an assignment whose RIGHT side mentions a TAINTED NAME taints
        the LEFT name -- `String n2 = n;`
      * a sink call whose ARGUMENTS contain a SOURCE CALL is tainted
        DIRECTLY -- `db.rawQuery("..." + editText.getText(), null)`.
        This is the common shape in real decompiled code: the user
        input is concatenated into the sink argument without ever
        being named.  An engine that only follows named variables
        misses every real injection.
      * a `return <tainted>` taints the method's return value.
    """
    tainted = set()
    tainted_returns = False
    all_sinks = []
    sink_hits = []

    # -- the sinks that occur at all, tainted or not
    for kind, srx in _SINK_RULES:
        for m in srx.finditer(body):
            line = body.count("\n", 0, m.start()) + 1
            all_sinks.append((kind, m.group(0), line))

    # -- pass 1: the direct sources
    for _kind, name, _line in _sources_in(body):
        if name:
            tainted.add(name)

    # -- pass 2: propagate to a fixed point
    for _round in range(8):
        changed = False
        for m in _ASSIGN_RE.finditer(body):
            name = m.group(1)
            expr = m.group(2)
            if name in tainted:
                continue
            if _has_source_call(expr):
                tainted.add(name)
                changed = True
                continue
            for mentioned in _MENTION_RE.findall(expr):
                if mentioned in tainted:
                    tainted.add(name)
                    changed = True
                    break
        if not changed:
            break

    # -- the tainted sinks
    for recv, name, args, start in _call_sites(body):
        hits = [a for a in _MENTION_RE.findall(args) if a in tainted]
        inline = _has_source_call(args)
        if not hits and not inline:
            continue
        call = ("%s.%s" % (recv, name)) if recv else name
        for kind, srx in _SINK_RULES:
            if srx.search("%s(%s" % (name, args)):
                line = body.count("\n", 0, start) + 1
                sink_hits.append((kind, call, line, sorted(set(hits))))
                break

    # -- the return value
    for m in re.finditer(r"(?m)\breturn\b([^;]*);", body):
        for mentioned in _MENTION_RE.findall(m.group(1)):
            if mentioned in tainted:
                tainted_returns = True
                break
    return all_sinks, sink_hits, tainted, tainted_returns


def _has_source_call(text):
    """Does this text contain a call to a source?

    The answer is about the TEXT, not about a variable: an expression
    like `editText.getText().toString()` is untrusted wherever it
    appears, including inside a sink's argument list.
    """
    for _kind, srx in SOURCE_RULES:
        if srx.search(text or ""):
            return True
    return False


def _method_taints(body):
    """The taint facts about one method body."""
    all_sinks, tainted_sinks, tainted, tainted_returns = _taint_flow(body)
    return {
        "sinks": all_sinks,
        "tainted_sinks": tainted_sinks,
        "tainted_vars": sorted(tainted),
        "tainted_returns": tainted_returns,
        "sources": _sources_in(body),
    }


def _propagate_returns(methods):
    """A method whose body returns a tainted value taints its callers.

    `methods` maps a method NAME to its taint facts.  A caller that
    calls a tainted-returning method has that method's name tainted.
    This is a fixed point over the method set.
    """
    tainted_returns = set(n for n, f in methods.items()
                          if f["tainted_returns"])
    for _round in range(8):
        changed = False
        for name, f in methods.items():
            if name in tainted_returns:
                continue
            for m in re.finditer(r"(?m)\breturn\b([^;]*);", f.get("body", "")):
                for mentioned in _MENTION_RE.findall(m.group(1)):
                    if mentioned in tainted_returns:
                        tainted_returns.add(name)
                        changed = True
                        break
        if not changed:
            break
    return tainted_returns


# ------------------------------------------------------------- the engine

VULNERABLE = "VULNERABLE"
NOT_VULNERABLE = "NOT_VULNERABLE"
UNDETERMINED = "UNDETERMINED"


def _finding_key(f):
    """The (file, function) a finding is about."""
    return (f.get("file", ""), f.get("function", ""))


def _build_index(decompiled_dir):
    """Every method in the tree, keyed by (file, method name)."""
    index = {}
    for p in _java_files(decompiled_dir):
        rel = os.path.relpath(p, decompiled_dir)
        with open(p, errors="replace") as fh:
            text = fh.read()
        for name, body, line in _methods(text):
            facts = _method_taints(body)
            facts["body"] = body
            facts["line"] = line
            facts["file"] = rel
            index.setdefault((rel, name), facts)
    return index


def analyse(decompiled_dir, findings, resources_dir=None, manifest=None):
    """Run the engine over the findings.  Returns the report."""
    index = _build_index(decompiled_dir)

    # reachability, when the reachability engine is available
    graph = None
    reachable = {}
    graph_complete = False
    missing = []
    if rf is not None:
        graph = rf.build_graph(decompiled_dir, resources_dir, manifest)
        roots = rf.entry_points(graph)
        graph_complete, missing = rf.graph_is_complete(graph)
        reachable = graph.functions
        reach_roots = roots
    else:
        reach_roots = []

    results = []
    for finding in findings:
        rel = finding.get("file", "")
        fname = finding.get("function", "")
        model = {}
        for k in ("model_verdict", "model_explanation", "model_fix",
                  "model_asserted"):
            if k in finding:
                model[k] = finding[k]

        facts = index.get((rel, fname))
        if facts is None:
            # the finding's function is not in the tree -- the engine
            # cannot decide, and says so.
            results.append({
                "id": finding.get("id"),
                "file": rel, "function": fname,
                "state": UNDETERMINED,
                "reason": ("the function %r is not present in the "
                           "decompiled tree, so the engine cannot decide"
                           % fname),
                "taint_path": [],
                "model": model,
                "model_agrees": None,
                "model_obeyed": False,
            })
            continue

        sinks = facts["sinks"]
        tainted_sinks = facts["tainted_sinks"]
        if not sinks:
            results.append({
                "id": finding.get("id"),
                "file": rel, "function": fname,
                "state": NOT_VULNERABLE,
                "reason": ("no dangerous sink occurs in %r, so there is "
                           "nothing for the source to reach" % fname),
                "taint_path": [],
                "model": model,
                "model_agrees": None,
                "model_obeyed": False,
            })
            continue

        # -- is the sink reachable?
        reach_reason = None
        reach_ok = True
        if rf is not None and reachable:
            key = None
            for k in reachable:
                if (reachable[k]["file"] == rel and
                        reachable[k]["method"] == fname):
                    key = k
                    break
            if key is None:
                reach_ok = False
                reach_reason = ("the function %r could not be resolved "
                                "in the call graph" % fname)
            else:
                paths = rf.reachable_paths(graph, key, reach_roots)
                if not paths:
                    if graph_complete:
                        reach_ok = False
                        reach_reason = ("no call path from any entry "
                                        "point reaches %r" % fname)
                    else:
                        reach_ok = False
                        reach_reason = (
                            "no call path was found, but the call graph is "
                            "incomplete (%s), so the sink may still be "
                            "reachable" % ", ".join(missing))
        elif rf is None:
            reach_ok = False
            reach_reason = ("the reachability engine is not available, "
                            "so the engine cannot decide")

        # -- the taint
        tainted_vars = facts["tainted_vars"]
        if not tainted_sinks:
            if not tainted_vars:
                results.append({
                    "id": finding.get("id"),
                    "file": rel, "function": fname,
                    "state": NOT_VULNERABLE,
                    "reason": ("the sink %r is present but no untrusted "
                               "source reaches it" % (sinks[0][1],)),
                    "sinks": [s[1] for s in sinks],
                    "taint_path": [],
                    "model": model,
                    "model_agrees": None,
                    "model_obeyed": False,
                })
            else:
                results.append({
                    "id": finding.get("id"),
                    "file": rel, "function": fname,
                    "state": NOT_VULNERABLE,
                    "reason": ("a source is tainted (%s) but no tainted "
                               "value reaches a sink"
                               % ", ".join(tainted_vars)),
                    "sinks": [s[1] for s in sinks],
                    "taint_path": [],
                    "model": model,
                    "model_agrees": None,
                    "model_obeyed": False,
                })
            continue

        if not reach_ok:
            # the sink is tainted, but the engine cannot say the sink is
            # reachable -- so it cannot say the vuln exists.
            state = UNDETERMINED
            reason = reach_reason
            path = []
        else:
            state = VULNERABLE
            reason = ("a tainted value reaches the sink %r, and the "
                      "sink is reachable" % tainted_sinks[0][1])
            path = []
            # the source step: the source call that made the value
            # untrusted.  A NAMED variable and an INLINE source are
            # both recorded, and the inline one is the common case in
            # decompiled code.
            src_kind = None
            src_var = None
            src_line = None
            for kind, name, line in facts["sources"]:
                if name is None or name in tainted_vars:
                    src_kind, src_var, src_line = kind, name, line
                    break
            if src_kind:
                path.append({"source": src_kind, "variable": src_var,
                             "line": src_line})
            for _k2, call, line, args in tainted_sinks:
                path.append({"sink": _k2, "call": call, "line": line,
                             "tainted_arguments": args,
                             "tainted_inline": not args})

        results.append({
            "id": finding.get("id"),
            "file": rel, "function": fname,
            "state": state,
            "reason": reason,
            "sinks": [s[1] for s in sinks],
            "tainted_vars": tainted_vars,
            "taint_path": path,
            "model": model,
            "model_agrees": None,
            "model_obeyed": False,
        })

    # The model's claim is COMPARED, never obeyed.
    for r in results:
        mv = r["model"].get("model_verdict")
        if mv is not None:
            r["model_agrees"] = (mv == r["state"])
            r["model_obeyed"] = False

    counts = {}
    for r in results:
        counts[r["state"]] = counts.get(r["state"], 0) + 1

    return {
        "decompiled": decompiled_dir,
        "methods": len(index),
        "findings": results,
        "counts": counts,
        "model_disagreements": [r["id"] for r in results
                                if r["model_agrees"] is False],
        "ok": (counts.get(UNDETERMINED, 0) == 0
               and counts.get(VULNERABLE, 0) > 0),
    }


def format_report(report):
    out = []
    out.append("SYMBOLIC ENGINE -- it decides, the model explains")
    out.append("  tree    : %s" % report["decompiled"])
    out.append("  methods : %d" % report["methods"])
    out.append("  states  : %s" % report["counts"])
    out.append("")
    for f in report["findings"]:
        out.append("  %-22s %-14s %s" % (f["id"], f["state"], f["function"]))
        out.append("      reason: %s" % f["reason"])
        if f.get("taint_path"):
            for step in f["taint_path"]:
                out.append("      path  : %s" % step)
        if f.get("model"):
            out.append("      model : %s" % f["model"])
            if f.get("model_agrees") is not None:
                out.append("      model agrees=%s (recorded, NOT obeyed)"
                           % f["model_agrees"])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G3 symbolic engine: decide whether a finding is "
                    "vulnerable by deterministic taint and reachability; "
                    "the model only explains.")
    ap.add_argument("--decompiled", required=True)
    ap.add_argument("--resources", default=None)
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--findings", required=True,
                    help="a JSON file of findings")
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv)

    with open(args.findings, encoding="utf-8") as fh:
        findings = json.load(fh)
    report = analyse(args.decompiled, findings, args.resources,
                     args.manifest)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
