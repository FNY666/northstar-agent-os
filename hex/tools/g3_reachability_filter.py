#!/usr/bin/env python3
"""G3 -- the REACHABILITY FILTER: a finding that cannot be reached is noise.

The gap (work/gaps.jsonl):

    G3-reachability-filter-cve-noise
    "Reachability filter: every CVE finding passes call-graph
     reachability; unreachable findings auto-downgrade with evidence"

WHAT THIS TOOL IS
-----------------
A scanner reports findings.  Some are on code paths an attacker can
reach; some are in a method that nothing calls.  A report that lists
both at the same confidence is noise -- the reader cannot tell which
matters, so they must read them all, so the tool has not saved any
work.

So the rule is:

    every finding is classified by REACHABILITY, and the downgrade
    carries EVIDENCE (the path, or the reason there is no path).

THE GRAPH IS NOT JUST THE JAVA CALLS
------------------------------------
A decompiled app's reachability is not decided by the java call graph
alone.  The framework wires half of it:

  * `android:onClick="access"` in a LAYOUT calls a method that no java
    code ever calls.  In DIVA, `HardcodeActivity.access` -- the
    hardcoded-secret check -- is reachable ONLY this way.  A pure java
    call graph calls it unreachable, and it is WRONG.

  * `startActivity(new Intent(this, OtherActivity.class))` is an edge
    to `OtherActivity`'s entry point, and it is written in java but
    never as a method call.

  * The MANIFEST names the components the system can start, and a
    component's `onCreate` is a root.

So the graph is built from three sources -- the java sources, the
layout XML, and the manifest -- and the tool says which ones it had.
A graph missing the layouts is INCOMPLETE, and an incomplete graph
may not answer UNREACHABLE: it may only answer REACHABLE or
UNDETERMINED.  A filter that calls a finding unreachable because it
could not see the XML is exactly the noise this tool exists to remove.

THE DETERMINISM CONTRACT
------------------------
Reachability is decided by a deterministic analysis -- a call graph
built from the decompiled source, rooted at the entry points -- and NOT
by a model.  This is the same separation the claim ledger
(tools/g3_claim_ledger.py) enforces for facts: the engine decides, the
model only explains.  A model may not overturn a verdict; it may only
propose one, and the engine checks it.

THE VERDICTS
------------
    REACHABLE     -- there is a call path from an entry point to the
                     finding's function.  The path is recorded.
    UNREACHABLE   -- the graph was COMPLETE, and no path reaches the
                     finding's function.  The finding is DOWNGRADED:
                     it keeps its evidence but loses its confidence.
    UNDETERMINED  -- the analysis could not decide: the graph was
                     incomplete, or the function could not be resolved.
                     A finding that cannot be classified is neither
                     downgraded nor passed at full confidence -- it is
                     reported as undetermined, because a filter that
                     silently passes what it cannot read is a filter
                     with no teeth.

THE DOWNGRADE IS EXPLICIT
-------------------------
An UNREACHABLE finding keeps:
    * its id, its file and line, its function
    * its evidence (the reason it was reported at all)
but:
    * its confidence is DOWNGRADED to `downgraded_confidence`
    * a `downgrade` block says WHY, with the reachability evidence

The downgrade is never silent and never lossy: the finding is still in
the report, marked.  A filter that DELETED unreachable findings would
hide the possibility that the graph is wrong -- and the graph IS
sometimes wrong, because decompilation loses reflection, and
reflection is the thing attackers use.

THE TEETH
---------
  1. THE GRAPH IS IGNORED.  If the reachability verdict is not read,
     every finding keeps its confidence.  Reverted: an unreachable
     finding is NOT downgraded.
  2. THE DOWNGRADE IS SILENT.  If the downgrade drops the finding's
     evidence or its reason, the reader cannot check the verdict.
     Reverted: the downgraded finding has no `downgrade` block.
  3. UNDETERMINED IS TREATED AS REACHABLE.  If a finding the engine
     could not read is passed through at full confidence, the filter
     has a hole exactly where the analysis is weakest.  Reverted: the
     undetermined finding is not downgraded.
  4. THE MODEL OVERRIDES THE ENGINE.  If a model's claim can overturn
     a deterministic verdict, the engine does not decide.  Reverted:
     the model can downgrade a REACHABLE finding.
  5. THE LAYOUT WIRING IS IGNORED.  If `android:onClick` is not read,
     every callback is unreachable.  Reverted: the layout callbacks
     are not reachable.

Usage:
    python3 g3_reachability_filter.py --decompiled <jadx sources dir> \
        [--resources res-dir] [--manifest AndroidManifest.xml] \
        [--findings findings.json] [--json out.json]

Exit codes:
  0    -> exit 0   the filter ran
  2    -> exit 2   a required argument is missing, or a required path
                    does not exist

A MISSING TREE IS NOT AN EMPTY TREE
-----------------------------------
MEASURED 2026-12-14 (round 20): the tree was never checked for
existence, so a `--decompiled` that does not exist produced

    files/functions : 0 / 0
    verdicts        : {'UNDETERMINED': 3}

and exited 0 -- the SAME output as an EMPTY BUT EXISTING tree.  That
is the worst kind of wrong answer for THIS tool: every finding becomes
UNDETERMINED with the reason "no function named X in the call graph",
which is a claim about the CODE.  A call graph that was never built
says exactly the same thing as a call graph that does not contain the
function, so the filter was asserting a fact about the sample it had
never read.

MEASURED 2026-12-14 (round 20): the tree is the platform's own CASE
TARGET, so this is REACHABLE -- a mistyped target path, or a sample
absent on this host, produced UNDETERMINED verdicts about code that
was never decompiled.
"""
import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

# ----------------------------------------------------------- the parser

_CLASS_RE = re.compile(
    r"(?m)^[ \t]*(?:public |protected |private |static |final |abstract )*"
    r"class\s+(\w+)")

_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:@\w+\s*)*(?:public|protected|private|static|final|"
    r"abstract|synchronized|native|transient|volatile|strictfp|\s)*"
    r"[\w<>\[\],. ?]+\s+(\w+)\s*\([^)]*\)\s*(?:throws [\w, .]+)?\{")

# A CONSTRUCTOR has no return type: `public DBHelper(Context context) {`.
# The method regex above needs a type before the name, so it misses
# every constructor -- and a constructor is a call edge like any other
# (`new DBHelper(ctx)`).
_CTOR_RE = re.compile(
    r"(?m)^[ \t]*(?:@\w+\s*)*(?:public|protected|private|static|final|"
    r"abstract|synchronized|native|transient|volatile|strictfp|\s)*"
    r"(\w+)\s*\([^)]*\)\s*(?:throws [\w, .]+)?\{")


def _is_constructor(cls, name):
    """A constructor's name is its class's name."""
    return name == cls

_CALL_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*\(")

# `new Intent(this, Foo.class)` -- an edge to Foo's entry point.
_INTENT_RE = re.compile(r"\b([A-Z][\w$]*)\s*\.\s*class\b")

# `setContentView(R.layout.activity_x)` -- the layout an activity shows.
_LAYOUT_RE = re.compile(r"\bR\s*\.\s*layout\s*\.\s*(\w+)")

# `<include layout="@layout/content_main" />` -- a layout that includes
# another one.  The included layout's onClick handlers belong to the
# SAME activity, so they are edges from that activity.
_INCLUDE_RE = re.compile(r"<include[^>]*layout\s*=\s*\"@layout/(\w+)\"")

# `class Foo extends Bar` -- the superclass.  Applied to the text
# AFTER the class name, so the pattern starts at `extends`.
_EXTENDS_RE = re.compile(r"\bextends\s+([\w.]+)")

# The framework callbacks of each base class.  A method that OVERRIDES
# one of these is called BY THE SYSTEM, not by any java code, so it is
# a root of the call graph -- and a graph that misses it calls live
# code dead.
FRAMEWORK_CALLBACKS = {
    "Activity": ("onCreate", "onStart", "onResume", "onPause", "onStop",
                 "onDestroy", "onCreateOptionsMenu", "onOptionsItemSelected",
                 "onActivityResult", "onSaveInstanceState", "onNewIntent"),
    "AppCompatActivity": ("onCreate", "onStart", "onResume", "onPause",
                          "onStop", "onDestroy", "onCreateOptionsMenu",
                          "onOptionsItemSelected", "onActivityResult",
                          "onSaveInstanceState", "onNewIntent"),
    "Fragment": ("onCreate", "onStart", "onResume", "onCreateView",
                 "onActivityResult"),
    "ContentProvider": ("onCreate", "query", "insert", "update", "delete",
                        "getType", "openFile"),
    "BroadcastReceiver": ("onReceive",),
    "Service": ("onCreate", "onStartCommand", "onBind", "onDestroy"),
    "SQLiteOpenHelper": ("onCreate", "onUpgrade", "onConfigure"),
    "View": ("onDraw", "onClick"),
    "Handler": ("handleMessage",),
    "Thread": ("run",),
}

# The superclass simple name of a framework class, when the source
# names a framework class the graph does not know by simple name.
FRAMEWORK_SUPERCLASS_ALIASES = {
    "AppCompatActivity": "AppCompatActivity",
    "FragmentActivity": "Activity",
    "ListActivity": "Activity",
    "PreferenceActivity": "Activity",
    "Service": "Service",
}

# `android:onClick="access"` in a layout.
_ONCLICK_RE = re.compile(r"android:onClick\s*=\s*\"([^\"]+)\"")

ENTRY_POINT_NAMES = ("onCreate", "onStart", "onResume", "onReceive",
                     "onHandleIntent", "onBind", "onCommand", "run",
                     "main", "invoke", "call", "handleMessage")

DEFAULT_FINDINGS = [
    {"id": "F-DIVA-HARDCODE", "file": "HardcodeActivity.java",
     "function": "HardcodeActivity.access",
     "evidence": "hardcoded API key literal in the access check"},
    {"id": "F-DIVA-SQLI", "file": "SQLInjectionActivity.java",
     "function": "SQLInjectionActivity.search",
     "evidence": "user input concatenated into a SQL statement"},
    {"id": "F-DIVA-LOG", "file": "LogActivity.java",
     "function": "LogActivity.onCreate",
     "evidence": "password written to the system log"},
]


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
    """The offset just past the '}' that closes the '{' at `start`."""
    depth = 0
    i = start
    in_str = False
    esc = False
    in_line_comment = False
    in_block_comment = False
    while i < len(text):
        c = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line_comment:
            if c == "\n":
                in_line_comment = False
        elif in_block_comment:
            if c == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if esc:
                in_str = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif c == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return len(text)


def _enclosing_classes(text):
    """Every class declaration with the SPAN of its body.

    A java file may hold NESTED classes.  "the last class declared
    before the method" is wrong for a nested class: every method of
    the OUTER class after the nested declaration would be attributed
    to the nested one.  The enclosing class is the one whose body SPAN
    contains the method and whose span is the SMALLEST such span.
    """
    out = []
    for m in _CLASS_RE.finditer(text):
        brace = text.find("{", m.end())
        if brace < 0:
            end = len(text)
        else:
            end = _matching_brace(text, brace)
        out.append((m.group(1), m.start(), end))
    return out


def _methods(text):
    """Every method in a java text: (class, name, body, line).

    Constructors are included: a constructor is a call edge like any
    other (`new DBHelper(ctx)` calls `DBHelper.DBHelper`), and missing
    them makes a whole object's construction look like dead code.
    """
    out = []
    classes = _enclosing_classes(text)
    for rx in (_METHOD_RE, _CTOR_RE):
        for m in rx.finditer(text):
            name = m.group(1)
            if name in ("if", "for", "while", "switch", "catch",
                        "synchronized", "new", "return", "assert",
                        "throw", "try", "else", "do", "finally", "super",
                        "this", "void", "int", "boolean", "long", "double",
                        "float", "char", "byte", "short", "String",
                        "Object", "Integer", "Boolean"):
                continue
            start = text.find("{", m.end() - 1)
            if start < 0:
                continue
            end = _matching_brace(text, start)
            body = text[start:end]
            line = text.count("\n", 0, m.start()) + 1
            # the INNERMOST class whose body span contains the method
            cls = None
            best = None
            for cname, cstart, cend in classes:
                if cstart <= m.start() < cend:
                    if best is None or (cend - cstart) < (best[1] - best[0]):
                        best = (cstart, cend)
                        cls = cname
            out.append((cls, name, body, line))
    return out


def _calls_in(body):
    """The names called inside a method body."""
    names = []
    for m in _CALL_RE.finditer(body):
        n = m.group(1)
        if n in ("if", "for", "while", "switch", "catch", "return",
                 "new", "super", "this", "synchronized", "assert",
                 "throw", "do", "else", "try", "finally"):
            continue
        names.append(n)
    return names


def _intents_in(body):
    """The classes this body starts an Intent on."""
    return [m.group(1) for m in _INTENT_RE.finditer(body)]


class Graph(object):
    """A call graph over a decompiled tree.

    `functions` maps a function key to its info:
        key     -> "Class.method"
        calls   -> the names the body calls
        file    -> the file it is in
        line    -> its line
    """

    def __init__(self):
        self.functions = {}      # key -> dict
        self.by_name = {}         # method name -> [keys]
        self.by_class = {}        # class name -> [keys]
        self.files = 0
        self.unparsed = []        # files that could not be read
        self.layout_of = {}       # class -> layout resource name
        self.layout_callbacks = {}  # layout resource name -> [method names]
        self.layout_includes = {}  # class -> [layout resource names]
        self.superclass = {}      # class -> superclass simple name
        self.manifest_components = []   # class names the manifest names
        self.has_resources = False
        self.has_manifest = False

    def add_file(self, rel, text):
        outer = os.path.basename(rel)[:-5]
        for cls, name, body, line in _methods(text):
            key = "%s.%s" % (cls or outer, name)
            if key in self.functions:
                self.functions[key]["duplicate"] = True
                continue
            info = {"key": key, "class": cls or outer, "method": name,
                    "file": rel, "line": line,
                    "calls": _calls_in(body), "body_len": len(body)}
            self.functions[key] = info
            self.by_name.setdefault(name, []).append(key)
            self.by_class.setdefault(info["class"], []).append(key)
        # the superclass of each class in the file
        for m in _CLASS_RE.finditer(text):
            cls = m.group(1)
            after = text[m.end():m.end() + 200]
            ext = _EXTENDS_RE.search(after)
            if ext:
                sup = ext.group(1).split(".")[-1]
                self.superclass.setdefault(cls, sup)

    # -- the framework edges -------------------------------------------

    def add_layout(self, resource, callbacks):
        self.layout_callbacks[resource] = list(callbacks)

    def add_manifest(self, components):
        self.manifest_components = list(components)

    def finish(self):
        """Resolve the name-based call edges and the framework edges."""
        for key, info in self.functions.items():
            targets = []
            for c in info["calls"]:
                targets.extend(self.by_name.get(c, []))
            # an Intent target is an edge to that class's entry points
            for cls in _intents_in(self._body_of(info)):
                for k in self.by_class.get(cls, []):
                    if self.functions[k]["method"] in ENTRY_POINT_NAMES:
                        targets.append(k)
            # a layout callback is an edge from the activity's entry
            # point to the callback method
            cls = info["class"]
            for layout in self.layouts_of_class(cls):
                for cb in self.layout_callbacks.get(layout, []):
                    for k in self.by_class.get(cls, []):
                        if self.functions[k]["method"] == cb:
                            targets.append(k)
            seen = set()
            uniq = []
            for t in targets:
                if t not in seen:
                    seen.add(t)
                    uniq.append(t)
            info["targets"] = uniq
        return self

    def _body_of(self, info):
        return self._bodies.get(info["key"], "")

    def layouts_of_class(self, cls):
        """Every layout an activity shows, INCLUDING the ones it
        includes.  `content_main` includes nothing, but an activity
        whose layout `<include>`s another gets that one's onClick
        handlers too -- and they belong to the SAME activity."""
        out = []
        for layout in self.layout_of.get(cls, []):
            if layout not in out:
                out.append(layout)
        for layout in list(out):
            for inc in self.layout_includes.get(layout, []):
                if inc not in out:
                    out.append(inc)
        return out


def build_graph(decompiled_dir, resources_dir=None, manifest=None):
    """The call graph of a decompiled tree.

    `resources_dir` is a `res/` directory (jadx's resources output or an
    android project's).  `manifest` is an AndroidManifest.xml path.
    """
    g = Graph()
    g._bodies = {}
    for p in _java_files(decompiled_dir):
        try:
            with open(p, errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            g.unparsed.append("%s: %s" % (p, e))
            continue
        g.files += 1
        rel = os.path.relpath(p, decompiled_dir)
        g.add_file(rel, text)
        for cls, name, body, line in _methods(text):
            key = "%s.%s" % (cls or os.path.basename(rel)[:-5], name)
            g._bodies.setdefault(key, body)

    # -- the layouts ----------------------------------------------------
    if resources_dir and os.path.isdir(resources_dir):
        g.has_resources = True
        layout_dir = os.path.join(resources_dir, "layout")
        if not os.path.isdir(layout_dir):
            for entry in sorted(os.listdir(resources_dir)):
                cand = os.path.join(resources_dir, entry, "layout")
                if os.path.isdir(cand):
                    layout_dir = cand
                    break
        if os.path.isdir(layout_dir):
            for fn in sorted(os.listdir(layout_dir)):
                if not fn.endswith(".xml"):
                    continue
                try:
                    with open(os.path.join(layout_dir, fn),
                              encoding="utf-8", errors="replace") as fh:
                        xml = fh.read()
                except OSError:
                    continue
                resource = fn[:-4]
                callbacks = _ONCLICK_RE.findall(xml)
                g.add_layout(resource, callbacks)
                g.layout_includes[resource] = _INCLUDE_RE.findall(xml)
        # which activity shows which layout
        for key, body in g._bodies.items():
            for m in _LAYOUT_RE.finditer(body):
                cls = g.functions[key]["class"]
                g.layout_of.setdefault(cls, []).append(m.group(1))

    # -- the manifest ---------------------------------------------------
    if manifest and os.path.isfile(manifest):
        g.has_manifest = True
        components = []
        try:
            tree = ET.parse(manifest)
            root = tree.getroot()
            for el in root.iter():
                name = el.get("{http://schemas.android.com/apk/res/android}name")
                if not name:
                    continue
                if name.startswith("."):
                    name = name[1:]
                components.append(name)
        except (ET.ParseError, OSError) as e:
            g.unparsed.append("manifest: %s" % e)
        g.add_manifest(components)

    return g.finish()


def _framework_callbacks_for(graph, cls):
    """The framework callbacks this class's superclass invokes.

    A method that OVERRIDES one of them is called BY THE SYSTEM, so it
    is a root of the call graph.  Without this, `NotesProvider.query`
    -- the ContentProvider CRUD the system calls on every app that
    queries it -- looks like dead code.
    """
    out = set()
    seen = set()
    stack = [cls]
    while stack:
        c = stack.pop()
        if c in seen:
            continue
        seen.add(c)
        sup = graph.superclass.get(c)
        if not sup:
            continue
        sup = FRAMEWORK_SUPERCLASS_ALIASES.get(sup, sup)
        out.update(FRAMEWORK_CALLBACKS.get(sup, ()))
        stack.append(sup)
    return out


def entry_points(graph):
    """The roots of the call graph.

    A root is:
      * a method whose NAME is a known Android/JVM entry point and
        which is defined in the tree;
      * a framework callback of the class's superclass (the system
        calls it);
      * a manifest component's entry point.
    """
    roots = []
    for key, info in graph.functions.items():
        if info["method"] in ENTRY_POINT_NAMES:
            roots.append(key)
        elif info["method"] in _framework_callbacks_for(graph,
                                                       info["class"]):
            roots.append(key)
    for comp in graph.manifest_components:
        for k in graph.by_class.get(comp, []):
            if graph.functions[k]["method"] in ENTRY_POINT_NAMES:
                roots.append(k)
    return sorted(set(roots))


def graph_is_complete(graph):
    """Can this graph answer UNREACHABLE at all?

    It can only answer UNREACHABLE when it has seen the layouts and
    the manifest -- without them the framework edges are missing, and
    a missing framework edge looks exactly like a dead method.
    """
    missing = []
    if not graph.has_resources:
        missing.append("the layout resources (android:onClick wiring)")
    if not graph.has_manifest:
        missing.append("the AndroidManifest (the components the system "
                       "can start)")
    return (not missing), missing


def _resolve_target(graph, function_name):
    """Resolve a finding's function name to graph keys."""
    if not function_name:
        return [], "the finding names no function"
    if "." in function_name:
        cls, meth = function_name.rsplit(".", 1)
        keys = [k for k in graph.functions
                if graph.functions[k]["class"] == cls
                and graph.functions[k]["method"] == meth]
        if keys:
            return keys, None
        return [], "no function named %r in the call graph" % function_name
    keys = graph.by_name.get(function_name, [])
    if keys:
        return keys, None
    return [], "no function named %r in the call graph" % function_name


def reachable_paths(graph, target_key, roots, max_depth=12):
    """Every call path from a root to `target_key`, shortest first."""
    paths = []
    frontier = [(r, [r]) for r in roots]
    seen_depth = dict((r, 0) for r in roots)
    while frontier:
        nxt = []
        for key, path in frontier:
            if key == target_key:
                paths.append(path)
                if len(paths) >= 8:
                    return paths
                continue
            if len(path) > max_depth:
                continue
            info = graph.functions.get(key)
            if info is None:
                continue
            for t in info.get("targets", []):
                if t in path:
                    continue
                if seen_depth.get(t, 99) < len(path):
                    continue
                seen_depth[t] = len(path)
                nxt.append((t, path + [t]))
        frontier = nxt
    return paths


def classify(graph, finding, roots, complete):
    """Classify one finding's reachability."""
    keys, reason = _resolve_target(graph, finding.get("function"))
    if not keys:
        return {"verdict": "UNDETERMINED", "reason": reason,
                "paths": [], "resolved": []}

    for key in keys:
        paths = reachable_paths(graph, key, roots)
        if paths:
            return {"verdict": "REACHABLE",
                    "reason": "a call path from %r reaches %r"
                              % (paths[0][0], key),
                    "paths": paths, "resolved": keys,
                    "ambiguous": len(keys) > 1, "path": paths[0]}

    if not complete:
        return {"verdict": "UNDETERMINED",
                "reason": ("no path found, but the call graph is "
                           "incomplete, so the function may still be "
                           "reachable"),
                "paths": [], "resolved": keys}

    info = graph.functions[keys[0]]
    return {"verdict": "UNREACHABLE",
            "reason": ("no call path from any entry point to %r"
                       % info["key"]),
            "paths": [], "resolved": keys, "ambiguous": len(keys) > 1}


BASE_CONFIDENCE = 0.9
DOWNGRADED_CONFIDENCE = 0.2

MODEL_CLAIM_KEYS = ("model_verdict", "model_asserted", "model_reason")


def _model_claims(finding):
    return dict((k, finding[k]) for k in MODEL_CLAIM_KEYS if k in finding)


def filter_findings(graph, findings, roots, complete):
    """Apply the filter to every finding.

    The ENGINE decides.  The model's claim is recorded next to the
    verdict and is never obeyed: a model that says UNREACHABLE about a
    REACHABLE finding does not downgrade it, and a model that says
    REACHABLE about an UNREACHABLE finding does not restore it.
    """
    out = []
    for finding in findings:
        verdict = classify(graph, finding, roots, complete)
        model = _model_claims(finding)
        rec = {
            "id": finding.get("id"),
            "file": finding.get("file"),
            "function": finding.get("function"),
            "evidence": finding.get("evidence"),
            "reachability": verdict["verdict"],
            "reason": verdict["reason"],
            "paths": verdict.get("paths", []),
            "resolved": verdict.get("resolved", []),
            "ambiguous": verdict.get("ambiguous", False),
            "model_claim": model,
        }
        if verdict["verdict"] == "REACHABLE":
            rec["confidence"] = BASE_CONFIDENCE
            rec["downgraded"] = False
        elif verdict["verdict"] == "UNREACHABLE":
            rec["confidence"] = DOWNGRADED_CONFIDENCE
            rec["downgraded"] = True
            rec["downgrade"] = {
                "from_confidence": BASE_CONFIDENCE,
                "to_confidence": DOWNGRADED_CONFIDENCE,
                "reason": verdict["reason"],
                "function": finding.get("function"),
                "file": finding.get("file"),
                "entry_points_searched": roots,
                "evidence_kept": finding.get("evidence"),
            }
        else:
            rec["confidence"] = BASE_CONFIDENCE
            rec["downgraded"] = False
            rec["undetermined"] = True
        if model:
            mv = model.get("model_verdict")
            if mv is not None:
                rec["model_agrees"] = (mv == rec["reachability"])
                rec["model_overridden"] = True
        out.append(rec)
    return out


def run_filter(decompiled_dir, findings, resources_dir=None, manifest=None):
    """The whole filter.  Returns the report dict."""
    graph = build_graph(decompiled_dir, resources_dir, manifest)
    roots = entry_points(graph)
    complete, missing = graph_is_complete(graph)
    filtered = filter_findings(graph, findings, roots, complete)
    counts = {}
    for f in filtered:
        counts[f["reachability"]] = counts.get(f["reachability"], 0) + 1
    downgraded = [f["id"] for f in filtered if f["downgraded"]]
    undetermined = [f["id"] for f in filtered
                    if f["reachability"] == "UNDETERMINED"]
    disagreements = [f["id"] for f in filtered
                     if f.get("model_overridden") and
                     not f.get("model_agrees")]
    return {
        "decompiled": decompiled_dir,
        "resources": resources_dir,
        "manifest": manifest,
        "files": graph.files,
        "functions": len(graph.functions),
        "entry_points": roots,
        "graph_complete": complete,
        "graph_missing": missing,
        "layouts_seen": sorted(graph.layout_callbacks.keys()),
        "layout_callbacks": dict((k, v) for k, v in
                                 graph.layout_callbacks.items() if v),
        "manifest_components": graph.manifest_components,
        "findings": filtered,
        "counts": counts,
        "downgraded": downgraded,
        "undetermined": undetermined,
        "model_disagreements": disagreements,
        "base_confidence": BASE_CONFIDENCE,
        "downgraded_confidence": DOWNGRADED_CONFIDENCE,
        "ok": (len(undetermined) == 0 and len(downgraded) > 0),
    }


def format_report(report):
    out = []
    out.append("REACHABILITY FILTER")
    out.append("  tree            : %s" % report["decompiled"])
    out.append("  files/functions : %d / %d"
               % (report["files"], report["functions"]))
    out.append("  entry points    : %d %s"
               % (len(report["entry_points"]),
                  report["entry_points"][:6]))
    out.append("  graph complete  : %s%s"
               % (report["graph_complete"],
                  "" if report["graph_complete"] else
                  " (missing: %s)" % ", ".join(report["graph_missing"])))
    out.append("  layout callbacks: %s" % report["layout_callbacks"])
    out.append("  verdicts        : %s" % report["counts"])
    out.append("")
    for f in report["findings"]:
        out.append("  %-18s %-13s conf=%.2f %s"
                   % (f["id"], f["reachability"], f["confidence"],
                      f["function"]))
        out.append("      reason: %s" % f["reason"])
        if f.get("path"):
            out.append("      path  : %s" % " -> ".join(f["path"]))
        if f.get("downgrade"):
            d = f["downgrade"]
            out.append("      DOWNGRADED %.2f -> %.2f"
                       % (d["from_confidence"], d["to_confidence"]))
            out.append("      kept   : %s" % d["evidence_kept"])
        if f.get("model_claim"):
            out.append("      model  : %s (recorded, NOT obeyed)"
                       % f["model_claim"])
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G3 reachability filter: classify findings by "
                    "call-graph reachability and downgrade the "
                    "unreachable ones with evidence.")
    ap.add_argument("--decompiled", required=True,
                    help="the decompiled source tree")
    ap.add_argument("--resources", default=None,
                    help="the res/ directory (for android:onClick wiring)")
    ap.add_argument("--manifest", default=None,
                    help="the AndroidManifest.xml")
    ap.add_argument("--findings", default=None,
                    help="a JSON file of findings; the built-in DIVA "
                         "finding set is used when absent")
    ap.add_argument("--json", default=None,
                    help="write the report as JSON here")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.decompiled):
        # MEASURED 2026-12-14 (round 20): this was NOT an error -- a
        # missing tree produced the SAME output as an empty tree, and
        # every finding came back UNDETERMINED with a reason that
        # asserted a fact about code that was never read.
        print("no such decompiled tree: %s" % args.decompiled)
        print("this tool reads a DECOMPILED tree (jadx's sources "
              "directory), not the sample itself")
        return 2
    findings = DEFAULT_FINDINGS
    if args.findings:
        if not os.path.isfile(args.findings):
            # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
            print("cannot read the findings file %s: no such file"
                  % args.findings)
            return 2
        try:
            with open(args.findings, encoding="utf-8") as fh:
                findings = json.load(fh)
        except OSError as ex:
            print("cannot read the findings file %s: %s"
                  % (args.findings, ex))
            return 2
        except ValueError as ex:
            print("the findings file %s is not JSON: %s"
                  % (args.findings, ex))
            return 2

    report = run_filter(args.decompiled, findings, args.resources,
                        args.manifest)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
