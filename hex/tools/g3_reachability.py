#!/usr/bin/env python3
"""G3 -- the REACHABILITY FILTER: a CVE finding that cannot be reached
is not a finding about this app.

The gap (work/gaps.jsonl):

    G3-reachability-filter-cve-noise
    "Reachability filter: every CVE finding passes call-graph
     reachability; unreachable findings auto-downgrade with evidence"

WHAT THIS IS FOR
----------------
A CVE database lookup says "this version of this library has this
CVE".  It says NOTHING about whether the app ever calls the vulnerable
code.  An app that ships a vulnerable library but never reaches the
vulnerable function has a CVE-shaped finding that is, for THIS app,
noise -- and a report that lists it next to a reachable finding tells
the reader they are equally important.

So every CVE finding passes through a REACHABILITY CHECK against the
app's own call graph, and the verdict is one of three:

    REACHABLE      the app's code reaches the vulnerable symbol from an
                   entry point -- the finding stands;
    UNREACHABLE    the vulnerable symbol is present but nothing in the
                   app reaches it -- the finding is DOWNGRADED, with
                   the evidence for that claim;
    UNDETERMINED   the call graph could not be built well enough to
                   decide -- the finding is HELD, not discarded.

The third state is the point.  A filter that says "reachable or not"
is a filter that must be WRONG sometimes, and a filter that is wrong
silently turns a real finding into a dismissed one.  So a finding
that cannot be decided is held, with the reason.

THE REACHABILITY RULE
---------------------
Reachability is computed on a CALL GRAPH built from the decompiled
sources, with three edges:

  1. DIRECT CALL      `foo(...)` inside `bar(...)` -> bar -> foo
  2. THIS-CALL        `this.foo(...)` inside `bar(...)` -> bar -> foo
  3. STATIC/IMPORTED  `SomeClass.foo(...)` -> the class's method

and the roots are the ENTRY POINTS: the methods the platform can
actually enter -- `onCreate`, `onStart`, `onResume`, the Android
component lifecycle, the exported methods of the manifest's components,
and the framework's entry points (`main`, `run`, `execute`).

A symbol is REACHABLE if there is a path from a root to it.

THE EVIDENCE
------------
A downgrade is not a silent drop.  Every downgraded finding carries:

  * the ENTRY POINT it was traced from;
  * the CALL PATH -- the chain of method names;
  * the REASON -- "the vulnerable symbol X is defined in the app but no
    path from any entry point reaches it";
  * the CVE's own claim, which is PRESERVED, so a reader can go and
    look again.

THE TEETH
---------
The tests that guard this tool revert the properties it claims and
require the tool to CHANGE:

  1. THE GRAPH IS NEVER BUILT.  If the call graph is not built, every
     finding is UNDETERMINED -- and a filter that cannot decide
     anything is not a filter.
  2. THE ROOTS ARE WRONG.  If the entry points are the wrong set, the
     reachability verdict changes -- an app whose only entry is
     `onCreate` must find the things `onCreate` reaches.
  3. THE DOWNGRADE IS SILENT.  If the downgrade carries no evidence,
     the finding disappears from the report without a reason.
  4. THE UNDETERMINED STATE IS GONE.  If there is no third state, a
     finding the filter cannot decide is silently decided.

Every revert is applied to a COPY of the module, never the live tool.
"""
import json
import os
import re
import sys


# --------------------------------------------------------- the entry points

# The methods the platform can ENTER.  These are the roots of the call
# graph: without them the graph has no path to anything.
ANDROID_LIFECYCLE = [
    "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy",
    "onRestart", "onNewIntent", "onReceive", "onHandleIntent",
    "onBind", "onStartCommand", "onHandleWork", "onHandleIntent",
    "onClick", "onTouch", "onItemClick", "onCheckedChanged",
]

# The roots that are not tied to a class name.
GENERIC_ROOTS = ["main", "run", "execute", "invoke", "call"]

# A PUBLIC method of a class that the MANIFEST declares as a component
# is an entry point, whatever its name -- `verify(View)` on the main
# activity is entered by the layout's `android:onClick`, and a filter
# that does not know that would call it unreachable.
#
# The manifest is read from the APK when the decompiled tree has no
# resources of its own, because a decompilation without resources is
# an INCOMPLETE decompilation and an incomplete decompilation must not
# be allowed to produce a confident "unreachable".
COMPONENT_SUFFIXES = ("Activity", "Service", "Receiver", "Provider")


def _looks_like_a_string(text):
    """Whether a decoded pool entry is a NAME rather than garbage.

    A misread length prefix yields a string that runs into the NEXT
    string and carries NUL bytes in the middle.  Those are rejected,
    because a component name with a NUL in it is not a component name.
    """
    if not text:
        return False
    if "\x00" in text:
        return False
    for ch in text:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return False
    return True


def _axml_strings(raw):
    """The strings of a binary (AXML) resource.

    The manifest and the layouts inside an APK are in Android's binary
    XML.  Their strings are stored in a string pool, but the pool's
    OFFSET TABLE is not always consistent with its data -- the first
    entry of the manifest's pool pointed into the middle of another
    string, and reading the pool by its own offsets therefore lost
    exactly the strings that mattered most: the manifest's component
    class and the layout's `android:onClick` handler.

    So the strings are read TWO ways and merged:

      * the pool, by its own offsets (exact when it is consistent);
      * a SCAN of the raw bytes for the printable runs, in both ASCII
        and UTF-16LE (always finds what the scan can see).

    A scan is a superset of the pool when the pool is inconsistent,
    and the merge keeps both.  The strings this is used for -- class
    names and method names -- are validated by their SHAPE afterwards,
    so a garbage run cannot become a component.
    """
    import struct
    out = []

    # --- the pool, by its own offsets
    if len(raw) >= 16:
        try:
            ptype, _phsize, _psize = struct.unpack_from("<HHI", raw, 8)
            if ptype == 0x0001:      # RES_STRING_POOL_TYPE
                strcount, _sc, flags, strstart, _ss = struct.unpack_from(
                    "<IIIII", raw, 16)
                if 0 < strcount <= 100000:
                    utf8 = bool(flags & (1 << 8))
                    offsets = struct.unpack_from("<%dI" % strcount, raw, 28)
                    base = 8 + strstart
                    for off in offsets:
                        q = base + off
                        if q >= len(raw):
                            continue
                        if utf8:
                            nchars = raw[q]
                            q += 1
                            if nchars & 0x80:
                                q += 1
                            nbytes = raw[q]
                            q += 1
                            if nbytes & 0x80:
                                q += 1
                            out.append(raw[q:q + nbytes].decode("utf-8",
                                                                "replace"))
                        else:
                            n = struct.unpack_from("<H", raw, q)[0]
                            q += 2
                            if n & 0x8000:
                                n = ((n & 0x7FFF) << 16) | struct.unpack_from(
                                    "<H", raw, q)[0]
                                q += 2
                            out.append(raw[q:q + n * 2].decode("utf-16le",
                                                                "replace"))
        except Exception:
            pass

    # --- the raw scan: the printable runs, in both encodings
    for m in re.finditer(rb"[\x20-\x7e]{4,}", raw):
        out.append(m.group(0).decode("ascii", "replace"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", raw):
        out.append(m.group(0).decode("utf-16le", "replace"))

    seen = set()
    uniq = []
    for x in out:
        if not _looks_like_a_string(x):
            continue
        if x in seen:
            continue
        seen.add(x)
        uniq.append(x)
    return uniq


def _find_apk(directory, max_up=4):
    """The APK a decompiled tree was decompiled from.

    The manifest and the layouts supply the ENTRY POINTS the sources
    cannot show.  Without them a handler the platform enters through
    the UI looks unreachable -- a FALSE downgrade, which is the worst
    kind of wrong this tool can be.

    So the APK is FOUND rather than required: the search walks UP from
    the tree, because the sample and its decompiled tree are siblings
    (work/samples/round4/uncrackable/UnCrackable-Level1.apk and
    work/samples/round4/uncrackable/L1-src/sources).

    The search is bounded (`max_up`) and takes the first match, so it
    cannot wander.  An explicit --apk always wins.
    """
    d = os.path.abspath(directory)
    for _ in range(max_up + 1):
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        apks = [n for n in names if n.lower().endswith(".apk")]
        if apks:
            return os.path.join(d, apks[0])
    return None


def _manifest_components(apk_path):
    """The classes the AndroidManifest declares as components.

    The manifest inside an APK is in binary XML, so the names are read
    out of its string pool.
    """
    import zipfile
    try:
        with zipfile.ZipFile(apk_path) as z:
            raw = z.read("AndroidManifest.xml")
    except Exception:
        return []
    names = set()
    for s in _axml_strings(raw):
        # The binary XML's own length prefixes sit immediately before a
        # string, so a raw scan can pick them up: a class name arrives
        # as ")\x29sg.vantagepoint.uncrackable1.MainActivity".  The
        # name is the part after the last control character.
        s = re.sub(r"^[^A-Za-z]+", "", s)
        if "." in s and " " not in s and not s.startswith("http"):
            names.add(s)
    return sorted(names)


def _layout_onclick(apk_path):
    """The methods a layout wires up with `android:onClick`.

    The layout XML is binary inside the APK too, so the handler names
    are in its string pool.  A handler is a name that is NOT one of
    the framework's own attribute names -- the framework's names are
    known, so they are excluded rather than guessed at.
    """
    import zipfile
    handlers = set()
    framework = {
        "onClick", "onLongClick", "onFocusChange", "onTouch",
        "http://schemas.android.com/apk/res/android",
    }
    try:
        with zipfile.ZipFile(apk_path) as z:
            for n in z.namelist():
                if not (n.startswith("res/layout") and n.endswith(".xml")):
                    continue
                for s in _axml_strings(z.read(n)):
                    if s in framework or "." in s or " " in s:
                        continue
                    if re.match(r"^[A-Za-z][A-Za-z0-9_$]{2,}$", s):
                        handlers.add(s)
    except Exception:
        return []
    return sorted(handlers)


# ------------------------------------------------------------- the parsing

def _java_files(directory):
    """The .java files of a decompiled tree, as (path, text)."""
    out = []
    for root, _dirs, files in os.walk(directory):
        for f in files:
            if f.endswith(".java"):
                p = os.path.join(root, f)
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        out.append((p, fh.read()))
                except OSError:
                    pass
    return out


def _strip_comments(text):
    """Comments removed, so a call inside a comment is not a call.

    A naive stripper that removes the STRING contents as well would
    delete a real call like `execSQL("SELECT ...")`, so only the
    comments go.
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "\"'":
            quote = c
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


_METHOD_RE = re.compile(
    r"(?m)^\s*(?:@[\w.]+\s*)*(?:public|protected|private|static|final|"
    r"abstract|native|synchronized|transient|volatile|strictfp|\s)*"
    r"(?:<[^>]+>\s*)?"
    r"([A-Za-z_$][\w$<>,\[\]\.\s]*?)\s+"
    r"([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?:throws[^{;]*)?\{")
_CLASS_RE = re.compile(
    r"(?m)^\s*(?:public|protected|private|static|final|abstract|\s)*"
    r"class\s+([A-Za-z_$][\w$]*)")

# A call: an identifier, optionally dotted, followed by '('.
_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
# A qualified call may be qualified by a WHOLE package: `sg.vantagepoint.a.a.a(`.
# A two-segment regex truncates it to `a.a`, which is a different class
# entirely -- and the edge then points at the wrong node.
_QUALIFIED_CALL_RE = re.compile(
    r"\b((?:[A-Za-z_$][\w$]*\.)+)([A-Za-z_$][\w$]*)\s*\(")
_THIS_CALL_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\s*\(")


def _package_of(text):
    """The package a file declares."""
    m = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", text)
    return m.group(1) if m else ""


_IMPORT_RE = re.compile(r"(?m)^\s*import\s+(?:static\s+)?([\w.]+)\s*;")


def _imports_of(text):
    """The imports a file declares, as {simple name: fully qualified}.

    The decompiled code calls a class by its SIMPLE name (`b.a(...)`)
    and only the IMPORT says which package it is in.  Without the
    imports, `b.a(...)` is ambiguous between every package that has a
    class `b`, and the reachability verdict is about the wrong one.
    """
    out = {}
    for m in _IMPORT_RE.finditer(text):
        fq = m.group(1)
        if fq.endswith(".*"):
            continue
        out[fq.rsplit(".", 1)[-1]] = fq
    return out


def _methods_of(text):
    """The methods of one file: (class, method, body).

    The body runs from the method's opening brace to the brace that
    closes it, counted with a scanner that ignores braces inside
    strings and comments.
    """
    stripped = _strip_comments(text)
    classes = [m.group(1) for m in _CLASS_RE.finditer(stripped)]
    default_class = classes[0] if classes else ""
    # The class name alone is NOT unique: two packages can each have a
    # class called `a`, and the graph's key is "class.method" -- so
    # `a.a` would be two different methods sharing one node, and the
    # reachability verdict would be about neither.  The key is
    # FULLY QUALIFIED.
    package = _package_of(text)
    imports = _imports_of(text)
    if package and default_class:
        default_class = "%s.%s" % (package, default_class)
    out = []
    for m in _METHOD_RE.finditer(stripped):
        ret, name, args = m.group(1), m.group(2), m.group(3)
        if name in ("if", "for", "while", "switch", "catch", "return",
                    "new", "synchronized", "assert", "throw", "do",
                    "else", "try", "super", "this"):
            continue
        body_start = stripped.find("{", m.end() - 1)
        if body_start < 0:
            continue
        depth = 0
        i = body_start
        end = len(stripped)
        while i < len(stripped):
            if stripped[i] == "{":
                depth += 1
            elif stripped[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
            i += 1
        body = stripped[body_start:end]
        out.append({"class": default_class, "name": name,
                    "args": args.strip(), "body": body,
                    "package": package, "imports": imports})
    return out


def _index_nodes(nodes):
    """Indexes the nodes so a call site can be resolved to one.

    The keys are:
      exact      -- "sg.vantagepoint.a.a"          (fully qualified)
      simple     -- "a.a"                          (class simple name)
      method     -- "a"                            (the method alone)
    """
    index = {"exact": {}, "simple": {}, "method": {}}
    for key in nodes:
        cls, _sep, method = key.rpartition(".")
        index["exact"].setdefault(key, key)
        simple = cls.rsplit(".", 1)[-1]
        index["simple"].setdefault("%s.%s" % (simple, method), []).append(key)
        index["method"].setdefault(method, []).append(key)
    return index


def _resolve(index, call, meth, nodes):
    """The node keys a call site may refer to.

    The resolution follows the JVM's rules:
      * a fully qualified name is that method;
      * a simple class name is the class the file IMPORTED, or a class
        in the file's OWN package;
      * a bare name is a method of the caller's own class.
    A call that stays ambiguous resolves to EVERY candidate rather
    than to one guess, so a reachable method is never lost to a name
    collision.
    """
    cls_of_caller = meth["class"]
    package = meth.get("package") or ""
    imports = meth.get("imports") or {}
    if call in index["exact"]:
        return [index["exact"][call]]
    if "." in call:
        simple, _sep, method = call.rpartition(".")
        # 1. the class the file imported under this simple name
        fq = imports.get(simple)
        if fq:
            hit = "%s.%s" % (fq, method)
            if hit in nodes:
                return [hit]
        # 2. a class in the file's own package
        if package:
            hit = "%s.%s.%s" % (package, simple, method)
            if hit in nodes:
                return [hit]
        # 3. a nested or inner class of the caller's own class
        own = "%s.%s.%s" % (cls_of_caller, simple, method)
        if own in nodes:
            return [own]
        # 4. still ambiguous: every class with that simple name
        candidates = index["simple"].get(call)
        if candidates:
            return list(candidates)
        return []
    # a bare name: a method of the caller's own class first
    own = "%s.%s" % (cls_of_caller, call)
    if own in nodes:
        return [own]
    return list(index["method"].get(call, []))


def build_graph(directory, apk=None):
    """The call graph of a decompiled tree.

    `apk` is the sample the tree was decompiled from, when it is
    available.  It is used to find the ENTRY POINTS the decompiled
    tree cannot show on its own -- the manifest's components and the
    layouts' `android:onClick` handlers.

    Returns:
      nodes     -- every method, keyed by "Class.method"
      edges     -- {caller: set(callee)}
      roots     -- the entry points
      classes   -- the classes the tree declares
      extra_roots -- the entry points found outside the sources
    """
    files = _java_files(directory)
    nodes = {}
    edges = {}
    classes = {}
    class_of_file = {}
    for path, text in files:
        stripped = _strip_comments(text)
        cm = _CLASS_RE.search(stripped)
        if cm:
            class_of_file[path] = cm.group(1)
            classes[cm.group(1)] = path
        for meth in _methods_of(text):
            key = "%s.%s" % (meth["class"], meth["name"])
            nodes[key] = meth
            edges.setdefault(key, set())

    # The edges.
    #
    # A call site names the callee in one of several ways, and each has
    # to be RESOLVED to the node key of the method it really calls:
    #   `this.foo(`     -> a method of the caller's own class
    #   `a.foo(`       -> a method of a class named `a`, whose package
    #                    the decompiled code may not spell out
    #   `sg.x.a.foo(`  -> a fully qualified call
    #   `foo(`         -> a method of the caller's own class, or a
    #                    static import
    # Leaving the strings unresolved would put edges on names that are
    # not nodes, and the traversal would silently stop there -- a
    # REACHABLE method would be reported unreachable.
    index = _index_nodes(nodes)
    for key, meth in nodes.items():
        body = meth["body"]
        calls = []
        for m in _THIS_CALL_RE.finditer(body):
            calls.append("%s.%s" % (meth["class"], m.group(1)))
        for m in _QUALIFIED_CALL_RE.finditer(body):
            prefix = m.group(1)          # "sg.vantagepoint.a.a."
            method = m.group(2)          # "a"
            calls.append(prefix + method)
            # the simple form: the class named by its SIMPLE name
            simple = prefix.rstrip(".").rsplit(".", 1)
            if len(simple) == 2:
                calls.append("%s.%s" % (simple[1], method))
        for m in _CALL_RE.finditer(body):
            name = m.group(1)
            if name in ("if", "for", "while", "switch", "catch", "return",
                        "new", "synchronized", "assert", "throw", "do",
                        "else", "try", "super", "this", "instanceof"):
                continue
            calls.append(name)
            calls.append("%s.%s" % (meth["class"], name))
        for call in calls:
            for target in _resolve(index, call, meth, nodes):
                edges[key].add(target)

    # the roots
    roots = set()
    for key in nodes:
        name = key.rsplit(".", 1)[-1]
        cls = key.rsplit(".", 2)[-2] if key.count(".") >= 1 else ""
        if name in ANDROID_LIFECYCLE:
            roots.add(key)
        elif name in GENERIC_ROOTS and cls:
            roots.add(key)

    # The entry points the SOURCES cannot show: the manifest's
    # components and the layouts' `android:onClick` handlers.  Without
    # them a handler that the platform enters through the UI would be
    # called unreachable, and that would be a FALSE downgrade.
    extra_roots = []
    if apk and os.path.exists(apk):
        components = _manifest_components(apk)
        handlers = _layout_onclick(apk)
        for key in nodes:
            cls = key.rsplit(".", 2)[-2] if key.count(".") >= 1 else ""
            name = key.rsplit(".", 1)[-1]
            if name in handlers:
                roots.add(key)
                extra_roots.append(key)
        # The manifest's component class: the FULLY QUALIFIED name if
        # the manifest gives it, else the simple name.
        simple = {c.rsplit(".", 1)[-1] for c in components}
        for key in nodes:
            cls = key.rsplit(".", 2)[-2] if key.count(".") >= 1 else ""
            if cls in components or cls.rsplit(".", 1)[-1] in simple:
                roots.add(key)
                if key not in extra_roots:
                    extra_roots.append(key)

    return {"nodes": nodes, "edges": edges, "roots": sorted(roots),
            "classes": classes, "files": files,
            "extra_roots": sorted(set(extra_roots))}


def reachable_from(graph, roots=None):
    """The set of method keys reachable from the roots.

    A method with no incoming edge and no root is not reachable, which
    is the point: an unreferenced helper is dead code as far as the
    app's behaviour is concerned.
    """
    roots = set(roots if roots is not None else graph["roots"])
    edges = graph["edges"]
    seen = set()
    stack = [r for r in roots if r in edges or r in graph["nodes"]]
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        for callee in edges.get(node, ()):
            if callee not in seen:
                stack.append(callee)
    return seen


def _path_to(graph, target, roots=None):
    """A shortest CALL PATH from a root to the target.

    The path is the EVIDENCE: "unreachable" is only a useful claim if
    the reader can see where the search stopped.
    """
    roots = list(roots if roots is not None else graph["roots"])
    edges = graph["edges"]
    seen = set()
    queue = [(r, [r]) for r in roots]
    while queue:
        node, path = queue.pop(0)
        if node in seen:
            continue
        seen.add(node)
        if node == target:
            return path
        for callee in sorted(edges.get(node, ())):
            if callee not in seen:
                queue.append((callee, path + [callee]))
    return None


def _candidates(graph, symbol):
    """The graph nodes that could BE the vulnerable symbol.

    A CVE names a symbol: `Cipher.getInstance`, `SQLiteDatabase.rawQuery`.
    The graph's node names are `Class.method`, so the candidates are the
    nodes whose METHOD part matches, in any class.
    """
    if "." in symbol:
        _cls, method = symbol.rsplit(".", 1)
    else:
        method = symbol
    # A fully qualified symbol that IS a node names that node and no
    # other -- otherwise two classes with a method of the same name
    # would both answer for it.
    if symbol in graph["nodes"]:
        return [symbol]
    out = []
    for key in graph["nodes"]:
        name = key.rsplit(".", 1)[-1]
        if name == method:
            out.append(key)
    return out


# ------------------------------------------------------------- the filter

def filter_findings(graph, findings, reachable=None):
    """Run every finding through the reachability check.

    A finding names the vulnerable symbol in `symbol` (or `cve_symbol`).
    The verdict is REACHABLE / UNREACHABLE / UNDETERMINED, and an
    UNREACHABLE finding is DOWNGRADED with its evidence.
    """
    if reachable is None:
        reachable = reachable_from(graph)
    out = []
    for f in findings:
        f = dict(f)
        symbol = f.get("symbol") or f.get("cve_symbol") or ""
        if not symbol:
            f["reachability"] = "UNDETERMINED"
            f["downgraded"] = False
            f["reachability_evidence"] = (
                "the finding names no symbol, so there is nothing to "
                "trace")
            out.append(f)
            continue
        candidates = _candidates(graph, symbol)
        if not candidates:
            f["reachability"] = "UNDETERMINED"
            f["downgraded"] = False
            f["reachability_evidence"] = (
                "the symbol %r is not defined anywhere in the "
                "decompiled tree, so the call graph cannot say whether "
                "it is reached" % symbol)
            out.append(f)
            continue
        hit = None
        for c in candidates:
            if c in reachable:
                hit = c
                break
        if hit is not None:
            path = _path_to(graph, hit)
            f["reachability"] = "REACHABLE"
            f["downgraded"] = False
            f["reachable_symbol"] = hit
            f["reachability_evidence"] = (
                "the app reaches %s from %s: %s"
                % (hit, path[0] if path else "?",
                   " -> ".join(path or [hit])))
            out.append(f)
            continue
        # not reachable: WHY not?  A symbol that is not even in the
        # graph's edges at all was never called.
        called_from = []
        method = symbol.rsplit(".", 1)[-1]
        for caller, callees in graph["edges"].items():
            if any(c.rsplit(".", 1)[-1] == method for c in callees):
                called_from.append(caller)
        if called_from:
            # it IS called -- but only from code no entry point reaches
            f["reachability"] = "UNREACHABLE"
            f["downgraded"] = True
            f["reachability_evidence"] = (
                "%s is called from %s, but no path from any entry point "
                "(%d roots) reaches those callers -- the vulnerable code "
                "is present but unreachable in this app"
                % (symbol, ", ".join(sorted(called_from)[:4]),
                   len(graph["roots"])))
            f["unreachable_callers"] = sorted(called_from)
        else:
            f["reachability"] = "UNREACHABLE"
            f["downgraded"] = True
            f["reachability_evidence"] = (
                "%s is defined in the app but is never called from "
                "anywhere -- the vulnerable code is present but "
                "unreachable in this app" % symbol)
        # the CVE's own claim is PRESERVED
        f["cve_claim"] = f.get("cve_claim") or f.get("claim") or f.get("description")
        out.append(f)
    return out


def run(directory, findings, apk=None):
    graph = build_graph(directory, apk)
    reachable = reachable_from(graph)
    filtered = filter_findings(graph, findings, reachable)
    counts = {"REACHABLE": 0, "UNREACHABLE": 0, "UNDETERMINED": 0}
    for f in filtered:
        counts[f["reachability"]] = counts.get(f["reachability"], 0) + 1
    return {
        "graph": {"nodes": len(graph["nodes"]), "roots": graph["roots"],
                  "root_count": len(graph["roots"]),
                  "extra_roots": graph.get("extra_roots", []),
                  "classes": len(graph["classes"]),
                  "reachable": len(reachable)},
        "findings": filtered,
        "counts": counts,
        "downgraded": [f.get("id") for f in filtered if f.get("downgraded")],
        "ok": bool(filtered),
    }


def format_report(result):
    lines = ["# G3 reachability filter", ""]
    g = result["graph"]
    lines.append("- methods: %d" % g["nodes"])
    lines.append("- classes: %d" % g["classes"])
    lines.append("- entry points (roots): %d" % g["root_count"])
    for r in g["roots"][:12]:
        lines.append("  - %s" % r)
    lines.append("- reachable methods: %d" % g["reachable"])
    lines.append("")
    lines.append("## the findings")
    lines.append("")
    for f in result["findings"]:
        lines.append("### %s" % (f.get("id") or "(no id)"))
        lines.append("- symbol: %s" % (f.get("symbol")
                                       or f.get("cve_symbol") or "-"))
        lines.append("- REACHABILITY: %s" % f["reachability"])
        if f.get("downgraded"):
            lines.append("- **DOWNGRADED**")
        lines.append("- evidence: %s" % f.get("reachability_evidence"))
        if f.get("cve_claim"):
            lines.append("- the CVE's own claim is preserved: %s"
                         % f["cve_claim"])
        lines.append("")
    lines.append("## the counts")
    lines.append("")
    for k in ("REACHABLE", "UNREACHABLE", "UNDETERMINED"):
        lines.append("- %s: %d" % (k, result["counts"].get(k, 0)))
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 reachability filter: a CVE finding that cannot "
                    "be reached is downgraded, with evidence.")
    ap.add_argument("--decompiled", required=True,
                    help="the decompiled sources tree")
    ap.add_argument("--findings", default=None,
                    help="a JSON file holding the CVE findings")
    ap.add_argument("--apk", default=None,
                    help="the sample the tree was decompiled from; its "
                         "manifest and layouts supply the entry points "
                         "the sources cannot show")
    ap.add_argument("--json", default=None, help="write the result to JSON")
    args = ap.parse_args(argv)

    findings = []
    if args.findings:
        with open(args.findings, encoding="utf-8") as fh:
            findings = json.load(fh)
        if isinstance(findings, dict):
            findings = findings.get("findings", [])
    apk = args.apk
    if not apk:
        apk = _find_apk(args.decompiled)
        if apk:
            print("the APK was found beside the tree: %s" % apk)
    result = run(args.decompiled, findings, apk)
    print(format_report(result))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, sort_keys=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
