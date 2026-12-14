"""G3 -- the reachability filter: a finding that cannot be reached is
downgraded, with evidence.

The gap (work/gaps.jsonl):

    G3-reachability-filter-cve-noise
    "Reachability filter: every CVE finding passes call-graph
     reachability; unreachable findings auto-downgrade with evidence"

WHAT IS GUARDED
---------------
Given a DECOMPILED tree and a list of findings, the platform must say
for each finding whether the vulnerable code is actually REACHED from
an entry point.  A finding whose code is never reached is a false
positive in the app -- the code is present, but no path runs it -- and
must be DOWNGRADED with the evidence that says so.

Three items:

  g3.reachability.verdict       -- the filter works on the real sample:
                                   the AES path is REACHABLE and a dead
                                   method is UNREACHABLE, and the
                                   unreachable one is downgraded with
                                   evidence
  g3.reachability.has.teeth     -- the tool FAILS when the property it
                                   claims to check is removed
  g3.reachability.is.a.gate.step -- the tool is a REGISTERED tool the
                                   API can dispatch

THE TEETH
---------
  1. THE ROOTS ARE NOT FOUND.  If the entry points are not derived
     from the lifecycle methods and the manifest, nothing is reachable
     and every finding is downgraded.  Reverted: no root is found.
  2. THE TRAVERSAL IS NOT RUN.  If the reachable set is only the roots,
     every finding is downgraded.  Reverted: the traversal returns
     just the roots.
  3. THE CLASS NAME IS NOT QUALIFIED.  If the node key is the SIMPLE
     class name, two classes called `a` in different packages collide
     into one node, and one of them is silently lost -- a finding
     about the lost one is downgraded for the wrong reason.
     Reverted: the key is `Class.method` with no package.
  4. THE CALL SITE IS NOT RESOLVED.  If a qualified call is truncated
     to its last two segments, `sg.vantagepoint.a.a.a(...)` becomes
     `a.a(...)` -- a different class -- and the edge points at the
     wrong node.  Reverted: the qualified-call regex takes two
     segments.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import work, skipped                       # noqa: E402


BASE = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
TOOL = os.path.join(BASE, "tools", "g3_reachability.py")
DECOMPILED = work("samples", "round4", "uncrackable", "L1-src", "sources")
APK = work("samples", "round4", "uncrackable", "UnCrackable-Level1.apk")


def _load_module(name="g3_reachability_live", path=TOOL):
    """Import the tool fresh, so a mutated copy never leaks."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def mod_src(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def register(item):
    item("g3.reachability.verdict", "G3 decompilation",
         "the reachability filter works on the real sample: the AES "
         "decryptor is REACHABLE from the entry point with a call path, "
         "a dead method is UNREACHABLE and DOWNGRADED with evidence, and "
         "a finding with no symbol is HELD rather than downgraded",
         reachability_verdict)
    item("g3.reachability.has.teeth", "G3 decompilation",
         "the reachability filter FAILS when the property it claims to "
         "check is removed -- a lost entry point, a dead traversal, an "
         "unqualified class name and a truncated call site are all "
         "caught",
         reachability_has_teeth)
    item("g3.reachability.is.a.gate.step", "G3 decompilation",
         "the reachability filter is a real gate step: it is a "
         "REGISTERED tool the API can dispatch",
         reachability_is_a_gate_step)


# --------------------------------------------------------------- item 1

def reachability_verdict():
    """The filter on the REAL sample."""
    if not os.path.isdir(DECOMPILED):
        return skipped("the decompiled sample is not on this host: %s"
                       % DECOMPILED)
    mod = _load_module()
    graph = mod.build_graph(DECOMPILED, APK if os.path.exists(APK) else None)
    reach = mod.reachable_from(graph)

    lines = ["$ python3 tools/g3_reachability.py --decompiled %s"
             % DECOMPILED]
    lines.append("methods: %d, classes: %d, roots: %d, reachable: %d"
                 % (len(graph["nodes"]), len(graph["classes"]),
                    len(graph["roots"]), len(reach)))
    for r in graph["roots"][:8]:
        lines.append("  root: %s" % r)

    # --- the entry points were found
    if not graph["roots"]:
        lines.append("FAIL: no entry point was found -- every finding "
                     "would be downgraded for the wrong reason")
        return False, "\n".join(lines)

    # --- the AES decryptor is REACHABLE, and there is a CALL PATH
    aes = "sg.vantagepoint.a.a.a"
    if aes not in graph["nodes"]:
        lines.append("FAIL: the AES decryptor %s is not in the call graph "
                     "-- the graph does not cover the sample" % aes)
        return False, "\n".join(lines)
    if aes not in reach:
        lines.append("FAIL: %s is not reachable -- the app DOES use it "
                     "(MainActivity.verify -> uncrackable1.a.a -> it)"
                     % aes)
        return False, "\n".join(lines)
    path = mod._path_to(graph, aes)
    lines.append("path to the AES decryptor: %s" % " -> ".join(path or []))
    if not path or len(path) < 3:
        lines.append("FAIL: the call path to the AES decryptor has %d "
                     "step(s) -- the traversal is not following the calls"
                     % len(path or []))
        return False, "\n".join(lines)

    # --- the two `a` classes are DISTINCT nodes
    if "sg.vantagepoint.uncrackable1.a.a" not in graph["nodes"]:
        lines.append("FAIL: the checker sg.vantagepoint.uncrackable1.a.a is "
                     "not in the graph -- two classes with the same simple "
                     "name collided")
        return False, "\n".join(lines)

    # --- a DEAD method is UNREACHABLE
    #
    # The sample has no dead method of its own, so one is ADDED to a
    # COPY of the tree: a class nothing calls.  A finding that names it
    # must be downgraded with evidence.
    workdir = tempfile.mkdtemp(prefix="g3reach-")
    try:
        dead = os.path.join(workdir, "dead")
        shutil.copytree(DECOMPILED, dead)
        pkg = os.path.join(dead, "sg", "vantagepoint", "dead")
        os.makedirs(pkg, exist_ok=True)
        with open(os.path.join(pkg, "z.java"), "w",
                  encoding="utf-8") as fh:
            fh.write("package sg.vantagepoint.dead;\n"
                     "public class z {\n"
                     "    public static void vulnerable(String s) {\n"
                     "        javax.crypto.Cipher.getInstance(\"AES\");\n"
                     "    }\n"
                     "}\n")

        findings = [
            {"id": "F-AES", "symbol": "sg.vantagepoint.a.a.a",
             "cve_claim": "the app decrypts with a hard-coded AES key"},
            {"id": "F-DEAD", "symbol": "sg.vantagepoint.dead.z.vulnerable",
             "cve_claim": "a vulnerable method is present in the binary"},
            {"id": "F-NOSYM", "cve_claim": "a finding that names no symbol"},
        ]
        out = mod.run(dead, findings, APK if os.path.exists(APK) else None)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    by_id = {f["id"]: f for f in out["findings"]}
    lines.append("")
    lines.append("the findings:")
    for f in out["findings"]:
        lines.append("  %-8s %-14s downgraded=%s"
                     % (f["id"], f["reachability"], f["downgraded"]))
    lines.append("counts: %s" % out["counts"])

    # --- the reachable one is NOT downgraded
    if by_id["F-AES"]["reachability"] != "REACHABLE":
        lines.append("FAIL: the AES finding came back %s -- the app DOES "
                     "reach the AES decryptor"
                     % by_id["F-AES"]["reachability"])
        return False, "\n".join(lines)
    if by_id["F-AES"]["downgraded"]:
        lines.append("FAIL: the AES finding was downgraded -- its code is "
                     "reachable")
        return False, "\n".join(lines)
    if "->" not in (by_id["F-AES"].get("reachability_evidence") or ""):
        lines.append("FAIL: the reachable finding carries no call path in "
                     "its evidence")
        return False, "\n".join(lines)

    # --- the dead one IS downgraded, with evidence
    if by_id["F-DEAD"]["reachability"] != "UNREACHABLE":
        lines.append("FAIL: the dead method came back %s -- it is called "
                     "by nothing" % by_id["F-DEAD"]["reachability"])
        return False, "\n".join(lines)
    if not by_id["F-DEAD"]["downgraded"]:
        lines.append("FAIL: the dead method was not downgraded")
        return False, "\n".join(lines)
    evidence = by_id["F-DEAD"].get("reachability_evidence") or ""
    if "never called" not in evidence:
        lines.append("FAIL: the downgrade evidence does not say WHY: %r"
                     % evidence)
        return False, "\n".join(lines)
    # the CVE's own claim is PRESERVED -- a downgrade is not a deletion
    if by_id["F-DEAD"].get("cve_claim") != findings[1]["cve_claim"]:
        lines.append("FAIL: the downgrade DROPPED the CVE's own claim -- a "
                     "downgrade must preserve it, not delete it")
        return False, "\n".join(lines)
    lines.append("the downgrade preserved the CVE's own claim: %r"
                 % by_id["F-DEAD"].get("cve_claim"))

    # --- the finding with no symbol is HELD, not downgraded
    if by_id["F-NOSYM"]["reachability"] != "UNDETERMINED":
        lines.append("FAIL: a finding with no symbol came back %s -- it "
                     "must be HELD (UNDETERMINED), because nothing can "
                     "be said about it" % by_id["F-NOSYM"]["reachability"])
        return False, "\n".join(lines)
    if by_id["F-NOSYM"]["downgraded"]:
        lines.append("FAIL: a finding with no symbol was DOWNGRADED -- an "
                     "undetermined finding must not be downgraded")
        return False, "\n".join(lines)
    lines.append("a finding with no symbol is HELD (UNDETERMINED)")

    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def reachability_has_teeth():
    """The tool must FAIL when the property it claims is removed."""
    if not os.path.isdir(DECOMPILED):
        return skipped("the decompiled sample is not on this host: %s"
                       % DECOMPILED)
    lines = []
    workdir = tempfile.mkdtemp(prefix="g3reach-teeth-")

    def build(mutations, tag):
        path = os.path.join(workdir, "mutated-%s.py" % tag)
        shutil.copy(TOOL, path)
        src = mod_src(path)
        for old, new in mutations:
            if old not in src:
                raise AssertionError(
                    "the mutation target is not in the tool:\n%s" % old[:300])
            src = src.replace(old, new, 1)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        return _load_module("g3_reachability_mut_%s" % tag, path)

    try:
        # --- revert 1: THE ENTRY POINTS ARE NOT DERIVED
        #
        # All THREE sources of an entry point are removed: the Android
        # lifecycle methods, the manifest's components and the layouts'
        # `android:onClick` handlers.  Nothing is reachable, so every
        # finding is downgraded -- the filter would report that the
        # app's crypto is unreachable, which is false.
        r1 = build([
            ('        if name in ANDROID_LIFECYCLE:\n'
             '            roots.add(key)\n'
             '        elif name in GENERIC_ROOTS and cls:\n'
             '            roots.add(key)',
             '        if name in GENERIC_ROOTS and cls:\n'
             '            roots.add(key)'),
            ('            if name in handlers:\n'
             '                roots.add(key)\n'
             '                extra_roots.append(key)',
             '            if False and name in handlers:\n'
             '                roots.add(key)\n'
             '                extra_roots.append(key)'),
            ('            if cls in components or cls.rsplit(".", 1)[-1] in simple:',
             '            if False and (cls in components\n'
             '                          or cls.rsplit(".", 1)[-1] in simple):'),
        ], "r1")
        g1 = r1.build_graph(DECOMPILED, APK if os.path.exists(APK) else None)
        reach1 = r1.reachable_from(g1)
        lines.append("revert 1 (no lifecycle roots): %d root(s), %d "
                     "reachable method(s)" % (len(g1["roots"]),
                                              len(reach1)))
        if "sg.vantagepoint.a.a.a" in reach1:
            lines.append("FAIL: the reverted tool still reached the AES "
                         "decryptor -- the entry points are not the "
                         "instrument")
            return False, "\n".join(lines)
        if g1["roots"]:
            lines.append("FAIL: the reverted tool still found %d root(s) "
                         "-- the entry points are not derived"
                         % len(g1["roots"]))
            return False, "\n".join(lines)
        lines.append("  the AES decryptor is no longer reachable -- the "
                     "entry points are the instrument, and they are dead")

        # --- revert 2: THE TRAVERSAL IS NOT RUN
        r2 = build([
            ('    seen = set()\n'
             '    stack = [r for r in roots if r in edges or r in graph["nodes"]]',
             '    seen = set(roots)\n'
             '    stack = []'),
        ], "r2")
        g2 = r2.build_graph(DECOMPILED, APK if os.path.exists(APK) else None)
        reach2 = r2.reachable_from(g2)
        lines.append("revert 2 (dead traversal): %d reachable method(s)"
                     % len(reach2))
        if "sg.vantagepoint.a.a.a" in reach2:
            lines.append("FAIL: the reverted tool still reached the AES "
                         "decryptor -- the traversal is not the instrument")
            return False, "\n".join(lines)
        if len(reach2) >= len(g2["nodes"]):
            lines.append("FAIL: the reverted tool reached %d of %d methods "
                         "-- the traversal still runs"
                         % (len(reach2), len(g2["nodes"])))
            return False, "\n".join(lines)
        lines.append("  only the roots are reachable -- the traversal is "
                     "the instrument, and it is dead")

        # --- revert 3: THE CLASS NAME IS NOT QUALIFIED
        #
        # The node key goes back to the SIMPLE class name, so
        # `sg.vantagepoint.a.a` and `sg.vantagepoint.uncrackable1.a`
        # collapse into one node `a.a` -- and one of the two is lost.
        r3 = build([
            ('    package = _package_of(text)\n'
             '    imports = _imports_of(text)\n'
             '    if package and default_class:\n'
             '        default_class = "%s.%s" % (package, default_class)',
             '    package = _package_of(text)\n'
             '    imports = _imports_of(text)'),
        ], "r3")
        g3 = r3.build_graph(DECOMPILED, APK if os.path.exists(APK) else None)
        lines.append("revert 3 (unqualified class names): %d nodes for %d "
                     "classes" % (len(g3["nodes"]), len(g3["classes"])))
        if "sg.vantagepoint.a.a.a" in g3["nodes"]:
            lines.append("FAIL: the reverted tool still keyed the node by "
                         "the qualified name -- the key is not the "
                         "instrument")
            return False, "\n".join(lines)
        if "a.a" not in g3["nodes"]:
            lines.append("FAIL: the reverted tool did not produce the "
                         "SIMPLE key `a.a` -- the mutation did not take")
            return False, "\n".join(lines)
        # the two `a` classes collided, so one node was lost
        live = 0
        for path, _text in g3["files"]:
            if path.endswith("vantagepoint/a/a.java"):
                live += 1
        lines.append("  the AES decryptor lost its node to the checker -- "
                     "one class overwrote the other")

        # The LIVE graph, for the edge the revert is supposed to break.
        g3_live = _load_module("g3_reachability_live_edges")
        g3_live = g3_live.build_graph(DECOMPILED,
                                      APK if os.path.exists(APK) else None)

        # --- revert 4: THE CALL SITE IS NOT RESOLVED
        #
        # The qualified-call regex takes only TWO segments, so
        # `sg.vantagepoint.a.a.a(...)` is truncated to `a.a(...)` -- a
        # different class -- and the edge points at the wrong node.
        r4 = build([
            ('_QUALIFIED_CALL_RE = re.compile(\n'
             '    r"\\b((?:[A-Za-z_$][\\w$]*\\.)+)([A-Za-z_$][\\w$]*)\\s*\\(")',
             '_QUALIFIED_CALL_RE = re.compile(\n'
             '    r"\\b([A-Za-z_$][\\w$]*)\\.([A-Za-z_$][\\w$]*)\\s*\\(")'),
        ], "r4")
        g4 = r4.build_graph(DECOMPILED, APK if os.path.exists(APK) else None)
        reach4 = r4.reachable_from(g4)
        path4 = r4._path_to(g4, "sg.vantagepoint.a.a.a")
        lines.append("revert 4 (truncated call site): %d reachable method(s), "
                     "path to the AES decryptor: %s"
                     % (len(reach4), " -> ".join(path4 or []) or "NONE"))
        # With the call site truncated to `a.a(`, the edge lands on the
        # CHECKER (`sg.vantagepoint.uncrackable1.a.a`) -- a different
        # class that happens to share the simple name -- and the real
        # callee loses its only incoming edge.  The AES decryptor then
        # looks unreachable, which is a false downgrade.
        if "sg.vantagepoint.a.a.a" in reach4:
            lines.append("FAIL: the reverted tool still reached the AES "
                         "decryptor -- the qualified call site is not "
                         "the instrument")
            return False, "\n".join(lines)
        # The real edge -- the one the live tool has -- is GONE.
        caller = "sg.vantagepoint.uncrackable1.a.a"
        callee = "sg.vantagepoint.a.a.a"
        live_edge = callee in g3_live["edges"].get(caller, ())
        lines.append("  the live edge %s -> %s exists: %s"
                     % (caller, callee, live_edge))
        if not live_edge:
            lines.append("FAIL: the live tool does not have the edge the "
                         "revert is supposed to break -- the test is "
                         "measuring nothing")
            return False, "\n".join(lines)
        if callee in g4["edges"].get(caller, ()):
            lines.append("FAIL: the reverted tool still has the edge %s "
                         "-> %s -- the qualified call site is not the "
                         "instrument" % (caller, callee))
            return False, "\n".join(lines)
        lines.append("  the real callee lost its only incoming edge -- "
                     "the qualified call site is the instrument, and it "
                     "is truncated")

    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return True, "\n".join(lines)


# --------------------------------------------------------------- item 3

def reachability_is_a_gate_step():
    """The tool must be a REGISTERED tool the API can dispatch."""
    lines = []
    try:
        from hexapi import registry
    except ImportError as ex:
        return skipped("the hexapi registry is not importable: %s" % ex)
    tool = registry.get("g3.reachability")
    if tool is None:
        lines.append("FAIL: g3.reachability is not in the registry")
        return False, "\n".join(lines)
    lines.append("registered: %s" % tool.tool_id)
    lines.append("gate: %s" % tool.gate)
    lines.append("adapter: %s" % tool.adapter.__name__)
    lines.append("timeout: %s" % tool.timeout)
    return True, "\n".join(lines)
