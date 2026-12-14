"""The installer must not SHADOW another window's adapter function.

Round 7 found this by reading the patched registry rather than by
running it: the installer skipped a `_register(Tool(...))` call when
the tool id was already in the copy's registry, but it appended the
adapter FUNCTION SOURCE for every registration regardless.  Python's
last-definition-wins means the appended copy silently replaced the
other window's definition.

The shadowing is invisible: the registry still imports, the tool is
still registered, and the tests still pass -- but the BEHAVIOUR of the
tool is now this window's version rather than the owning window's.
A guard that only checked "the registry imports and the tool id is
registered" would have stayed green.

The guard therefore checks the thing that actually changes: the
patched copy must contain exactly ONE definition of each adapter
function name, and the one that survives must be the ORIGINAL (the
owning window's), not the appended one.

The second half of this module guards the other half of the same fix:
`registry_patch.adapters()` used `inspect.getsource`, which reads the
file on disk BY LINE NUMBER at call time -- so editing
`registry_patch.py` while the workbench was running made it hand out
the WRONG function's source, silently.  It now parses the file with
`ast`, which is immune to that drift.  See
`catalogue_audit._registry_adapter_scripts` and the
`wb.registry.drift.*` items for the same lesson applied to the
catalogue panel.
"""

import ast
import collections
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
WORKBENCH = os.path.join(BASE, "workbench")

sys.path.insert(0, WORKBENCH)


def _defs_in(source):
    """{function name: count} for every function defined in `source`."""
    tree = ast.parse(source)
    counts = collections.Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            counts[node.name] += 1
    return counts


def _registry_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _patched_copy():
    """Build a patched COPY of the platform and return its registry path.

    The copy is mandatory: the patcher refuses to touch the shared
    tree, and a probe that mutates the shared tree while a suite reads
    it produces failures that belong to nobody.
    """
    import apply_registry_patch
    root = tempfile.mkdtemp(prefix="w10-shadow-")
    # `copy_platform` refuses a destination that already exists, so the
    # copy goes into a SUBDIRECTORY of the scratch dir.
    dest = os.path.join(root, "platform")
    try:
        apply_registry_patch.copy_platform(dest)
        reg, skipped = apply_registry_patch.patch_registry(dest)
        return root, reg, skipped
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise


def _shadow_case():
    """The installer must not append an adapter the copy already has."""
    root, reg, skipped = _patched_copy()
    try:
        original = _registry_text(os.path.join(BASE, "hexapi", "registry.py"))
        patched = _registry_text(reg)
        orig_defs = _defs_in(original)
        patch_defs = _defs_in(patched)

        # Every function that had exactly one definition must still have
        # exactly one.  A second definition is the shadow.
        shadowed = []
        for name, count in orig_defs.items():
            if count != 1:
                continue
            if patch_defs.get(name, 0) > 1:
                shadowed.append(name)
        if shadowed:
            return False, ("the patched copy defines %d function(s) twice: "
                           "%s -- the appended copy SHADOWS the original, "
                           "and Python's last-definition-wins makes that "
                           "silent"
                           % (len(shadowed), ", ".join(sorted(shadowed))))

        # And the SKIPPED registrations must be the ones whose definitions
        # were skipped with them.  A tool id that was skipped but whose
        # adapter was appended is exactly the shadow above.
        ids = re.findall(r'tool_id\s*=\s*["\']([^"\']+)["\']', original)
        import registry_patch
        for reg_spec in registry_patch.REGISTRATIONS:
            if reg_spec["tool_id"] in ids:
                name = reg_spec["adapter_name"]
                if patch_defs.get(name, 0) > 1:
                    return False, ("the registration %r was skipped but "
                                   "its adapter %r was still appended"
                                   % (reg_spec["tool_id"], name))
        return True, ("the patched copy has no duplicate definition; "
                      "%d tool id(s) were skipped by the owning window"
                      % len(skipped))
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _sources_case():
    """`adapters()` must hand out the RIGHT source, by AST not by line."""
    import registry_patch
    names = {r["adapter_name"] for r in registry_patch.REGISTRATIONS}
    srcs = registry_patch.adapters()
    if len(srcs) != len(names):
        return False, ("adapters() returned %d source(s) for %d "
                       "registration(s)" % (len(srcs), len(names)))
    got = set()
    for src in srcs:
        tree = ast.parse(src)
        defined = [n.name for n in tree.body
                   if isinstance(n, ast.FunctionDef)]
        if len(defined) != 1:
            return False, ("an adapter source defines %d functions, not "
                           "1 -- it is not a single adapter's source"
                           % len(defined))
        got.add(defined[0])
        # The source must be a COMPLETE definition: a body, and the
        # adapter's own signature.
        node = tree.body[0]
        if not node.body:
            return False, ("the source of %r has an empty body"
                           % defined[0])
        if not node.args.args:
            return False, ("the source of %r has no arguments"
                           % defined[0])
    if got != names:
        return False, ("adapters() returned %d function(s) and the "
                       "registrations name %d: %s vs %s"
                       % (len(got), len(names), sorted(got), sorted(names)))

    # The skip argument must actually skip, and only what it names.
    skip = sorted(names)[:2]
    kept = registry_patch.adapters(skip=skip)
    kept_names = set()
    for src in kept:
        for n in ast.parse(src).body:
            if isinstance(n, ast.FunctionDef):
                kept_names.add(n.name)
    if kept_names & set(skip):
        return False, ("adapters(skip=%r) still returned %s"
                       % (skip, sorted(kept_names & set(skip))))
    if len(kept) != len(names) - len(skip):
        return False, ("adapters(skip=%r) returned %d source(s), "
                       "expected %d"
                       % (skip, len(kept), len(names) - len(skip)))
    return True, ("adapters() resolves %d adapter(s) by AST; skip=%r "
                  "removed exactly %d" % (len(names), skip, len(skip)))


def _drift_case():
    """`adapters()` must survive an edit to the file that changes lines.

    `inspect.getsource` reads the file on disk BY LINE NUMBER at call
    time, while the running process holds code objects imported at
    START time.  So the hazard is a THREE-step sequence, and all three
    steps matter:

      1. import the module (the code objects are now fixed);
      2. EDIT the file, inserting lines at the top (the line numbers on
         disk no longer match the code objects);
      3. call `adapters()` -- which, under `inspect.getsource`, reads
         the file by line number and hands back the WRONG function.

    A guard that re-imports the module after the edit does NOT reproduce
    the hazard: the re-import reads the NEW file, so `getsource` finds
    the right lines and the defect hides.  The edit must happen
    BETWEEN the import and the call, on the ALREADY-IMPORTED module.
    """
    dest = tempfile.mkdtemp(prefix="w10-drift-")
    try:
        copy = os.path.join(dest, "registry_patch.py")
        shutil.copy(os.path.join(WORKBENCH, "registry_patch.py"), copy)
        spec = importlib.util.spec_from_file_location(
            "w10_registry_patch_copy", copy)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)

        names = {r["adapter_name"] for r in mod.REGISTRATIONS}
        before = {}
        for src in mod.adapters():
            for n in ast.parse(src).body:
                if isinstance(n, ast.FunctionDef):
                    before[n.name] = src

        # Step 2: edit the COPY, inserting three lines at the top.  The
        # module in memory is NOT reloaded -- that is the point.
        with open(copy, encoding="utf-8") as fh:
            text = fh.read()
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write("# drift line 1\n# drift line 2\n# drift line 3\n"
                     + text)

        # Step 3: call the ALREADY-IMPORTED module's `adapters()`.
        after = {}
        for src in mod.adapters():
            try:
                tree = ast.parse(src)
            except SyntaxError as ex:
                # The defect does not have to return the WRONG function;
                # it can return a FRAGMENT of one, which does not even
                # parse.  That is a corruption, and it must be reported
                # as a failure, not raised as an error.
                return False, ("after the edit the module handed back "
                               "source that does not parse: %s -- the "
                               "derivation is reading by LINE NUMBER"
                               % ex)
            for n in tree.body:
                if isinstance(n, ast.FunctionDef):
                    after[n.name] = src
        if set(after) != names:
            return False, ("after the edit the module resolved %d "
                           "function(s), expected %d"
                           % (len(after), len(names)))
        wrong = [n for n in names if before.get(n) != after.get(n)]
        if wrong:
            return False, ("after the edit the source of %s changed -- "
                           "the derivation is reading by LINE NUMBER"
                           % ", ".join(sorted(wrong)))
        return True, ("the AST derivation returned the SAME %d source(s) "
                      "before and after a 3-line edit of the file the "
                      "module was imported from" % len(names))
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def register(item):
    item("wb.registry.shadow.no.duplicate.defs", "Hex workbench",
         "the registry patch must not SHADOW another window's adapter: "
         "a tool id that the owning window already registered is skipped "
         "by the installer, and its adapter's DEFINITION must be skipped "
         "with it -- Python's last-definition-wins would otherwise "
         "replace the owning window's function silently, and the "
         "registry would still import and still register",
         lambda: _shadow_case())
    item("wb.registry.shadow.sources", "Hex workbench",
         "the patch's adapter sources must be resolved by AST, not by "
         "`inspect.getsource`: a source must define exactly ONE function, "
         "the one the registration names, and `adapters(skip=...)` must "
         "remove exactly what it is told to",
         lambda: _sources_case())
    item("wb.registry.shadow.drift", "Hex workbench",
         "and the AST derivation must survive an edit that shifts the "
         "file's line numbers: inserting three lines at the top must "
         "not change the source handed out for ANY adapter -- "
         "`inspect.getsource` would have handed out the wrong function",
         lambda: _drift_case())
