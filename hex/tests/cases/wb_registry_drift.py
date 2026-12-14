#!/usr/bin/env python3
"""The catalogue's registration derivation must survive a SOURCE DRIFT.

A REAL DEFECT, found 2026-12-11 (round 7).

The audit derived a registered tool's catalogue script with
`inspect.getsource(tool.adapter)`.  `getsource` reads the source FILE
from disk, BY LINE NUMBER, at call time -- while the running process
holds the code objects it imported at START time.  So the moment
anyone edits `hexapi/registry.py` while the workbench is running, the
line numbers shift and `getsource` returns the WRONG function.

MEASURED on the live workbench: another window edited `registry.py`
(mtime 20:33) while the workbench had been running since 20:20, and
the panel reported **three REGISTERED tools as UNCLASSIFIED** --
`g6_attack_chain.py`, `g6_scanner_bridge.py` and `benchmark_judge.py`
-- while a fresh process resolved all three correctly.  The audit was
saying "nobody classified this" about files that HAVE an adapter.

The fix parses the registry with `ast`, which reads the FILE and is
immune to line-number drift.

WHAT THIS MODULE PROVES
-----------------------

Two controls, and both must FAIL if the fix is undone:

  1. `inspect-drift` -- the derivation is replaced by the OLD
     `inspect.getsource` one, and the registry is then edited at the
     top (three comment lines).  The derivation must report the tool as
     UNRESOLVED, which is what the live workbench did.  If the
     derivation still resolves it, the control is VACUOUS.

  2. `ast-drift` -- the GOOD derivation is used against the SAME
     edited registry, and it must STILL resolve the tool.  This is the
     control that proves control 1 is not failing for an unrelated
     reason: the file is the same, only the derivation differs.

The second control is the important one.  A first control that says
"the tool was not resolved" proves nothing unless the SAME file,
under the GOOD derivation, IS resolved -- otherwise the failure could
be the file's fault rather than the derivation's.

THE SHARED TREE IS NEVER MUTATED.  Everything happens in a temporary
directory: the registry is COPIED, the copy is edited, and the copy is
parsed.
"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))       # tests/cases/
BASE = os.path.dirname(os.path.dirname(HERE))           # platform-improve/

sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(BASE, "workbench"))
import catalogue_audit  # noqa: E402


# --------------------------------------------------------------- the fixture

# A synthetic registry with the SAME shape as the real one: two
# adapters, each dispatching through `_py("<script>")`, and two
# registrations naming them.
_SYNTHETIC = '''
def _py(script):
    return os.path.join(TOOLS_DIR, script)


def adapter_alpha(tool, params, target, outdir):
    argv = ["python3", _py("alpha.py")]
    return {"summary": "alpha"}


def adapter_beta(tool, params, target, outdir):
    argv = ["python3", _py("beta.py")]
    return {"summary": "beta"}


def _work_py(script):
    return os.path.join(WORK_DIR, script)


def adapter_gamma(tool, params, target, outdir):
    argv = ["python3", _work_py("gamma.py")]
    return {"summary": "gamma"}


_register(Tool(
    tool_id="x.alpha",
    gate="G1",
    title="Alpha",
    description="alpha",
    target_kinds=("file",),
    params={},
    timeout=60,
    adapter=adapter_alpha,
    outputs=("stdout",),
))

_register(Tool(
    tool_id="x.gamma",
    gate="G6",
    title="Gamma",
    description="gamma",
    target_kinds=("file",),
    params={},
    timeout=60,
    adapter=adapter_gamma,
    outputs=("stdout",),
))

_register(Tool(
    tool_id="x.beta",
    gate="G2",
    title="Beta",
    description="beta",
    target_kinds=("file",),
    params={},
    timeout=60,
    adapter=adapter_beta,
    outputs=("stdout",),
))
'''

# The OLD derivation, verbatim: `inspect.getsource` on a code object.
def _inspect_derivation(tool_id, registry_path):
    """The pre-fix derivation, re-implemented so it can be pointed at a
    synthetic registry.

    `getsource` resolves the source file of the code object and reads
    the lines by NUMBER.  With the file edited at the top, the number
    no longer points at the function.
    """
    import inspect
    import re

    # Build the code objects the way the real registry does.
    ns = {"os": os, "TOOLS_DIR": "/tmp", "WORK_DIR": "/tmp/work"}
    code = compile(_SYNTHETIC, registry_path, "exec")

    class _Tool(object):
        def __init__(self, **kw):
            for k, v in kw.items():
                setattr(self, k, v)

    def _register(tool):
        TOOLS[tool.tool_id] = tool

    ns["Tool"] = _Tool
    ns["_register"] = _register
    ns["TOOLS"] = TOOLS = {}
    exec(code, ns)

    tool = TOOLS.get(tool_id)
    if tool is None:
        return None
    try:
        src = inspect.getsource(tool.adapter)
    except (OSError, TypeError):
        return None
    m = re.search(r'_py\(\s*"([^"]+)"\s*\)', src)
    return m.group(1) if m else None


def _fixture(tmp):
    """Write the synthetic registry and return its path."""
    path = os.path.join(tmp, "registry.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_SYNTHETIC)
    return path


def _edit_the_top(path):
    """Insert three lines at the top -- the edit that shifts every
    line number.  This is what another window's edit did to the real
    registry."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# a new comment\n# another\n# third\n" + text)


def _run(which):
    tmp = tempfile.mkdtemp(prefix="hexwb-drift-")
    try:
        path = _fixture(tmp)
        if which == "inspect-clean":
            # The OLD derivation, against the UNEDITED registry.  It
            # must WORK -- otherwise the drift control below would be
            # failing because the stub is broken, not because of the
            # drift.  This is the control for the control.
            got = _inspect_derivation("x.beta", path)
            want = "beta.py"
            detail = ("the OLD inspect.getsource derivation, against an "
                      "UNEDITED registry, resolved %r" % (got,))
        elif which == "inspect-drift":
            # The OLD derivation, against the EDITED registry.
            _edit_the_top(path)
            got = _inspect_derivation("x.beta", path)
            want = None
            detail = ("the OLD inspect.getsource derivation, against a "
                      "registry edited at the top, resolved %r" % (got,))
        elif which == "work-py":
            # A tool that dispatches a script in `work/` rather than in
            # `tools/`.  It is registered and dispatchable but has NO
            # catalogue row, so the panel must NAME it.  The derivation
            # has to recognise `_work_py` as well as `_py`, or the
            # tool is silently lost from the panel's accounting.
            entry = catalogue_audit._registry_adapter_scripts(
                path).get("x.gamma")
            got = entry
            want = ("gamma.py", False)
            detail = ("the AST derivation resolved %r for a tool that "
                      "dispatches a work/ script" % (got,))
        else:
            # The GOOD derivation, against the SAME edited registry.
            # `_registry_adapter_scripts` maps tool_id -> (script,
            # is_catalogue_script); the SCRIPT is what this control is
            # about.
            _edit_the_top(path)
            entry = catalogue_audit._registry_adapter_scripts(path).get("x.beta")
            got = entry[0] if entry else None
            want = "beta.py"
            detail = ("the AST derivation, against the SAME edited "
                      "registry, resolved %r" % (entry,))
        ok = got == want
        return ok, ("%s: %s -- expected %r, got %r"
                    % ("PASS" if ok else "FAIL", detail, want, got))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.registry.drift.control", "Hex workbench",
         "the control for the control: the OLD inspect.getsource "
         "derivation must RESOLVE the tool on an UNEDITED registry, so "
         "the drift control below fails because of the drift and not "
         "because the fixture is broken",
         lambda: _run("inspect-clean"))
    item("wb.registry.drift.inspect", "Hex workbench",
         "the catalogue's registration derivation must be shown able to "
         "fail: with the OLD inspect.getsource derivation, a registry "
         "edited at the top makes a REGISTERED tool resolve to nothing "
         "-- the defect that made the live panel call three registered "
         "tools UNCLASSIFIED",
         lambda: _run("inspect-drift"))
    item("wb.registry.drift.workpy", "Hex workbench",
         "the derivation must recognise BOTH dispatch helpers: a tool "
         "that dispatches a script in work/ rather than in tools/ is "
         "registered and dispatchable but has NO catalogue row, so the "
         "panel must NAME it -- and it must not be silently lost",
         lambda: _run("work-py"))
    item("wb.registry.drift.ast", "Hex workbench",
         "and the fix must be shown to WORK on that same edited file: "
         "the AST derivation still resolves the tool, so the control "
         "above is failing for the right reason",
         lambda: _run("ast-drift"))
