"""G4 -- the Frida agent: does it compile, and do its hooks resolve?

The v13.1 gate for the UnCrackable L1 proof is that the captured plaintext
equals the statically derived secret.  That gate needs a device.  This item
guards the part that does NOT need one: the agent must be syntactically
valid JavaScript and must reference only APIs that exist in Frida 17.

Two facts that were learned the hard way and are locked in here:

  * Frida 17 REMOVED `Module.findExportByName()`.  The replacement is
    `Module.getGlobalExportByName(name)`.  An agent written against the
    old API compiles but fails at runtime, so the API name is asserted.
  * The agent must hook the OBFUSCATED class names read out of the DEX
    (`sg.vantagepoint.uncrackable1.a`, `sg.vantagepoint.a.a/b/c`), never
    the guessed `com.example.uncrackable1.SecretValidation`.  A wrong
    name turns the whole run into a silent no-op.

The compiler used is Frida's own `Compiler`, which runs on the host with
NO device attached -- so this item is self-contained.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import expect, have, need, run, work

AGENT_PY = work("g4_frida_uncrackable.py")
TRACE_OPEN = work("g4", "trace_open.py")
UNCRACKABLE_L1 = work("samples", "round4", "uncrackable", "UnCrackable-Level1.apk")
NAMES_PY = work("uncrackable_l1_names.py")


def register(item):
    item("g4.agent.compiles", "G4 dynamic analysis",
         "the Frida agent compiles with Frida's own compiler (no device needed)",
         agent_compiles)
    item("g4.agent.api.modern", "G4 dynamic analysis",
         "the agent uses Frida 17 APIs only (no removed findExportByName)",
         agent_api)
    item("g4.agent.hook.targets", "G4 dynamic analysis",
         "the agent hooks the OBFUSCATED classes read out of the DEX",
         agent_targets)
    item("g4.names.from.dex", "G4 dynamic analysis",
         "the package/class names still match what is really in the APK",
         names_from_dex)
    item("g4.native.trace.open", "G4 dynamic analysis",
         "the Linux-native agent compiles and uses getGlobalExportByName",
         native_trace)


def _agent_js():
    """Extract the AGENT JS literal from the driver."""
    src = open(AGENT_PY).read()
    m = re.search(r'AGENT = r"""(.*?)"""', src, re.S)
    if not m:
        return None
    return m.group(1)


def agent_compiles():
    if not have(AGENT_PY):
        return False, "missing %s" % AGENT_PY
    js = _agent_js()
    if js is None:
        return False, "could not extract the AGENT literal from %s" % AGENT_PY
    # Frida's Compiler wants an entrypoint FILE, not a string.
    tmp = os.path.join("/tmp", "g4_agent_compile_check.ts")
    with open(tmp, "w") as fh:
        fh.write(js)
    try:
        import frida
    except ImportError:
        return False, "frida is not importable in this interpreter"
    try:
        c = frida.Compiler()
        out = c.build(os.path.basename(tmp), project_root="/tmp",
                      type_check="none")
    except Exception as e:
        return False, ("frida.Compiler.build FAILED: %s: %s\n--- agent ---\n%s"
                       % (type(e).__name__, e, js[:3000]))
    return True, ("frida.Compiler.build OK, bundle %d bytes\nagent source:\n%s"
                  % (len(out), js[:3000]))


def _strip_comments(js):
    """Remove Python docstrings and JS comments so prose that merely NAMES a
    removed API is not mistaken for a use of it.

    The prose matters: the round-3/4 notes explain that
    `Module.findExportByName()` was removed in Frida 17, and that
    explanation lives in the same file as the code.

    The `r"..."` literals (AGENT = r\"\"\"...\"\"\", JS = r\"\"\"...\"\"\") hold
    the ACTUAL agent source and must be kept -- so they are lifted out
    before the docstrings are stripped and put back afterwards.
    """
    held = []

    def _hold(m):
        held.append(m.group(0))
        return "\x00HELD%d\x00" % (len(held) - 1)

    js = re.sub(r'r"""(?:.|\n)*?"""', _hold, js)
    js = re.sub(r'"""(?:.|\n)*?"""', "", js)
    js = re.sub(r"'''(?:.|\n)*?'''", "", js)
    js = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    js = re.sub(r"(?m)//.*$", "", js)
    for i, h in enumerate(held):
        # the held literal is JavaScript, so its own comments must go too
        h = re.sub(r"/\*.*?\*/", "", h, flags=re.S)
        h = re.sub(r"(?m)//.*$", "", h)
        js = js.replace("\x00HELD%d\x00" % i, h)
    return js


def agent_api():
    js = _agent_js() or ""
    src = open(AGENT_PY).read() + open(TRACE_OPEN).read()
    src = _strip_comments(src)
    bad = []
    if "Module.findExportByName" in src:
        bad.append("Module.findExportByName (removed in Frida 17)")
    if "Module.findGlobalExportByName" in src:
        bad.append("Module.findGlobalExportByName (removed in Frida 17)")
    if "Module.getGlobalExportByName" not in src:
        bad.append("Module.getGlobalExportByName is not used anywhere")
    lines = ["checked: %s, %s" % (AGENT_PY, TRACE_OPEN),
             "comments stripped before the check",
             "violations: %s" % (bad or "none")]
    return (not bad), "\n".join(lines)


def agent_targets():
    js = _agent_js() or ""
    need_names = ["sg.vantagepoint.uncrackable1.a", "sg.vantagepoint.a.a",
                  "sg.vantagepoint.a.b", "sg.vantagepoint.a.c"]
    missing = [n for n in need_names if n not in js]
    wrong = []
    if "com.example.uncrackable1" in js:
        wrong.append("the agent still guesses com.example.uncrackable1")
    lines = ["required obfuscated targets: %s" % need_names,
             "missing from the agent: %s" % (missing or "none"),
             "guessed names: %s" % (wrong or "none")]
    return (not missing and not wrong), "\n".join(lines)


def names_from_dex():
    """The names in the agent must still be the names in the APK."""
    if not have(UNCRACKABLE_L1, NAMES_PY):
        return False, "missing APK or names script"
    rc, out = run([sys.executable, NAMES_PY, UNCRACKABLE_L1], timeout=600)
    js = _agent_js() or ""
    lines = ["$ python3 uncrackable_l1_names.py <L1.apk>", "rc=%d" % rc,
             "--- output (tail) ---"] + out.strip().split("\n")[-40:]
    # the DEX prints the SLASH form (sg/vantagepoint/a/a); the agent uses the
    # DOT form (sg.vantagepoint.a.a).  Compare the two forms.
    dex_slash = set(re.findall(r"sg/vantagepoint/[a-z0-9/]+", out))
    dex_dot = {d.replace("/", ".") for d in dex_slash}
    agent_dots = set(re.findall(r"sg\.vantagepoint\.[a-z0-9.]+", js))
    lines.append("classes in the DEX: %s" % sorted(dex_dot))
    lines.append("classes hooked by the agent: %s" % sorted(agent_dots))
    missing = sorted(agent_dots - dex_dot)
    lines.append("hooked but NOT in the DEX: %s" % (missing or "none"))
    ok = (rc == 0 and not missing and len(agent_dots) >= 3)
    if not ok:
        lines.append("VIOLATION: the agent's class names do not match the DEX")
    return ok, "\n".join(lines)


def native_trace():
    if not have(TRACE_OPEN):
        return False, "missing %s" % TRACE_OPEN
    src = open(TRACE_OPEN).read()
    js = re.search(r'JS = r"""(.*?)"""', src, re.S)
    if not js:
        return False, "could not extract the JS literal"
    tmp = os.path.join("/tmp", "g4_native_trace_check.ts")
    with open(tmp, "w") as fh:
        fh.write(js.group(1))
    import frida
    try:
        c = frida.Compiler()
        out = c.build(os.path.basename(tmp), project_root="/tmp",
                      type_check="none")
    except Exception as e:
        return False, "frida.Compiler.build FAILED: %s: %s" % (type(e).__name__, e)
    lines = ["frida.Compiler.build OK, bundle %d bytes" % len(out)]
    for fn in ("open", "openat", "fopen"):
        if fn not in js.group(1):
            lines.append("VIOLATION: %s is not hooked" % fn)
    ok = all(fn in js.group(1) for fn in ("open", "openat", "fopen"))
    return ok, "\n".join(lines)
