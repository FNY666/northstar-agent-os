"""The FRIDA 17 JAVA BRIDGE -- the agent must import it, and the guest
must receive a BUNDLE, not a source with an `import` statement.

THE DEFECT THIS EXISTS TO CATCH (measured 2026-12-10, guest run 26)
--------------------------------------------------------------------
The script-mode gadget finally worked -- the agent loaded and installed
25 native hooks -- but the capture came back EMPTY, and the capture's
own events said why:

    java-hooks | {"ok": false, "reason": "Java API unavailable"}

Three separate things had to be true for the capture to work, and
none of them was true:

  1. FRIDA 17 REMOVED THE BUILT-IN `Java` GLOBAL.  The Java bridge is
     a separate module that must be IMPORTED.  The agent's old guard
     (`typeof Java === 'undefined'`) was reading an EXPECTED condition
     as a failure.

  2. THE GADGET LOADS THE AGENT BEFORE THE ART VM EXISTS.  The bridge's
     `available` getter returns false until `libart.so` is mapped, and
     on this guest the VM appears ~745 s after the process starts.  So
     the Java layer must be RETRIED, not checked once.

  3. THE GADGET'S qjs RUNTIME CANNOT LOAD AN ES `import`.  The agent
     must be BUNDLED before it is pushed -- and `frida-compile`'s
     DEFAULT output is a bundle ARCHIVE (a "📦" header), not
     JavaScript, so the bundle format must be `iife`.

HOW THIS TEST IS BUILT
-----------------------
The test does NOT merely grep the source for a string.  It BUILDS the
bundle with the real toolchain and checks that the artefact the guest
would receive is:

  * plain JavaScript that `node --check` accepts (not an archive);
  * free of ESM syntax (the qjs runtime cannot load it);
  * containing BOTH the agent's own code and the Java bridge;
  * free of the agent's OLD one-shot `Java` check.

And the teeth are demonstrated: a CRAFTED agent that is missing the
import must be REJECTED by the builder, and a CRAFTED bundle in the
archive format must be REJECTED by the checker.  A control that cannot
fail is not a control.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, have, run, work

U = work("samples", "round4", "uncrackable")
AGENT = os.path.join(U, "agent_l1.js")
PIPELINE = os.path.join(U, "g4_pipeline.py")
BUILDER = os.path.join(U, "build_agent.py")
BRIDGE = os.path.join(U, "node_modules", "frida-java-bridge")

sys.path.insert(0, U)


def register(item):
    item("g4.agent.imports.the.java.bridge",
         "G4 dynamic analysis",
         "the agent IMPORTS the frida-java-bridge (frida 17 removed the "
         "built-in Java global, so the java-layer capture path was dead)",
         agent_imports_the_java_bridge)
    item("g4.agent.retries.the.java.layer",
         "G4 dynamic analysis",
         "the agent RETRIES the java layer: the gadget loads the agent "
         "~745 s before the ART VM exists, so a one-shot check can never "
         "succeed",
         agent_retries_the_java_layer)
    item("g4.agent.is.bundled.for.the.guest",
         "G4 dynamic analysis",
         "the agent the guest receives is a BUNDLE (frida-compile -B "
         "iife): plain JS, no ESM syntax, containing both the agent and "
         "the Java bridge",
         agent_is_bundled_for_the_guest)
    item("g4.bridge.is.patched.for.frida.17",
         "G4 dynamic analysis",
         "the vendored frida-java-bridge is PATCHED for frida 17: it uses "
         "getGlobalExportByName (findExportByName was removed) and its "
         "cached initialization error can be CLEARED (so a retry can "
         "recover), and the build applies the patch",
         bridge_is_patched_for_frida_17)
    item("g4.go.handshake.waits.for.the.java.hooks",
         "G4 dynamic analysis",
         "the GO handshake is held until the JAVA hooks are installed, and "
         "the driver waits longer than the hold: otherwise the "
         "application's crypto runs before the capture points exist",
         go_handshake_waits_for_the_java_hooks)
    item("g4.host.judges.the.final.capture",
         "G4 dynamic analysis",
         "the host judges the FINAL capture, not the first non-empty one: "
         "the agent writes the capture several times, and the early one "
         "predates the ART VM",
         host_judges_the_final_capture)
    item("g4.bridge.lookup.survives.an.absent.symbol",
         "G4 dynamic analysis",
         "the bridge's export lookup returns null for an ABSENT symbol: "
         "frida 17's getGlobalExportByName THROWS where the removed "
         "findExportByName returned null, and the bridge uses find() as a "
         "boolean test",
         bridge_lookup_survives_an_absent_symbol)
    item("g4.guest.wait.budget.is.derived",
         "G4 dynamic analysis",
         "the pipeline's GUEST wait is DERIVED from the measured boot "
         "time: a literal 3600 s expired one stage short of the port "
         "opening, because the guest took >3700 s at load ~78",
         guest_wait_budget_is_derived)
    item("g4.bridge.patch.is.idempotent",
         "G4 dynamic analysis",
         "the bridge patch is IDEMPOTENT: it claimed to be, and its "
         "marker mismatch made the vendored file grow by 241 bytes on "
         "every build",
         bridge_patch_is_idempotent)


def _agent():
    return open(AGENT, errors="replace").read() if os.path.exists(AGENT) else ""


def _code_lines(src):
    """The lines of `src` with their COMMENTS stripped.

    A checker that searches the raw source cannot tell a comment from
    code, and the agent's own prose contains the very strings the
    checks are looking for -- MEASURED (2026-12-10): the first version
    of the `typeof Java` check reported a FALSE FAILURE because the
    agent's COMMENT mentions `typeof Java === 'undefined'`.

    So the comment text is removed before the search.  String literals
    are left alone: a string containing the needle is a real mention.
    """
    out = []
    in_block = False
    for raw in src.split("\n"):
        line = raw
        i = 0
        kept = []
        while i < len(line):
            if in_block:
                end = line.find("*/", i)
                if end < 0:
                    i = len(line)
                    break
                in_block = False
                i = end + 2
                continue
            if line.startswith("//", i):
                break                      # rest of the line is a comment
            if line.startswith("/*", i):
                in_block = True
                i += 2
                continue
            kept.append(line[i])
            i += 1
        out.append("".join(kept))
    return out


# ---------------------------------------------------------------- 1

def _bridge_import_of(src):
    """Return the named import list if `src` imports the bridge's Java
    binding, else None.

    MEASURED (2026-12-10): the check first required the EXACT literal
    `import Java from 'frida-java-bridge'`, and it then reported a FALSE
    FAILURE on the agent's own later edit, which is
    `import Java, { resetApiError } from 'frida-java-bridge'`.  The
    requirement is "the agent imports the bridge's Java binding", not
    "the agent spells the import one particular way" -- and the named
    import is REQUIRED anyway, because the bridge's resetApiError is
    how the agent clears the cached initialization error.

    So the rule is a shape, not a spelling: an `import` of `Java` from
    the bridge, and the reset binding must come with it.
    """
    import re
    imp = re.search(
        r"^import\s+Java(?:\s*,\s*\{([^}]*)\})?\s+from\s+"
        r"['\"]frida-java-bridge['\"]",
        src, re.M)
    if not imp:
        return None
    return (imp.group(1) or "")


def agent_imports_the_java_bridge():
    src = _agent()
    if not src:
        return False, "missing %s" % AGENT
    lines = []

    # The agent must import the bridge's Java binding, and must bring
    # the bridge's `resetApiError` with it -- see `_bridge_import_of`.
    named = _bridge_import_of(src)
    if named is None:
        lines.append("VIOLATION: the agent does not import the Java "
                     "bridge.  Frida 17 removed the built-in `Java` "
                     "global, so the java-layer capture path "
                     "(javax.crypto.Cipher.init -> the key, and "
                     "Cipher.doFinal -> the plaintext) can never be "
                     "installed.")
        return False, "\n".join(lines)
    if "resetApiError" not in named:
        lines.append("VIOLATION: the agent imports the bridge but not its "
                     "`resetApiError` binding.  The bridge CACHES the "
                     "first initialization error forever, so without the "
                     "reset a retry re-throws the same failure and can "
                     "never recover once the ART VM was not yet up.")
        return False, "\n".join(lines)
    lines.append("the agent imports the Java bridge (with resetApiError)")

    # the OLD guard must be gone: `typeof Java === 'undefined'` was
    # reading an EXPECTED condition (frida 17 has no such global) as a
    # failure.
    #
    # MEASURED (2026-12-10): the first version of this check was a plain
    # substring search, and it produced a FALSE FAILURE -- the string
    # appears in the agent's own PROSE, twice:
    #     //      to be imported.  So `typeof Java === 'undefined'` is now the
    #     // `typeof Java === 'undefined'` check is no longer the right
    # A substring search cannot tell a comment from code, so the check
    # looks for the guard AS CODE: a `typeof Java` comparison that is
    # not inside a comment.
    for i, line in enumerate(_code_lines(src), 1):
        if "typeof Java" in line:
            lines.append("VIOLATION: the agent still tests `typeof Java` "
                         "as CODE (line %d: %r).  In frida 17 the `Java` "
                         "global does not exist even when the bridge is "
                         "imported, so that guard reports a healthy agent "
                         "as broken." % (i, line.strip()[:80]))
            return False, "\n".join(lines)
    lines.append("the agent has no `typeof Java` guard in CODE")

    # the bridge must be vendored, or the bundle cannot resolve it
    if not os.path.isdir(BRIDGE):
        lines.append("VIOLATION: the Java bridge is not vendored at %s, so "
                     "frida-compile cannot resolve the import" % BRIDGE)
        return False, "\n".join(lines)
    lines.append("the bridge is vendored at %s" % BRIDGE)

    # the pipeline must push the BUNDLE, not the source
    pl = open(PIPELINE, errors="replace").read() if os.path.exists(PIPELINE) else ""
    if "bundle_with_bridge" not in pl:
        lines.append("VIOLATION: the pipeline never bundles the agent, so "
                     "the guest receives a source with an `import` "
                     "statement -- which the qjs runtime cannot load.")
        return False, "\n".join(lines)
    if "agent_l1.js\"), REMOTE" in pl:
        lines.append("VIOLATION: the pipeline still pushes agent_l1.js (the "
                     "SOURCE) to the guest; it must push the bundle")
        return False, "\n".join(lines)
    lines.append("the pipeline bundles before it pushes")

    # ---- the TEETH ---------------------------------------------------
    # A CRAFTED agent without the import must be REJECTED by the SAME
    # rule that just accepted the real one.  The rule lives in
    # `_bridge_import_of` so the control and the check cannot drift.
    if _bridge_import_of("const x = 1;\n"):
        lines.append("CONTROL FAILED: an agent with no bridge import was "
                     "ACCEPTED -- the rule cannot fail, so the check above "
                     "proves nothing")
        return False, "\n".join(lines)
    if not _bridge_import_of(
            "import Java, { resetApiError } from 'frida-java-bridge';\n"):
        lines.append("CONTROL FAILED: the real import shape was rejected")
        return False, "\n".join(lines)
    if _bridge_import_of("import Java from 'frida-java-bridge';\n"):
        lines.append("CONTROL FAILED: an import WITHOUT resetApiError was "
                     "accepted -- the agent could never clear the bridge's "
                     "cached error")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: an agent with no bridge import is rejected, "
                 "and an import without resetApiError is rejected")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- 2

def agent_retries_the_java_layer():
    src = _agent()
    if not src:
        return False, "missing %s" % AGENT
    lines = []

    # there must be a RETRY, not a one-shot check
    if "JAVA_RETRY_INTERVAL_MS" not in src:
        lines.append("VIOLATION: the agent has no Java retry timer.  The "
                     "gadget is LD_PRELOADed at process start and libart.so "
                     "is mapped ~745 s later on this guest, so a one-shot "
                     "`Java.available` check can NEVER succeed.")
        return False, "\n".join(lines)
    lines.append("the agent has a Java retry timer")

    if "javaRetryTimer" not in src or "setInterval" not in src:
        lines.append("VIOLATION: the Java retry is not driven by a timer")
        return False, "\n".join(lines)

    # the retry must be BOUNDED -- an unbounded timer on a slow guest is
    # a resource leak, and the agent's own rule is "an agent's timers
    # must cost less than their interval".
    if "JAVA_RETRY_MAX_TICKS" not in src:
        lines.append("VIOLATION: the Java retry is unbounded -- it must "
                     "have a tick limit")
        return False, "\n".join(lines)
    lines.append("the Java retry is bounded")

    # the retry must actually re-attempt the INSTALL, not just poll
    if "installJavaHooks()" not in src:
        lines.append("VIOLATION: the retry never calls installJavaHooks()")
        return False, "\n".join(lines)

    # ---- the TEETH: a crafted agent WITHOUT the retry must fail the
    # same check.  Without this, the check above is a grep, and a grep
    # on a source file that does not exist would also "pass".
    tmp = tempfile.mkdtemp(prefix="g4-jareretry-")
    try:
        craft = os.path.join(tmp, "agent_l1.js")
        with open(craft, "w") as fh:
            fh.write("// a crafted agent with NO java retry\n"
                     "function installJavaHooks() { return true; }\n")
        problems = _java_retry_problems(open(craft).read())
        if not problems:
            lines.append("CONTROL FAILED: a crafted agent with no retry "
                         "was NOT reported as a problem -- the check "
                         "cannot fail, so it proves nothing")
            return False, "\n".join(lines)
        lines.append("CONTROL ok: a crafted agent with no retry is "
                     "reported: %s" % problems[0])
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _java_retry_problems(src):
    """The problems with the java retry in `src` (a list of strings)."""
    problems = []
    if "JAVA_RETRY_INTERVAL_MS" not in src:
        problems.append("no Java retry timer")
        return problems
    if "setInterval" not in src:
        problems.append("the Java retry is not driven by a timer")
    if "JAVA_RETRY_MAX_TICKS" not in src:
        problems.append("the Java retry is unbounded")
    if "installJavaHooks()" not in src:
        problems.append("the retry never calls installJavaHooks()")
    return problems


# ---------------------------------------------------------------- 3

def agent_is_bundled_for_the_guest():
    """The artefact the guest receives must be a loadable plain script."""
    lines = []
    if not have(AGENT, BUILDER):
        return False, "missing %s" % AGENT

    import build_agent

    tmp = tempfile.mkdtemp(prefix="g4-bundle-")
    try:
        out = os.path.join(tmp, "agent.bundled.js")
        ok, msg = build_agent.bundle_with_bridge(AGENT, out)
        lines.append("bundle: %s" % msg)
        if not ok:
            lines.append("VIOLATION: the agent could not be bundled, so "
                         "the guest would receive a script it cannot load")
            return False, "\n".join(lines)

        src = open(out, errors="replace").read()

        # 1. it must be plain JS, not an ARCHIVE.
        #    MEASURED (2026-12-10): frida-compile's DEFAULT output starts
        #    with a "📦" magic header and a table of file sizes, and
        #    `node --check` rejects it:
        #        SyntaxError: Invalid or unexpected token
        #
        #    The archive's marker is the emoji.  The first version of
        #    this check tested for a `"use strict"` or `(` prefix, which
        #    produced a FALSE FAILURE -- the iife bundle starts with
        #    `"use strict";` followed by `(() => {`, which is exactly
        #    what it should look like.  So the check is for the ARCHIVE
        #    MARKER, not for a script prefix.
        if "📦" in src[:200]:
            lines.append("VIOLATION: the bundle is frida-compile's "
                         "ARCHIVE format (the magic header is present), "
                         "which is not JavaScript -- the qjs runtime "
                         "cannot load it")
            return False, "\n".join(lines)
        lines.append("the bundle is a plain script, not an archive")

        # 2. no ESM syntax -- the qjs runtime cannot load it
        for i, line in enumerate(src.split("\n")[:5], 1):
            st = line.strip()
            if st.startswith("import ") or st.startswith("export "):
                lines.append("VIOLATION: the bundle still has ESM syntax "
                             "at line %d (%r) -- the qjs runtime cannot "
                             "load it" % (i, st[:60]))
                return False, "\n".join(lines)
        lines.append("the bundle has no ESM syntax")

        # 3. it must contain BOTH the agent and the bridge
        for marker in ("g4_capture.json", "installJavaHooks",
                       "JAVA_RETRY_INTERVAL_MS"):
            if marker not in src:
                lines.append("VIOLATION: the bundle does not contain %r -- "
                             "the bundle dropped the agent's own code" % marker)
                return False, "\n".join(lines)
        if "_tryInitialize" not in src:
            lines.append("VIOLATION: the bundle does not contain the Java "
                         "bridge")
            return False, "\n".join(lines)
        lines.append("the bundle contains the agent and the Java bridge")

        # 4. it must PARSE -- the guest's syntax errors are SILENT
        node = shutil.which("node") or shutil.which("nodejs")
        if node:
            rc, o = run([node, "--check", out], timeout=300)
            if rc != 0:
                lines.append("VIOLATION: the bundle does not parse:\n%s"
                             % o[:1500])
                return False, "\n".join(lines)
            lines.append("the bundle parses")

        # ---- the TEETH -------------------------------------------------
        # A crafted agent that does NOT import the bridge must make the
        # builder FAIL.  Without this, the builder could be a no-op
        # that always "succeeds" and this test would prove nothing.
        craft = os.path.join(tmp, "agent_nobridge.js")
        with open(craft, "w") as fh:
            fh.write("// a crafted agent with NO java bridge import\n"
                     "var x = 1;\n")
        ok2, msg2 = build_agent.bundle_with_bridge(craft,
                                                    os.path.join(tmp, "c.js"))
        lines.append("CONTROL (no bridge import): ok=%s -- %s"
                     % (ok2, msg2[:200]))
        if ok2:
            lines.append("CONTROL FAILED: an agent with no Java bridge "
                         "import still bundled successfully -- the builder "
                         "does not check what it bundled")
            return False, "\n".join(lines)
        lines.append("CONTROL ok: an agent without the bridge import is "
                     "rejected")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 4

def bridge_is_patched_for_frida_17():
    """The vendored bridge must be PATCHED for frida 17.

    MEASURED (2026-12-10, guest run 27): the bundled bridge loaded and
    the agent retried the Java layer 20 times, and EVERY attempt threw
    the identical "access violation accessing 0x4".  Two defects in the
    bridge's own source (written for frida <= 16):

      1. it calls `Module.findExportByName()`, which frida 17 REMOVED
         (the replacement is `Module.getGlobalExportByName()`);
      2. its Runtime CACHES the first initialization error forever, so a
         retry could never recover -- it re-threw the same error.

    So the bridge must be patched, and the patch must be part of the
    BUILD (a bundle built from an unpatched bridge fails on the guest,
    and a guest round trip costs twelve minutes to observe).
    """
    lines = []
    patcher = os.path.join(U, "patch_bridge.py")
    if not have(BRIDGE, patcher):
        return False, "missing %s or %s" % (BRIDGE, patcher)

    android_js = os.path.join(BRIDGE, "lib", "android.js")
    index_js = os.path.join(BRIDGE, "index.js")
    if not have(android_js, index_js):
        return False, "missing %s or %s" % (android_js, index_js)

    a = open(android_js, errors="replace").read()
    i = open(index_js, errors="replace").read()

    # 1. the removed API must not be used UNGUARDED.
    #
    # MEASURED (2026-12-10): the first version of this check was a plain
    # substring search for `module.findExportByName(name)`, and it
    # reported a FALSE FAILURE -- the patch deliberately KEEPS that call
    # as a fallback for frida <= 16, inside a `typeof ... ===
    # 'function'` guard, so on frida 17 it never runs.  A check that
    # cannot tell a guarded fallback from a live call is wrong.
    #
    # So the check is: the removed API must not be called UNGUARDED.
    #
    # The detector lives in the PATCHER, and the control below calls the
    # SAME function -- otherwise the control is a second, independent
    # implementation of the check, and it can never prove the first one
    # has teeth.
    sys.path.insert(0, U)
    import patch_bridge
    bad = patch_bridge.find_unguarded_find_export_calls(a)
    for n, txt in bad:
        lines.append("VIOLATION: the bridge calls findExportByName() "
                     "UNGUARDED (line %d: %r) -- frida 17 REMOVED it, "
                     "so the bridge's getApi() throws"
                     % (n, txt[:70]))
    if bad:
        return False, "\n".join(lines)
    if "Module.getGlobalExportByName" not in a:
        lines.append("VIOLATION: the bridge does not use "
                     "Module.getGlobalExportByName()")
        return False, "\n".join(lines)
    lines.append("the bridge uses the frida 17 export lookup, and the old "
                 "one only as a guarded fallback")

    # 2. the cached error must be clearable
    if "resetApiError" not in i:
        lines.append("VIOLATION: the bridge's cached initialization error "
                     "cannot be cleared -- so a retry re-throws the same "
                     "failure forever")
        return False, "\n".join(lines)
    if "export function resetApiError ()" not in i:
        lines.append("VIOLATION: the bridge does not export a WORKING "
                     "resetApiError binding")
        return False, "\n".join(lines)
    if "export { resetApiError };" in i:
        lines.append("VIOLATION: the bridge still has the bare "
                     "`export { resetApiError }` -- that name does not "
                     "exist at module scope and the bundle does not "
                     "compile")
        return False, "\n".join(lines)
    lines.append("the bridge's cached error is clearable and exported")

    # 3. the BUILD must apply the patch, so a fresh checkout bundles a
    #    patched bridge
    b = open(BUILDER, errors="replace").read()
    if "patch_bridge" not in b:
        lines.append("VIOLATION: the build never applies the bridge patch, "
                     "so a bundle built from an unpatched bridge fails on "
                     "the guest")
        return False, "\n".join(lines)
    lines.append("the build applies the bridge patch")

    # ---- the TEETH ---------------------------------------------------
    # A crafted bridge that still calls the removed API UNGUARDED must
    # be REJECTED by the SAME detector the check above uses.
    #
    # MEASURED (2026-12-10): the first version of this control
    # re-implemented the rule inline (`"module.findExportByName(name)" in
    # ca and "Module.getGlobalExportByName" not in ca`).  That is a
    # SECOND, independent implementation, it can never prove the first
    # one has teeth, and on the correctly-patched bridge the condition
    # is unsatisfiable -- the control reported FAILED against a bridge
    # that is in fact right.  A control must call the instrument it is
    # testing.
    crafted = (
        "function lookup (module, name) {\n"
        "  let address = module.findExportByName(name);\n"
        "  return address;\n"
        "}\n")
    bad_crafted = patch_bridge.find_unguarded_find_export_calls(crafted)
    if bad_crafted:
        lines.append("CONTROL ok: a crafted bridge that calls the removed "
                     "API unguarded IS reported (line %d)"
                     % bad_crafted[0][0])
    else:
        lines.append("CONTROL FAILED: a crafted bridge that calls the "
                     "removed API unguarded was NOT reported -- the "
                     "detector cannot fail, so the check above proves "
                     "nothing")
        return False, "\n".join(lines)

    # ... and the guarded form must NOT be reported, or the detector
    # would reject the bridge we ship.
    guarded = (
        "function lookup (module, name) {\n"
        "  if (typeof module.findExportByName === 'function') {\n"
        "    return module.findExportByName(name);\n"
        "  }\n"
        "  return null;\n"
        "}\n")
    if patch_bridge.find_unguarded_find_export_calls(guarded):
        lines.append("CONTROL FAILED: the detector reports a GUARDED "
                     "fallback as unguarded -- it would reject the bridge "
                     "we ship")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a guarded fallback is not reported")

    return True, "\n".join(lines)


# ---------------------------------------------------------------- 5

def go_handshake_waits_for_the_java_hooks():
    """The GO handshake must not release the application before the JAVA
    hooks exist.

    MEASURED (2026-12-10, guest run 28): the agent released the GO file
    after a fixed 45 s hold.  But the capture path IS the Java layer --
    the native libcrypto hooks fired ZERO times in every run, because the
    application's AES goes through `javax.crypto.Cipher` one layer up.
    The Java hooks need the ART VM, and the ART VM appears ~745 s after
    the agent loads on this guest.

    So a 45 s release hands the application to an agent whose capture
    points do not exist yet: the crypto runs, and nothing is watching.
    That is the defect.

    The fix has THREE parts, and all three are required:
      1. the agent holds GO until the Java hooks are installed (bounded);
      2. the driver's GO timeout is LONGER than the agent's hold --
         otherwise the driver gives up before the instrumentation exists;
      3. the hold is bounded, so a guest where the ART VM never comes up
         does not hang the driver forever.
    """
    lines = []
    src = _agent()
    if not src:
        return False, "missing %s" % AGENT
    driver = os.path.join(U, "Driver.java")
    if not have(driver):
        return False, "missing %s" % driver
    dj = open(driver, errors="replace").read()

    # 1. the agent must release GO only when the Java hooks are up
    #
    # The rule is `_handshake_ok` below, so the check and its control
    # cannot drift apart.
    ok, why = _handshake_ok(src, dj)
    if not ok:
        lines.append("VIOLATION: the GO handshake is wrong: %s.  The "
                     "application is released before the ART VM (~745 s) "
                     "exists, so its crypto runs with no capture point in "
                     "place." % why)
        return False, "\n".join(lines)
    lines.append("the GO release waits for the Java hooks")

    # 2. the hold must be BOUNDED
    if "GO_MAX_HOLD_MS" not in src:
        lines.append("VIOLATION: the Java-path GO hold is unbounded -- a "
                     "guest where the ART VM never comes up would hang the "
                     "driver forever")
        return False, "\n".join(lines)
    lines.append("the GO hold is bounded")

    # 3. the driver's GO timeout must exceed the agent's hold
    import re
    m = re.search(r"GO_TIMEOUT_MS\s*=\s*(\d+)", dj)
    driver_timeout = int(m.group(1))
    m2 = re.search(r"GO_MAX_HOLD_MS\s*=\s*(\d+)", src)
    agent_hold = int(m2.group(1))
    lines.append("the driver's GO timeout (%d ms) exceeds the agent's hold "
                 "(%d ms)" % (driver_timeout, agent_hold))

    # ---- the TEETH ---------------------------------------------------
    # The rule is expressed by a helper, so the control can call it.
    ok, why = _handshake_ok(src, dj)
    if not ok:
        lines.append("CONTROL FAILED: the real agent was rejected: %s" % why)
        return False, "\n".join(lines)
    # a crafted agent that releases GO unconditionally must be rejected
    #
    # MEASURED (2026-12-10): the first version of this control replaced
    # the FIRST occurrence of `if (javaHooksInstalled) {`.  That
    # occurrence is in the RETRY TIMER (which merely stops the timer),
    # so the control changed nothing and the crafted agent was still
    # accepted -- the control reported that the rule could not fail.
    # The control now breaks EVERY branch, so the agent really does
    # release GO unconditionally.
    bad = src.replace("if (javaHooksInstalled) {", "if (true) {")
    ok, why = _handshake_ok(bad, dj)
    if ok:
        lines.append("CONTROL FAILED: an agent that releases GO "
                     "unconditionally was ACCEPTED -- the rule cannot fail, "
                     "so the check above proves nothing")
        return False, "\n".join(lines)
    # a crafted driver with a short GO timeout must be rejected
    bad_driver = re.sub(r"GO_TIMEOUT_MS\s*=\s*\d+",
                         "GO_TIMEOUT_MS = 300000", dj, count=1)
    ok, why = _handshake_ok(src, bad_driver)
    if ok:
        lines.append("CONTROL FAILED: a driver whose GO timeout is shorter "
                     "than the agent's hold was ACCEPTED")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: an agent that releases GO unconditionally is "
                 "rejected, and a driver with a short GO timeout is "
                 "rejected")
    return True, "\n".join(lines)


def _handshake_ok(src, driver_src):
    """The handshake rule, as one function, so the check and its control
    cannot drift apart.

    MEASURED (2026-12-10): the first version of this rule was a plain
    substring test for `if (javaHooksInstalled)`.  Its OWN CONTROL
    caught that as too weak: the agent has TWO occurrences of that
    text -- one in the retry timer (which merely stops the timer) and
    one in the GO watch -- so replacing the FIRST one changed nothing
    and the control reported that an agent releasing GO unconditionally
    had been ACCEPTED.

    So the rule asks the question that matters: is there a branch on
    `javaHooksInstalled` that actually RELEASES the driver?
    """
    import re
    code = _code_lines(src)
    joined = "\n".join(code)
    if "releaseGo" not in joined:
        return False, "the agent has no releaseGo() path"
    # Find a POSITIVE branch on `javaHooksInstalled` that actually
    # RELEASES the driver.
    #
    # MEASURED (2026-12-10): the first version of this rule accepted ANY
    # branch mentioning `javaHooksInstalled`, and its own control caught
    # that: the agent has a NEGATIVE branch too -- the bounded expiry
    # path `if (!javaHooksInstalled) releaseGo('the native hold
    # expired...')` -- and that branch alone satisfied the rule, so a
    # crafted agent that released GO unconditionally was accepted.
    #
    # The bounded-expiry branch is legitimate; it is just NOT the
    # conditional release.  So the rule requires the POSITIVE branch.
    for n, line in enumerate(code):
        if "javaHooksInstalled" not in line:
            continue
        if not re.search(r"\bif\b", line):
            continue
        head = line.split("javaHooksInstalled")[0]
        if "!" in head.rsplit("if", 1)[-1]:
            continue                     # a NEGATED branch
        window = "\n".join(code[n:n + 8])
        if "releaseGo(" in window:
            break
    else:
        return False, ("the GO release is not guarded by a POSITIVE branch "
                       "on javaHooksInstalled")
    if "GO_MAX_HOLD_MS" not in src:
        return False, "the GO hold is unbounded"
    m = re.search(r"GO_TIMEOUT_MS\s*=\s*(\d+)", driver_src)
    m2 = re.search(r"GO_MAX_HOLD_MS\s*=\s*(\d+)", src)
    if not m or not m2:
        return False, "a timeout is missing"
    if int(m.group(1)) <= int(m2.group(1)):
        return False, "the driver's GO timeout is not longer than the hold"
    return True, ""


# ---------------------------------------------------------------- 6

def host_judges_the_final_capture():
    """The host must judge the FINAL capture, not the first non-empty one.

    MEASURED (2026-12-10, guest run 28): the agent writes the capture
    SEVERAL times -- once at ~45 s (when the GO file is released) and
    again by the late dumps and by the Java retry.  The pipeline broke
    out of its wait loop on the FIRST non-empty capture, which is the
    EARLY one, taken before the ART VM was up.  The run was therefore
    judged on a capture that could not have contained the answer.

    The agent marks its last capture with `final: true`, and the host
    waits for that.
    """
    lines = []
    src = _agent()
    if not src:
        return False, "missing %s" % AGENT
    pl = open(PIPELINE, errors="replace").read() \
        if os.path.exists(PIPELINE) else ""

    # 1. the agent must mark its last capture
    code = _code_lines(src)
    joined = "\n".join(code)
    if "captured.final" not in joined:
        lines.append("VIOLATION: the agent does not mark its capture as "
                     "final.  The host cannot tell the early capture from "
                     "the last one, so it judges the run on a capture "
                     "taken before the ART VM existed.")
        return False, "\n".join(lines)
    if "dumpCapture(true)" not in joined:
        lines.append("VIOLATION: the agent never writes a FINAL capture")
        return False, "\n".join(lines)
    lines.append("the agent marks its last capture as final")

    # 2. the host must WAIT for the final capture
    if 'cap.get("final")' not in pl:
        lines.append("VIOLATION: the host does not look at the capture's "
                     "`final` flag, so it breaks out of the wait loop on "
                     "the FIRST non-empty capture -- which is the early "
                     "one, taken before the ART VM was up.")
        return False, "\n".join(lines)
    lines.append("the host waits for the final capture")

    # ---- the TEETH ---------------------------------------------------
    # A pipeline that breaks on the first capture must be rejected by
    # the SAME rule.
    def _host_ok(text):
        return ('cap.get("final")' in text
                and 'is True' in text
                and "INTERIM" in text)
    if not _host_ok(pl):
        lines.append("CONTROL FAILED: the real pipeline was rejected")
        return False, "\n".join(lines)
    bad = pl.replace('if cap.get("final") is True:', "if True:", 1)
    if _host_ok(bad):
        lines.append("CONTROL FAILED: a pipeline that accepts any capture "
                     "was ACCEPTED -- the rule cannot fail, so the check "
                     "above proves nothing")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a pipeline that accepts the first capture is "
                 "rejected")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- 7

def bridge_lookup_survives_an_absent_symbol():
    """The bridge's export lookup must return null for an ABSENT symbol.

    MEASURED (2026-12-10, guest run 29): the Java layer got past the
    ART check and then reported

        Java check threw: Error: unable to find global export
        '_ZN3art7AppInfo29GetPrimaryApkReferenceProfileEv'

    The bridge is PROBING for an ART API that this guest does not have,
    and the probe must be able to say "no".  The reason it could not:
    frida 17's `Module.getGlobalExportByName(name)` THROWS when the
    symbol is absent, where the removed `module.findExportByName(name)`
    RETURNED null.  Measured on the host (frida 17.30.2) -- see
    work/tmp/probe_getglobal.py:

        ABSENT art symbol THREW: Error: unable to find global export ...
        ABSENT nonsense THREW: Error: unable to find global export ...

    The bridge's `find()` is used as a BOOLEAN test
    (`temporaryApi.find(x) !== null`), so an exception is not a "no" --
    it is a crash, and the bridge's own capability probe blows up.

    So the lookup must be WRAPPED: an absent symbol is null.
    """
    lines = []
    android_js = os.path.join(BRIDGE, "lib", "android.js")
    if not have(android_js):
        return False, "missing %s" % android_js
    src = open(android_js, errors="replace").read()
    code = _code_lines(src)

    # find every call to getGlobalExportByName and check it is guarded
    # by a try/catch -- a call whose ENCLOSING block has no `catch` will
    # throw on an absent symbol.
    #
    # MEASURED (2026-12-10): the first version of this check had its own
    # inline rule while the control called a HELPER, and the two
    # disagreed -- the check reported the real bridge as fine while the
    # helper rejected it.  One rule, one function, used by both.
    bad = _unguarded_lookups(src)
    for n in bad:
        lines.append("VIOLATION: the bridge calls "
                     "Module.getGlobalExportByName() at line %d with no "
                     "try/catch around it.  frida 17's "
                     "getGlobalExportByName THROWS on an absent symbol "
                     "(measured, frida 17.30.2), and the bridge uses "
                     "find() as a boolean test -- so an exception is "
                     "not a 'no', it is a crash." % n)
    if bad:
        return False, "\n".join(lines)
    calls = src.count("Module.getGlobalExportByName(")
    if calls == 0:
        lines.append("VIOLATION: the bridge does not call "
                     "Module.getGlobalExportByName() at all")
        return False, "\n".join(lines)
    lines.append("all %d getGlobalExportByName call(s) are wrapped, so an "
                 "absent symbol is null and not a crash" % calls)

    # ---- the TEETH ---------------------------------------------------
    # A crafted bridge with an UNWRAPPED lookup must be rejected by the
    # SAME rule.
    crafted = src.replace(
        """        try {
          address = Module.getGlobalExportByName(name);
        } catch (e) {
          address = null;   // absent symbol == not found, not a crash
        }""",
        """        address = Module.getGlobalExportByName(name);""", 1)
    if crafted == src:
        # the shape differs; craft the unguarded form directly
        crafted = src.replace(
            """        try {
          address = Module.getGlobalExportByName(name);
        } catch (e) {
          address = null;
        }""",
            """        address = Module.getGlobalExportByName(name);""", 1)
    if not _unguarded_lookups(crafted):
        lines.append("CONTROL FAILED: an UNWRAPPED lookup was ACCEPTED -- "
                     "the rule cannot fail, so the check above proves "
                     "nothing")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: an unwrapped lookup is rejected")
    return True, "\n".join(lines)


def _unguarded_lookups(src):
    """The line numbers of the getGlobalExportByName calls that are NOT
    wrapped in a try/catch.  An unwrapped call THROWS on an absent
    symbol (measured, frida 17.30.2), and the bridge's `find()` is used
    as a boolean test."""
    code = _code_lines(src)
    bad = []
    for n, line in enumerate(code):
        if "Module.getGlobalExportByName(" not in line:
            continue
        window = "\n".join(code[max(0, n - 6):n + 12])
        if "try {" not in window or "catch" not in window:
            bad.append(n)
    return bad


# =====================================================================
# The guest wait budget must be DERIVED, not guessed.
#
# MEASURED (2026-12-10, guest run 32): the pipeline's readiness gate
# expired at exactly 3600 s while the guest was ONE STAGE short of
# opening its adb port -- its last kernel message was
#
#     init: Added '/init.zygote32.rc' to import list
#
# which is imported immediately before zygote starts, and zygote is
# what makes adbd start.  The guest's boot took 1332 s on a host at
# load ~40 and >3700 s on a host at load ~78.  The 3600 s budget was
# a GUESSED constant; every other timeout in the pipeline is derived
# from a measurement.
#
# This item checks that the guest wait is derived from the measured
# boot time, and that it is actually USED (a derived constant that
# nothing reads is a comment, not a budget).
# =====================================================================


def _guest_wait_budget(src):
    """How the pipeline's wait_guest GETS its budget.

    Returns (value, how) where how is "derived" or "literal".

    The instrument asks what wait_guest ACTUALLY uses -- the default
    argument of its signature, or the assignment inside it -- rather
    than what constants merely EXIST in the file.  That distinction
    matters: a file can carry a derived constant and still use a
    literal, and a rule that only looks for the constant would pass
    that file.

    MEASURED (2026-12-10): the first version of this rule asked only
    whether `GUEST_WAIT_S = int(...)` appeared anywhere, and its
    CONTROL -- a pipeline with a literal 3600 s wait that still
    DEFINED the derived constant -- was ACCEPTED.  The rule had no
    teeth, and the control said so.
    """
    code = _code_lines(src)
    joined = "\n".join(code)

    # the body of wait_guest, up to the next top-level def
    m = re.search(r"def wait_guest\((.*?)\)\s*:(.*?)\n(?=def |\Z)",
                  joined, re.S)
    if not m:
        return None, "none"
    sig, body = m.group(1), m.group(2)

    # 1. the signature's default
    d = re.search(r"deadline_s\s*=\s*(\d+)", sig)
    if d:
        return int(d.group(1)), "literal"

    # 2. an assignment inside the body
    a = re.search(r"deadline_s\s*=\s*(\d+)", body)
    if a:
        return int(a.group(1)), "literal"

    # 3. an assignment from a named constant
    c = re.search(r"deadline_s\s*=\s*([A-Z_][A-Z0-9_]*)", body) \
        or re.search(r"deadline_s\s*=\s*([A-Z_][A-Z0-9_]*)", sig)
    if c:
        name = c.group(1)
        if re.search(r"%s\s*=\s*int\(" % name, joined):
            return None, "derived:" + name
        return None, "literal-nameless:" + name

    return None, "none"


def _guest_wait_rule(src):
    """THE INSTRUMENT.  Returns (ok, lines).

    The check and the control both call THIS, so a control cannot
    disagree with the check by re-implementing the rule.
    """
    lines = []
    value, how = _guest_wait_budget(src)
    lines.append("the guest wait is %s (%s)" % (value, how))

    if how == "none":
        lines.append("VIOLATION: the pipeline has no guest-wait budget at "
                     "all, or it is not in a form this rule can read")
        return False, lines

    if how.startswith("literal"):
        lines.append("VIOLATION: the guest wait is a LITERAL %s s.  It was "
                     "measured at 1332 s on a host at load ~40 and >3700 s "
                     "on a host at load ~78, and a literal of 3600 expired "
                     "one stage short of the port opening.  A timeout that "
                     "is derived from a measurement is a design parameter; "
                     "a timeout that is guessed is a bug." % value)
        return False, lines

    code = _code_lines(src)
    joined = "\n".join(code)
    for name, why in (
            ("GUEST_BOOT_S", "the measured boot time"),
            ("GUEST_BOOT_CONTENTION", "the contention multiplier"),
            ("GUEST_BOOT_MARGIN_S", "the margin")):
        if name not in joined:
            lines.append("VIOLATION: the guest wait does not name %s "
                         "(%s), so the derivation cannot be read" %
                         (name, why))
            return False, lines
    lines.append("the budget names its measurement, its contention "
                 "multiplier and its margin")

    m = re.search(r"GUEST_BOOT_S\s*=\s*(\d+)", joined)
    m2 = re.search(r"GUEST_BOOT_CONTENTION\s*=\s*([0-9.]+)", joined)
    m3 = re.search(r"GUEST_BOOT_MARGIN_S\s*=\s*(\d+)", joined)
    if not (m and m2 and m3):
        lines.append("VIOLATION: the budget's parts are not all numeric")
        return False, lines
    boot = int(m.group(1))
    cont = float(m2.group(1))
    margin = int(m3.group(1))
    budget = int(boot * cont + margin)
    lines.append("the budget computes to %d s (=%d x %.1f + %d)" %
                 (budget, boot, cont, margin))

    if budget < 3700:
        lines.append("VIOLATION: the derived budget (%d s) is below the "
                     "slowest boot MEASURED on this host (>3700 s), so it "
                     "can expire before the guest is usable" % budget)
        return False, lines
    lines.append("the budget exceeds the slowest measured boot (>3700 s)")
    return True, lines


def guest_wait_budget_is_derived():
    """The pipeline's guest wait must come from a measurement."""
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = open(PIPELINE, errors="replace").read()

    ok, lines = _guest_wait_rule(src)
    if not ok:
        return False, "\n".join(lines)

    # ---- the TEETH ---------------------------------------------------
    # A pipeline with a GUESSED literal must be REJECTED by the SAME
    # instrument.  The control crafts one and calls the rule.
    crafted = src.replace(
        "def wait_guest(deadline_s=None):",
        "def wait_guest(deadline_s=3600):")
    crafted = crafted.replace(
        "    if deadline_s is None:\n        deadline_s = GUEST_WAIT_S\n",
        "")
    cok, clines = _guest_wait_rule(crafted)
    lines.append("CONTROL: the crafted pipeline (a literal 3600 s wait) "
                 "reads as %s" % ("REJECTED" if not cok else "ACCEPTED"))
    if cok:
        lines.append("CONTROL FAILED: the rule ACCEPTED a guessed literal, "
                     "so the rule has no teeth")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a guessed literal is rejected by the rule")
    lines.append("  the rule said: %s" % [l for l in clines
                                           if l.startswith("VIOLATION")][0])
    return True, "\n".join(lines)


# ---------------------------------------------------------------- 10

def bridge_patch_is_idempotent():
    """The bridge patch must be IDEMPOTENT -- and it claimed to be.

    MEASURED (2026-12-10): `patch_bridge.py`'s own docstring says "It
    is IDEMPOTENT: running it twice is a no-op."  It was not.

    The mechanism was a MARKER MISMATCH:

      * `PATCH_MARK` is the BLOCK comment "/* G4-FRIDA17-PATCH */";
      * the patch WRITES the LINE comment "// G4-FRIDA17-PATCH: ...";
      * so `PATCH_MARK in src` was ALWAYS FALSE and the "already
        patched" early-return never fired;
      * and the guard that DID fire (`if "resetApiError" in src`) is
        only reached when `old not in src` -- but `old` IS still in the
        file, because the patch only PREPENDS a comment to it.  So the
        replace ran again on every invocation.

    Measured effect: the vendored `index.js` grew by 241 bytes per run
    and carried 139 copies of the identical four-line comment; the
    build calls `patch_bridge.main()` on every bundle, so the file
    grew without bound.  The file still PARSED, so nothing failed --
    the only symptom was the growing bundle.

    A patch that claims to be idempotent and is not is worse than one
    that does not claim it: the claim is what makes the next reader
    trust the file.

    So the check asks the question that matters: run the patch on a
    copy of the bridge TWICE and require the SECOND run to change
    nothing.
    """
    lines = []
    patcher = os.path.join(U, "patch_bridge.py")
    if not have(patcher):
        return False, "missing %s" % patcher
    index_js = os.path.join(BRIDGE, "index.js")
    if not have(index_js):
        return False, "missing %s" % index_js

    sys.path.insert(0, U)
    import patch_bridge

    with open(index_js, errors="replace") as fh:
        vendored = fh.read()

    # ---- 1. the vendored file must not carry duplicated patch comments
    dupes = vendored.count(patch_bridge._INDEX_PATCH_COMMENT)
    lines.append("the vendored index.js carries %d copy/copies of the "
                 "patch comment" % dupes)
    if dupes > 1:
        lines.append("VIOLATION: the vendored index.js carries %d copies "
                     "of the patch comment -- the patch has been applied "
                     "more than once, so it is NOT idempotent" % dupes)
        return False, "\n".join(lines)

    # ---- 2. the patch must be a no-op on an ALREADY-patched file
    once, n1 = patch_bridge.patch_index_js(vendored)
    twice, n2 = patch_bridge.patch_index_js(once)
    if once != twice:
        lines.append("VIOLATION: patching an already-patched index.js "
                     "CHANGED it -- the patch is not idempotent")
        lines.append("  first run  changed the file by %d bytes"
                     % (len(once) - len(vendored)))
        lines.append("  second run changed the file by %d bytes"
                     % (len(twice) - len(once)))
        return False, "\n".join(lines)
    lines.append("patching an already-patched index.js is a no-op")

    # ---- 3. the same, for the WHOLE patch (both files)
    a = os.path.join(BRIDGE, "lib", "android.js")
    if not have(a):
        return False, "missing %s" % a
    with open(a, errors="replace") as fh:
        android = fh.read()
    a1, _ = patch_bridge.patch_android_js(android)
    a2, _ = patch_bridge.patch_android_js(a1)
    if a1 != a2:
        lines.append("VIOLATION: patching an already-patched android.js "
                     "CHANGED it -- the patch is not idempotent")
        return False, "\n".join(lines)
    lines.append("patching an already-patched android.js is a no-op")

    # ---- the TEETH ---------------------------------------------------
    # The control must be able to FAIL.  It is the SAME instrument --
    # `patch_index_js` -- applied to a CRAFTED file that carries the
    # patch marker in the WRONG FORM (the block comment the old guard
    # looked for, and no line comment at all).  The old guard would
    # have said "already patched" and changed nothing; the rule must
    # see the UNPATCHED file and patch it.
    #
    # MEASURED (2026-12-10): the control must call the instrument it is
    # testing.  A control that re-implements the rule is a second
    # opinion, not a control.
    crafted = ("class Runtime {\n"
               "  /* G4-FRIDA17-PATCH */\n"
               "  _tryInitialize () {\n"
               "    if (this._apiError !== null) {\n"
               "      throw this._apiError;\n"
               "    }\n"
               "  }\n"
               "}\n")
    c_out, _ = patch_bridge.patch_index_js(crafted)
    if c_out == crafted:
        lines.append("CONTROL FAILED: a file carrying only the BLOCK "
                     "marker was treated as already patched -- that is the "
                     "exact defect, so the check above cannot fail")
        return False, "\n".join(lines)
    if patch_bridge._INDEX_PATCH_COMMENT not in c_out:
        lines.append("CONTROL FAILED: the crafted file was changed but "
                     "not patched")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: a file carrying only the BLOCK marker is "
                 "patched, not mistaken for an already-patched one")

    # ... and a file that ALREADY carries the line comment must not be
    # patched twice.
    c2, _ = patch_bridge.patch_index_js(c_out)
    if c2 != c_out:
        lines.append("CONTROL FAILED: the crafted file was patched TWICE")
        return False, "\n".join(lines)
    lines.append("CONTROL ok: the crafted file is patched exactly once")
    return True, "\n".join(lines)
