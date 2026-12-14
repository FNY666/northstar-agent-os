#!/usr/bin/env python3
"""G3 -- PATCH VALIDATION: a three-state verdict on a patch.

The gap (work/gaps.jsonl):

    G3-patch-validation-three-state
    "Patch validation: patch diff -> fixed-code patterns -> three-state
     verdict (fixed / still vulnerable / undetermined), with
     libxml2/zlib regression sets"

WHAT IS GUARDED
---------------
Whether a patch fixes a bug is a property of the CODE, so it is decided
by deterministic patterns -- not by reading the diff and guessing.
The verdict is THREE states, and the third one carries the weight:

    FIXED             the fix's own signature is present and the
                      vulnerable signature is gone
    STILL_VULNERABLE  the vulnerable signature is still there
    UNDETERMINED      the tool could not decide -- and it says why

UNDETERMINED IS NOT A SOFT "NOT FIXED".  The two ways a two-state
verdict can be wrong are both expensive: a vulnerable build ships, or a
good patch is thrown out.  So the counts are reported per state, and
"decided" and "undecided" never blur.

THE EVIDENCE IS THE REAL UPSTREAM CODE
--------------------------------------
The signatures are not written from memory.  Each was read out of a
MEASURED upstream fix diff, and the regression fixture holds the real
libxml2 2.9.3/2.9.4 and zlib 1.2.11/1.2.12 files, gzip-compressed and
digest-pinned.  So the tool is measured on the code it claims to
describe: it must read 2.9.3's parser.c as STILL_VULNERABLE and
2.9.4's as FIXED.

A digest-pinned fixture is also what makes the fixture USABLE as
evidence: a fixture file that was edited, truncated or substituted is
REFUSED, because every verdict computed from it would then be a verdict
about a different file.

THE TEETH
---------
Four teeth, each planting a defect and requiring a check to FAIL, with
a CONTROL for each.  A tooth that fires for the wrong reason (an
import error, a timeout) is not a tooth -- the runner distinguishes
them by the exit status and the message.

  T1. **UNDETERMINED is downgraded to FIXED.**  The verdict function
       is changed so that "the vulnerable pattern is absent" is enough
       for FIXED.  This is the defect the whole gap exists to prevent:
       an unrelated patch would then be reported as a fix.  The check
       must FAIL, on the UNDETERMINED case.

  T2. **the vulnerable pattern is ignored.**  The check on the
       vulnerable patterns is removed, so a file that still carries the
       bug is called FIXED.  The check must FAIL on the
       STILL_VULNERABLE case.

  T3. **the fixture's digest is not enforced.**  The digest check is
       removed, so a fixture file that was altered is accepted.  The
       check must FAIL, on the digest.

  T4. **the regression set is not consulted.**  The regression check
       returns "ok" without running the signatures.  The check must
       FAIL, because the tool would then be claiming to describe
       upstream code it never looked at.

Every mutation runs against a COPY of the module in a scratch
directory, never the shared tree: a probe that plants a mutation must
run in a copy, or a probe that dies half way leaves the tree mutated
while another window is reading it.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import g3_patch_validation as pv                 # noqa: E402

#: The regression fixture: the real upstream files, digest-pinned.
FIXTURE = os.path.join(ROOT, "work", "g3_patch_sets", "fixture")


def _skipped(reason):
    """A skipped item is a skipped item, never a silent pass."""
    return None, reason


def _run_in(mods, snippet, timeout=600):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.

    The REAL module is copied into the scratch directory first, and the
    mutated text overwrites it.  So the CONTROL -- the same snippet
    with no mutation -- runs against a working module and can say
    "NOT DETECTED", which is what makes it a control: a snippet that
    fires on the good module too is not testing anything.
    """
    scratch = tempfile.mkdtemp(prefix="g3-patch-mut-")
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = open(os.path.join(TOOLS, name + ".py")).read()
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# --------------------------------------------------------------- item 1

def validator_verdict():
    """The tool separates the REAL upstream releases, and can say
    UNDETERMINED.

    Three things are checked, and all three must hold:

      1. the regression set passes: every finding reads
         STILL_VULNERABLE on the vulnerable release and FIXED on the
         patched one, on the REAL upstream files;
      2. UNDETERMINED is REACHABLE: a file that has neither pattern
         reads UNDETERMINED and not FIXED;
      3. the digest is ENFORCED: a fixture file whose content changed
         is refused.
    """
    lines = []
    if not os.path.isdir(FIXTURE):
        return False, ("the regression fixture is not on this host: %s"
                       % FIXTURE)
    reg = pv.check_fixture_regression(FIXTURE)
    if not reg["ok"]:
        return False, ("the regression set does not pass: %s"
                       % "; ".join(reg["problems"]))
    lines.append("the regression set passes: %d finding(s) separate the "
                 "real upstream releases" % len(reg["rows"]))
    for row in reg["rows"]:
        lines.append("  %-34s %s -> %s"
                     % (row["finding"], row["before_state"],
                        row["after_state"]))

    # --- 2. UNDETERMINED must be reachable ------------------------
    fid = "libxml2-catalog-path-separator"
    finding = pv.FINDINGS[fid]
    entry = pv.load_fixture(FIXTURE)
    ent = [e for e in entry["sets"] if e["finding"] == fid][0]
    text = pv.fixture_side_text(FIXTURE, ent, "before")
    # Strip the vulnerable pattern and every fixed pattern: the file
    # then shows NEITHER the bug NOR the fix -- which is what an
    # unrelated patch looks like.
    import re
    stripped = text
    for _label, pat in finding["vulnerable"] + finding["fixed"]:
        stripped = re.sub(pat, "/* unrelated change */", stripped)
    v = pv.judge(stripped, finding)
    if v["state"] != pv.UNDETERMINED:
        return False, ("UNDETERMINED is NOT reachable: a file with "
                       "neither pattern reads %s.  The tool would report "
                       "an unrelated patch as a fix." % v["state"])
    lines.append("UNDETERMINED is reachable: a file with neither "
                 "pattern reads %s" % v["state"])

    # --- 3. the digest must be enforced ---------------------------
    scratch = tempfile.mkdtemp(prefix="g3-patch-digest-")
    try:
        dst = os.path.join(scratch, "fixture")
        shutil.copytree(FIXTURE, dst)
        import gzip
        p = os.path.join(dst, fid, "before.gz")
        with gzip.open(p, "wb") as fh:
            fh.write(b"/* a different file entirely */\n")
        try:
            pv.fixture_side_text(dst, ent, "before")
        except pv.PatchError as ex:
            lines.append("the digest is enforced: %s" % str(ex)[:90])
        else:
            return False, ("the fixture digest is NOT enforced: an "
                           "altered fixture file was accepted, so the "
                           "regression set could be anything")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    print("\n".join(lines))
    return True, ("the regression set separates the real upstream "
                  "releases, UNDETERMINED is reachable, and the "
                  "fixture's digest is enforced")


# --------------------------------------------------------------- item 2

def validator_has_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects, and a CONTROL for each: the
    unmutated module must pass every snippet, so a tooth that fires
    for the wrong reason is caught.
    """
    results = []
    problems = []
    src = open(os.path.join(TOOLS, "g3_patch_validation.py")).read()

    # -- CONTROL: the unmutated module must NOT trigger any snippet -
    # A snippet exits 0 when it DETECTS the planted defect.  Run
    # against the GOOD module it must find nothing, so it must exit
    # non-zero.  A snippet that "detects" the defect on the good
    # module too is not testing the defect at all.
    for name, snippet in (("T1", _SNIPPET_T1), ("T2", _SNIPPET_T2),
                          ("T3", _SNIPPET_T3), ("T4", _SNIPPET_T4)):
        rc, out = _run_in({}, snippet.replace("__FINDING__",
                                              "libxml2-catalog-path-"
                                              "separator"))
        if rc == 0:
            problems.append("the CONTROL for %s failed: the snippet "
                            "DETECTED the defect on the UNMUTATED "
                            "module, so it is not testing the defect: "
                            "%s" % (name, out[-300:]))
        elif rc == 2:
            problems.append("the CONTROL for %s could not run: %s"
                            % (name, out[-200:]))
        else:
            results.append("the control for %s passed: the defect was "
                           "NOT detected on the unmutated module" % name)

    # -- T1: UNDETERMINED is DOWNGRADED to FIXED --------------------
    # The verdict function is changed so that "the vulnerable pattern
    # is absent" alone is enough for FIXED.  This is the defect the
    # gap exists to prevent, and the snippet must DETECT it.
    t1 = src.replace(
        "    if vul:\n"
        "        out[\"state\"] = STILL_VULNERABLE\n"
        "        out[\"reason\"] = (\"the vulnerable pattern is still "
        "present: %s\"\n"
        "                         % \"; \".join(lbl for lbl, _ in vul))\n"
        "        return out\n"
        "    if fix:\n"
        "        out[\"state\"] = FIXED\n",
        "    if vul:\n"
        "        out[\"state\"] = STILL_VULNERABLE\n"
        "        out[\"reason\"] = (\"the vulnerable pattern is still "
        "present: %s\"\n"
        "                         % \"; \".join(lbl for lbl, _ in vul))\n"
        "        return out\n"
        "    # TEETH: the fixed pattern is no longer required\n"
        "    if True:\n"
        "        out[\"state\"] = FIXED\n")
    if t1 == src:
        problems.append("T1 was NOT APPLIED: the verdict function was "
                        "not found in the source")
    else:
        rc, out = _run_in({"g3_patch_validation": t1}, _SNIPPET_T1)
        if rc == 2:
            problems.append("T1 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T1 did NOT fire: %s" % out[-300:])
        else:
            results.append("T1 fired: the tool reports FIXED for a file "
                           "that shows neither the bug nor the fix")

    # -- T2: the VULNERABLE PATTERN is IGNORED ----------------------
    # The vulnerable check is removed, so a file that still carries
    # the bug is called FIXED.  The snippet must DETECT it.
    t2 = src.replace(
        "    if vul:\n"
        "        out[\"state\"] = STILL_VULNERABLE\n"
        "        out[\"reason\"] = (\"the vulnerable pattern is still "
        "present: %s\"\n"
        "                         % \"; \".join(lbl for lbl, _ in vul))\n"
        "        return out\n",
        "    # TEETH: the vulnerable pattern is not checked\n"
        "    vul = []\n")
    if t2 == src:
        problems.append("T2 was NOT APPLIED: the vulnerable-pattern "
                        "check was not found in the source")
    else:
        rc, out = _run_in({"g3_patch_validation": t2}, _SNIPPET_T2)
        if rc == 2:
            problems.append("T2 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T2 did NOT fire: %s" % out[-300:])
        else:
            results.append("T2 fired: the tool calls a file that still "
                           "carries the bug FIXED")

    # -- T3: the FIXTURE'S DIGEST is NOT ENFORCED -------------------
    # The comparison is flipped, so a fixture file whose content
    # changed is ACCEPTED.  The check must FAIL on the digest.
    t3 = src.replace(
        "    if want and got != want:",
        "    if want and got == want:   # TEETH: the digest is not checked")
    if t3 == src:
        problems.append("T3 was NOT APPLIED: the digest check was not "
                        "found in the source")
    else:
        rc, out = _run_in({"g3_patch_validation": t3}, _SNIPPET_T3)
        if rc == 2:
            problems.append("T3 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T3 did NOT fire: %s" % out[-300:])
        else:
            results.append("T3 fired: the tool accepts a fixture file "
                           "whose content changed")

    # -- T4: the REGRESSION SET's VERDICT is FABRICATED --------------
    # The signatures are never consulted: the row's before-side is
    # declared FIXED and the after-side FIXED too, so the set "passes"
    # without ever looking at the upstream code.  The check must FAIL,
    # because the tool would then be claiming to describe upstream
    # code it never read.
    t4 = src.replace(
        "        v_before = judge(before_text, finding)\n"
        "        v_after = judge(after_text, finding)",
        "        # TEETH: the signatures are not consulted\n"
        "        v_before = {\"state\": FIXED, \"reason\": \"\"}\n"
        "        v_after = {\"state\": FIXED, \"reason\": \"\"}")
    if t4 == src:
        problems.append("T4 was NOT APPLIED: the regression return was "
                        "not found in the source")
    else:
        rc, out = _run_in({"g3_patch_validation": t4}, _SNIPPET_T4)
        if rc == 2:
            problems.append("T4 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T4 did NOT fire: %s" % out[-300:])
        else:
            results.append("T4 fired: the tool fabricates the "
                           "regression set's verdict instead of "
                           "consulting the signatures")

    if problems:
        return False, "; ".join(problems)
    print("\n".join(results))
    return True, ("all %d teeth fired, each for its own reason, and "
                  "every control passed" % 4)


# --------------------------------------------------------------- item 3

def validator_is_a_gate_step():
    """The validator must be a REGISTERED tool the API can dispatch."""
    lines = []
    base = ROOT
    sys.path.insert(0, base)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g3.patch_validation")
    if tool is None:
        return False, ("the patch validator is not a registered tool: "
                       "g3.patch_validation is not in the registry")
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

    # The tool must be dispatched against the module it claims.
    if "g3_patch_validation.py" not in src:
        lines.append("FAIL: the adapter does not dispatch "
                     "g3_patch_validation.py")
        return False, "\n".join(lines)
    lines.append("the adapter dispatches g3_patch_validation.py")

    print("\n".join(lines))
    return True, ("the patch validator is a registered G3 tool the API "
                  "can dispatch, and its adapter runs the tool by name")


# ------------------------------------------------------------ the snippets
#
# The EXIT CONVENTION: a snippet exits 0 when it DETECTS that the
# property it guards is GONE -- that is, when the planted defect
# shows.  It exits non-zero when the property still HOLDS, because
# then the tooth could not fire.
#
# So the CONTROL -- the same snippet against the UNMUTATED module --
# must exit NON-ZERO (the property still holds).  A snippet that exits
# 0 on the good module too is not testing the defect, and the control
# says so.

_SNIPPET_T1 = """
import re, sys
sys.path.insert(0, "__SCRATCH_PATH__")
import g3_patch_validation as pv

finding = pv.FINDINGS["__FINDING__"]
entry = pv.load_fixture("__FIXTURE__")
ent = [e for e in entry["sets"] if e["finding"] == "__FINDING__"][0]
text = pv.fixture_side_text("__FIXTURE__", ent, "before")
stripped = text
for _label, pat in finding["vulnerable"] + finding["fixed"]:
    stripped = re.sub(pat, "/* unrelated change */", stripped)
v = pv.judge(stripped, finding)
problems = []
if v["state"] != pv.UNDETERMINED:
    problems.append("a file with NEITHER pattern reads %s -- "
                    "UNDETERMINED was downgraded" % v["state"])
if problems:
    print("DETECTED", problems)
    sys.exit(0)
print("NOT DETECTED the file with neither pattern reads UNDETERMINED")
sys.exit(1)
"""

_SNIPPET_T2 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import g3_patch_validation as pv

entry = pv.load_fixture("__FIXTURE__")
ent = [e for e in entry["sets"] if e["finding"] == "__FINDING__"][0]
text = pv.fixture_side_text("__FIXTURE__", ent, "before")
v = pv.judge(text, pv.FINDINGS["__FINDING__"])
problems = []
if v["state"] != pv.STILL_VULNERABLE:
    problems.append("the VULNERABLE file reads %s, not "
                    "STILL_VULNERABLE" % v["state"])
if problems:
    print("DETECTED", problems)
    sys.exit(0)
print("NOT DETECTED the vulnerable file reads STILL_VULNERABLE")
sys.exit(1)
"""

_SNIPPET_T3 = """
import gzip, os, shutil, sys, tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import g3_patch_validation as pv

entry = pv.load_fixture("__FIXTURE__")
ent = [e for e in entry["sets"] if e["finding"] == "__FINDING__"][0]
scratch = tempfile.mkdtemp(prefix="g3-pv-digest-")
try:
    dst = os.path.join(scratch, "fixture")
    shutil.copytree("__FIXTURE__", dst)
    p = os.path.join(dst, "__FINDING__", "before.gz")
    with gzip.open(p, "wb") as fh:
        fh.write(b"/* a different file entirely */\\n")
    try:
        pv.fixture_side_text(dst, ent, "before")
    except pv.PatchError:
        print("NOT DETECTED the altered fixture was refused")
        sys.exit(1)
    print("DETECTED the altered fixture was ACCEPTED")
    sys.exit(0)
finally:
    shutil.rmtree(scratch, ignore_errors=True)
"""

_SNIPPET_T4 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import g3_patch_validation as pv

reg = pv.check_fixture_regression("__FIXTURE__")
problems = []
if not reg["rows"]:
    problems.append("the regression set ran no comparison at all")
# The invariant is checked on the ROWS, not on the set's own verdict:
# a set that says OK while its rows do not separate the releases has
# fabricated its verdict, and that is the defect.
for row in reg["rows"]:
    if row["before_state"] != pv.STILL_VULNERABLE:
        problems.append("%s: the VULNERABLE file reads %s"
                        % (row["finding"], row["before_state"]))
    if row["after_state"] != pv.FIXED:
        problems.append("%s: the PATCHED file reads %s"
                        % (row["finding"], row["after_state"]))
if problems:
    print("DETECTED", problems)
    sys.exit(0)
print("NOT DETECTED the regression set separates the releases")
sys.exit(1)
"""

# The snippets carry their arguments as TOKENS, not as %-format
# placeholders: the snippet bodies contain literal %d and %s of their
# own, and %-formatting would try to substitute them.
#: The finding the teeth are measured on: the one whose vulnerable and
#: fixed sides are both short and unambiguous, so a tooth that fires
#: can only be firing for the reason it claims.
TOOTH_FINDING = "libxml2-catalog-path-separator"

for _name in ("_SNIPPET_T1", "_SNIPPET_T2", "_SNIPPET_T3", "_SNIPPET_T4"):
    globals()[_name] = (globals()[_name]
                         .replace("__FIXTURE__", FIXTURE)
                         .replace("__FINDING__", TOOTH_FINDING))


def register(item):
    item("g3.patch.validation.verdict",
         "G3 patch validation",
         "the patch validator separates the REAL upstream releases "
         "(libxml2 2.9.3/2.9.4, zlib 1.2.11/1.2.12), UNDETERMINED is "
         "reachable, and the fixture's digest is enforced",
         validator_verdict)
    item("g3.patch.validation.has.teeth",
         "G3 patch validation",
         "the patch validator FAILS when the property it claims to "
         "check is removed: UNDETERMINED downgraded to FIXED, the "
         "vulnerable pattern ignored, the digest unchecked, the "
         "regression set skipped",
         validator_has_teeth)
    item("g3.patch.validation.is.a.gate.step",
         "G3 patch validation",
         "the patch validator is a REGISTERED tool the API can dispatch",
         validator_is_a_gate_step)
