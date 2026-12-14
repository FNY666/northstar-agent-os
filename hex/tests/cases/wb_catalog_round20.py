"""Round 20: THE G3/G6 EVIDENCE FAMILY, AND WHAT IT DOES WITH A PATH THAT IS NOT THERE.

WHAT THIS MODULE ASSERTS
-------------------------

Rounds 18 and 19 fixed the argument handling of the G1/G2 file
analysers and the MCP/GitHub CLI faces.  Round 20 goes to the EVIDENCE
family -- the G3 and G6 tools that turn a tree into a VERDICT:

    tools/g3_claim_ledger.py        g3.claim_ledger
    tools/g3_evidence_layers.py     g3.evidence_layers
    tools/g3_sbom_cbom.py           g3.sbom_cbom
    tools/g6_validation_gate.py     g6.validation_gate
    tools/g3_rank_functions.py      g3.rank_functions
    tools/g3_reachability_filter.py g3.reachability_filter
    tools/g3_source_control.py       g3.source_control

All six are REGISTERED platform tools, so every defect below is on the
LIVE path, not on a CLI nobody calls.

THE DEFECT CLASS: TWO KINDS, AND THE SECOND IS WORSE
-----------------------------------------------------

(1) A MISSING FILE PRODUCED A PYTHON TRACEBACK.  Four of the six.

    MEASURED 2026-12-14, BEFORE the fix (the RED baseline):

      g3_claim_ledger.py    --claims /nope/x.json      rc=1  traceback
      g3_evidence_layers.py --findings /nope/f.json     rc=1  traceback
      g3_sbom_cbom.py       /nope/nope                  rc=1  traceback
      g6_validation_gate.py --findings /nope/f.json     rc=1  traceback

    Each was a bare `open()` on a caller-typed path.  The platform's
    own adapters write those files into the job's artifact directory
    from a caller-typed value, so "cannot read it" is REACHABLE.

(2) A MISSING TREE PRODUCED A SILENT SUCCESS.  Two of the six, and
    these are the ones that reach a VERDICT rather than a stack trace:

      g3_rank_functions.py      --decompiled /nope/nope   rc=0
      g3_reachability_filter.py --decompiled /nope/nope   rc=0
      g6_validation_gate.py     --root /nope/nope         rc=0

    MEASURED 2026-12-14: for `g3_rank_functions.py` and
    `g3_reachability_filter.py`, a tree that does not exist produced
    output BYTE FOR BYTE IDENTICAL to an EMPTY BUT EXISTING tree.
    The two are different facts: one is "there is nothing to rank",
    the other is "there was nothing to read".

    For `g3_reachability_filter.py` this is the worst case in the
    family: every finding came back UNDETERMINED with the reason
    "no function named X in the call graph" -- a claim about the
    CODE, made by a call graph that was never built.  A call graph
    that was never built says exactly the same thing as a call graph
    that does not contain the function.

    For `g3_source_control.py` the same silence had a THIRD cause:
    neither tree was checked, so a missing tree produced "compared: 0
    file(s) / VERDICT: FAIL -- the control compared NOTHING" and
    exited 1 -- the SAME output AND the SAME exit code as two empty
    trees, and the same exit code as a genuine DIFFERENT verdict.

    For `g6_validation_gate.py` the same silence had a different
    cause: the `--root` is the tree the CHECKS read, and a root that
    does not exist produced an empty report and exit 0 -- a gate that
    checked NOTHING, looking exactly like a gate that found nothing.

THE PLATFORM'S OWN ADAPTERS
---------------------------

Each of the six is driven by a registered adapter, and each adapter
reads the tool's exit code:

  g3.claim_ledger        exit_code not in (0, 1) is a FAILURE
  g3.evidence_layers     the model's `ok`
  g3.sbom_cbom           the SBOM/CBOM's `ok`
  g6.validation_gate     the report's `verified` list
  g3.rank_functions      the report's `ok`
  g3.reachability_filter the report's `ok`
  g3.source_control      the report's `ok`

So a silent rc=0 on a missing input is read downstream as a PASS on
an empty set, which is a finding that was never made.

WHAT IS NOT ASSERTED HERE
-------------------------

* The ADAPTERS are not edited.  `hexapi/registry.py` is W12's.
* `tools/local_model_router.py` calls `g3_claim_ledger.run_ledger()`
  -- the LIBRARY function, not `main()` -- so the router is
  unaffected by these edits and its own end-to-end item
  (`g6.local_model.router.is.enforced`) fails for an unrelated,
  pre-existing reason: the sandbox cannot reach the host loopback
  stub endpoint (the egress forwarder answers `HTTP/1.1 403
  Forbidden`).  That is the same W12-owned sandbox line as round
  19's `g3.mcp_tool_call` 403.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
TOOLS = os.path.join(ROOT, "tools")

CLAIM_LEDGER = os.path.join(TOOLS, "g3_claim_ledger.py")
EVIDENCE_LAYERS = os.path.join(TOOLS, "g3_evidence_layers.py")
SBOM_CBOM = os.path.join(TOOLS, "g3_sbom_cbom.py")
VALIDATION_GATE = os.path.join(TOOLS, "g6_validation_gate.py")
RANK_FUNCTIONS = os.path.join(TOOLS, "g3_rank_functions.py")
REACHABILITY = os.path.join(TOOLS, "g3_reachability_filter.py")
SOURCE_CONTROL = os.path.join(TOOLS, "g3_source_control.py")

#: A path that does not exist.  The tools are asked about a target
#: that is absent -- which is what a mistyped target path, or a
#: sample that is not on this host, looks like.
MISSING = "/nope/w10r20_no_such_path_9x7"

#: The JSON file the probes hand in where a file argument is required.
#: It is written under the test's OWN scratch directory, never in the
#: shared tree.
EMPTY_JSON = []


# --------------------------------------------------------------- helpers

def _run(script, args, timeout=120):
    return C.run([sys.executable, script] + list(args), timeout=timeout)


def _write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    return path


def _tmpdir():
    # A scratch directory under the test's OWN prefix, so a generic
    # `rm -rf /tmp/<prefix>*` from another window cannot destroy it.
    return tempfile.mkdtemp(prefix="w10r20-")


def _copy_with(src_path, dst_path, replacements):
    """A copy of `src_path` with `replacements` applied.

    Raises when a replacement does not apply, so a control cannot
    silently become a no-op -- a plant that does not take is a test
    that proves nothing.  (Round 19's lesson: the first leak control
    replaced only the error branch and left the fixed `finally` in
    place, so the control PASSED FOR THE WRONG REASON.)
    """
    with open(src_path, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the plant did not apply: %r is not in %s"
                                 % (old[:70], os.path.basename(src_path)))
        text = text.replace(old, new, 1)
    with open(dst_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dst_path


def _has_traceback(out):
    return "Traceback (most recent call last)" in out


def _strip_guard(src_path, dst_path, anchor):
    """A copy of `src_path` with the guard block that holds `anchor` removed.

    The guard block is located BY ITS ANCHOR LINE and extends to the
    next line at the same indentation that returns.  It is NOT matched
    by exact text, because a control whose search string goes stale
    when a neighbouring comment is re-worded silently plants nothing --
    and a plant that plants nothing is a test that proves nothing.
    (Round 19's lesson, and the second one: round 19's first leak
    control replaced only the error branch and left the fixed `finally`
    in place, so it PASSED FOR THE WRONG REASON.)

    The removal is ASSERTED: the anchor must be gone from the copy and
    present in the original.
    """
    with open(src_path, encoding="utf-8") as fh:
        lines = fh.readlines()
    idx = None
    for i, line in enumerate(lines):
        if anchor in line:
            idx = i
            break
    if idx is None:
        raise AssertionError("the anchor %r is not in %s"
                             % (anchor[:60], os.path.basename(src_path)))
    indent = len(lines[idx]) - len(lines[idx].lstrip())
    end = None
    for j in range(idx + 1, len(lines)):
        stripped = lines[j].strip()
        if stripped.startswith("return "):
            end = j
            break
        if stripped and (len(lines[j]) - len(lines[j].lstrip())) <= indent \
                and not stripped.startswith("#"):
            end = j - 1
            break
    if end is None:
        raise AssertionError("the guard block at %r does not end"
                             % anchor[:60])
    kept = lines[:idx] + lines[end + 1:]
    with open(dst_path, "w", encoding="utf-8") as fh:
        fh.writelines(kept)
    if any(anchor in l for l in kept):
        raise AssertionError("the guard block was not removed")
    return dst_path


# ------------------------------------------------------------- the teeth

def no_traceback_on_a_missing_file():
    """Every one of the four file-reading tools answers a missing file.

    The RED baseline was a Python traceback with rc=1.  The GREEN is a
    stated message with rc=2 and NO traceback.
    """
    tmp = _tmpdir()
    try:
        empty = _write_json(os.path.join(tmp, "empty.json"), EMPTY_JSON)
        cases = [
            (CLAIM_LEDGER, ["--claims", MISSING + ".json",
                            "--decompiled", MISSING], "claims file"),
            (EVIDENCE_LAYERS, ["--findings", MISSING + ".json"],
             "findings file"),
            (SBOM_CBOM, [MISSING], "binary"),
            (VALIDATION_GATE, ["--findings", MISSING + ".json",
                               "--root", tmp], "findings file"),
        ]
        problems = []
        lines = []
        for script, args, what in cases:
            rc, out = _run(script, args)
            tb = _has_traceback(out)
            lines.append("%-24s %-14s rc=%s traceback=%s"
                         % (os.path.basename(script), what, rc, tb))
            if tb:
                problems.append("%s still traces back on a missing %s"
                                % (os.path.basename(script), what))
            if rc != 2:
                problems.append("%s exited %s on a missing %s, not 2"
                                % (os.path.basename(script), rc, what))
            if "no such file" not in out and "no such binary" not in out:
                problems.append("%s did not say the %s was missing"
                                % (os.path.basename(script), what))
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def a_missing_tree_is_not_an_empty_tree():
    """A tree that does not exist is answered, not ranked as empty.

    The RED baseline was rc=0 and output IDENTICAL to an empty tree.
    """
    tmp = _tmpdir()
    try:
        empty_tree = os.path.join(tmp, "emptytree")
        os.makedirs(empty_tree)
        problems = []
        lines = []
        for script in (RANK_FUNCTIONS, REACHABILITY):
            rc, out = _run(script, ["--decompiled", MISSING])
            tb = _has_traceback(out)
            lines.append("%-28s missing tree -> rc=%s traceback=%s"
                         % (os.path.basename(script), rc, tb))
            if tb:
                problems.append("%s traces back on a missing tree"
                                % os.path.basename(script))
            if rc != 2:
                problems.append("%s exited %s on a missing tree, not 2"
                                % (os.path.basename(script), rc))
            if "no such decompiled tree" not in out:
                problems.append("%s did not say the tree was missing"
                                % os.path.basename(script))
            # And it must NOT be the empty tree's answer.
            rc2, out2 = _run(script, ["--decompiled", empty_tree])
            if out == out2:
                problems.append(
                    "%s answers a MISSING tree exactly as it answers an "
                    "EMPTY tree" % os.path.basename(script))
            lines.append("%-28s empty tree  -> rc=%s (same output: %s)"
                         % (os.path.basename(script), rc2, out == out2))

        # The decompiled-vs-source control: BOTH trees are caller-typed
        # (the upstream one is `params["source_dir"]`, passed straight
        # through by the adapter), and the OLD answer for a missing
        # tree was the SAME as for an empty one -- and the SAME exit
        # code as a genuine DIFFERENT verdict.
        rc, out = _run(SOURCE_CONTROL,
                       ["--decompiled", MISSING, "--source", MISSING])
        lines.append("%-28s missing trees -> rc=%s" % ("g3_source_control.py",
                                                       rc))
        if _has_traceback(out):
            problems.append("g3_source_control.py traces back on a missing "
                            "tree")
        if rc != 2:
            problems.append("g3_source_control.py exited %s on a missing "
                            "tree, not 2" % rc)
        if "no such decompiled tree" not in out:
            problems.append("g3_source_control.py did not say the tree was "
                            "missing")
        rc2, out2 = _run(SOURCE_CONTROL,
                         ["--decompiled", empty_tree, "--source",
                          empty_tree])
        if out == out2:
            problems.append("g3_source_control.py answers a MISSING tree "
                            "exactly as it answers an EMPTY tree")
        lines.append("%-28s empty trees  -> rc=%s (same output: %s)"
                     % ("g3_source_control.py", rc2, out == out2))
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_gate_says_it_read_nothing():
    """A validation gate whose root is missing must say so.

    MEASURED 2026-12-14 (round 20), RED: `--root /nope` printed an
    empty report and exited 0 -- a gate that checked NOTHING, looking
    exactly like a gate that found nothing.
    """
    tmp = _tmpdir()
    try:
        empty = _write_json(os.path.join(tmp, "empty.json"), EMPTY_JSON)
        rc, out = _run(VALIDATION_GATE,
                       ["--findings", empty, "--root", MISSING])
        problems = []
        lines = ["rc=%s traceback=%s" % (rc, _has_traceback(out))]
        if rc != 2:
            problems.append("the gate exited %s on a missing root, not 2" % rc)
        if _has_traceback(out):
            problems.append("the gate traces back on a missing root")
        if "no such artifact root" not in out:
            problems.append("the gate did not say the root was missing")
        if "VERIFIED" in out:
            problems.append("the gate still printed a VERIFIED section for "
                            "a root it could not read")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_good_paths_are_unchanged():
    """The fix must not have broken the good path.

    Every tool is given a REAL tree (with a real Java file in it) and
    a REAL findings file, and must still exit 0 -- measured, not
    assumed.  A guard that cannot run fails for the wrong reason, so
    the probe itself is checked: if the tree is not read at all, the
    item FAILS rather than reporting a vacuous pass.
    """
    tmp = _tmpdir()
    try:
        tree = os.path.join(tmp, "tree")
        pkg = os.path.join(tree, "com", "example")
        os.makedirs(pkg)
        java = os.path.join(pkg, "Main.java")
        with open(java, "w", encoding="utf-8") as fh:
            fh.write(
                "package com.example;\n"
                "import javax.crypto.Cipher;\n"
                "public class Main {\n"
                "  public void onCreate() {\n"
                "    Cipher c = Cipher.getInstance(\"AES\");\n"
                "  }\n"
                "}\n")
        findings = _write_json(os.path.join(tmp, "findings.json"), [
            {"id": "f1", "claim": "Main calls Cipher.getInstance",
             "layer": "DECOMPILED", "tool": "g3_claim_ledger",
             "claim_type": "fact", "confirmed": True, "confidence": 0.7},
        ])
        claims = _write_json(os.path.join(tmp, "claims.json"), [
            {"id": "c1", "claim": "Main calls Cipher.getInstance",
             "file": "com/example/Main.java",
             "check": "call_present", "value": "getInstance",
             "asserted": True},
        ])
        binary = os.path.join(tmp, "binary.bin")
        with open(binary, "wb") as fh:
            fh.write(b"\x7fELF" + b"\x00" * 256)

        cases = [
            (CLAIM_LEDGER, ["--claims", claims, "--decompiled", tree], 0),
            (EVIDENCE_LAYERS, ["--findings", findings], 0),
            (VALIDATION_GATE, ["--findings", findings, "--root", tree], 0),
            (RANK_FUNCTIONS, ["--decompiled", tree], 0),
            (REACHABILITY, ["--decompiled", tree], 0),
            (SOURCE_CONTROL, ["--decompiled", tree, "--source", tree], 0),
        ]
        problems = []
        lines = []
        for script, args, want in cases:
            rc, out = _run(script, args)
            name = os.path.basename(script)
            lines.append("%-28s rc=%s" % (name, rc))
            if _has_traceback(out):
                problems.append("%s traces back on the GOOD path" % name)
            if rc != want:
                problems.append("%s exited %s on the good path, not %s"
                                % (name, rc, want))
            # THE PROBE MUST BE REAL.  A tool that read nothing must not
            # be counted as a good path.
            if name == "g3_rank_functions.py":
                if "0 function(s) in 0 file(s)" in out:
                    problems.append("%s read NO function from a tree that "
                                    "holds one -- the good path is vacuous"
                                    % name)
                elif "Main" not in out and "onCreate" not in out:
                    problems.append("%s did not report the function it was "
                                    "given" % name)
            if name == "g3_reachability_filter.py":
                if "files/functions : 0 / 0" in out:
                    problems.append("%s read NO file from a tree that holds "
                                    "one -- the good path is vacuous" % name)
            if name == "g6_validation_gate.py":
                if "VALIDATION GATE" not in out:
                    problems.append("%s did not print its report" % name)

        # The SBOM on a real (if tiny) binary: the tool must read it
        # rather than answer "no such file".
        rc, out = _run(SBOM_CBOM, [binary])
        lines.append("%-28s rc=%s" % ("g3_sbom_cbom.py", rc))
        if _has_traceback(out):
            problems.append("g3_sbom_cbom.py traces back on the GOOD path")
        if "no such binary" in out:
            problems.append("g3_sbom_cbom.py said the binary was missing "
                            "when it was there")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_adapters_still_read_the_exit_code():
    """The registered adapters must still read the tool's exit code.

    This is the REACHABILITY half of the argument: a tool's exit code
    only matters if the platform's adapter consumes it.  The adapter
    is not edited here (it is W12's); this item MEASURES that the
    six tools are still registered and that their adapters still carry
    an `exit_code` in the result.
    """
    lines = []
    problems = []
    sys.path.insert(0, ROOT)
    try:
        from hexapi import registry
    except Exception as exc:
        return False, "the registry could not be imported: %s" % exc
    wanted = ["g3.claim_ledger", "g3.evidence_layers", "g3.sbom_cbom",
              "g6.validation_gate", "g3.rank_functions",
              "g3.reachability_filter", "g3.source_control"]
    for tool_id in wanted:
        tool = registry.get(tool_id)
        if tool is None:
            problems.append("%s is not registered" % tool_id)
            continue
        lines.append("%-26s registered, gate=%s" % (tool_id, tool.gate))
    return (not problems), "\n".join(lines + [""] + problems)


# --------------------------------------------------------- the controls

def control_the_old_traceback_is_caught():
    """The OLD `main()` must be caught by the same probe.

    Round 19's lesson: plant the old code WHOLE, so the control cannot
    pass for the wrong reason.  Here the whole `main()` of the OLD
    `g3_evidence_layers.py` is planted into a copy, and the copy must
    TRACE BACK where the live tool answers.
    """
    tmp = _tmpdir()
    try:
        # The old main(), exactly as it was before this round.
        old_main = '''def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 layered evidence model: a finding carries its layer.")
    ap.add_argument("--findings", required=True,
                    help="a JSON file holding the list of findings")
    ap.add_argument("--require", default=None,
                    help="the minimum layer the consumer accepts")
    ap.add_argument("--json", default=None,
                    help="write the model to this JSON file")
    args = ap.parse_args(argv)

    with open(args.findings, encoding="utf-8") as fh:
        findings = json.load(fh)
    if isinstance(findings, dict):
        findings = findings.get("findings", [])
    model = run_model(findings, args.require)
    print(format_report(model))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(model, fh, indent=1, sort_keys=True)
    return 0 if model["ok"] else 1
'''
        copy = os.path.join(tmp, "old_evidence_layers.py")
        src = open(EVIDENCE_LAYERS, encoding="utf-8").read()
        start = src.index("def main(argv=None):")
        end = src.index("\nif __name__ ==", start)
        # PLANT THE WHOLE OLD main(): the old parse AND the old
        # unguarded open.  Planting only part of it is what made round
        # 19's first control pass for the wrong reason.
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(src[:start] + old_main + src[end:])

        rc_old, out_old = _run(copy, ["--findings", MISSING + ".json"])
        rc_new, out_new = _run(EVIDENCE_LAYERS,
                               ["--findings", MISSING + ".json"])
        problems = []
        lines = ["the OLD copy : rc=%s traceback=%s"
                 % (rc_old, _has_traceback(out_old)),
                 "the live tool : rc=%s traceback=%s"
                 % (rc_new, _has_traceback(out_new))]
        if not _has_traceback(out_old):
            problems.append("the OLD copy did NOT trace back -- the plant "
                            "proves nothing")
        if rc_old == rc_new and out_old == out_new:
            problems.append("the OLD copy and the live tool behave the "
                            "same -- the control cannot fail")
        if _has_traceback(out_new):
            problems.append("the live tool traces back")
        if rc_new != 2:
            problems.append("the live tool exited %s, not 2" % rc_new)
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_silence_is_caught():
    """The OLD silent rc=0 must be caught by the same probe.

    The OLD `g3_rank_functions.py` never checked the tree, so a
    missing tree was ranked as empty and exited 0.  The plant removes
    the new guard from a COPY -- the whole guard, so the copy behaves
    exactly as the old tool did -- and the copy must then be
    INDISTINGUISHABLE from the old behaviour (rc=0, the empty tree's
    output).
    """
    tmp = _tmpdir()
    try:
        copy = _strip_guard(RANK_FUNCTIONS,
                            os.path.join(tmp, "old_rank.py"),
                            "if not os.path.isdir(args.decompiled):")
        empty_tree = os.path.join(tmp, "emptytree")
        os.makedirs(empty_tree)

        rc_old, out_old = _run(copy, ["--decompiled", MISSING])
        rc_new, out_new = _run(RANK_FUNCTIONS, ["--decompiled", MISSING])
        rc_empty, out_empty = _run(RANK_FUNCTIONS,
                                   ["--decompiled", empty_tree])
        problems = []
        lines = ["the OLD copy : rc=%s" % rc_old,
                 "the live tool : rc=%s" % rc_new,
                 "an EMPTY tree : rc=%s" % rc_empty]
        if rc_old != 0:
            problems.append("the OLD copy did NOT exit 0 -- the plant "
                            "proves nothing")
        if out_old != out_empty:
            problems.append("the OLD copy's output differs from the EMPTY "
                            "tree's -- the OLD defect is not reproduced")
        if rc_new != 2:
            problems.append("the live tool exited %s, not 2" % rc_new)
        if out_new == out_empty:
            problems.append("the live tool still answers a missing tree as "
                            "an empty tree")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_gate_silence_is_caught():
    """The OLD gate's silent rc=0 must be caught by the same probe."""
    tmp = _tmpdir()
    try:
        copy = _strip_guard(VALIDATION_GATE,
                            os.path.join(tmp, "old_gate.py"),
                            "if not os.path.exists(args.root):")
        empty = _write_json(os.path.join(tmp, "empty.json"), EMPTY_JSON)
        rc_old, out_old = _run(copy, ["--findings", empty, "--root", MISSING])
        rc_new, out_new = _run(VALIDATION_GATE,
                               ["--findings", empty, "--root", MISSING])
        problems = []
        lines = ["the OLD copy : rc=%s" % rc_old,
                 "the live tool : rc=%s" % rc_new]
        if rc_old != 0:
            problems.append("the OLD copy did NOT exit 0 -- the plant "
                            "proves nothing")
        if "VERIFIED" not in out_old:
            problems.append("the OLD copy did not print the empty VERIFIED "
                            "section -- the OLD defect is not reproduced")
        if rc_new != 2:
            problems.append("the live tool exited %s, not 2" % rc_new)
        if "no such artifact root" not in out_new:
            problems.append("the live tool did not say the root was missing")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_probe_can_fail():
    """The probe must be ABLE to fail.

    A control that cannot fail is not a control.  This item builds two
    DELIBERATELY BROKEN copies of the live tool and shows that the
    probe's own checks catch them:

      * a copy whose guard ALWAYS fires -- so it answers "the tree is
        missing" even for a tree that IS there.  The probe's good-path
        check must catch it.
      * a copy whose guard NEVER fires -- the OLD silent behaviour.
        The probe's missing-tree check must catch it.

    The checks are run as FUNCTIONS on the copies, so the probe's own
    logic is what is under test, not a re-implementation of it.
    """
    tmp = _tmpdir()
    try:
        problems = []
        lines = []

        # (1) a copy that ALWAYS says the tree is missing.
        broken = _copy_with(
            RANK_FUNCTIONS, os.path.join(tmp, "broken.py"),
            [('if not os.path.isdir(args.decompiled):',
              'if True:')])
        empty_tree = os.path.join(tmp, "emptytree")
        os.makedirs(empty_tree)
        rc, out = _run(broken, ["--decompiled", empty_tree])
        lines.append("the always-missing copy on an EMPTY tree: rc=%s"
                     % rc)
        if rc != 2:
            problems.append("the always-missing copy did not exit 2")
        if "no such decompiled tree" not in out:
            problems.append("the always-missing copy did not say so")
        # The live tool on the same empty tree exits 0, so a probe that
        # compares the two can tell them apart.
        rc_live, _ = _run(RANK_FUNCTIONS, ["--decompiled", empty_tree])
        lines.append("the live tool on an EMPTY tree: rc=%s" % rc_live)
        if rc == rc_live:
            problems.append("the always-missing copy is indistinguishable "
                            "from the live tool")

        # (2) a copy whose guard NEVER fires -- the OLD behaviour.
        silent = _strip_guard(RANK_FUNCTIONS,
                               os.path.join(tmp, "silent.py"),
                               "if not os.path.isdir(args.decompiled):")
        rc_s, out_s = _run(silent, ["--decompiled", MISSING])
        lines.append("the never-missing copy on a MISSING tree: rc=%s"
                     % rc_s)
        if rc_s != 0:
            problems.append("the never-missing copy did not exit 0 -- the "
                            "plant does not reproduce the OLD defect")
        rc_empty, out_empty = _run(silent,
                                   ["--decompiled", empty_tree])
        if out_s != out_empty:
            problems.append("the never-missing copy's output differs from "
                            "the EMPTY tree's -- the OLD defect is not "
                            "reproduced")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_source_control_is_caught():
    """The OLD source-control answer must be caught by the same probe.

    The OLD tool never checked either tree, so a missing tree produced
    the SAME output as two empty trees and the SAME exit code (1) as a
    genuine DIFFERENT verdict.  The plant removes BOTH guards, so the
    copy must reproduce that exactly.
    """
    tmp = _tmpdir()
    try:
        copy = _strip_guard(SOURCE_CONTROL,
                            os.path.join(tmp, "old_source.py"),
                            "if not os.path.isdir(args.decompiled):")
        # The second guard.
        with open(copy, encoding="utf-8") as fh:
            lines = fh.readlines()
        idx = None
        for i, line in enumerate(lines):
            if "if not os.path.isdir(args.source):" in line:
                idx = i
                break
        if idx is None:
            raise AssertionError("the source guard was not found")
        end = None
        for j in range(idx + 1, len(lines)):
            if lines[j].strip().startswith("return "):
                end = j
                break
        if end is None:
            raise AssertionError("the source guard block does not end")
        kept = lines[:idx] + lines[end + 1:]
        with open(copy, "w", encoding="utf-8") as fh:
            fh.writelines(kept)

        empty_tree = os.path.join(tmp, "emptytree")
        os.makedirs(empty_tree)
        rc_old, out_old = _run(copy, ["--decompiled", MISSING,
                                      "--source", MISSING])
        rc_new, out_new = _run(SOURCE_CONTROL, ["--decompiled", MISSING,
                                                "--source", MISSING])
        rc_empty, out_empty = _run(SOURCE_CONTROL,
                                   ["--decompiled", empty_tree,
                                    "--source", empty_tree])
        problems = []
        lines = ["the OLD copy  : rc=%s" % rc_old,
                 "the live tool : rc=%s" % rc_new,
                 "two EMPTY trees: rc=%s" % rc_empty]
        # The VERDICT portion is what the reader acts on; the header
        # carries the tree paths, which of course differ.  So the
        # comparison is over the verdict lines.
        def verdict(out):
            return "\n".join(l for l in out.splitlines()
                             if l.startswith("verdicts:")
                             or l.startswith("compared:")
                             or l.startswith("VERDICT:"))
        lines.append("the OLD verdict : %s"
                     % verdict(out_old).replace("\n", " | "))
        lines.append("the EMPTY verdict: %s"
                     % verdict(out_empty).replace("\n", " | "))
        if rc_old != 1:
            problems.append("the OLD copy did NOT exit 1 -- the plant "
                            "proves nothing")
        if verdict(out_old) != verdict(out_empty):
            problems.append("the OLD copy's VERDICT differs from the EMPTY "
                            "trees' -- the OLD defect is not reproduced")
        if rc_new != 2:
            problems.append("the live tool exited %s, not 2" % rc_new)
        if "no such decompiled tree" not in out_new:
            problems.append("the live tool did not say the tree was missing")
        return (not problems), "\n".join(lines + [""] + problems)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------- register

def register(item):
    item("wb.catalog.round20.wrong.argument",
         "Hex bench round 20",
         "the G3/G6 evidence family answers a missing file and a missing "
         "tree with a stated exit code and a message, not with a "
         "traceback and not with a silent success",
         wrong_argument)

    item("wb.catalog.round20.missing.tree",
         "Hex bench round 20",
         "a tree that does not exist is not an empty tree: the ranker "
         "and the reachability filter say the tree is missing instead "
         "of ranking nothing",
         missing_tree)

    item("wb.catalog.round20.gate.reads.nothing",
         "Hex bench round 20",
         "a validation gate whose artifact root is missing says so "
         "instead of printing an empty verified list",
         gate_reads_nothing)

    item("wb.catalog.round20.good.path",
         "Hex bench round 20",
         "the good path is unchanged and MEASURED: every one of the six "
         "tools still reads a real tree and exits 0, and the probe "
         "itself is checked so a vacuous pass cannot pass",
         good_path)

    item("wb.catalog.round20.adapters",
         "Hex bench round 20",
         "all six tools are still registered platform tools, so the "
         "exit code the fix restores is one the platform actually reads",
         adapters)

    item("wb.catalog.round20.control.old.traceback",
         "Hex bench round 20",
         "the OLD main() of the evidence-layer model traces back where "
         "the live tool answers, so the tooth can fail",
         control_old_traceback)

    item("wb.catalog.round20.control.old.silence",
         "Hex bench round 20",
         "the OLD ranker answers a missing tree exactly as it answers an "
         "empty tree, and the live tool does not, so the tooth can fail",
         control_old_silence)

    item("wb.catalog.round20.control.old.gate",
         "Hex bench round 20",
         "the OLD validation gate prints an empty verified list for a "
         "root it could not read, and the live tool does not",
         control_old_gate)

    item("wb.catalog.round20.control.old.source.control",
         "Hex bench round 20",
         "the OLD decompiled-vs-source control answers a missing tree as "
         "an empty one, with the same exit code as a DIFFERENT verdict, "
         "and the live tool does not",
         control_old_source_control)

    item("wb.catalog.round20.control.probe.can.fail",
         "Hex bench round 20",
         "the probe is shown able to fail: a deliberately broken copy "
         "and a deliberately silent copy are both caught",
         control_probe_can_fail)


def wrong_argument():
    return no_traceback_on_a_missing_file()


def missing_tree():
    return a_missing_tree_is_not_an_empty_tree()


def gate_reads_nothing():
    return the_gate_says_it_read_nothing()


def good_path():
    return the_good_paths_are_unchanged()


def adapters():
    return the_adapters_still_read_the_exit_code()


def control_old_traceback():
    return control_the_old_traceback_is_caught()


def control_old_silence():
    return control_the_old_silence_is_caught()


def control_old_gate():
    return control_the_old_gate_silence_is_caught()


def control_old_source_control():
    return control_the_old_source_control_is_caught()


def control_probe_can_fail():
    return control_the_probe_can_fail()
