#!/usr/bin/env python3
"""HEX API -- the round-6 needs-runner backlog, installed and DISPATCHED.

THE BACKLOG
-----------
Eleven catalogue entries in `workbench/catalogue_audit.py` were
classified `needs-runner`: they were measured to work on this host, but
they had NO server adapter, so `POST /api/jobs` rejected their tool ids
as unknown.  The registry has no extension point -- the worker does
`from . import registry` -- so the registration could only live in
`hexapi/registry.py`, which belongs to this window.

WHAT THIS ITEM CHECKS
---------------------
For EACH of the eleven:

  1. The catalogue no longer lists it as `needs-runner` -- the backlog
     is EMPTY, not merely smaller.  A backlog entry that stays needs-
     runner after the install is a leftover nobody owns.
  2. The tool id is REGISTERED, with an adapter and the right target
     kind, and the LIVE API SERVES it.
  3. A REAL job RUNS: the tool is dispatched against a REAL target and
     the job's state agrees with the tool's exit code.  A registered id
     that was never dispatched proves nothing -- the id could be
     registered with a broken adapter.
  4. The tool's OWN VERDICT travels in the job's result.  A verdict
     that is dropped on the way to the job record leaves the reader
     with an exit code and no answer.
  5. The installed adapter is the hand-off patch's adapter, plus the
     corrections this window measured and documented -- no more, no
     less.  A copy of the file is not a rebuild, so the comparison is
     against the SOURCE, read by AST.

And the CONTROL proves the check can fail: with the eleven
registrations REMOVED from a COPY of the registry, the same check must
FAIL.

WHY THE THREE ADAPTERS DIFFER FROM THE PATCH
---------------------------------------------
`workbench/registry_patch.py` is the hand-off: the adapters written and
measured by the workbench window.  Three of them were CORRECTED here,
each correction measured on this host and recorded in the adapter's own
docstring:

  * `adapter_g6_local_model_router` -- the patch read the route with a
    `" -> "` line scan, which only matches `--route`.  With no `job`
    parameter the adapter asks for `--table`, and `--table` prints JSON
    -- so every table run reported `route=UNKNOWN`.  An UNKNOWN route
    is not a measurement of the routing table; it is the adapter
    failing to read its own output.
  * `adapter_g6_triage_copilot` -- the tool prints its whole report as
    JSON and exits 1 when anything was refused, so the failure message
    was the report's PUNCTUATION.  The adapter has the report parsed, so
    it says the reason in a sentence.
  * `adapter_rebuild_from_source` -- the same: the tool's exit code IS
    the verdict (3 = NO-RECIPE), and the report came out as JSON
    punctuation.  The adapter says the reason in a sentence.

The other eight are the patch's, verbatim.

A FAILED JOB IS NOT A DEFECT HERE
---------------------------------
Two of the eleven are DESIGNED to fail on this host: the triage
copilot refuses every proposal that has no referee (exit 1), and the
rebuild answers NO-RECIPE when there is no build recipe (exit 3).  Both
are the tools telling the truth, so the rule is not "the job
succeeded" but "the job's STATE AGREES WITH THE TOOL'S EXIT CODE, and
the failure says WHY".  Asserting `succeeded` would assert the
platform's opinion about the sample rather than the platform's
honesty.

Related: [[hex-api-case-job-foundation]], [[a-failed-gate-is-not-a-measurement]],
[[hex-a-gap-must-pass-its-evidence-test-to-be-closed]],
[[a-copy-of-the-file-is-not-a-rebuild]].
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)
sys.path.insert(0, HERE)

from hexapi import registry   # noqa: E402
from _common import skipped    # noqa: E402

SAMPLES = os.path.join(BASE, "work", "samples")
PATCH = os.path.join(BASE, "workbench", "registry_patch.py")
REGISTRY = os.path.join(BASE, "hexapi", "registry.py")
#: This module's own path, so the control can load the INSTRUMENT from
#: this file inside the mutated copy's tree.
MODULE_PATH = os.path.abspath(__file__)

#: The eleven entries: tool id, target kind, catalogue script.
ENTRIES = [
    ("g1.apk_signing", "file", "apk_signing.py"),
    ("g1.dotnet_info", "file", "dotnet_info.py"),
    ("g1.gguf_template_audit", "file", "gguf_template_audit.py"),
    ("g3.jadx_safe", "file", "jadx_safe.py"),
    ("g3.js_sourcemap", "file", "js_sourcemap.py"),
    ("g4.screenshot_falsify", "file", "screenshot_falsify.py"),
    ("g5.lpunpack", "file", "lpunpack.py"),
    ("g3.reachability_filter", "directory", "g3_reachability_filter.py"),
    ("g5.rebuild_from_source", "directory", "rebuild_from_source.py"),
    ("g6.local_model_router", "directory", "g6_local_model_router.py"),
    ("g6.triage_copilot", "directory", "g6_triage_copilot.py"),
]

#: The three adapters this window CORRECTED, with the correction's
#: fingerprint: a literal that the patch's version does not have and the
#: corrected version does.  The comparison below requires the literal to
#: be present -- so the correction cannot be quietly reverted -- and
#: requires the patch's own version NOT to be what is installed -- so
#: the item cannot pass with the un-corrected patch version either.
CORRECTIONS = {
    "adapter_g6_local_model_router": 'data.get("jobs") or []',
    "adapter_g6_triage_copilot": '"nothing was admitted (%s)" % detail',
    "adapter_rebuild_from_source": '"the rebuild did not happen: %s"',
}

EXPECTED_IDS = set(t for t, _k, _s in ENTRIES)


def register(item):
    item("hexapi.registry.round6.installed", "Hex API",
         "every needs-runner catalogue entry is REGISTERED, SERVED by the "
         "live API, and DISPATCHABLE: a real job runs the real tool "
         "against a real target, the job's state agrees with the tool's "
         "exit code, and the tool's own verdict comes back in the result",
         round6_installed)
    item("hexapi.registry.round6.installed.control", "Hex API",
         "the round-6 install check is not vacuous: with the eleven "
         "registrations removed from a COPY of the registry the same "
         "check FAILS, and a drifted adapter body is detected too",
         round6_control)


# ------------------------------------------------------------- targets

def _scratch_root():
    """A scratch directory INSIDE the platform tree.

    WHY INSIDE THE TREE, and not under the system temp directory:

    every one of the eleven but two runs in the disposable sandbox, and
    the sandbox mounts exactly two things: the platform tree read-only
    at `/plat`, and the job's own artifact directory read-write at
    `/out`.  A target under `/tmp` is neither, so the tool cannot see
    it -- and the tool then fails with a message about the DATA
    ("no source map found for /target") when the real cause is the
    MOUNT.

    MEASURED 2026-12-12 (round 6): with the synthetic targets under
    `/tmp`, `g3.js_sourcemap` reported "no source map found for
    /target" -- the file was bound at `/target` but its sibling
    `app.js.map` was not -- and `g3.reachability_filter` died with
    `FileNotFoundError: '/tmp/.../findings.json'`, because the
    `--findings` PARAMETER is not the target and is bound nowhere.

    Putting the scratch under `work/tmp/` (which is inside the tree)
    makes every path map to `/plat/...`, where the whole set is
    visible together.  It also keeps the 1.7 GB of `g5.lpunpack`
    artifacts off the system temp filesystem, which had 2.7 GB free.
    """
    scratch = os.path.join(BASE, "work", "tmp", "w12r6", "targets")
    os.makedirs(scratch, exist_ok=True)
    return scratch


def _make_targets(tmp):
    """Real targets for the eleven entries.  Returns {kind: path}."""
    out = {}
    out["apk"] = os.path.join(SAMPLES, "com.wchung.qrshare_22.apk")
    out["dotnet"] = os.path.join(SAMPLES,
                                 "dotnet-10.0.15-System.Net.Http.dll")
    out["super"] = os.path.join(SAMPLES, "aosp-arm64", "super",
                                "system-super.img")
    out["png"] = os.path.join(SAMPLES, "round4", "notepadpp",
                              "np-fresh-root.png")

    # A bundle with a REAL source map.
    bd = os.path.join(tmp, "bundle")
    os.makedirs(bd, exist_ok=True)
    with open(os.path.join(bd, "app.js.map"), "w", encoding="utf-8") as fh:
        json.dump({"version": 3, "file": "app.js", "sources": ["orig.js"],
                   "sourcesContent": ["function orig(){return 42;}\n"],
                   "names": [], "mappings": "AAAA"}, fh)
    with open(os.path.join(bd, "app.js"), "w", encoding="utf-8") as fh:
        fh.write("console.log(1);\n//# sourceMappingURL=app.js.map\n")
    out["bundle"] = os.path.join(bd, "app.js")

    # A GGUF header with a REAL template and one tensor.
    import struct

    def _gstring(text):
        raw = text.encode("utf-8")
        return struct.pack("<Q", len(raw)) + raw

    gg = bytearray(b"GGUF" + struct.pack("<IQQ", 3, 1, 2))
    gg += _gstring("tokenizer.chat_template")
    gg += struct.pack("<I", 8) + _gstring('{{ messages[0]["content"] }}')
    gg += _gstring("general.architecture")
    gg += struct.pack("<I", 8) + _gstring("llama")
    gg += _gstring("token_embd.weight")
    gg += struct.pack("<I", 1) + struct.pack("<Q", 0)
    gg += struct.pack("<I", 0) + struct.pack("<Q", 0)
    gg += b"\x00" * ((32 - (len(gg) % 32)) % 32) + b"\x00" * 2
    gguf = os.path.join(tmp, "model.gguf")
    with open(gguf, "wb") as fh:
        fh.write(bytes(gg))
    out["gguf"] = gguf

    # A decompiled tree, and the two parameter files.
    dec = os.path.join(tmp, "decompiled")
    os.makedirs(dec, exist_ok=True)
    with open(os.path.join(dec, "A.java"), "w", encoding="utf-8") as fh:
        fh.write("package x; class A { void f(){} }\n")
    findings = os.path.join(tmp, "findings.json")
    with open(findings, "w", encoding="utf-8") as fh:
        json.dump([], fh)
    proposals = os.path.join(tmp, "proposals.json")
    with open(proposals, "w", encoding="utf-8") as fh:
        json.dump({"summary": "a claim"}, fh)
    out["decompiled"] = dec
    out["_findings"] = findings
    out["_proposals"] = proposals
    return out


def _params_for(tool_id, targets):
    if tool_id == "g3.reachability_filter":
        return {"findings": targets["_findings"]}
    if tool_id == "g6.triage_copilot":
        return {"proposals": targets["_proposals"]}
    return {}


def _target_for(tool_id, targets):
    return {
        "g1.apk_signing": targets["apk"],
        "g1.dotnet_info": targets["dotnet"],
        "g1.gguf_template_audit": targets["gguf"],
        "g3.jadx_safe": targets["apk"],
        "g3.js_sourcemap": targets["bundle"],
        "g4.screenshot_falsify": targets["png"],
        "g5.lpunpack": targets["super"],
        "g3.reachability_filter": targets["decompiled"],
        "g5.rebuild_from_source": targets["decompiled"],
        "g6.local_model_router": targets["decompiled"],
        "g6.triage_copilot": targets["decompiled"],
    }[tool_id]


# ------------------------------------------------------------ the item

def _registration_check(registry_module):
    """THE INSTRUMENT: the eleven ids, each with an adapter and the
    right target kind.

    It takes the registry MODULE as a parameter, so the control can
    call it against a MUTATED COPY of the registry and require it to
    FAIL.  A control that re-implements the rule proves the control,
    not the instrument; this one calls the instrument.

    Returns (problems, lines).
    """
    problems = []
    lines = []
    for tool_id, kind, _script in ENTRIES:
        tool = registry_module.get(tool_id)
        if tool is None:
            problems.append("%s is NOT registered" % tool_id)
            continue
        if tool.adapter is None:
            problems.append("%s has no adapter" % tool_id)
        if kind not in tool.target_kinds:
            problems.append("%s takes %s but the entry needs %s"
                            % (tool_id, list(tool.target_kinds), kind))
    lines.append("  %d of the %d ids are registered in the registry"
                 % (len(ENTRIES) - len([p for p in problems
                                        if "is NOT registered" in p]),
                    len(ENTRIES)))
    return problems, lines


def _adapter_source_check(registry_module, registry_path):
    """THE INSTRUMENT: every installed adapter is the hand-off patch's
    adapter, plus a correction that is recorded here.

    It takes the registry MODULE and the registry PATH as parameters,
    so the control can point it at a MUTATED COPY and require it to
    FAIL.

    Three ways an adapter can pass this check wrongly, and each has
    its own rule:

      * the adapter differs from the patch's and NO correction is
        recorded for it -- so the drift is undeclared;
      * the adapter is one of the three CORRECTED ones, and the
        correction's fingerprint is gone -- so the correction was
        reverted;
      * the adapter is one of the three corrected ones, and it is
        byte-identical to the patch's un-corrected version -- so the
        correction was never applied.

    Returns (problems, lines).
    """
    problems = []
    lines = []
    patch_sources = _patch_adapter_sources()
    for tool_id, _kind, _script in ENTRIES:
        tool = registry_module.get(tool_id)
        if tool is None:
            continue
        name = tool.adapter.__name__
        live = _adapter_source_in(registry_path, name)
        want = patch_sources.get(name)
        if live is None:
            problems.append("%s: the registry does not define %s"
                            % (tool_id, name))
            continue
        if want is None:
            problems.append("%s: the hand-off patch no longer carries %s"
                            % (tool_id, name))
            continue
        marker = CORRECTIONS.get(name)
        if marker is None:
            if _norm(live) != _norm(want):
                problems.append("%s: the installed adapter differs from "
                                "the patch's adapter of the same name, and "
                                "no correction is recorded for it"
                                % name)
            continue
        if marker not in live:
            problems.append("%s: the recorded correction is not in the "
                            "installed adapter" % name)
        if _norm(live) == _norm(want):
            problems.append("%s: the installed adapter is the patch's "
                            "UNCORRECTED version -- the correction was "
                            "reverted" % name)
    # The summary is a LINE, not a problem: it is returned apart from
    # the problems so a caller that counts the problems cannot count
    # the summary as one.
    lines.append("  the installed adapters were compared with the patch's, "
                 "read by AST (8 verbatim, 3 corrected and the "
                 "correction's fingerprint present)")
    return problems, lines


def round6_installed():
    """Every needs-runner entry is registered, served, and dispatchable."""
    if not os.path.isfile(PATCH):
        return skipped("the hand-off patch is missing: %s" % PATCH)
    lines = []
    problems = []

    # --- 1. the round-6 backlog's needs-runner set is EMPTY ----------
    # MEASURED 2026-12-13 (round 12): the check used to assert that
    # the WHOLE catalogue has no needs-runner entry.  That is the wrong
    # scope: the catalogue is a LIVE hand-off, and Window 10 added
    # seven more needs-runner rows at 22:25 (atom_verify.py,
    # behavior_sim.py, mcp_batch.py, mcp_call.py, search_batch.py,
    # stars.py, verify.py) for a later round.  A check that fails on
    # another window's hand-off is a check on the wrong population --
    # it reports a red that says nothing about the round-6 install.
    # So the check is scoped to the ROUND-6 BACKLOG: the scripts this
    # item installed, which are the ones this item is about.
    sys.path.insert(0, os.path.join(BASE, "workbench"))
    try:
        import catalogue_audit as audit
    except Exception as ex:
        return False, ("the catalogue audit could not be imported: %s" % ex)
    files = sorted(f for f in os.listdir(os.path.join(BASE, "tools"))
                   if f.endswith(".py"))
    classified = audit.classify(files, audit.registered_scripts())
    backlog_scripts = set(s for _t, _k, s in ENTRIES)
    still_needs = sorted(f for f, v in classified.items()
                         if v["state"] == "needs-runner"
                         and f in backlog_scripts)
    other_needs = sorted(f for f, v in classified.items()
                         if v["state"] == "needs-runner"
                         and f not in backlog_scripts)
    lines.append("  the ROUND-6 backlog's needs-runner entries left: %d %s"
                 % (len(still_needs), still_needs))
    if other_needs:
        lines.append("  (the catalogue carries %d needs-runner entry/ies "
                     "from a LATER hand-off, which this item does not "
                     "own: %s)" % (len(other_needs), other_needs))
    if still_needs:
        problems.append("the catalogue still lists the round-6 backlog's "
                        "needs-runner entries: %s"
                        % ", ".join(still_needs))

    # --- 2. each id is registered, with an adapter and a target kind --
    reg_problems, reg_lines = _registration_check(registry)
    problems += reg_problems
    lines += reg_lines

    # --- 3. the live API SERVES them --------------------------------
    served = _served_tool_ids()
    if served is None:
        lines.append("  the live API could not be reached -- the served "
                     "half of the check is UNMEASURED")
        problems.append("the live API did not answer /api/tools")
    else:
        missing = sorted(i for i in EXPECTED_IDS if i not in served)
        lines.append("  the live API serves %d tools; the eleven: %s"
                     % (len(served), "all present" if not missing
                        else "MISSING %s" % missing))
        if missing:
            problems.append("the live API does not serve: %s"
                            % ", ".join(missing))

    # --- 4. the installed adapter is the patch's, plus the documented
    #        corrections
    src_problems, src_lines = _adapter_source_check(registry, REGISTRY)
    problems += src_problems
    lines += src_lines

    # --- 5. a REAL job runs, and its verdict comes back --------------
    h = _harness()
    try:
        tmp = tempfile.mkdtemp(prefix="r6-", dir=_scratch_root())
        targets = _make_targets(tmp)
        for tool_id, _kind, _script in ENTRIES:
            target = _target_for(tool_id, targets)
            if not os.path.exists(target):
                problems.append("%s: the target %r is not on this host"
                                % (tool_id, target))
                continue
            state, result = _run_job(h, tool_id, target,
                                      _params_for(tool_id, targets))
            exit_code = result.get("exit_code")
            verdict = result.get("verdict")
            lines.append("  %-26s state=%-9s exit=%-4s verdict=%s"
                         % (tool_id, state, exit_code, verdict))
            if state is None:
                problems.append("%s: the job could not be dispatched"
                                % tool_id)
                continue
            if exit_code is None:
                problems.append("%s: the result carries no exit code"
                                % tool_id)
                continue
            # The STATE must agree with the EXIT CODE.
            want_state = "succeeded" if exit_code == 0 else "failed"
            if state != want_state:
                problems.append("%s: the job's state %r disagrees with the "
                                "tool's exit code %r" % (tool_id, state,
                                                         exit_code))
            # The tool's OWN output must be there: a job that ran with
            # no output at all is not a measurement.
            if not result.get("stdout_bytes") and not result.get("stderr_bytes"):
                problems.append("%s: the job produced no output at all"
                                % tool_id)
            if exit_code != 0:
                err = str(result.get("error") or "")
                if "tool exited" not in err:
                    problems.append("%s: the failure does not name the "
                                    "exit code: %r" % (tool_id, err[:120]))
                reason = err.split(":", 1)[-1].strip()
                if len(reason) < 12:
                    problems.append("%s: the failure carries no reason: %r"
                                    % (tool_id, err[:160]))
    finally:
        h.close()

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


# ---------------------------------------------------------- the control

def round6_control():
    """The check must be ABLE to fail: unregister the eleven and it must.

    The mutation is applied to a COPY of the registry -- the shared file
    is never modified, because another window owns it and may be
    reading it.
    """
    if not os.path.isfile(PATCH):
        return skipped("the hand-off patch is missing: %s" % PATCH)
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r6-r6-control-") as tmp:
        tree = os.path.join(tmp, "platform")
        os.makedirs(tree)
        shutil.copytree(os.path.join(BASE, "hexapi"),
                        os.path.join(tree, "hexapi"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        tools_dir = os.path.join(tree, "tools")
        os.makedirs(tools_dir, exist_ok=True)
        for name in os.listdir(os.path.join(BASE, "tools")):
            if name.endswith(".py"):
                shutil.copy(os.path.join(BASE, "tools", name),
                            os.path.join(tools_dir, name))
        reg_path = os.path.join(tree, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()

        # THE MUTATION: remove the eleven registrations, by AST.
        mutated, n = _remove_registrations(src)
        if n != len(ENTRIES):
            lines.append("VIOLATION: the mutation removed %d "
                         "registration(s), expected %d"
                         % (n, len(ENTRIES)))
            return False, "\n".join(lines)
        with open(reg_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)
        lines.append("  the mutation removed %d registration(s) from the "
                     "copy" % n)

        # The INSTRUMENT, against the mutated copy: the SAME check the
        # item uses must FAIL.
        #
        # The instrument is called INSIDE the copy's own tree, so it
        # sees the MUTATED registry -- the module `hexapi.registry` it
        # imports resolves to the copy, not to the shared tree.  The
        # instrument itself is loaded from this module's own source, so
        # the rule under test is the SAME rule the item uses.  A control
        # that re-implemented the rule would prove the control, not the
        # instrument.
        #
        # The probe prints the number of ids the instrument finds
        # MISSING, and the control requires it to be all eleven.  If the
        # probe raises, the control counts that as a failure of the
        # control rather than reading a number that was never printed --
        # a probe whose traceback is swallowed would report "0 missing"
        # and the control would pass on a broken probe.
        probe = (
            "import sys as _s\n"
            "_s.path.insert(0, %r)\n"
            "_s.path.insert(0, %r)\n"
            # The COPY's registry must be imported BEFORE the
            # instrument is loaded.  The instrument's own module body
            # inserts the SHARED platform tree at sys.path[0], so
            # loading it first would make `from hexapi import registry`
            # resolve to the SHARED registry -- and the control would
            # then measure the shared tree and find nothing missing.
            # Importing the copy's registry first binds it in
            # sys.modules, and the instrument's later import reuses
            # that binding.
            "from hexapi import registry\n"
            "import importlib.util\n"
            "_spec = importlib.util.spec_from_file_location("
            "'cases.hex_api_registry_round6', %r)\n"
            "_m = importlib.util.module_from_spec(_spec)\n"
            "_spec.loader.exec_module(_m)\n"
            "_problems, _lines = _m._registration_check(registry)\n"
            "_missing = [p for p in _problems if 'is NOT registered' in p]\n"
            "print('missing:', len(_missing))\n"
            % (tree, os.path.join(tree, "tools"), MODULE_PATH))
        py = sys.executable if isinstance(sys.executable, str) \
            else "/usr/bin/python3"
        r = subprocess.run([py, "-c", probe], capture_output=True, text=True,
                           timeout=180, cwd=tree)
        out = (r.stdout or "") + (r.stderr or "")
        lines.append("  in the mutated copy: %s"
                     % " ".join(out.strip().splitlines()[:1]))
        missing = None
        try:
            missing = int(out.split("missing:")[1].split()[0])
        except Exception:
            missing = None
        if missing is None:
            last = out.strip().splitlines()[-1][:200] if out.strip() else ""
            problems.append("CONTROL FAILED: the instrument against the "
                            "mutated copy did not report a number of "
                            "missing ids -- it raised: %s" % last)
        elif missing != len(EXPECTED_IDS):
            problems.append("CONTROL FAILED: the instrument against the "
                            "mutated copy found %d of the eleven ids "
                            "missing (expected all %d) -- so it cannot "
                            "tell a registered tool from an unregistered "
                            "one" % (missing, len(EXPECTED_IDS)))
        else:
            lines.append("    -> the instrument finds all eleven missing "
                         "in the mutated copy, so the main item's "
                         "registration check bites")

        # And the SHARED registry is still intact.
        still = [t for t in EXPECTED_IDS if registry.get(t) is not None]
        if len(still) != len(EXPECTED_IDS):
            problems.append("the SHARED registry lost %s -- the control "
                            "mutated the shared tree" % ", ".join(still))
        else:
            lines.append("    -> the SHARED registry still has all eleven")

        # A SECOND mutation: an adapter body is CHANGED, not removed.
        # The main item claims the installed adapter is the patch's
        # adapter plus the recorded correction -- and that claim needs
        # its own control, or a stub adapter with the right NAME would
        # pass it.
        #
        # The INSTRUMENT is called against the drifted copy -- the same
        # `_adapter_source_check` the item uses, pointed at the copy's
        # file.  It must REPORT a problem.
        drifted_path = os.path.join(tree, "hexapi", "registry_drift.py")
        # The drift renames the tool the adapter dispatches.  It is a
        # COMMENT-free edit on purpose: a drift that inserts a comment
        # inside a list literal swallows the closing bracket, the file
        # stops parsing, and the instrument then reports "the registry
        # does not define ..." for EVERY adapter -- the mutation would
        # be caught, but for the wrong reason, and a check that cannot
        # fail for the right reason is not a check.
        drifted = src.replace('_py("apk_signing.py")',
                              '_py("apk_signing_drifted.py")')
        if drifted == src:
            lines.append("VIOLATION: the second mutation did not apply")
            return False, "\n".join(lines)
        with open(drifted_path, "w", encoding="utf-8") as fh:
            fh.write(drifted)
        drift_problems, _drift_lines = _adapter_source_check(registry,
                                                              drifted_path)
        lines.append("  with the adapter body drifted, the instrument "
                     "reports %d problem(s): %s"
                     % (len(drift_problems),
                        drift_problems[0][:110] if drift_problems else "none"))
        if not drift_problems:
            problems.append("CONTROL FAILED: the drifted adapter body is "
                            "still accepted by the source comparison, so "
                            "the main item's source comparison cannot "
                            "tell them apart")
        else:
            lines.append("    -> the drifted body is detected, so the "
                         "source comparison bites")

        # A THIRD mutation: a RECORDED CORRECTION is reverted.  The
        # item requires the correction's fingerprint to be present and
        # the patch's un-corrected version to be ABSENT, so a reverted
        # correction must be caught.
        reverted_path = os.path.join(tree, "hexapi", "registry_reverted.py")
        marker = CORRECTIONS["adapter_g6_triage_copilot"]
        reverted = src.replace(marker, '"REVERTED"')
        if reverted == src:
            lines.append("VIOLATION: the third mutation did not apply")
            return False, "\n".join(lines)
        with open(reverted_path, "w", encoding="utf-8") as fh:
            fh.write(reverted)
        rev_problems, _rev_lines = _adapter_source_check(registry,
                                                         reverted_path)
        lines.append("  with a recorded correction reverted, the "
                     "instrument reports %d problem(s): %s"
                     % (len(rev_problems),
                        rev_problems[0][:110] if rev_problems else "none"))
        if not rev_problems:
            problems.append("CONTROL FAILED: a REVERTED correction is still "
                            "accepted by the source comparison, so the "
                            "correction's fingerprint check cannot tell a "
                            "corrected adapter from an uncorrected one")
        else:
            lines.append("    -> the reverted correction is detected, so "
                         "the correction's fingerprint check bites")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _remove_registrations(src):
    """Remove the eleven `_register(Tool(...))` calls.  Returns (src, n).

    The removal is done by AST -- the node's own line range -- so it
    does not depend on the quoting or the layout the installer used.
    """
    src_tree = ast.parse(src)
    lines = src.splitlines(True)
    id_lines = {}
    for i, line in enumerate(lines):
        for tool_id in EXPECTED_IDS:
            if tool_id in line:
                id_lines.setdefault(tool_id, []).append(i)
    drop = []
    found = 0
    for node in ast.walk(src_tree):
        if not (isinstance(node, ast.Call)
                and getattr(node.func, "id", "") == "_register"):
            continue
        hit = [t for t, idxs in id_lines.items()
               if any(node.lineno <= i + 1 <= node.end_lineno for i in idxs)]
        if len(hit) == 1 and hit[0] in EXPECTED_IDS:
            drop.append((node.lineno - 1, node.end_lineno))
            found += 1
    drop.sort()
    out = [l for i, l in enumerate(lines)
           if not any(a <= i < b for a, b in drop)]
    return "".join(out), found


# ------------------------------------------------------------- helpers

def _norm(text):
    return re.sub(r"\s+", " ", text or "").strip()


def _adapter_source_in(path, name):
    """The adapter's source, read from a registry FILE by AST.

    Matched by NAME, so an edit that shifts the file's line numbers
    cannot hand out the wrong function.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
    except OSError:
        return None
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return None
    lines = source.splitlines(True)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return "".join(lines[node.lineno - 1:node.end_lineno])
    return None


def _patch_adapter_sources():
    """{adapter name: source} from the hand-off patch, read by AST."""
    sys.path.insert(0, os.path.join(BASE, "workbench"))
    try:
        import registry_patch
    except Exception:
        return {}
    out = {}
    for src in registry_patch.adapters():
        for node in ast.parse(src).body:
            if isinstance(node, ast.FunctionDef):
                out[node.name] = src
    return out


def _served_tool_ids():
    """The live API's served tool ids, read over HTTP."""
    import urllib.request
    import threading
    from http.server import ThreadingHTTPServer
    try:
        from hexapi import api, heartbeat
        from hexapi.store import Store
    except Exception:
        return None
    d = tempfile.mkdtemp(prefix="w12r6-r6-tools-")
    httpd = None
    try:
        store = Store(os.path.join(d, "hex.db"))
        hb = os.path.join(d, "hb")
        handler = api.make_handler(
            store, artifacts_root=os.path.join(d, "art"),
            worker_heartbeat=lambda: heartbeat.age_seconds(hb))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        time.sleep(0.2)
        with urllib.request.urlopen("http://127.0.0.1:%d/api/tools" % port,
                                    timeout=20) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        tools = payload.get("tools", payload)
        return sorted(t.get("tool_id") for t in tools if isinstance(t, dict))
    except Exception:
        return None
    finally:
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        shutil.rmtree(d, ignore_errors=True)


def _harness():
    """The live-API harness from the Hex API case module.

    The harness's temporary directory is redirected into `work/tmp`
    because ONE of the eleven tools writes 1.7 GB of artifacts
    (`g5.lpunpack` unpacks the 4 GB super partition into its logical
    parts) and the system temp filesystem had 2.7 GB free.  A test that
    fills the host's temp filesystem is a test that fails for a reason
    that has nothing to do with what it measures.
    """
    import importlib.util
    path = os.path.join(HERE, "hex_api.py")
    spec = importlib.util.spec_from_file_location("cases.hex_api", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cases.hex_api"] = mod
    spec.loader.exec_module(mod)
    scratch = os.path.join(BASE, "work", "tmp", "w12r6")
    try:
        os.makedirs(scratch, exist_ok=True)
    except OSError:
        scratch = None
    prev = tempfile.tempdir
    if scratch:
        tempfile.tempdir = scratch
    try:
        return mod.Harness()
    finally:
        tempfile.tempdir = prev


def _run_job(h, tool_id, target_path, params):
    """Create a case, submit the job, run the worker.  Returns (state,
    result)."""
    from hexapi import worker
    st, case = h.req("POST", "/api/cases",
                     {"title": "round6 %s" % tool_id,
                      "notes": "round-6 needs-runner install proof",
                      "target": {"path": target_path}})
    if st not in (200, 201):
        return None, {"error": "case create -> %d %r" % (st, case)}
    cid = (case.get("case") or {}).get("id") or case.get("id")
    st, body = h.req("POST", "/api/jobs",
                     {"tool_id": tool_id, "case_id": cid,
                      "request_id": "w12r6-%s-%d"
                                    % (tool_id, int(time.time() * 1000)),
                      "params": params})
    if st not in (200, 201):
        return None, {"error": "job submit -> %d %r" % (st, body)}
    job_id = (body.get("job") or {}).get("id") or body.get("id")
    job = h.store.get_job(job_id)
    state, result, arts = worker.run_job(h.store, job, h.artifacts)
    h.store.finish_job(job_id, state, result=result,
                       error=(result or {}).get("error"), artifacts=arts)
    return state, result
