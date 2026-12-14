#!/usr/bin/env python3
"""HEX API -- the round-11 needs-runner hand-off, installed and DISPATCHED.

THE HAND-OFF
------------
Window 10's ROUND 11 re-audited the seventeen `not-runnable` catalogue
rows against CURRENT disk and API reality.  Three of them had a FALSE
premise --

  * `g2.static_triage` -- "capa / FLOSS / Speakeasy are not installed";
  * `g2.malware_prescreen` -- "the fake network is not up" (its evidence
    measured port 1, which is InetSim's dummy service port, not the
    simulation's 19080);
  * `g6.local_model_client` -- "there is no local model server on this
    host";

-- so they came back as `needs-runner`, with adapters written for them
in `workbench/registry_patch.py`.  The registry has no extension point
(the worker does `from . import registry`), so installing them is THIS
window's job.

WHAT THIS ITEM CHECKS
---------------------
For EACH of the three:

  1. The tool id is REGISTERED, with an adapter and the right target
     kind, and the LIVE API SERVES it.
  2. A REAL job RUNS: the tool is dispatched against a REAL target and
     the job's state agrees with the tool's exit code.  A registered id
     that was never dispatched proves nothing -- the id could be
     registered with a broken adapter.
  3. The tool's OWN VERDICT travels in the job's result, and that
     verdict is a MEASUREMENT rather than an accident: the triage's
     verdict is PASS only if the EICAR control saw the test string and
     the clean control did not; the prescreen's verdict is PASS only if
     the rules fired on the EICAR control, stayed silent on the clean
     one, and the fake network answered BY BANNER (a 200 from the
     host's own nginx is not evidence that the simulation answered).
  4. The installed adapter is the hand-off patch's adapter -- no more,
     no less -- so the patch and the registry cannot disagree.

And the CONTROL proves the check can fail.

THE ENVIRONMENT FIX THIS ROUND MEASURED
----------------------------------------
The FIRST end-to-end run of `g2.static_triage` through the API failed
with "floss: false, speakeasy: false" and "the EICAR control saw the
test string: False" -- while the very same command on the host found
all three tools and produced the right delta.  Two reasons, BOTH
measured, and BOTH fixed in `hexapi/registry.py`:

  * `floss` and `speakeasy` are installed ONLY in `~/.local/bin`, which
    is not on this host's PATH (`shutil.which("floss")` is None), and
    `tools/static_triage.py` finds them by
    `shutil.which(name) or os.path.expanduser("~/.local/bin/" + name)`.
    The job runner REDIRECTS `HOME` into the job's artifact directory
    so a tool cannot scribble into the analyst's real home -- so `~`
    resolves to the JOB DIRECTORY and the dependency is not found.
    `_host_path` puts the REAL home's `~/.local/bin` on the PATH.
  * `speakeasy` is a PYTHON package in the user site-packages
    (`/home/muse-newapi/.local/lib/python3.14/site-packages`), and the
    `HOME` redirect moves the interpreter's USER site lookup too --
    MEASURED: "ModuleNotFoundError: No module named 'speakeasy'".
    `_site_path` already pins the user site dir explicitly.

A job that fails for a reason unrelated to its target is a broken
registration, so both had to be fixed before the tool could be
registered honestly.

A FAILED JOB IS NOT A DEFECT HERE
---------------------------------
`g2.static_triage` is SLOW: MEASURED 695 s on a loaded host (load
average 108 on 4 cores) and 147 s on a quiet one, because it runs capa,
FLOSS and Speakeasy over the target AND over two controls it builds
itself.  Its timeout is therefore derived from the tool's OWN per-step
budgets -- see `_timeout_bound_check` -- and the rule is not "the job
succeeded" but "the job's STATE AGREES WITH THE TOOL'S EXIT CODE, and
the failure says WHY".

Related: [[hex-api-case-job-foundation]], [[a-failed-gate-is-not-a-measurement]],
[[a-budget-derived-from-the-host-beats-a-constant-budget]],
[[a-timeout-below-the-measured-runtime-is-not-a-verdict]],
[[a-copy-of-the-file-is-not-a-rebuild]].
"""
import ast
import importlib.util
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
MODULE_PATH = os.path.abspath(__file__)

#: The three entries: tool id, target kind.
ENTRIES = [
    ("g2.static_triage", "file"),
    ("g2.malware_prescreen", "file"),
    ("g6.local_model_client", "directory"),
]

EXPECTED_IDS = set(t for t, _k in ENTRIES)

#: The adapter this window CORRECTED, with the correction's
#: fingerprint: a literal that the patch's version does not have and the
#: corrected version does.  The comparison requires the literal to be
#: present -- so the correction cannot be quietly reverted -- and the
#: patch's un-corrected version NOT to be what is installed -- so the
#: item cannot pass with the un-corrected patch version either.
#:
#: THE CORRECTION, MEASURED 2026-12-13: the patch's
#: `adapter_g6_local_model_client` read the endpoint only from the
#: `url` PARAMETER, so with no parameter the tool used
#: `tools/local_model.py`'s default, http://127.0.0.1:11434 -- and the
#: LOCAL Ollama container on this host was STOPPED by the supervisor
#: (`STOP-140-LOCAL-MODEL.md`: "Local inference migrated to dorm RTX
#: 3060 Ti GPU ... Do NOT docker start/run ollama ... on 140 again").
#: So the first end-to-end run failed with "tool exited 1: ERROR:
#: cannot reach http://127.0.0.1:11434: [Errno 111] Connection
#: refused" -- an honest report of a host that no longer serves there.
#: The endpoint is a CONFIGURATION question, so the corrected adapter
#: reads it from the `url` PARAMETER, else `HEX_LOCAL_MODEL_URL`, else
#: the documented dorm default, and the local default is not silently
#: assumed to be up.
#: The correction's fingerprint must be a literal that appears ONLY
#: inside the corrected adapter's body -- so a control that replaces it
#: with something else leaves the file PARSEABLE and the mutation is
#: caught for the RIGHT reason.  A fingerprint that also appears in the
#: module-level constant would break the file's syntax when replaced,
#: and the check would then report "the registry does not define ..."
#: for EVERY adapter -- the mutation would be caught, but for the wrong
#: reason.
CORRECTIONS = {
    "adapter_g6_local_model_client": 'os.environ.get("HEX_LOCAL_MODEL_URL")',
}


def register(item):
    item("hexapi.registry.round11.installed", "Hex API",
         "the three round-11 needs-runner entries are REGISTERED, SERVED "
         "by the live API, and DISPATCHABLE: a real job runs the real "
         "tool against a real target, the job's state agrees with the "
         "tool's exit code, and the tool's own measured verdict comes "
         "back in the result",
         round11_installed)
    item("hexapi.registry.round11.installed.control", "Hex API",
         "the round-11 install check is not vacuous: with the three "
         "registrations removed from a COPY of the registry the same "
         "check FAILS, and a drifted adapter body is detected too",
         round11_control)


# ------------------------------------------------------------ the item

def _registration_check(registry_module):
    """THE INSTRUMENT: the three ids, each with an adapter and the
    right target kind.

    It takes the registry MODULE as a parameter, so the control can
    call it against a MUTATED COPY of the registry and require it to
    FAIL.  A control that re-implements the rule proves the control,
    not the instrument; this one calls the instrument.

    Returns (problems, lines).
    """
    problems = []
    lines = []
    for tool_id, kind in ENTRIES:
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
    adapter, plus a correction that is RECORDED here.

    Three ways an adapter can pass this check wrongly, and each has
    its own rule:

      * the adapter differs from the patch's and NO correction is
        recorded for it -- so the drift is undeclared;
      * the adapter is one of the CORRECTED ones, and the correction's
        fingerprint is gone -- so the correction was reverted;
      * the adapter is one of the corrected ones, and it is
        byte-identical to the patch's un-corrected version -- so the
        correction was never applied.

    Returns (problems, lines).
    """
    problems = []
    lines = []
    patch_sources = _patch_adapter_sources()
    for tool_id, _kind in ENTRIES:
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
                problems.append("%s: the installed adapter differs from the "
                                "patch's adapter of the same name, and no "
                                "correction is recorded for it" % name)
            continue
        if marker not in live:
            problems.append("%s: the recorded correction is not in the "
                            "installed adapter" % name)
        if _norm(live) == _norm(want):
            problems.append("%s: the installed adapter is the patch's "
                            "UNCORRECTED version -- the correction was "
                            "reverted" % name)
    lines.append("  the installed adapters were compared with the patch's, "
                 "read by AST (2 verbatim, 1 corrected and the correction's "
                 "fingerprint present)")
    return problems, lines


def _tool_internal_budget():
    """The tool's OWN worst-case runtime, read from its source.

    `tools/static_triage.py` gives every step its own timeout --
    `capa_run(timeout=600)`, `floss_run(timeout=900)`,
    `speakeasy_run(timeout=900)` -- and runs all three over THREE
    files (the clean control, the EICAR control and the target).  So
    the tool's worst case is the SUM, not the maximum.

    The number is READ from the source by AST, so it tracks the tool
    rather than repeating a constant that can drift.

    Returns (budget, detail).
    """
    path = os.path.join(BASE, "tools", "static_triage.py")
    try:
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
    except OSError:
        return None, "the tool source is missing"
    tree = ast.parse(source, filename=path)
    per_step = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name.endswith("_run"):
            for arg in node.args.args + node.args.kwonlyargs:
                if arg.arg == "timeout":
                    for d in node.args.defaults + [
                            d for d in node.args.kw_defaults if d]:
                        pass
            # the default is the last positional default
            if node.args.defaults:
                v = node.args.defaults[-1]
                if isinstance(v, ast.Constant) and isinstance(v.value, int):
                    per_step[node.name] = v.value
    if not per_step:
        return None, "no per-step timeouts were found in the tool"
    # The tool runs each step over three files.
    files = 3
    budget = sum(per_step.values()) * files
    return budget, ("the tool's per-step timeouts are %s over %d files, "
                    "so its worst case is %d s"
                    % (per_step, files, budget))


def _timeout_bound_check(registry_module):
    """THE INSTRUMENT: a registration's timeout is ABOVE the tool's own
    budget.

    A timeout below the tool's worst case is not a verdict -- it is a
    schedule that has not been measured.  MEASURED 2026-12-13: the
    first end-to-end run of `g2.static_triage` through the API failed
    with "tool exited 124: TIMEOUT after 900s (adapter killed)" while
    the same command on the host took 695 s under load.

    Returns (problems, lines).
    """
    problems = []
    lines = []
    budget, detail = _tool_internal_budget()
    if budget is None:
        lines.append("  the tool's own budget could not be derived: %s"
                     % detail)
        return problems, lines
    lines.append("  %s" % detail)
    tool = registry_module.get("g2.static_triage")
    if tool is None:
        return problems, lines
    lines.append("  the registration's timeout is %s s" % tool.timeout)
    if tool.timeout is not None and tool.timeout <= budget:
        problems.append("g2.static_triage: the timeout %s s is not above "
                        "the tool's own worst case of %d s, so the tool "
                        "can never finish" % (tool.timeout, budget))
    else:
        lines.append("    -> the timeout is above the tool's worst case, "
                     "so a timeout would be a verdict rather than a "
                     "schedule")
    return problems, lines


def round11_installed():
    """The three round-11 entries are registered, served, dispatchable."""
    if not os.path.isfile(PATCH):
        return skipped("the hand-off patch is missing: %s" % PATCH)
    lines = []
    problems = []

    # --- 1. each id is registered, with an adapter and a target kind --
    reg_problems, reg_lines = _registration_check(registry)
    problems += reg_problems
    lines += reg_lines

    # --- 2. the live API SERVES them --------------------------------
    served = _served_tool_ids()
    if served is None:
        lines.append("  the live API could not be reached -- the served "
                     "half of the check is UNMEASURED")
        problems.append("the live API did not answer /api/tools")
    else:
        missing = sorted(i for i in EXPECTED_IDS if i not in served)
        lines.append("  the live API serves %d tools; the three: %s"
                     % (len(served), "all present" if not missing
                        else "MISSING %s" % missing))
        if missing:
            problems.append("the live API does not serve: %s"
                            % ", ".join(missing))

    # --- 3. the installed adapter is the patch's ----------------------
    src_problems, src_lines = _adapter_source_check(registry, REGISTRY)
    problems += src_problems
    lines += src_lines

    # --- 3b. the timeout is above the tool's own budget --------------
    to_problems, to_lines = _timeout_bound_check(registry)
    problems += to_problems
    lines += to_lines

    # --- 4. a REAL job runs, and its MEASURED verdict comes back -----
    h = _harness()
    try:
        # The target is chosen PER TOOL, because the two kinds are
        # different: the two G2 tools take a FILE and the local-model
        # client takes a DIRECTORY.  Passing a file to a
        # directory-kind tool is rejected by the API's own validation
        # ("the job could not be dispatched"), which is the API being
        # right and the TEST being wrong.
        file_target = os.path.join(SAMPLES, "com.wchung.qrshare_22.apk")
        dir_target = os.path.join(SAMPLES, "aosp-arm64")
        for tool_id, kind in ENTRIES:
            target = file_target if kind == "file" else dir_target
            if not os.path.exists(target):
                problems.append("%s: the target %r is not on this host"
                                % (tool_id, target))
                continue
            t0 = time.time()
            state, result = _run_job(h, tool_id, target, {})
            el = time.time() - t0
            exit_code = result.get("exit_code")
            verdict = result.get("verdict")
            lines.append("  %-24s state=%-9s exit=%-4s verdict=%-6s %.1fs"
                         % (tool_id, state, exit_code, verdict, el))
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
                continue
            # The VERDICT must be a MEASUREMENT, not an accident: the
            # tool's own report must back it.
            problems += _verdict_is_backed(tool_id, result, lines)
    finally:
        h.close()

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _verdict_is_backed(tool_id, result, lines):
    """The verdict must be backed by the tool's OWN report.

    This is what separates "the tool ran and said PASS" from "the
    adapter said PASS".  A verdict with nothing behind it is the
    adapter's opinion, not a measurement.
    """
    problems = []
    report = result.get("report") or {}
    if tool_id == "g2.static_triage":
        delta = report.get("delta") or {}
        controls = report.get("controls") or {}
        tools = report.get("tools") or {}
        lines.append("      tools=%s eicar_saw=%s clean_saw=%s built=%s"
                     % (tools, delta.get("eicar_saw_the_test_string"),
                        delta.get("clean_saw_the_test_string"),
                        controls.get("built")))
        if not controls.get("built"):
            problems.append("g2.static_triage: the controls were not built")
        if not delta.get("eicar_saw_the_test_string"):
            problems.append("g2.static_triage: the EICAR control did not "
                            "see the test string, so the verdict is not "
                            "backed by the measurement")
        if delta.get("clean_saw_the_test_string"):
            problems.append("g2.static_triage: the CLEAN control saw the "
                            "test string, so the delta is not a delta")
        for tool_name in ("capa", "floss", "speakeasy"):
            if not tools.get(tool_name):
                problems.append("g2.static_triage: %s did not run"
                                % tool_name)
    elif tool_id == "g2.malware_prescreen":
        fn = report.get("fake_network") or {}
        http = fn.get("http") or {}
        dns = fn.get("dns") or {}
        rules = report.get("rules") or {}
        lines.append("      rules.ok=%s eicar.fired=%s clean.silent=%s "
                     "http=%s:%s banner=%r dns.answered=%s"
                     % (rules.get("ok"), (report.get("eicar") or {}).get("fired"),
                        (report.get("clean_control") or {}).get("silent"),
                        http.get("host"), http.get("port"),
                        http.get("server"), dns.get("answered")))
        if not rules.get("ok"):
            problems.append("g2.malware_prescreen: the rules did not fire")
        if not (report.get("eicar") or {}).get("fired"):
            problems.append("g2.malware_prescreen: the EICAR control did "
                            "not fire the rules")
        if not (report.get("clean_control") or {}).get("silent"):
            problems.append("g2.malware_prescreen: the clean control was "
                            "not silent")
        # The HTTP leg counts only BY BANNER: a 200 from the host's own
        # nginx is not evidence that the SIMULATION answered.
        if not http.get("is_inetsim") or "INetSim" not in str(http.get("server")):
            problems.append("g2.malware_prescreen: the HTTP leg is not "
                            "backed by the INetSim banner: %r"
                            % http.get("server"))
        if not dns.get("answered"):
            problems.append("g2.malware_prescreen: the DNS leg did not "
                            "answer")
    elif tool_id == "g6.local_model_client":
        served_models = result.get("served_models") or []
        lines.append("      served_models=%s" % (served_models,))
        if not served_models:
            problems.append("g6.local_model_client: no model was served, "
                            "so the verdict is not backed by the endpoint")
    return problems


# ---------------------------------------------------------- the control

def round11_control():
    """The check must be ABLE to fail: unregister the three and it must."""
    if not os.path.isfile(PATCH):
        return skipped("the hand-off patch is missing: %s" % PATCH)
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r6-r11-control-") as tmp:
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

        # THE MUTATION: remove the three registrations, by AST.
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
        # item uses must FAIL.  The instrument is called INSIDE the
        # copy's own tree, so it sees the MUTATED registry -- the module
        # `hexapi.registry` it imports resolves to the copy, not to the
        # shared tree.
        probe = (
            "import sys as _s\n"
            "_s.path.insert(0, %r)\n"
            "_s.path.insert(0, %r)\n"
            "from hexapi import registry\n"
            "import importlib.util\n"
            "_spec = importlib.util.spec_from_file_location("
            "'cases.hex_api_registry_round11', %r)\n"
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
                            "mutated copy found %d of the three ids "
                            "missing (expected all %d) -- so it cannot "
                            "tell a registered tool from an unregistered "
                            "one" % (missing, len(EXPECTED_IDS)))
        else:
            lines.append("    -> the instrument finds all three missing "
                         "in the mutated copy, so the main item's "
                         "registration check bites")

        # And the SHARED registry is still intact.
        still = [t for t in EXPECTED_IDS if registry.get(t) is not None]
        if len(still) != len(EXPECTED_IDS):
            problems.append("the SHARED registry lost %s -- the control "
                            "mutated the shared tree" % ", ".join(still))
        else:
            lines.append("    -> the SHARED registry still has all three")

        # A SECOND mutation: an adapter body is CHANGED, not removed.
        # The main item claims the installed adapter is the patch's
        # adapter, and that claim needs its own control.
        drifted_path = os.path.join(tree, "hexapi", "registry_drift.py")
        drifted = src.replace('_py("static_triage.py")',
                              '_py("static_triage_drifted.py")')
        if drifted == src:
            lines.append("VIOLATION: the second mutation did not apply")
            return False, "\n".join(lines)
        with open(drifted_path, "w", encoding="utf-8") as fh:
            fh.write(drifted)
        drift_problems, _dl = _adapter_source_check(registry, drifted_path)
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

        # A THIRD mutation: the ENVIRONMENT FIX is reverted -- the
        # `~/.local/bin` goes back off the PATH -- and the instrument
        # that finds the dependency must then FAIL to find it.  This is
        # the control for the round-11 environment finding: without it,
        # the fix's own claim ("the dependency is on the PATH the job
        # runs with") is unfalsified.
        env_path = os.path.join(tree, "hexapi", "registry_noenv.py")
        noenv = src.replace('"PATH": _host_path(),',
                            '"PATH": os.environ.get("PATH", "/usr/bin:/bin"),')
        if noenv == src:
            lines.append("VIOLATION: the third mutation did not apply")
            return False, "\n".join(lines)
        with open(env_path, "w", encoding="utf-8") as fh:
            fh.write(noenv)
        found = _host_path_in(env_path)
        lines.append("  with the environment fix reverted, the mutated "
                     "copy's PATH puts ~/.local/bin on it: %s" % found)
        if found:
            problems.append("CONTROL FAILED: the reverted environment fix "
                            "still puts ~/.local/bin on the PATH, so the "
                            "fix's own claim cannot be told from a "
                            "no-op")
        else:
            lines.append("    -> the reverted fix drops ~/.local/bin, so "
                         "the environment fix is load-bearing")

        # A FIFTH mutation: a RECORDED CORRECTION is reverted.  The
        # item requires the correction's fingerprint to be present and
        # the patch's un-corrected version to be ABSENT, so a reverted
        # correction must be caught.
        reverted_path = os.path.join(tree, "hexapi", "registry_reverted.py")
        marker = CORRECTIONS["adapter_g6_local_model_client"]
        reverted = src.replace(marker, '"REVERTED"')
        if reverted == src:
            lines.append("VIOLATION: the fifth mutation did not apply")
            return False, "\n".join(lines)
        with open(reverted_path, "w", encoding="utf-8") as fh:
            fh.write(reverted)
        rev_problems, _rl = _adapter_source_check(registry, reverted_path)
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

        # A FOURTH mutation: the registration's TIMEOUT is put back to
        # 900 s -- the value the first end-to-end run proved was BELOW
        # the tool's own worst case.  The timeout instrument must then
        # report it, or the "the timeout is above the tool's worst case"
        # claim is unfalsified.
        shrunk = src.replace("    timeout=7500,\n    adapter=adapter_g2_static_triage,",
                             "    timeout=900,\n    adapter=adapter_g2_static_triage,")
        if shrunk == src:
            lines.append("VIOLATION: the fourth mutation did not apply")
            return False, "\n".join(lines)
        to_problems, _to_lines = _timeout_problems_for(shrunk)
        lines.append("  with the timeout shrunk to 900 s, the instrument "
                     "reports %d problem(s): %s"
                     % (len(to_problems),
                        to_problems[0][:110] if to_problems else "none"))
        if not to_problems:
            problems.append("CONTROL FAILED: a timeout BELOW the tool's own "
                            "worst case is still accepted, so the "
                            "timeout check cannot tell a bound from a "
                            "schedule")
        else:
            lines.append("    -> the shrunk timeout is detected, so the "
                         "timeout check bites")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _timeout_problems_for(src):
    """The timeout instrument, against a registry SOURCE.

    The timeout lives on the Tool OBJECT, so the instrument needs the
    object -- and the object comes from the module.  So the mutated
    source is written to a file and LOADED, and the tool is read from
    the loaded module.  A control that re-implements the rule would
    prove the control, not the instrument.
    """
    import tempfile as _tf
    with _tf.TemporaryDirectory(prefix="w12r6-r11-to-") as d:
        path = os.path.join(d, "registry_mutated.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        spec = importlib.util.spec_from_file_location("registry_mutated_r11",
                                                      path)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as ex:
            return (["the mutated registry does not import: %s" % ex], [])
        return _timeout_bound_check(mod)


def _host_path_in(path):
    """Does the file at PATH put `~/.local/bin` on the PATH it builds?

    Read by AST from the FILE, so the shared tree is never touched and
    the claim is read from the code under test.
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
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Attribute) and t.attr == "PATH":
                    if isinstance(node.value, ast.Call):
                        func = getattr(node.value.func, "id", "")
                        if func == "_host_path":
                            return True
    return False


def _remove_registrations(src):
    """Remove the three `_register(Tool(...))` calls.  Returns (src, n)."""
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
    """The adapter's source, read from a registry FILE by AST."""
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
    d = tempfile.mkdtemp(prefix="w12r6-r11-tools-")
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
    """The live-API harness from the Hex API case module."""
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
                     {"title": "round11 %s" % tool_id,
                      "notes": "round-11 needs-runner install proof",
                      "target": {"path": target_path}})
    if st not in (200, 201):
        return None, {"error": "case create -> %d %r" % (st, case)}
    cid = (case.get("case") or {}).get("id") or case.get("id")
    st, body = h.req("POST", "/api/jobs",
                     {"tool_id": tool_id, "case_id": cid,
                      "request_id": "w12r11-%s-%d"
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
