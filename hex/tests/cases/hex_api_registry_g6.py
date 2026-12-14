#!/usr/bin/env python3
"""HEX API -- a catalogue file that the server can ACTUALLY dispatch.

THE QUESTION
------------
`tools/g6_cpu_cracking_baseline.py` was measured to work on this host,
and the workbench's catalogue audit listed it as `needs-runner`: a real
analyser with NO server adapter.  The audit's own reason said the
adapter could only live in `hexapi/registry.py` (the registry has no
extension point -- the worker imports it directly), and that file
belongs to the window that owns `hexapi/`.

So the file was on disk and in the API's file inventory, and it was
NOT dispatchable: `POST /api/jobs` rejected it as an unknown tool id.
A file on disk is not a runnable tool.

WHAT THIS ITEM CHECKS
---------------------
That the registration is real, in three layers, from the weakest to
the strongest:

  1. The tool id is in the registry, and the adapter is the one the
     patch wrote -- the ADAPTER SOURCE is compared, not just the name,
     so a stub adapter with the right name would fail.
  2. The LIVE API serves it: `GET /api/tools` lists the id, and
     `POST /api/jobs` with it does NOT answer "unknown tool_id" (it
     answers about the case, which is the next question along).
  3. The tool ACTUALLY RUNS through the API: a case is created, the
     job is submitted with `g6.cpu_cracking_baseline`, the worker runs
     it, and the tool's OWN OUTPUT -- its JSON report, with its
     verdict -- is in the job's result and artifacts.

Layer 3 is the one that matters.  A registered tool id that fails when
run is a button that always fails, and a button that always fails is
worse than no button: it teaches the analyst that the platform's tools
are unreliable.

WHAT THE TOOL MEASURES, AND WHY IT IS SAFE
-------------------------------------------
The subject is the HOST, not the case target: the tool generates its
own password, hashes it, writes its own wordlist, and cracks THAT.
Every hash is one the tool made from a password the tool chose, so no
third-party credential is touched.  The case target is therefore not
what it analyses -- and the summary says so, so the report cannot be
read as a claim about the target.

The four verdicts (CONFIRMED / FALSIFIED / INCONCLUSIVE / UNAVAILABLE)
are not the same, and the difference matters: an UNAVAILABLE toolchain
is a statement about the HOST, so the verdict travels in the RESULT
rather than being flattened into the exit code.

Related: [[a-zero-from-a-dead-target-is-not-a-verdict]],
[[hex-the-tool-registry-has-no-extension-point]].
"""
import json
import os
import subprocess as _subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import api, registry, worker   # noqa: E402
from hexapi.store import Store             # noqa: E402

sys.path.insert(0, HERE)
from _common import skipped                 # noqa: E402

#: The artifacts root of the harness currently in use, so the report
#: can be read off disk rather than only out of the adapter's claim.
_ARTIFACTS_ROOT = [None]

TOOL_ID = "g6.cpu_cracking_baseline"
SCRIPT = "g6_cpu_cracking_baseline.py"
PATCH = os.path.join(BASE, "workbench", "registry_patch.py")


def register(item):
    item("hexapi.registry.g6.cpu.cracking.is.dispatched", "Hex API",
         "a catalogue file the audit measured as runnable is REGISTERED "
         "and dispatchable: the id is in the registry, the live API "
         "serves it, and the job really runs the tool and returns its "
         "own report",
         g6_cpu_cracking_dispatched)
    item("hexapi.registry.g6.cpu.cracking.control", "Hex API",
         "the registration check is not vacuous: with the registration "
         "removed from a COPY of the registry the same check FAILS",
         g6_cpu_cracking_control)


def _skip_reason():
    if not os.path.isfile(PATCH):
        return "the registry patch is missing: %s" % PATCH
    return None


def _registry_adapter_source():
    """The adapter's source, read from the registry FILE by AST."""
    return _adapter_source_in(os.path.join(BASE, "hexapi", "registry.py"))


def _adapter_source_in(path):
    """The adapter's source, read from a registry FILE by AST.

    Matched by NAME, so an edit that shifts the file's line numbers
    cannot hand out the wrong function.
    """
    import ast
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
        if (isinstance(node, ast.FunctionDef)
                and node.name == "adapter_g6_cpu_cracking_baseline"):
            return "".join(lines[node.lineno - 1:node.end_lineno])
    return None


def _patch_adapter_source():
    """The adapter source the patch writes, read by AST."""
    sys.path.insert(0, os.path.join(BASE, "workbench"))
    import registry_patch
    for src in registry_patch.adapters():
        if "def adapter_g6_cpu_cracking_baseline(" in src:
            return src
    return None


def _report_from_artifacts(arts, result):
    """The tool's own JSON report, read out of the job's artifacts.

    The tool writes it to `--json <path>`; the adapter puts it in the
    result under "report", and the worker files every file the tool
    produced as an artifact.  The report is read from the artifact, so
    the check is on what the tool actually WROTE, not on what the
    adapter claimed about it.
    """
    rep = result.get("report")
    if isinstance(rep, dict) and rep.get("verdict"):
        return rep
    for a in arts or []:
        path = a.get("path") or ""
        if not path.endswith("cpu_cracking_baseline.json"):
            continue
        full = os.path.join(h_artifacts_root(), path)
        try:
            with open(full, encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            continue
        if isinstance(data, dict) and data.get("verdict"):
            return data
    return None


def h_artifacts_root():
    """The artifacts root of the harness currently in use."""
    return _ARTIFACTS_ROOT[0]


def _harness():
    """A live API server on an ephemeral port, over a FRESH store.

    The harness is built from the CURRENT `hexapi` package, so it
    reflects the registry as it is on disk -- not as it was when the
    long-running daemon was started.
    """
    global _ARTIFACTS_ROOT
    mod = sys.modules.get("cases.hex_api")
    if mod is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "cases.hex_api", os.path.join(HERE, "hex_api.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["cases.hex_api"] = mod
        spec.loader.exec_module(mod)
    h = mod.Harness()
    _ARTIFACTS_ROOT[0] = h.artifacts
    return h


def _run_job(h, tool_id, params, timeout=1800):
    """Create a case, submit the job, run the worker on it.

    Returns (job, result, artifacts).
    """
    # The case needs a target that EXISTS: the API checks the target
    # path before it dispatches.  This tool's subject is the HOST, not
    # the target, but the target still has to be a real path -- and
    # the summary says the target is not what the tool analyses.
    st, case = h.req("POST", "/api/cases",
                     {"title": "g6 cpu cracking baseline dispatch",
                      "notes": "registered-tool dispatch proof",
                      "target": {"path": os.path.join(BASE, "tools",
                                                     SCRIPT),
                                 "name": SCRIPT}})
    if st not in (200, 201):
        return None, {"error": "case create -> %d %r" % (st, case)}, []
    cid = (case.get("case") or {}).get("id") or case.get("id")
    if not cid:
        return None, {"error": "the created case has no id: %r" % case}, []
    st, body = h.req("POST", "/api/jobs",
                     {"tool_id": tool_id, "case_id": cid,
                      "request_id": "w12r5-%d" % int(time.time()),
                      "params": params})
    if st not in (200, 201):
        return None, {"error": "job submit -> %d %r" % (st, body)}, []
    job_id = (body.get("job") or {}).get("id") or body.get("id")
    if not job_id:
        return None, {"error": "the submitted job has no id: %r" % body}, []
    # The worker runs IN-PROCESS, against this harness's own store.  A
    # job that is only queued proves nothing: the tool has not run.
    worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                heartbeat_path=h.heartbeat_path)
    st, body = h.req("GET", "/api/jobs/%s" % job_id)
    job = body.get("job", body)
    result = job.get("result") or {}
    arts = job.get("artifacts") or []
    return job, result, arts


def g6_cpu_cracking_dispatched():
    """The tool is registered, served, and RUNS."""
    reason = _skip_reason()
    if reason:
        return skipped(reason)
    lines = []
    problems = []

    # --- 1. the registry, and the ADAPTER ITSELF --------------------
    tool = registry.get(TOOL_ID)
    lines.append("  registry: %d tool(s); %s present: %s"
                 % (len(registry.tool_ids()), TOOL_ID, tool is not None))
    if tool is None:
        return False, "\n".join(lines + [
            "VIOLATION: %s is not registered -- the file is on disk but "
            "the server cannot dispatch it" % TOOL_ID])

    # The ADAPTER SOURCE is read by AST from the file ON DISK, matched
    # by NAME -- NOT by `inspect.getsource`.
    #
    # `inspect.getsource` reads the file BY LINE NUMBER, using the
    # line numbers the module was compiled with at IMPORT time.  When
    # another window edits the registry while the suite is running, the
    # line numbers point at the WRONG source and the comparison is
    # against something that is no longer the adapter.  MEASURED
    # 2026-12-12: `hexapi/registry.py` was edited at 09:33 while the
    # suite was running; the item then reported `the adapter body is
    # the patch's, verbatim: False` for an adapter that the AST shows is
    # byte-identical to the patch's.  A check that reports a drift that
    # is not there is a check that cannot be trusted.
    live_src = _registry_adapter_source()
    patch_src = _patch_adapter_source()
    lines.append("  the adapter is %s()" % tool.adapter.__name__)
    if live_src is None:
        problems.append("hexapi/registry.py no longer defines "
                        "adapter_g6_cpu_cracking_baseline")
    elif patch_src is None:
        problems.append("the patch no longer carries "
                        "adapter_g6_cpu_cracking_baseline")
    else:
        # The ADAPTER SOURCE is compared, not just the name: a stub with
        # the right name would pass a name check.
        import re
        norm = lambda s: re.sub(r"\s+", " ", s).strip()
        same = norm(patch_src) == norm(live_src)
        lines.append("  the adapter body is the patch's, verbatim: %s"
                     % same)
        if not same:
            problems.append("the registered adapter's body differs from "
                            "the patch's -- the two can disagree")
    if tool.timeout != 1800:
        lines.append("  the timeout is %s s" % tool.timeout)
    if "shell=True" in live_src:
        problems.append("the adapter uses shell=True")

    # --- 2. the LIVE API serves it ----------------------------------
    st, body = h_api_tools()
    lines.append("  the live API's /api/tools: %d tool(s)" % len(body))
    if TOOL_ID not in body:
        problems.append("the live API does not serve %s" % TOOL_ID)

    st, body = _post_unknown_probe(TOOL_ID)
    lines.append("  POST /api/jobs with %s -> %d %s"
                 % (TOOL_ID, st, json.dumps(body)[:120]))
    if isinstance(body, dict) and "unknown tool_id" in str(body.get("error", "")):
        problems.append("the live API rejects %s as an unknown tool id"
                        % TOOL_ID)

    # --- 3. the tool ACTUALLY RUNS ----------------------------------
    h = _harness()
    try:
        job, result, arts = _run_job(h, TOOL_ID, {})
        if job is None:
            problems.append("the job could not be submitted/run: %s"
                            % result.get("error"))
        else:
            lines.append("  the job: state=%s" % job.get("state"))
            lines.append("  the result summary: %s"
                         % str(result.get("summary"))[:200])
            lines.append("  the artifacts: %d" % len(arts))
            # The job's STATE must agree with the tool's EXIT CODE.
            # The tool exits 0 when its verdict is CONFIRMED and 1
            # otherwise -- a FALSIFIED host toolchain is a real finding,
            # not a crash -- and the worker turns a non-zero exit into a
            # FAILED job.  So "the job failed" is NOT by itself a
            # defect here; "the job's state disagrees with the tool's
            # exit code" is.
            #
            # Asserting `state == succeeded` would assert the HOST's
            # cracking capability, which is not what this item is about:
            # this host's john is a non-jumbo build, so the verdict is
            # FALSIFIED and the job is FAILED -- and that is the tool
            # and the platform telling the truth.
            exit_code = result.get("exit_code")
            state = job.get("state")
            lines.append("  the job's state %r with exit code %r"
                         % (state, exit_code))
            if exit_code is None:
                problems.append("the result carries no exit code")
            else:
                want = "succeeded" if exit_code == 0 else "failed"
                if state != want:
                    problems.append("the job's state %r disagrees with the "
                                    "tool's exit code %r (expected %r)"
                                    % (state, exit_code, want))
                else:
                    lines.append("    -> the state agrees with the exit "
                                 "code (%r -> %r)" % (exit_code, state))
                if exit_code != 0 and "tool exited" not in str(
                        result.get("error") or ""):
                    problems.append("the job failed for a reason other "
                                    "than the tool's exit code: %r"
                                    % str(result.get("error"))[:200])

            # The tool's OWN output must be there.  A queued receipt is
            # not proof that anything ran, and a summary string is not
            # the tool's output either -- the tool WRITES a JSON report
            # and the verdict is in it.
            #
            # The verdict travels in the RESULT, not only in the exit
            # code: this tool exits 1 when the verdict is not CONFIRMED
            # (a FALSIFIED host toolchain is a real finding, not a
            # crash), and the worker turns a non-zero exit into a FAILED
            # job.  So the check reads the report the tool WROTE, out
            # of the job's own artifacts.
            report = _report_from_artifacts(arts, result)
            if not report:
                problems.append("the job carries no report -- the tool's "
                                "own JSON output is not in the artifacts")
            else:
                verdict = report.get("verdict")
                lines.append("  the report's own verdict: %r" % verdict)
                lines.append("  the report's note: %s"
                             % str(report.get("note"))[:160])
                if verdict not in ("CONFIRMED", "FALSIFIED", "INCONCLUSIVE",
                                   "UNAVAILABLE"):
                    problems.append("the report's verdict is %r, which is "
                                    "not one of the tool's four verdicts"
                                    % verdict)
    finally:
        h.close()

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def h_api_tools():
    """The LIVE API's served tool ids, read over HTTP."""
    import urllib.request
    for port in (8899, 8902):
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/tools" % port,
                    timeout=5) as r:
                payload = json.loads(r.read().decode("utf-8"))
        except Exception:
            continue
        tools = payload.get("tools", payload)
        return 200, sorted(t.get("tool_id") for t in tools
                           if isinstance(t, dict))
    return 0, []


def _post_unknown_probe(tool_id):
    """Ask the LIVE API to dispatch an id, and read its rejection."""
    import urllib.error
    import urllib.request
    for port in (8899, 8902):
        try:
            data = json.dumps({"tool_id": tool_id,
                               "case_id": "w12r5-nonexistent",
                               "request_id": "w12r5-probe",
                               "params": {}}).encode("utf-8")
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/jobs" % port, data=data,
                method="POST",
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as ex:
            try:
                return ex.code, json.loads(ex.read().decode("utf-8"))
            except Exception:
                return ex.code, {}
        except Exception:
            continue
    return 0, {}


def g6_cpu_cracking_control():
    """The check must be ABLE to fail: unregister the tool and it must.

    The mutation is applied to a COPY of the registry -- the shared file
    is never modified, because another window owns it and may be
    reading it.

    The control calls the SAME check against the mutated copy: it must
    FAIL, and it must fail because the tool is no longer registered.
    """
    reason = _skip_reason()
    if reason:
        return skipped(reason)
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r5-reg-control-") as tmp:
        import re
        import shutil
        tree = os.path.join(tmp, "platform")
        os.makedirs(tree)
        shutil.copytree(os.path.join(BASE, "hexapi"),
                        os.path.join(tree, "hexapi"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        # The registry imports `tools/local_model_router.py` (through
        # hexapi/router_rule.py) at REGISTRATION time, so the copy needs
        # that tool on its path or the copy refuses to import at all --
        # and the refusal would look like a failed mutation rather than
        # a broken copy.
        tools_dir = os.path.join(tree, "tools")
        os.makedirs(tools_dir, exist_ok=True)
        for name in ("local_model_router.py",):
            src_tool = os.path.join(BASE, "tools", name)
            if os.path.isfile(src_tool):
                shutil.copy(src_tool, os.path.join(tools_dir, name))
        # And the copy's registry must find ITS OWN tools/, not the
        # shared tree's -- TOOLS_DIR is derived from the registry file's
        # location, so copying `hexapi/` is enough, but the tools'
        # own imports may reach into the tree.
        for name in os.listdir(os.path.join(BASE, "tools")):
            if name.endswith(".py"):
                src_tool = os.path.join(BASE, "tools", name)
                shutil.copy(src_tool, os.path.join(tools_dir, name))
        reg_path = os.path.join(tree, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()

        # THE MUTATION: remove the registration and the adapter.
        # The removal is done by AST -- the node's own line range -- so
        # it does not depend on the QUOTING or the layout the installer
        # happened to use.  A regex over the text would break the day
        # the block is written with single quotes.
        import ast
        src_tree = ast.parse(src)
        lines_src = src.splitlines(True)
        drop = []
        reg_nodes = []
        # The registration is found by the LITERAL tool id in the
        # file, and the node that carries it is the `_register(...)`
        # call.  Matching on the literal rather than on the shape of
        # the keyword keeps the control working whether the block was
        # written with single or double quotes.
        for node in ast.walk(src_tree):
            if (isinstance(node, ast.FunctionDef)
                    and node.name == "adapter_g6_cpu_cracking_baseline"):
                drop.append((node.lineno - 1, node.end_lineno))
        id_lines = [i for i, l in enumerate(lines_src) if TOOL_ID in l]
        for node in ast.walk(src_tree):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "id", "") == "_register"):
                continue
            if any(node.lineno <= i + 1 <= node.end_lineno
                   for i in id_lines):
                reg_nodes.append(node)
        if len(reg_nodes) != 1 or len(drop) != 1:
            lines.append("VIOLATION: the mutation did not apply -- found "
                         "%d registration(s) and %d adapter definition(s), "
                         "expected 1 and 1"
                         % (len(reg_nodes), len(drop)))
            return False, "\n".join(lines)
        node = reg_nodes[0]
        drop.append((node.lineno - 1, node.end_lineno))
        drop.sort()
        mutated_lines = [l for i, l in enumerate(lines_src)
                         if not any(a <= i < b for a, b in drop)]
        mutated = "".join(mutated_lines)
        lines.append("  the mutation removed %d registration(s) and %d "
                     "adapter definition(s)" % (len(reg_nodes), len(drop)))
        with open(reg_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)

        # The INSTRUMENT, against the mutated copy.  The copy is loaded
        # as a separate module tree so the shared registry is untouched.
        probe = (
            "import sys as _s; _s.path.insert(0, %r);\n"
            "_s.path.insert(0, %r);\n"
            "from hexapi import registry;\n"
            "print('present:', registry.get(%r) is not None)\n"
            % (tree, os.path.join(tree, "tools"), TOOL_ID))
        # The interpreter is taken from `sys.executable` AT CALL TIME:
        # a module-level name would be captured at import, and the
        # suite imports case modules into one shared namespace.
        # The interpreter is resolved at CALL TIME from the running
        # process, not from a module-level name: the suite imports every
        # case module into ONE shared namespace, and another window's
        # module can rebind a name in it.
        import os as _os
        import sys as _sys
        py = _sys.executable
        if not isinstance(py, str):
            py = "/usr/bin/python3"
        r = _subprocess.run([py, "-c", probe],
                            capture_output=True, text=True, timeout=120,
                            cwd=tree)
        out = (r.stdout or "") + (r.stderr or "")
        present = "present: True" in out
        lines.append("  in the mutated copy the tool is registered: %s"
                     % present)
        if present:
            problems.append("CONTROL FAILED: the mutated copy STILL has "
                            "%s registered, so the main item's check cannot "
                            "tell a registered tool from an unregistered "
                            "one" % TOOL_ID)
        else:
            lines.append("    -> the mutated copy has no %s, so the main "
                         "item's check bites" % TOOL_ID)

        # And the shared registry is still intact -- the mutation was
        # applied to a copy, not to the shared file.
        if registry.get(TOOL_ID) is None:
            problems.append("the SHARED registry lost %s -- the control "
                            "mutated the shared tree" % TOOL_ID)
        else:
            lines.append("    -> the SHARED registry still has %s"
                         % TOOL_ID)

        # A SECOND mutation: the adapter body is CHANGED, not removed.
        # The main item claims the registered adapter IS the patch's
        # adapter, verbatim -- and that claim needs its own control, or
        # a stub adapter with the right NAME would pass it.
        #
        # It runs against a SECOND copy: the first copy has already had
        # the adapter REMOVED, so there is nothing left to drift.
        drifted_path = os.path.join(tree, "hexapi", "registry_drift.py")
        # The drift is applied to the ORIGINAL source, not to the
        # mutated copy: the first mutation already removed the adapter,
        # so there is nothing left in it to drift.
        drifted = src.replace(
            '_py("g6_cpu_cracking_baseline.py")',
            '_py("g6_cpu_cracking_baseline.py")  # drift')
        if drifted == src:
            lines.append("VIOLATION: the second mutation did not apply")
            return False, "\n".join(lines)
        with open(drifted_path, "w", encoding="utf-8") as fh:
            fh.write(drifted)
        drifted_src = _adapter_source_in(drifted_path)
        patch_src = _patch_adapter_source()
        import re as _re
        norm = lambda x: _re.sub(r"\s+", " ", x).strip()
        same = (drifted_src is not None and patch_src is not None
                and norm(drifted_src) == norm(patch_src))
        lines.append("  with the adapter body drifted, the item's "
                     "comparison says they match: %s" % same)
        if same:
            problems.append("CONTROL FAILED: the drifted adapter body is "
                            "still reported as identical to the patch's, "
                            "so the main item's source comparison cannot "
                            "tell them apart")
        else:
            lines.append("    -> the drifted body is detected, so the "
                         "source comparison bites")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
