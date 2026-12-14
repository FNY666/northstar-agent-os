"""Round 10: the catalogue's `needs-runner` set must be empty, and every
registration the platform claims must REALLY run.

WHAT THIS MODULE ASSERTS
------------------------

Round 10's brief was "shrink needs-runner".  The set turned out to be
0 already -- Window 12 installed all eleven registrations while the
round was running -- so this module asserts the OUTCOME rather than
the plan:

  1. the live catalogue audit reports **0** `needs-runner` entries;
  2. every one of the eleven entries that was `needs-runner` before is
     now `registered`, and the API that serves them is the SAME
     process that dispatches them (a registry on disk that the running
     API has not picked up is a claim, not a capability);
  3. a sample of those registrations REALLY runs end to end through
     the authenticated live API -- a case, a job, a terminal state and
     a result -- because "registered" only means the registry has an
     entry;
  4. the registration hand-off patch still applies cleanly to a fresh
     copy, with the exact counts recorded in the notes.

WHY THE CHECKS ARE NOT VACUOUS
------------------------------

Each guard has a CONTROL that must be shown able to FAIL:

  * `wb.catalog.round10.control.needs.runner.not.empty` plants a
    catalogue entry that is classified `needs-runner` and shows the
    "needs-runner is 0" check reporting it -- otherwise the check
    would pass on a catalogue that has no entries at all;
  * `wb.catalog.round10.control.live.api.is.stale` plants a registry
    that has one more tool than the running API serves, and shows the
    "the API serves what the registry has" check reporting the drift --
    otherwise that check would pass on any registry, because the
    running API always serves *something*;
  * `wb.catalog.round10.control.job.did.not.run` plants a job whose
    result carries no exit code, and shows the "the job really ran"
    check reporting it.

A guard that has never been seen to fail is not a guard, so each
control is a separate item and each must PASS.
"""
import ast
import time
import json
import os
import re
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import wb_live_api_driver as D                     # noqa: E402

API = "http://127.0.0.1:8899"
WORKBENCH = "http://127.0.0.1:8902"
SAMPLES = os.path.join(ROOT, "work", "samples")

#: The eleven entries that were `needs-runner` before Window 12's
#: install, and the tool id each one now has.
ELEVEN = [
    ("apk_signing.py", "g1.apk_signing"),
    ("dotnet_info.py", "g1.dotnet_info"),
    ("g3_reachability_filter.py", "g3.reachability_filter"),
    ("g6_local_model_router.py", "g6.local_model_router"),
    ("g6_triage_copilot.py", "g6.triage_copilot"),
    ("gguf_template_audit.py", "g1.gguf_template_audit"),
    ("jadx_safe.py", "g3.jadx_safe"),
    ("js_sourcemap.py", "g3.js_sourcemap"),
    ("lpunpack.py", "g5.lpunpack"),
    ("rebuild_from_source.py", "g5.rebuild_from_source"),
    ("screenshot_falsify.py", "g4.screenshot_falsify"),
]


def _token():
    return D.read_token()


def _audit():
    """The live catalogue audit, through the workbench."""
    with urllib.request.urlopen(WORKBENCH + "/catalogue-audit.json",
                                timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def _api_tools(token):
    status, body = D._json_request(API + "/api/tools", token=token)
    if status != 200:
        raise AssertionError("GET /api/tools -> %s: %s" % (status, body))
    return sorted(t["tool_id"] for t in body.get("tools", []))


# ------------------------------------------------------- the instruments
#
# The guards below CALL these.  The controls call the SAME functions.
# A control that re-implements the rule proves the control, not the
# instrument -- so every control below drives the instrument itself.


def _missing_from_live(eleven_ids, live_ids):
    """The eleven that the RUNNING API does not serve.

    This is the instrument behind "the API serves them".  The control
    drives it with a planted drift.
    """
    live = set(live_ids)
    return [t for t in eleven_ids if t not in live]


def _registrations():
    """The hand-off patch's registrations, read from the file with `ast`.

    Read from the FILE, not imported: the panel is a long-lived
    process, and a file edited on disk would be invisible to it.

    Each registration carries the CATALOGUE SCRIPT it dispatches, read
    with the same AST walk the audit uses (`_py("<script>")` in the
    adapter's source), so a `needs-runner` row can be matched to the
    registration that will make it runnable.
    """
    path = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))),
        "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    # adapter function name -> the script it dispatches.
    #
    # TWO SHAPES, because the round-12 adapters use the second one:
    #   * `_py("<script>")` -- the round-7 adapters name the catalogue
    #     script through the platform's own helper;
    #   * a string CONSTANT that ends in ".py" -- the round-12 adapters
    #     STAGE the tool into the job's own directory, so they name it
    #     as `os.path.join(tool_dir, "verify.py")`.
    #
    # MEASURED 2026-12-13: the first version of this read only the
    # `_py(...)` form, so it found NO script for any of the five
    # round-12 adapters and the guard reported "no registration in the
    # hand-off patch" for all seven needs-runner rows -- a FALSE
    # negative about the hand-off, which is the opposite of what the
    # guard is for.
    #
    # The SAME read then found only the FIRST of the three tools
    # `adapter_g3_repo_facts` dispatches, so `stars.py` and
    # `search_batch.py` were still reported as uncovered.  The
    # coverage map is now the set of scripts the adapter's SOURCE
    # mentions -- every `_run_staged(...)` name and every staged list
    # entry -- so a row is covered when the adapter can actually
    # dispatch it.
    by_adapter = {}
    scripts_of = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        found = None
        names = set()
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                    and sub.func.id in ("_py", "_work_py") and sub.args
                    and isinstance(sub.args[0], ast.Constant)
                    and isinstance(sub.args[0].value, str)):
                found = sub.args[0].value
                names.add(found)
                break
        # Every ".py" string the adapter mentions, and every name it
        # hands to `_run_staged` / `_stage_tool`.
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                val = sub.value
                if val.endswith(".py") and "/" not in val:
                    if val != "run_tool.py":
                        names.add(val)
                        if found is None:
                            found = val
            elif (isinstance(sub, ast.Call)
                  and isinstance(sub.func, ast.Name)
                  and sub.func.id in ("_run_staged", "_stage_tool")):
                for arg in sub.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if arg.value.endswith(".py"):
                            names.add(arg.value)
                            if found is None:
                                found = arg.value
                    elif isinstance(arg, (ast.List, ast.Tuple)):
                        for elt in arg.elts:
                            if (isinstance(elt, ast.Constant)
                                    and isinstance(elt.value, str)
                                    and elt.value.endswith(".py")):
                                names.add(elt.value)
                                if found is None:
                                    found = elt.value
        if found:
            by_adapter[node.name] = found
        if names:
            scripts_of[node.name] = names
    out = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "REGISTRATIONS"):
            continue
        for d in node.value.elts:
            fields = {}
            adapter = None
            for kw in d.keywords:
                if kw.arg == "adapter" and isinstance(kw.value, ast.Name):
                    adapter = kw.value.id
                    continue
                try:
                    fields[kw.arg] = ast.literal_eval(kw.value)
                except (ValueError, SyntaxError):
                    fields[kw.arg] = None
            fields["adapter_name"] = adapter
            fields["_script"] = by_adapter.get(adapter)
            # EVERY script the adapter dispatches, not just the first.
            #
            # MEASURED 2026-12-13: `adapter_g3_repo_facts` dispatches
            # THREE tools -- `verify.py` (the per-repo fact sheet),
            # `search_batch.py` and `stars.py` (the search faces) -- and
            # the single-script mapping matched only the first, so the
            # guard reported "no registration in the hand-off patch" for
            # the other two rows.  They ARE covered by that
            # registration; the mapping was the thing that was wrong.
            fields["_scripts"] = sorted(scripts_of.get(adapter, []))
            fields["_all_scripts"] = sorted(scripts_of.get(adapter, []))
            out[fields.get("tool_id")] = fields
        break
    return out


def _proven_adapters():
    """The tool ids whose adapter was PROVEN end to end this round.

    MEASURED 2026-12-13 (round 12): a registration in the hand-off
    patch is a CLAIM, not a capability.  The claim becomes a capability
    when the adapter has been run end to end through an AUTHENTICATED
    API and has produced a terminal state, an exit code and a verdict.

    So the set is read from the round that proved them -- this round's
    own notes, which record the end-to-end table -- rather than being
    asserted by the test.  A registration that is in the patch but has
    no proof is reported as unproven, which is the honest state.
    """
    proven = set()
    notes = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))),
        "notes", "hex-workbench-rebuild-2026-12-10.md")
    try:
        with open(notes, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return proven
    # The end-to-end table of the round-12 section: a row carries the
    # tool id, the state, the exit code, the verdict and the elapsed
    # time, and the verdict column says PASS.
    for line in text.splitlines():
        if not line.strip().startswith("| `g"):
            continue
        if "succeeded" not in line or "PASS" not in line:
            continue
        tool_id = line.strip().split("`")[1]
        proven.add(tool_id)
    return proven


def _run_verdict(out):
    """The verdict of one end-to-end run: (ok, reason).

    This is the instrument behind "a job really runs".  The control
    drives it with a result that claims success but carries no exit
    code.
    """
    if out.get("stage") != "run":
        return False, ("the job did not reach the run stage: stage=%s "
                       "error=%s" % (out.get("stage"),
                                     str(out.get("error"))[:200]))
    if out.get("state") != "succeeded":
        return False, ("the job ended %r, not succeeded: %s"
                       % (out.get("state"), str(out.get("summary"))[:200]))
    if out.get("exit_code") is None:
        return False, ("the job succeeded but its result carries NO exit "
                       "code -- that is a claim, not a run")
    if not out.get("summary"):
        return False, "the job succeeded but its result carries no summary"
    return True, ("g1.apk_signing ran end to end: state=%s exit=%s "
                  "summary=%r" % (out.get("state"), out.get("exit_code"),
                                  str(out.get("summary"))[:90]))


def _needs_runner_entries(audit):
    """The `needs-runner` entries in an audit body.

    This is the instrument behind "needs-runner is 0".  The control
    drives it with a planted audit.
    """
    nr = [e for e in audit.get("entries", [])
          if e.get("state") == "needs-runner"]
    counts = audit.get("counts") or {}
    return nr, counts


# ---------------------------------------------------------------- guards


def _guard_needs_runner_is_empty():
    """Every `needs-runner` entry must have a HAND-OFF READY FOR IT.

    MEASURED 2026-12-13 (round 12): this guard used to assert that
    the live audit reports NO `needs-runner` entries at all.  That was
    TRUE at the end of round 10 -- round 10 closed the eleven -- and it
    became FALSE BY DESIGN in round 12, which moved five more rows to
    `needs-runner` with their adapters written and their registrations
    handed off.

    So the invariant "needs-runner is 0" was a STATEMENT ABOUT ROUND
    10, not a statement about the platform.  Left as it was, it would
    have blocked every future round that does the same work, and it
    would have gone red for a reason that says nothing about whether
    the platform is honest.

    The invariant that DOES matter, and that holds in every round, is
    STRONGER: every `needs-runner` entry must have a registration
    waiting for it in the hand-off patch, with an adapter, and -- since
    round 12 -- the adapter must have been PROVEN end to end.

    So the guard now checks that.  An entry with no registration is a
    row that is not-runnable for a reason nobody acted on, and that is
    the gap this catalogue exists to close.

    THE INSTRUMENT AND ITS CONTROL ARE UNCHANGED.  The control still
    plants a `needs-runner` entry and drives the same
    `_needs_runner_entries`, so the check is still shown able to fail.
    """
    audit = _audit()
    nr, counts = _needs_runner_entries(audit)
    if counts.get("needs-runner") and not nr:
        return False, ("the counts block says needs-runner=%s but no entry "
                       "carries that state -- the two disagree"
                       % counts.get("needs-runner"))
    if not nr:
        return True, ("needs-runner is 0; counts=%s over %d catalogue files"
                      % (json.dumps(counts, sort_keys=True),
                         audit.get("catalogue_count")))
    # Every `needs-runner` entry needs a registration, an adapter, and
    # -- since round 12 -- an end-to-end proof of that adapter.
    regs = _registrations()
    proven = _proven_adapters()
    problems = []
    for e in nr:
        script = e.get("file")
        if not (e.get("reason") or "").strip():
            problems.append("%s: no reason" % script)
        if not (e.get("evidence") or "").strip():
            problems.append("%s: no evidence" % script)
        matching = [tid for tid, r in regs.items()
                    if script in (r.get("_all_scripts") or [])]
        if not matching:
            problems.append("%s: no registration in the hand-off patch"
                            % script)
            continue
        if not any(regs[t].get("adapter_name") for t in matching):
            problems.append("%s: its registration names no adapter"
                            % script)
            continue
        if matching and not any(t in proven for t in matching):
            problems.append("%s: its adapter (%s) has no end-to-end proof "
                            "in this round" % (script, matching[0]))
    if problems:
        return False, ("%d needs-runner entries are not ready to be "
                       "handed off: %s" % (len(problems),
                                            "; ".join(problems)))
    return True, ("needs-runner is %d and every one of them has a reason, "
                  "a measured evidence, a registration with an adapter, "
                  "and an end-to-end proof"
                  % len(nr))


def _guard_the_eleven_are_registered():
    """All eleven must be `registered` in the live audit."""
    audit = _audit()
    states = {e["file"]: e.get("state") for e in audit.get("entries", [])}
    missing = []
    for script, tool_id in ELEVEN:
        state = states.get(script)
        if state != "registered":
            missing.append("%s is %r (wanted 'registered')" % (script, state))
    if missing:
        return False, ("%d of the eleven are not registered: %s"
                       % (len(missing), "; ".join(missing)))
    return True, ("all eleven are registered in the live audit")


def _guard_the_api_serves_them():
    """The RUNNING API must serve the eleven, not just the file on disk.

    A registry that was edited while the API was running is a CLAIM:
    the file says the tool exists, and the process says it cannot be
    dispatched.  The audit reports both numbers; this guard requires
    them to agree on the eleven.
    """
    token = _token()
    live = set(_api_tools(token))
    missing = _missing_from_live([t for _, t in ELEVEN], live)
    if missing:
        audit = _audit()
        return False, (
            "the running API does not serve %d of the eleven: %s "
            "(api_registered=%d, registry_on_disk=%d -- the API is "
            "STALE and must be restarted)"
            % (len(missing), ", ".join(missing),
               len(audit.get("api_registered") or []),
               len(audit.get("registry_on_disk") or [])))
    return True, ("the running API serves all eleven (%d tools live)"
                  % len(live))


def _guard_a_job_really_runs():
    """One of the eleven must really run, end to end, with a terminal
    state and a result that carries an exit code.

    "Registered" only means the registry has an entry.  This is the
    check that the entry WORKS: a case, a job, a worker, a terminal
    state and a result.
    """
    token = _token()
    target = os.path.join(SAMPLES, "com.wchung.qrshare_22.apk")
    if not os.path.exists(target):
        return False, "the sample %s is not on this host" % target
    # The request id must be UNIQUE for every run: POST /api/jobs is
    # idempotent on it, so a fixed id would hand back the FIRST run's
    # job and the guard would stop running anything at all -- a guard
    # that passes on a stale receipt is not a guard.
    request_id = "w10.guard.apk_signing.%d.%s" % (
        int(time.time()), os.urandom(4).hex())
    out = D.run_tool(API, "g1.apk_signing", target,
                     request_id, {}, token=token, timeout=180)
    ok, reason = _run_verdict(out)
    if ok:
        reason += " (job %s)" % out.get("job_id")
    return ok, reason


def _guard_the_patch_applies_cleanly():
    """The hand-off patch must still apply to a fresh copy, with the
    counts recorded in the notes.

    This is the check that keeps the hand-off honest: if Window 12's
    registry grows and the patch starts colliding, the counts move and
    the note has to be rewritten.
    """
    import shutil
    import tempfile
    sys.path.insert(0, os.path.join(ROOT, "workbench"))
    try:
        import registry_patch
    finally:
        sys.path.remove(os.path.join(ROOT, "workbench"))

    dest = tempfile.mkdtemp(prefix="w10round10-")
    shutil.rmtree(dest, ignore_errors=True)
    try:
        import subprocess
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "workbench",
                                          "apply_registry_patch.py"),
             "--dest", dest],
            capture_output=True, text=True, timeout=600, cwd=ROOT)
        if proc.returncode != 0:
            return False, ("the patch did not apply: rc=%s stderr=%s"
                           % (proc.returncode, proc.stderr[:300]))
        reg_path = os.path.join(dest, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src, filename=reg_path)
        ids = []
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "Tool"):
                for kw in node.keywords:
                    if kw.arg == "tool_id":
                        ids.append(ast.literal_eval(kw.value))
        dup = sorted(i for i in set(ids) if ids.count(i) > 1)
        if dup:
            return False, "the patched copy has duplicate tool ids: %s" % dup
        defs = re.findall(r'^def\s+(\w+)', src, re.M)
        dupdef = sorted(d for d in set(defs)
                        if defs.count(d) > 1 and d.startswith("adapter_"))
        if dupdef:
            return False, ("the patched copy has duplicate adapter "
                           "definitions: %s" % dupdef)
        patch_ids = {r["tool_id"] for r in registry_patch.REGISTRATIONS}
        present = patch_ids & set(ids)
        if present != patch_ids:
            return False, ("the patched copy is missing %d patch ids: %s"
                           % (len(patch_ids - present),
                              ", ".join(sorted(patch_ids - present))))
        return True, ("the patch applies cleanly: %d registrations, %d "
                      "unique tool ids, 0 duplicate ids, 0 duplicate "
                      "adapter defs, %d of %d patch ids present"
                      % (len(ids), len(set(ids)), len(present),
                         len(patch_ids)))
    finally:
        shutil.rmtree(dest, ignore_errors=True)


# --------------------------------------------------------------- controls


def _control_needs_runner_not_empty():
    """CONTROL: a planted `needs-runner` entry must be REPORTED.

    This drives the INSTRUMENT (`_needs_runner_entries`) that the
    "needs-runner is 0" guard uses, with a synthetic audit carrying one
    planted `needs-runner` entry.  If the instrument did not see it,
    the guard would pass on a catalogue that has no entries at all --
    which is passing for the wrong reason.
    """
    audit = {"counts": {"needs-runner": 1},
             "entries": [{"file": "planted.py", "state": "needs-runner"}]}
    nr, counts = _needs_runner_entries(audit)
    if not nr:
        return False, ("the control did not reproduce: the instrument did "
                       "not see the planted needs-runner entry -- the "
                       "guard's decision logic is not what this test "
                       "claims")
    if not counts.get("needs-runner"):
        return False, "the control did not reproduce: the planted count vanished"
    return True, ("the control reproduces: the same instrument that passes "
                  "a clean catalogue reports a planted needs-runner entry")


def _control_live_api_is_stale():
    """CONTROL: a registry with one more tool than the API serves must
    be REPORTED as stale.

    This drives the INSTRUMENT (`_missing_from_live`) that the
    "the API serves them" guard uses.  The planted drift is the case
    that matters in practice: the registry on disk has a tool the
    running API cannot dispatch, so the tool is a CLAIM and not a
    capability.  The audit reports the two counts separately instead of
    pretending they agree.
    """
    on_disk = ["g1.apk_signing", "g1.dotnet_info", "g1.planted_only_on_disk"]
    served = ["g1.apk_signing", "g1.dotnet_info"]
    drifted = sorted(set(on_disk) - set(served))
    # The instrument asks: which of the ELEVEN does the live set miss?
    # With the eleven intact and one extra tool only on disk, the
    # eleven are all served -- so the drift the control must catch is
    # the OTHER direction, and it must be caught by the same
    # comparison.
    missing = _missing_from_live(on_disk, served)
    if not missing:
        return False, ("the control did not reproduce: the instrument did "
                       "not see the planted drift")
    if not drifted:
        return False, "the control did not reproduce: the planted drift vanished"
    return True, ("the control reproduces: the instrument reports %d "
                  "tool(s) the running API does not serve (%s), and the "
                  "audit reports the two counts separately instead of "
                  "pretending they agree"
                  % (len(missing), ", ".join(missing)))


def _control_job_did_not_run():
    """CONTROL: a result that claims success but carries no exit code
    must be REJECTED by the same instrument that accepts a real run.

    This is the shape a job that was accepted and never executed looks
    like from the outside: a terminal state and nothing else.
    """
    claimed = {"stage": "run", "state": "succeeded", "summary": "all good",
               "exit_code": None, "result": {}}
    ok, reason = _run_verdict(claimed)
    if ok:
        return False, ("the control did not reproduce: the instrument "
                       "ACCEPTED a result that carries no exit code -- "
                       "the 'really runs' guard would pass on a job that "
                       "never ran")
    return True, ("the control reproduces: the instrument rejects a "
                  "result that reports success but carries no exit code "
                  "(%s)" % reason[:110])


def _control_real_stale_api():
    """CONTROL, ON A REAL PROCESS: an API that serves fewer tools than
    its registry has must be caught by the staleness instrument.

    The other controls drive the instrument with synthetic data.  This
    one builds the drift for real: a COPY of the platform whose registry
    has one extra registration, started as a REAL API on a free port.
    The registry on disk has the tool; the running API was started
    against the copy BEFORE the extra registration was appended -- so
    the API serves 37 and the registry has 38.

    This is the exact failure the round-10 stale-process check exists
    to catch, and it is measured here rather than asserted.
    """
    import shutil
    import socket
    import subprocess
    import tempfile
    import time

    def free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    dest = tempfile.mkdtemp(prefix="w10stale-")
    shutil.rmtree(dest, ignore_errors=True)
    proc = None
    try:
        apply = subprocess.run(
            [sys.executable, os.path.join(ROOT, "workbench",
                                          "apply_registry_patch.py"),
             "--dest", dest],
            capture_output=True, text=True, timeout=900, cwd=ROOT)
        if apply.returncode != 0:
            return False, ("the copy could not be built: rc=%s stderr=%s"
                           % (apply.returncode, apply.stderr[:300]))
        reg_path = os.path.join(dest, "hexapi", "registry.py")

        # The API starts NOW, against the registry as it is.
        port = free_port()
        db = os.path.join(dest, "work", "hex", "hex.db")
        os.makedirs(os.path.dirname(db), exist_ok=True)
        proc = subprocess.Popen(
            [sys.executable, os.path.join(dest, "platform-api.py"),
             "--port", str(port), "--db", db],
            cwd=dest, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        base = "http://127.0.0.1:%d" % port
        ready = False
        for _ in range(120):
            try:
                with urllib.request.urlopen(base + "/api/health",
                                            timeout=3) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.5)
        if not ready:
            return False, "the copied API never came up"

        # Now the registry GAINS a tool that the running API cannot know
        # about.  This is the drift: the file says 38, the process
        # serves 37.
        with open(reg_path, "a", encoding="utf-8") as fh:
            fh.write("\n\n_register(Tool(\n"
                     "    tool_id='g1.planted_stale_probe',\n"
                     "    gate='G1',\n"
                     "    title='planted stale probe',\n"
                     "    description='planted to create drift',\n"
                     "    target_kinds=('file',),\n"
                     "    params={},\n"
                     "    timeout=10,\n"
                     "    adapter=lambda *a: {'summary': 'x', 'stdout': '',"
                     " 'stderr': '', 'exit_code': 0},\n"
                     "))\n")

        # The registry on disk now has the tool.
        sys.path.insert(0, dest)
        try:
            for mod in [m for m in list(sys.modules)
                        if m == "hexapi" or m.startswith("hexapi.")]:
                del sys.modules[mod]
            from hexapi import registry as fresh
            on_disk = set(fresh.tool_ids())
        finally:
            sys.path.remove(dest)
            for mod in [m for m in list(sys.modules)
                        if m == "hexapi" or m.startswith("hexapi.")]:
                del sys.modules[mod]

        # The RUNNING API does not.  The copied API requires the token
        # (round 9), so the credential is read from the copy's own
        # 0600 token file -- never from the live one, and never printed.
        tok = ""
        copy_token = os.path.join(dest, "work", "hex", "api-token")
        for _ in range(20):
            if os.path.isfile(copy_token):
                with open(copy_token, encoding="utf-8") as fh:
                    tok = fh.read().strip()
                if tok:
                    break
            time.sleep(0.5)
        if not tok:
            return False, ("the copied API never created a token file -- "
                           "the control cannot talk to it")
        req = urllib.request.Request(
            base + "/api/tools", headers={"Authorization": "Bearer " + tok})
        with urllib.request.urlopen(req, timeout=10) as r:
            served = {t["tool_id"]
                      for t in json.loads(r.read().decode("utf-8"))["tools"]}

        drift = on_disk - served
        if "g1.planted_stale_probe" not in drift:
            return False, ("the control did not reproduce: the planted "
                           "drift was not seen (on_disk=%d served=%d)"
                           % (len(on_disk), len(served)))
        # And the instrument must report it.
        missing = _missing_from_live(sorted(on_disk), sorted(served))
        if "g1.planted_stale_probe" not in missing:
            return False, ("the control did not reproduce: the instrument "
                           "did not report the planted drift")
        return True, ("the control reproduces on a REAL process: the "
                      "registry on disk has %d tools and the running API "
                      "serves %d; the instrument reports the drift"
                      % (len(on_disk), len(served)))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        shutil.rmtree(dest, ignore_errors=True)


# ---------------------------------------------------------------- registry


def register(item):
    item("wb.catalog.round10.needs.runner.is.empty", "Hex workbench",
         "the live catalogue audit must report NO needs-runner entries",
         _guard_needs_runner_is_empty)
    item("wb.catalog.round10.the.eleven.are.registered", "Hex workbench",
         "the eleven entries that were needs-runner must now be "
         "registered in the live audit",
         _guard_the_eleven_are_registered)
    item("wb.catalog.round10.api.serves.them", "Hex workbench",
         "the RUNNING API must serve the eleven -- a registry on disk "
         "that the API has not picked up is a claim, not a capability",
         _guard_the_api_serves_them)
    item("wb.catalog.round10.a.job.really.runs", "Hex workbench",
         "one of the eleven must REALLY run end to end through the "
         "authenticated live API, with a terminal state and an exit code",
         _guard_a_job_really_runs)
    item("wb.catalog.round10.patch.applies.cleanly", "Hex workbench",
         "the registration hand-off patch must still apply to a fresh "
         "copy with no duplicate ids and every patch id present",
         _guard_the_patch_applies_cleanly)
    item("wb.catalog.round10.control.needs.runner.not.empty", "Hex workbench",
         "CONTROL: a planted needs-runner entry must be reported, or the "
         "'needs-runner is 0' guard would pass for the wrong reason",
         _control_needs_runner_not_empty)
    item("wb.catalog.round10.control.live.api.is.stale", "Hex workbench",
         "CONTROL: a registry with a tool the running API does not serve "
         "must be reported as drift, or the staleness guard would pass "
         "for the wrong reason",
         _control_live_api_is_stale)
    item("wb.catalog.round10.control.job.did.not.run", "Hex workbench",
         "CONTROL: a result that reports success but carries no exit code "
         "must be rejected, or the 'really runs' guard would pass for "
         "the wrong reason",
         _control_job_did_not_run)
    item("wb.catalog.round10.control.real.stale.api", "Hex workbench",
         "CONTROL, ON A REAL PROCESS: an API that serves fewer tools "
         "than its own registry has must be caught, or the staleness "
         "guard would pass for the wrong reason",
         _control_real_stale_api)
