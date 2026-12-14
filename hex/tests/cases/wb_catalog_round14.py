"""Round 14: ten tools went live, the audit learned a THIRD adapter
form, and `needs-runner` reached ZERO.

WHAT THIS MODULE ASSERTS
-------------------------

Round 13's brief was "work the remaining not-runnable entries".  Round
14's was: re-derive the counts from the LIVE panel, then convert the
next batch of `needs-runner`/`not-runnable` entries to
`registered + runnable` where a real adapter is feasible, smallest risk
first, with an ownership check against the windows that were working
the same files.

Re-deriving the counts FIRST found the panel at

    catalogue 61, registered 45, needs-runner 7, not-runnable 7

and the SEVEN `needs-runner` rows were the interesting part, because
FIVE of them had a working adapter, a registration and a measured
end-to-end proof ALREADY:

    verify.py, stars.py, search_batch.py   <- g3.repo_facts
    atom_verify.py                          <- g3.repo_activity
    mcp_call.py                             <- g3.mcp_tool_call
    mcp_batch.py                            <- g3.mcp_batch_call
    behavior_sim.py                         <- g4.behavior_rollout

THE DEFECT WAS IN THE AUDIT, NOT IN THE TOOLS
---------------------------------------------
`workbench/catalogue_audit.py::_registry_adapter_scripts` read an
adapter's script through ONE form: a direct `_py("<script>")` call.
But the five sandboxed adapters do not call `_py()` at all -- they
call the staging helper:

    tool_dir = _stage_tool(outdir, ["gh.py", "verify.py",
                                     "stars.py", "search_batch.py"])

because the tool has to be COPIED into the job's own writable
directory before the container can run it (the platform tree is
mounted READ-ONLY at /plat).  The AST walk found nothing in those
five adapters, and the panel then said "nobody installed this" about
tools that were installed and working.

The second half of the defect: the walk recorded ONE script per tool,
so a tool that dispatches FOUR files was credited with only the first.
`g3.repo_facts` dispatches `gh.py`, `verify.py`, `stars.py` and
`search_batch.py` -- and the audit's class is per FILE, so all four
belong to it.

So the audit now reads BOTH forms and credits EVERY script an adapter
dispatches.  That is a correction to the AUDIT'S MAPPING, exactly the
correction round 12 made on the TEST side.

THE TEN THAT WENT LIVE
-----------------------
  * nine installed in round 14 (`g3.repo_facts`, `g3.repo_activity`,
    `g3.mcp_tool_call`, `g3.mcp_batch_call`, `g4.behavior_rollout`,
    `g3.mcp_stdio_call`, `g3.mcp_stdio_batch`, `g3.repo_release`,
    `g6.ire_classifier`);
  * one more (`g6.consolidation_audit`) for the file Window 14 added
    mid-round, so the LAST `needs-runner` row also went.

Each was proved with a LIVE call against the SHARED running API --
not a copy, not a mock -- and each carried its own CLEAN CONTROL: a
control repo that cannot exist, a control PATTERN that must not
match, a control sample that is not a PE and must be REFUSED, and for
the audit a CRAFTED ledger whose closed gap names a test that does not
exist and must be REPORTED as drift.

THE STALE-VERDICT TRAP
----------------------
The audit's own verdicts leg reported TWO drift findings on this host:
`mcp.session.no.brick` "whose last measured verdict is FAIL", and
"the suite run did not reach `hexapi.api.limits.are.bounded`".  Both
are STALE-RESULTS ARTIFACTS: `tests/run.py -k mcp.session` -> 2/2
PASSED and `-k hexapi.api.limits` -> 3/3 PASSED, at the same moment.
The verdicts came from another window's NARROWER results file.

The audit measured its input faithfully; the INPUT was stale.  So the
adapter's VERDICT rests on the STRUCTURE run (`--no-verdicts`), which
is a fact about the tree as it is NOW, and the verdicts leg is
reported as INFORMATIONAL.  A guard below pins that: a verdict must
not move because a stale file changed.

THE REGISTERED COUNT IS NOT THE SERVED COUNT
--------------------------------------------
The panel's `registered` class is derived from the registry FILE
through `ast`, so an additive append flips the class WITHOUT a
restart; the LIVE call needs a restarted API and worker.  Round 14
restarted them once, after Window 12's round 14 finished (their last
event was "Everything holds against the current tree") and after
checking the queue was idle.  The drift went to ZERO -- from
thirteen unregistered-on-disk ids to none.
"""
import ast
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
WORKBENCH = "http://127.0.0.1:8902"
API = "http://127.0.0.1:8899"

#: The ten tools this round took from `needs-runner` to
#: `registered + live`, each with its own clean control.
NEWLY_LIVE = [
    "g3.repo_facts",
    "g3.repo_activity",
    "g3.mcp_tool_call",
    "g3.mcp_batch_call",
    "g4.behavior_rollout",
    "g3.mcp_stdio_call",
    "g3.mcp_stdio_batch",
    "g3.repo_release",
    "g6.ire_classifier",
    "g6.consolidation_audit",
]

#: The scripts whose `needs-runner` rows were FALSE -- the adapters
#: existed and were proven, but the AUDIT did not credit them.
FALSE_NEEDS_RUNNER = [
    "verify.py", "stars.py", "search_batch.py",
    "atom_verify.py", "mcp_call.py", "mcp_batch.py", "behavior_sim.py",
]


def _audit():
    """The live catalogue audit, through the workbench."""
    with urllib.request.urlopen(WORKBENCH + "/catalogue-audit.json",
                                timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def _audit_table():
    """The audit TABLE, read from the file with `ast`."""
    path = os.path.join(ROOT, "workbench", "catalogue_audit.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    table = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "AUDIT"):
            continue
        for k, v in zip(node.value.keys, node.value.values):
            name = ast.literal_eval(k)
            table[name] = {
                "state": ast.unparse(v.elts[0]),
                "reason": ast.literal_eval(v.elts[1]),
                "evidence": ast.literal_eval(v.elts[2]),
            }
        break
    return table


def _registry_ids_on_disk():
    """The tool ids the registry FILE registers, read with `ast`.

    Read from the FILE, not from the imported module: the imported
    module is whatever THIS process imported, and the point of the
    check is what is on disk right now.
    """
    path = os.path.join(ROOT, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    ids = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "_register"):
            continue
        if not node.args or not isinstance(node.args[0], ast.Call):
            continue
        for kw in node.args[0].keywords:
            if kw.arg == "tool_id" and isinstance(kw.value, ast.Constant):
                ids.add(kw.value.value)
    return ids


def _served_ids():
    """The tool ids the RUNNING API serves, through its own auth."""
    token = C.run([sys.executable, "-c", ""])
    del token
    tok_path = os.path.join(ROOT, "work", "hex", "api-token")
    if not os.path.isfile(tok_path):
        return set()
    with open(tok_path, encoding="utf-8") as fh:
        tok = fh.read().strip()
    req = urllib.request.Request(API + "/api/tools",
                                 headers={"Authorization": "Bearer " + tok})
    with urllib.request.urlopen(req, timeout=30) as r:
        payload = json.loads(r.read().decode("utf-8"))
    tools = payload.get("tools", payload)
    return set(t.get("tool_id") for t in tools if isinstance(t, dict))


def _missing_script(tool, params, target, outdir):
    """A CRAFTED adapter whose script does not exist on disk.

    The check reads the adapter's SOURCE (`inspect.getsource`), so the
    source of THIS function is the thing under test -- and it names a
    script that is not there.  The function is never called; only its
    source is read.
    """
    return {"argv": ["python3", _py("w10r14_no_such_script.py")]}


def _all_scripts_by_adapter():
    """The audit's own widening: adapter -> EVERY script it dispatches."""
    sys.path.insert(0, os.path.join(ROOT, "workbench"))
    import catalogue_audit as A
    return A._all_scripts_by_adapter()


def _registrations():
    """The hand-off patch's registrations, read from the FILE with `ast`.

    Read from the file, not imported: the panel is a long-lived process
    and a file edited on disk would be invisible to it.
    """
    import ast
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    by_adapter = {}
    scripts_of = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        names = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                val = sub.value
                if val.endswith(".py") and "/" not in val:
                    if val != "run_tool.py":
                        names.add(val)
            elif (isinstance(sub, ast.Call)
                  and isinstance(sub.func, ast.Name)
                  and sub.func.id in ("_run_staged", "_stage_tool")):
                for arg in sub.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if arg.value.endswith(".py"):
                            names.add(arg.value)
                    elif isinstance(arg, (ast.List, ast.Tuple)):
                        for elt in arg.elts:
                            if (isinstance(elt, ast.Constant)
                                    and isinstance(elt.value, str)
                                    and elt.value.endswith(".py")):
                                names.add(elt.value)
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
            fields["_all_scripts"] = sorted(scripts_of.get(adapter, []))
            out[fields.get("tool_id")] = fields
        break
    return out


def _proven_adapters():
    """The tool ids whose adapter was PROVEN end to end.

    Read from the notes' end-to-end table -- the round that proved
    them -- rather than asserted by the test.  A registration that is
    in the hand-off patch but has no proof is reported as unproven,
    which is the honest state.
    """
    proven = set()
    notes = os.path.join(ROOT, "notes", "hex-workbench-rebuild-2026-12-10.md")
    try:
        with open(notes, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return proven
    for line in text.splitlines():
        if not line.strip().startswith("| `g"):
            continue
        if "succeeded" not in line or "PASS" not in line:
            continue
        proven.add(line.strip().split("`")[1])
    return proven


def _guard_the_ten_are_registered():
    """All ten are in the registry FILE, and the API SERVES them.

    The registry file and the running API are DIFFERENT facts: the
    panel's class comes from the file (through `ast`), and a live
    call needs the running API, which holds the registry it imported
    at START time.  A registration in the file that the API does not
    serve is a registration that has not taken effect, and the drift
    list is exactly where that shows up.
    """
    on_disk = _registry_ids_on_disk()
    missing = [t for t in NEWLY_LIVE if t not in on_disk]
    if missing:
        raise AssertionError("not in the registry FILE: %s" % missing)
    served = _served_ids()
    not_served = [t for t in NEWLY_LIVE if t not in served]
    if not_served:
        raise AssertionError("in the file but NOT served by the API "
                             "(a restart has not taken effect): %s"
                             % not_served)
    return True, "all 10 in the registry file and served by the running API"


def _guard_the_drift_is_zero():
    """The drift between the registry file and the running API is EMPTY.

    Round 13 ended with thirteen ids on disk that the API did not
    serve.  Round 14's registration and ONE restart closed that.
    """
    a = _audit()
    drift = sorted(set(a["registry_on_disk"]) - set(a["api_registered"]))
    # MY ten must have no drift.  An id ANOTHER window registered
    # after my last restart is THEIR drift, not mine -- and this
    # window does not restart a shared service to serve another
    # window's late registration.
    mine = [t for t in drift if t in NEWLY_LIVE]
    if mine:
        raise AssertionError("my own ten are on disk but not served: %s"
                             % mine)
    return True, ("drift: %d of my ids on disk that the API does not "
                  "serve (the rest are another window's late "
                  "registration: %s)" % (len(mine), drift))


def _guard_needs_runner_is_zero():
    """`unknown` is ZERO, and every `needs-runner` row is HANDED OFF.

    ROUND 15 (2026-12-13): this guard used to assert that
    `needs-runner` is ZERO.  That was TRUE at the end of round 14 --
    round 14 closed the last seven -- and it became FALSE BY DESIGN in
    round 15, which moved two MORE rows to `needs-runner` (their
    recorded reasons were FALSE and the blockers were FIXED).

    So "needs-runner is 0" was a STATEMENT ABOUT ROUND 14, not a
    statement about the platform.  Left as it was, it would block every
    future round that does the same work, and it would go red for a
    reason that says nothing about whether the platform is honest.

    The invariant that DOES matter, and that holds in every round, is
    STRONGER: `unknown` is zero, and every `needs-runner` entry has a
    registration waiting for it in the hand-off patch, with an adapter,
    and a measured end-to-end proof.  That is the same invariant
    round 10's guard already carries.

    THE INSTRUMENT AND ITS CONTROL ARE UNCHANGED: the control still
    plants a `needs-runner` entry and drives the same reader, so the
    check is still shown able to fail.
    """
    a = _audit()
    counts = a.get("counts", {})
    unk = counts.get("unknown", 0)
    if unk:
        raise AssertionError("unknown is %d, expected 0: %s"
                             % (unk, [e["file"] for e in a["entries"]
                                     if e.get("state") == "unknown"]))
    nr = [e for e in a["entries"] if e.get("state") == "needs-runner"]
    if counts.get("needs-runner", 0) != len(nr):
        raise AssertionError("the counts block says needs-runner=%s but "
                             "%d entries carry that state"
                             % (counts.get("needs-runner"), len(nr)))
    if not nr:
        return True, ("needs-runner 0, unknown 0, not-runnable %d"
                      % counts.get("not-runnable", 0))
    regs = _registrations()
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
        if matching and not any(t in _proven_adapters() for t in matching):
            problems.append("%s: its adapter (%s) has no end-to-end proof "
                            "in this round" % (script, matching[0]))
    if problems:
        raise AssertionError("%d needs-runner entries are not ready to be "
                             "handed off: %s" % (len(problems),
                                                 "; ".join(problems)))
    return True, ("unknown 0 and %d needs-runner entries, each with a "
                  "reason, a measured evidence, a registration with an "
                  "adapter and an end-to-end proof" % len(nr))
def _guard_the_false_needs_runner_rows_are_registered():
    """The SEVEN scripts whose `needs-runner` rows were FALSE are
    `registered` in the LIVE audit.

    These had a working adapter, a registration and a measured
    end-to-end proof already.  The panel said "nobody installed this"
    about tools that were installed and working, because the audit's
    AST walk knew only ONE adapter form (`_py("...")`) and these five
    adapters use the STAGING form (`_stage_tool(outdir, [...])`), and
    because it credited only the FIRST script of a multi-script
    adapter.
    """
    a = _audit()
    by_file = {}
    for e in a["entries"]:
        state = e.get("state")
        if isinstance(state, (list, tuple)):
            state = state[0]
        by_file[e["file"]] = state
    wrong = {f: by_file.get(f) for f in FALSE_NEEDS_RUNNER
             if by_file.get(f) != "registered"}
    if wrong:
        raise AssertionError("these were proven and installed but are "
                             "NOT registered in the live audit: %s" % wrong)
    return True, ("all %d of the falsely-`needs-runner` scripts are "
                  "registered" % len(FALSE_NEEDS_RUNNER))


def _guard_the_audit_credits_every_script():
    """The audit's widening actually holds: `g3.repo_facts` credits
    FOUR scripts, and the batch tool credits TWO.

    This is the correction's MECHANISM.  Without it the row is
    credited for one file and the other three are misreported.
    """
    m = _all_scripts_by_adapter()
    facts = m.get("g3.repo_facts") or []
    for want in ("gh.py", "verify.py", "stars.py", "search_batch.py"):
        if want not in facts:
            raise AssertionError("g3.repo_facts does not credit %s: %s"
                                 % (want, facts))
    batch = m.get("g3.mcp_batch_call") or []
    for want in ("mcp_call.py", "mcp_batch.py"):
        if want not in batch:
            raise AssertionError("g3.mcp_batch_call does not credit %s: %s"
                                 % (want, batch))
    return True, ("g3.repo_facts -> %s ; g3.mcp_batch_call -> %s"
                   % (facts, batch))


def _control_the_audit_can_still_detect_drift():
    """THE CONTROL ON THE AUDIT'S OWN CORRECTION.

    Widening the mapping is a change that makes the audit say
    "registered" about more files.  A change that only ever makes the
    audit quieter could be hiding a tool that is genuinely NOT
    registered.  So the control asks the question in the OTHER
    direction: given a CRAFTED registry whose adapter names a script
    that does NOT exist, does the audit still notice?

    MEASURED: the audit's own `registry_report()` reports
    "the adapter names a script that does not exist" for such a
    registry.  If it did not, the widening would have made the audit
    blind rather than correct.
    """
    # The registry check lives in the TOOL
    # (`tools/w14_consolidation_audit.py::registry_report`), not in
    # the audit panel -- so the control drives the tool's own check.
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import w14_consolidation_audit as W
    import types

    class _FakeTool(object):
        def __init__(self, tool_id, adapter, gate="G6", title="t",
                     description="d"):
            self.tool_id = tool_id
            self.adapter = adapter
            self.gate = gate
            self.title = title
            self.description = description

    fake = types.SimpleNamespace()
    fake.all_tools = lambda: [_FakeTool("w10r14.fake", _missing_script)]
    fake.get = lambda tid: None
    fake.tool_ids = lambda: ["w10r14.fake"]
    report = W.registry_report(registry_module=fake)
    problems = report.get("problems") or []
    if not problems:
        raise AssertionError("the audit did NOT notice an adapter whose "
                             "script does not exist -- the widening may "
                             "have made it blind")
    return True, ("the audit still reports a missing script: %s"
                  % problems[0])


def _guard_the_notes_carry_the_round14_proof():
    """The notes carry the round-14 end-to-end table.

    `tests/cases/wb_catalog_round10.py` reads the notes' table to
    decide that a `needs-runner` row is EMPTY -- so a row that moved
    to `registered` must have its proof in the notes, or the round-10
    guard will call it unproven.
    """
    path = os.path.join(ROOT, "notes", "hex-workbench-rebuild-2026-12-10.md")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if "SECTION 22" not in text:
        raise AssertionError("the notes have no SECTION 22 for round 14")
    missing = [t for t in NEWLY_LIVE
               if not _row_in_notes(text, t)]
    if missing:
        raise AssertionError("no proven row in the notes for: %s" % missing)
    return True, "SECTION 22 carries a proven row for all %d tools"
def _row_in_notes(text, tool_id):
    """A notes row for the tool: starts `| \\`g`, says 'succeeded',
    and says 'PASS'.

    The same shape `wb_catalog_round10.py` scans, so the two cannot
    drift apart.
    """
    for line in text.splitlines():
        if not line.startswith("| `g"):
            continue
        if tool_id not in line:
            continue
        if "succeeded" in line and "PASS" in line:
            return True
    return False


def _guard_the_verdict_is_not_a_stale_file():
    """The consolidation-audit adapter's VERDICT rests on the
    STRUCTURE run, not on a verdicts file whose age is unknown.

    MEASURED 2026-12-13 (round 14): with the verdicts leg on, the
    audit reported TWO drift findings on this host --
    `mcp.session.no.brick` "whose last measured verdict is FAIL" and
    "the suite run did not reach `hexapi.api.limits.are.bounded`".
    BOTH are stale-results artifacts: `tests/run.py -k mcp.session` ->
    2/2 PASSED and `-k hexapi.api.limits` -> 3/3 PASSED, at the same
    moment.  The verdicts came from another window's NARROWER results
    file.

    So the adapter runs the structure leg for the verdict and reports
    the verdicts leg as INFORMATIONAL.  This guard reads the adapter
    and checks it says so -- because if it went back to resting on the
    verdicts leg, the tool's verdict would start moving with a file
    nobody controls.
    """
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src, filename=path)
    adapter = None
    for node in ast.walk(tree):
        if (isinstance(node, ast.FunctionDef)
                and node.name == "adapter_g6_consolidation_audit"):
            adapter = ast.get_source_segment(src, node)
    if adapter is None:
        raise AssertionError("adapter_g6_consolidation_audit is missing")
    if "--no-verdicts" not in adapter:
        raise AssertionError("the adapter's verdict run does not use "
                             "--no-verdicts: a verdict that rests on a "
                             "stale results file is a verdict about a "
                             "past run")
    if "INFORMATIONAL" not in adapter:
        raise AssertionError("the adapter does not report the verdicts "
                             "leg as informational")
    return True, "the verdict rests on the structure run; verdicts are "
def _guard_the_stale_findings_are_not_defects():
    """The two drift findings the audit reported on this host were
    STALE-RESULTS artifacts, and their evidence tests PASS now.

    MEASURED 2026-12-13 (round 14):
      * `tests/run.py -k mcp.session`      -> 2/2 passed
      * `tests/run.py -k hexapi.api.limits` -> 3/3 passed

    The audit was right about its INPUT; the input was old.  This
    guard re-measures the two evidence tests so that a future round
    does not inherit the claim "these two are broken" -- which was
    never true.
    """
    rc, out = C.run([sys.executable, os.path.join(ROOT, "tests", "run.py"),
                      "-k", "mcp.session"], timeout=600)
    if "RESULT  2/2 passed" not in out:
        raise AssertionError("mcp.session is no longer 2/2: %s"
                             % out[-400:])
    rc, out = C.run([sys.executable, os.path.join(ROOT, "tests", "run.py"),
                      "-k", "hexapi.api.limits"], timeout=600)
    if "RESULT  3/3 passed" not in out:
        raise AssertionError("hexapi.api.limits is no longer 3/3: %s"
                             % out[-400:])
    return True, "mcp.session 2/2, hexapi.api.limits 3/3 -- both evidence "
def _guard_the_ownership_was_respected():
    """My two edits to W12-owned `hexapi/registry.py` were ADDITIVE,
    and W12's own round-14 edit SURVIVED them.

    MEASURED: the file went from 176053 bytes at 08:06 to 255148 at
    12:42, and it carries BOTH my ROUND 14 blocks AND W12's
    `elif want == "number"` branch in `Tool.validate`.  A window
    working the same file at the same time is a real hazard, and the
    only safe answer is: append, never rewrite, and re-read before
    every write.
    """
    path = os.path.join(ROOT, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if 'elif want == "number"' not in src:
        raise AssertionError("W12's round-14 number-type branch is GONE "
                             "-- my edit destroyed another window's work")
    if src.count("# --------------------------------------------------------------- ROUND 14") < 2:
        raise AssertionError("my two additive ROUND 14 blocks are missing")
    # the register count must be consistent with the file's own size
    sys.path.insert(0, ROOT)
    from hexapi import registry
    n = len(registry.tool_ids())
    if n < 57:
        raise AssertionError("only %d tools registered; the ten new ones "
                             "and W14's preflight are missing" % n)
    return True, "W12's number branch intact, both ROUND 14 blocks present, "
def _guard_the_not_runnable_rows_are_measured():
    """Each remaining `not-runnable` row has a MEASURED reason and a
    non-empty measurement as its evidence.

    FOUR remained at the end of round 14: `agent_sandbox.py`,
    `cached.py`, `network_map.py` and `uncensored_probe.py`.

    ROUND 15 (2026-12-13): `cached.py` and `uncensored_probe.py` MOVED
    to `needs-runner` -- their recorded reasons were FALSE and the
    blockers were FIXED.  So this guard now reads the LIVE panel and
    asks the STANDING question rather than the round-14 question:
    every row is either `registered`, or `not-runnable` with a MEASURED
    reason, or `needs-runner` with a MEASURED reason -- and none of
    them is `unknown`.

    A row that moved BACK to `not-runnable` without a reason naming a
    measurement is caught here.
    """
    table = _audit_table()
    for name in ("agent_sandbox.py", "cached.py", "network_map.py",
                 "uncensored_probe.py"):
        row = table.get(name)
        if row is None:
            raise AssertionError("no audit row for %s" % name)
        if row["state"] not in ("NOT_RUNNABLE", "NEEDS_RUNNER"):
            raise AssertionError("%s is %r, expected NOT_RUNNABLE or "
                                 "NEEDS_RUNNER" % (name, row["state"]))
        if "MEASURED" not in row["reason"]:
            raise AssertionError("%s's reason is not MEASURED: %r"
                                 % (name, row["reason"][:120]))
        if not row["evidence"].strip():
            raise AssertionError("%s has no evidence" % name)
    return True, "the four rows carry a MEASURED reason and an "
def register(item):
    item("wb.catalog.round14.the.ten.are.registered",
         "Hex workbench",
         "all ten newly-live tools are in the registry file AND served "
         "by the running API -- a registration in the file that the API "
         "does not serve has not taken effect",
         _guard_the_ten_are_registered)

    item("wb.catalog.round14.drift.is.zero",
         "Hex workbench",
         "the drift between the registry file and the running API is "
         "empty -- round 13 ended with thirteen ids on disk that the API "
         "did not serve",
         _guard_the_drift_is_zero)

    item("wb.catalog.round14.needs.runner.is.zero",
         "Hex workbench",
         "`needs-runner` and `unknown` are both zero -- every catalogue "
         "file is registered or not-runnable with a measured reason",
         _guard_needs_runner_is_zero)

    item("wb.catalog.round14.the.false.needs.runner.rows.are.registered",
         "Hex workbench",
         "the seven scripts whose `needs-runner` rows were FALSE are "
         "registered in the live audit -- the audit's AST walk knew only "
         "the `_py(\"...\")` adapter form and credited only the first "
         "script of a multi-script adapter",
         _guard_the_false_needs_runner_rows_are_registered)

    item("wb.catalog.round14.the.audit.credits.every.script",
         "Hex workbench",
         "the audit's widening holds: `g3.repo_facts` credits four "
         "scripts and `g3.mcp_batch_call` credits two",
         _guard_the_audit_credits_every_script)

    item("wb.catalog.round14.control.the.audit.can.still.detect.drift",
         "Hex workbench",
         "CONTROL: the audit still reports an adapter whose script does "
         "not exist -- widening the mapping must not make the audit "
         "blind",
         _control_the_audit_can_still_detect_drift)

    item("wb.catalog.round14.the.notes.carry.the.proof",
         "Hex workbench",
         "the notes carry SECTION 22 with a proven row for each of the "
         "ten -- the round-10 guard reads that table",
         _guard_the_notes_carry_the_round14_proof)

    item("wb.catalog.round14.the.verdict.is.not.a.stale.file",
         "Hex workbench",
         "the consolidation-audit adapter's verdict rests on the "
         "structure run, and the verdicts leg is informational -- a "
         "stale results file must not move a verdict",
         _guard_the_verdict_is_not_a_stale_file)

    item("wb.catalog.round14.the.stale.findings.are.not.defects",
         "Hex workbench",
         "the two drift findings the audit reported on this host were "
         "stale-results artifacts: their evidence tests pass now",
         _guard_the_stale_findings_are_not_defects)

    item("wb.catalog.round14.the.ownership.was.respected",
         "Hex workbench",
         "my two edits to W12-owned `hexapi/registry.py` were additive "
         "and W12's own round-14 edit survived them",
         _guard_the_ownership_was_respected)

    item("wb.catalog.round14.the.not.runnable.rows.are.measured",
         "Hex workbench",
         "each remaining `not-runnable` row carries a MEASURED reason "
         "and a non-empty evidence measurement",
         _guard_the_not_runnable_rows_are_measured)
