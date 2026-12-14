#!/usr/bin/env python3
"""HEX API -- a FAILED job must say WHY, in the TOOL's own words.

THE DEFECT
----------
`hexapi/worker.py` built a failed job's result like this:

    result["error"] = "tool exited %s" % exit_code

The adapter's own error text was DISCARDED.  The adapter's `summary`
was carried, but an adapter that reports only "g3_claim_ledger exit=1"
and puts the reason in the tool's stderr says nothing about the
reason -- and the reason was only in the job's `stderr.txt` artifact,
which a reader of the job record cannot open casually.  In practice
the reason was lost.

MEASURED 2026-12-12, BEFORE the fix: a `g3.claim_ledger` job against a
claims file that is not JSON came back with

    "error": "tool exited 1"
    "summary": "g3_claim_ledger exit=1 ok=None {}"

and the actual cause -- `json.decoder.JSONDecodeError: Expecting value:
line 1 column 1 (char 0)` -- was nowhere in the result.

MEASURED 2026-12-12, AFTER the fix: the same job comes back with

    "error": "tool exited 1: ... json.decoder.JSONDecodeError: Expecting
               value: line 1 column 1 (char 0)"

WHAT THIS ITEM CHECKS
---------------------
Three layers, from the weakest to the strongest:

  1. The failure result's `error` CARRIES the reason, not just the
     exit code.
  2. The reason is the TOOL's own words -- a real crash, not a
     paraphrase.
  3. The `exit_code` and the result's SHAPE are UNCHANGED -- the fix is
     additive, so a consumer that reads `error` still gets a string and
     a consumer that ignores the new keys is unaffected.

And the job must fail AT ALL: a check on a job that succeeded would
prove nothing about the failure path.

Related: [[a-failed-gate-is-not-a-measurement]],
[[hex-api-timeout-must-kill-the-tree]].
"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import registry, worker   # noqa: E402

#: The tool used for the live job.  It is NOT sandboxed (it reads the
#: analyst's own decompiled tree, not attacker content), so the test
#: needs no container and no network -- it is hermetic and fast.
TOOL_ID = "g3.claim_ledger"

#: The tool's own crash message.  This is what must reach the result.
THE_REASON = "JSONDecodeError"


def register(item):
    item("hexapi.worker.failure.says.why", "Hex API",
         "a failed job's error carries the TOOL's own reason, not just "
         "the exit code -- and the exit code and the result's shape are "
         "unchanged",
         worker_failure_says_why)
    item("hexapi.worker.failure.says.why.control", "Hex API",
         "the failure-text check is not vacuous: with the worker's "
         "error-text surfacing reverted in a COPY the same job loses the "
         "reason",
         worker_failure_says_why_control)


def _make_case(store, tmp):
    """A case with a real target and a claims file that is not JSON."""
    tgt = os.path.join(tmp, "decompiled")
    os.makedirs(tgt, exist_ok=True)
    with open(os.path.join(tgt, "a.py"), "w", encoding="utf-8") as fh:
        fh.write("def f():\n    return 1\n")
    bad = os.path.join(tmp, "bad-claims.json")
    with open(bad, "w", encoding="utf-8") as fh:
        fh.write("this is not json at all\n")
    case = store.create_case("worker failure text", notes="",
                             target={"path": tgt, "name": "decompiled"})
    return case, bad


def _run_one(store, tmp, request_id):
    """Submit and run the failing job.  Returns (state, result)."""
    case, bad = _make_case(store, tmp)
    job, _created = store.submit_job(request_id, case["id"], TOOL_ID,
                                      {"claims": bad})
    arts = os.path.join(tmp, "artifacts")
    os.makedirs(arts, exist_ok=True)
    state, result, _arts = worker.run_job(store, job, arts)
    return state, result


def worker_failure_says_why():
    """The failure result carries the reason."""
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r6-worker-") as tmp:
        from hexapi.store import Store
        store = Store(os.path.join(tmp, "hex.db"))
        state, result = _run_one(store, tmp, "w12r6-fail-1")

    lines.append("  the job's state: %s" % state)
    lines.append("  the result's error: %r" % str(result.get("error"))[:220])
    lines.append("  the result's summary: %r" % str(result.get("summary"))[:120])
    lines.append("  the result's keys: %s" % ", ".join(sorted(result)))

    # 1. the job must FAIL -- a check on a success would prove nothing
    if state != worker.JOB_FAILED:
        problems.append("the job did not fail (state=%r) -- the failure "
                        "path was not exercised" % state)

    # 2. the error must CARRY the reason, not just the exit code
    err = str(result.get("error") or "")
    if not err.strip():
        problems.append("the failure carries no error text at all")
    elif err == "tool exited %s" % result.get("exit_code"):
        problems.append("the failure is only the bare exit code -- the "
                        "adapter's own text was discarded: %r" % err)
    elif THE_REASON not in err:
        problems.append("the failure carries text, but not the TOOL's "
                        "own reason (expected %r in the error): %r"
                        % (THE_REASON, err[:200]))
    else:
        lines.append("    -> the failure carries the tool's own reason")

    # 3. the text must be BOUNDED and free of control characters
    from hexapi.worker import ERROR_TEXT_LIMIT
    if len(err) > ERROR_TEXT_LIMIT + 120:
        problems.append("the failure text is unbounded (%d characters)"
                        % len(err))
    if any(ch in err for ch in ("\x00", "\x1b", "\r")):
        problems.append("the failure text carries a control character")
    lines.append("  the failure text is %d characters (limit %d plus room "
                 "for the prefix)" % (len(err), ERROR_TEXT_LIMIT))

    # 4. the exit code is UNCHANGED and the shape is BACKWARD COMPATIBLE
    if result.get("exit_code") is None:
        problems.append("the failure carries no exit_code")
    for key in ("tool_id", "gate", "exit_code", "elapsed_s", "summary",
                "stdout_bytes", "stderr_bytes", "params", "target",
                "worker", "error"):
        if key not in result:
            problems.append("the failure result lost the key %r -- the "
                            "shape changed" % key)
    lines.append("  the shape's original keys are all present: %s"
                 % ", ".join(sorted(k for k in result
                                   if k not in ("adapter_summary",
                                                "tool_stderr_tail",
                                                "timed_out"))))

    # 5. the tool's own tail is ALSO carried under its own key, so the
    #    reader loses nothing whichever source won.
    tail = str(result.get("tool_stderr_tail") or "")
    if THE_REASON not in tail:
        problems.append("the tool's own stderr tail was not carried "
                        "separately: %r" % tail[:160])
    else:
        lines.append("  the tool's own stderr tail is carried separately")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def worker_failure_says_why_control():
    """The check must be ABLE to fail: revert the surfacing and it must.

    The mutation is applied to a **COPY** of the worker.  The shared
    worker is never modified, because another window may be running a
    job through it.
    """
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r6-worker-control-") as tmp:
        tree = os.path.join(tmp, "platform")
        os.makedirs(tree)
        shutil.copytree(os.path.join(BASE, "hexapi"),
                        os.path.join(tree, "hexapi"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        # The copied package needs its SIBLINGS to be importable: the
        # registry loads `hexapi/router_rule.py`, which imports
        # `tools/local_model_router.py` at registration time.  Without
        # them the copied registry cannot register anything, and the
        # control would fail for the wrong reason.
        #
        # Only the TOOL FILES are copied -- not the whole `tools/`
        # tree.  MEASURED 2026-12-12: copying the tree whole carries
        # `tools/jadx/lib/jadx-1.5.7-all.jar` (a 100 MB+ jar) and the
        # G4 sub-tree with it, and the copy landed in the system temp
        # filesystem -- which had 2.1 GB free under four concurrent
        # suite instances -- so the copy died with `Disk quota
        # exceeded` and the control FAILED for a reason that has
        # nothing to do with what it measures.  The registry imports
        # ONE tool module at registration time; copying the `.py`
        # files is enough.
        tools_dst = os.path.join(tree, "tools")
        os.makedirs(tools_dst, exist_ok=True)
        for name in os.listdir(os.path.join(BASE, "tools")):
            if name.endswith(".py"):
                shutil.copy(os.path.join(BASE, "tools", name),
                            os.path.join(tools_dst, name))
        worker_path = os.path.join(tree, "hexapi", "worker.py")
        with open(worker_path, encoding="utf-8") as fh:
            src = fh.read()

        mutated, n = _revert(src)
        if n != 1:
            lines.append("VIOLATION: the mutation did not apply -- found "
                         "%d places to revert, expected 1" % n)
            return False, "\n".join(lines)
        with open(worker_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)

        # The INSTRUMENT, against the mutated copy: the same job must
        # lose the reason.  The copy is run in a SUBPROCESS with the
        # copy's tree first on its path, so `import hexapi` -- both the
        # relative imports inside the package and the absolute
        # `from hexapi import router_rule` inside the registry -- resolve
        # to the COPY.  In-process this could not be arranged safely:
        # the name `hexapi` is already bound to the shared package, and
        # a second binding of the same name would silently run the
        # shared worker instead of the mutated one.
        probe = os.path.join(tmp, "probe.py")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write(_PROBE_SRC)
        env = dict(os.environ)
        env["PYTHONPATH"] = tree + os.pathsep + env.get("PYTHONPATH", "")
        import subprocess
        proc = subprocess.run([sys.executable, probe], cwd=tree, env=env,
                              capture_output=True, text=True, timeout=180)
        out = (proc.stdout or "") + (proc.stderr or "")
        lines.append("  the mutated copy's probe: rc=%d" % proc.returncode)
        if proc.returncode != 0:
            lines.append("  the probe said: %s" % out.strip()[:600])
            problems.append("VIOLATION: the mutated copy's probe did not "
                            "run: %s" % out.strip()[:300])
        else:
            state, err = [ln.strip() for ln in out.strip().splitlines()[-2:]]
            lines.append("  in the mutated copy: state=%s error=%r"
                         % (state, err[:120]))
            if "JSONDecodeError" in err:
                problems.append("CONTROL FAILED: the mutated worker still "
                                "carries the tool's reason, so the main "
                                "item's check cannot tell the two apart")
            elif err != 'tool exited %s' % err.split()[-1]:
                problems.append("CONTROL FAILED: the mutated worker's error "
                                "is not the bare exit code either: %r" % err)
            else:
                lines.append("    -> the mutated worker reports only the "
                             "bare exit code, so the main item's check "
                             "bites")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _revert(src):
    """Put the bare-exit-code error back, and return (src, count).

    The mutation is applied to the error assignment itself, so it
    removes the surfacing exactly as it was before the fix: the error
    is the bare exit code.
    """
    old = '''            result["error"] = ("tool exited %s" % exit_code
                               if not detail
                               else "tool exited %s: %s"
                               % (exit_code, _bounded(detail)))'''
    new = '''            result["error"] = "tool exited %s" % exit_code'''
    if old not in src:
        return src, 0
    return src.replace(old, new), 1


#: The probe that runs INSIDE the mutated tree.  It builds the same
#: failing job and prints two lines: the state and the error.  It is
#: written to a file rather than imported, because the whole point is
#: that the copy's OWN package is imported -- not the shared one.
_PROBE_SRC = '''
import os, sys, tempfile
sys.path.insert(0, os.getcwd())
from hexapi import worker
from hexapi.store import Store

tmp = tempfile.mkdtemp(prefix="w12r6-probe-")
tgt = os.path.join(tmp, "decompiled")
os.makedirs(tgt)
open(os.path.join(tgt, "a.py"), "w").write("def f():\\n    return 1\\n")
bad = os.path.join(tmp, "bad-claims.json")
open(bad, "w").write("this is not json at all\\n")

store = Store(os.path.join(tmp, "hex.db"))
case = store.create_case("probe", notes="", target={"path": tgt, "name": "t"})
job, _ = store.submit_job("probe-req-1", case["id"], "g3.claim_ledger",
                           {"claims": bad})
arts = os.path.join(tmp, "arts")
os.makedirs(arts)
state, result, _arts = worker.run_job(store, job, arts)
print(state)
print(result.get("error"))
'''
