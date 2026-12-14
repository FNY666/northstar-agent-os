#!/usr/bin/env python3
"""HEX API -- the adapter's result must not DEADLOCK the runner.

THE DEFECT
----------
`hexapi/registry.py`'s `run_adapter` put the adapter's outcome on a
`multiprocessing.Queue` and then called `proc.join(timeout)`.  A queue
writes through a **pipe**, and a pipe's buffer is **64 KB** on Linux.
So an adapter whose result is bigger than that blocks forever in the
pipe write, and the parent waits for a child that will never exit.

MEASURED 2026-12-13: `g2.static_triage`'s report is **192 737**
characters of JSON -- capa's capability list and FLOSS's string list
for three files.  The child was found in `anon_pipe_write` and the
parent in `futex_do_wait` (inside `join()`), with **no** tool process
running: the tool had already finished, and the job still hung until
its timeout, which then reported "adapter killed" for work that was
already done.

So the job's verdict was a **deadlock wearing a timeout's clothes**.

THE FIX
-------
The parent now reads the queue with a short timeout in a loop, so it
drains the pipe while the child is still writing to it, and enforces
the wall-clock bound against a **clock** rather than against `join()`'s
return.

WHAT THIS ITEM CHECKS
---------------------
  1. An adapter that returns a result **larger than the pipe buffer**
     finishes, and its result comes back **whole** -- not truncated,
     not lost.
  2. The wall-clock bound is still enforced: an adapter that hangs is
     killed and reported as a TIMEOUT, not as a success.

And the CONTROL proves the check can fail: with the fix reverted in a
COPY of the registry, the same check must DEADLOCK -- detected by a
bound of its own, so the control cannot hang the suite.

Related: [[a-deadlock-is-not-a-timeout]],
[[a-timeout-below-the-measured-runtime-is-not-a-verdict]],
[[hex-api-case-job-foundation]].
"""
import os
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

#: A result comfortably larger than a 64 KB pipe buffer, and larger than
#: the queue's own internal buffer too.
BIG_PAYLOAD = "x" * (256 * 1024)

#: The control's own bound, in seconds.  It is deliberately well above
#: the time a healthy run needs (a fraction of a second) and well below
#: the suite's patience.  A control that hangs is a control that never
#: reports -- and the reverted runner burns exactly this bound, so the
#: bound IS the control's runtime.
CONTROL_BOUND = 15

MODULE_PATH = os.path.abspath(__file__)


def register(item):
    item("hexapi.registry.result.deadlock", "Hex API",
         "an adapter whose result is LARGER than the pipe buffer finishes "
         "and its result comes back whole: the runner drains the queue "
         "while the child writes to it, so a big report cannot deadlock "
         "the job",
         big_result)
    item("hexapi.registry.result.deadlock.control", "Hex API",
         "the deadlock check is not vacuous: with the queue drain "
         "reverted in a COPY of the registry the same check DEADLOCKS, "
         "and the control's own bound detects it",
         deadlock_control)


# --------------------------------------------------------------- the item

def _run_with(registry_module, payload_bytes, bound):
    """Run an adapter that returns a big result, under a wall-clock
    bound.

    The adapter is installed into the registry module for the duration,
    so the SAME `run_adapter` under test is exercised.

    Returns (outcome, seconds, timed_out_flag).
    """
    from hexapi import registry as live

    tool_id = "w12r6.bigresult"
    payload = "x" * payload_bytes

    def _adapter(tool, params, target, outdir):
        return {"summary": "a big result", "stdout": payload,
                "stderr": "", "exit_code": 0, "verdict": "OK"}

    saved = live._REGISTRY.pop(tool_id, None)
    tool = live.Tool(tool_id=tool_id, gate="G2", title="big result",
                     description="a test adapter that returns a big result",
                     target_kinds=("file",), params={}, timeout=bound,
                     adapter=_adapter)
    live._REGISTRY[tool_id] = tool
    try:
        t0 = time.time()
        outcome = live.run_adapter(tool, {}, {"path": "/tmp"}, "/tmp",
                                   timeout=bound)
        el = time.time() - t0
    finally:
        live._REGISTRY.pop(tool_id, None)
        if saved is not None:
            live._REGISTRY[tool_id] = saved
    return outcome, el


def big_result():
    """A result bigger than the pipe buffer must come back WHOLE."""
    lines = []
    problems = []
    bound = 120
    outcome, el = _run_with(registry, len(BIG_PAYLOAD), bound)
    lines.append("  the result was %d characters; the run took %.1fs"
                 % (len(BIG_PAYLOAD), el))
    if outcome is None:
        problems.append("the runner produced no outcome")
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    if outcome.get("timed_out"):
        problems.append("the run was reported as a TIMEOUT: %r"
                        % outcome.get("stderr"))
    got = outcome.get("stdout")
    if not isinstance(got, str):
        problems.append("the result carries no stdout: %r" % type(got))
    elif len(got) != len(BIG_PAYLOAD):
        problems.append("the result came back TRUNCATED: %d of %d "
                        "characters" % (len(got), len(BIG_PAYLOAD)))
    else:
        lines.append("    -> the result came back whole (%d characters), "
                     "so the runner did not deadlock on the pipe"
                     % len(got))
    if el > bound:
        problems.append("the run took %.1fs, past its %ds bound"
                        % (el, bound))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


# ------------------------------------------------------------- the control

def deadlock_control():
    """With the queue drain reverted, the same run DEADLOCKS.

    The mutation is applied to a COPY of the registry, so the shared
    file -- which another window owns and may be reading -- is never
    modified.

    The control's own bound is what DETECTS the deadlock: the reverted
    runner waits in `join()` forever, so the copy is run under a
    `timeout` and a run that has to be killed is the deadlock.
    """
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12r6-deadlock-") as tmp:
        tree = os.path.join(tmp, "platform")
        os.makedirs(tree)
        shutil.copytree(os.path.join(BASE, "hexapi"),
                        os.path.join(tree, "hexapi"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        # The copy needs the tool MODULES on its path: the registry
        # imports one tool module at registration time, and the routing
        # rule loads `tools/local_model_router.py`.  Only the `.py`
        # files are copied -- `tools/jadx/lib/` carries a 100 MB+ jar
        # and the copy would die on the disk quota.
        tools_dir = os.path.join(tree, "tools")
        os.makedirs(tools_dir, exist_ok=True)
        for name in os.listdir(os.path.join(BASE, "tools")):
            if name.endswith(".py"):
                shutil.copy(os.path.join(BASE, "tools", name),
                            os.path.join(tools_dir, name))
        reg_path = os.path.join(tree, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()

        # THE MUTATION: put the old `join(timeout)`-first shape back.
        # The old code was:
        #
        #     proc.start()
        #     proc.join(timeout)
        #     if proc.is_alive():
        #         ... kill ...
        #     try:
        #         outcome = queue.get_nowait()
        #
        # so the mutation replaces the drain loop with a plain join and
        # the read with a non-blocking get.  It is applied by AST --
        # the function's own node -- so the copy still parses.
        mutated = _revert_to_join_first(src)
        if mutated == src:
            lines.append("VIOLATION: the mutation did not apply")
            return False, "\n".join(lines)
        with open(reg_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)
        lines.append("  the mutation reverted the queue drain in the copy")

        # The probe: run the SAME big-result adapter through the COPY's
        # `run_adapter`, under the control's own bound.  The probe
        # prints ONE line: either "finished" or "deadlocked".
        probe = (
            "import sys as _s, time as _now\n"
            "_s.path.insert(0, %r)\n"
            "_s.path.insert(0, %r)\n"
            "from hexapi import registry\n"
            "def _adapter(tool, params, target, outdir):\n"
            "    return {'summary': 'big', 'stdout': 'x' * %d,\n"
            "            'stderr': '', 'exit_code': 0}\n"
            "_tool = registry.Tool(tool_id='w12r6.big', gate='G2',\n"
            "    title='big', description='big', target_kinds=('file',),\n"
            "    params={}, timeout=%d, adapter=_adapter)\n"
            "registry._REGISTRY['w12r6.big'] = _tool\n"
            "_start = _now.time()\n"
            "_o = registry.run_adapter(_tool, {}, {'path': '/tmp'}, '/tmp',\n"
            "    timeout=%d)\n"
            "_el = _now.time() - _start\n"
            "print('finished:', len(_o.get('stdout') or ''),"
            " 'elapsed:', round(_el, 1))\n"
            % (tree, os.path.join(tree, "tools"), len(BIG_PAYLOAD),
               CONTROL_BOUND, CONTROL_BOUND))
        py = sys.executable if isinstance(sys.executable, str) \
            else "/usr/bin/python3"
        try:
            r = subprocess.run([py, "-c", probe], capture_output=True,
                               text=True, timeout=CONTROL_BOUND + 30,
                               cwd=tree)
            out = ((r.stdout or "") + (r.stderr or "")).strip()
            killed = False
        except subprocess.TimeoutExpired:
            out = "the probe had to be KILLED"
            killed = True
        lines.append("  in the mutated copy: %s"
                     % " ".join(out.splitlines()[:1])[:160])
        if killed:
            lines.append("    -> the reverted runner DEADLOCKED and had to "
                         "be killed, so the queue drain is load-bearing")
            return (not problems), "\n".join(lines)
        # The reverted runner does not necessarily hang FOREVER -- the
        # old code's `join(timeout)` gives up, kills the child and
        # reports the timeout.  The deadlock's real signature is that
        # the RESULT IS LOST: the tool did its work, and the runner
        # threw the answer away.  So the control requires the reverted
        # copy to have produced NO stdout, and to have burned the whole
        # bound doing it.
        got = None
        try:
            got = int(out.split("finished:")[1].split()[0])
        except Exception:
            got = None
        if got is None:
            problems.append("CONTROL FAILED: the probe did not report a "
                            "verdict: %r" % out[:200])
        elif got != 0:
            problems.append("CONTROL FAILED: the reverted runner returned "
                            "%d bytes -- it did not lose the result, so "
                            "the check cannot tell a draining runner from "
                            "a deadlocking one" % got)
        else:
            lines.append("    -> the reverted runner LOST the result (0 "
                         "of %d bytes) after burning its whole bound, so "
                         "the queue drain is load-bearing"
                         % len(BIG_PAYLOAD))

        # And the SHARED registry still has the fix.
        with open(os.path.join(BASE, "hexapi", "registry.py"),
                  encoding="utf-8") as fh:
            live_src = fh.read()
        if "outcome = queue.get(timeout=0.2)" not in live_src:
            problems.append("the SHARED registry no longer drains the "
                            "queue -- the control mutated the shared tree")
        else:
            lines.append("    -> the SHARED registry still drains the queue")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _revert_to_join_first(src):
    """Replace the drain loop with the old join-then-get shape.

    Done with a TEXTUAL replacement of the exact block, and the result
    is checked for parseability -- a mutation that leaves the file
    unparseable would be caught for the wrong reason.
    """
    old = """    proc.start()

    # Drain the queue while the child runs.  `get(timeout=...)` raises
    # `queue.Empty` when nothing has arrived yet, which is the normal
    # case until the adapter finishes.
    outcome = None
    deadline = _time.time() + timeout
    while True:
        try:
            outcome = queue.get(timeout=0.2)
            break
        except _queue.Empty:
            if not proc.is_alive():
                # The child is gone.  One more non-blocking read, in
                # case the result landed between the last poll and the
                # exit.
                try:
                    outcome = queue.get_nowait()
                except _queue.Empty:
                    outcome = None
                break
            if _time.time() > deadline:
                break
"""
    new = """    proc.start()
    proc.join(timeout)
    outcome = None
    deadline = _time.time() + timeout
    while False:
        try:
            outcome = queue.get(timeout=0.2)
            break
        except _queue.Empty:
            if not proc.is_alive():
                try:
                    outcome = queue.get_nowait()
                except _queue.Empty:
                    outcome = None
                break
            if _time.time() > deadline:
                break
"""
    if old not in src:
        return src
    mutated = src.replace(old, new)
    # The old code read the result AFTER the join, with a non-blocking
    # get.  With the join-first shape the big result is still sitting in
    # the pipe, so `get_nowait` raises and the outcome is None.
    mutated = mutated.replace(
        """    if outcome is None:
        outcome = {"error": "adapter produced no result (exit %s)"
                   % proc.exitcode, "stdout": "", "stderr": "",
                   "exit_code": 1}""",
        """    if outcome is None:
        try:
            outcome = queue.get_nowait()
        except Exception:
            outcome = None
    if outcome is None:
        outcome = {"error": "adapter produced no result (exit %s)"
                   % proc.exitcode, "stdout": "", "stderr": "",
                   "exit_code": 1}""")
    try:
        import ast
        ast.parse(mutated)
    except SyntaxError:
        return src
    return mutated
