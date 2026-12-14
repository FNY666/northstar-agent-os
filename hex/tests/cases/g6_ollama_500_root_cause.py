#!/usr/bin/env python3
"""G6 -- the Ollama HTTP 500 diagnosis: does it have teeth?

The gap is a DIAGNOSIS, so a test that only checks the tool's happy
path proves nothing: the tool would "confirm" a cause it never
observed.  These items therefore attack the three links of the causal
chain separately:

  link 1  the short-timeout request answered 500;
  link 2  the server LOGGED that it aborted because the client closed
          the connection (so the 500 is a cancellation, not a fault);
  link 3  the same request with a timeout above the measured runtime
          answered 200 (so the endpoint recovers when you wait).

Each link gets a mutation that REMOVES it, and the mutated tool must
then FAIL to confirm.  A mutation that leaves the tool still confirming
is a DEAD TEETH and fails this item.

The control for each mutation is the SAME snippet run against the
UNMUTATED module, which must CONFIRM.  A control that does not
confirm means the snippet is not measuring what it claims to.

Convention (as established for the other G3/G6 items): a snippet exits
0 when it DETECTS the defect (the property is gone) and non-zero when
the property still holds.  So the CONTROL must exit NON-ZERO.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

#: The tool module.  Imported under an explicit name, because this
#: test file's basename must not shadow it (tests/cases is on sys.path,
#: so a same-named file here would win the import).
import g6_ollama_500_diagnosis as diag   # noqa: E402


# ---------------------------------------------------------------------
# the snippets
# ---------------------------------------------------------------------

#: Link 1.  A tool that never saw a 500 must not confirm the
#: client-closed cause.
SNIP_REPRO = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

# The tool's own rule, asked directly: with NO 500 in the server's
# access log, the client-closed cause must not be confirmed.
cause, ok = d.verdict(None, True, True, 100.0, 50, 300,
                      server_500=False, client_timed_out=True)
if ok:
    print("DEFECT: the tool CONFIRMED the client-closed cause even "
          "though the server's log recorded no 500")
    sys.exit(0)
# And with a 500 but no client timeout, it must not confirm either.
cause, ok = d.verdict(500, True, True, 100.0, 50, 300,
                      server_500=True, client_timed_out=False)
if ok:
    print("DEFECT: the tool CONFIRMED the client-closed cause even "
          "though the CLIENT never timed out")
    sys.exit(0)
print("ok: link 1 holds -- a 500 without a client timeout is not confirmed")
sys.exit(1)
'''

#: Link 2.  A 500 that the server did NOT log as a client-closed
#: cancellation is a DIFFERENT fault and must not be confirmed.
SNIP_LOG = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

# Neither an abort line NOR a duration matching the client's timeout:
# the 500 has another cause.
cause, ok = d.verdict(None, False, True, 100.0, 50, 300,
                      server_duration=None, client_timeout=25.0,
                      server_500=True, client_timed_out=True)
if ok:
    print("DEFECT: the tool CONFIRMED the client-closed cause even "
          "though the server showed neither an abort nor a matching "
          "duration")
    sys.exit(0)
print("ok: link 2 holds -- a 500 with no abort evidence is not confirmed")
sys.exit(1)
'''

#: Link 3.  A 500 that does not RECOVER when the wait is long enough is
#: not a timeout problem.
SNIP_RECOVERY = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

cause, ok = d.verdict(None, True, False, 100.0, 50, 300,
                      server_500=True, client_timed_out=True)
if ok:
    print("DEFECT: the tool CONFIRMED the client-closed cause even "
          "though the endpoint did not answer 200 with a long timeout")
    sys.exit(0)
print("ok: link 3 holds -- a failure to recover is not confirmed")
sys.exit(1)
'''

#: The derivation.  A timeout below the runtime it bounds is a
#: self-inflicted failure, so the derived timeout must be ABOVE the
#: measured runtime for the requested length.
SNIP_TIMEOUT = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

# 1.0 s/token, 400 tokens -> 400 s of runtime.  The derived timeout
# must be strictly ABOVE that, and the floor must not be what saves it.
runtime = 400.0
t = d.derived_timeout(1.0, 400)
if t <= runtime:
    print("DEFECT: the derived timeout %r is not above the measured "
          "runtime %r s" % (t, runtime))
    sys.exit(0)
print("ok: the derived timeout %r is above the measured runtime" % (t,))
sys.exit(1)
'''

#: The platform client must derive its timeout the same way.
SNIP_LMTIMEOUT = r'''
import sys
sys.path.insert(0, __TOOLS__)
import local_model

runtime = 400.0
t = local_model.derive_timeout_from_rate(1.0, 400)
if t <= runtime:
    print("DEFECT: local_model's derived timeout %r is not above the "
          "measured runtime %r s" % (t, runtime))
    sys.exit(0)
print("ok: local_model's derived timeout %r is above the runtime" % (t,))
sys.exit(1)
'''

#: The CLI's timeout argument.  A digit must become a NUMBER and
#: "auto" must become the sentinel -- a string "1" handed to urllib is
#: a silent failure that only shows up as a type error deep inside.
SNIP_TIMEOUTARG = r'''
import sys
sys.path.insert(0, __TOOLS__)
import local_model

if local_model._timeout_arg("1") != 1:
    print("DEFECT: _timeout_arg('1') returned %r, not the integer 1"
          % (local_model._timeout_arg("1"),))
    sys.exit(0)
if local_model._timeout_arg("auto") != "auto":
    print("DEFECT: _timeout_arg('auto') did not return the auto sentinel")
    sys.exit(0)
try:
    local_model._timeout_arg("soon")
except Exception:
    pass
else:
    print("DEFECT: _timeout_arg accepted a non-numeric timeout")
    sys.exit(0)
print("ok: the timeout argument parses to a number or the sentinel")
sys.exit(1)
'''

#: A model-load failure is a DIFFERENT cause with a different fix.
SNIP_LOADFAIL = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

cause, ok = d.verdict(None, True, True, 100.0, 50, 300,
                      server_500=True, client_timed_out=True,
                      load_failed=True)
if ok:
    print("DEFECT: the tool CONFIRMED the client-closed cause for a "
          "MODEL-LOAD failure, which has a different fix")
    sys.exit(0)
print("ok: a load failure is not confirmed as the client's timeout")
sys.exit(1)
'''

#: The log diff.  The server log is a TAIL, so the new lines must be
#: found by set difference, not by slicing at the previous length.
SNIP_LOGDIFF = r'''
import sys
sys.path.insert(0, __TOOLS__)
import g6_ollama_500_diagnosis as d

# The log is a TAIL, so the newest lines are at the END and the old
# ones may have scrolled off the front.  After the request the tail is
# ["d", "e", "f", "g"]: "d", "e" and "f" are new lines, and slicing at
# the previous length would lose them.
before = ["a", "b", "c"]
after = ["d", "e", "f", "g"]
new = d.new_log_lines(before, after)
for want in ("d", "e", "f", "g"):
    if want not in new:
        print("DEFECT: the log diff lost the new line %r (got %r)"
              % (want, new))
        sys.exit(0)
print("ok: the log diff found exactly the new lines")
sys.exit(1)
'''


# ---------------------------------------------------------------------
# the runner
# ---------------------------------------------------------------------

def _run_in(mods, snippet, timeout=600):
    """Run a snippet against a COPY of tools/ with mutations applied.

    Returns (rc, out).  rc == 2 means the mutation text was not found,
    so the mutation did not apply -- which is a FAILURE of the item,
    never a pass.
    """
    scratch = tempfile.mkdtemp(prefix="w14-g6500-")
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copy(os.path.join(TOOLS, name),
                            os.path.join(scratch, name))
        for rel, old, new in mods:
            path = os.path.join(scratch, rel)
            if not os.path.exists(path):
                return 2, "no such file in the scratch copy: %s" % rel
            with open(path) as fh:
                text = fh.read()
            if old not in text:
                return 2, ("the mutation target was NOT FOUND in %s:\n%r"
                           % (rel, old[:120]))
            with open(path, "w") as fh:
                fh.write(text.replace(old, new, 1))
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        p = subprocess.run([sys.executable, "-c",
                                snippet.replace("__TOOLS__",
                                              repr(scratch))],
                           capture_output=True, text=True, timeout=timeout,
                           cwd=scratch, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


#: (name, snippet, mutation) for each tooth.  The mutation is
#: (file, old text, new text).
TEETH = [
    ("link1: a non-500 reproduction is not confirmed", SNIP_REPRO,
     ("g6_ollama_500_diagnosis.py",
      '    if not server_500:',
      '    if False:')),
    ("link2: a 500 without the client-closed log line is not confirmed",
     SNIP_LOG,
     ("g6_ollama_500_diagnosis.py",
      '    if not (client_closed or duration_match):',
      '    if False:')),
    ("link3: a failure to recover is not confirmed", SNIP_RECOVERY,
     ("g6_ollama_500_diagnosis.py",
      '    if not recovery_ok:',
      '    if False:')),
    ("the derived timeout is above the measured runtime", SNIP_TIMEOUT,
     ("g6_ollama_500_diagnosis.py",
      '    return max(floor, seconds_per_token * requested_tokens * safety)',
      '    return max(floor, seconds_per_token * requested_tokens)')),
    ("local_model: the derived timeout is above the measured runtime",
     SNIP_LMTIMEOUT,
     ("local_model.py",
      '    return max(floor, seconds_per_token * requested_tokens * safety)',
      '    return max(floor, seconds_per_token * requested_tokens)')),
    ("the CLI timeout argument parses to a number or the sentinel",
     SNIP_TIMEOUTARG,
     ("local_model.py",
      '    text = str(value).strip()\n'
      '    if text == AUTO:\n'
      '        return AUTO\n'
      '    try:\n'
      '        return int(text)',
      '    text = str(value).strip()\n'
      '    if text == AUTO:\n'
      '        return AUTO\n'
      '    try:\n'
      '        return text')),
    ("a model-load failure is not confirmed as the client's timeout",
     SNIP_LOADFAIL,
     ("g6_ollama_500_diagnosis.py",
      '    if load_failed:',
      '    if False:')),
    ("the log diff finds the new lines", SNIP_LOGDIFF,
     ("g6_ollama_500_diagnosis.py",
      '    seen = set(before or [])\n'
      '    return [l for l in (after or []) if l not in seen]',
      '    n = len(before or [])\n'
      '    return list((after or [])[n:])')),
]


def _check_teeth():
    """Every tooth must bite, and every control must hold."""
    problems = []
    for label, snippet, mutation in TEETH:
        rel, old, new = mutation
        # -- the MUTANT: the snippet must exit 0 (defect detected).
        rc, out = _run_in([mutation], snippet)
        if rc == 2:
            problems.append("%s: the mutation did not apply: %s"
                            % (label, out.strip()))
            continue
        if rc != 0:
            problems.append(
                "%s: DEAD TEETH -- the mutated tool still satisfies the "
                "property, so the mutation proves nothing (rc=%s)\n%s"
                % (label, rc, out.strip()[:600]))
        # -- the CONTROL: the same snippet vs. the UNMUTATED module
        #    must exit NON-ZERO (the property holds).
        rc, out = _run_in([], snippet)
        if rc == 2:
            problems.append("%s: the control did not run: %s"
                            % (label, out.strip()))
            continue
        if rc == 0:
            problems.append(
                "%s: THE CONTROL FAILED -- the snippet DETECTED the defect "
                "on the UNMUTATED module, so it is not measuring what it "
                "claims (rc=0)\n%s" % (label, out.strip()[:600]))
    return problems


def _check_verdict_states():
    """The verdict's three negative branches must be INCONCLUSIVE."""
    d = diag
    problems = []
    cases = [
        (dict(repro_http=None, client_closed=True, recovery_ok=True,
              server_500=False, client_timed_out=True),
         "no 500 in the server's log"),
        (dict(repro_http=None, client_closed=True, recovery_ok=True,
              server_500=True, client_timed_out=False),
         "a 500 the client never timed out on"),
        (dict(repro_http=None, client_closed=False, recovery_ok=True,
              server_duration=None, client_timeout=25.0,
              server_500=True, client_timed_out=True),
         "a 500 with neither an abort nor a matching duration"),
        (dict(repro_http=None, client_closed=True, recovery_ok=False,
              server_500=True, client_timed_out=True),
         "a failure to recover"),
    ]
    for kw, why in cases:
        cause, ok = d.verdict(**kw)
        if ok:
            problems.append("verdict(%r) CONFIRMED, but %s must not be "
                            "confirmed" % (kw, why))
        if "INCONCLUSIVE" not in cause:
            problems.append("verdict(%r) did not say INCONCLUSIVE: %r"
                            % (kw, cause[:160]))
    # The positive case must confirm AND say what the cause is.
    cause, ok = d.verdict(None, True, True, 283.7, 500, 900,
                          server_duration=25.0, client_timeout=25.0,
                          server_500=True, client_timed_out=True)
    if not ok:
        problems.append("the positive verdict did NOT confirm: %r"
                        % cause[:200])
    if "client" not in cause.lower():
        problems.append("the confirmed cause does not name the client as "
                        "the actor: %r" % cause[:200])
    # The DURATION alone is enough evidence, because it is an
    # independent measurement of the same interval.
    cause, ok = d.verdict(None, False, True, 283.7, 500, 900,
                          server_duration=25.0, client_timeout=25.0,
                          server_500=True, client_timed_out=True)
    if not ok:
        problems.append("a 500 whose server-reported duration matches "
                        "the client's timeout did NOT confirm: %r"
                        % cause[:200])
    return problems


def _check_load_timeout_is_a_distinct_cause():
    """The load-timeout 500 must NOT be diagnosed as the client's timeout."""
    d = diag
    problems = []
    line = ('level=INFO source=sched.go:704 msg="Load failed" '
            'model=/root/.ollama/models/blobs/sha256-1eee69 error="timed out '
            'waiting for llama-server to start - "')
    found, ev = d.load_failed([line])
    if not found:
        problems.append("the tool did not recognise the server's model-load "
                        "failure in a real log line")
    found, _ev = d.load_failed(["an unrelated line"])
    if found:
        problems.append("the tool matched a load failure in an unrelated "
                        "line")
    # A load failure must NOT be confirmed as the client's timeout.
    cause, ok = d.verdict(None, True, True, 100.0, 50, 300,
                          server_500=True, client_timed_out=True,
                          load_failed=True)
    if ok:
        problems.append("a model-load failure was CONFIRMED as the "
                        "client's timeout: %r" % cause[:160])
    if "LOAD_TIMEOUT" not in cause:
        problems.append("the load-timeout cause does not name "
                        "OLLAMA_LOAD_TIMEOUT: %r" % cause[:200])
    return problems


def _check_log_evidence():
    """The tool must find the 500 and the abort in a real log shape."""
    d = diag
    problems = []
    # A real access-log line from the ollama container.
    gin = ('[GIN] 2026/12/12 - 17:25:04 | 500 |   25.02s |      '
           '172.17.0.1 | POST     "/api/chat"')
    if not d.gin_500_seen([gin]):
        problems.append("the tool did not recognise a real 500 access-log "
                        "line as a 500")
    dur = d.gin_500_duration([gin])
    if dur is None or abs(dur - 25.02) > 0.1:
        problems.append("the tool read the access log's duration as %r, "
                        "expected 25.02" % (dur,))
    # Both server builds' abort wording must count.
    for line in ("level=INFO source=llama_server.go:1730 "
                 'msg="aborting completion request due to client closing '
                 'the connection"',
                 "srv          stop: cancel task, id_task = 123"):
        found, _ev = d.abort_markers([line])
        if not found:
            problems.append("the tool did not recognise the abort "
                            "wording %r" % line[:70])
    found, _ev = d.abort_markers(["some unrelated line"])
    if found:
        problems.append("the tool matched an abort in an unrelated line")
    return problems


def _check_derivation():
    """The derived timeout must be above the measured runtime."""
    d = diag
    problems = []
    # 0.5 s/token, 400 tokens -> 200 s runtime.
    t = d.derived_timeout(0.5, 400)
    if t <= 200.0:
        problems.append("derived_timeout(0.5, 400) = %r is not above the "
                        "measured runtime of 200 s" % (t,))
    # The floor applies when the measurement is unusable.
    if d.derived_timeout(0, 400) != 300.0:
        problems.append("derived_timeout with no measurement did not fall "
                        "back to the floor")
    # A slower host must give a LONGER timeout.
    if not d.derived_timeout(1.0, 400) > d.derived_timeout(0.1, 400):
        problems.append("a slower host did not produce a longer timeout")
    return problems


def _check_local_model_auto():
    """The platform client must be able to DERIVE its timeout."""
    import local_model
    problems = []
    if not hasattr(local_model, "derive_timeout"):
        problems.append("tools/local_model.py has no derive_timeout(), so "
                        "the client cannot derive a timeout from the host")
        return problems
    t = local_model.derive_timeout_from_rate(0.5, 400)
    if t <= 200.0:
        problems.append("local_model.derive_timeout_from_rate(0.5, 400) "
                        "= %r is not above the measured runtime of 200 s"
                        % (t,))
    if local_model.AUTO != "auto":
        problems.append("local_model.AUTO is %r, not 'auto'" % local_model.AUTO)
    if local_model.DEFAULT_TIMEOUT <= 0:
        problems.append("local_model.DEFAULT_TIMEOUT is not a positive "
                        "number")
    return problems


# ---------------------------------------------------------------------
# the items
# ---------------------------------------------------------------------

def item_verdict_is_inconclusive_by_default():
    """The verdict must not confirm a cause it did not observe."""
    problems = _check_verdict_states()
    return (not problems, "; ".join(problems) or "the three negative "
            "branches are INCONCLUSIVE and the positive one confirms")


def item_the_derivation_is_above_the_runtime():
    """A timeout below the runtime it bounds is a self-inflicted failure."""
    problems = _check_derivation() + _check_local_model_auto()
    return (not problems, "; ".join(problems) or "the derived timeout is "
            "above the measured runtime")


def item_the_checks_have_teeth():
    """Every mutation must change the outcome, with a control."""
    problems = _check_teeth()
    return (not problems, "; ".join(problems) or
            "all %d teeth bite and every control holds" % len(TEETH))


def item_the_log_evidence_is_found():
    """The 500 and the abort must be found in a real server log."""
    problems = _check_log_evidence()
    return (not problems, "; ".join(problems) or
            "the tool finds the 500, the duration and both abort wordings")


def item_the_load_timeout_is_a_distinct_cause():
    """A model-load failure is not the client's timeout."""
    problems = _check_load_timeout_is_a_distinct_cause()
    return (not problems, "; ".join(problems) or
            "the load-timeout 500 is told apart from the client's timeout")


def register(item):
    item("g6.ollama.500.verdict.is.inconclusive.by.default",
         "G6 ollama 500 diagnosis",
         "the 500 verdict refuses to confirm a cause it did not observe",
         item_verdict_is_inconclusive_by_default)
    item("g6.ollama.500.derivation.is.above.the.runtime",
         "G6 ollama 500 diagnosis",
         "the client timeout is derived from the measured runtime",
         item_the_derivation_is_above_the_runtime)
    item("g6.ollama.500.log.evidence.is.found",
         "G6 ollama 500 diagnosis",
         "the 500, its duration and the server's abort are found in a "
         "real access log",
         item_the_log_evidence_is_found)
    item("g6.ollama.500.load.timeout.is.a.distinct.cause",
         "G6 ollama 500 diagnosis",
         "ollama's model-load timeout is told apart from the client's "
         "timeout, because the fix is different",
         item_the_load_timeout_is_a_distinct_cause)
    item("g6.ollama.500.checks.have.teeth",
         "G6 ollama 500 diagnosis",
         "each link of the diagnosis has a mutation that breaks it",
         item_the_checks_have_teeth)
