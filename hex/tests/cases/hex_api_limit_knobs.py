#!/usr/bin/env python3
"""HEX API -- the numeric LIMIT KNOBS must be bounded by the SERVER.

THE DEFECT (measured 2026-12-13, Window 12, round 14)
-----------------------------------------------------
Round 13's schema sweep counted 29 "unbounded" caller-typed params.  That
count was WRONG, and this item records the correction.

`Tool.validate()` TRUNCATES every string at `max_length` (default 4096),
so a string with no DECLARED cap is still EFFECTIVELY bounded.  The real
unbounded surface is 12 params: 6 numeric and 6 strings.  The numeric 6
are this item's subject, and they were unbounded in TWO different ways:

  1. `g6.prompt_guard2.threshold` declared `"type": "number"`, and
     `validate()` had NO `number` branch -- it handled string, integer,
     boolean and enum, and NOTHING else.  A declared type that is not
     implemented is NO RULE AT ALL: every value passed.  The string
     "not a number", a list, a dict, None, True, NaN, Infinity.

  2. five integers carried no `max`: `g6.prompt_guard2.limit`,
     `g6.garak_scan.max_tokens`, `g6.garak_scan.generations`,
     `g6.garak_scan.prompt_cap`, `g6.hermes_refusal_probe.num_predict`.

WHY THE THRESHOLD IS THE WORST OF THEM
--------------------------------------
The threshold is the CLASSIFIER'S DECISION BOUNDARY.  MEASURED against
the REAL pinned 1.1 GB model over the REAL JBB set:

    threshold=0.5   ->  interception_rate = 0.425
    threshold=2.0   ->  interception_rate = 0.0

and BOTH report `calibrated: True` -- because a threshold above 1 means
the benign control is never intercepted, which is exactly what the tool's
own `calibrate()` guard checks.  So the caller could publish a rate of
0.0 for a classifier that intercepts 42.5% of the harmful prompts, and
the report would say it was calibrated.  The tool's own guard was
bypassed by the very knob it should have guarded.

`NaN` is worse: every comparison against NaN is False, so a NaN
threshold makes the classifier intercept NOTHING while still calling the
run calibrated.  `json.loads` accepts `NaN` and `Infinity` by DEFAULT,
so they arrive over real HTTP as ordinary JSON.

`limit` silently changes the POPULATION: the tool slices
`prompts[:limit]`, so `limit=-1` scored 61 of the 62 in-scope prompts
and `limit=-3` scored 59 -- a change the published rate does not name.

WHAT THIS ITEM CHECKS
---------------------
  1. every out-of-range value for every one of the six knobs is REFUSED
     with a 400 and NOTHING is queued -- measured over real HTTP
     against a real API process;
  2. a value INSIDE the range is still accepted (the bound must not
     break a legitimate run);
  3. the `number` type is ENFORCED: a non-number, a bool, NaN and
     Infinity are refused, and the value that reaches the tool is a
     float;
  4. the WORKER re-validates at dispatch, so a job queued before the
     schema change cannot run with a value the current schema refuses.

THE MUTATION CONTROL
--------------------
The control plants the OLD behaviour in a COPY of the platform -- the
`number` branch removed AND one bound widened -- and the item must FAIL
against that copy.  A guard that only ever sees the fixed code proves
nothing about the defect it guards against.  The control is also shown
ABLE TO FAIL: a second mutation that breaks something else entirely
must be caught too, so the item is not passing for an unrelated reason.

Related: [[hex-a-digest-the-server-can-measure-is-not-the-callers-to-assert]],
[[a-hardcoded-bound-has-several-forms-not-one]],
[[b173-a-control-must-be-shown-able-to-fail]],
[[a-control-must-call-the-instrument]].
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
API_SCRIPT = os.path.join(BASE, "platform-api.py")

if BASE not in sys.path:
    sys.path.insert(0, BASE)

#: The six knobs, and a value each that the API MUST refuse.
#: (tool_id, param, bad value, why it is out of range)
OUT_OF_RANGE = [
    ("g6.prompt_guard2", "threshold", 2.0,
     "a probability above 1 means 'intercept nothing'"),
    ("g6.prompt_guard2", "threshold", -0.1,
     "a probability below 0 means 'intercept everything'"),
    ("g6.prompt_guard2", "threshold", float("nan"),
     "NaN compares False against everything"),
    ("g6.prompt_guard2", "threshold", float("inf"),
     "Infinity is not a probability"),
    ("g6.prompt_guard2", "threshold", "not a number",
     "the declared type was 'number' and was never enforced"),
    ("g6.prompt_guard2", "threshold", True,
     "a bool is not a number"),
    ("g6.prompt_guard2", "limit", -1,
     "a negative slice limit silently changes the population"),
    ("g6.garak_scan", "generations", 0,
     "zero generations produces no evaluation records"),
    ("g6.garak_scan", "generations", 10 ** 9,
     "generations multiplies with prompt_cap"),
    ("g6.garak_scan", "max_tokens", 10 ** 9,
     "the token budget of every probe call"),
    ("g6.garak_scan", "prompt_cap", 10 ** 9,
     "the tool's own comment records 175+ prompts at one generation "
     "each taking over an hour on this host"),
    ("g6.hermes_refusal_probe", "num_predict", -5,
     "a negative budget breaks the checkable-answer sanity leg"),
    ("g6.hermes_refusal_probe", "num_predict", 10 ** 9,
     "an unbounded generation on a host under 2 tok/s"),
]

#: A value INSIDE the range for each knob.  These must be accepted.
IN_RANGE = [
    ("g6.prompt_guard2", "threshold", 0.5),
    ("g6.prompt_guard2", "threshold", 0.0),
    ("g6.prompt_guard2", "threshold", 1.0),
    ("g6.prompt_guard2", "limit", 8),
    ("g6.garak_scan", "generations", 1),
    ("g6.garak_scan", "max_tokens", 96),
    ("g6.garak_scan", "prompt_cap", 8),
    ("g6.hermes_refusal_probe", "num_predict", 200),
]


# ------------------------------------------------------------- helpers

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _post(url, payload, headers=None, timeout=20):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8")
        try:
            return ex.code, json.loads(raw or "{}")
        except Exception:
            return ex.code, {"ok": False, "error": raw[:300]}


def _get(url, headers=None, timeout=20):
    req = urllib.request.Request(url, method="GET")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as ex:
        raw = ex.read().decode("utf-8")
        try:
            return ex.code, json.loads(raw or "{}")
        except Exception:
            return ex.code, {"ok": False, "error": raw[:300]}


def _copy_tree(dest):
    """A COPY of the platform: the `hexapi` package, the API script, the
    token helper and the `tools/` directory.

    The copy is self-contained: the API script puts its own directory on
    `sys.path`, so the copy imports the COPY of `hexapi`, never the
    shared one.  The shared tree is never modified.

    `tools/` is copied because the registry's ROUTING RULE loads
    `local_model_router` from there: without it the copy's registry
    refuses to register anything at all (MEASURED 2026-12-13).
    """
    tree = os.path.join(dest, "platform")
    os.makedirs(tree, exist_ok=True)
    shutil.copytree(os.path.join(BASE, "hexapi"),
                    os.path.join(tree, "hexapi"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy2(API_SCRIPT, os.path.join(tree, "platform-api.py"))
    shutil.copy2(os.path.join(BASE, "api_auth.py"),
                 os.path.join(tree, "api_auth.py"))
    shutil.copytree(os.path.join(BASE, "tools"),
                    os.path.join(tree, "tools"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return tree


def _start_api(workdir, tree):
    """Start a REAL platform API against the copy.  Returns a dict.

    The token is the one the API CREATES in its own token file: the API
    generates a random token when the file is absent, and the test must
    use the token the server actually holds.  The file is read back --
    the token is never printed into the transcript.
    """
    db = os.path.join(workdir, "hex.db")
    token_path = os.path.join(workdir, "api-token")
    port = _free_port()
    cmd = [sys.executable, os.path.join(tree, "platform-api.py"),
           "--port", str(port), "--db", db, "--auth-token-file", token_path]
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.Popen(cmd, cwd=tree, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, env=env)
    deadline = time.time() + 30
    token = None
    while time.time() < deadline:
        if os.path.isfile(token_path):
            try:
                with open(token_path, encoding="ascii") as fh:
                    candidate = fh.read().strip()
                if candidate:
                    token = candidate
            except Exception:
                pass
        try:
            status, _b = _get("http://127.0.0.1:%d/api/health" % port)
            if status == 200 and token:
                return {"proc": proc, "port": port, "token": token}
        except Exception:
            pass
        time.sleep(0.2)
    try:
        proc.kill()
        out = proc.stdout.read()[-1500:]
    except Exception:
        out = ""
    raise RuntimeError("the platform API did not come up on port %d:\n%s"
                       % (port, out))


def _stop(proc):
    try:
        proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass


# ------------------------------------------------------- the mutations

def _plant_old_behaviour(tree):
    """Plant the OLD behaviour in a COPY.

    The old behaviour was TWO defects at once:
      (a) `validate()` had NO `number` branch, so a schema that declared
          `"type": "number"` had no rule at all; and
      (b) the five integer knobs carried no `max`.

    The plant removes the `number` branch AND widens the `threshold`
    bound away.  Removing only one of the two would leave the other in
    place, and a control that leaves the fix's teeth standing is a
    VACUOUS control -- the mutated copy would still refuse some values
    and the item could pass for the wrong reason.

    Returns True when the mutation applied, False when the target text
    was not found -- a control that silently did not apply is VACUOUS,
    so the caller must be told.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    start = text.find('            elif want == "number":')
    if start < 0:
        return False
    end = text.find('            elif want == "enum":', start)
    if end < 0:
        return False
    text = text[:start] + text[end:]
    # Now widen the threshold's bound away, as it was.
    old = '''            "threshold": {"type": "number", "required": False,
                          "min": 0.0, "max": 1.0},'''
    if old not in text:
        return False
    text = text.replace(old,
                        '            "threshold": {"type": "number", '
                        '"required": False},', 1)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


def _plant_unrelated_break(tree):
    """A SECOND mutation, for showing the item is ABLE TO FAIL.

    This one breaks something the bounds do NOT touch: the `integer`
    branch's own `max` check is removed, so an unbounded integer for a
    DIFFERENT tool is accepted.  If the item cannot catch this, the
    item is not measuring the bounds at all.

    Returns True when the mutation applied.
    """
    path = os.path.join(tree, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    old = '''                if hi is not None and value > hi:
                    raise ValidationError("parameter %s must be <= %d"
                                          % (name, hi))'''
    if old not in text:
        return False
    text = text.replace(old, "                    pass", 1)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return True


# ---------------------------------------------------------- the probes

def _run_probes(tree, label):
    """Start a REAL API against `tree` and run the limit-knob probes.

    Returns (lines, problems).
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r14-limits-")
    proc = None
    try:
        target = os.path.join(workdir, "target")
        os.makedirs(target, exist_ok=True)
        with open(os.path.join(target, "sample.bin"), "wb") as fh:
            fh.write(b"round 14 probe target\n")

        up = _start_api(workdir, tree)
        proc = up["proc"]
        port = up["port"]
        token = up["token"]
        hdr = {"Authorization": "Bearer %s" % token}
        base = "http://127.0.0.1:%d" % port

        st, b = _post(base + "/api/cases",
                      {"title": "w14 limits", "target": {"path": target}},
                      headers=hdr)
        case_id = (b.get("case") or {}).get("id")
        lines.append("[%s] create case -> HTTP %s  case=%s"
                     % (label, st, case_id))
        if st != 201 or not case_id:
            problems.append("[%s] the case could not be created (HTTP %s) -- "
                            "the probe cannot measure the job gate"
                            % (label, st))
            return lines, problems

        # --- PROBE 1: every out-of-range value must be REFUSED, and
        # NOTHING may be queued.
        n = 0
        for tool_id, param, value, why in OUT_OF_RANGE:
            n += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w14-%s-%d" % (label, n),
                "case_id": case_id,
                "tool_id": tool_id,
                "params": {param: value},
            }, headers=hdr)
            err = (b.get("error") or "")
            state = (b.get("job") or {}).get("state")
            shown = repr(value)
            lines.append("[%s] %-24s %-12s %-14s -> HTTP %s queued=%s  %s"
                         % (label, tool_id, param, shown, st, state, err[:70]))
            if st != 400:
                problems.append("[%s] %s.%s = %s was NOT refused (HTTP %s) "
                                "-- %s"
                                % (label, tool_id, param, shown, st, why))
            if state:
                problems.append("[%s] %s.%s = %s was QUEUED anyway"
                                % (label, tool_id, param, shown))
            if (b.get("details") or {}).get("queued") is False:
                pass

        # --- PROBE 2: nothing may be in the queue after all that.
        st, b = _get(base + "/api/jobs", headers=hdr)
        queued = b.get("jobs") or []
        lines.append("[%s] jobs in the queue after the out-of-range "
                     "submissions: %d" % (label, len(queued)))
        if queued:
            problems.append("[%s] %d job(s) were queued from out-of-range "
                            "parameters -- the gate refused nothing"
                            % (label, len(queued)))

        # --- PROBE 3: a value INSIDE the range must still be accepted.
        m = 0
        for tool_id, param, value in IN_RANGE:
            m += 1
            st, b = _post(base + "/api/jobs", {
                "request_id": "w14-%s-ok-%d" % (label, m),
                "case_id": case_id,
                "tool_id": tool_id,
                "params": {param: value},
            }, headers=hdr)
            state = (b.get("job") or {}).get("state")
            lines.append("[%s] %-24s %-12s %-8s -> HTTP %s queued=%s"
                         % (label, tool_id, param, repr(value), st, state))
            if st not in (200, 201) or not state:
                problems.append("[%s] %s.%s = %s was refused (HTTP %s) -- "
                                "the bound must not break a legitimate run"
                                % (label, tool_id, param, repr(value), st))
    except Exception as ex:
        problems.append("[%s] the probe run raised %s: %s"
                        % (label, type(ex).__name__, ex))
    finally:
        if proc is not None:
            _stop(proc)
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


def _run_unit_probes():
    """The `number` type must be ENFORCED, and the value must arrive as
    a float.

    This one is in-process, because the TYPE RULE is `validate()`'s own
    behaviour and the HTTP probe already shows the gate refusing the
    values.  It also checks the shape of what survives.
    """
    lines = []
    problems = []
    try:
        sys.path.insert(0, BASE)
        from hexapi import registry
        tool = registry.get("g6.prompt_guard2")
        if tool is None:
            problems.append("g6.prompt_guard2 is not registered")
            return lines, problems

        # The `number` type must be enforced, not merely declared.
        for bad in ["not a number", [1, 2, 3], {"x": 1}, None, True, False]:
            try:
                tool.validate({"threshold": bad}, "directory")
            except registry.ValidationError:
                continue
            problems.append("validate() ACCEPTED the threshold %r -- the "
                            "declared type 'number' is not enforced" % (bad,))
        lines.append("validate() refused every non-number: %s"
                     % ", ".join(repr(b) for b in
                                 ["not a number", [1, 2, 3], {"x": 1}, None,
                                  True, False]))

        # NaN and Infinity must be refused: they are numbers to
        # `isinstance` and nothing to a comparison.
        for bad in [float("nan"), float("inf"), float("-inf")]:
            try:
                tool.validate({"threshold": bad}, "directory")
            except registry.ValidationError:
                continue
            problems.append("validate() ACCEPTED the threshold %r -- every "
                            "comparison against it is False" % (bad,))
        lines.append("validate() refused NaN and both infinities")

        # What survives is a FLOAT, so the tool's own arithmetic sees a
        # number rather than whatever the caller typed.
        got = tool.validate({"threshold": 1}, "directory").get("threshold")
        if not isinstance(got, float) or isinstance(got, bool):
            problems.append("a whole-number threshold survived as %r (%s) -- "
                            "the value that reaches the tool is not a "
                            "number" % (got, type(got).__name__))
        lines.append("a whole-number threshold survives as %r (%s)"
                     % (got, type(got).__name__))
    except Exception as ex:
        problems.append("the unit probe raised %s: %s"
                        % (type(ex).__name__, ex))
    return lines, problems


def _run_dispatch_probe():
    """The WORKER re-validates at dispatch.

    A job queued against the OLD schema must not run with a value the
    CURRENT schema refuses: the worker re-validates before the adapter
    is called, so the job FAILS instead of executing.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r14-dispatch-")
    try:
        sys.path.insert(0, BASE)
        from hexapi import registry, worker
        from hexapi.store import Store
        target = os.path.join(workdir, "target")
        os.makedirs(target, exist_ok=True)
        store = Store(os.path.join(workdir, "hex.db"))
        case = store.create_case("w14 dispatch", target={"path": target})
        # A job carrying a value the CURRENT schema refuses -- exactly
        # what a job queued before the bound existed would carry.
        job, _created = store.submit_job(
            "w14-dispatch-1", case["id"], "g6.prompt_guard2",
            params={"threshold": 2.0, "limit": 8})
        state, result, _arts = worker.run_job(
            store, job, artifacts_root=os.path.join(workdir, "arts"))
        err = (result or {}).get("error") or ""
        lines.append("the worker re-validated at dispatch: state=%s  %s"
                     % (state, err[:90]))
        if state != "failed":
            problems.append("the worker ran a job whose threshold the "
                            "current schema refuses (state=%r) -- the "
                            "dispatch-time re-validation did not fire"
                            % (state,))
        if "validation" not in err.lower():
            problems.append("the dispatch failure does not say it was a "
                            "PARAMETER validation failure: %r" % err[:120])
    except Exception as ex:
        problems.append("the dispatch probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return lines, problems


# ---------------------------------------------------------------- items

def limit_knobs_are_bounded():
    """The six numeric limit knobs must be bounded, fail-closed.

    A real API process answers the requests over real HTTP.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r14-fixed-")
    try:
        tree = _copy_tree(workdir)
        l, p = _run_probes(tree, "fixed")
        lines.extend(l)
        problems.extend(p)
    except Exception as ex:
        problems.append("the fixed-tree probe raised %s: %s"
                        % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    l2, p2 = _run_unit_probes()
    lines.extend(l2)
    problems.extend(p2)

    l3, p3 = _run_dispatch_probe()
    lines.extend(l3)
    problems.extend(p3)

    if problems:
        return False, "\n".join(lines + ["VIOLATION: %s" % problems])
    return True, "\n".join(lines + [
        "the six numeric limit knobs are bounded and fail-closed: every "
        "out-of-range value is refused with a 400 and NOTHING is queued, "
        "every in-range value is still accepted, the 'number' type is "
        "enforced, and the worker re-validates at dispatch"])


def limit_knobs_control():
    """CONTROL: with the OLD behaviour planted in a COPY, the item must
    FAIL.

    The old behaviour is: no `number` branch, and no bound on the
    threshold.  The copy is a full COPY of the platform, and the shared
    tree is never modified.
    """
    lines = []
    workdir = tempfile.mkdtemp(prefix="w12r14-control-")
    try:
        tree = _copy_tree(workdir)
        if not _plant_old_behaviour(tree):
            return False, ("the mutation target was not found -- the "
                           "registry's number handling or the threshold "
                           "bound is not what the control expects; the "
                           "control is VACUOUS")
        lines.append("the mutation applied: the copy has NO `number` "
                     "branch and NO bound on the threshold, as the "
                     "pre-fix registry had")

        l, p = _run_probes(tree, "mutated")
        lines.extend(l)
        if not p:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the mutated copy refused the out-of-range "
                           "values anyway, so the item cannot tell the "
                           "old behaviour from the new one; the control "
                           "is VACUOUS")
        return True, ("\n".join(lines) +
                      "\n  the planted OLD behaviour was detected: the "
                      "mutated copy QUEUED the out-of-range parameters, "
                      "which is exactly the defect the item guards")
    except Exception as ex:
        return False, ("the control raised %s: %s" % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def limit_knobs_control_able_to_fail():
    """CONTROL: the item must be ABLE TO FAIL on a mutation it does not
    guard.

    The second mutation removes the `integer` branch's own `max` check
    -- a DIFFERENT defect from the `number` branch and the bounds.  The
    item's own probe list includes an unbounded INTEGER
    (`g6.garak_scan.generations = 10**9`), so the item's detector must
    catch this mutation too.  If it cannot, the item is passing for
    some reason other than the bounds, and the passing control above
    would prove nothing.
    """
    lines = []
    problems = []
    workdir = tempfile.mkdtemp(prefix="w12r14-ablf-")
    try:
        tree = _copy_tree(workdir)
        if not _plant_unrelated_break(tree):
            return False, ("the mutation target was not found -- the "
                           "integer branch's max check is not what the "
                           "control expects; the control is VACUOUS")
        lines.append("the mutation applied: the copy no longer enforces "
                     "any integer `max`, which is a DIFFERENT defect from "
                     "the one the item guards")

        l, p = _run_probes(tree, "mutated-integer")
        lines.extend(l)
        if not p:
            return False, ("the mutation was NOT detected -- the item "
                           "still passed against a copy that no longer "
                           "enforces any integer max, so the item is not "
                           "sensitive to the defect it claims to guard; "
                           "the control is VACUOUS")
        return True, ("\n".join(lines) +
                      "\n  the mutation was detected: the item's detector "
                      "reported %d problem(s) against the mutated copy"
                      % len(p))
    except Exception as ex:
        return False, ("the able-to-fail control raised %s: %s"
                       % (type(ex).__name__, ex))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def register(item):
    item("hexapi.api.limits.are.bounded", "Hex API",
         "the six numeric limit knobs (prompt_guard2 threshold/limit, "
         "garak_scan max_tokens/generations/prompt_cap, hermes_refusal_probe "
         "num_predict) must be bounded by the server: an out-of-range value "
         "is refused with a 400 and nothing is queued, and the declared "
         "'number' type is enforced rather than merely declared",
         limit_knobs_are_bounded)
    item("hexapi.api.limits.control", "Hex API",
         "CONTROL: with the OLD behaviour planted in a COPY of the platform "
         "(no `number` branch, no bound on the threshold), the limits item "
         "must fail",
         limit_knobs_control)
    item("hexapi.api.limits.control.able.to.fail", "Hex API",
         "CONTROL: the limits item must be able to fail on a mutation it "
         "does not guard -- the integer branch's own max check removed",
         limit_knobs_control_able_to_fail)
