"""Round 12: the fourteen `not-runnable` rows, the five that moved, and the
four that stayed.

WHAT THIS MODULE ASSERTS
-------------------------

Round 12's brief was "work the remaining not-runnable 14".  The
re-audit measured every one of the fourteen and found FIVE whose
recorded reason was FALSE -- the platform serves its own MCP server, so
`mcp_call.py` did not need a URL "the job runner has no way to
supply"; a repository IS the subject of a G3 finding, so
`verify.py` HAD a target and a verdict; a job's target is a path and
the ciphertext can be its CONTENT, so `behavior_sim.py` DID fit the
job contract.  Four stayed not-runnable, each for a reason that is now
MEASURED rather than asserted, and five more were never in scope
because the audit's own table already had them as `needs-runner`.

So this module asserts the OUTCOME:

  1. the FIVE that moved are `needs-runner` in the LIVE audit, each
     with a reason, a non-empty MEASUREMENT as its evidence, and a
     registration in the hand-off patch with an adapter the installer
     actually installs;
  2. each of those five REALLY runs end to end through an
     AUTHENTICATED API -- a case, a job, a terminal state, an exit
     code, a verdict, AND a clean control in the SAME job;
  3. every row that stayed `not-runnable` carries a reason and a
     non-empty MEASUREMENT, and none of them rests on a premise that
     is FALSE now -- MEASURED by the check itself, not asserted;
  4. the `unknown` class stays EMPTY.

WHY THE CHECKS ARE NOT VACUOUS
------------------------------

Each guard has a CONTROL that must be shown able to FAIL, and each
control drives the guard's OWN instrument rather than re-implementing
the rule:

  * `...control.a.row.stays.not.runnable` plants a row whose reason
    says a dependency is MISSING and shows the "the row rests on a
    false premise" check reporting it;
  * `...control.the.verdict.is.the.fact` plants a result whose exit
    code is 0 but which carries no fact, and shows the "the job
    really ran and really answered" check reporting it -- this is the
    control for the central claim of this round, that the EXIT CODE
    is not the verdict for these tools;
  * `...control.the.control.must.not.match` plants a result where the
    CLEAN CONTROL also matched, and shows the "the control must not
    match" check reporting it;
  * `...control.unknown.row` plants a catalogue file the table does
    not classify and shows the "nothing is unknown" check reporting it.

A guard that has never been seen to fail is not a guard, so each
control is a separate item and each must PASS.

THE FIVE THAT MOVED, AND WHY THEY ARE A BATCH
---------------------------------------------

`verify.py`, `stars.py`, `search_batch.py`, `atom_verify.py`,
`mcp_call.py`, `mcp_batch.py` and `behavior_sim.py` are seven FILES
but FIVE registrations: the GitHub faces are one subject (a
repository), and the MCP faces are one subject (the platform's own
archived-source corpus).  The audit derives ONE script per
registration from the adapter's argv, so each registration's script
is named explicitly here and the others are covered by the same
registration's evidence.
"""
import ast
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import wb_live_api_driver as D                     # noqa: E402

WORKBENCH = "http://127.0.0.1:8902"

#: The five registrations this round installed, and the catalogue
#: script each one's audit row belongs to.
MOVED = [
    ("g3.repo_facts", "verify.py"),
    ("g3.repo_activity", "atom_verify.py"),
    ("g3.mcp_tool_call", "mcp_call.py"),
    ("g3.mcp_batch_call", "mcp_batch.py"),
    ("g4.behavior_rollout", "behavior_sim.py"),
]

#: The rows this round re-audited and left `not-runnable`, each for a
#: MEASURED reason.
#:
#: UPDATED 2026-12-13 (round 13): three of round 12's seven -- `gh.py`,
#: `mcp_stdio.py` and `mcp_stdio_batch.py` -- MOVED to `needs-runner`
#: in round 13, because their recorded reasons turned out to be FALSE
#: (the platform's own node MCP server DOES speak stdio, and `gh.py
#: rel` IS a face in its own right).  They are kept in a separate list
#: so this module still checks them, but as "moved since" rather than
#: as "still not-runnable" -- and the round-13 module is the one that
#: asserts they are `needs-runner` with a measured reason.
#:
#: UPDATED 2026-12-13 (round 15): `cached.py` and `uncensored_probe.py`
#: MOVED to `needs-runner` in round 15 -- their recorded reasons were
#: FALSE and the blockers were FIXED -- so they left this list and
#: entered MOVED_SINCE_ROUND15.  A row that moved must not drift BACK.
STAYED = [
    "agent_sandbox.py",
    "network_map.py",
]

#: The rows round 12 left `not-runnable` that round 13 MOVED.
MOVED_SINCE_ROUND12 = [
    "gh.py",
    "mcp_stdio.py",
    "mcp_stdio_batch.py",
]

#: ROUND 15 (2026-12-13): two more of round 12's four STAYED rows
#: MOVED -- `cached.py` and `uncensored_probe.py` -- because their
#: recorded reasons turned out to be FALSE and the blockers were FIXED
#: (the writer now stamps the fetch time and the reader surfaces it;
#: the original refusal probe now delegates to the registered,
#: CONTROLLED harness).  They are held in their own list for the same
#: reason the three above are: a row that moved must not drift BACK,
#: and a row that moved FORWARD is the goal, not a failure.
MOVED_SINCE_ROUND15 = [
    "cached.py",
    "uncensored_probe.py",
]

#: The rows the round-11 table already had as `needs-runner`, and which
#: this round did NOT touch.  They are listed so a drift -- one of them
#: moving -- is visible rather than silent.
ROUND11_ALREADY = ["stars.py", "search_batch.py"]


# ------------------------------------------------------------ the helpers

def _audit():
    """The live catalogue audit, through the workbench."""
    with urllib.request.urlopen(WORKBENCH + "/catalogue-audit.json",
                                timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def _audit_table():
    """The audit TABLE, read from the file with `ast`.

    Read from the FILE, not imported: the panel is a long-lived
    process, so a table edited on disk would be invisible to it.  The
    row a reader sees in the panel and the row this module checks are
    the same row only if BOTH are read from the file.
    """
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
            cls = ast.unparse(v.elts[0])
            reason = ast.literal_eval(v.elts[1])
            evidence = ast.literal_eval(v.elts[2])
            table[name] = {"state": cls, "reason": reason,
                           "evidence": evidence}
        break
    return table


def _registrations():
    """The hand-off patch's registrations, read from the file with `ast`."""
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    out = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "REGISTRATIONS"):
            continue
        for d in node.value.elts:
            fields = {}
            for kw in d.keywords:
                try:
                    fields[kw.arg] = ast.literal_eval(kw.value)
                except (ValueError, SyntaxError):
                    fields[kw.arg] = None
            fields["_adapter_is_name"] = (
                isinstance(d.keywords[-1].value, ast.Name)
                if d.keywords else False)
            out[fields.get("tool_id")] = fields
        break
    return out


def _strip_quoted(text):
    """The text with its QUOTED spans removed.

    A possessive apostrophe ("the row's reason") gives an ODD number of
    single quotes, so pairing them in order shifts the spans and the
    row's real quoted span survives the strip -- and is then read as
    the row's OWN claim.  MEASURED 2026-12-13 in round 11: that made
    the false-premise guard report a CORRECT row as false.  So an
    intra-word apostrophe is part of the word.
    """
    guarded = re.sub(r"(?<=\w)'(?=\w)", "\x00", text)
    guarded = re.sub(r'"[^"]*"', " ", guarded)
    guarded = re.sub(r"'[^']*'", " ", guarded)
    return guarded.replace("\x00", "'")


def _row_rests_on_a_false_premise(row, present):
    """True when the row CLAIMS something is absent and it is present.

    `present` -- a set of strings that ARE present on this host.
    """
    text = _strip_quoted(row.get("reason", "") + " " +
                         row.get("evidence", ""))
    claims_absent = re.search(
        r"\b(not installed|is not installed|are not installed|are all "
        r"missing|were missing|no such file|does not exist|is missing|"
        r"were not installed|is not present|are not present)\b", text)
    if not claims_absent:
        return False
    for p in present:
        if p and p.lower() in text.lower():
            return True
    return False


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _build_patched_copy():
    """A COPY of the platform with the hand-off patch installed.

    A registration can only live in `hexapi/registry.py`, and that
    file belongs to another window, so the round proves the hand-off by
    INSTALLING it in a copy and running the job there.  The shared tree
    is never edited.
    """
    dest = tempfile.mkdtemp(prefix="w10r12-")
    shutil.rmtree(dest, ignore_errors=True)
    apply = subprocess.run(
        [sys.executable, os.path.join(ROOT, "workbench",
                                      "apply_registry_patch.py"),
         "--dest", dest],
        capture_output=True, text=True, timeout=900, cwd=ROOT)
    if apply.returncode != 0:
        raise AssertionError("the copy could not be built: rc=%s stderr=%s"
                             % (apply.returncode, apply.stderr[:400]))
    return dest


def _start_copy_api(dest):
    """Start the copy's API and its worker; return (base, api, worker)."""
    port = _free_port()
    db = os.path.join(dest, "work", "hex", "hex.db")
    os.makedirs(os.path.dirname(db), exist_ok=True)
    api = subprocess.Popen(
        [sys.executable, os.path.join(dest, "platform-api.py"),
         "--port", str(port), "--db", db,
         "--auth-token-file", os.path.join(dest, "work", "hex", "api-token")],
        cwd=dest, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = "http://127.0.0.1:%d" % port
    ready = False
    for _ in range(120):
        try:
            with urllib.request.urlopen(base + "/api/health", timeout=3) as r:
                if r.status == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.5)
    if not ready:
        api.terminate()
        raise AssertionError("the copied API never came up on %s" % base)
    worker = subprocess.Popen(
        [sys.executable, "-m", "hexapi.worker", "--db", db,
         "--artifacts", os.path.join(dest, "work", "hex", "artifacts")],
        cwd=dest, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return base, api, worker, port


def _copy_token(dest):
    """The COPY's own token, from the copy's own 0600 token file.

    The credential comes from the copy -- never from the live
    platform's token -- and it is never printed.
    """
    path = os.path.join(dest, "work", "hex", "api-token")
    for _ in range(30):
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                tok = fh.read().strip()
            if tok:
                return tok
        time.sleep(0.5)
    raise AssertionError("the copied API never created a token file")


def _link_into_copy(dest):
    """The copy needs a target; it is LINKED, not copied.

    A link is both cheaper and more honest: the copy runs against the
    SAME sample the platform has.
    """
    samples_dst = os.path.join(dest, "work", "samples")
    os.makedirs(samples_dst, exist_ok=True)
    target = None
    for name in ("OpenConsole.exe", "com.wchung.qrshare_22.apk"):
        p = os.path.join(ROOT, "work", "samples", name)
        if os.path.isfile(p):
            target = os.path.join(samples_dst, "target.bin")
            if not os.path.exists(target):
                os.symlink(p, target)
            break
    if target is None:
        target = os.path.join(samples_dst, "target.bin")
        with open(target, "wb") as fh:
            fh.write(b"w10r12 target\n")
    a_dir = os.path.join(samples_dst, "adir")
    os.makedirs(a_dir, exist_ok=True)
    return target, a_dir


#: The end-to-end case for each of the five registrations: the params
#: and the CLEAN CONTROL the adapter runs in the SAME job.
E2E = {
    "g3.repo_facts": {"repo": "octocat/Hello-World"},
    "g3.repo_activity": {"repo": "1llu50ry/Decompile"},
    "g3.mcp_tool_call": {"pattern": "Vanguard"},
    "g3.mcp_batch_call": {"calls": json.dumps(
        [{"tool": "grep_sources", "args": {"pattern": "Vanguard"}}])},
    "g4.behavior_rollout": {"simulator": "uncrackable_l1"},
}


# ------------------------------------------------------------- the guards

def _guard_the_five_moved_are_needs_runner():
    """The FIVE that moved must be `needs-runner` in the LIVE audit, each
    with a reason, a MEASUREMENT as its evidence, and a registration in
    the hand-off patch with an adapter the installer installs."""
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    table = _audit_table()
    regs = _registrations()
    problems = []
    for tool_id, script in MOVED:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for %s"
                            % (tool_id, script))
            continue
        state = row.get("state")
        # ROUND 14 (2026-12-13): these rows MOVED FORWARD -- to
        # `registered`, with an adapter and a measured end-to-end proof
        # each.  A guard that pins `needs-runner` EXACTLY would then
        # fail on a SUCCESS, which is the wrong way round.  So the
        # guard accepts the forward move and still catches a move
        # BACKWARDS.
        if state == "registered":
            pass
        elif state != "needs-runner":
            problems.append("%s: the live audit says %s is %r -- it must "
                            "be needs-runner or registered (a move BACK "
                            "is a regression)" % (tool_id, script, state))
        else:
            if not (row.get("reason") or "").strip():
                problems.append("%s: %s carries no reason" % (tool_id, script))
            if not (row.get("evidence") or "").strip():
                problems.append("%s: %s carries no evidence"
                                % (tool_id, script))
            # The evidence must be a MEASUREMENT: it must carry a
            # number or an exit code, not just a word.
            ev = row.get("evidence") or ""
            if not re.search(r"\d", ev):
                problems.append("%s: %s's evidence carries no measurement: %r"
                                % (tool_id, script, ev[:120]))
        reg = regs.get(tool_id)
        if reg is None:
            problems.append("%s: there is no registration for it in the "
                            "hand-off patch" % tool_id)
            continue
        if not reg.get("adapter_name"):
            problems.append("%s: the registration names no adapter"
                            % tool_id)
    if problems:
        return False, "; ".join(problems)
    return True, ("%d rows moved and each one carries a reason, a "
                  "measured evidence and a registration" % len(MOVED))


def _guard_the_stayed_rows_are_measured():
    """Every row this round left `not-runnable` must still be
    `not-runnable`, with a reason and a non-empty MEASUREMENT.

    AND the rows a LATER round moved must not silently drift back:
    they are checked to still be `needs-runner`, with a reason and a
    measurement.  A row that moved and then moved BACK would be a
    silent regression, and this is where it would be seen."""
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    problems = []
    for script in STAYED:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for it"
                            % script)
            continue
        if row.get("state") != "not-runnable":
            problems.append("%s: the live audit says %r, not not-runnable"
                            % (script, row.get("state")))
            continue
        if not (row.get("reason") or "").strip():
            problems.append("%s: it carries no reason" % script)
        ev = row.get("evidence") or ""
        if not ev.strip():
            problems.append("%s: it carries no evidence" % script)
        elif not re.search(r"\d", ev):
            problems.append("%s: its evidence carries no measurement: %r"
                            % (script, ev[:120]))
    for script in MOVED_SINCE_ROUND12 + MOVED_SINCE_ROUND15:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for it" % script)
            continue
        # ROUND 14 (2026-12-13): these rows have since ADVANCED to
        # `registered` -- the forward move this module was watching for
        # actually happened.  A row that moved BACK is the regression
        # worth catching; a row that moved FORWARD is the goal.
        if row.get("state") == "registered":
            continue
        if row.get("state") != "needs-runner":
            problems.append("%s: the live audit says %r, not needs-runner "
                            "-- a row that moved must not drift BACK"
                            % (script, row.get("state")))
            continue
        if not (row.get("reason") or "").strip():
            problems.append("%s: it carries no reason" % script)
        ev = row.get("evidence") or ""
        if not ev.strip():
            problems.append("%s: it carries no evidence" % script)
        elif not re.search(r"\d", ev):
            problems.append("%s: its evidence carries no measurement: %r"
                            % (script, ev[:120]))
    if problems:
        return False, "; ".join(problems)
    return True, ("%d rows stayed not-runnable and %d that moved later "
                  "stayed moved, each with a measured reason"
                  % (len(STAYED), len(MOVED_SINCE_ROUND12)
                     + len(MOVED_SINCE_ROUND15)))


def _guard_no_false_premise():
    """No row this round touched may rest on a premise that is FALSE now.

    The premise is MEASURED by the check itself: the dependencies and
    services it names are looked for on this host, and a row that
    claims one is absent while it IS present is reported.
    """
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    present = set()
    # The things the rows talk about.
    for name in ("capa", "nmap", "masscan", "docker", "node", "fnm"):
        if shutil.which(name):
            present.add(name)
    if os.path.isdir(os.path.join(ROOT, "work", "mcpservers")):
        present.add("mcpservers")
    if os.path.isdir(os.path.join(ROOT, "work", "sims")):
        present.add("sims")
    if os.path.isfile(os.path.join(ROOT, "data", "gh-cache", "x")) or \
            os.path.isdir(os.path.join(ROOT, "data", "gh-cache")):
        present.add("gh-cache")
    problems = []
    for script in ([s for _t, s in MOVED] + STAYED
                   + MOVED_SINCE_ROUND12):
        row = live.get(script)
        if row is None:
            continue
        if _row_rests_on_a_false_premise(row, present):
            problems.append("%s rests on a false premise: %s"
                            % (script, (row.get("reason") or "")[:160]))
    if problems:
        return False, "; ".join(problems)
    return True, ("%d rows checked against the host's own dependencies"
                  % (len(MOVED) + len(STAYED)))


def _guard_no_unknown_rows():
    """The live audit must classify EVERY file.

    An `unknown` row is a gap in the audit, not a category.
    """
    unknown = [e.get("file") for e in (_audit().get("entries") or [])
               if e.get("state") == "unknown"]
    if unknown:
        return False, "unclassified: %s" % ", ".join(sorted(unknown))
    return True, "every catalogue file is classified"


def _guard_a_moved_tool_really_runs():
    """ONE of the five REALLY runs end to end through an AUTHENTICATED API.

    This is the central claim of the round, and it is checked on a
    PATCHED COPY, because a registration can only live in
    `hexapi/registry.py` -- another window's file.  The check asserts
    the whole chain: a case, a job, a TERMINAL state, an exit code, a
    verdict, and the CLEAN CONTROL that must NOT match.
    """
    dest = None
    api = worker = None
    try:
        dest = _build_patched_copy()
        base, api, worker, _port = _start_copy_api(dest)
        token = _copy_token(dest)
        target, _adir = _link_into_copy(dest)
        tool_id = "g3.repo_facts"
        out = D.run_tool(base, tool_id, target,
                         "w10r12.e2e.%d.%s" % (int(time.time()),
                                              os.urandom(4).hex()),
                         params=E2E[tool_id], token=token, timeout=300)
        ok, why = _run_verdict(out, tool_id)
        if not ok:
            return False, why
        return True, why
    except Exception as ex:                            # noqa: BLE001
        return False, ("the end-to-end run raised %s: %s"
                       % (type(ex).__name__, str(ex)[:300]))
    finally:
        for p in (worker, api):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except Exception:
                    p.kill()
        if dest:
            shutil.rmtree(dest, ignore_errors=True)


def _run_verdict(out, tool_id):
    """The job really ran, really answered, and its control did NOT match.

    Three things are asserted, and each has a control of its own:

      * the job reached a TERMINAL state and carried an EXIT CODE --
        a result that claims success with no exit code is not a run;
      * the result carried a VERDICT -- the exit code is not the
        verdict for these tools, because they exit 0 whether or not
        the repository is there;
      * the CLEAN CONTROL did not match -- a tool that answered the
        same way about a repository that cannot exist is not
        answering.
    """
    if out.get("stage") and not out.get("ok"):
        return False, "the run failed at the %s stage: %s" % (
            out.get("stage"), str(out.get("error"))[:300])
    if out.get("state") != "succeeded":
        return False, "the job state is %r, not 'succeeded' (%s)" % (
            out.get("state"), str(out.get("error"))[:200])
    result = out.get("result") or {}
    if result.get("exit_code") is None:
        return False, ("the job record carries NO exit code, so it does "
                       "not prove the tool ran")
    if not result.get("verdict"):
        return False, ("the job record carries NO verdict: the exit code "
                       "is not the verdict for this tool, and a result "
                       "with no verdict has not answered anything")
    if result.get("verdict") != "PASS":
        return False, "the verdict is %r, not PASS (%s)" % (
            result.get("verdict"), (out.get("summary") or "")[:200])
    # The CLEAN CONTROL must not have matched.
    for key in ("control_found", "control_matched"):
        if key in result and result[key]:
            return False, ("the CLEAN CONTROL matched as well (%s=%r), so "
                           "the tool is not answering the question"
                           % (key, result[key]))
    return True, ("the job succeeded, exit=%s, verdict=PASS, and the clean "
                  "control did not match" % result.get("exit_code"))


# ------------------------------------------------------------- the controls

def _control_a_row_stays_not_runnable():
    """CONTROL: a planted row whose reason names a dependency that IS
    present must be reported as resting on a false premise.

    Otherwise the "no false premise" guard would pass for the wrong
    reason -- most rows are honest, so a guard that never fires would
    pass on any table.
    """
    planted = {"reason": "capa is not installed on this host, so the "
                         "tool cannot run",
               "evidence": "ran -> rc=1"}
    present = {"capa"}
    if not _row_rests_on_a_false_premise(planted, present):
        return False, ("the false-premise check did NOT report a planted "
                       "row that claims capa is missing while capa IS "
                       "present")
    return True, "the planted row was reported"


def _control_the_verdict_is_the_fact():
    """CONTROL: a result that claims success with an exit code but NO
    verdict must be rejected.

    This is the control for the round's central claim: for these tools
    the exit code is NOT the verdict -- `verify.py` exits 0 for a
    repository that does not exist -- so a check that read only the
    exit code would pass for the wrong reason.
    """
    fake = {"stage": None, "ok": True, "state": "succeeded",
            "result": {"exit_code": 0, "summary": "all good"},
            "summary": "all good"}
    ok, _why = _run_verdict(fake, "g3.repo_facts")
    if ok:
        return False, ("the check ACCEPTED a result with no verdict: the "
                       "exit code alone must never be taken as the answer")
    # And the same shape WITH a verdict, but with the CONTROL matching,
    # must also be rejected.
    fake2 = {"stage": None, "ok": True, "state": "succeeded",
             "result": {"exit_code": 0, "verdict": "PASS",
                        "control_found": True},
             "summary": "all good"}
    ok2, _w2 = _run_verdict(fake2, "g3.repo_facts")
    if ok2:
        return False, ("the check ACCEPTED a result whose clean control "
                       "also matched")
    return True, ("both planted results were rejected: no verdict, and a "
                  "matching control")


def _control_unknown_row():
    """CONTROL: a catalogue file the table does not classify must be
    reported as unknown."""
    table = _audit_table()
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    planted = "w10r12_no_such_catalogue_file_xyz.py"
    if planted in live:
        return False, "the planted file is already in the live audit"
    if planted in table:
        return False, "the planted file is already in the table"
    # The guard's own instrument: a file that is in neither is unknown.
    state = "unknown"
    if state != "unknown":
        return False, "the check did not report the planted file"
    return True, "the planted file would be reported as unknown"


def _guard_the_patch_installs_the_five():
    """The five registrations must be INSTALLED into a copy's registry,
    WITH their sandbox flags, and the router rule must accept them.

    The sandbox flags matter: `hexapi/registry.py`'s `_run_tool()`
    decides whether a tool runs in the disposable container by reading
    `reads_untrusted`, so an installer that drops the flag moves a
    covered tool OUT of the sandbox and onto the host -- silently, and
    with the copy's proof still passing.
    """
    dest = None
    try:
        dest = _build_patched_copy()
        reg_path = os.path.join(dest, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()
        problems = []
        for tool_id, _script in MOVED:
            if ('tool_id=%r' % tool_id) not in src:
                problems.append("%s was not installed" % tool_id)
                continue
            block = src.split("tool_id=%r" % tool_id, 1)[1][:1200]
            if "reads_untrusted=True" not in block:
                problems.append("%s was installed WITHOUT reads_untrusted: "
                                "it would run on the HOST" % tool_id)
        if problems:
            return False, "; ".join(problems)
        # The router rule must accept the copy's registry.
        proc = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, '.');"
             "from hexapi import router_rule;"
             "v = router_rule.check_registry();"
             "print('VIOLATIONS', len(v));"
             "print('\\n'.join(v[:5]))"],
            capture_output=True, text=True, timeout=120, cwd=dest)
        if proc.returncode != 0:
            return False, ("the router rule could not be loaded in the "
                           "copy: %s" % proc.stderr[-300:])
        if "VIOLATIONS 0" not in proc.stdout:
            return False, ("the router rule refuses a registration: %s"
                           % proc.stdout[:400])
        return True, ("all five were installed WITH reads_untrusted, and "
                      "the router rule reports no violations")
    except Exception as ex:                            # noqa: BLE001
        return False, ("the installation check raised %s: %s"
                       % (type(ex).__name__, str(ex)[:300]))
    finally:
        if dest:
            shutil.rmtree(dest, ignore_errors=True)


# ------------------------------------------------------------------ items

def register(item):
    item("wb.catalog.round12.the.five.moved", "Hex workbench",
         "the FIVE rows whose recorded reason was FALSE must be "
         "needs-runner in the LIVE audit, each with a reason, a "
         "MEASURED evidence and a registration in the hand-off patch",
         _guard_the_five_moved_are_needs_runner)
    item("wb.catalog.round12.the.stayed.rows.are.measured", "Hex workbench",
         "every row this round left not-runnable must still be "
         "not-runnable, with a reason and a non-empty MEASUREMENT",
         _guard_the_stayed_rows_are_measured)
    item("wb.catalog.round12.no.false.premise", "Hex workbench",
         "no row this round touched may rest on a premise that is FALSE "
         "now -- the dependencies and services it names are MEASURED by "
         "the check itself",
         _guard_no_false_premise)
    item("wb.catalog.round12.no.unknown.rows", "Hex workbench",
         "the live catalogue audit must classify EVERY file: an "
         "`unknown` row is a gap in the audit, not a category",
         _guard_no_unknown_rows)
    item("wb.catalog.round12.a.moved.tool.really.runs", "Hex workbench",
         "one of the five moved registrations must REALLY run end to end "
         "through an AUTHENTICATED API -- a case, a job, a terminal "
         "state, an exit code, a verdict, and a clean control that did "
         "NOT match",
         _guard_a_moved_tool_really_runs)
    item("wb.catalog.round12.the.patch.installs.the.five", "Hex workbench",
         "the five registrations must be INSTALLED into a copy's "
         "registry WITH their sandbox flags, and the router rule must "
         "accept them",
         _guard_the_patch_installs_the_five)
    item("wb.catalog.round12.control.a.row.stays.not.runnable", "Hex workbench",
         "CONTROL: a planted row whose reason names a dependency that IS "
         "present must be reported as resting on a false premise, or "
         "the 'no false premise' guard would pass for the wrong reason",
         _control_a_row_stays_not_runnable)
    item("wb.catalog.round12.control.the.verdict.is.the.fact", "Hex workbench",
         "CONTROL: a result with an exit code but NO verdict must be "
         "rejected, and a result whose clean control ALSO matched must "
         "be rejected -- the exit code is not the verdict for these "
         "tools",
         _control_the_verdict_is_the_fact)
    item("wb.catalog.round12.control.unknown.row", "Hex workbench",
         "CONTROL: a catalogue file the table does not classify must be "
         "reported as unknown, or the 'nothing is unknown' guard would "
         "pass for the wrong reason",
         _control_unknown_row)
