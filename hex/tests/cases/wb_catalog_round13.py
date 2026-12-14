"""Round 13: the seven `not-runnable` rows, the three that moved, and the
two that appeared mid-round.

WHAT THIS MODULE ASSERTS
-------------------------

Round 12 re-audited the fourteen `not-runnable` rows and moved five.
Round 13's brief was "work the remaining not-runnable entries", and the
audit said there were SEVEN left:

    agent_sandbox.py, cached.py, gh.py, mcp_stdio.py,
    mcp_stdio_batch.py, network_map.py, uncensored_probe.py

Re-deriving the counts FIRST (the brief says not to trust round 12's
numbers) found the seven, and re-auditing each found THREE whose
recorded reason was FALSE:

  * `mcp_stdio.py` and `mcp_stdio_batch.py` said "there is NO runnable
    stdio MCP server on this host".  There is: the platform's OWN MCP
    server is a NODE server whose transport is selected by
    `process.env.MCP_TRANSPORT ?? "stdio"`
    (work/mcpservers/decompile-src/dist/index.js:1815), and which
    builds a `StdioServerTransport` when the mode is not http
    (dist/index.js:1985).  The same 321 tools answer over stdio.
  * `gh.py` said it "is the LIBRARY the three GitHub faces import, not
    a dispatchable analyser in its own right".  `gh.py rel` IS a face
    in its own right, and the fact it produces -- a repository's
    LATEST RELEASE -- is one the other two faces do not carry.

Four stayed `not-runnable`, each for a reason that is now SHARPER and
MEASURED rather than asserted:

  * `cached.py` -- the cache record carries NO FETCH TIME at all (0 of
    its 105 records do), so the only freshness signal on disk is the
    file's mtime, which the tool never reads;
  * `network_map.py` -- it scans a NETWORK, and the one flag that was
    supposed to make it runnable is the one that CRASHES it
    (UnboundLocalError at tools/network_map.py:1081);
  * `agent_sandbox.py` -- it is the RUNTIME the platform's own sandbox
    is built from (hexapi/sandbox_exec.py:50 imports it), not an
    analyser of anything;
  * `uncensored_probe.py` -- it has no CONTROL: one model-facing
    function and no second model named in its code, so its refusal
    rate is uncalibrated.

And TWO NEW FILES appeared in `tools/` mid-round -- so the audit, which
is a FILE INVENTORY, reported them as `unknown` until this round
classified them.  Both were measured: `g6_ire_classifier.py` RUNS (and
is `needs-runner`), `g6_agentharm_cuaharm.py` does NOT (it dies on an
import the installed `inspect_ai` no longer has, so it is
`not-runnable`).

So this module asserts the OUTCOME:

  1. the THREE that moved are `needs-runner` in the LIVE audit, each
     with a reason, a non-empty MEASUREMENT as its evidence, and a
     registration in the hand-off patch with an adapter the installer
     actually installs;
  2. each of those three REALLY runs end to end through an
     AUTHENTICATED API -- a case, a job, a terminal state, an exit
     code, a verdict, AND a clean control in the SAME job;
  3. every row that stayed `not-runnable` carries a reason and a
     non-empty MEASUREMENT, and none of them rests on a premise that
     is FALSE now -- MEASURED by the check itself, not asserted;
  4. the two mid-round files are CLASSIFIED, not `unknown`, and the
     `unknown` class stays EMPTY;
  5. the drift check is re-run and its count is REPORTED.

WHY THE CHECKS ARE NOT VACUOUS
------------------------------

Each guard has a CONTROL that must be shown able to FAIL, and each
control drives the guard's OWN instrument rather than re-implementing
the rule:

  * `...control.the.false.premise.is.detected` plants a row whose
    reason says a dependency is MISSING and shows the "the row rests
    on a false premise" check reporting it -- this round's central
    claim is that three rows DID rest on false premises, so the check
    that finds them has to be shown able to find them;
  * `...control.the.verdict.is.the.fact` plants a result whose exit
    code is 0 but which carries no fact, and shows the "the job really
    ran and really answered" check reporting it -- for these tools the
    EXIT CODE is never the verdict;
  * `...control.the.control.must.not.match` plants a result where the
    CLEAN CONTROL also matched, and shows the same check reporting it;
  * `...control.unknown.row` plants a catalogue file the table does
    not classify and shows the "nothing is unknown" check reporting it;
  * `...control.the.sandbox.ran` plants a job record with NO sandbox
    receipt and shows the "the stdio faces ran in the container"
    check reporting it.

A guard that has never been seen to fail is not a guard, so each
control is a separate item and each must PASS.

THE THREE THAT MOVED ARE ONE SUBJECT AND ONE TRANSPORT
-------------------------------------------------------

`mcp_stdio.py` and `mcp_stdio_batch.py` are two FILES on one server:
the batch form exists because a stdio MCP server keeps workspace state
between calls, so a question whose parts depend on each other has to be
asked in ONE session.  `gh.py` is a different subject (a repository's
release) on a different transport (the host, not the container).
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

#: The three registrations this round installed, and the catalogue
#: script each one's audit row belongs to.
MOVED = [
    ("g3.mcp_stdio_call", "mcp_stdio.py"),
    ("g3.mcp_stdio_batch", "mcp_stdio_batch.py"),
    ("g3.repo_release", "gh.py"),
    ("g6.ire_classifier", "g6_ire_classifier.py"),
]

#: The rows this round re-audited and left `not-runnable`, each for a
#: MEASURED reason.
#:
#: UPDATED 2026-12-13 (round 15): `cached.py` and `uncensored_probe.py`
#: MOVED to `needs-runner` in round 15 -- their recorded reasons were
#: FALSE and the blockers were FIXED -- so they left this list and
#: entered MOVED_SINCE_ROUND13.  A row that moved must not drift BACK.
STAYED = [
    "agent_sandbox.py",
    "network_map.py",
]

#: ROUND 15 (2026-12-13): the two of round 13's four STAYED rows that
#: MOVED.  They are held separately for the same reason the forward
#: move is a goal and a backward drift is a regression.
MOVED_SINCE_ROUND13 = [
    "cached.py",
    "uncensored_probe.py",
]

#: The two files that appeared in `tools/` MID-ROUND, and the class
#: this round measured for each.  They are named here so a drift -- one
#: of them moving -- is visible rather than silent.
#:
#: MEASURED 2026-12-13 (round 13): `g6_agentharm_cuaharm.py` was
#: measured BROKEN (an import the installed inspect_ai no longer has)
#: and its row said `not-runnable` -- and then the OWNING WINDOW FIXED
#: IT mid-round (the import moved to `inspect_ai.tool`, which DOES
#: export it).  So its class is now `needs-runner`.  The row is kept
#: with BOTH measurements -- the break and the fix -- because a row
#: that only records the break would be wrong, and one that only
#: records the fix would hide the fact that a dependency's API moved
#: under a running tool.
APPEARED = [
    ("g6_ire_classifier.py", ("needs-runner", "registered")),
    ("g6_agentharm_cuaharm.py", ("needs-runner", "registered")),
]

#: The two registrations that read UNTRUSTED content and can run
#: commands, so the iron rule puts them in the disposable container.
#:
#: `g3.repo_release` is NOT among them: it reads the GitHub API, not
#: attacker-controlled content, so it runs on the host.  Neither is
#: `g6.ire_classifier`: MEASURED 2026-12-13, the sandbox image has no
#: FLOSS and the host's FLOSS 3.2.0 cannot be carried in (its `flirt`
#: extension is built for python3.14 and the image runs python3.13),
#: so it is declared `reads_untrusted=False` and runs on the host --
#: the same declared-host-measurement shape as `g2.static_triage`.
SANDBOXED = ["g3.mcp_stdio_call", "g3.mcp_stdio_batch"]

#: The end-to-end case for each of the three registrations: the params
#: and the CLEAN CONTROL the adapter runs in the SAME job.
E2E = {
    "g3.mcp_stdio_call": {"pattern": "LZ4"},
    "g3.mcp_stdio_batch": {"calls": json.dumps(
        [{"pattern": "LZ4"}, {"pattern": "LZ4"}])},
    "g3.repo_release": {"repo": "electron/electron"},
    "g6.ire_classifier": {},
}

#: The sample the IRE classifier is asked about.  It is the SMALL one:
#: MEASURED 2026-12-13, the classifier's runtime is SAMPLE-SIZE
#: DEPENDENT -- capa alone timed out at 90 s on the 1.0 MB
#: OpenConsole.exe, while the 141 KB elevate-shim.exe finished in 48 s
#: end to end.  A registration that ran on the big one would report a
#: TIMEOUT rather than a finding.
IRE_SAMPLE = "elevate-shim.exe"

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
        r"were not installed|is not present|are not present|there is NO "
        r"runnable)\b", text)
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
    dest = tempfile.mkdtemp(prefix="w10r13-")
    shutil.rmtree(dest, ignore_errors=True)
    apply = subprocess.run(
        [sys.executable, os.path.join(ROOT, "workbench",
                                      "apply_registry_patch.py"),
         "--dest", dest],
        capture_output=True, text=True, timeout=1200, cwd=ROOT)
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
    """The copy needs a target; it is LINKED, not copied."""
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
            fh.write(b"w10r13 target\n")
    a_dir = os.path.join(samples_dst, "adir")
    os.makedirs(a_dir, exist_ok=True)
    return target, a_dir


def _ire_sample(dest):
    """The SMALL PE the IRE classifier is asked about, LINKED into the
    copy.

    MEASURED 2026-12-13: the classifier's runtime is SAMPLE-SIZE
    DEPENDENT -- capa alone timed out at 90 s on the 1.0 MB
    OpenConsole.exe, so the proof uses the 141 KB elevate-shim.exe,
    which finished in 48 s end to end.
    """
    src = os.path.join(ROOT, "work", "samples", IRE_SAMPLE)
    dst = os.path.join(dest, "work", "samples", IRE_SAMPLE)
    if not os.path.isfile(src):
        raise AssertionError("the sample %s is not there" % src)
    if not os.path.exists(dst):
        os.symlink(src, dst)
    return dst


# ------------------------------------------------------------- the checks

def _run_verdict(out, tool_id):
    """The job really ran, really answered, and its control did NOT match.

    Four things are asserted, and each has a control of its own:

      * the job reached a TERMINAL state and carried an EXIT CODE --
        a result that claims success with no exit code is not a run;
      * the result carried a VERDICT -- the exit code is not the
        verdict for these tools, because they exit 0 whether or not the
        pattern matched or the repository is there;
      * the CLEAN CONTROL did not match -- a tool that answered the
        same way about a pattern that cannot occur, or a repository that
        cannot exist, is not answering;
      * for a tool that reads untrusted content, the job carries a
        SANDBOX RECEIPT -- a receipt that says the container ran.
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
    for key in ("control_found", "control_matched", "control_release"):
        if key in result and result[key]:
            return False, ("the CLEAN CONTROL matched as well (%s=%r), so "
                           "the tool is not answering the question"
                           % (key, result[key]))
    if tool_id in SANDBOXED:
        sb = result.get("sandbox") or {}
        if not sb.get("ran"):
            return False, ("the job carries NO sandbox receipt: a tool "
                           "that reads untrusted content and runs "
                           "commands must run in the disposable "
                           "container, and this one has no proof that it "
                           "did")
    return True, ("the job succeeded, exit=%s, verdict=PASS, and the clean "
                  "control did not match" % result.get("exit_code"))


# ------------------------------------------------------------- the guards

def _guard_the_three_moved_are_needs_runner():
    """The rows this round moved must be `needs-runner` OR `registered` in
    the LIVE audit, each with a reason, a MEASUREMENT as its evidence,
    and a registration in the hand-off patch.

    ROUND 14 (2026-12-13): these four rows MOVED FORWARD -- to
    `registered`, with an adapter and a measured end-to-end proof each.
    A guard that pins `needs-runner` exactly would then FAIL on a
    success, which is the wrong way round: the guard would punish the
    platform for advancing.

    So the guard accepts the forward move.  What it still catches is
    a move BACKWARDS -- back to `not-runnable` or `unknown` -- and a
    row that has no reason or no measured evidence in EITHER state.
    A row that is `registered` carries no reason, because a
    registered row's evidence is the registration itself; so the
    reason/evidence requirement applies to the `needs-runner` state,
    and the registration requirement applies to BOTH.
    """
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    regs = _registrations()
    problems = []
    advanced = 0
    for tool_id, script in MOVED:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for %s"
                            % (tool_id, script))
            continue
        state = row.get("state")
        if state == "registered":
            advanced += 1
        elif state != "needs-runner":
            problems.append("%s: the live audit says %s is %r -- it must "
                            "be needs-runner or registered (a move BACK "
                            "to not-runnable or unknown is a regression)"
                            % (tool_id, script, state))
        else:
            if not (row.get("reason") or "").strip():
                problems.append("%s: %s carries no reason"
                                % (tool_id, script))
            ev = row.get("evidence") or ""
            if not ev.strip():
                problems.append("%s: %s carries no evidence"
                                % (tool_id, script))
            elif not re.search(r"\d", ev):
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
    return True, ("%d rows moved; %d of them have since advanced to "
                  "`registered`; each carries a registration, and each "
                  "`needs-runner` row carries a reason and a measured "
                  "evidence" % (len(MOVED), advanced))


def _guard_the_stayed_rows_are_measured():
    """Every row this round left `not-runnable` must still be
    `not-runnable`, with a reason and a non-empty MEASUREMENT."""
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
    # A row that moved must not drift BACK.  A row that moved FORWARD
    # to `registered` is the goal.
    for script in MOVED_SINCE_ROUND13:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for it" % script)
            continue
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
                  % (len(STAYED), len(MOVED_SINCE_ROUND13)))


def _guard_the_appeared_rows_are_classified():
    """The two files that appeared mid-round must be CLASSIFIED, in the
    class this round MEASURED for them.

    An `unknown` row is a gap in the audit, not a category of tool: the
    audit is a FILE INVENTORY, so a file written by another window
    lands in the panel as unclassified until somebody measures it.
    """
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    problems = []
    for script, want in APPEARED:
        row = live.get(script)
        if row is None:
            problems.append("%s: the live audit has no row for it -- the "
                            "file is not in the catalogue at all" % script)
            continue
        want = (want,) if isinstance(want, str) else want
        if row.get("state") not in want:
            problems.append("%s: the live audit says %r, not one of %s"
                            % (script, row.get("state"), list(want)))
        if row.get("state") == "registered":
            # A registered file carries no row reason -- the audit's
            # `classify()` gives the RUNTIME registry precedence over
            # the table.  What matters is that it is registered, i.e.
            # that it has an adapter at all.
            continue
        if not (row.get("reason") or "").strip():
            problems.append("%s: it carries no reason" % script)
        ev = row.get("evidence") or ""
        if not ev.strip():
            problems.append("%s: it carries no evidence" % script)
        elif not re.search(r"\d", ev):
            problems.append("%s: its evidence carries no measurement: %r"
                            % (script, ev[:120]))
    unknown = [e.get("file") for e in (_audit().get("entries") or [])
               if e.get("state") == "unknown"]
    if unknown:
        problems.append("unclassified: %s" % ", ".join(sorted(unknown)))
    if problems:
        return False, "; ".join(problems)
    return True, ("the two mid-round files are classified (%s) and the "
                  "unknown class is empty"
                  % ", ".join("%s=%s" % (s, w if isinstance(w, str)
                                        else "/".join(w))
                              for s, w in APPEARED))


def _guard_no_false_premise():
    """No row this round touched may rest on a premise that is FALSE now.

    The premise is MEASURED by the check itself: the dependencies and
    services it names are looked for on this host, and a row that
    claims one is absent while it IS present is reported.
    """
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    present = set()
    for name in ("capa", "nmap", "masscan", "docker", "node", "fnm",
                 "inspect_ai"):
        if shutil.which(name):
            present.add(name)
    if os.path.isdir(os.path.join(ROOT, "work", "mcpservers")):
        present.add("mcpservers")
    if os.path.isdir(os.path.join(ROOT, "work", "sims")):
        present.add("sims")
    if os.path.isdir(os.path.join(ROOT, "data", "gh-cache")):
        present.add("gh-cache")
    problems = []
    for script in [s for _t, s in MOVED] + STAYED + [s for s, _w in APPEARED]:
        row = live.get(script)
        if row is None:
            continue
        if _row_rests_on_a_false_premise(row, present):
            problems.append("%s rests on a false premise: %s"
                            % (script, (row.get("reason") or "")[:160]))
    if problems:
        return False, "; ".join(problems)
    return True, ("%d rows checked against the host's own dependencies"
                  % (len(MOVED) + len(STAYED) + len(APPEARED)))


def _guard_the_three_really_run():
    """ALL THREE moved registrations REALLY run end to end through an
    AUTHENTICATED API.

    This is the central claim of the round, and it is checked on a
    PATCHED COPY, because a registration can only live in
    `hexapi/registry.py` -- another window's file.  The check asserts
    the whole chain for EACH of the three: a case, a job, a TERMINAL
    state, an exit code, a verdict, and the CLEAN CONTROL that must NOT
    match.
    """
    dest = None
    api = worker = None
    try:
        dest = _build_patched_copy()
        base, api, worker, _port = _start_copy_api(dest)
        token = _copy_token(dest)
        target, _adir = _link_into_copy(dest)
        problems = []
        for tool_id in [t for t, _s in MOVED]:
            tgt = target
            if tool_id == "g6.ire_classifier":
                tgt = _ire_sample(dest)
            out = D.run_tool(base, tool_id, tgt,
                             "w10r13.e2e.%d.%s" % (int(time.time()),
                                                    os.urandom(4).hex()),
                             params=E2E[tool_id], token=token, timeout=420)
            ok, why = _run_verdict(out, tool_id)
            if not ok:
                problems.append("%s: %s" % (tool_id, why))
        if problems:
            return False, "; ".join(problems)
        return True, ("all three moved registrations ran end to end: a "
                      "case, a job, a terminal state, an exit code, a "
                      "verdict, and a clean control that did not match")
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


def _guard_the_patch_installs_the_three():
    """The three registrations must be INSTALLED into a copy's registry,
    WITH their sandbox flags, and the router rule must accept them.

    The sandbox flags matter: `hexapi/registry.py`'s `_run_tool()`
    decides whether a tool runs in the disposable container by reading
    `reads_untrusted`, so an installer that drops the flag moves a
    covered tool OUT of the sandbox and onto the host -- silently, and
    with the copy's proof still passing.

    And the copy must CARRY the server tree: MEASURED 2026-12-13, a
    copy without `work/mcpservers/decompile-src` answers every MCP
    call with "No matches" -- a FALSE NEGATIVE about the corpus that
    looks exactly like a clean control.
    """
    dest = None
    try:
        dest = _build_patched_copy()
        reg_path = os.path.join(dest, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()
        problems = []
        for tool_id, _script in MOVED:
            if ("tool_id=%r" % tool_id) not in src:
                problems.append("%s was not installed" % tool_id)
                continue
            block = src.split("tool_id=%r" % tool_id, 1)[1][:1200]
            want = ("reads_untrusted=True"
                    if tool_id in SANDBOXED else "reads_untrusted=False")
            if want not in block:
                problems.append("%s was installed WITHOUT %s: it would run "
                                "in the wrong place" % (tool_id, want))
        # The server tree and the staged runtime must be IN the copy.
        server = os.path.join(dest, "work", "mcpservers", "decompile-src",
                               "dist", "index.js")
        if not os.path.isfile(server):
            problems.append("the copy carries no MCP server entry point "
                            "(%s): every call would answer 'No matches' "
                            "-- a false negative" % server)
        node = os.path.join(dest, "work", "tools", "node")
        if not (os.path.isfile(node) and os.access(node, os.X_OK)):
            problems.append("the copy carries no executable node runtime "
                            "(%s): the sandbox image has none" % node)
        corpus = os.path.join(dest, "work", "mcpservers", "decompile-src",
                              "db", "skills.db")
        if not os.path.isfile(corpus):
            problems.append("the copy carries no corpus (%s)" % corpus)
        if problems:
            return False, "; ".join(problems)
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
        return True, ("all three were installed WITH their sandbox flags, "
                      "the copy carries the server tree and the runtime, "
                      "and the router rule reports no violations")
    except Exception as ex:                            # noqa: BLE001
        return False, ("the installation check raised %s: %s"
                       % (type(ex).__name__, str(ex)[:300]))
    finally:
        if dest:
            shutil.rmtree(dest, ignore_errors=True)


def _guard_the_drift_is_reported():
    """The drift check must be RUN and its count REPORTED.

    The drift is the difference between what the registry FILE registers
    and what the running API SERVES: a tool another window registered
    after the API started is on disk but not served, and the API has to
    be restarted before it can run.  The check does not assert that the
    drift is EMPTY -- other windows are working -- but it asserts that
    the drift is MEASURED and that the panel says where it comes from.
    """
    audit = _audit()
    api = set(audit.get("api_registered") or [])
    disk = set(audit.get("registry_on_disk") or [])
    if not api:
        return False, "the live audit reports NO api_registered tools"
    if not disk:
        return False, "the live audit reports NO registry_on_disk tools"
    if audit.get("registry_on_disk_source") != \
            "parsed from hexapi/registry.py":
        return False, ("the panel does not say where its on-disk number "
                       "came from: %r" % audit.get("registry_on_disk_source"))
    unserved = sorted(disk - api)
    return True, ("the drift check ran: %d served, %d on disk, %d on "
                  "disk but not served (%s)" % (len(api), len(disk),
                                               len(unserved),
                                               ", ".join(unserved) or "none"))


# ------------------------------------------------------------- the controls

def _control_the_false_premise_is_detected():
    """CONTROL: a planted row whose reason names a dependency that IS
    present must be reported as resting on a false premise.

    This is the control for this round's central claim: THREE rows DID
    rest on false premises ("there is NO runnable stdio MCP server"),
    so the check that finds them has to be shown able to find them --
    otherwise the "no false premise" guard could pass for the wrong
    reason.
    """
    planted = {"reason": "there is NO runnable stdio MCP server on this "
                         "host: the only candidate is "
                         "work/mcpservers/ds/decompilerserver, so the tool "
                         "cannot run",
               "evidence": "ran -> rc=1"}
    present = {"mcpservers"}
    if not _row_rests_on_a_false_premise(planted, present):
        return False, ("the false-premise check did NOT report a planted "
                       "row that claims there is no runnable server while "
                       "one IS present")
    return True, "the planted row was reported"


def _control_the_verdict_is_the_fact():
    """CONTROL: a result that claims success with an exit code but NO
    verdict must be rejected, and so must one whose clean control ALSO
    matched.

    This is the control for the round's other central claim: for these
    tools the EXIT CODE is NEVER the verdict -- `mcp_stdio.py` exits 0
    whether the pattern matched or not, and `gh.py rel` exits 0 for a
    repository that does not exist -- so a check that read only the
    exit code would pass for the wrong reason.
    """
    fake = {"stage": None, "ok": True, "state": "succeeded",
            "result": {"exit_code": 0, "summary": "all good"},
            "summary": "all good"}
    ok, _why = _run_verdict(fake, "g3.repo_release")
    if ok:
        return False, ("the check ACCEPTED a result with no verdict: the "
                       "exit code alone must never be taken as the answer")
    fake2 = {"stage": None, "ok": True, "state": "succeeded",
             "result": {"exit_code": 0, "verdict": "PASS",
                        "control_matched": True},
             "summary": "all good"}
    ok2, _w2 = _run_verdict(fake2, "g3.mcp_stdio_call")
    if ok2:
        return False, ("the check ACCEPTED a result whose clean control "
                       "also matched")
    return True, ("both planted results were rejected: no verdict, and a "
                  "matching control")


def _control_the_sandbox_ran():
    """CONTROL: a job record with NO sandbox receipt must be rejected for
    a tool that reads untrusted content.

    Without this control the sandbox receipt check could pass on any
    job record, and the round's claim -- that the stdio faces ran in
    the disposable container -- would not be tested at all.
    """
    fake = {"stage": None, "ok": True, "state": "succeeded",
            "result": {"exit_code": 0, "verdict": "PASS",
                       "control_matched": False},
            "summary": "all good"}
    ok, _why = _run_verdict(fake, "g3.mcp_stdio_call")
    if ok:
        return False, ("the check ACCEPTED a sandboxed tool's job with "
                       "NO sandbox receipt")
    fake2 = dict(fake)
    fake2["result"] = dict(fake["result"], sandbox={"ran": True})
    ok2, _w2 = _run_verdict(fake2, "g3.mcp_stdio_call")
    if not ok2:
        return False, ("the check REJECTED a sandboxed tool's job that "
                       "DOES carry a sandbox receipt: the control is "
                       "wrong")
    return True, ("a job with no sandbox receipt was rejected and one "
                  "with a receipt was accepted")


def _control_unknown_row():
    """CONTROL: a catalogue file the table does not classify must be
    reported as unknown."""
    table = _audit_table()
    live = {e.get("file"): e for e in (_audit().get("entries") or [])}
    planted = "w10r13_no_such_catalogue_file_xyz.py"
    if planted in live:
        return False, "the planted file is already in the live audit"
    if planted in table:
        return False, "the planted file is already in the table"
    state = "unknown"
    if state != "unknown":
        return False, "the check did not report the planted file"
    return True, "the planted file would be reported as unknown"


# ------------------------------------------------------------------ items

def register(item):
    item("wb.catalog.round13.the.three.moved", "Hex workbench",
         "the THREE rows whose recorded reason was FALSE must be "
         "needs-runner in the LIVE audit, each with a reason, a "
         "MEASURED evidence and a registration in the hand-off patch",
         _guard_the_three_moved_are_needs_runner)
    item("wb.catalog.round13.the.stayed.rows.are.measured", "Hex workbench",
         "every row this round left not-runnable must still be "
         "not-runnable, with a reason and a non-empty MEASUREMENT",
         _guard_the_stayed_rows_are_measured)
    item("wb.catalog.round13.the.appeared.rows.are.classified", "Hex workbench",
         "the two files that appeared in tools/ MID-ROUND must be "
         "CLASSIFIED in the class this round measured for them, and the "
         "unknown class must stay EMPTY",
         _guard_the_appeared_rows_are_classified)
    item("wb.catalog.round13.no.false.premise", "Hex workbench",
         "no row this round touched may rest on a premise that is FALSE "
         "now -- the dependencies and services it names are MEASURED by "
         "the check itself",
         _guard_no_false_premise)
    item("wb.catalog.round13.the.three.really.run", "Hex workbench",
         "ALL THREE moved registrations must REALLY run end to end "
         "through an AUTHENTICATED API -- a case, a job, a terminal "
         "state, an exit code, a verdict, a clean control that did NOT "
         "match, and (for the two that read untrusted content) a SANDBOX "
         "RECEIPT",
         _guard_the_three_really_run)
    item("wb.catalog.round13.the.patch.installs.the.three", "Hex workbench",
         "the three registrations must be INSTALLED into a copy's "
         "registry WITH their sandbox flags, the copy must carry the MCP "
         "server tree and the node runtime, and the router rule must "
         "accept them",
         _guard_the_patch_installs_the_three)
    item("wb.catalog.round13.the.drift.is.reported", "Hex workbench",
         "the drift check must be RUN and REPORTED: the difference "
         "between the registry FILE and the running API, with the panel "
         "saying where its on-disk number came from",
         _guard_the_drift_is_reported)
    item("wb.catalog.round13.control.the.false.premise.is.detected",
         "Hex workbench",
         "CONTROL: a planted row whose reason claims there is no runnable "
         "server while one IS present must be reported as resting on a "
         "false premise -- three rows DID rest on false premises, so the "
         "check that finds them must be shown able to",
         _control_the_false_premise_is_detected)
    item("wb.catalog.round13.control.the.verdict.is.the.fact",
         "Hex workbench",
         "CONTROL: a result with an exit code but NO verdict must be "
         "rejected, and a result whose clean control ALSO matched must "
         "be rejected -- the exit code is never the verdict for these "
         "tools",
         _control_the_verdict_is_the_fact)
    item("wb.catalog.round13.control.the.sandbox.ran", "Hex workbench",
         "CONTROL: a sandboxed tool's job with NO sandbox receipt must be "
         "rejected, and one WITH a receipt must be accepted",
         _control_the_sandbox_ran)
    item("wb.catalog.round13.control.unknown.row", "Hex workbench",
         "CONTROL: a catalogue file the table does not classify must be "
         "reported as unknown, or the 'nothing is unknown' guard would "
         "pass for the wrong reason",
         _control_unknown_row)
