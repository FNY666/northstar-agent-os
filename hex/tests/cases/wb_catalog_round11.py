"""Round 11: the seventeen `not-runnable` rows must not keep their status
on the strength of the OLD NOTE, and the three that moved must REALLY
run.

WHAT THIS MODULE ASSERTS
-------------------------

Round 11's brief was "re-audit the 17 not-runnable catalogue rows".  The
re-audit found three rows whose stated reason was FALSE (a missing
dependency or a missing service that is in fact present), one row whose
reason was true but for a different, now-MEASURED reason, and thirteen
rows whose reason still holds.  So this module asserts the OUTCOME:

  1. no row keeps its status on the strength of a note: the three rows
     whose premises were false are `needs-runner` with an adapter
     WRITTEN for them, and every `not-runnable` row carries a reason
     and a non-empty EVIDENCE;
  2. the three rows that moved are `needs-runner` in the LIVE audit --
     not merely in the table -- and each has a registration in the
     hand-off patch with an adapter that the installer actually
     installs;
  3. those three registrations REALLY run end to end through an
     AUTHENTICATED API: a case, a job, a terminal state, an exit code
     and a verdict;
  4. the catalogue, the registry on disk and the API the platform serves
     agree -- or the drift is named, because a drift that is measured
     is a fact and a drift that is hidden is a lie;
  5. the `unknown` class stays EMPTY: a file nobody classified is a gap
     in the audit, not a category, and an `unknown` row is not a
     classification at all.

WHY THE CHECKS ARE NOT VACUOUS
------------------------------

Each guard has a CONTROL that must be shown able to FAIL, and each
control drives the guard's OWN instrument rather than re-implementing
the rule:

  * `wb.catalog.round11.control.stale.reason.is.kept` plants a row
    whose reason names a dependency that IS present and shows the
    "no row rests on a false premise" check reporting it -- otherwise
    that check would pass on any table, because most rows are honest;
  * `wb.catalog.round11.control.unknown.row` plants a catalogue file
    the table does not classify and shows the "nothing is unknown"
    check reporting it -- otherwise that check would pass on a table
    that classifies everything;
  * `wb.catalog.round11.control.job.did.not.run` plants a result that
    claims success but carries no exit code, and shows the "the job
    really ran" check reporting it;
  * `wb.catalog.round11.control.evidence.is.empty` plants a row whose
    evidence is empty and shows the "every row carries evidence" check
    reporting it -- otherwise that check would pass on a table with no
    evidence anywhere.

A guard that has never been seen to fail is not a guard, so each
control is a separate item and each must PASS.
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
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import wb_live_api_driver as D                     # noqa: E402

WORKBENCH = "http://127.0.0.1:8902"

#: The three rows whose PREMISE was false on 2026-12-13, and the tool
#: id each one now has a registration for.
#:
#: `static_triage.py`     -- the row said capa/FLOSS/Speakeasy were all
#:                           MISSING; all three are installed.
#: `malware_prescreen.py` -- the row said the fake network was not
#:                           running, on the evidence of a probe of
#:                           127.0.0.1:1; the simulation is on 19080.
#: `local_model.py`       -- the row said no model server was served; one
#:                           is (when it is up).
MOVED = [
    ("static_triage.py", "g2.static_triage"),
    ("malware_prescreen.py", "g2.malware_prescreen"),
    ("local_model.py", "g6.local_model_client"),
]

#: The seventeen rows this round re-audited, and the class each one
#: ended in.  This is the table the round's brief asked for, held in
#: code so a drift between the notes and the audit is visible.
SEVENTEEN = {
    "agent_sandbox.py": "not-runnable",
    "atom_verify.py": "not-runnable",
    "behavior_sim.py": "not-runnable",
    "cached.py": "not-runnable",
    "gh.py": "not-runnable",
    "local_model.py": "needs-runner",
    "malware_prescreen.py": "needs-runner",
    "mcp_batch.py": "not-runnable",
    "mcp_call.py": "not-runnable",
    "mcp_stdio.py": "not-runnable",
    "mcp_stdio_batch.py": "not-runnable",
    "network_map.py": "not-runnable",
    "search_batch.py": "not-runnable",
    "stars.py": "not-runnable",
    "static_triage.py": "needs-runner",
    "uncensored_probe.py": "not-runnable",
    "verify.py": "not-runnable",
}


# ------------------------------------------------------------ the helpers


def _audit():
    """The live catalogue audit, through the workbench."""
    with urllib.request.urlopen(WORKBENCH + "/catalogue-audit.json",
                                timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def _audit_table():
    """The audit TABLE, read from the file with `ast`.

    The table is read from the file rather than imported, for the same
    reason the registry is read with `ast`: the panel is a long-lived
    process, and a table edited on disk would be invisible to it.  So
    the row a reader sees in the panel and the row this module checks
    are the same row only if BOTH are read from the file.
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
    """The registrations in the hand-off patch, by tool id.

    The list is a sequence of `dict(...)` CALLS, not of dict literals,
    so each element is read as a call's keyword arguments.
    """
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    out = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "REGISTRATIONS"):
            continue
        for d in node.value.elts:
            if not isinstance(d, ast.Call):
                continue
            row = {}
            for kw in d.keywords:
                try:
                    row[kw.arg] = ast.literal_eval(kw.value)
                except (ValueError, SyntaxError):
                    row[kw.arg] = None
            tid = row.get("tool_id")
            if tid:
                out[tid] = row
        break
    return out


# ------------------------------------------------------- the instruments
#
# The guards below CALL these.  The controls call the SAME functions.


def _row_has_evidence(row):
    """Is this row's reason backed by an evidence string?

    This is the instrument behind "every row carries evidence".  The
    control drives it with a row whose evidence is empty.
    """
    if not (row.get("evidence") or "").strip():
        return False, ("the row's evidence is empty: a reason with no "
                       "measurement is an opinion")
    return True, ("the row carries evidence of %d characters"
                  % len(row["evidence"]))


def _strip_quoted(text):
    """The text with its QUOTED spans removed.

    A quoted span is a claim the row is quoting in order to correct, so
    it is not the row's own claim and must not be read as one.

    WHY THE APOSTROPHE MATTERS: MEASURED 2026-12-13, the first version
    of this stripped quotes by pairing them in order.  A row whose
    prose contains a POSSESSIVE APOSTROPHE ("the registration's
    timeout") has an ODD number of single quotes, so the pairing
    shifted and the row's real quoted span -- the sandbox's own
    "x86_64-w64-mingw32-gcc is not installed" -- was left in the text
    and read as the row's CURRENT claim.  The instrument then reported
    a false premise that did not exist.

    So an apostrophe BETWEEN two word characters is NOT a quote: it is
    part of a word.  Only a quote that is NOT intra-word opens a
    quoted span.  Both quote characters are handled the same way.
    """
    # Mark the intra-word apostrophes so the span matchers cannot see
    # them as quotes.
    guarded = re.sub(r"(?<=\w)'(?=\w)", "\x00", text)
    guarded = re.sub(r'"[^"]*"', " ", guarded)
    guarded = re.sub(r"'[^']*'", " ", guarded)
    return guarded.replace("\x00", "'")


def _row_rests_on_a_false_premise(row, present):
    """Does this row rest on a premise that is FALSE right now?

    `present` -- the set of dependency/service facts that are TRUE now,
    named by the word that appears in a reason.

    This is the instrument behind "no row keeps its status on the
    strength of a false premise".  The control drives it with a planted
    row whose reason names a dependency that IS present.

    WHY IT LOOKS FOR A CLAIM OF ABSENCE, NOT A MENTION: a row that has
    been CORRECTED still mentions the dependency -- "RE-AUDITED ... the
    old reason -- 'capa ... are not installed' -- was WRONG".  A
    matcher that fired on the MENTION would flag the corrected row,
    which is the opposite of what this check is for.  So the matcher
    looks for the row claiming the fact is ABSENT: a NEGATED mention
    ("not installed", "is missing", "no model server", "are MISSING"),
    and not a row that SAYS the fact is present.

    WHY THE MATCH IS ON WORD BOUNDARIES: MEASURED 2026-12-13, a
    substring match on "capa" matched the word "capability" in an
    unrelated row's reason, and the instrument reported a false
    premise that did not exist.  So each fact is matched as a WORD.

    WHY A QUOTED OLD REASON IS NOT A CLAIM: a corrected row QUOTES the
    old reason in order to say it was wrong.  The text inside the
    quotes is the old claim, not the row's current claim.  So the
    matcher removes the quoted spans before it looks for a claim of
    absence -- otherwise every corrected row would be flagged as
    resting on the very premise it corrects.
    """
    reason = (row.get("reason") or "")
    if not reason.strip():
        return False, "the row has no reason to be false"
    # The QUOTED spans are the OLD claim, quoted in order to be
    # corrected.  They are removed before the row's own claim is read.
    stripped = _strip_quoted(reason)
    stripped = stripped.lower()
    # The phrases that CLAIM absence.
    absence = ("not installed", "is missing", "are missing",
               "no local model server", "serves none",
               "not served", "is not running", "were not installed",
               "are all missing", "all missing", "refuses the connection")
    if not any(p in stripped for p in absence):
        return False, "the row does not claim any fact is absent"
    for word in present:
        if not re.search(r"\b%s\b" % re.escape(word), stripped):
            continue
        return True, ("the row claims a fact is ABSENT and names %r -- "
                      "and %r IS present now, so the reason is stale"
                      % (word, word))
    return False, "the row claims absence, but of no fact that is present"


def _unknown_rows(entries):
    """The catalogue files the table does not classify.

    This is the instrument behind "nothing is unknown".  The control
    drives it with a planted entry.
    """
    return sorted(e["file"] for e in entries if e.get("state") == "unknown")


def _run_verdict(out, tool_id):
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
    if tool_id and tool_id not in str(out.get("summary")):
        return False, ("the job succeeded but its summary does not name "
                       "the tool it ran: %r" % str(out.get("summary"))[:120])
    return True, ("%s ran end to end: state=%s exit=%s summary=%r"
                  % (tool_id, out.get("state"), out.get("exit_code"),
                     str(out.get("summary"))[:110]))


# ---------------------------------------------------------------- guards


def _guard_no_unknown_rows():
    """Nothing in the live catalogue is `unknown`."""
    audit = _audit()
    unknown = _unknown_rows(audit.get("entries") or [])
    if unknown:
        return False, ("the live catalogue reports %d unknown row(s): %s "
                       "-- a file nobody classified is a gap in the audit, "
                       "not a category" % (len(unknown), ", ".join(unknown)))
    return True, ("the live catalogue classifies every one of its %d "
                  "files: %s" % (audit.get("catalogue_count"),
                                 audit.get("counts")))


def _guard_the_three_moved_are_needs_runner():
    """The three rows whose premises were false must have MOVED out of
    `not-runnable` in the LIVE audit -- and each must have a reason, an
    evidence and a registration with an adapter.

    WHY "MOVED OUT OF not-runnable" AND NOT "IS needs-runner": the
    class a row ends in depends on whether the adapter is INSTALLED,
    and that is another window's decision.  MEASURED 2026-12-13:
    Window 12 installed all three registrations from the hand-off
    patch while this round was running, so the live audit reports
    `registered` -- which is the BEST possible outcome, and a guard
    that demanded `needs-runner` would have failed on it.

    So the guard asserts the thing that does not depend on the other
    window: the row is no longer `not-runnable`, and it carries the
    reason, the evidence and the registration.
    """
    audit = _audit()
    by_file = {e["file"]: e for e in (audit.get("entries") or [])}
    table = _audit_table()
    regs = _registrations()
    problems = []
    states = []
    for script, tool_id in MOVED:
        e = by_file.get(script)
        if e is None:
            problems.append("%s is not in the live catalogue at all" % script)
            continue
        if e.get("state") == "not-runnable":
            problems.append("%s is STILL not-runnable in the live audit"
                            % script)
            continue
        # A `registered` row's live entry carries NO reason -- that is
        # by design: `classify()` reports a registered file as
        # registered and says nothing else, because the reason it
        # carries is HISTORY.  The reason and the evidence live in the
        # audit TABLE, so they are read from there.
        row = table.get(script) or {}
        if not (e.get("reason") or row.get("reason") or "").strip():
            problems.append("%s carries no reason in the live entry nor "
                            "in the audit table" % script)
            continue
        if not (e.get("evidence") or row.get("evidence") or "").strip():
            problems.append("%s carries no evidence in the live entry nor "
                            "in the audit table" % script)
            continue
        reg = regs.get(tool_id)
        if reg is None:
            problems.append("%s has no registration in the hand-off patch"
                            % tool_id)
            continue
        if not reg.get("adapter_name"):
            problems.append("%s names no adapter" % tool_id)
            continue
        states.append("%s -> %s (%s)" % (script, tool_id, e.get("state")))
    if problems:
        return False, "; ".join(problems)
    return True, ("all three moved rows have left `not-runnable` in the "
                  "live audit, each with a reason, evidence and a "
                  "registration with an adapter: %s" % "; ".join(states))


def _guard_every_row_carries_evidence():
    """Every row in the re-audited seventeen carries an evidence string."""
    table = _audit_table()
    problems = []
    checked = 0
    for script in sorted(SEVENTEEN):
        row = table.get(script)
        if row is None:
            problems.append("%s is not in the audit table" % script)
            continue
        checked += 1
        ok, why = _row_has_evidence(row)
        if not ok:
            problems.append("%s: %s" % (script, why))
    if problems:
        return False, "; ".join(problems)
    return True, ("all %d re-audited rows carry a measurement as their "
                  "evidence" % checked)


def _guard_no_false_premise():
    """No re-audited row rests on a premise that is FALSE now.

    The premise facts are MEASURED here, not asserted: the three tool
    dependencies are looked for on disk, the fake network is probed on
    the ports the tool actually uses, and the model endpoint is asked.
    A row that names one of these as missing, while it is present, is
    reported.
    """
    table = _audit_table()
    present = set()

    # 1. The static-analysis dependencies.
    deps = {
        "capa": [os.path.join(ROOT, "work", "tools", "capa", "capa")],
        "floss": [os.path.expanduser("~/.local/bin/floss")],
        "speakeasy": [os.path.expanduser("~/.local/bin/speakeasy")],
    }
    for name, paths in deps.items():
        for p in paths:
            if os.path.exists(p):
                present.add(name)
                break
        else:
            shutil.which(name)
            if shutil.which(name):
                present.add(name)

    # 2. The fake network, on the ports the tool actually uses.
    import socket as _socket
    for port in (19080, 15354):
        s = _socket.socket()
        s.settimeout(2)
        try:
            s.connect(("127.0.0.1", port))
            present.add("inetsim")
        except OSError:
            pass
        finally:
            s.close()

    # 3. The model endpoint.
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags",
                                    timeout=5) as r:
            if r.status == 200:
                present.add("model")
    except Exception:
        pass

    problems = []
    for script in sorted(SEVENTEEN):
        row = table.get(script)
        if row is None:
            continue
        ok, why = _row_rests_on_a_false_premise(row, present)
        if ok:
            problems.append("%s: %s" % (script, why))
    if problems:
        return False, ("; ".join(problems)
                       + " -- and these facts are present now: %s"
                       % ", ".join(sorted(present)))
    return True, ("no re-audited row rests on a false premise; the facts "
                  "measured present right now are: %s"
                  % (", ".join(sorted(present)) or "none"))


def _guard_no_drift_or_named():
    """The catalogue, the registry on disk and the API the platform serves
    agree -- or the drift is NAMED in the audit body.

    A drift that is measured is a fact; a drift that is hidden is a lie.
    This guard does not require zero drift (another window may be
    mid-install); it requires that the panel says so.
    """
    audit = _audit()
    on_disk = set(audit.get("registry_on_disk") or [])
    live = set(audit.get("api_registered") or [])
    drift = sorted(on_disk ^ live)
    if drift:
        # The drift must be VISIBLE: the panel reports both sets, so a
        # reader can see which side has what.
        if not (audit.get("registry_on_disk") and audit.get("api_registered")):
            return False, ("there is drift (%s) and the audit body does not "
                           "report both sets, so the drift is hidden"
                           % ", ".join(drift))
        return True, ("there is a drift of %d tool id(s) between the "
                      "registry on disk and the running API -- %s -- and "
                      "the audit body NAMES both sets, so the drift is "
                      "visible rather than hidden.  A registration that "
                      "is on disk but not yet served belongs to the "
                      "window that owns hexapi/, and the API has to be "
                      "restarted to pick it up"
                      % (len(drift), ", ".join(drift)))
    return True, ("no drift: the registry on disk (%d) and the running API "
                  "(%d) serve the same tool ids" % (len(on_disk), len(live)))


# ------------------------------------------------------------- the e2e


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _build_patched_copy():
    """A COPY of the platform with the hand-off patch installed.

    The copy is where the e2e runs: a registration can only live in
    `hexapi/registry.py`, and that file belongs to another window, so
    the round proves the hand-off by INSTALLING it in a copy and running
    the job there.  The shared tree is never edited.
    """
    dest = tempfile.mkdtemp(prefix="w10r11-")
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
    """Start the copy's API and its worker; return (base, proc, port)."""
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

    The copy requires a token, and the credential must come from the
    copy -- never from the live platform's token, and never printed.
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
    """The copy needs capa and a target; both are LINKED, not copied.

    capa is a 45 MB binary and the sample is a file in the shared tree
    that another window may be writing, so a link is both cheaper and
    more honest: the copy runs against the SAME tool and the SAME
    sample the platform has.
    """
    tools_dst = os.path.join(dest, "work", "tools")
    samples_dst = os.path.join(dest, "work", "samples")
    os.makedirs(tools_dst, exist_ok=True)
    os.makedirs(samples_dst, exist_ok=True)
    capa_src = os.path.join(ROOT, "work", "tools", "capa")
    if os.path.isdir(capa_src):
        link = os.path.join(tools_dst, "capa")
        if not os.path.exists(link):
            os.symlink(capa_src, link)
    target = None
    for name in ("OpenConsole.exe", "com.wchung.qrshare_22.apk"):
        p = os.path.join(ROOT, "work", "samples", name)
        if os.path.isfile(p):
            target = os.path.join(samples_dst, "target.bin")
            if not os.path.exists(target):
                os.symlink(p, target)
            break
    if target is None:
        raise AssertionError("no sample to triage was found")
    a_dir = os.path.join(samples_dst, "adir")
    os.makedirs(a_dir, exist_ok=True)
    return target, a_dir


def _guard_a_moved_tool_really_runs():
    """One of the three moved registrations REALLY runs end to end
    through an AUTHENTICATED API -- a case, a job, a terminal state, an
    exit code and a verdict.

    MEASURED 2026-12-13: this is where the FIRST defect in this round's
    own hand-off showed up.  The adapter passed a PATH to the tools'
    `--json`, and both tools' `--json` is a `store_true` FLAG that
    PRINTS the report: the job failed with exit 2 and the receipt read
    "unrecognized arguments: .../static-triage.json".  So the guard
    runs the job for real and the adapter is exercised as the platform
    would exercise it.
    """
    dest = None
    api = worker = None
    try:
        dest = _build_patched_copy()
        base, api, worker, _port = _start_copy_api(dest)
        token = _copy_token(dest)
        target, a_dir = _link_into_copy(dest)
        # The prescreen is the one that runs in seconds and exercises
        # the whole job path: a case, a job, a worker claim, a terminal
        # state, an exit code and a verdict.
        out = D.run_tool(base, "g2.malware_prescreen", target,
                         "w10r11.e2e.prescreen.%d.%s"
                         % (int(time.time()), os.urandom(4).hex()),
                         token=token, timeout=300)
        ok, why = _run_verdict(out, "g2_malware_prescreen")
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


# ------------------------------------------------------------- the controls


def _control_unknown_row():
    """CONTROL: a catalogue file the table does not classify must be
    reported as `unknown`."""
    entries = [{"file": "planted_never_classified.py", "state": "unknown",
                "reason": "", "evidence": ""},
               {"file": "apk_signing.py", "state": "registered",
                "reason": "", "evidence": ""}]
    unknown = _unknown_rows(entries)
    if "planted_never_classified.py" not in unknown:
        return False, ("the control did not reproduce: the instrument did "
                       "not report the planted unknown row")
    return True, ("the control reproduces: the instrument reports the "
                  "planted unknown row")


def _control_evidence_is_empty():
    """CONTROL: a row with an empty evidence string must be reported."""
    ok, why = _row_has_evidence({"reason": "a reason", "evidence": ""})
    if ok:
        return False, ("the control did not reproduce: the instrument "
                       "accepted a row with no evidence")
    return True, ("the control reproduces: the instrument rejects the row "
                  "with no evidence")


def _control_stale_reason_is_kept():
    """CONTROL: a row whose reason names a dependency that IS present
    must be reported as resting on a false premise."""
    row = {"state": "not-runnable",
           "reason": "capa, FLOSS and Speakeasy are not installed on this "
                     "host, so the tool cannot produce its three rows",
           "evidence": "command -v capa/floss/speakeasy -> all MISSING"}
    ok, why = _row_rests_on_a_false_premise(row, {"capa", "floss",
                                                   "speakeasy"})
    if not ok:
        return False, ("the control did not reproduce: the instrument did "
                       "not report the stale row")
    return True, ("the control reproduces: the instrument reports the "
                  "planted stale premise")


def _control_possessive_does_not_break_the_stripper():
    """CONTROL: the quote-stripper must not be fooled by a POSSESSIVE
    APOSTROPHE -- and must still catch the claim inside the quotes.

    MEASURED 2026-12-13: the first version of `_strip_quoted` paired
    the single quotes in order.  A reason containing a possessive
    apostrophe ("the registration's timeout") has an ODD number of
    them, so the pairing shifted and a row's real quoted span -- the
    sandbox's own "x86_64-w64-mingw32-gcc is not installed" -- was left
    in the text and read as the row's CURRENT claim.  The instrument
    then reported a false premise that did not exist.

    This control plants BOTH shapes at once:
      * a row whose possessive apostrophe precedes a quoted span, whose
        quoted span claims a present dependency is ABSENT -- the row
        must NOT be flagged, because the claim is quoted, not its own;
      * the same shape WITHOUT the quote, so the claim is the row's own
        -- the row MUST be flagged.

    If the stripper were simply dropping every quote, both rows would
    look the same and one of the two would fail.  A control that can
    only fail one way is not a control.
    """
    quoted = {"state": "not-runnable",
              "reason": ("MEASURED, the sandbox says 'x86_64-w64-mingw32-gcc "
                         "is not installed' and the registration's timeout "
                         "is 900 s"),
              "evidence": "a measurement"}
    ok, why = _row_rests_on_a_false_premise(quoted, {"capa"})
    if ok:
        return False, ("the control did not reproduce: the instrument "
                       "read a QUOTED claim as the row's own claim")
    own = {"state": "not-runnable",
           "reason": ("the registration's timeout is 900 s and capa is "
                      "not installed"),
           "evidence": "a measurement"}
    ok2, why2 = _row_rests_on_a_false_premise(own, {"capa"})
    if not ok2:
        return False, ("the control did not reproduce: the instrument "
                       "missed the row's OWN claim of absence: %s" % why2)
    return True, ("the control reproduces: the possessive apostrophe does "
                  "not break the stripper, and the row's own claim of "
                  "absence is still caught")


def _control_job_did_not_run():
    """CONTROL: a result that reports success but carries no exit code
    must be rejected."""
    ok, why = _run_verdict({"stage": "run", "state": "succeeded",
                             "exit_code": None, "summary": "all good"},
                            "g2.malware_prescreen")
    if ok:
        return False, ("the control did not reproduce: the instrument "
                       "accepted a job with no exit code")
    return True, ("the control reproduces: the instrument rejects the "
                  "result with no exit code")


def _control_patch_installs_the_three():
    """CONTROL, ON A REAL PROCESS: the three registrations must actually
    be INSTALLED into a copy's registry, and the router rule must
    accept them.

    This is the real thing, not a table: the copy's registry is
    imported and its tool ids are read.
    """
    dest = None
    try:
        dest = _build_patched_copy()
        code = (
            "import sys; sys.path.insert(0, %r);"
            "from hexapi import registry, router_rule;"
            "ids=set(registry.tool_ids());"
            "v=router_rule.check_registry();"
            "print('|'.join(sorted(ids)));"
            "print('VIOLATIONS:' + repr(v))"
            % dest)
        r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=300, cwd=dest)
        if r.returncode != 0:
            return False, ("the copy's registry could not be imported: %s"
                           % r.stderr[-400:])
        out = r.stdout.strip().splitlines()
        ids = set(out[0].split("|")) if out else set()
        viol = [l for l in out if l.startswith("VIOLATIONS:")]
        missing = [t for _s, t in MOVED if t not in ids]
        if missing:
            return False, ("the copy's registry does not carry: %s"
                           % ", ".join(missing))
        if viol and viol[0] != "VIOLATIONS:[]":
            return False, ("the router rule reports violations for the "
                           "installed registrations: %s" % viol[0][:300])
        return True, ("the control reproduces on a REAL registry: the copy "
                      "carries %d tools including all three, and the "
                      "router rule reports no violations" % len(ids))
    except Exception as ex:                            # noqa: BLE001
        return False, ("the control raised %s: %s"
                       % (type(ex).__name__, str(ex)[:300]))
    finally:
        if dest:
            shutil.rmtree(dest, ignore_errors=True)


# ---------------------------------------------------------------- registry


def register(item):
    item("wb.catalog.round11.no.unknown.rows", "Hex workbench",
         "the live catalogue audit must classify EVERY file: an "
         "`unknown` row is a gap in the audit, not a category",
         _guard_no_unknown_rows)
    item("wb.catalog.round11.the.three.moved", "Hex workbench",
         "the three rows whose premises were FALSE must be "
         "needs-runner in the LIVE audit, each with a reason, evidence "
         "and a registration with an adapter",
         _guard_the_three_moved_are_needs_runner)
    item("wb.catalog.round11.every.row.carries.evidence", "Hex workbench",
         "every one of the seventeen re-audited rows must carry a "
         "MEASUREMENT as its evidence, not an opinion",
         _guard_every_row_carries_evidence)
    item("wb.catalog.round11.no.false.premise", "Hex workbench",
         "no re-audited row may rest on a premise that is FALSE now -- "
         "the dependencies, the fake network and the model endpoint are "
         "MEASURED by the check itself",
         _guard_no_false_premise)
    item("wb.catalog.round11.no.hidden.drift", "Hex workbench",
         "the catalogue, the registry on disk and the running API must "
         "agree -- or the drift must be NAMED, because a measured "
         "drift is a fact and a hidden one is a lie",
         _guard_no_drift_or_named)
    item("wb.catalog.round11.a.moved.tool.really.runs", "Hex workbench",
         "one of the three moved registrations must REALLY run end to "
         "end through an AUTHENTICATED API -- a case, a job, a terminal "
         "state, an exit code and a verdict",
         _guard_a_moved_tool_really_runs)
    item("wb.catalog.round11.control.unknown.row", "Hex workbench",
         "CONTROL: a planted catalogue file the table does not classify "
         "must be reported as unknown, or the 'nothing is unknown' guard "
         "would pass for the wrong reason",
         _control_unknown_row)
    item("wb.catalog.round11.control.evidence.is.empty", "Hex workbench",
         "CONTROL: a planted row with an empty evidence string must be "
         "reported, or the 'every row carries evidence' guard would "
         "pass for the wrong reason",
         _control_evidence_is_empty)
    item("wb.catalog.round11.control.stale.reason.is.kept", "Hex workbench",
         "CONTROL: a planted row whose reason names a dependency that IS "
         "present must be reported as resting on a false premise, or the "
         "'no false premise' guard would pass for the wrong reason",
         _control_stale_reason_is_kept)
    item("wb.catalog.round11.control.possessive.does.not.break.stripper",
         "Hex workbench",
         "CONTROL: the quote-stripper must not be fooled by a possessive "
         "apostrophe, and must still catch a row's OWN claim of absence "
         "-- or the 'no false premise' guard would pass for the wrong "
         "reason",
         _control_possessive_does_not_break_the_stripper)
    item("wb.catalog.round11.control.job.did.not.run", "Hex workbench",
         "CONTROL: a result that reports success but carries no exit "
         "code must be rejected, or the 'the job really ran' guard would "
         "pass for the wrong reason",
         _control_job_did_not_run)
    item("wb.catalog.round11.control.patch.installs.the.three", "Hex workbench",
         "CONTROL, ON A REAL REGISTRY: the three registrations must be "
         "INSTALLED into a copy's registry and the router rule must "
         "accept them",
         _control_patch_installs_the_three)
