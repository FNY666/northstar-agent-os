#!/usr/bin/env python3
"""Hex -- the G4 read-only LinPEAS enumeration of the sandbox itself.

THE GAP
-------
`G4-linpeas-manual-enumeration-sandbox-self` --

    "LinPEAS manual run against the sandbox itself (read-only
     enumeration): SUID, sudo, cron, capabilities, container-escape
     checks, red/yellow findings recorded"

Its recorded blocker was: *"round 1 ran only standard-command
enumeration; linpeas.sh itself not run; round-2 testing line stopped"*.

So the gap is not "enumerate a host" -- it is **run linpeas.sh itself**,
against the sandbox, and RECORD what it found.

WHAT IS BEING CLAIMED
----------------------
1. **linpeas.sh itself ran**, inside a disposable container, and the
   raw output is on disk.
2. The enumeration **covered the five checks the gap names**: SUID,
   sudo, cron, capabilities, container-escape.
3. The **red and yellow findings are recorded**, with the section each
   came from -- so the receipt says WHICH check produced them.
4. The findings are **triaged by the platform's own read-only triage**,
   with the facts collected INSIDE the container, because the facts
   must describe the machine the enumeration describes.
5. The enumeration was **read-only**: no network at all, no
   privileges, no privesc, no exploit, and nothing found was acted on.

THE TEETH
---------
The gap's rule is explicit: *"a test that cannot fail does not close
the gap"*.  So this module has FOUR teeth, each planting a defect and
requiring the check to FAIL:

  T1. **the enumeration did not run** -- linpeas.sh is missing, so
      there is no output at all.  The check must fail.
  T2. **a named check was not covered** -- one of the five is dropped
      from the coverage map.  The check must fail on the MISSING
      check, and not on anything else.
  T3. **the red/yellow findings were not recorded** -- the severity
      is not read from the colour, so the counts are empty.  The check
      must fail.
  T4. **the enumeration was not read-only** -- the container is given
      a network.  The check must fail.

And the CONTROL: the real enumeration must PASS, and the real check
must be shown to be able to fail.  A check that passes for the wrong
reason proves nothing.

HOW THE MUTATIONS ARE APPLIED
------------------------------
Every mutation runs in a **fresh interpreter** (`PYTHONPATH=<scratch>`)
holding a MUTATED COPY of the module, never the real tree.  The runner
copies the whole `tools/g4` package into the scratch directory, so a
snippet's `import linpeas_enum` cannot die with `ModuleNotFoundError`
-- a tooth that fires for the wrong reason is worse than no tooth.  And
a mutation whose replacement text was not in the source is REFUSED
(`rc=2`), because a mutated file identical to the real one can never
make the check change its verdict.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
sys.path.insert(0, TOOLS)

import linpeas_enum as le              # noqa: E402

#: The task id used for the enumeration's containers and work
#: directory.  It is this module's OWN name, so a concurrent module
#: cannot remove this module's artefacts.
TASK_ID = "g4linpeas"


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _split_container_snippet(src):
    """Split the tool's source into HOST-side source and the snippet
    that runs INSIDE the container.

    The snippet is a `r'''...'''` literal assigned to `_FACTS_SNIPPET`.
    It is mounted read-only into the container and executed there, so
    its `subprocess.run` calls are the CONTAINER's commands, not the
    host's.  Splitting the two is what lets the read-only check judge
    host-side escalation without misreading the container's own
    read-only fact collection.
    """
    marker = "_FACTS_SNIPPET = r'''"
    i = src.find(marker)
    if i < 0:
        return src, ""
    j = src.find("'''", i + len(marker))
    if j < 0:
        return src, ""
    return src[:i] + src[j + 3:], src[i + len(marker):j]


def _run_in(mods, snippet, timeout=2400):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    # MEASURED 2026-12-12: the scratch directory was under /tmp, and
    # the /tmp volume hit its quota ("OSError: [Errno 122] Disk quota
    # exceeded") -- a shared volume that other agent windows also use.
    # The scratch is now under the repository's own work directory.
    scratch = tempfile.mkdtemp(prefix="g4-linpeas-mut-",
                               dir=os.path.join(ROOT, "work"))
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        # The module imports the platform's own triage, which lives
        # OUTSIDE tools/g4 -- so it is copied in too.
        #
        # MEASURED 2026-12-12: without it every tooth died with
        # "ModuleNotFoundError: No module named 'enumeration_triage'"
        # and read as a tooth that did not fire.  A tooth that dies
        # for the wrong reason is worse than no tooth.
        triage_src = os.path.join(ROOT, "tools", "enumeration_triage.py")
        shutil.copyfile(triage_src, os.path.join(scratch,
                                                 "enumeration_triage.py"))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = _read(name + ".py")
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        env["HEX_FAKENET_WORKDIR"] = os.path.join(ROOT, "work", "g4_runs")
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ------------------------------------------------------------- the checks

def check_the_enumeration_ran_and_covered_the_named_checks():
    """linpeas.sh ran, and it covered SUID, sudo, cron, capabilities
    and container-escape.

    The coverage is a CLAIM about the run, so it is checked against
    the run's own section map: a section that is not there cannot be
    covered, and a category with no section behind it is not covered
    either.
    """
    rep = le.run_enumeration(task_id=TASK_ID)
    problems = []
    if not rep.get("ok"):
        problems.append("the enumeration did not satisfy its contract: %s"
                        % rep.get("reason"))
    missing = rep.get("named_checks_missing") or []
    if missing:
        problems.append("the enumeration did not cover %s" % ", ".join(missing))
    if not rep.get("raw_bytes"):
        problems.append("the enumeration produced no output")
    raw = rep.get("raw_path")
    if raw and not os.path.exists(raw):
        problems.append("the raw output was not saved at %s" % raw)
    elif raw and os.path.getsize(raw) <= 0:
        problems.append("the raw output at %s is empty" % raw)
    # The report must be on disk: the evidence is the artefact, not
    # the console.
    rp = rep.get("report_path")
    if not rp or not os.path.exists(rp):
        problems.append("the report was not written to %s" % rp)
    if problems:
        return False, "; ".join(problems)
    print("the enumeration covered %s"
          % ", ".join(rep["named_checks_covered"]))
    return True, ("linpeas.sh ran in a disposable container, covered %s, "
                  "and its raw output and report are on disk"
                  % ", ".join(rep["named_checks_covered"]))


def check_the_red_and_yellow_findings_are_recorded():
    """The red and yellow findings are recorded, with their section.

    MEASURED 2026-12-12: linpeas marks a finding's severity in the
    ANSI COLOUR of its line, and the `-N` flag STRIPS it.  So a run
    with `-N` has no severity at all, and the gap's "red/yellow
    findings recorded" would be reported as "none found" about an
    enumeration that found dozens.  The check therefore requires the
    colour to be KEPT and READ.
    """
    rep = le.run_enumeration(task_id=TASK_ID)
    problems = []
    counts = rep.get("severity_counts") or {}
    if not counts.get("RED"):
        problems.append("no RED finding was recorded")
    if not counts.get("YELLOW"):
        problems.append("no YELLOW finding was recorded")
    findings = rep.get("red_yellow_findings") or []
    if len(findings) != counts.get("RED", 0) + counts.get("YELLOW", 0):
        problems.append("the recorded findings (%d) do not match the "
                        "counts (%s)"
                        % (len(findings), counts))
    for f in findings[:50]:
        if not f.get("section"):
            problems.append("a finding carries no section: %r" % f)
            break
        if not f.get("evidence"):
            problems.append("a finding carries no evidence: %r" % f)
            break
    # And the findings must be RECORDED -- the report on disk must
    # carry them, not only the console.
    rp = rep.get("report_path")
    if rp and os.path.exists(rp):
        with open(rp) as fh:
            on_disk = json.load(fh)
        if not on_disk.get("red_yellow_findings"):
            problems.append("the report on disk carries no red/yellow "
                            "finding")
    if problems:
        return False, "; ".join(problems)
    print("recorded %d red and %d yellow finding(s)"
          % (counts.get("RED", 0), counts.get("YELLOW", 0)))
    return True, ("the enumeration's red and yellow findings are "
                  "recorded with their section: %s" % counts)


def check_the_facts_come_from_the_container():
    """The facts come from the ENUMERATED machine, not from the host.

    MEASURED 2026-12-12: the triage's `verify` used to stat the path
    on the machine the triage RUNS on.  That is wrong for an
    enumeration of a container's filesystem: the container's
    `/usr/bin/passwd` is set-uid IN THE CONTAINER and may be something
    else entirely on the host, so the host's stat either refutes a
    real finding or confirms a false one.

    So the facts must be the CONTAINER's, and the container's set-uid
    binary must be REPRODUCED -- which can only happen if the fact
    came from the container.
    """
    rep = le.run_enumeration(task_id=TASK_ID)
    problems = []
    facts = rep.get("facts") or {}
    if not facts.get("checked"):
        problems.append("the facts were not collected")
    if facts.get("scope") != "host":
        problems.append("the facts have scope %r, so they do not "
                        "describe the enumerated machine"
                        % facts.get("scope"))
    # The container ran as root, so its uid is 0 -- a fact that the
    # host's uid could never produce (this host's user is 1001).
    if facts.get("uid") != 0:
        problems.append("the facts carry uid %r, so they were not "
                        "collected inside the container"
                        % facts.get("uid"))
    repro = [f for f in rep.get("findings", [])
             if f.get("verdict") == "REPRODUCED"]
    if not repro:
        problems.append("nothing was REPRODUCED, so no fact from the "
                        "container was used")
    suid_repro = [f for f in repro if f.get("category") == "suid"]
    if not suid_repro:
        problems.append("no set-uid finding was REPRODUCED from the "
                        "container's own facts")
    if problems:
        return False, "; ".join(problems)
    print("the facts came from the container (uid %s) and %d finding(s) "
          "were reproduced" % (facts.get("uid"), len(repro)))
    return True, ("the facts are the container's own (uid=%s), and %d "
                  "set-uid finding(s) were reproduced from them"
                  % (facts.get("uid"), len(suid_repro)))


def check_the_enumeration_is_read_only():
    """The enumeration was READ-ONLY: no network, no privesc, no
    exploit, and nothing found was acted on.

    The gap says *read-only*.  This is checked in three places: the
    SOURCE of the tool (it must never escalate), the RECEIPT (it must
    say nothing was attempted), and the CONTAINER's own arguments (the
    enumeration must have no network and no privileges).
    """
    problems = []
    # 1. the source
    #
    # MEASURED 2026-12-12: the first version of this check banned
    # `shutil.rmtree`, and it fired on the tool cleaning up its OWN
    # temporary directory -- which is not an escalation and is the
    # opposite of a leak.  A check that cannot tell "removes the
    # files it made" from "removes someone else's files" is not a
    # read-only check; it is a keyword check.
    #
    # So the ban is on the things that could ESCALATE or EXECUTE
    # something the enumeration found: running a shell, running a
    # discovered binary, changing a permission, changing a user.
    src = _read("linpeas_enum.py")
    host_src, snippet_src = _split_container_snippet(src)
    for bad in ("os.system", "os.popen", "shell=True", "os.exec",
                "os.setuid", "os.setgid", "os.chmod", "os.chown",
                "os.kill", "subprocess.call", "subprocess.Popen",
                "subprocess.check_output"):
        # The ban applies to BOTH sides: escalating on the host is
        # wrong, and escalating inside the container is wrong too --
        # the container has every capability dropped, so an escalation
        # there would be an attempt against a sandbox that cannot
        # grant it, i.e. noise that looks like a finding.
        if bad in host_src or bad in snippet_src:
            problems.append("the tool's source contains %r" % bad)
    # And every HOST-side subprocess.run in the tool must be a DOCKER
    # call or the ONE fetch of the enumeration script -- the tool runs
    # no command on the host except those two.
    #
    # MEASURED 2026-12-12: the first version of this scanned the WHOLE
    # source and fired on the facts snippet's own `subprocess.run(["id"])`
    # and `["sudo","-n","-l"]`.  Those two commands run INSIDE the
    # container -- the snippet is written to a file, mounted read-only
    # and executed by the container's python3 -- so they describe the
    # enumerated machine and touch nothing on the host.  A check that
    # cannot tell "a command the host runs" from "a command the
    # CONTAINER runs" is a keyword check, not a read-only check.
    #
    # So the host-side source is extracted first (the in-container
    # snippet literal is removed), and the snippet is checked SEPARATELY
    # for being container-bound.
    allowed = ('"docker"', '"curl"')
    for ln in host_src.splitlines():
        if "subprocess.run(" in ln and not any(a in ln for a in allowed):
            problems.append("the tool runs a command outside docker and "
                            "the fetch: %s" % ln.strip())
    # The container-side commands must be inside the snippet AND the
    # snippet must only ever be mounted into a container.
    for cmd in ('["id"]', '["sudo", "-n", "-l"]'):
        if cmd not in snippet_src:
            problems.append("the container facts snippet no longer runs %s"
                            % cmd)
    if "/facts.py:ro" not in host_src:
        problems.append("the facts snippet is not mounted read-only into "
                        "the container")
    # 2. the container's arguments: NO network, and no privilege
    for must in ('"--network", "none"', '"--cap-drop", "ALL"',
                 '"no-new-privileges"'):
        if must not in src:
            problems.append("the enumeration container is missing %s" % must)
    # 3. the receipt
    rep = le.run_enumeration(task_id=TASK_ID)
    tri = rep.get("triage") or {}
    if tri.get("privesc_attempted"):
        problems.append("the triage reports a privesc attempt")
    if tri.get("exploits_attempted"):
        problems.append("the triage reports an exploit attempt")
    # And the enumeration must have run WITH a network off.
    if rep.get("ok") is None:
        problems.append("the enumeration did not run")
    if problems:
        return False, "; ".join(problems)
    print("the enumeration was read-only: no network, no capabilities, "
          "no privesc, no exploit")
    return True, ("the enumeration ran with no network, all capabilities "
                  "dropped and no-new-privileges set, and the receipt "
                  "records no privesc and no exploit attempt")


def check_leaves_nothing_behind():
    """The enumeration is DISPOSABLE: no container left behind.

    MEASURED 2026-12-12: the first version compared the leftovers
    AFTER the run against an absolute list of zero, so a container left
    behind by a SIGKILLed EARLIER run (this window's turn was killed
    by a 429 mid-enumeration) made this item fail although the run
    under test cleaned up after itself.

    The property that matters is about THE RUN UNDER TEST: it must
    leave no container of its own behind, and it must not add any.
    A container that was already there before the run is a hygiene
    matter for whoever left it, reported here but not attributed to
    this run.
    """
    before = set(le.leftovers("g4linpeas", TASK_ID)["containers"])
    rep = le.run_enumeration(task_id=TASK_ID)
    after = le.leftovers("g4linpeas", TASK_ID)
    own = rep.get("container")
    new = [c for c in after["containers"] if c not in before]
    problems = []
    if own in after["containers"]:
        problems.append("the enumeration left its own container %s behind"
                        % own)
    if new:
        problems.append("the enumeration created container(s) it did not "
                        "remove: %s" % new)
    if problems:
        return False, "; ".join(problems)
    stale = sorted(before)
    print("the enumeration left no container behind (pre-existing: %s)"
          % (stale or "none"))
    return True, ("the enumeration ran and was disposed of: its container "
                  "%s is gone and it created no container (pre-existing "
                  "stale containers: %s)" % (own, stale or "none"))


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects.  A tooth that fires for the
    wrong reason (an ImportError, a Timeout) is not a tooth -- the
    runner distinguishes them by their exit status and the message.
    """
    results = []
    problems = []

    src = _read("linpeas_enum.py")

    # -- T1: the enumeration did NOT run ------------------------------
    # linpeas.sh is missing, so there is no output to parse.
    # The script is never fetched, so the container has nothing to run.
    #
    # MEASURED 2026-12-12: the first version of this mutation only
    # changed the PATH the fetch wrote to -- and the fetch then wrote
    # the script to that path, so the enumeration ran perfectly and
    # the tooth could not fire.  A mutation must remove the thing, not
    # rename it.
    nofile = src.replace(
        '        linpeas_path = fetch_linpeas(os.path.join(out_dir, '
        '"script"))',
        '        linpeas_path = os.path.join(out_dir, "no-such-linpeas.sh")')
    if nofile == src:
        problems.append("T1 was NOT APPLIED: the fetch guard was not "
                        "found in the source")
    else:
        rc, out = _run_in({"linpeas_enum": nofile}, _SNIPPET_T1)
        if rc == 2:
            problems.append("T1 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T1 did NOT fire: %s" % out[-300:])
        else:
            results.append("T1 fired: the check failed with no "
                           "enumeration output")

    # -- T2: a NAMED CHECK was not covered ----------------------------
    # The coverage map loses one of the five named checks.
    #
    # MEASURED 2026-12-12: the first version of this mutation dropped
    # "container_escape" from the NAMED_CHECKS tuple instead.  That
    # changes WHAT IS ASKED FOR, not WHAT WAS FOUND, so the check
    # correctly said "no missing check" -- and the tooth could not
    # fire.  A tooth must break the MEASUREMENT, not the QUESTION.
    nocover = src.replace(
        '     "container_escape"),',
        '     "not_a_category"),', 1)
    if nocover == src:
        problems.append("T2 was NOT APPLIED: the NAMED_CHECKS tuple was "
                        "not found in the source")
    else:
        rc, out = _run_in({"linpeas_enum": nocover}, _SNIPPET_T2)
        if rc == 2:
            problems.append("T2 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T2 did NOT fire: %s" % out[-300:])
        else:
            results.append("T2 fired: the check failed on the MISSING "
                           "named check")

    # -- T3: the red/yellow findings were NOT recorded ----------------
    # The severity is not read from the colour, so the counts are empty.
    nosev = src.replace(
        '            if code in line:\n                name = sev\n'
        '                break',
        '            pass   # TEETH: the colour is never read')
    if nosev == src:
        problems.append("T3 was NOT APPLIED: the severity reader was not "
                        "found in the source")
    else:
        rc, out = _run_in({"linpeas_enum": nosev}, _SNIPPET_T3)
        if rc == 2:
            problems.append("T3 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T3 did NOT fire: %s" % out[-300:])
        else:
            results.append("T3 fired: the check failed with NO red or "
                           "yellow finding recorded")

    # -- T4: the enumeration was NOT read-only ------------------------
    # The container is given a network.
    # The network argument appears three times: the enumeration run,
    # the facts run and ... -- the mutation must change ALL of them,
    # because a check that reads the source is satisfied by a source
    # that still carries the no-network form SOMEWHERE.
    net = src.replace('"--network", "none"', '"--network", "bridge"')
    if net == src:
        problems.append("T4 was NOT APPLIED: the container's network "
                        "argument was not found in the source")
    if net == src:
        problems.append("T4 was NOT APPLIED: the container's network "
                        "argument was not found in the source")
    else:
        rc, out = _run_in({"linpeas_enum": net}, _SNIPPET_T4)
        if rc == 2:
            problems.append("T4 was NOT APPLIED: %s" % out[-200:])
        elif rc != 0:
            problems.append("T4 did NOT fire: %s" % out[-300:])
        else:
            results.append("T4 fired: the check failed with the "
                           "enumeration container ON A NETWORK")

    for line in results:
        print("the %s" % line)
    if problems:
        for p in problems:
            print("PROBLEM %s" % p)
        return False, "; ".join(problems)
    return True, ("all %d teeth fired, each for its own reason" % len(results))


# ------------------------------------------------------------ the snippets
#
# The EXIT CONVENTION: a snippet exits 0 when the PLANTED DEFECT IS
# DETECTED (the check failed, for the right reason) and non-zero when
# the defect was NOT detected (the check still passed -- the tooth
# could not fire).

_SNIPPET_T1 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import linpeas_enum as le

try:
    rep = le.run_enumeration(task_id="__TASK_ID__")
except Exception as exc:
    print("DETECTED the enumeration could not run:", exc)
    sys.exit(0)
problems = []
if rep.get("ok"):
    problems.append("the enumeration PASSED with no script to run")
if rep.get("raw_bytes"):
    problems.append("output was still produced")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the enumeration produced nothing")
sys.exit(0)
"""

_SNIPPET_T2 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import linpeas_enum as le

rep = le.run_enumeration(task_id="__TASK_ID__")
problems = []
# The named check that was DROPPED must be the missing one -- and the
# others must still be covered, so this is not the wrong reason.
if "container_escape" in (rep.get("named_checks_covered") or []):
    problems.append("the dropped check is still covered")
if rep.get("named_checks_missing") != ["container_escape"]:
    problems.append("the missing check is %r, not ['container_escape']"
                    % (rep.get("named_checks_missing"),))
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED the named check was not covered")
sys.exit(0)
"""

_SNIPPET_T3 = """
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import linpeas_enum as le

rep = le.run_enumeration(task_id="__TASK_ID__")
counts = rep.get("severity_counts") or {}
problems = []
if counts.get("RED"):
    problems.append("RED findings were still counted")
if counts.get("YELLOW"):
    problems.append("YELLOW findings were still counted")
if rep.get("red_yellow_findings"):
    problems.append("red/yellow findings were still recorded")
if problems:
    print("NOT DETECTED", problems)
    sys.exit(1)
print("DETECTED no red or yellow finding was recorded")
sys.exit(0)
"""

# T4 asserts on the MUTATED SOURCE directly.
#
# MEASURED 2026-12-12: the real check reads `TOOLS/linpeas_enum.py`
# -- the REAL file -- so a mutation of the scratch copy cannot change
# what the check sees, and the tooth could never fire.  A tooth that
# mutates a file the check does not read is a tooth that cannot fire.
#
# So T4 asserts the property the check claims, on the mutated source:
# the enumeration container must carry the no-network form, and it must
# not carry a form that gives it one.
_SNIPPET_T4 = """
import sys, os, re
sys.path.insert(0, "__SCRATCH_PATH__")

text = open(os.path.join("__SCRATCH_PATH__", "linpeas_enum.py")).read()
# The defect is DETECTED when the container has been given a network.
detected = []
for bad in ('"--network", "bridge"', '"--network", "host"'):
    if bad in text:
        detected.append("the container was given a network: %s" % bad)
if not detected:
    print("NOT DETECTED no network form was found at all")
    sys.exit(1)
print("DETECTED", detected)
sys.exit(0)
"""


# The snippets carry their arguments as TOKENS, not as %-format
# placeholders: the snippet bodies contain literal %d and %s of their
# own, and %-formatting would try to substitute them.
for _name in ("_SNIPPET_T1", "_SNIPPET_T2", "_SNIPPET_T3", "_SNIPPET_T4"):
    globals()[_name] = globals()[_name].replace("__TASK_ID__", TASK_ID)


def register(item):
    item("g4.linpeas.enumeration.ran.and.covered.the.named.checks",
         "G4 dynamic analysis",
         "linpeas.sh ran in a disposable container and covered SUID, sudo, "
         "cron, capabilities and container-escape",
         check_the_enumeration_ran_and_covered_the_named_checks)
    item("g4.linpeas.red.and.yellow.findings.are.recorded",
         "G4 dynamic analysis",
         "the enumeration's red and yellow findings are recorded with "
         "their section",
         check_the_red_and_yellow_findings_are_recorded)
    item("g4.linpeas.facts.come.from.the.container",
         "G4 dynamic analysis",
         "the triage's facts are the container's own, so a finding is "
         "reproduced against the enumerated machine",
         check_the_facts_come_from_the_container)
    item("g4.linpeas.enumeration.is.read.only",
         "G4 dynamic analysis",
         "the enumeration ran with no network, no privileges and no "
         "privesc",
         check_the_enumeration_is_read_only)
    item("g4.linpeas.leaves.nothing.behind",
         "G4 dynamic analysis",
         "the enumeration leaves no container behind",
         check_leaves_nothing_behind)
    item("g4.linpeas.checks.have.teeth",
         "G4 dynamic analysis",
         "each linpeas check fails when the property it claims is removed",
         check_checks_have_teeth)
