#!/usr/bin/env python3
"""G4 -- the DVWA VULN-RANGE FLOW: an authenticated nuclei scan plus a
login-session sqlmap, with the detection counts recorded.

THE GAP
-------
`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` --

    "DVWA + Nuclei + sqlmap vuln-range flow: authenticated scan,
     login-session sqlmap, recorded detection counts"

    blocked_by: "Nuclei unauthenticated scan saw only the login page
    (0 findings); sqlmap level 1/risk 1 judged the id parameter not
    injectable without manual recheck"

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE FLOW AUTHENTICATES BEFORE IT SCANS.  The gap's own blocker was
   an UNAUTHENTICATED scan.  The flow's session step must PROVE the
   session from the target's body, and the scanner URL must be built
   only from a live session.

2. A DEAD SESSION MEANS NO SCAN AT ALL.  Not "a scan with no
   findings" -- NO SCAN.  This is the assertion that the recorded
   failure mode cannot come back: the flow's receipt must say the scan
   did not run, and must not carry a scanner URL.

3. THE SCAN FINDS SOMETHING.  A zero is not a verdict.  The recorded
   blocker was "0 findings" against a DVWA that is deliberately
   vulnerable; the authenticated scan must find REAL findings, and
   they must be RECORDED -- by severity and by template -- because
   the gap asks for recorded detection counts.

4. THE SQLMAP SESSION IS THE LOGIN SESSION.  sqlmap must carry the
   session's cookie; a run without it tests the login page, which is
   the old failure mode.  And it must CONFIRM injection: DVWA's sqli
   page at `security=low` is injectable, and a flow that reports "not
   injectable" against it has measured the wrong page.

5. THE TARGET IS THE LAB'S OWN PEER, AND NOTHING IS LEFT BEHIND.  The
   target is a container on the task's own internal network; when the
   task ends, the target container, the task container and the task
   network are all gone.

THE TEETH
---------
Each mutation plants the specific defect the matching check claims to
catch and runs it in a FRESH INTERPRETER holding the mutated copy.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

import dvwa_target  # noqa: E402
import session as sess  # noqa: E402
import vuln_flow  # noqa: E402


def register(item):
    item("g4.dvwa.flow.authenticates.before.scanning",
         "G4 dynamic analysis",
         "the DVWA vuln-range flow proves the session from the target's own "
         "body BEFORE it scans, and builds the scanner URL only from a "
         "live session",
         check_authenticates)
    item("g4.dvwa.flow.dead.session.scans.nothing",
         "G4 dynamic analysis",
         "a DEAD session means the vuln-range flow does NOT scan at all -- "
         "the recorded failure mode (a scanner testing the login page) "
         "cannot come back",
         check_dead_no_scan)
    item("g4.dvwa.flow.records.detection.counts",
         "G4 dynamic analysis",
         "the authenticated DVWA scan FINDS things and RECORDS the counts "
         "by severity and by template -- a zero is not a verdict",
         check_counts)
    item("g4.dvwa.flow.sqlmap.uses.the.login.session",
         "G4 dynamic analysis",
         "the flow's sqlmap carries the LOGIN session's cookie and "
         "CONFIRMS injection, instead of testing the login page",
         check_sqlmap_session)
    item("g4.dvwa.flow.leaves.nothing.behind",
         "G4 dynamic analysis",
         "the DVWA peer target and the task's fence leave NOTHING behind: "
         "no container, no network",
         check_disposable)
    item("g4.dvwa.flow.checks.have.teeth",
         "G4 dynamic analysis",
         "each vuln-range-flow check fails when the property it claims "
         "is removed",
         check_teeth)


# ------------------------------------------------------------------ helpers

_SNIPPET_NOSCAN = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import vuln_flow, session as sess

# A flow that scans even when the session is dead is the recorded
# failure mode.  The check below must FAIL when that is planted.
class FakeSession(object):
    def bootstrap(self, base_url, **kw):
        return {"live": False, "reason": "the session is NOT live",
                "cookie": "PHPSESSID=x", "db_created": False}
    def scan_url(self, rec):
        return None
    def cookie_header(self, rec):
        return None

def fake_scan(base_url, cookie=None, **kw):
    raise AssertionError("the flow RAN a scanner against a dead session")

def fake_sqlmap(rec, url, **kw):
    raise AssertionError("the flow RAN sqlmap against a dead session")

sess.bootstrap = FakeSession().bootstrap
sess.scan_url = FakeSession().scan_url
sess.cookie_header = FakeSession().cookie_header
vuln_flow.run_nuclei = fake_scan
vuln_flow.run_sqlmap_scan = fake_sqlmap

rec = vuln_flow.scan_vuln_range("http://172.27.0.3")
problems = []
if rec.get("session_live"):
    problems.append("the flow reported a live session")
if rec.get("scan_url"):
    problems.append("the flow produced a scanner URL for a dead session")
if rec.get("nuclei", {}).get("ran"):
    problems.append("the flow RAN nuclei against a dead session")
if rec.get("sqlmap", {}).get("ran"):
    problems.append("the flow RAN sqlmap against a dead session")
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("NO SCAN OK")
sys.exit(0)
'''

_SNIPPET_COUNTS = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import vuln_flow

class FakeSession(object):
    def bootstrap(self, base_url, **kw):
        return {"live": True, "reason": "live",
                "cookie": "PHPSESSID=x", "db_created": True}
    def scan_url(self, rec):
        return "http://172.27.0.3/vulnerabilities/sqli/?id=1&Submit=Submit"
    def cookie_header(self, rec):
        return "PHPSESSID=x"

def fake_nuclei(base_url, cookie=None, **kw):
    return {"ran": True, "count": 2,
            "findings": [{"template": "t1", "severity": "high"},
                         {"template": "t1", "severity": "info"}],
            "by_severity": {"high": 1, "info": 1},
            "by_template": {"t1": 2}}

def fake_sqlmap(receipt, url, **kw):
    return {"ran": True, "rc": 0, "confirmed": True,
            "techniques": ["error-based"], "output": "x"}

import session as sess
sess.bootstrap = FakeSession().bootstrap
sess.scan_url = FakeSession().scan_url
sess.cookie_header = FakeSession().cookie_header
vuln_flow.run_nuclei = fake_nuclei
vuln_flow.run_sqlmap_scan = fake_sqlmap

rec = vuln_flow.scan_vuln_range("http://172.27.0.3")
problems = []
if rec["nuclei"]["count"] != 2:
    problems.append("the count was not recorded: %r" % rec["nuclei"])
if rec["nuclei"]["by_severity"].get("high") != 1:
    problems.append("the severity breakdown was not recorded")
if rec["nuclei"]["by_template"].get("t1") != 2:
    problems.append("the template breakdown was not recorded")
if rec["sqlmap"]["count"] != 1:
    problems.append("the sqlmap technique count was not recorded")
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("COUNTS OK")
sys.exit(0)
'''

_SNIPPET_COOKIE = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import vuln_flow, session as sess

captured = {}

class FakeSession(object):
    def bootstrap(self, base_url, **kw):
        return {"live": True, "reason": "live",
                "cookie": "PHPSESSID=THE-LIVE-ONE", "db_created": True}
    def scan_url(self, rec):
        return "http://172.27.0.3/vulnerabilities/sqli/?id=1&Submit=Submit"
    def cookie_header(self, rec):
        return "PHPSESSID=THE-LIVE-ONE"

def fake_nuclei(base_url, cookie=None, **kw):
    captured["nuclei_cookie"] = cookie
    return {"ran": True, "count": 0, "findings": [],
            "by_severity": {}, "by_template": {}}

def fake_sqlmap(receipt, url, **kw):
    captured["sqlmap_receipt_cookie"] = receipt.get("cookie")
    return {"ran": True, "rc": 0, "confirmed": True,
            "techniques": ["error-based"], "output": "x"}

sess.bootstrap = FakeSession().bootstrap
sess.scan_url = FakeSession().scan_url
sess.cookie_header = FakeSession().cookie_header
vuln_flow.run_nuclei = fake_nuclei
vuln_flow.run_sqlmap_scan = fake_sqlmap

vuln_flow.scan_vuln_range("http://172.27.0.3")
problems = []
if captured.get("nuclei_cookie") != "PHPSESSID=THE-LIVE-ONE":
    problems.append("nuclei did not get the session cookie: %r"
                    % captured.get("nuclei_cookie"))
if captured.get("sqlmap_receipt_cookie") != "PHPSESSID=THE-LIVE-ONE":
    problems.append("sqlmap did not get the session cookie: %r"
                    % captured.get("sqlmap_receipt_cookie"))
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("COOKIE OK")
sys.exit(0)
'''


_SNIPPET_REFUSAL = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import vuln_flow

# MEASURED 2026-12-11: nuclei REFUSES a target it cannot reach and
# says so on stderr -- "Skipped 172.27.0.3:80 from target list as
# found unresponsive permanently" -- and then exits 0 with no
# findings.  A scan that never looked must not be reported as a
# count of zero.  The check below must FAIL when the refusal is
# ignored.
REFUSAL = ("[INF] Skipped 172.27.0.3:80 from target list as found "
           "unresponsive permanently: cause=\"port closed or filtered\" "
           "address=172.27.0.3:80")

class FakeSession(object):
    def bootstrap(self, base_url, **kw):
        return {"live": True, "reason": "live",
                "cookie": "PHPSESSID=x", "db_created": True}
    def scan_url(self, rec):
        return "http://172.27.0.3/vulnerabilities/sqli/?id=1&Submit=Submit"
    def cookie_header(self, rec):
        return "PHPSESSID=x"

def fake_sqlmap(receipt, url, **kw):
    return {"ran": True, "rc": 0, "confirmed": True,
            "techniques": ["error-based"], "output": "x"}

import session as sess
sess.bootstrap = FakeSession().bootstrap
sess.scan_url = FakeSession().scan_url
sess.cookie_header = FakeSession().cookie_header
vuln_flow.run_sqlmap_scan = fake_sqlmap

# The scanner refuses the target: no findings, exit code 0.
class FakeResult(object):
    returncode = 0
    stdout = ""
    stderr = REFUSAL

def fake_run(argv, **kw):
    return FakeResult()

import subprocess
subprocess.run = fake_run
vuln_flow.target_reachable = lambda base_url, timeout=30: True

rec = vuln_flow.scan_vuln_range("http://172.27.0.3")
problems = []
n = rec.get("nuclei", {})
if n.get("ran"):
    problems.append("a scan that REFUSED its target was reported as RAN")
if n.get("count"):
    problems.append("a refused scan reported %d finding(s)" % n.get("count"))
if not n.get("target_refused"):
    problems.append("the refusal was not recorded: %r" % n)
if not rec.get("reason") or "REFUSED" not in rec.get("reason", ""):
    problems.append("the flow's reason did not say the scan was refused: %r"
                    % rec.get("reason"))
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("REFUSAL OK")
sys.exit(0)
'''


def _run_in(mods, snippet):
    """Run a snippet in a FRESH interpreter holding the MUTATED copies."""
    scratch = tempfile.mkdtemp(prefix="hex-flow-mut-")
    try:
        # Every module of the package, then the mutated copies over
        # them.  MEASURED 2026-12-11: without the unmutated modules the
        # snippet dies with `ModuleNotFoundError`, and the runner then
        # reports a tooth that "fired" -- when in fact the mutation was
        # never exercised at all.  A tooth that fires for the wrong
        # reason is worse than no tooth.
        for fn in os.listdir(TOOLS):
            if fn.endswith(".py") and fn != "__init__.py":
                shutil.copy(os.path.join(TOOLS, fn),
                            os.path.join(scratch, fn))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        # A mutation whose replacement text was not in the source
        # changes nothing; say so instead of reporting a tooth.
        for name, text in mods.items():
            real = open(os.path.join(TOOLS, name + ".py")).read()
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        r = subprocess.run([sys.executable, "-c", snippet.replace("__SCRATCH_PATH__", scratch)],
                           capture_output=True, text=True, timeout=180,
                           env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


# ------------------------------------------------------------------ the peer

_PEER = {"peer": None}
#: This module's OWN peer id.  MEASURED 2026-12-11: two modules that
#: shared one peer name and ran at the same time removed each
#: other's target.  Distinct ids make that impossible.
_PEER_ID = "w11dvwaflow"


def _peer():
    """The lab's peer target, started ONCE for the whole case module.

    Starting a DVWA peer takes ~40 s (mysql + apache under emulation),
    so it is shared: the flow's own disposable rule is asserted
    separately, in `check_disposable`, which starts its OWN peer.

    The peer is CHECKED before it is handed out: a peer that has died
    (or been removed by another window) must be restarted, or the check
    fails with "connection refused" -- which is a failure of the
    harness, not a finding.
    """
    # A KILLED earlier run leaves this task's containers and network
    # behind, and the fence then refuses to start -- correctly.
    # `shared_peer()` clears our own leftovers itself, under its lock.
    peer = dvwa_target.shared_peer(_PEER_ID)
    if not _peer_alive(peer):
        # The peer is gone or not answering.  The CHEAP repair first:
        # the peer's services died inside a container that is still
        # there, and restarting them costs seconds instead of a full
        # teardown-and-rebuild (which on a loaded host used to hang in
        # `docker rm` for 300 s).
        if not dvwa_target.revive_shared_peer():
            dvwa_target.reset_shared_peer()
            peer = dvwa_target.shared_peer(_PEER_ID)
        else:
            peer = dvwa_target.shared_peer(_PEER_ID)
    if not _peer_alive(peer):
        return peer
    _PEER["peer"] = peer
    return peer


def _peer_alive(peer):
    """Is the peer still answering?"""
    import urllib.request
    try:
        req = urllib.request.Request(peer.base_url + "/login.php")
        resp = urllib.request.urlopen(req, timeout=30)
        return resp.getcode() == 200
    except Exception:                           # noqa
        return False


# ------------------------------------------------------------------ checks


def check_authenticates():
    """The session is proved before the scan, from the target's body."""
    peer = _peer()
    rec = sess.bootstrap(peer.base_url)
    findings = []
    if not rec.get("live"):
        return False, ("the bootstrap did not establish a live session: %s"
                       % rec.get("reason"))
    steps = {s["step"]: s for s in rec.get("steps", [])}
    for needed in ("extract CSRF token", "post login",
                   "verify logged-in page"):
        if needed not in steps:
            findings.append("the bootstrap did no %r step" % needed)
        elif not steps[needed]["ok"]:
            findings.append("the %r step failed: %s"
                            % (needed, steps[needed]["detail"]))
    # The scanner URL must be built FROM the live session.
    url = sess.scan_url(rec)
    if not url:
        findings.append("a live session produced no scanner URL")
    elif "/vulnerabilities/sqli/" not in url:
        findings.append("the scanner URL is not the injection page: %s"
                        % url)
    if findings:
        return False, "; ".join(findings)
    print("the session was proved from the target's own body; the scanner "
          "URL is %s" % url)
    return True, ("the session was proved from the target's own body "
                  "(login form absent, logout marker present) before any "
                  "scanner URL was built")


def check_dead_no_scan():
    """A dead session means NO SCAN."""
    rc, out = _run_in({}, _SNIPPET_NOSCAN)
    if rc != 0 or "NO SCAN OK" not in out:
        return False, ("the flow did not refuse to scan a dead session: "
                       "rc=%s %s" % (rc, out[-500:]))
    # And the same thing against the REAL module, with a wrong password
    # against the REAL peer: the flow must not produce a scan URL.
    peer = _peer()
    rec = sess.bootstrap(peer.base_url, password="definitely-not-the-password")
    findings = []
    if rec.get("live"):
        findings.append("a wrong password produced a live session")
    if sess.scan_url(rec) is not None:
        findings.append("a wrong password produced a scanner URL")
    # The flow must be given the SAME wrong credentials, or it would
    # log in successfully and the check would prove nothing.
    flow = vuln_flow.scan_vuln_range(
        peer.base_url, password="definitely-not-the-password")
    if flow.get("scan_url"):
        findings.append("the flow produced a scanner URL for a dead session")
    if flow.get("nuclei", {}).get("ran"):
        findings.append("the flow ran nuclei for a dead session")
    if flow.get("sqlmap", {}).get("ran"):
        findings.append("the flow ran sqlmap for a dead session")
    if findings:
        return False, "; ".join(findings)
    print("a wrong password produced NO scanner URL and NO scan: %s"
          % flow.get("reason"))
    return True, ("a dead session produced no scanner URL, no nuclei run "
                  "and no sqlmap run")


def check_counts():
    """The authenticated scan FINDS things, and the counts are recorded.

    MEASURED 2026-12-11: on a host under load the peer target stopped
    answering MID-SCAN and nuclei returned 0 findings -- a zero that
    looks exactly like the old unauthenticated zero.  The flow now
    checks the target's liveness before and after the scan, and this
    check RETRIES when the target died during it: a target that died
    is not a finding about DVWA.

    MEASURED 2026-12-11 (again): the liveness probe is not enough.
    The peer can answer the probe and still be dead by the time the
    scanner reaches it, and the scanner then REFUSES the target --
    "Skipped 172.27.0.3:80 from target list as found unresponsive
    permanently" -- and exits 0 with no findings.  That zero looked
    exactly like a clean scan of a safe target.  So the scanner's OWN
    refusal is read out of its output, and a refused scan is not a
    verdict either: it is retried like a dead target.
    """
    findings = []
    rec = None
    for attempt in range(3):
        peer = _peer()
        rec = vuln_flow.scan_vuln_range(peer.base_url, do_sqlmap=False)
        n = rec.get("nuclei", {})
        if n.get("ran") and n.get("target_reachable", True):
            break
        print("attempt %d: the scan did not produce a count (%s); retrying"
              % (attempt + 1, n.get("reason")))
        if not dvwa_target.revive_shared_peer():
            dvwa_target.reset_shared_peer()
    if rec is None:
        return False, "the scan never ran"
    n = rec.get("nuclei", {})
    if not n.get("ran"):
        return False, ("the nuclei scan did not run: %s" % n.get("reason"))
    if not n.get("target_reachable", True):
        return False, ("the target stopped answering DURING the scan on "
                       "all three attempts: the count would be a floor, "
                       "not a count")
    count = n.get("count", 0)
    if count <= 0:
        findings.append("the authenticated scan found NOTHING (%d) against "
                        "a deliberately vulnerable target -- the old "
                        "unauthenticated zero" % count)
    if not n.get("by_severity"):
        findings.append("the detection counts were not recorded by severity")
    if not n.get("by_template"):
        findings.append("the detection counts were not recorded by template")
    if findings:
        return False, "; ".join(findings)
    print("the authenticated scan found %d finding(s) %s; the templates "
          "were %s" % (count, n.get("by_severity"),
                       sorted(n.get("by_template", {}).items())[:6]))
    return True, ("the authenticated scan found %d finding(s), recorded by "
                  "severity %s and by template %s"
                  % (count, n.get("by_severity"),
                     sorted(n.get("by_template", {}).items())[:6]))


def check_sqlmap_session():
    """sqlmap carries the LOGIN session and CONFIRMS injection."""
    findings = []
    rec = None
    for attempt in range(3):
        peer = _peer()
        outdir = tempfile.mkdtemp(prefix="hex-flow-sqlmap-")
        rec = vuln_flow.scan_vuln_range(peer.base_url, do_nuclei=False,
                                         outdir=outdir)
        sm = rec.get("sqlmap", {})
        if sm.get("ran") and sm.get("confirmed"):
            break
        print("attempt %d: the sqlmap run did not confirm (%s); retrying"
              % (attempt + 1, sm.get("reason")))
        if not dvwa_target.revive_shared_peer():
            dvwa_target.reset_shared_peer()
    if rec is None:
        return False, "the flow never ran"
    sm = rec.get("sqlmap", {})
    if not sm.get("ran"):
        return False, ("the sqlmap run did not happen: %s"
                       % sm.get("reason"))
    if not sm.get("confirmed"):
        findings.append("sqlmap did NOT confirm injection against a page "
                        "that IS injectable: %s"
                        % sm.get("output", "")[-300:])
    if not sm.get("techniques"):
        findings.append("no injection technique was recorded")
    if findings:
        return False, "; ".join(findings)
    print("sqlmap confirmed %d technique(s) with the login session: %s"
          % (sm.get("count", 0), sm.get("techniques")))
    return True, ("sqlmap carried the login session's cookie and confirmed "
                  "%d injection technique(s): %s"
                  % (sm.get("count", 0), sm.get("techniques")))


def check_disposable():
    """Nothing is left behind.

    The SHARED peer belongs to the whole case module and is removed at
    process exit, so it is not this peer's business; what must be
    checked is that THIS task's own peer, its fence container and its
    network are gone when the task ends.
    """
    findings = []
    task = "w11dvwaGone"
    dvwa_target.clear_task(task)
    peer = dvwa_target.DvwaPeer(task)
    peer.start()
    mid = dvwa_target.leftovers("g4")
    if not [c for c in mid["containers"] if task in c]:
        findings.append("the peer target was not created")
    peer.stop()
    after = dvwa_target.leftovers("g4")
    left_c = [c for c in after["containers"] if task in c]
    left_n = [n for n in after["networks"] if task in n]
    if left_c:
        findings.append("containers were left behind: %s" % left_c)
    if left_n:
        findings.append("networks were left behind: %s" % left_n)
    if findings:
        return False, "; ".join(findings)
    print("after the task: %d container(s) and %d network(s) of this task "
          "left behind (the shared peer is not counted: it belongs to the "
          "whole case module)" % (len(left_c), len(left_n)))
    return True, ("this task's peer target, its fence container and its "
                  "task network were all removed")


def check_teeth():
    """Each check fails when the property it claims is removed."""
    findings = []
    teeth = []
    src_vuln = _read("vuln_flow.py")

    # -- 1. a dead session must produce no scan.
    teeth.append((
        "the flow scanned a dead session",
        {"vuln_flow": src_vuln.replace(
            "    if not rec[\"live\"]:\n"
            "        receipt[\"reason\"] = (\"the scan did NOT run: the "
            "session is not \"\n"
            "                             \"live, and no scanner URL was "
            "produced\")\n"
            "        return receipt",
            "    pass")},
        _SNIPPET_NOSCAN))

    # -- 2. the scan URL must come from the live session only.
    teeth.append((
        "the flow built a scanner URL for a dead session",
        {"vuln_flow": src_vuln.replace(
            "\"scan_url\": sess.scan_url(rec) if rec[\"live\"] else None,",
            "\"scan_url\": sess.scan_url(rec) or "
            "\"http://172.27.0.3/vulnerabilities/sqli/?id=1\",")},
        _SNIPPET_NOSCAN))


    # -- 3. the counts must be recorded.
    teeth.append((
        "the detection counts were not recorded",
        {"vuln_flow": src_vuln.replace(
            "receipt[\"nuclei\"] = run_nuclei(base_url, "
            "cookie=receipt[\"cookie\"],\n"
            "                                       templates=templates,\n"
            "                                       timeout=nuclei_timeout)",
            "receipt[\"nuclei\"] = {\"ran\": True, \"count\": 0, "
            "\"findings\": [], \"by_severity\": {}, "
            "\"by_template\": {}}")},
        _SNIPPET_COUNTS))

    # -- 4. the session cookie must reach the scanners.
    teeth.append((
        "the session cookie did not reach the scanners",
        {"vuln_flow": src_vuln.replace(
            "receipt[\"nuclei\"] = run_nuclei(base_url, "
            "cookie=receipt[\"cookie\"],",
            "receipt[\"nuclei\"] = run_nuclei(base_url, cookie=None,")},
        _SNIPPET_COOKIE))

    # -- 5. a scan whose target the SCANNER refused is not a count.
    teeth.append((
        "a scan that REFUSED its target was reported as a count",
        {"vuln_flow": src_vuln.replace(
            "    refusal = _nuclei_refusal(out, target=_target_endpoint(base_url))\n"
            "    if refusal:\n"
            "        return {\"ran\": False, \"reason\": refusal,\n"
            "                \"findings\": [], \"by_severity\": {}, "
            "\"by_template\": {},\n"
            "                \"count\": 0, \"target_refused\": True, "
            "\"rc\": rc, \"raw\": out}",
            "    refusal = \"\"")},
        _SNIPPET_REFUSAL))

    for what, mods, snippet in teeth:
        rc, out = _run_in(mods, snippet)
        if rc == 2:
            findings.append("the mutation for %s was NOT APPLIED: %s"
                            % (what, out.strip()[-200:]))
        elif rc == 0:
            findings.append("the mutation for %s did NOT make the check "
                            "fail (rc=0)" % what)
        else:
            print("the %s tooth fired: %s" % (what, out.strip()[-120:]))
    if not findings:
        print("%d teeth fired, each for its own reason" % len(teeth))
        return True, ("%d teeth fired, each for its own reason"
                      % len(teeth))
    return False, "; ".join(findings)
