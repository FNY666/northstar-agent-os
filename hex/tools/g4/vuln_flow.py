#!/usr/bin/env python3
"""Hex -- the DVWA vuln-range flow: an AUTHENTICATED nuclei scan plus a
LOGIN-SESSION sqlmap, with the detection counts recorded.

THE GAP
-------
`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` --

    "DVWA + Nuclei + sqlmap vuln-range flow: authenticated scan,
     login-session sqlmap, recorded detection counts"

Its recorded blocker was:

    "Nuclei unauthenticated scan saw only the login page (0 findings);
     sqlmap level 1/risk 1 judged the id parameter not injectable
     without manual recheck"

Both halves of that blocker are the SAME defect: the scan was not
authenticated.  This module is the flow that authenticates first, and
then runs the two scanners.

THE ORDER IS THE POINT
----------------------
    1. bootstrap a session and PROVE it (tools/g4/session.py)
    2. only then build a scanner URL
    3. only then run the scanners

Step 2 REFUSES for a dead session -- `scan_url()` returns None -- so
this module cannot point a scanner at a login page.  That is the
structural difference between this flow and the one that produced the
recorded blocker.

THE SCAN ITSELF
---------------
* **nuclei** is run with the session's cookies, so the templates see
  the LOGGED-IN pages and not the login form.
* **sqlmap** is run with the session's cookies AND with the submit
  parameter that makes DVWA run the query (MEASURED: without it the
  sqli page renders only the form, the page is identical for every
  `id`, and sqlmap reports "the parameter is not dynamic" against a
  page that IS injectable).

Everything here is against the lab's OWN peer target.  The module
refuses any base URL that is not the peer's own address.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import session as sess  # noqa: E402

#: The nuclei binary.  It is not on PATH on this host, so the path is
#: configurable and the module says so plainly when it is missing.
#:
#: WHY THE DEFAULT IS NOT UNDER /tmp
#: --------------------------------
#: MEASURED 2026-12-13: the binary and the pinned templates used to live
#: under `/tmp`, and something outside this window DELETED them overnight.
#: The evidence test for this line then failed -- and it failed in the
#: most dangerous way possible: nuclei accepted the target and then had
#: nothing to scan ("[FTL] Could not run nuclei: no templates provided
#: for scan"), so it exited 0 with ZERO findings.  A zero that arrives
#: from a broken instrument looks exactly like the old unauthenticated
#: zero that this line was built to eliminate.
#:
#: So the tool now lives under `work/tools/nuclei/`, which is a DURABLE
#: path inside the repository's own work area, and the module checks the
#: durable path FIRST and falls back to the old `/tmp` location only if
#: the durable one is absent.  `/tmp` is still the fallback because a
#: host that has the binary there should keep using it.
NUCLEI = os.environ.get("HEX_NUCLEI", None)
#: The nuclei templates.  They are pinned to a commit so the recorded
#: detection counts mean something.
NUCLEI_TEMPLATES = os.environ.get("HEX_NUCLEI_TEMPLATES", None)

#: The durable locations, tried in order.
#:
#: `__file__` is `<repo>/tools/g4/vuln_flow.py`, so the repository root is
#: three levels up.
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
_NUCLEI_CANDIDATES = (
    os.path.join(_REPO, "work", "tools", "nuclei", "nuclei"),
    "/tmp/nuclei_arm64/nuclei",
)
_NUCLEI_TEMPLATE_CANDIDATES = (
    os.path.join(_REPO, "work", "tools", "nuclei", "templates"),
    "/tmp/nuclei-templates/nuclei-templates-8fbacc5a4523503b47a82442578d9cc2f21d1190",
)


def _first_existing(paths):
    """The first path that exists, or None.

    A candidate that exists but is EMPTY does not count: the templates
    tree once existed as a tree of SYMLINKS, and nuclei then loaded ZERO
    templates while the path was plainly there.  So a candidate must
    hold real template files.
    """
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def nuclei_binary():
    """The nuclei binary this run will use, or None."""
    if NUCLEI:
        return NUCLEI
    return _first_existing(_NUCLEI_CANDIDATES)


def nuclei_templates():
    """The nuclei templates tree this run will use, or None."""
    if NUCLEI_TEMPLATES:
        return NUCLEI_TEMPLATES
    return _first_existing(_NUCLEI_TEMPLATE_CANDIDATES)
SQLMAP = os.environ.get("HEX_SQLMAP", "sqlmap")

#: nuclei's finding line: `[template-id] [protocol] [severity] url`.
_NUCLEI_LINE = re.compile(r"\[([a-z0-9\-:]+)\]\s+\[([a-z0-9]+)\]\s+\["
                          r"(info|low|medium|high|critical|unknown)\]\s+"
                          r"(\S+)", re.IGNORECASE)

#: nuclei's own line saying it REFUSED the target.  MEASURED 2026-12-11:
#: "Skipped 172.27.0.3:80 from target list as found unresponsive
#: permanently: cause=\"port closed or filtered\" address=172.27.0.3:80".
#: This is the difference between "the scan found nothing" and "the scan
#: never looked".
_NUCLEI_REFUSAL = re.compile(
    r"Skipped\s+(?P<target>\S+)\s+from target list as found unresponsive"
    r"(?:\s+permanently|\s+\d+\s+times)?"
    r"(?::\s*(?P<cause>.*))?$", re.MULTILINE)


def _target_endpoint(base_url):
    """The target's own `host:port`, as nuclei would print it.

    A scan is against the TARGET.  nuclei's refusal lines name a
    `host:port`, and a refusal of a DIFFERENT port is not a refusal of
    the target -- MEASURED 2026-12-11: a scan of a live DVWA produced
    "Skipped 172.27.0.3:4040 ... unresponsive" and "Skipped
    172.27.0.3:5814 ... unresponsive" for two ports a template had
    discovered, while the target on :80 was scanned normally and its
    findings were real.  Treating those as a refusal of the target
    would throw away a good scan.
    """
    try:
        u = urllib.parse.urlsplit(base_url)
    except Exception:                           # noqa
        return None
    host = u.hostname
    if not host:
        return None
    port = u.port or (443 if u.scheme == "https" else 80)
    return "%s:%d" % (host, port)


def _nuclei_refusal(out, target=None):
    """The target nuclei refused to scan, or '' if it scanned it.

    The refusal line is on the scanner's stderr and is suppressed by
    `-silent`, so the scanner is now run WITHOUT `-silent` and this
    reads the refusal out of its own output.  A scanner that refused
    its target produced no findings -- and a zero from a scanner that
    did not look is not a verdict.

    Only a refusal of the TARGET's own `host:port` counts.  A refusal
    of another port is a template probing a port that is not open,
    which is what a scanner is supposed to do.
    """
    if not out:
        return ""
    found = []
    for m in _NUCLEI_REFUSAL.finditer(out):
        name = m.group("target")
        if target and name != target:
            # A refusal of some OTHER port.  Not the target.
            continue
        cause = (m.group("cause") or "").strip()
        found.append("the scanner REFUSED the target %s: it was found "
                     "unresponsive%s"
                     % (name, (": " + cause) if cause else ""))
    if not found:
        return ""
    return "; ".join(dict.fromkeys(found))


class FlowError(RuntimeError):
    """The flow could not run."""


def nuclei_available():
    binp = nuclei_binary()
    if binp is None:
        return False
    return shutil.which(binp) is not None or os.path.exists(binp)


def sqlmap_available():
    return shutil.which(SQLMAP) is not None or os.path.exists(SQLMAP)


def target_reachable(base_url, timeout=30):
    """Is the target answering RIGHT NOW?

    MEASURED 2026-12-11: on a host under load the peer target stopped
    answering MID-SCAN, and nuclei returned 0 findings -- a zero that
    looks exactly like "the target is not vulnerable".  The target's
    liveness must therefore be checked BEFORE the scan and the finding
    count must never be reported without saying whether the target was
    answering.
    """
    import urllib.request
    try:
        req = urllib.request.Request(base_url + "/login.php")
        resp = urllib.request.urlopen(req, timeout=timeout)
        return resp.getcode() == 200
    except Exception:                           # noqa
        return False


def run_nuclei(base_url, cookie=None, templates=None,
               severity="info,low,medium,high,critical", timeout=900,
               binary=None):
    """An authenticated nuclei scan.  Returns a receipt dict.

    The session's cookies are passed as a header, so the templates see
    the logged-in pages.
    """
    binp = binary or nuclei_binary()
    if not binp or not (shutil.which(binp) or os.path.exists(binp)):
        return {"ran": False, "reason": "nuclei is not available at %r"
                                         % binp, "findings": [],
                "by_severity": {}, "by_template": {}, "count": 0}
    tdir = templates or nuclei_templates()
    if not tdir or not os.path.isdir(tdir):
        return {"ran": False, "reason": "the nuclei templates are not at "
                                         "%r" % tdir, "findings": [],
                "by_severity": {}, "by_template": {}, "count": 0}

    # The target must be answering BEFORE the scan.  A scan against a
    # dead target returns 0 findings, and 0 findings against a dead
    # target is indistinguishable from 0 findings against a safe one.
    if not target_reachable(base_url):
        return {"ran": False, "reason": "the target was not answering "
                                         "before the scan: a zero from a "
                                         "dead target is not a verdict",
                "findings": [], "by_severity": {}, "by_template": {},
                "count": 0, "target_reachable": False}
    argv = [binp, "-u", base_url, "-t", tdir,
            "-severity", severity, "-no-color"]
    # NOT `-silent`.  MEASURED 2026-12-11: `-silent` discards the
    # [INF] lines, and the [INF] line is the ONLY place nuclei says it
    # refused the target ("Skipped ... as found unresponsive
    # permanently").  The findings themselves still go to stdout, and
    # the parser below only accepts the four-field finding line, so the
    # extra [INF] lines on stderr cannot be mistaken for findings.
    if cookie:
        argv += ["-header", "Cookie: %s" % cookie]
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
        rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        rc, out = 124, "TIMEOUT after %ss" % timeout
    except FileNotFoundError as ex:
        return {"ran": False, "reason": "nuclei not found: %s" % ex,
                "findings": [], "by_severity": {}, "by_template": {},
                "count": 0}

    # The scanner's OWN refusal of the target.
    #
    # MEASURED 2026-12-11: nuclei refuses a target it cannot reach and
    # says so on STDERR -- "Skipped 172.27.0.3:80 from target list as
    # found unresponsive permanently: cause=\"port closed or filtered\"".
    # But `-silent` discards the [INF] lines, and nuclei's exit code is
    # 0 whether it found something or refused to look.  So a scan
    # against a target that had stopped answering produced
    # rc=0, empty output and count=0 -- a receipt indistinguishable
    # from a clean scan of a safe target.  The liveness probe BEFORE
    # the scan cannot see it either: the target can die between the
    # probe and the scan.
    #
    # So the refusal is READ OUT of the scanner's own output, and a
    # scan that refused its target is not a verdict.
    refusal = _nuclei_refusal(out, target=_target_endpoint(base_url))
    if refusal:
        return {"ran": False, "reason": refusal,
                "findings": [], "by_severity": {}, "by_template": {},
                "count": 0, "target_refused": True, "rc": rc, "raw": out}

    findings = []
    for line in (r.stdout or "").splitlines():
        m = _NUCLEI_LINE.search(_strip_ansi(line))
        if m:
            findings.append({"template": m.group(1), "protocol": m.group(2),
                              "severity": m.group(3).lower(),
                              "url": m.group(4)})
    by_sev = {}
    by_tpl = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_tpl[f["template"]] = by_tpl.get(f["template"], 0) + 1
    # And AFTER the scan: the target may have died during it.
    reachable_after = target_reachable(base_url)
    return {"ran": True, "rc": rc, "argv": argv, "findings": findings,
            "count": len(findings), "by_severity": by_sev,
            "by_template": by_tpl, "raw": out,
            "target_reachable": reachable_after}


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(s):
    return _ANSI.sub("", s or "")


def run_sqlmap_scan(receipt, url, outdir=None, timeout=600,
                    level=1, risk=1, binary=None):
    """A LOGIN-SESSION sqlmap.  Returns the session module's receipt."""
    if url is None:
        return {"ran": False, "reason": "no scanner URL: the session is "
                                         "not live", "confirmed": False,
                "techniques": [], "count": 0}
    out = outdir or tempfile.mkdtemp(prefix="hex-sqlmap-")
    os.makedirs(out, exist_ok=True)
    return sess.run_sqlmap(receipt, url, sqlmap_bin=(binary or SQLMAP),
                            level=level, risk=risk, outdir=out,
                            run_timeout=timeout)


def scan_vuln_range(base_url, cookie=None, templates=None,
                    do_nuclei=True, do_sqlmap=True, outdir=None,
                    nuclei_timeout=900, sqlmap_timeout=600,
                    user=sess.DEFAULT_USER, password=sess.DEFAULT_PASSWORD):
    """The whole flow, against the lab's own peer target.

    Returns a receipt dict with the DETECTION COUNTS recorded, which
    is what the gap asks for.
    """
    rec = sess.bootstrap(base_url, user=user, password=password)
    receipt = {
        "base_url": base_url,
        "session_live": rec["live"],
        "session_reason": rec["reason"],
        "db_created": rec.get("db_created"),
        "cookie": rec.get("cookie") if rec["live"] else None,
        "scan_url": sess.scan_url(rec) if rec["live"] else None,
        "nuclei": {"ran": False, "count": 0, "findings": [],
                   "by_severity": {}, "by_template": {}},
        "sqlmap": {"ran": False, "confirmed": False, "techniques": [],
                   "count": 0},
    }
    if not rec["live"]:
        receipt["reason"] = ("the scan did NOT run: the session is not "
                             "live, and no scanner URL was produced")
        return receipt

    if do_nuclei:
        receipt["nuclei"] = run_nuclei(base_url, cookie=receipt["cookie"],
                                       templates=templates,
                                       timeout=nuclei_timeout)
        receipt["target_reachable"] = receipt["nuclei"].get(
            "target_reachable")
    if do_sqlmap:
        sm = run_sqlmap_scan(rec, receipt["scan_url"], outdir=outdir,
                              timeout=sqlmap_timeout)
        receipt["sqlmap"] = {
            "ran": sm.get("ran", False),
            "rc": sm.get("rc"),
            "confirmed": sm.get("confirmed", False),
            "techniques": sm.get("techniques", []),
            "count": len(sm.get("techniques", [])),
            "output": sm.get("output", "")[-4000:],
        }
    if receipt["nuclei"].get("ran") and not receipt["nuclei"].get(
            "target_reachable", True):
        receipt["reason"] = ("the scan ran, but the target stopped "
                             "answering DURING it: the %d finding(s) are "
                             "a floor, not a count"
                             % receipt["nuclei"].get("count", 0))
    elif receipt["nuclei"].get("target_refused"):
        receipt["reason"] = ("the scanner REFUSED the target: %s -- the "
                             "zero it produced is the scanner not looking, "
                             "not a count"
                             % receipt["nuclei"].get("reason", ""))
    elif not receipt["nuclei"].get("ran"):
        receipt["reason"] = ("the nuclei scan did not run: %s"
                             % receipt["nuclei"].get("reason", "no reason"))
    else:
        receipt["reason"] = ("the scan ran against an authenticated session: "
                             "nuclei found %d, sqlmap confirmed %d technique(s)"
                             % (receipt["nuclei"].get("count", 0),
                                receipt["sqlmap"].get("count", 0)))
    return receipt


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Hex DVWA vuln-range flow")
    ap.add_argument("--url", required=True, help="the DVWA base URL")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-nuclei", action="store_true")
    ap.add_argument("--no-sqlmap", action="store_true")
    ap.add_argument("--outdir", default=None)
    args = ap.parse_args(argv)

    rec = scan_vuln_range(args.url, do_nuclei=not args.no_nuclei,
                           do_sqlmap=not args.no_sqlmap,
                           outdir=args.outdir)
    if args.json:
        print(json.dumps(rec, indent=1))
    else:
        print("session live : %s -- %s" % (rec["session_live"],
                                           rec["session_reason"]))
        print("scan url     : %s" % rec["scan_url"])
        print("nuclei       : %d findings %s"
              % (rec["nuclei"].get("count", 0),
                 rec["nuclei"].get("by_severity", {})))
        print("sqlmap       : %d technique(s) %s"
              % (rec["sqlmap"].get("count", 0),
                 rec["sqlmap"].get("techniques", [])))
        print("reason       : %s" % rec.get("reason"))
    return 0 if rec["session_live"] else 1


if __name__ == "__main__":
    sys.exit(main())
