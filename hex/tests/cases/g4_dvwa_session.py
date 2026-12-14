#!/usr/bin/env python3
"""G4 -- the SCANNER SESSION BOOTSTRAP: extract the CSRF token, log in,
create the database, and PROVE the logged-in page before any scanner is
pointed at anything.

THE GAP
-------
`G4-scanner-session-bootstrap-csrf-token-handling` --

    "Scanner session bootstrap: extract CSRF token, create DB if needed,
     verify logged-in page before scanning (dead session made sqlmap
     test the login page)"

THE OLD FAILURE MODE, MEASURED
------------------------------
Against an UNAUTHENTICATED DVWA, sqlmap was pointed at a URL and
reported:

    [WARNING] target URL content is not stable (i.e. content differs)
    [ERROR] all tested parameters do not appear to be injectable

That is a ZERO that looks like a verdict.  The page sqlmap was testing
was the LOGIN page; the `id` parameter it was judging did not exist
there.  Nothing in sqlmap's output says "you never got past the login" --
so an operator cannot tell "the target is not vulnerable" from "the
scanner tested the wrong page".  The gap is that the platform had no
step that PROVES the session before scanning.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE CSRF TOKEN IS EXTRACTED, NOT GUESSED.  DVWA puts a
   `user_token` in every form; the login POST carries it.  A bootstrap
   that posts without it is not a session, it is a coincidence.

2. THE DATABASE IS CREATED IF IT IS NOT THERE.  A fresh DVWA has no
   `users` table, so the sqlli page answers every id with an empty
   result -- and sqlmap would call a page that cannot answer a query
   "not injectable".

3. THE SESSION IS PROVEN FROM THE TARGET'S OWN BODY.  NOT from the
   status code and NOT from the login POST's 302.  An HTTP 200 on the
   login page is not a logged-in page.  Two independent markers must
   agree: the login form must be ABSENT and the logout marker must be
   PRESENT.

4. A DEAD SESSION FAILS LOUDLY, AND NO SCANNER URL IS PRODUCED FOR
   IT.  This is the gap's own wording, and it is the assertion that
   the old failure mode cannot come back: `scan_url()` returns None
   for a dead session, so the platform is structurally unable to point
   a scanner at a login page.

5. THE SCANNER URL CARRIES THE SESSION'S PARAMETERS.  DVWA's sqli page
   only RUNS the query when the submit button's name is in the query
   string.  MEASURED: with `?id=1` the body holds only the form; with
   `?id=1&Submit=Submit` it holds `First name: admin`, and `?id=2`
   holds a DIFFERENT name.  Without the submit parameter sqlmap's
   stability test concludes "the parameter is not dynamic" and reports
   nothing injectable against a page that IS injectable -- the same
   silent zero, in a different place.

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

import session as sess  # noqa: E402


def register(item):
    item("g4.scanner.session.bootstrap.extracts.the.csrf.token",
         "G4 dynamic analysis",
         "the scanner bootstrap extracts DVWA's CSRF token from the login "
         "form and refuses to log in without it",
         check_token)
    item("g4.scanner.session.bootstrap.proves.the.logged.in.page",
         "G4 dynamic analysis",
         "the scanner bootstrap proves the session from the TARGET'S OWN "
         "BODY -- the login form absent and the logout marker present -- "
         "and not from the status code",
         check_live_proof)
    item("g4.scanner.session.bootstrap.dead.session.fails.loudly",
         "G4 dynamic analysis",
         "a DEAD session is reported as dead with a reason, and the "
         "bootstrap REFUSES to produce a scanner URL for it -- so a "
         "scanner can never be pointed at the login page",
         check_dead_session)
    item("g4.scanner.session.bootstrap.creates.the.database",
         "G4 dynamic analysis",
         "the scanner bootstrap creates DVWA's database when it is missing, "
         "so the sqli page can answer a query at all",
         check_database)
    item("g4.scanner.session.bootstrap.url.carries.the.submit.parameter",
         "G4 dynamic analysis",
         "the scanner URL carries the submit parameter DVWA needs to RUN "
         "the query -- without it the page renders the form and sqlmap "
         "calls an injectable parameter 'not dynamic'",
         check_submit_param)
    item("g4.scanner.session.bootstrap.checks.have.teeth",
         "G4 dynamic analysis",
         "each session-bootstrap check fails when the property it claims "
         "is removed",
         check_teeth)


# ------------------------------------------------------------------ helpers

_SNIPPET_PROVE = r'''
import sys, os
sys.path.insert(0, "__SCRATCH_PATH__")
import session as sess
LOGIN = """<html><body>
<form action="login.php" method="post">
<input type="text" name="username">
<input type='hidden' name='user_token' value='deadbeef' />
</form></body></html>"""
INDEX = """<html><body>
<div id="header">Logout</div>
<p>Welcome :: DVWA</p></body></html>"""
BOTH = """<html><body>
<div id="header">Logout</div>
<form action="login.php" method="post">
<input type="text" name="username">
</form></body></html>"""
NEITHER = """<html><body>
<p>Some ordinary page with neither marker.</p></body></html>"""
cases = [("login page", LOGIN, False),
         ("logged-in page", INDEX, True),
         # A page with BOTH markers: the login form must win, because
         # a page that offers a login form is not a logged-in page
         # whatever else it carries.
         ("login form on a page that also says Logout", BOTH, False),
         # A page with NEITHER marker: the logout marker must be
         # REQUIRED, so this is not a logged-in page.  Without this
         # case, removing the logout check would change no outcome
         # and the tooth could never fire.
         ("a page with neither marker", NEITHER, False)]
bad = []
for name, html, want in cases:
    got = sess.page_is_logged_in(html)
    if got != want:
        bad.append("%s: want %s got %s" % (name, want, got))
if bad:
    print("MISMATCH", bad)
    sys.exit(1)
print("ALL CASES OK")
sys.exit(0)
'''

_SNIPPET_REFUSE = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import session as sess
# A dead session's receipt DOES carry a cookie -- the server set one
# when it served the login page -- and the refusal must withhold it
# anyway.  A dead receipt with no cookie would make the cookie
# refusal vacuous.
dead = {"live": False, "reason": "the session is NOT live",
        "cookie": "PHPSESSID=the-dead-one"}
live = {"live": True, "base_url": "http://172.27.0.3", "cookie": "PHPSESSID=x"}
problems = []
if sess.scan_url(dead) is not None:
    problems.append("a DEAD session produced a scanner URL")
if sess.cookie_header(dead) is not None:
    problems.append("a DEAD session produced a cookie header")
if sess.scan_url(live) is None:
    problems.append("a LIVE session produced no scanner URL")
if not sess.cookie_header(live):
    problems.append("a LIVE session produced no cookie header")
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("REFUSAL OK")
sys.exit(0)
'''

_SNIPPET_TOKEN = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import session as sess
FORM = """<input type='hidden' name='user_token' value='abc123def456' />"""
FORM2 = """<input name="user_token" value="ffeeddccbbaa9988" />"""
NONE = "<html><body>no form here</body></html>"
problems = []
if sess.extract_token(FORM) != "abc123def456":
    problems.append("single-quoted token not extracted")
if sess.extract_token(FORM2) != "ffeeddccbbaa9988":
    problems.append("double-quoted token not extracted")
if sess.extract_token(NONE) is not None:
    problems.append("a token was invented where there is none")
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("TOKEN OK")
sys.exit(0)
'''

_SNIPPET_SUBMIT = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import session as sess
problems = []
u = sess.scan_url({"live": True, "base_url": "http://172.27.0.3"},
                  params=sess.DEFAULT_TARGET_PARAMS)
if "Submit=Submit" not in u:
    problems.append("the scanner URL does not carry the submit parameter")
if "id=1" not in u:
    problems.append("the scanner URL does not carry the id parameter")
if problems:
    print("PROBLEMS", problems)
    sys.exit(1)
print("SUBMIT OK")
sys.exit(0)
'''


def _run_in(mods, snippet):
    """Run a snippet in a FRESH interpreter whose import path holds the
    MUTATED copies and not the real tree.

    MEASURED 2026-12-10: reloading the module in-process re-executed the
    REAL file, so the mutation was never exercised.
    """
    scratch = tempfile.mkdtemp(prefix="hex-session-mut-")
    try:
        # Every module of the package, then the mutated copies over
        # them: the scratch directory must ALSO hold the modules the
        # mutated one IMPORTS, or the snippet dies with
        # `ModuleNotFoundError` -- a failure of the harness, not of the
        # check, and a tooth that never fires for that reason is worse
        # than no tooth.
        for fn in os.listdir(TOOLS):
            if fn.endswith(".py") and fn != "__init__.py":
                shutil.copy(os.path.join(TOOLS, fn),
                            os.path.join(scratch, fn))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        # A mutation whose replacement text was NOT in the source
        # changes nothing -- and a tooth built on a mutation that
        # changes nothing can never fire.  Say so instead of
        # reporting a tooth that "did not fire".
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


def _read_module():
    with open(os.path.join(TOOLS, "session.py")) as fh:
        return fh.read()


# ------------------------------------------------------------------ checks


def check_token():
    """The token is EXTRACTED, and the extractor is honest."""
    rc, out = _run_in({}, _SNIPPET_TOKEN)
    if rc != 0 or "TOKEN OK" not in out:
        return False, ("the token extractor failed: rc=%s %s"
                       % (rc, out[-400:]))

    # And the real DVWA login page carries a token, and the bootstrap
    # uses the one the page gave it.
    findings = []
    html = ("<input type='hidden' name='user_token' "
            "value='0123456789abcdef0123456789abcdef' />")
    if sess.extract_token(html) != "0123456789abcdef0123456789abcdef":
        findings.append("the extractor did not return the page's token")
    if sess.extract_token("<html>nothing</html>") is not None:
        findings.append("the extractor invented a token")
    if findings:
        return False, "; ".join(findings)
    return True, ("the token is extracted from the page in both quoting "
                  "forms, and never invented")


def check_live_proof():
    """The proof comes from the BODY, not from the status code."""
    rc, out = _run_in({}, _SNIPPET_PROVE)
    if rc != 0 or "ALL CASES OK" not in out:
        return False, ("the proof did not separate the login page from the "
                       "logged-in page: rc=%s %s" % (rc, out[-400:]))

    findings = []
    # An HTTP 200 on the login page is NOT a logged-in page.
    if sess.page_is_logged_in("<html><body>200 OK but the login form</body>"
                              "</html>"):
        findings.append("a body with no logout marker was called live")
    login_page = ("<html><form action='login.php'>"
                  "<input name='username'></form></html>")
    if sess.page_is_logged_in(login_page):
        findings.append("the login page was called live")
    logged_in = "<html><div>Logout</div><p>Welcome</p></html>"
    if not sess.page_is_logged_in(logged_in):
        findings.append("the logged-in page was not called live")
    # BOTH markers are required: a logout marker alone with the login
    # form still present is not a live session.
    if sess.page_is_logged_in("<html><div>Logout</div>"
                              "<form action='login.php'></form></html>"):
        findings.append("a page with the login form was called live")
    if findings:
        return False, "; ".join(findings)
    return True, ("the proof is made from the BODY: the login form must "
                  "be absent and the logout marker present")


def check_dead_session():
    """A dead session is refused, and no scanner URL is produced."""
    rc, out = _run_in({}, _SNIPPET_REFUSE)
    if rc != 0 or "REFUSAL OK" not in out:
        return False, ("the refusal failed: rc=%s %s" % (rc, out[-400:]))

    findings = []
    # A dead session's receipt DOES carry a cookie -- the server set one
    # when it served the login page -- and the refusal must withhold it
    # anyway.  A dead receipt with no cookie would make the cookie
    # refusal vacuous.
    dead = {"live": False, "reason": "the session is NOT live",
            "cookie": "PHPSESSID=the-dead-one"}
    if sess.scan_url(dead) is not None:
        findings.append("a DEAD session produced a scanner URL")
    if sess.cookie_header(dead) is not None:
        findings.append("a DEAD session produced a cookie header")
    # And the refusal must reach sqlmap: no command line may be built.
    try:
        sess.sqlmap_argv(dead, "http://x/?id=1")
        findings.append("a sqlmap command was built for a DEAD session")
    except sess.BootstrapError:
        pass
    except Exception as ex:                    # noqa
        findings.append("the refusal raised the wrong error: %r" % ex)
    if findings:
        return False, "; ".join(findings)
    return True, ("a dead session yields no scanner URL, no cookie header "
                  "and no sqlmap command line")


def check_database():
    """The database is created when it is missing.

    The proof is on the TARGET: after the bootstrap, the sqli page
    ANSWERS a query -- which is impossible without the `users` table.
    """
    findings = []
    import dvwa_target
    peer = dvwa_target.shared_peer("w11dvwases")
    rec = sess.bootstrap(peer.base_url)
    if not rec.get("live"):
        return False, ("the bootstrap did not establish a live session: %s"
                       % rec.get("reason"))
    if not rec.get("db_created"):
        findings.append("the bootstrap did not report creating the database")
    # The database must actually be there: the sqli page must be able
    # to answer a query, and it must answer DIFFERENTLY for two ids.
    url = sess.scan_url(rec)
    bodies = []
    for ident in ("1", "2"):
        req = sess.urllib.request.Request(url.replace("id=1", "id=" + ident))
        req.add_header("Cookie", sess.cookie_header(rec))
        body = sess.urllib.request.urlopen(req, timeout=30).read().decode(
            "utf-8", "replace")
        bodies.append(body)
    if "First name" not in bodies[0]:
        findings.append("the sqli page answered no query -- the database "
                        "is probably missing")
    if bodies[0] == bodies[1]:
        findings.append("the sqli page answered IDENTICALLY for id=1 and "
                        "id=2 -- the query is not running")
    if findings:
        return False, "; ".join(findings)
    return True, ("the database was created and the sqli page answers a "
                  "query, differently for two ids")


def check_submit_param():
    """The scanner URL carries the parameter that makes DVWA RUN the
    query -- without it the page is stable and sqlmap reports nothing
    injectable against an injectable page."""
    rc, out = _run_in({}, _SNIPPET_SUBMIT)
    if rc != 0 or "SUBMIT OK" not in out:
        return False, ("the scanner URL is missing the submit parameter: "
                       "rc=%s %s" % (rc, out[-400:]))

    findings = []
    rec = {"live": True, "base_url": "http://172.27.0.3",
           "cookie": "PHPSESSID=x"}
    url = sess.scan_url(rec)
    if "Submit=Submit" not in url:
        findings.append("the scanner URL does not carry the submit "
                        "parameter")
    if "id=1" not in url:
        findings.append("the scanner URL does not carry the id parameter")
    if findings:
        return False, "; ".join(findings)
    return True, ("the scanner URL carries both the id and the submit "
                  "parameter DVWA needs to RUN the query")


def check_teeth():
    """Each check fails when the property it claims is removed."""
    findings = []
    teeth = []

    # -- 1. the login form must be ABSENT for a page to count as live.
    src = _read_module()
    teeth.append((
        "the proof accepted a page that still carried the login form",
        {"session": src.replace(
            "    if _LOGIN_FORM_RE.search(html):\n        return False",
            "    if False:\n        return False")},
        _SNIPPET_PROVE))

    # -- 2. the logout marker must be PRESENT.
    teeth.append((
        "the proof accepted a body with no logout marker",
        {"session": src.replace(
            "    return bool(_LOGGED_IN_MARKER_RE.search(html))",
            "    return True")},
        _SNIPPET_PROVE))

    # -- 3. a dead session must produce NO scanner URL.
    teeth.append((
        "the refusal let a DEAD session produce a scanner URL",
        {"session": src.replace(
            "    if not receipt or not receipt.get(\"live\"):\n"
            "        return None\n    q = urllib.parse.urlencode(list(params))",
            "    q = urllib.parse.urlencode(list(params))")},
        _SNIPPET_REFUSE))

    # -- 4. the cookie header must be withheld from a dead session.
    teeth.append((
        "the refusal handed a cookie header to a DEAD session",
        {"session": src.replace(
            "    if not receipt or not receipt.get(\"live\"):\n"
            "        return None\n    c = receipt.get(\"cookie\") or \"\"",
            "    c = receipt.get(\"cookie\") or \"\"")},
        _SNIPPET_REFUSE))

    # -- 5. the token must be extracted from the page, not invented.
    teeth.append((
        "the token extractor invented a token where there was none",
        {"session": src.replace(
            "    m = _TOKEN_RE.search(html or \"\")\n"
            "    return m.group(1) if m else None",
            "    return 'deadbeef'")},
        _SNIPPET_TOKEN))

    # -- 6. the scanner URL must carry the submit parameter.
    teeth.append((
        "the scanner URL dropped the submit parameter",
        {"session": src.replace(
            "DEFAULT_TARGET_PARAMS = ((\"id\", \"1\"), (\"Submit\", \"Submit\"))",
            "DEFAULT_TARGET_PARAMS = ((\"id\", \"1\"),)")},
        _SNIPPET_SUBMIT))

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
