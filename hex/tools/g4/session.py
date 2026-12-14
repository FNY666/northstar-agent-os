#!/usr/bin/env python3
"""Hex -- DVWA scanner SESSION BOOTSTRAP.

WHY THIS EXISTS (measured 2026-12-10, and it is the gap
`G4-scanner-session-bootstrap-csrf-token-handling`):

    A scanner run against an UNAUTHENTICATED DVWA tested the LOGIN
    PAGE.  Nuclei saw the login form and found nothing; sqlmap was
    pointed at a URL whose `id` parameter only exists on the page
    BEHIND the login, so it "found" nothing -- and the operator had no
    way to tell "the target is not vulnerable" from "the scanner never
    got past the login".

    The fix is not a bigger scan.  The fix is a SESSION: extract the
    CSRF token, log in, create the database if it is not there, and
    then PROVE the session is live before handing a URL to a scanner.
    A dead session must fail LOUDLY, not produce a quiet zero.

THE CONTRACT (this is the part the regression test pins):

  * `bootstrap()` returns a receipt.  The receipt's `live` field is
    True only when the session was PROVEN live -- i.e. the fetched
    page is the logged-in page and not the login page.
  * `live` is decided by looking at what the server actually returned,
    never by "the login POST returned 302".
  * A DEAD session is a first-class outcome with a reason, and
    `scan_url()` REFUSES to produce a scanner URL for it.  A scanner
    pointed at a login page is the exact failure this module exists to
    prevent, so the module must not be able to cause it.

THE PROOF IS IN THE TARGET'S OWN BODY, not in the status code: an HTTP
200 on the login page is NOT a logged-in page.  That is the same
discipline as the canary validator (tools/g4/canary.py): the evidence
must come from the target's private field, not from the transport.
"""
import argparse
import http.cookiejar
import io
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

#: The token field DVWA puts in every form.
_TOKEN_RE = re.compile(
    r"name=['\"]?user_token['\"]?\s+value=['\"]([0-9a-fA-F]+)['\"]",
    re.IGNORECASE)
#: DVWA's login form.  Its presence means the session is NOT logged in.
_LOGIN_FORM_RE = re.compile(r"<form[^>]*action=['\"]login\.php['\"]",
                            re.IGNORECASE)
#: DVWA's logged-in index carries the logout link and the security
#: level picker; the login form carries neither.
_LOGGED_IN_MARKER_RE = re.compile(r"Logout", re.IGNORECASE)

#: The page a scanner must be pointed at once the session is live.
DEFAULT_TARGET_PATH = "/vulnerabilities/sqli/"

#: DVWA's sqli page only RUNS the query when the submit button's name
#: is present in the query string.  Without it the page renders the
#: FORM and nothing else -- and the page is then IDENTICAL for every
#: `id`, so sqlmap's stability test concludes "the parameter is not
#: dynamic" and finds nothing.
#:
#: MEASURED 2026-12-11: with `?id=1` the response body contains only
#: the form; with `?id=1&Submit=Submit` it contains
#: `ID: 1 / First name: admin / Surname: admin`, and `?id=2` contains
#: a DIFFERENT name.  Without the submit parameter sqlmap reported
#: "GET parameter 'id' does not appear to be dynamic" and
#: "does not seem to be injectable" against a page that IS injectable.
DEFAULT_TARGET_PARAMS = (("id", "1"), ("Submit", "Submit"))

DEFAULT_USER = "admin"
DEFAULT_PASSWORD = "password"

USER_AGENT = "Hex-G4-scanner-bootstrap/1.0"


class BootstrapError(RuntimeError):
    """The session could not be established."""


# --------------------------------------------------------------- the client


class _Client(object):
    """A tiny cookie-aware HTTP client.  urllib only, so the module has
    no dependency the platform does not already have, and so the
    cookie jar is inspectable by the caller (a scanner needs the raw
    Cookie header, not a browser's cookie policy)."""

    def __init__(self, base_url, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def url(self, path):
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + ("" if path.startswith("/") else "/") + path

    def get(self, path):
        req = urllib.request.Request(self.url(path),
                                     headers={"User-Agent": USER_AGENT})
        return self._open(req)

    def post(self, path, data):
        payload = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            self.url(path), data=payload,
            headers={"User-Agent": USER_AGENT,
                     "Content-Type": "application/x-www-form-urlencoded"})
        return self._open(req)

    def _open(self, req):
        """One HTTP exchange, and it NEVER raises.

        MEASURED 2026-12-11: the peer target died mid-request and the
        client raised `RemoteDisconnected` out of the bootstrap.  A
        connection error is a DEAD SESSION, and a dead session is a
        VERDICT with a reason -- not a stack trace.  A bootstrap that
        crashes on a dead target cannot report the deadness, which is
        the one thing it exists to report.
        """
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            body = resp.read().decode("utf-8", "replace")
            return resp.getcode(), body, dict(resp.headers)
        except urllib.error.HTTPError as ex:
            try:
                body = ex.read().decode("utf-8", "replace")
            except Exception:                   # noqa
                body = ""
            return ex.code, body, dict(ex.headers or {})
        except Exception as ex:                  # noqa
            # Connection refused, reset, disconnected, timed out, DNS.
            return 0, "", {"_error": "%s: %s" % (type(ex).__name__, ex)}

    def cookie_header(self):
        """The `Cookie:` header a scanner should send, as one string.

        A scanner (sqlmap) is given a raw cookie header, so the session
        has to be expressed that way.  The jar's own policy is not
        what the scanner will send, so this is built explicitly from
        the jar's cookies rather than guessed.
        """
        parts = []
        for c in self.jar:
            parts.append("%s=%s" % (c.name, c.value))
        return "; ".join(parts)


def extract_token(html):
    """The CSRF token in a DVWA form, or None."""
    m = _TOKEN_RE.search(html or "")
    return m.group(1) if m else None


def page_is_logged_in(html):
    """Is this the LOGGED-IN page?

    Decided from the body, not from the status code: an HTTP 200 on
    the login page is NOT a logged-in page.  Two independent markers
    must agree, because either one alone can lie:

      * the LOGIN FORM must be ABSENT -- it is present on the login
        page and on a page that renders a login prompt;
      * the LOGOUT marker must be PRESENT -- DVWA only shows it to a
        session that is in.

    Requiring both is what makes this a proof rather than a hint.
    """
    if not html:
        return False
    if _LOGIN_FORM_RE.search(html):
        return False
    return bool(_LOGGED_IN_MARKER_RE.search(html))


# --------------------------------------------------------------- bootstrap


def bootstrap(base_url, user=DEFAULT_USER, password=DEFAULT_PASSWORD,
              create_db=True, timeout=30, client=None):
    """Establish a LIVE session and prove it.

    Returns a receipt dict:

      {"live": bool, "reason": str, "base_url": ..., "cookie": ...,
       "target_url": ..., "db_created": bool, "steps": [...]}

    `live` is True only when the session was proven.  Every failure is
    a receipt with `live` False and a reason -- never an exception with
    a stack trace, because the caller is a scanner driver that must be
    able to report the reason.
    """
    cl = client or _Client(base_url, timeout=timeout)
    steps = []

    def step(name, ok, detail=""):
        steps.append({"step": name, "ok": bool(ok), "detail": detail})
        return ok

    # -- 1. the DATABASE, if it is not there yet ------------------------
    #
    # THE ORDER MATTERS, and the first version had it wrong.  MEASURED
    # 2026-12-11: on a FRESH DVWA the login POST answers `302` to
    # `setup.php` -- the login does NOT complete, it is deferred until
    # the database exists -- and the session is never established.  The
    # setup page is reachable WITHOUT a login (it is the one page that
    # must be reachable before there is a session), so the database is
    # created FIRST, and the login is done afterwards.
    #
    # This is exactly the kind of silent zero the gap describes: the
    # login "succeeded" (a 302, no error), and the session was dead.
    db_created = False
    if create_db:
        code, html, _hdr = cl.get("/setup.php")
        if code == 200 and "Create / Reset Database" in (html or ""):
            stok = extract_token(html)
            if stok:
                cl.post("/setup.php", {
                    "create_db": "Create / Reset Database",
                    "user_token": stok})
                db_created = True
                step("create database", True, "the setup form was posted")
            else:
                step("create database", False,
                     "the setup page carried no CSRF token")
        else:
            step("create database", True,
                 "no setup form was offered (status %s)" % code)
    else:
        step("create database", True, "skipped")

    # -- 2. the login page and its CSRF token -------------------------
    code, html, hdr = cl.get("/login.php")
    if not step("fetch login page", code == 200 and bool(html),
                "status %s, %d bytes%s"
                % (code, len(html or ""),
                   (" (%s)" % hdr.get("_error")) if hdr.get("_error") else "")):
        if code == 0:
            return _receipt(cl, base_url, False,
                            "the target could not be reached at all: %s"
                            % hdr.get("_error"), steps, db_created)
        return _receipt(cl, base_url, False,
                        "the login page did not load (status %s)" % code,
                        steps, db_created)
    token = extract_token(html)
    if not step("extract CSRF token", token is not None,
                "token %s" % (("present, %d hex chars" % len(token))
                              if token else "MISSING")):
        return _receipt(cl, base_url, False,
                        "the login page carried no CSRF token", steps,
                        db_created)

    # -- 3. log in -----------------------------------------------------
    code, _body, hdr = cl.post("/login.php", {
        "username": user, "password": password, "Login": "Login",
        "user_token": token})
    location = hdr.get("Location", "")
    step("post login", code in (302, 200),
         "status %s, Location %r" % (code, location))

    # -- 4. PROVE the session is live ---------------------------------
    # The proof is the body of the page the scanner would use: the
    # logged-in page, not the login page.  A 302 to index.php is not
    # proof -- the session may have been refused and the redirect is
    # the login page's own redirect.
    code, html, _hdr = cl.get("/index.php")
    if code == 200 and page_is_logged_in(html):
        step("verify logged-in page", True,
             "index.php returned the logged-in page")
        return _receipt(cl, base_url, True,
                        "the session is live: the logged-in page was "
                        "fetched and verified", steps, db_created)

    # The session is not live.  Say WHY, from the evidence.
    code2, html2, _hdr = cl.get("/login.php")
    if code2 == 200 and page_is_logged_in(html2):
        step("verify logged-in page", False,
             "index.php status %s; the login page was returned" % code)
        reason = ("the session is NOT live: the target returned the "
                  "login page instead of the logged-in page")
    elif code2 == 200:
        step("verify logged-in page", False,
             "index.php status %s and the login form is present" % code)
        reason = ("the session is NOT live: the login form was returned "
                  "for the logged-in page")
    else:
        step("verify logged-in page", False,
             "index.php status %s" % code)
        reason = ("the session is NOT live: the logged-in page returned "
                  "status %s" % code)
    return _receipt(cl, base_url, False, reason, steps, db_created)


def _receipt(cl, base_url, live, reason, steps, db_created):
    return {
        "live": bool(live),
        "reason": reason,
        "base_url": base_url.rstrip("/"),
        "cookie": cl.cookie_header(),
        "target_url": None,
        "db_created": bool(db_created),
        "steps": steps,
    }


def scan_url(receipt, path=DEFAULT_TARGET_PATH,
             params=DEFAULT_TARGET_PARAMS):
    """The URL a scanner may be pointed at -- or None.

    REFUSES to produce a URL for a dead session.  This is the whole
    point of the module: a scanner pointed at a login page is the
    failure this gap describes, so the module must not be able to
    cause it.  Returning None is the refusal; it is not an error the
    caller has to interpret.
    """
    if not receipt or not receipt.get("live"):
        return None
    q = urllib.parse.urlencode(list(params))
    return "%s%s?%s" % (receipt["base_url"], path, q)


def cookie_header(receipt):
    """The `Cookie:` header for a live receipt, or None."""
    if not receipt or not receipt.get("live"):
        return None
    c = receipt.get("cookie") or ""
    return c or None


# --------------------------------------------------------------- sqlmap


def sqlmap_argv(receipt, url, sqlmap_bin="sqlmap", level=1, risk=1,
                timeout=30, outdir=None):
    """The sqlmap command line for a LIVE session.

    The session is passed the way sqlmap takes it: a `Cookie:` header
    on the command line, so every request sqlmap makes carries it.
    """
    if url is None:
        raise BootstrapError("refusing to build a sqlmap command for a "
                             "dead session")
    cookie = cookie_header(receipt)
    if not cookie:
        raise BootstrapError("refusing to build a sqlmap command for a "
                             "dead session")
    argv = [sqlmap_bin, "-u", url, "--batch",
            "--level=%s" % level, "--risk=%s" % risk,
            "--timeout=%s" % timeout, "--retries=1",
            "--headers=Cookie: %s" % cookie,
            "--output-dir", outdir or "/tmp"]
    return argv


def run_sqlmap(receipt, url, sqlmap_bin="sqlmap", level=1, risk=1,
               timeout=30, outdir=None, run_timeout=600):
    """Run sqlmap against a live session.  Returns a receipt dict."""
    argv = sqlmap_argv(receipt, url, sqlmap_bin=sqlmap_bin, level=level,
                       risk=risk, timeout=timeout, outdir=outdir)
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=run_timeout, stdin=subprocess.DEVNULL)
        rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        rc, out = 124, "TIMEOUT after %ss" % run_timeout
    except FileNotFoundError as ex:
        rc, out = 127, "NOT FOUND: %s" % ex
    confirmed = ("injectable" in out or "is vulnerable" in out
                 or "resumed the following injection point" in out)
    techniques = [t for t in ("boolean-based blind", "error-based",
                               "time-based blind", "UNION query",
                               "stacked queries", "inline queries")
                  if t in out]
    return {"ran": True, "rc": rc, "argv": argv, "confirmed": confirmed,
            "techniques": techniques, "output": out}


# --------------------------------------------------------------- the CLI


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex DVWA scanner session "
                                             "bootstrap")
    ap.add_argument("--url", required=True,
                    help="the DVWA base URL, e.g. http://172.27.0.3")
    ap.add_argument("--user", default=DEFAULT_USER)
    ap.add_argument("--password", default=DEFAULT_PASSWORD)
    ap.add_argument("--no-create-db", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--print-cookie", action="store_true")
    args = ap.parse_args(argv)

    rec = bootstrap(args.url, user=args.user, password=args.password,
                    create_db=not args.no_create_db)
    if args.json:
        print(json.dumps(rec, indent=1))
    else:
        for s in rec["steps"]:
            print("%-24s %-5s %s" % (s["step"], "OK" if s["ok"] else "NO",
                                     s["detail"]))
        print("live: %s -- %s" % (rec["live"], rec["reason"]))
        if args.print_cookie and rec["live"]:
            print("cookie: %s" % rec["cookie"])
    return 0 if rec["live"] else 1


if __name__ == "__main__":
    sys.exit(main())
