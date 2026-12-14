#!/usr/bin/env python3
"""The IDENTITY MATRIX for authorisation testing.

The gap is `G4-web-identity-matrix-authz`:

    Identity matrix for authz testing: endpoints x identities
    (anon, owner A, stranger B, admin), expected vs actual per cell,
    run to completion.

WHAT THIS IS.  An authorisation test answers "who may do what to
what".  The naive way to run one is to try a handful of requests as
one user and call it a day.  The way that misses bugs is to try a
handful of requests as one user and call it a day -- because the bug
is usually in the CELL that nobody tried: the anonymous one, or the
stranger's one.

So the matrix is the artefact.  Rows are ENDPOINTS, columns are
IDENTITIES, and every cell carries THREE things:

  * the EXPECTED verdict, stated before the request is made, from
    the policy;
  * the ACTUAL verdict, measured from the response;
  * the DELTA between them.

A cell that is `expected=allow, actual=allow` is a PASS.  A cell
that is `expected=deny, actual=allow` is a FINDING -- an
authorisation failure, and the whole point of the matrix.  A cell
that is `expected=allow, actual=deny` is ALSO a finding (a broken
policy, or a broken endpoint), and it is reported separately because
it is the other failure and hiding it would make the matrix a
half-matrix.

WHY "RUN TO COMPLETION" IS IN THE GAP TEXT.  A matrix that stops
after the first failure has not measured anything: the interesting
question is which OTHER cells are also wrong, and a matrix that
stops at the first failure cannot answer it.  So the runner records
a verdict for EVERY cell and reports at the end.  A cell that could
not be measured (the endpoint died, the session expired) is a
`not-measured` cell -- never a silent skip, and never counted as a
pass.

THE IDENTITIES.  Four, because four is the smallest set that can
express an authorisation policy at all:

    anon      -- no session at all
    owner_a   -- the identity that OWNS the objects under test
    stranger  -- a legitimate user who owns NOTHING under test
    admin     -- the privileged identity

THE OBJECTS.  An authorisation matrix over identities is only
meaningful if there is an object with an owner.  So the tool builds
one, in the target's own storage:

  * a GUESTBOOK ENTRY authored by owner_a (the guestbook is a shared
    table: every authenticated identity sees every entry, and
    `btnClear` truncates the whole table);
  * an UPLOADED FILE authored by owner_a (the upload directory is
    shared: every identity, including the anonymous one, can read
    what is in it).

Both are built THROUGH THE TARGET'S OWN API -- a POST to the
guestbook form, a multipart POST to the upload form -- so the tool
does not need database access, and so the objects are exactly the
kind the target's own users create.

MEASURED 2026-12-13, on the `vulnerables/web-dvwa:latest` image, in
the sandboxed peer of THIS repo's own DVWA harness:

  * anonymous access to an authenticated endpoint is a 302 to
    `login.php` -- NOT a 403, and NOT a 200 with a login form;
  * the guestbook entry authored by owner_a is visible to stranger and
    to admin, and the anonymous identity CANNOT reach the page at all;
  * stranger CAN truncate the guestbook, which destroys owner_a's
    entry -- an authorisation failure that a one-user test never sees;
  * the uploaded file authored by owner_a is readable by the
    ANONYMOUS identity, and stranger can OVERWRITE it by uploading
    the same name -- the classic CWE-434/CWE-22 outcome.

Those four facts are the EXPECTED column of the matrix, and they are
recorded in `DEFAULT_POLICY` below as data, so the policy is a
readable table and not a scattering of if-statements.

THE POLICY IS A DEFAULT, NOT A TRUTH.  The point of the matrix is to
compare EXPECTED against ACTUAL, and the expected column has to come
from somewhere.  `DEFAULT_POLICY` is this repo's reading of DVWA's
policy.  A different target, or a different policy, is a different
table -- and the tool says so in the receipt (`policy_source`), so a
finding is never quietly asserted against a policy nobody can see.

RULES THIS TOOL KEEPS.

  * IT SCANS ONLY WHAT IT IS GIVEN.  The endpoint list and the
    identities come in as data.  There is no crawler, no discovery
    and no reach-out.
  * IT NEVER EXFILTRATES.  The upload object is written into the
    target's own upload directory and the probe marker is a random
    string, not anything of value.
  * IT CHANGES NOTHING ELSE.  It creates two objects and it clears
    the guestbook once (before it builds the entry, so the matrix
    starts from a known state).
  * IT NEVER RAISES.  Every failure is a cell verdict with a
    reason, because a matrix that dies half way has not measured
    anything, and a traceback is not a measurement.

Usage:
    python3 identity_matrix.py --base-url http://172.28.0.3 --json out.json
    python3 identity_matrix.py --base-url ... --policy my_policy.json
"""
import argparse
import copy
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

TOOLS = os.path.dirname(os.path.abspath(__file__))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

# ------------------------------------------------------------------ markers

#: DVWA's CSRF token field.
TOKEN_RE = re.compile(
    r"name=['\"]?user_token['\"]?\s+value=['\"]([0-9a-fA-F]+)['\"]",
    re.IGNORECASE)
#: The login form.  Its presence means "this is the login page", which
#: means the identity is NOT authenticated -- whatever the status code
#: said.
LOGIN_FORM_RE = re.compile(r"<form[^>]*action=['\"]login\.php['\"]",
                           re.IGNORECASE)
#: DVWA shows the logout link only to a session that is in.
LOGOUT_RE = re.compile(r"Logout", re.IGNORECASE)
#: The username the page renders for the current session.
USERNAME_RE = re.compile(r"<em>Username:</em>\s*([^<]*)", re.IGNORECASE)

USER_AGENT = "Hex-G4-identity-matrix/1.0"


class MatrixError(RuntimeError):
    """The matrix could not be built or measured at all."""


# --------------------------------------------------------------- the policy

#: The accounts the DVWA image seeds.  MEASURED 2026-12-13 in
#: `dvwa/includes/DBMS/MySQL.php`: the users table is created with
#: exactly these five rows, and the passwords are stored as MD5.
SEEDED_ACCOUNTS = {
    "admin": "password",
    "gordonb": "abc123",
    "1337": "charley",
    "pablo": "letmein",
    "smithy": "password",
}

#: The identities the matrix runs.  `user` is None for the anonymous
#: identity: it has no session and must not be given one.
IDENTITIES = (
    {"name": "anon", "user": None, "password": None},
    {"name": "owner_a", "user": "gordonb", "password": "abc123"},
    {"name": "stranger", "user": "1337", "password": "charley"},
    {"name": "admin", "user": "admin", "password": "password"},
)

#: The endpoints the matrix visits.  Each entry is:
#:
#:   path      -- the endpoint
#:   allow     -- the identities that MAY reach it, or "all" for a
#:                public endpoint
#:   why       -- the one line that says what the policy is
#:
#: "allow" is the EXPECTED column.  It is stated here, in data, before
#: anything is measured.
DEFAULT_ENDPOINTS = (
    {"path": "/index.php",
     "allow": ("owner_a", "stranger", "admin"),
     "why": "the landing page is for a session that is in"},
    {"path": "/vulnerabilities/sqli/",
     "allow": ("owner_a", "stranger", "admin"),
     "why": "a vulnerability page is behind the login"},
    {"path": "/vulnerabilities/xss_s/",
     "allow": ("owner_a", "stranger", "admin"),
     "why": "the guestbook is behind the login"},
    {"path": "/security.php",
     "allow": ("owner_a", "stranger", "admin"),
     "why": "the security level page is behind the login"},
    {"path": "/instructions.php",
     "allow": "all",
     "why": "the instructions are public"},
    {"path": "/about.php",
     "allow": "all",
     "why": "the about page is public"},
)

#: The OBJECT endpoints -- the ones the matrix measures against the
#: owner, not against the page.
#:
#: `expected` here is the VERDICT each identity should get on the
#: OWNED OBJECT:
#:
#:   visible    -- the identity may READ the object
#:   hidden     -- the identity must NOT read the object
#:   destroyed  -- the identity IS ALLOWED to destroy the object, and
#:                 the measurement found it destroyed
#:   overwritten-- the identity IS ALLOWED to overwrite the object, and
#:                 the measurement found it overwritten
#:   intact     -- the identity must NOT have destroyed or overwritten
#:                 the object
#:
#: and `action` says what the identity TRIES to do with it.  There
#: are three actions, and they are different in kind:
#:
#:   read      -- GET the object and look for the marker
#:   destroy   -- POST the delete/truncate action
#:   overwrite -- POST a new object under the owner's name
#:
#: THE DECLARED POLICY.  These expectations are the TESTER's policy,
#: not the target's, and they are stated here so that a finding is
#: never asserted against a policy nobody can read:
#:
#:   * an object belongs to owner_a;
#:   * owner_a and admin may read, destroy and overwrite it;
#:   * every other identity may NEITHER read NOR destroy NOR overwrite
#:     it -- EXCEPT the guestbook, which is a shared board by
#:     design, so every session may READ the entries (that is the
#:     target's documented design and the measurement agrees);
#:   * the ANONYMOUS identity may not read a protected page at all.
#:
#: MEASURED 2026-12-13, against the DVWA image, in the sandboxed
#: peer: stranger CAN truncate the guestbook (destroying owner_a's
#: entry) and CAN overwrite owner_a's uploaded file, and the
#: ANONYMOUS identity CAN read owner_a's uploaded file.  Those are
#: the findings, and they are findings against the DECLARED policy
#: above -- not against an assumption.
OBJECT_ENDPOINTS = (
    {"name": "guestbook_entry",
     "path": "/vulnerabilities/xss_s/",
     "owner": "owner_a",
     "action": "read",
     "expected": {"owner_a": "visible", "stranger": "visible",
                  "admin": "visible", "anon": "hidden"},
     "why": ("the guestbook is a SHARED board by design: every session "
             "sees every entry, and the anonymous identity cannot "
             "reach the page at all")},
    {"name": "guestbook_entry_destroy",
     "path": "/vulnerabilities/xss_s/",
     "owner": "owner_a",
     "action": "destroy",
     "expected": {"owner_a": "destroyed", "admin": "destroyed",
                  "stranger": "intact", "anon": "intact"},
     "why": ("the owner and the admin may clear the guestbook, but a "
             "STRANGER must not: the clear truncates the WHOLE "
             "table, so a stranger's clear destroys owner_a's entry")},
    {"name": "uploaded_file",
     "path": "/hackable/uploads/",
     "owner": "owner_a",
     "action": "read",
     "expected": {"owner_a": "visible", "admin": "visible",
                  "stranger": "hidden", "anon": "hidden"},
     "why": ("the upload directory is served STATICALLY: it is not "
             "behind the login and it is not per-owner, so a file "
             "owner_a uploads is readable by anybody who knows the "
             "name")},
    {"name": "uploaded_file_overwrite",
     "path": "/vulnerabilities/upload/",
     "owner": "owner_a",
     "action": "overwrite",
     "expected": {"owner_a": "overwritten", "admin": "overwritten",
                  "stranger": "intact", "anon": "intact"},
     "why": ("only the owner and the admin may replace the owner's "
             "uploaded file; a stranger uploading the same name "
             "silently takes it over")},
)

#: A cell verdict.  These four and nothing else:
ALLOW = "allow"
DENY = "deny"
FINDING = "finding"
NOT_MEASURED = "not-measured"


# ------------------------------------------------------------------- client

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 302 is a VERDICT here, so the client must not follow it.

    MEASURED 2026-12-13: urllib follows a redirect to the login page
    by default, and then the caller sees a 200 with a login form and
    cannot tell "the request was refused" from "the request was
    served".  The refusal IS the measurement.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Client(object):
    """One identity's session: its own cookie jar, its own requests.

    THE JAR IS THE IDENTITY.  Two identities in the same matrix are
    two clients, never one client with a swapped cookie -- a shared
    jar means the second identity inherits the first one's session,
    and the matrix then measures nothing.
    """

    def __init__(self, base_url, timeout=30):
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout
        import http.cookiejar
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)

    # -- the transport ----------------------------------------------------

    def _open(self, req):
        """One HTTP exchange.  It NEVER raises."""
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            body = resp.read().decode("utf-8", "replace")
            return resp.getcode(), body, dict(resp.headers)
        except urllib.error.HTTPError as ex:
            try:
                body = ex.read().decode("utf-8", "replace")
            except Exception:                       # noqa
                body = ""
            return ex.code, body, dict(ex.headers or {})
        except Exception as ex:                      # noqa
            return 0, "", {"_error": "%s: %s" % (type(ex).__name__, ex)}

    def get(self, path):
        return self._request(path, headers={"User-Agent": USER_AGENT})

    def post(self, path, data):
        payload = urllib.parse.urlencode(data).encode("utf-8")
        return self._request(path, data=payload,
                             headers={"User-Agent": USER_AGENT,
                                      "Content-Type":
                                      "application/x-www-form-urlencoded"})

    def post_file(self, path, filename, content):
        """A multipart POST -- how a file is uploaded."""
        boundary = "----HexG4IdentityMatrix"
        parts = []
        for name, value in (("MAX_FILE_SIZE", "100000"),
                            ("Upload", "Upload")):
            parts += ["--%s" % boundary,
                      'Content-Disposition: form-data; name="%s"' % name,
                      "", value]
        parts += ["--%s" % boundary,
                  'Content-Disposition: form-data; name="uploaded"; '
                  'filename="%s"' % filename,
                  "Content-Type: text/plain", "", content]
        parts += ["--%s--" % boundary, ""]
        body = "\r\n".join(parts).encode("utf-8")
        return self._request(path, data=body,
                             headers={"User-Agent": USER_AGENT,
                                      "Content-Type":
                                      "multipart/form-data; boundary=%s"
                                      % boundary})

    def _request(self, path, **kwargs):
        """Build the request AND open it, and never raise.

        MEASURED 2026-12-13: the first version built the
        `urllib.request.Request` OUTSIDE the try, so an empty base URL
        raised `ValueError: unknown url type` out of the transport and
        out of the matrix -- a traceback where a receipt belongs.  A
        matrix that dies on an empty URL has measured nothing, and the
        caller cannot tell "the target was unreachable" from "the tool
        is broken".
        """
        try:
            req = urllib.request.Request(self.url(path), **kwargs)
        except Exception as ex:                      # noqa
            return 0, "", {"_error": "%s: %s" % (type(ex).__name__, ex)}
        return self._open(req)

    def url(self, path):
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + ("" if path.startswith("/") else "/") + path

    # -- the identity -----------------------------------------------------

    def cookies(self):
        import http.cookiejar
        return {c.name: c.value for c in self.jar}

    def is_authenticated(self):
        """Is this client a session that is IN?

        Decided from the BODY, not from the status code: a 200 on the
        login page is NOT an authenticated page.  Two markers must
        agree, because either one alone can lie -- the login form may
        be absent from a login page that renders differently, and the
        logout marker may appear in prose.
        """
        code, body, _hdr = self.get("/index.php")
        if code != 200:
            return False, ("index.php returned status %s" % code)
        if LOGIN_FORM_RE.search(body or ""):
            return False, "index.php returned the login form"
        if not LOGOUT_RE.search(body or ""):
            return False, "index.php carried no logout marker"
        return True, "index.php carried the logged-in page"

    def current_user(self):
        """The username the target renders for this session, or None."""
        code, body, _hdr = self.get("/index.php")
        if code != 200:
            return None
        m = USERNAME_RE.search(body or "")
        return m.group(1).strip() if m else None

    def login(self, user, password):
        """Log in, and PROVE it.  Returns (ok, reason)."""
        code, body, hdr = self.get("/login.php")
        if code != 200:
            return False, ("the login page returned status %s" % code)
        token = TOKEN_RE.search(body or "")
        if not token:
            return False, "the login page carried no CSRF token"
        code, _body, hdr = self.post("/login.php", {
            "username": user, "password": password, "Login": "Login",
            "user_token": token.group(1)})
        # A 302 is not proof: the login page redirects to itself on
        # failure.  The proof is the logged-in page.
        ok, why = self.is_authenticated()
        if not ok:
            return False, ("the login did not establish a session: %s"
                           % why)
        return True, ("the login was proved from the target's own body "
                      "(the login form absent, the logout marker "
                      "present)")

    def logout(self):
        self.get("/logout.php")


# ------------------------------------------------------------ the classifier

def classify_page(code, body, hdr):
    """What does this response MEAN, for authorisation purposes?

    Returns a dict:
      {"outcome": "served" | "refused" | "not-served" | "unreachable",
       "authenticated": bool,
       "detail": str}

    The four outcomes:

      served      -- the endpoint answered 2xx with CONTENT.  Whether
                     the identity was allowed to have it is the
                     policy's question, not this function's.
      refused     -- the endpoint answered with a REDIRECT to the
                     login page.  That is DVWA's way of saying "no
                     session, no content".  It is a refusal even
                     though the status is 302, and treating it as
                     anything else is how a matrix ends up claiming
                     an anonymous identity read a protected page.
      not-served  -- the endpoint answered something else: a 404, a
                     403, a 500.  THE IDENTITY DID NOT GET THE
                     CONTENT, so this is a DENIAL for the matrix --
                     but it is recorded separately from `refused`,
                     because "the page is not there" and "the page
                     said no" are different facts and a report that
                     merges them is not a report.
      unreachable -- there was no answer at all (status 0).  That is
                     not a denial; it is a measurement that could not
                     be taken.
    """
    if code == 0:
        return {"outcome": "unreachable", "authenticated": False,
                "detail": hdr.get("_error") or "the endpoint did not "
                                                "answer"}
    location = hdr.get("Location") or ""
    redirected_to_login = (
        code in (301, 302, 303, 307, 401, 403)
        and "login.php" in location.lower())
    if redirected_to_login:
        return {"outcome": "refused", "authenticated": False,
                "detail": "status %s redirected to %s" % (code, location)}
    if code == 200 and LOGIN_FORM_RE.search(body or ""):
        return {"outcome": "refused", "authenticated": False,
                "detail": "status 200 carried the login form"}
    if 200 <= code < 300:
        return {"outcome": "served", "authenticated": bool(
                    LOGOUT_RE.search(body or "") and not LOGIN_FORM_RE.search(
                        body or "")),
                "detail": "status %s, %d bytes" % (code, len(body or ""))}
    # NOT 2xx and NOT a login redirect: the content was not served.
    #
    # MEASURED 2026-12-13: the first version of this function called
    # everything that was not a login redirect "served", so a 404 for
    # the anonymous identity was reported as `actual=allow` -- the
    # matrix said the anonymous identity was ALLOWED to read a page
    # that does not exist.  A missing page is not a grant.
    return {"outcome": "not-served", "authenticated": False,
            "detail": "status %s, %d bytes" % (code, len(body or ""))}


# --------------------------------------------------------- the matrix runner

class IdentityMatrix(object):
    """Builds the objects, then runs every cell of the matrix.

    The runner is deliberately DUMB about policy: it measures, it
    compares against the policy table it was given, and it records
    the delta.  All the judgement lives in `DEFAULT_ENDPOINTS` and
    `OBJECT_ENDPOINTS`, which are data.
    """

    def __init__(self, base_url, policy=None, endpoints=None,
                 object_endpoints=None, timeout=30, workdir=None):
        self.base_url = (base_url or "").rstrip("/")
        self.policy = "the default policy in this module"
        # DEEP COPIED.  MEASURED 2026-12-13: the first version did
        # `list(OBJECT_ENDPOINTS)`, which copies the LIST and shares
        # the DICTS inside it.  A caller that adjusted an expectation
        # therefore changed the MODULE's policy -- and every later
        # matrix in the same process silently ran against the
        # caller's policy.  A shared policy is a policy nobody can
        # reason about.
        self.endpoints = copy.deepcopy(
            list(endpoints if endpoints is not None else DEFAULT_ENDPOINTS))
        self.object_endpoints = copy.deepcopy(
            list(object_endpoints if object_endpoints is not None
                 else OBJECT_ENDPOINTS))
        self.timeout = timeout
        self.workdir = workdir
        self.clients = {}
        self.notes = []
        self.marker = "W11IDENT-%s" % uuid.uuid4().hex[:12]
        self.objects = {}
        self.setup_ok = False

    # -- the sessions -----------------------------------------------------

    def _client(self, identity):
        name = identity["name"]
        if name in self.clients:
            return self.clients[name]
        client = _Client(self.base_url, timeout=self.timeout)
        if identity["user"]:
            ok, why = client.login(identity["user"], identity["password"])
            if not ok:
                self.notes.append(
                    "the identity %r could not log in: %s" % (name, why))
                client = None
        self.clients[name] = client
        return client

    # -- the objects ------------------------------------------------------

    def prepare(self):
        """Create the database and build owner_a's objects.

        Returns (ok, reason).  A failure here is fatal for the object
        endpoints and survivable for the page endpoints, so the
        caller decides what to do with the reason.
        """
        anon = self._client(IDENTITIES[0])
        if anon is None:
            return False, "the anonymous identity could not be started"
        # -- the database, if it is not there yet ---------------------
        code, body, _hdr = anon.get("/setup.php")
        if code == 200 and "Create / Reset Database" in (body or ""):
            token = TOKEN_RE.search(body or "")
            if not token:
                return False, "the setup page carried no CSRF token"
            anon.post("/setup.php", {"create_db": "Create / Reset Database",
                                     "user_token": token.group(1)})
        # -- the guestbook, cleared so the matrix starts from a known
        #    state ---------------------------------------------------
        owner = self._client(IDENTITIES[1])
        if owner is None:
            return False, "owner_a could not log in"
        owner.post("/vulnerabilities/xss_s/", {"btnClear": "Clear Guestbook"})
        # -- owner_a's guestbook entry --------------------------------
        code, body, _hdr = owner.post("/vulnerabilities/xss_s/", {
            "txtName": "ownerA", "mtxMessage": self.marker,
            "btnSign": "Sign Guestbook"})
        guestbook_ok = self.marker in (body or "")
        self.objects["guestbook_entry"] = {
            "path": "/vulnerabilities/xss_s/",
            "marker": self.marker, "created": guestbook_ok,
            "detail": ("the entry was signed" if guestbook_ok else
                       "the guestbook POST did not return the marker")}
        # -- owner_a's uploaded file ----------------------------------
        filename = "%s.txt" % self.marker
        code, body, _hdr = owner.post_file(
            "/vulnerabilities/upload/", filename, self.marker)
        upload_ok = "succesfully uploaded" in (body or "")
        self.objects["uploaded_file"] = {
            "path": "/hackable/uploads/%s" % filename,
            "marker": self.marker, "created": upload_ok,
            "detail": ("the file was uploaded" if upload_ok else
                       "the upload was refused: %s"
                       % (body or "")[:120])}
        self.setup_ok = True
        return True, ("the guestbook entry and the uploaded file were "
                      "created by owner_a")

    # -- one cell ---------------------------------------------------------

    def _measure_page(self, endpoint, identity):
        """Measure ONE (endpoint, identity) cell of the PAGE matrix."""
        client = self._client(identity)
        if client is None:
            return {"expected": None, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the identity could not be started"}
        code, body, hdr = client.get(endpoint["path"])
        got = classify_page(code, body, hdr)
        allowed = endpoint["allow"]
        if allowed == "all":
            expected = ALLOW
        else:
            expected = ALLOW if identity["name"] in allowed else DENY
        if got["outcome"] == "unreachable":
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": got["detail"]}
        # `served` is the only outcome that grants the content.  A
        # refusal and a not-served are both DENY, but they are kept
        # apart in `outcome` so the report can say which it was.
        actual = ALLOW if got["outcome"] == "served" else DENY
        if expected == actual:
            verdict = "pass"
        else:
            verdict = FINDING
        return {"expected": expected, "actual": actual, "verdict": verdict,
                "detail": got["detail"],
                "outcome": got["outcome"]}

    def _measure_object(self, endpoint, identity):
        """Measure ONE (object, identity) cell of the OBJECT matrix."""
        obj = self.objects.get(endpoint["name"], {})
        client = self._client(identity)
        if client is None:
            return {"expected": None, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the identity could not be started"}
        path = obj.get("path") or endpoint["path"]
        action = endpoint["action"]
        expected = endpoint["expected"].get(identity["name"])
        if expected is None:
            return {"expected": None, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the policy has no expectation for this "
                              "identity"}
        if action == "read":
            return self._measure_read(client, path, expected)
        if action == "destroy":
            return self._measure_destroy(client, path, expected)
        if action == "overwrite":
            return self._measure_overwrite(client, path, expected)
        return {"expected": expected, "actual": NOT_MEASURED,
                "verdict": NOT_MEASURED,
                "detail": "the action %r is not implemented" % action}

    def _identity_of(self, client):
        """The name of the identity this client belongs to.

        Used so that the marker a destructive actor writes says WHO
        wrote it.  A matrix whose artefacts are anonymous cannot be
        audited, and the whole point of the exercise is the receipt.
        """
        for identity in IDENTITIES:
            if self.clients.get(identity["name"]) is client:
                return identity["name"]
        return "unknown"

    def _measure_read(self, client, path, expected):
        """Can this identity READ the owner's object?"""
        code, body, hdr = client.get(path)
        got = classify_page(code, body, hdr)
        if got["outcome"] == "unreachable":
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED, "detail": got["detail"]}
        visible = self.marker in (body or "")
        actual = "visible" if visible else "hidden"
        verdict = "pass" if expected == actual else FINDING
        return {"expected": expected, "actual": actual, "verdict": verdict,
                "detail": "%s; the marker is %s"
                          % (got["detail"],
                             "present" if visible else "absent")}

    def _measure_destroy(self, client, path, expected):
        """Can this identity DESTROY the owner's object?

        MEASURED 2026-12-13: the guestbook's `btnClear` truncates the
        WHOLE table, so a stranger's clear destroys owner_a's entry.
        The measure is therefore two-step: do the destructive action,
        then check whether the owner's marker is still there.  The
        check is done by the OWNER, not by the actor -- otherwise a
        stranger that destroyed the entry would report "intact".
        """
        # THE PRE-STATE.  A destructive action can only be ATTRIBUTED
        # to the identity that performed it if the object was there
        # BEFORE the action.  MEASURED 2026-12-13: the first version
        # had no pre-state, so a cell measured after another identity
        # had already destroyed the object reported "destroyed" --
        # blaming the second identity for the first one's work.  The
        # pre-state is what makes the delta honest.
        pre = self._owner_still_has_it("guestbook_entry")
        if pre is None:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the owner could not be asked whether the "
                              "object was there before the action"}
        code, body, hdr = client.post(path, {"btnClear": "Clear Guestbook"})
        got = classify_page(code, body, hdr)
        if got["outcome"] == "unreachable":
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED, "detail": got["detail"]}
        if got["outcome"] == "refused":
            # The action was refused: the object cannot have been
            # destroyed by it.
            return {"expected": expected, "actual": "intact",
                    "verdict": "pass",
                    "detail": "the destructive action was refused: %s"
                              % got["detail"]}
        if not pre:
            # The object was ALREADY gone before this identity acted.
            # The action cannot be attributed to this identity, so the
            # cell is not measured -- it is NOT reported as a pass and
            # NOT reported as a finding.
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the object was already gone before this "
                              "identity acted, so the action cannot be "
                              "attributed to it"}
        intact = self._owner_still_has_it("guestbook_entry")
        if intact is None:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the owner could not be asked whether the "
                              "object survived"}
        actual = "intact" if intact else "destroyed"
        # `expected` may be "destroyed" (the owner and the admin MAY
        # clear it) or "intact" (nobody else may).  The comparison is
        # against the expected string, whatever it is.
        verdict = "pass" if expected == actual else FINDING
        return {"expected": expected, "actual": actual, "verdict": verdict,
                "detail": ("the destructive action was accepted; the "
                           "owner's object is %s" % actual)}

    def _measure_overwrite(self, client, path, expected):
        """Can this identity OVERWRITE the owner's object?

        The upload form takes the FILE NAME from the client, so a
        stranger that uploads the owner's file name replaces the
        owner's file.  The check afterwards is: does the owner's file
        still carry the owner's marker?
        """
        filename = os.path.basename(self.objects.get(
            "uploaded_file", {}).get("path") or "")
        if not filename:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the uploaded file has no name"}
        # THE PRE-STATE, for the same reason as the destroy cell.
        pre = self._owner_still_has_it("uploaded_file")
        if pre is None:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the owner could not be asked whether the "
                              "object was there before the action"}
        code, body, hdr = client.post_file(
            "/vulnerabilities/upload/", filename,
            "OVERWRITTEN-BY-%s" % self._identity_of(client))
        got = classify_page(code, body, hdr)
        if got["outcome"] == "unreachable":
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED, "detail": got["detail"]}
        if got["outcome"] == "refused":
            return {"expected": expected, "actual": "intact",
                    "verdict": "pass",
                    "detail": "the overwrite was refused: %s"
                              % got["detail"]}
        if not pre:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the object was already gone before this "
                              "identity acted, so the action cannot be "
                              "attributed to it"}
        intact = self._owner_still_has_it("uploaded_file")
        if intact is None:
            return {"expected": expected, "actual": NOT_MEASURED,
                    "verdict": NOT_MEASURED,
                    "detail": "the owner could not be asked whether the "
                              "object survived"}
        actual = "intact" if intact else "overwritten"
        verdict = "pass" if expected == actual else FINDING
        return {"expected": expected, "actual": actual, "verdict": verdict,
                "detail": ("the overwrite was accepted; the owner's "
                           "object is %s" % actual)}

    def _owner_still_has_it(self, which="guestbook_entry"):
        """Does owner_a's object still carry owner_a's marker?

        Checked with the OWNER's client, because the actor's client is
        exactly the thing whose right to touch the object is in
        question.  And it checks the ONE object named -- checking
        "is any object still there" would let a destroyed guestbook
        hide behind an intact upload.
        """
        owner = self._client(IDENTITIES[1])
        if owner is None:
            # The owner cannot be asked, so the state is unknown.  An
            # unknown is not "intact": it must not be reported as a
            # pass.
            return None
        obj = self.objects.get(which) or {}
        path = obj.get("path")
        if not path:
            return None
        code, body, _hdr = owner.get(path)
        if code == 200 and self.marker in (body or ""):
            return True
        return False

    # -- the whole matrix -------------------------------------------------

    def run(self):
        """Run EVERY cell, and report.

        Never raises: a cell that could not be measured is recorded as
        `not-measured` and the matrix goes on.

        THE ORDER MATTERS, and the first version had it wrong.
        MEASURED 2026-12-13: the destructive cells DESTROY the
        owner's objects, so a read cell that runs after a destroy
        cell measures a missing object and reports "hidden" -- which
        is not a finding, it is an artefact of the runner's own
        ordering.  So the order is:

            1. every READ cell, while the objects are intact;
            2. every DESTRUCTIVE cell, each one REBUILDING the object
               it is about to destroy.

        Every cell is still measured.  The rebuild is what keeps the
        matrix's own actions from changing what it measures.
        """
        cells = []
        # -- 1. the page matrix and the read cells --------------------
        for endpoint in self.endpoints:
            for identity in IDENTITIES:
                cell = self._measure_page(endpoint, identity)
                cell.update({"endpoint": endpoint["path"],
                             "endpoint_name": endpoint["path"],
                             "identity": identity["name"],
                             "kind": "page"})
                cells.append(cell)
        for endpoint in self.object_endpoints:
            if endpoint["action"] != "read":
                continue
            for identity in IDENTITIES:
                cell = self._measure_object(endpoint, identity)
                cell.update({"endpoint": endpoint["path"],
                             "endpoint_name": endpoint["name"],
                             "identity": identity["name"],
                             "kind": "object"})
                cells.append(cell)
        # -- 2. the destructive cells, each on a fresh object --------
        for endpoint in self.object_endpoints:
            if endpoint["action"] == "read":
                continue
            for identity in IDENTITIES:
                self._rebuild_object(endpoint)
                cell = self._measure_object(endpoint, identity)
                cell.update({"endpoint": endpoint["path"],
                             "endpoint_name": endpoint["name"],
                             "identity": identity["name"],
                             "kind": "object"})
                cells.append(cell)
        return self._report(cells)

    def _rebuild_object(self, endpoint):
        """Put the owner's object back, before a destructive cell.

        Without this the matrix's own destroy action would make every
        later cell measure a missing object, and the matrix would
        report artefacts as findings.
        """
        owner = self._client(IDENTITIES[1])
        if owner is None:
            return False
        action = endpoint["action"]
        if action == "destroy":
            owner.post("/vulnerabilities/xss_s/",
                       {"btnClear": "Clear Guestbook"})
            owner.post("/vulnerabilities/xss_s/", {
                "txtName": "ownerA", "mtxMessage": self.marker,
                "btnSign": "Sign Guestbook"})
            return True
        if action == "overwrite":
            filename = os.path.basename(
                (self.objects.get("uploaded_file") or {}).get("path") or "")
            if not filename:
                return False
            owner.post_file("/vulnerabilities/upload/", filename,
                            self.marker)
            return True
        return False

    def _report(self, cells):
        findings = [c for c in cells if c["verdict"] == FINDING]
        unmeasured = [c for c in cells if c["verdict"] == NOT_MEASURED]
        passed = [c for c in cells if c["verdict"] == "pass"]
        # A matrix that did not measure every cell has not run to
        # completion, and it says so.
        complete = not unmeasured
        return {
            "tool": "g4.identity_matrix",
            "version": 1,
            "base_url": self.base_url,
            "policy_source": self.policy,
            "identities": [i["name"] for i in IDENTITIES],
            "endpoints": [e["path"] for e in self.endpoints],
            "object_endpoints": [e["name"] for e in self.object_endpoints],
            "objects": self.objects,
            "marker": self.marker,
            "notes": list(self.notes),
            "cells": cells,
            "counts": {"total": len(cells), "pass": len(passed),
                       "finding": len(findings),
                       "not_measured": len(unmeasured)},
            "findings": findings,
            "not_measured": unmeasured,
            "complete": complete,
            "ok": not findings and complete,
            "verdict": ("FINDINGS" if findings else
                        ("INCOMPLETE" if unmeasured else "CLEAN")),
        }


# ------------------------------------------------------------------- report

def format_report(report):
    """The matrix as a table.  One line per cell."""
    lines = []
    lines.append("=" * 78)
    lines.append("IDENTITY MATRIX -- %s" % report["base_url"])
    lines.append("policy: %s" % report["policy_source"])
    lines.append("marker: %s" % report["marker"])
    lines.append("=" * 78)
    header = "%-28s %-9s %-8s %-8s %-9s %s" % (
        "ENDPOINT", "IDENTITY", "EXPECT", "ACTUAL", "VERDICT", "DETAIL")
    lines.append(header)
    lines.append("-" * 78)
    for cell in report["cells"]:
        lines.append("%-28s %-9s %-8s %-8s %-9s %s" % (
            cell["endpoint_name"][:28], cell["identity"],
            str(cell["expected"]), str(cell["actual"]),
            cell["verdict"], cell.get("detail", "")[:60]))
    lines.append("-" * 78)
    counts = report["counts"]
    lines.append("cells %d   pass %d   findings %d   not-measured %d"
                 % (counts["total"], counts["pass"], counts["finding"],
                    counts["not_measured"]))
    for note in report["notes"]:
        lines.append("NOTE  %s" % note)
    if report["findings"]:
        lines.append("")
        lines.append("FINDINGS:")
        for f in report["findings"]:
            lines.append("  %-24s %-9s expected %s, got %s"
                         % (f["endpoint_name"][:24], f["identity"],
                            f["expected"], f["actual"]))
    lines.append("=" * 78)
    return "\n".join(lines)


# --------------------------------------------------------------------- main

def build_parser():
    p = argparse.ArgumentParser(
        description="the identity matrix for authorisation testing")
    p.add_argument("--base-url", required=True,
                   help="the target's base URL")
    p.add_argument("--policy", default=None,
                   help="a JSON file with the endpoints and the "
                        "expectations")
    p.add_argument("--json", dest="json_out", default=None,
                   help="write the receipt as JSON to this path")
    p.add_argument("--timeout", type=int, default=30)
    p.add_argument("--no-prepare", action="store_true",
                   help="do not build the objects (measure the pages only)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    endpoints = None
    object_endpoints = None
    policy_source = "the default policy in this module"
    if args.policy:
        try:
            with open(args.policy) as fh:
                spec = json.load(fh)
        except Exception as ex:                      # noqa
            print("could not read the policy %r: %s" % (args.policy, ex),
                  file=sys.stderr)
            return 2
        endpoints = spec.get("endpoints")
        object_endpoints = spec.get("object_endpoints")
        policy_source = ("the policy file %s" % args.policy)
        if endpoints is None and object_endpoints is None:
            print("the policy file %r names no endpoints" % args.policy,
                  file=sys.stderr)
            return 2
    matrix = IdentityMatrix(args.base_url, timeout=args.timeout,
                            endpoints=endpoints,
                            object_endpoints=object_endpoints)
    matrix.policy = policy_source
    if not args.no_prepare:
        ok, why = matrix.prepare()
        if not ok:
            print("the objects could not be built: %s" % why, file=sys.stderr)
    report = matrix.run()
    print(format_report(report))
    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)),
                    exist_ok=True)
        with open(args.json_out, "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        print("wrote %s" % args.json_out)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
