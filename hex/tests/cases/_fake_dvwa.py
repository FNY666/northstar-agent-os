"""A test double for the DVWA target: the identity matrix's own target.

WHY A DOUBLE AT ALL.  The identity matrix makes REAL requests, and
the teeth (mutations) need to be planted and re-run many times.  A
real DVWA peer takes ~40 s to stand up under emulation, and each
mutation would cost that again -- on a host that four other agent
windows are loading.  So the teeth run against this double, and ONE
live item runs against the real peer to prove the double is faithful
where it matters.

WHAT THE DOUBLE REPRODUCES.  Measured against the real
`vulnerables/web-dvwa:latest` image on 2026-12-13:

  * a protected page answers an unauthenticated request with a 302 to
    `login.php` -- not a 403;
  * `/instructions.php` and `/about.php` are public;
  * the guestbook is a SHARED board: every session sees every entry,
    and `btnClear` truncates the WHOLE table, so a stranger's clear
    destroys the owner's entry;
  * the upload directory is served STATICALLY: `/hackable/uploads/<f>`
    answers for ANYBODY, including the anonymous identity, and the
    upload form takes the file name from the client, so a stranger
    uploading the same name overwrites the owner's file;
  * a missing upload answers 404 with a body (not an empty 200).

WHAT THE DOUBLE DOES NOT DO.  It is not a DVWA emulator: it has no
vulnerability pages, no security level, no CSRF enforcement beyond
carrying a token, and no PHP.  It is a target for the MATRIX, and the
matrix's teeth are about the matrix.

The double is the SAME for every mutation, so a tooth's failure is
the matrix's failure and not the double's.
"""
import http.server
import re
import threading
import urllib.parse

#: The accounts the real image seeds (dvwa/includes/DBMS/MySQL.php).
USERS = {
    "admin": "password",
    "gordonb": "abc123",
    "1337": "charley",
    "pablo": "letmein",
    "smithy": "password",
}

_TOKEN_RE = re.compile(r"name=['\"]?user_token['\"]?\s+value=['\"]([0-9a-fA-F]+)['\"]",
                       re.IGNORECASE)

#: The identities the double names, and the USERNAMES behind them.
#: These are the matrix's identities, restated here so the double can
#: map a session back to an identity name without being told.
_IDENTITIES = (
    {"name": "anon", "user": None},
    {"name": "owner_a", "user": "gordonb"},
    {"name": "stranger", "user": "1337"},
    {"name": "admin", "user": "admin"},
)
_FILENAME_RE = re.compile(r'filename="([^"]*)"')

_LOGIN_FORM = ('<form action="login.php" method="post">'
                '<input type="text" name="username">'
                '<input type="password" name="password">'
                '<input type="submit" value="Login" name="Login">'
                "<input name='user_token' value='%s' /></form>")


class _State(object):
    """The double's state, and its BEHAVIOUR.

    THE BEHAVIOUR TABLE is what makes the double usable as a
    calibration target.  It maps a (path, identity-name, ASPECT) to
    what the double does for that cell:

        "allow"       -- serve the page
        "deny"        -- redirect to the login page
        "notfound"    -- answer 404
        "visible"     -- serve the path AND its object content
        "hidden"      -- serve the path, but NOT its object content
        "readonly"    -- accept the write and do nothing
        "destructive" -- accept the write and perform it

    A cell with no entry falls back to the DEFAULT behaviour, which
    is the DVWA behaviour the double was written for.

    WHY THE ASPECT IS PART OF THE KEY.  MEASURED 2026-12-13: the
    first version keyed the table by (path, identity) only, and that
    cannot express a real difference.  The guestbook is a PAGE and a
    shared BOARD at the same URL: a target may serve the page to a
    stranger while hiding the board, and a table keyed by path alone
    has to choose one or the other.  The same goes for the upload
    directory, which is a PREFIX of the file's real path.  So the key
    is (path, identity, aspect), and a lookup that finds no exact
    match falls back to a PREFIX match -- which is how the upload
    directory's rule reaches the file inside it.

    WHY THE BEHAVIOUR IS BY IDENTITY AND NOT BY SESSION.  A double
    that decides from the session's username can express "stranger
    may not read owner_a's file"; one that decides from the session's
    IDENTITY NAME can express it too, and it can ALSO express the
    cases that need a shared decision ("the anonymous identity may
    read every uploaded file") without a second mechanism.
    """
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions = {}      # sid -> username
        self.guestbook = []     # (name, message)
        self.uploads = {}       # filename -> bytes
        self.next_sid = 0
        #: (path, identity name, aspect) -> behaviour.  Empty means
        #: "use the default DVWA behaviour".
        self.behaviour = {}

    def new_sid(self):
        with self.lock:
            self.next_sid += 1
            return "sid%08d" % self.next_sid


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):        # noqa
        pass

    # -- helpers ----------------------------------------------------------

    @property
    def state(self):
        return self.server.state

    def _sid(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "PHPSESSID":
                return value
        return None

    def _user(self):
        sid = self._sid()
        if not sid:
            return None
        with self.state.lock:
            return self.state.sessions.get(sid)

    def _identity(self):
        """The identity NAME this request is made as, or None.

        The identity names are the matrix's: `anon`, `owner_a`,
        `stranger`, `admin`.  They are derived from the session's
        username, so the double and the matrix agree on what
        "stranger" means without the matrix having to tell the
        double anything.
        """
        user = self._user()
        if user is None:
            return "anon"
        for identity in _IDENTITIES:
            if identity["user"] == user:
                return identity["name"]
        return "anon"

    def _behaviour(self, path, aspect="page"):
        """What this double does for (path, identity, aspect).

        The lookup is EXACT FIRST, then PREFIX.  The prefix fallback
        is how the upload directory's rule reaches the file inside
        it: the directory is a prefix of the file's path, and the
        file's own path has no rule of its own.
        """
        identity = self._identity()
        with self.state.lock:
            table = self.state.behaviour
            key = (path, identity, aspect)
            if key in table:
                return table[key]
            # The prefix fallback: the longest path in the table that
            # is a prefix of this one wins.
            best = None
            for (rule_path, rule_identity, rule_aspect), rule in \
                    table.items():
                if rule_identity != identity or rule_aspect != aspect:
                    continue
                if not path.startswith(rule_path):
                    continue
                if best is None or len(rule_path) > len(best[0]):
                    best = (rule_path, rule)
            if best is not None:
                return best[1]
        return None

    def _send(self, code, body, headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self._send(302, b"", {"Location": location})

    def _deny(self):
        """The protected pages' answer to an unauthenticated request."""
        self._redirect("../../login.php")

    def _logged_in_page(self, extra=""):
        user = self._user()
        return ("<html><body>Welcome"
                "<em>Username:</em> %s"
                "<a href='logout.php'>Logout</a>%s</body></html>"
                % (user or "", extra))

    # -- the routes -------------------------------------------------------

    def do_GET(self):                                     # noqa
        path = urllib.parse.urlparse(self.path).path
        if path == "/login.php":
            self._send(200, _LOGIN_FORM % "deadbeef")
            return
        # The uploads directory is a PREFIX of the file's path, so the
        # file's read is an OBJECT read while the directory's own page
        # is a PAGE read.  The lookup decides which by aspect.
        if path.startswith("/hackable/uploads/"):
            behaviour = self._behaviour(path, "object_read")
            if behaviour == "deny":
                self._deny()
                return
            if behaviour == "notfound":
                self._send(404, "<html><body>Not Found</body></html>")
                return
            name = path[len("/hackable/uploads/"):]
            with self.state.lock:
                data = self.state.uploads.get(name)
            if data is None:
                self._send(404, "<html><body>Not Found</body></html>")
                return
            if behaviour == "hidden":
                # The identity may REACH the object but not READ it:
                # the file is there, and its content is not the
                # owner's.
                self._send(200, b"HIDDEN")
                return
            self._send(200, data)
            return
        behaviour = self._behaviour(path, "page")
        if behaviour == "deny":
            # The matrix's classification of a refusal: a redirect to
            # the login page.
            self._redirect("../../login.php")
            return
        if behaviour == "notfound":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        if path in ("/instructions.php", "/about.php"):
            self._send(200, "<html><body>public page</body></html>")
            return
        if path == "/vulnerabilities/xss_s/":
            if not self._user():
                self._deny()
                return
            with self.state.lock:
                rows = "".join(
                    "<div id='guestbook_comments'>Name: %s<br />Message: %s"
                    "<br /></div>\n" % (n, m)
                    for n, m in self.state.guestbook)
            if self._behaviour(path, "object_read") == "hidden":
                rows = ""
            self._send(200, self._logged_in_page(rows))
            return
        if path in ("/index.php", "/security.php") or \
                path.startswith("/vulnerabilities/"):
            if not self._user():
                self._redirect("login.php")
                return
            self._send(200, self._logged_in_page())
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):                                    # noqa
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if path == "/login.php":
            self._do_login(raw)
            return
        if path == "/vulnerabilities/xss_s/":
            if not self._user():
                self._deny()
                return
            behaviour = self._behaviour(path, "write")
            if behaviour == "deny":
                self._deny()
                return
            if behaviour == "readonly":
                # The destructive action is ACCEPTED but does nothing:
                # the object's owner keeps it.  This is the
                # "the target refuses to let a stranger destroy the
                # owner's object" behaviour, expressed as the target
                # accepting the request and ignoring it.
                self._send(200, self._logged_in_page())
                return
            self._do_guestbook(raw)
            return
        if path == "/vulnerabilities/upload/":
            if not self._user():
                self._deny()
                return
            behaviour = self._behaviour(path, "write")
            if behaviour == "deny":
                self._deny()
                return
            if behaviour == "readonly":
                self._send(200, "<html><body><pre>/hackable/uploads/%s "
                                "succesfully uploaded!</pre></body></html>"
                           % "REFUSED")
                return
            self._do_upload(raw)
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def _do_login(self, raw):
        data = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        user = (data.get("username") or [""])[0]
        password = (data.get("password") or [""])[0]
        if USERS.get(user) == password:
            sid = self.state.new_sid()
            with self.state.lock:
                self.state.sessions[sid] = user
            self._send(200, _LOGIN_FORM % "deadbeef",
                       {"Set-Cookie": "PHPSESSID=%s; path=/" % sid})
            return
        self._send(200, _LOGIN_FORM % "deadbeef")

    def _do_guestbook(self, raw):
        data = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        with self.state.lock:
            if "btnClear" in data:
                self.state.guestbook = []
            if "btnSign" in data:
                self.state.guestbook.append(
                    ((data.get("txtName") or [""])[0],
                     (data.get("mtxMessage") or [""])[0]))
            rows = "".join(
                "<div id='guestbook_comments'>Name: %s<br />Message: %s"
                "<br /></div>\n" % (n, m) for n, m in self.state.guestbook)
        self._send(200, self._logged_in_page(rows))

    def _do_upload(self, raw):
        text = raw.decode("utf-8", "replace")
        m = _FILENAME_RE.search(text)
        name = m.group(1) if m else ""
        # The body after the headers is the content; the double does
        # not need it exactly -- the matrix only asks "is my marker
        # there", and the marker is what the matrix wrote.
        content = text.split("\r\n\r\n")[-1].encode("utf-8")
        if name:
            with self.state.lock:
                self.state.uploads[name] = content

        self._send(200, "<html><body><pre>/hackable/uploads/%s succesfully "
                        "uploaded!</pre></body></html>" % name)


class FakeDvwa(object):
    """The double, started on a loopback port of its own."""

    def __init__(self, behaviour=None):
        self.server = None
        self.state = _State()
        self.thread = None
        self._base_url = None
        #: A behaviour table, applied at start.  See `_State`.
        self.behaviour = dict(behaviour or {})

    def set_behaviour(self, table):
        """Change the double's behaviour while it is running."""
        with self.state.lock:
            self.state.behaviour = dict(table or {})

    def start(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      _Handler)
        self.server.state = self.state
        self.state.behaviour = dict(self.behaviour)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self._base_url = self.base_url
        return self._base_url

    @property
    def base_url(self):
        # The URL is remembered, so it survives `stop()`: a test that
        # stops the double and then asks for its URL gets the URL of
        # the server that is now gone -- which is exactly the "dead
        # target" case the matrix has to survive.
        if self._base_url is not None:
            return self._base_url
        host, port = self.server.server_address[:2]
        return "http://%s:%d" % (host, port)

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=10)
            self.thread = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False
