#!/usr/bin/env python3
"""Token authentication for the Hex platform API -- the token's HOME.

Round 9 (2026-12-12) closed the last item of the section 15.6 threat
note: the API had no authentication, so any local process could create
cases and queue jobs.  The bind is loopback-only (round 8) and the
CORS policy is not a wildcard (round 8), so a WEB PAGE can no longer
drive the API and nothing off the host can reach it -- but a PROCESS on
this host still could.

This module is the whole of the token's life:

  * where the token FILE lives (one place, so the API and the workbench
    proxy cannot disagree about it);
  * how it is created when it is absent (random, 0600, never printed);
  * how it is read back.

WHAT THE TOKEN DOES AND DOES NOT BUY
------------------------------------
It stops: a web page (no CORS), anything off the host (no route), and
a process running as a DIFFERENT user (the file is 0600).

It does NOT stop: a process running as the SAME user, because that
process can read the 0600 file.  On this host the API, the worker and
the workbench proxy all run as the analyst, so "any local process" is
narrowed to "any local process as this user" -- which is the honest
description of what a file-permission token can achieve.  It is a real
reduction in exposure, not a proof of identity; a unix-credential
boundary would be the next step, and that is a different mechanism.

THE TOKEN IS NEVER PRINTED
--------------------------
Not in this module, not in the API's startup line, not in the proxy's
log, not in a test's failure message, not in the notes.  The API's
startup line names the token FILE and says whether the token was
created or read -- never the token itself.

The token travels in a HEADER (`Authorization: Bearer <token>`), never
in a query string: a query string ends up in proxy logs, browser
history and `Referer` headers.
"""
import os
import stat
import urllib.request

#: The token file's name, under `<platform root>/work/hex/`.
TOKEN_FILENAME = "api-token"

#: The token file's directory, relative to the platform root.
TOKEN_DIRNAME = os.path.join("work", "hex")

#: How many random bytes the token is made of.  32 bytes = 256 bits,
#: rendered as 64 hex characters -- far beyond guessing.
TOKEN_BYTES = 32

#: The file mode the token file must have.  0600: readable and
#: writable by its owner only.
TOKEN_FILE_MODE = 0o600


class TokenError(Exception):
    """The token file is missing, unreadable, or not what it must be."""


def default_token_path(platform_root=None):
    """Where the token file lives by default.

    `platform_root` is the directory that holds `tools/`, `hexapi/` and
    `work/`.  It defaults to this file's own parent's parent -- the
    module sits at the platform root, so that is the root.
    """
    if platform_root is None:
        platform_root = os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(platform_root, TOKEN_DIRNAME, TOKEN_FILENAME)


def generate_token():
    """A fresh random token.  Hex, so it is safe in a header and safe
    in a shell without quoting."""
    return os.urandom(TOKEN_BYTES).hex()


def token_mode(path):
    """The token file's permission bits."""
    return stat.S_IMODE(os.stat(path).st_mode)


def load_or_create_token(path):
    """Read the token from `path`, creating it if it is absent.

    Returns `(token, created)` where `created` is True when this call
    created the file.  The token is returned to the caller and is NEVER
    printed here.

    Refuses, rather than silently accepting, a token file that is a
    symlink or is not a regular file: a symlink is how a token file
    gets replaced by something the owner did not mean to trust.

    A file whose permissions are wider than 0600 is TIGHTENED, not
    refused: a secret that is readable by the group is a broken secret,
    and refusing to start would take the platform down for a condition
    that is fixable in place.  The caller is told that it was
    tightened, so the fact is not lost.
    """
    path = os.path.abspath(path)
    if os.path.islink(path):
        raise TokenError("the token file is a symlink, refusing to trust "
                         "it: %s" % path)
    if os.path.exists(path):
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise TokenError("the token file is not a regular file: %s"
                             % path)
        try:
            with open(path, "r", encoding="ascii", errors="replace") as fh:
                token = fh.read().strip()
        except OSError as ex:
            raise TokenError("cannot read the token file %s: %s"
                             % (path, ex))
        if not token:
            raise TokenError("the token file is EMPTY: %s -- an empty "
                             "token is not a token" % path)
        if stat.S_IMODE(st.st_mode) != TOKEN_FILE_MODE:
            try:
                os.chmod(path, TOKEN_FILE_MODE)
            except OSError as ex:
                raise TokenError("the token file %s has mode %o and cannot "
                                 "be tightened to 0600: %s"
                                 % (path, stat.S_IMODE(st.st_mode), ex))
        return token, False

    directory = os.path.dirname(path)
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as ex:
        raise TokenError("cannot create the token directory %s: %s"
                         % (directory, ex))
    token = generate_token()
    try:
        # O_EXCL so a concurrent creator cannot be clobbered, and 0600
        # in the mode argument so the file is NEVER briefly readable.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     TOKEN_FILE_MODE)
    except FileExistsError:
        # Another process created it between the check and the create.
        return load_or_create_token(path)
    except OSError as ex:
        raise TokenError("cannot create the token file %s: %s" % (path, ex))
    try:
        os.write(fd, (token + "\n").encode("ascii"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, TOKEN_FILE_MODE)
    except OSError:
        pass
    return token, True


def read_token(path):
    """Read an existing token.  Returns None when there is no file.

    Used by the workbench proxy, which must not CREATE a token: the
    proxy is a client of the API, and a client that generates the
    server's secret would be a client that can replace it.
    """
    if not path:
        return None
    try:
        with open(path, "r", encoding="ascii", errors="replace") as fh:
            token = fh.read().strip()
    except OSError:
        return None
    return token or None


# ---------------------------------------------------------------------------
# A urllib opener that adds the token to LOOPBACK requests only.
#
# The test harnesses probe their OWN API instance directly (not through
# the workbench proxy), so they need the credential on those calls.
# Installing an opener is one line per harness; editing twenty urlopen
# call sites is twenty chances to miss one.
#
# The credential is added ONLY for loopback hosts.  A token that went to
# an arbitrary remote host would be the token handed to that host, and
# the harnesses do make some non-loopback requests.
# ---------------------------------------------------------------------------

#: The hosts a token may be sent to.  Loopback only.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _is_loopback(host):
    if not host:
        return False
    h = host.strip("[]").split(":")[0]
    return h in LOOPBACK_HOSTS


class _TokenAdder(urllib.request.BaseHandler):
    """Adds `Authorization: Bearer <token>` to the allowed requests."""

    def __init__(self, token, hosts=None):
        self.token = token
        # `hosts` is the SET of "host:port" strings the token may be
        # sent to.  When it is None, every loopback host is allowed.
        # A harness names its OWN api's "127.0.0.1:<port>", so a token
        # for a test instance can never be sent to the LIVE API -- the
        # live API would answer 401 and a test that reads the live API
        # would see a refusal instead of its data.
        self.hosts = set(hosts) if hosts else None

    def _may_add(self, host):
        if not host:
            return False
        if self.hosts is not None:
            return host in self.hosts
        return _is_loopback(host)

    def http_request(self, req):
        host = req.host
        if self.token and self._may_add(host):
            # `add_header`, not `add_unredirected_header`: a redirect
            # must carry the credential with it.
            if not req.has_header("Authorization"):
                req.add_header("Authorization", "Bearer " + self.token)
        return req

    https_request = http_request


def install_token_opener(token, hosts=None):
    """Install a urllib opener that adds `token` to the allowed requests.

    `hosts` is the set of "host:port" strings the token may go to.  Pass
    it when the token belongs to ONE known server; leave it None for
    "every loopback host".

    Returns the token that was installed, or None when there was no
    token (in which case nothing is installed and the caller's requests
    go out unauthenticated -- which the API will refuse).
    """
    if not token:
        return None
    opener = urllib.request.build_opener(_TokenAdder(token, hosts))
    urllib.request.install_opener(opener)
    return token


def uninstall_token_opener():
    """Restore the default opener.  Returns the token that was removed.

    A harness installs an opener for its own lifetime and removes it
    afterwards, so the credential does not outlive the test that owns
    it.
    """
    opener = getattr(urllib.request, "_opener", None)
    token = None
    for handler in (getattr(opener, "handlers", []) or []):
        if isinstance(handler, _TokenAdder):
            token = handler.token
    urllib.request.install_opener(urllib.request.build_opener())
    return token
