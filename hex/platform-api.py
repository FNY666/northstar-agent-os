#!/usr/bin/env python3
"""Platform live-state API for the reverse platform space.

Runs on 140, port 8899.  Token-authenticated (round 9, 2026-12-12):
every route except `/api/health` needs the `Authorization: Bearer
<token>` header.

This server is the AUTHORITY for the Hex workbench's durable state:
cases, walkthrough answers, jobs and the activity feed live in SQLite
(see hexapi/store.py).  The browser is a client of this API and a cache
of its state, not the other way round.

DEFAULT BIND AND DEFAULT CORS (round 8, 2026-12-12)
----------------------------------------------------
Two defaults changed, both of which used to be the permissive option:

  * `--host` now defaults to `127.0.0.1`.  Before, the bind address
    was the LITERAL `0.0.0.0` in `ThreadingHTTPServer(("0.0.0.0",
    port), handler)`, so the API answered on every interface --
    including the LAN address and the tailscale address.  The API can
    create cases and queue jobs, so any host that could route to this
    machine could drive it.  `--host` is the explicit override;
    `--host 0.0.0.0` restores the old behaviour.

  * The default CORS policy is no longer `*`.  It is now the
    workbench's own origins (`http://127.0.0.1:<port>` and
    `http://localhost:<port>`), so a page on the internet cannot make
    this API act on the analyst's behalf.  `--cors-origin` is the
    explicit override and still accepts `*` if a deployment really
    wants it.

The workbench is same-origin with the API: it reverse-proxies `/api/*`
from `127.0.0.1`, so the browser never makes a cross-origin request
to the API at all, and the workbench origins in the default policy are
a convenience for a developer who points a browser straight at the
API.

TOKEN AUTHENTICATION (round 9, 2026-12-12)
-------------------------------------------
The bind and CORS changes closed the OFF-HOST and WEB-PAGE exposure.
They did not close the LOCAL exposure: a process running on this host
could still create cases and queue jobs.  So the API now requires a
token.

  * The token is read from a file with mode 0600, by default
    `<platform root>/work/hex/api-token`.  The file is CREATED on
    first start if it is absent, with 0600 from the moment it exists.
    The token is NEVER printed -- not in the startup line, not in a log,
    not in an error message, not in the notes.
  * The token travels in an `Authorization: Bearer <token>` header (or
    `X-Hex-Token`).  It is refused in a QUERY STRING: a query string
    lands in proxy logs, browser history and `Referer` headers.
  * A missing or wrong token is a 401 with `WWW-Authenticate: Bearer`.
    The comparison is `hmac.compare_digest`, so the answer does not
    say WHICH part was wrong and a wrong token costs the same time as
    a right one.
  * `/api/health` stays public, and the reason is stated in the code:
    it is a readiness report (storage writable, worker alive, queue
    depth, tool and walkthrough counts) that names no case, no job, no
    sample and no path.  Everything else -- including `/api/state` and
    `/api/notes/<name>` -- needs the token.
  * The workbench proxy injects the token SERVER-SIDE, so the browser
    never sees it and never sends it.

WHAT IT DOES NOT BUY
--------------------
A 0600 file is readable by every process running as the SAME user.  On
this host the API, the worker and the workbench all run as the
analyst, so the exposure that remains is "a process running as this
user".  That is a real reduction in exposure, not identity
verification; a unix-credential boundary would be the next step, and
that is a different mechanism.

ROLLBACK
--------
Authentication, in one line:

    python3 platform-api.py --port 8899 --no-auth

The bind and CORS rollback is one line too:

    python3 platform-api.py --port 8899 --host 0.0.0.0 --cors-origin '*'

Routes
------
Legacy (unchanged in shape, kept for the existing workbench client):
    GET  /api/state          live JSON snapshot of the platform tree
    GET  /api/notes/<name>   a platform document's text, by basename
    GET  /api/health         now reports readiness details
    POST /api/task           writes a task file; returns a QUEUE RECEIPT

Durable case/job API (new):
    GET  /api/tools                  the registered tool catalog
    GET  /api/walkthrough/catalog    the walkthrough item catalog
    GET  /api/cases                  list cases
    POST /api/cases                  create a case
    GET  /api/cases/<id>             fetch one case
    PATCH /api/cases/<id>            update case fields
    GET  /api/cases/<id>/walkthrough fetch walkthrough answers
    PUT  /api/cases/<id>/walkthrough set one walkthrough answer
    GET  /api/jobs                   list jobs
    POST /api/jobs                   submit a job (idempotent on request_id)
    GET  /api/jobs/<id>              fetch one job
    GET  /api/jobs/by-request/<rid>  find a job by its idempotency key
    POST /api/jobs/<id>/cancel       cancel a queued or running job
    GET  /api/activity               the append-only activity feed

The distinction the old API blurred, and this one keeps: POST /api/task
returns a FILENAME, which proves a file was written and nothing more.  A
job is "dispatched" only once POST /api/jobs returns a durable job id and
the `queued` state; it is "running" only once a worker has claimed it;
it is "complete" only at a terminal state with result references.
"""
import argparse
import hmac
import json
import os
import sys
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hexapi import api, heartbeat                      # noqa: E402
from hexapi import scopes as scope_table                # noqa: E402
from hexapi.store import Store, StoreError             # noqa: E402

import api_auth                                       # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = 8899
DEFAULT_DB = os.path.join(BASE, "work", "hex", "hex.db")
DEFAULT_ARTIFACTS = os.path.join(BASE, "work", "hex", "artifacts")

# The default bind address.  Before round 8 this was the LITERAL
# "0.0.0.0" in the ThreadingHTTPServer call, so the API answered on
# every interface: MEASURED 2026-12-12, `http://10.0.0.227:8899/api/health`
# and `http://100.70.209.120:8899/api/health` (the tailscale address)
# both returned 200.  The API has no authentication, so that made a
# driver on this LAN able to create cases and queue jobs.
DEFAULT_HOST = "127.0.0.1"

# The workbench's own origins.  These are the origins a developer
# would use when pointing a browser straight at the API; the workbench
# itself is same-origin through its proxy, so it never needs CORS at
# all.  This list is a LOWER bound on safety, not a substitute for
# authentication -- see the module docstring.
#
# The list is built by `default_cors_origins()` below, which also
# covers the API's own port.


def default_cors_origins(port=None):
    """The default CORS allow-list.

    The workbench's ports are included whether or not the API is on
    the default port, because the workbench's port is a property of
    the WORKBENCH, not of the API.
    """
    ports = {8900, 8902}
    if port:
        ports.add(port)
    out = []
    for p in sorted(ports):
        out.append("http://127.0.0.1:%d" % p)
        out.append("http://localhost:%d" % p)
    return out


# ---------------------------------------------------------------------------
# TOKEN AUTHENTICATION (round 9, 2026-12-12)
#
# The last item of the section 15.6 threat note: the API had NO
# authentication, so any process on this host could create cases and
# queue jobs.  Round 8 removed the LAN/tailscale EXPOSURE and the
# wildcard CORS; this removes the "any local process" exposure.
#
# The token lives in a 0600 file under `work/hex/`, and travels in an
# `Authorization: Bearer <token>` header -- never in a query string,
# which would end up in proxy logs and browser history.
#
# The comparison is `hmac.compare_digest`, so a wrong token costs the
# same time as a right one and the response does not say WHICH part was
# wrong.
#
# `/api/health` is EXEMPT.  The reasoning: the health payload is a
# readiness report -- storage writable, worker alive, queue depth, and
# the counts of registered tools and walkthrough items.  It names no
# case, no job, no sample, no path, and no analyst activity; it says
# "the server is up and here is its shape".  Leaving it open is what
# lets the workbench show "the API is up, the worker is down" without
# handing the secret to the browser, and it keeps the endpoint usable
# by a monitor that has no business holding the token.
#
# EVERYTHING ELSE requires the token, including `/api/state` (the file
# inventory) and `/api/notes/<name>` (the platform's own documents):
# those are the platform's content, and the platform's content is what
# the token protects.
#
# The token is NEVER printed -- not here, not in the startup line, not
# in an error message.  The startup line names the token FILE.
# ---------------------------------------------------------------------------

#: The routes that answer WITHOUT a token.  Each one is exempt for a
#: stated reason, and the reason is in the note beside it.
PUBLIC_ROUTES = ("/api/health",)


def make_auth_handler(handler_class, token, public_routes=PUBLIC_ROUTES):
    """Wrap a handler class so every route but `public_routes` needs
    the token.

    The wrapper intercepts the request BEFORE the inner handler sees
    it, so an unauthenticated request never reaches a route: it cannot
    create a case, cannot queue a job, and cannot read a document.
    """
    public = set(public_routes or ())
    expected = (token or "").encode("utf-8")

    class AuthHandler(handler_class):
        """The inner handler, with a token gate in front of it."""

        def _presented_token(self):
            """The token the client presented, or None.

            The `Authorization` header is the ONLY accepted channel:
            `X-Hex-Token` is accepted as well for the `curl` case
            where a header with a space is awkward, but a QUERY
            parameter is refused outright -- a query string lands in
            proxy logs, browser history and `Referer` headers, so it is
            not a channel a secret may travel in.
            """
            raw = self.headers.get("Authorization") or ""
            if raw:
                parts = raw.split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    return parts[1].strip()
                # A bare token in the Authorization header is accepted
                # too: some tools send it that way.
                return raw.strip()
            raw = self.headers.get("X-Hex-Token")
            if raw:
                return raw.strip()
            return None

        def _reject(self, reason):
            body = json.dumps({
                "ok": False,
                "error": "authentication required",
                "detail": {"reason": reason},
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("WWW-Authenticate", 'Bearer realm="hex-api"')
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _authorized(self):
            path = urlsplit(self.path).path
            if path in public:
                return True
            presented = self._presented_token()
            if not presented:
                return False
            return hmac.compare_digest(presented.encode("utf-8"), expected)

        def parse_request(self):
            """Gate the request, then let the normal parsing finish.

            `parse_request` is the right door for the gate: it is the
            point at which the request line and the HEADERS have been
            read and validated, and it is the point at which the
            inner handler's own `parse_request` would have run.  A
            request that is not authorised returns False here, which
            stops the request before ANY route is reached -- so an
            unauthenticated request cannot create a case, cannot queue
            a job, and cannot read a document.

            Gating in `handle_one_request` (instead) would read
            `self.headers` BEFORE the base class had parsed them,
            which is an AttributeError, not a 401.  MEASURED
            2026-12-12: that version answered nothing at all -- the
            client saw a dropped connection rather than a refusal.
            """
            if not handler_class.parse_request(self):
                return False
            try:
                if not self._authorized():
                    self._reject("no token" if not self._presented_token()
                                 else "wrong token")
                    self.close_connection = True
                    return False
            except Exception:
                # A gate that raises is a gate that has already failed
                # open or shut; the request must NOT be passed on.
                try:
                    self._reject("the token check failed")
                except Exception:
                    pass
                self.close_connection = True
                return False
            return True

    return AuthHandler


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex platform API")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--host", default=DEFAULT_HOST,
                    help=("The interface to bind.  Defaults to %s "
                          "(loopback only): this API has no "
                          "authentication and can create cases and queue "
                          "jobs, so it must not answer on the LAN or on "
                          "the tailscale address unless asked to.  Pass "
                          "--host 0.0.0.0 for the pre-round-8 behaviour."
                          % DEFAULT_HOST))
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--artifacts", default=DEFAULT_ARTIFACTS)
    ap.add_argument(
        "--cors-origin", action="append", default=None,
        help=("An origin permitted to make cross-origin requests.  Repeat "
              "for more than one.  Defaults to the workbench's own "
              "origins (http://127.0.0.1:8900, http://127.0.0.1:8902 and "
              "their localhost spellings) -- NOT the legacy wildcard "
              "'*'.  This API has no authentication and can create cases "
              "and queue jobs, so a wildcard would let ANY page the "
              "analyst visits queue jobs against this host.  Pass "
              "--cors-origin '*' explicitly if a deployment really wants "
              "the wildcard.  Also settable via HEX_API_CORS_ORIGINS "
              "(comma-separated)."))
    ap.add_argument(
        "--auth-token-file", default=None,
        help=("The file the API token is read from, and written to when "
              "it is absent.  Defaults to <platform root>/work/hex/"
              "api-token.  The file is created with mode 0600 and the "
              "token is NEVER printed."))
    ap.add_argument(
        "--no-auth", action="store_true",
        help=("Run WITHOUT token authentication.  This is the pre-round-9 "
              "behaviour and it is the ROLLBACK.  It exists because "
              "authentication is enabled by default and a deployment that "
              "cannot reach the token file needs a way out that does not "
              "involve editing the code.  With --no-auth the API answers "
              "every route to every caller, exactly as it did before."))
    ap.add_argument(
        "--scopes", default=None,
        help=("The AUTHORIZATION SCOPE table: which scope names each "
              "token holds, keyed by the token's SHA-256 digest.  Defaults "
              "to <platform root>/work/hex/api-scopes.json, and also "
              "settable via HEX_API_SCOPES.  With no table, NO scope is "
              "granted and a tool that requires one is refused with a "
              "403 -- the fail-closed default."))
    args = ap.parse_args(argv)

    if args.cors_origin is None:
        env = os.environ.get("HEX_API_CORS_ORIGINS")
        if env is not None:
            origins = [o.strip() for o in env.split(",") if o.strip()]
        else:
            origins = default_cors_origins(args.port)
    else:
        origins = args.cors_origin

    token = None
    token_path = None
    token_created = False
    if not args.no_auth:
        token_path = (os.path.abspath(args.auth_token_file)
                      if args.auth_token_file
                      else api_auth.default_token_path(BASE))
        try:
            token, token_created = api_auth.load_or_create_token(token_path)
        except api_auth.TokenError as ex:
            print("FATAL: %s" % ex, file=sys.stderr)
            print("       the API can be started WITHOUT authentication by "
                  "passing --no-auth (the pre-round-9 behaviour).",
                  file=sys.stderr)
            return 2

    try:
        store = Store(args.db)
    except StoreError as ex:
        print("FATAL: cannot open the durable store: %s" % ex,
              file=sys.stderr)
        return 2

    # The scope table.  It is read at STARTUP so the startup line can
    # say what is granted, and it is read AGAIN at every job submission
    # (inside the handler), so a grant can be revoked without a
    # restart.  A table that cannot be read grants NOTHING.
    #
    # An explicit --scopes is published through the environment so the
    # STARTUP read and the PER-REQUEST read name the SAME file; the
    # handler is then left with scope_grants=None, which means "read
    # the table from disk on every submission".
    if args.scopes:
        os.environ[scope_table.GRANTS_ENV] = os.path.abspath(args.scopes)
    grants, grants_reason = scope_table.load_grants(args.scopes)
    if grants_reason:
        print("WARN: %s" % grants_reason, file=sys.stderr)

    handler = api.make_handler(store, artifacts_root=args.artifacts,
                               worker_heartbeat=lambda: heartbeat.age_seconds(),
                               allowed_origins=origins,
                               scope_grants=None)
    if token:
        handler = make_auth_handler(handler, token)
    from http.server import ThreadingHTTPServer
    httpd = ThreadingHTTPServer((args.host, args.port), handler)
    print("hex api listening on %s:%d  db=%s  api_version=%s  cors=%s"
          % (args.host, args.port, store.path, api.API_VERSION, origins),
          flush=True)
    _scopes = scope_table.describe_table(grants)
    print("  scopes: %d token(s) hold a grant; scope name(s): %s"
          % (_scopes["tokens"],
             ", ".join(_scopes["scopes"]) or "(none -- a tool that "
             "requires a scope is refused with a 403)"),
          flush=True)
    if token:
        # The token FILE is named, and whether the token was created or
        # read is said.  The token ITSELF is never printed.
        print("  auth: token required  token_file=%s  token=%s"
              % (token_path,
                 "CREATED (0600)" if token_created else "read from file"),
              flush=True)
        print("  auth: /api/health is public; every other route needs "
              "'Authorization: Bearer <token>'", flush=True)
    else:
        print("  auth: DISABLED (--no-auth) -- every route answers every "
              "caller", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
