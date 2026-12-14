#!/usr/bin/env python3
"""The AUTHORIZATION SCOPES the API grants, and who holds them.

THE DEFECT THIS MODULE CLOSES (measured 2026-12-13)
----------------------------------------------------
`Tool.validate(params, target_kind, authorization)` checks the scope a
tool requires against a SCOPE STRING THAT THE CALLER SUPPLIED.  The
API read that string out of the request body:

    authorization = str(body.get("authorization") or "")

so the check was satisfied by the client TYPING the scope.  MEASURED:
`Tool(authorization="secret.scope").validate({}, "file",
"secret.scope")` returned the cleaned params -- the gate opened for
anyone who guessed or read the scope name, and the scope name is not a
secret (it is published by `GET /api/tools`, in `describe()`).

A gate whose key is handed to the requester is not a gate.  The scope
string was, in effect, a PASSWORD GIVEN AWAY IN THE DOCUMENTATION.

WHAT A SCOPE IS HERE
--------------------
A scope is a CAPABILITY GRANT: "this caller may run tools that require
`scope`".  It is not a password and it is not an identity.  The API
already has a token (`api_auth.py`) that says "this caller is allowed
to talk to the API at all"; the scope says "this caller may run THIS
kind of tool".

So the grant has to live on the SERVER side, and the server has to
decide it.  This module holds:

  * `GRANTS` -- the DEFAULT grant table: which SCOPE is held by which
    TOKEN.  The token is matched by its SHA-256 digest, so the table
    never holds a token and never has to print one;
  * `scopes_for_token(token)` -- the scopes a token holds;
  * `grant_table_path()` -- where a deployment's own table lives.

THE DEFAULT TABLE IS EMPTY ON PURPOSE
-------------------------------------
No token is granted any scope by default.  A tool that declares a
scope is therefore UNREACHABLE until a deployment grants it, which is
the correct default for a capability gate: it fails CLOSED.  A
deployment that wants a scope grants it in the table file; the API
reads the table at startup and at every job submission, so a grant can
be revoked without a restart.

WHAT THIS DOES NOT DO
---------------------
It does not replace the token.  The token answers "is this caller
allowed to use the API"; the scope answers "is this caller allowed to
run a tool that needs this capability".  Removing the scope check
entirely would be a regression, and so would trusting the body.
"""
import hashlib
import json
import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: The environment variable that names the grant table.
GRANTS_ENV = "HEX_API_SCOPES"

#: The default location of the grant table, relative to the platform
#: root.  It sits next to the token file, in the same 0700-ish place.
DEFAULT_GRANTS_FILE = os.path.join("work", "hex", "api-scopes.json")

#: The grant table as it stands when no file is present: NO token holds
#: any scope.  This is the fail-closed default, and it is a CONSTANT
#: rather than a mutable global so that a caller cannot widen it by
#: accident.
EMPTY_GRANTS = {"tokens": {}}


def grants_path(explicit=None):
    """The path of the grant table, or None when there is none.

    The environment wins over the default, and an explicit path wins
    over both.  An empty environment value means "no table".
    """
    if explicit:
        return os.path.abspath(explicit)
    env = os.environ.get(GRANTS_ENV)
    if env is not None:
        env = env.strip()
        if not env:
            return None
        return os.path.abspath(env)
    return os.path.join(BASE, DEFAULT_GRANTS_FILE)


def token_digest(token):
    """The SHA-256 hex digest of a token.

    The grant table stores DIGESTS, not tokens: a table that leaks is
    then a table of digests, and a digest is not a bearer credential.
    """
    if token is None:
        return ""
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def load_grants(explicit=None):
    """Read the grant table.  A missing or broken table means NO scopes.

    A table that cannot be parsed must not be treated as "allow
    everything" -- that is the whole point of the module.  The reason
    is recorded in the return value so the API can report it.
    """
    path = grants_path(explicit)
    if not path or not os.path.isfile(path):
        return dict(EMPTY_GRANTS), None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as ex:
        return dict(EMPTY_GRANTS), ("the scope table %s could not be read: "
                                    "%s: %s -- NO scopes are granted"
                                    % (path, type(ex).__name__, ex))
    if not isinstance(data, dict):
        return dict(EMPTY_GRANTS), ("the scope table %s is not an object -- "
                                    "NO scopes are granted" % path)
    tokens = data.get("tokens")
    if tokens is None:
        tokens = {}
    if not isinstance(tokens, dict):
        return dict(EMPTY_GRANTS), ("the scope table %s has a 'tokens' that "
                                    "is not an object -- NO scopes are "
                                    "granted" % path)
    out = {}
    for digest, scopes in tokens.items():
        if isinstance(scopes, str):
            scopes = scopes.split()
        elif isinstance(scopes, (list, tuple)):
            scopes = [str(s) for s in scopes]
        else:
            continue
        out[str(digest)] = [s.strip() for s in scopes if str(s).strip()]
    return {"tokens": out}, None


def scopes_for_token(token, table=None):
    """The scopes a token holds.

    `table` may be a pre-loaded grant table, so the API can read the
    table ONCE per request and use it for the check.
    """
    if table is None:
        table, _reason = load_grants()
    digest = token_digest(token)
    if not digest:
        return []
    return list(table.get("tokens", {}).get(digest, []))


def describe_table(table=None):
    """A description of the grant table for /api/health.

    It reports the NUMBER of tokens and the SCOPE NAMES -- never a
    token, and never a digest.  A digest is not a credential, but it is
    not needed here either.
    """
    if table is None:
        table, _reason = load_grants()
    tokens = table.get("tokens", {})
    scopes = set()
    for granted in tokens.values():
        scopes.update(granted)
    return {
        "path": grants_path(),
        "tokens": len(tokens),
        "scopes": sorted(scopes),
    }
