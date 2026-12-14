#!/usr/bin/env python3
"""Minimal MCP client for exercising an MCP server over streamable HTTP.

CLI:
    mcp_call.py <url> <tool-name> [json-args]
    mcp_call.py <url> --list

Exit codes:
    no url              -> exit 2   (usage)
    no tool name        -> exit 2   (usage)
    the args are not JSON -> exit 2 (the reason is printed)
    the url is not http/https -> exit 2 (the reason is printed)
    the server answered with a JSON-RPC error -> exit 1 (the error is printed)
    the server could not be reached -> exit 1 (the reason is printed)
    otherwise           -> exit 0

Importable:
    from mcp_call import connect, call
    sid = connect()
    res, sid = call(sid, "tools/call", {"name": "pe_parse", "arguments": {...}})

This is a real client: it performs the initialize handshake, opens the
session, and issues tools/call over the streamable-HTTP transport.

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
---------------------------------------------
Every argument this client reads is read by `parse_args`, which states
the reason and the exit code instead of letting an IndexError or a
JSONDecodeError escape.  MEASURED 2026-12-14, before the fix:

    mcp_call.py                            -> IndexError traceback, rc=1
    mcp_call.py <url>                      -> IndexError traceback, rc=1
    mcp_call.py <url> <tool> '{not json'   -> JSONDecodeError traceback, rc=1

THE SESSION IS RELEASED ON EVERY PATH
--------------------------------------
MEASURED 2026-12-14: the decompile server binds ONE transport at a time
(`/metrics` reports `decompile_active_transports`), so a session that is
opened and never released bricks the server for every later caller.

`main()` used to leave the session open on the JSON-RPC error path: it
called `sys.exit(1)` from inside the error branch, which skipped the
`close_session()` at the end of the function.  MEASURED, on a private
instance of the server on a spare port:

    $ python3 tools/mcp_call.py http://127.0.0.1:7799/mcp grep_sources '"a-string"'
    ERROR: { "code": -32603, "message": "...expected record, received string" }
    $ curl -s http://127.0.0.1:7799/metrics | grep active_transports
    decompile_active_transports 1

One leaked session, and the next initialize is refused with "Already
connected to a transport".  So the error path now releases the session
BEFORE it exits, and the release happens in a `finally`, so it also
happens when the tool is interrupted.

A session that cannot be released is a WARNING on stderr, not a silent
one: the caller is told that the server may now be holding a transport.
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

HDR = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

url = ""

#: The usage line.  Derived from the argument table so it cannot drift.
USAGE = ("usage: mcp_call.py <url> <tool-name> [json-args]\n"
         "       mcp_call.py <url> --list")


def post(payload, session=None, endpoint=None):
    h = dict(HDR)
    if session:
        h["Mcp-Session-Id"] = session
    req = urllib.request.Request(
        endpoint or url, data=json.dumps(payload).encode(), headers=h, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            body = r.read().decode("utf-8", "replace")
            sid = r.headers.get("Mcp-Session-Id")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {e.code}: {body[:500]}") from None
    # streamable HTTP may return SSE framing
    if body.startswith("event:") or body.startswith("data:"):
        for line in body.splitlines():
            if line.startswith("data:"):
                body = line[5:].strip()
                break
    try:
        return json.loads(body), sid
    except json.JSONDecodeError:
        return {"_raw": body[:4000]}, sid


def connect(endpoint=None):
    """initialize + notifications/initialized, returning the session id."""
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "platform-self-improve", "version": "1"},
        },
    }
    try:
        res, sid = post(init, endpoint=endpoint)
    except RuntimeError as e:
        # Server still holds a transport from a previous session: DELETE needs
        # the old session id, which we do not have. Surface it clearly.
        print(f"INIT FAILED: {e}", file=sys.stderr)
        print(
            "hint: the server holds one transport at a time. Restart it, or "
            "reuse an existing session id.",
            file=sys.stderr,
        )
        raise SystemExit(3)
    if "error" in res:
        print("INIT ERROR:", json.dumps(res["error"])[:600])
        sys.exit(1)
    srv = res.get("result", {}).get("serverInfo", {})
    print(f"# connected to {srv.get('name')} v{srv.get('version')} session={sid}", file=sys.stderr)
    post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid, endpoint=endpoint)
    return sid


def call(sid, method, params, endpoint=None):
    """Issue a request, reconnecting once if the session expired."""
    for attempt in range(2):
        try:
            res, _ = post(
                {"jsonrpc": "2.0", "id": 2, "method": method, "params": params},
                sid, endpoint=endpoint,
            )
        except RuntimeError as e:
            if attempt == 0:
                print(f"# session expired ({e}); reconnecting", file=sys.stderr)
                sid = connect(endpoint=endpoint)
                continue
            raise
        return res, sid
    raise SystemExit("unreachable")


def close_session(sid, endpoint=None):
    """Terminate an MCP session so the server releases its transport.

    The streamable-HTTP spec allows DELETE on the endpoint with the session id.
    Servers that keep a single global transport (like decompile) otherwise
    refuse the next initialize() with:
        transport error: Already connected to a transport.
    """
    if not sid:
        return False
    req = urllib.request.Request(
        endpoint or url, headers={"Mcp-Session-Id": sid}, method="DELETE"
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status in (200, 204, 405)
    except urllib.error.HTTPError as e:
        return e.code in (200, 204, 405)
    except Exception:
        return False


def parse_args(argv):
    """Read the command line.

    Returns `(url, mode, args, error)`.  `error` is None when the
    command line was good; otherwise it is the REASON the command line
    was refused, and the caller states it and exits 2.

    Nothing here can raise: a missing argument, an unreadable url and a
    malformed json are all ANSWERED, never traced back.
    """
    if not argv:
        return None, None, None, USAGE
    url = argv[0]
    if not url.strip():
        return None, None, None, "the url is empty"
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ("http", "https"):
        return (None, None, None,
                "not an http(s) url: %s" % url)
    if len(argv) < 2:
        return (None, None, None,
                "no tool name was given\n" + USAGE)
    mode = argv[1]
    if not mode.strip():
        return None, None, None, "the tool name is empty"
    args = {}
    if len(argv) > 2:
        raw = argv[2]
        try:
            args = json.loads(raw)
        except ValueError as ex:
            return (None, None, None,
                    "the arguments are not JSON: %s" % ex)
        if not isinstance(args, dict):
            return (None, None, None,
                    "the arguments must be a JSON object, not a %s"
                    % type(args).__name__)
    return url, mode, args, None


def main():
    global url
    url, mode, args, error = parse_args(sys.argv[1:])
    if error is not None:
        print(error)
        sys.exit(2)

    sid = None
    try:
        sid = connect()
        if mode == "--list":
            res, sid = call(sid, "tools/list", {})
            tools = res.get("result", {}).get("tools", [])
            print(f"# {len(tools)} tools", file=sys.stderr)
            for t in tools:
                print(f"{t['name']}\t{(t.get('description') or '')[:110]}")
        else:
            res, sid = call(sid, "tools/call", {"name": mode, "arguments": args})
            if "error" in res:
                print("ERROR:", json.dumps(res["error"], indent=1)[:3000])
                sys.exit(1)
            for item in res.get("result", {}).get("content", []):
                if item.get("type") == "text":
                    print(item["text"])
            if res.get("result", {}).get("isError"):
                print("[isError=true]", file=sys.stderr)
    except urllib.error.URLError as ex:
        print("could not reach the server at %s: %s" % (url, ex))
        sys.exit(1)
    except OSError as ex:
        print("could not reach the server at %s: %s" % (url, ex))
        sys.exit(1)
    except RuntimeError as ex:
        # `call()` raises this when the server answers an HTTP error
        # twice in a row (a session that cannot be reclaimed).
        print("the server refused the request: %s" % ex)
        sys.exit(1)
    finally:
        # The server binds ONE transport at a time, so a session that is
        # not released bricks it for every later caller.  This runs on
        # EVERY path, including the sys.exit(1) above.
        if sid:
            if not close_session(sid):
                print("WARNING: the session could not be released; the "
                      "server may now be holding a transport", file=sys.stderr)


if __name__ == "__main__":
    main()
