#!/usr/bin/env python3
"""Exercise a batch of MCP tools in ONE session against an MCP server.

The decompile server keeps a single transport per connection, so all calls
share one initialize handshake.

Usage: mcp_batch.py <url> <calls-file.json> [out-file.json]
where calls-file is a list of {"tool": name, "args": {...}} entries.

Exit codes:
    no url, or no calls file      -> exit 2   (usage)
    the calls file is not JSON    -> exit 2   (the reason is printed)
    the calls file is not a list  -> exit 2   (the reason is printed)
    a call is not an object       -> exit 2   (the reason is printed)
    the calls file cannot be read -> exit 1   (the reason is printed)
    otherwise                     -> exit 0

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
---------------------------------------------
MEASURED 2026-12-14, before the fix:

    mcp_batch.py                        -> IndexError traceback, rc=1
    mcp_batch.py <url>                  -> IndexError traceback, rc=1
    mcp_batch.py <url> <missing-file>   -> FileNotFoundError traceback, rc=1
    mcp_batch.py <url> <not-json>       -> JSONDecodeError traceback, rc=1

THE `--list` BRANCH WAS DEAD
----------------------------
The `--list` test was at the BOTTOM of the module, AFTER the module-level
reads of `sys.argv[1]` and `sys.argv[2]`.  So `mcp_batch.py --list`
could never reach it: it died on `sys.argv[2]` first.  MEASURED 2026-12-14,
before the fix:

    $ python3 tools/mcp_batch.py --list
    IndexError: list index out of range

The whole module now lives inside `main()`, and `--list` is checked FIRST,
before anything is read.  `mcp_batch.py --list <url>` lists the tools and
exits; `mcp_batch.py --list` with no url is still a usage error, because
listing needs the server to talk to.

THE SESSION IS RELEASED ON EVERY PATH
--------------------------------------
MEASURED 2026-12-14: the decompile server binds ONE transport at a time
(`/metrics` reports `decompile_active_transports`).  A session that is
opened and never released bricks the server for every later caller, so
the session is released in a `finally`, on every path.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcp_call  # noqa: E402

USAGE = ("usage: mcp_batch.py <url> <calls-file.json> [out-file.json]\n"
         "       mcp_batch.py --list <url>")


def parse_args(argv):
    """Read the command line.

    Returns `(url, calls_path, out_path, list_only, error)`.  `error` is
    None when the command line was good; otherwise it is the REASON the
    command line was refused, and the caller states it and exits 2.
    """
    if not argv:
        return None, None, None, False, USAGE
    # `--list` is checked FIRST: the old module read argv[1] and argv[2]
    # before it tested for it, so the branch was unreachable.
    if "--list" in argv:
        rest = [a for a in argv if a != "--list"]
        if not rest:
            return (None, None, None, True,
                    "no url was given for --list\n" + USAGE)
        return rest[0], None, None, True, None
    url = argv[0]
    if not url.strip():
        return None, None, None, False, "the url is empty"
    if len(argv) < 2:
        return (None, None, None, False,
                "no calls file was given\n" + USAGE)
    calls_path = argv[1]
    out_path = argv[2] if len(argv) > 2 else None
    return url, calls_path, out_path, False, None


def load_calls(path):
    """Read the calls file.

    Returns `(calls, error)`.  `error` is None when the file was read and
    holds a list of call objects; otherwise it is the REASON it was
    refused, with the exit code the caller should use.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError as ex:
        return None, ("cannot read the calls file %s: %s" % (path, ex), 1)
    try:
        calls = json.loads(raw)
    except ValueError as ex:
        return None, ("the calls file %s is not JSON: %s" % (path, ex), 2)
    if not isinstance(calls, list):
        return None, ("the calls file %s must hold a list, not a %s"
                      % (path, type(calls).__name__), 2)
    for i, c in enumerate(calls, 1):
        if not isinstance(c, dict):
            return None, ("call %d is not an object but a %s"
                          % (i, type(c).__name__), 2)
        if "tool" not in c:
            return None, ("call %d has no tool name" % i, 2)
    return calls, None


def main():
    url, calls_path, out_path, list_only, error = parse_args(sys.argv[1:])
    if error is not None:
        print(error)
        sys.exit(2)

    if list_only:
        sid = None
        try:
            sid = mcp_call.connect(endpoint=url)
            res, sid = mcp_call.call(sid, "tools/list", {}, endpoint=url)
            tools = res.get("result", {}).get("tools", [])
            print(f"# {len(tools)} tools", flush=True)
            for t in tools:
                print(f"{t['name']}\t{(t.get('description') or '')[:110]}")
        finally:
            if sid:
                mcp_call.close_session(sid, endpoint=url)
        return

    calls, err = load_calls(calls_path)
    if err is not None:
        message, code = err
        print(message)
        sys.exit(code)

    sid = None
    try:
        sid = mcp_call.connect(endpoint=url)

        # The decompile server allows exactly ONE session per process, so list the
        # tools in the same session as the calls (listing costs nothing extra).
        if "--list" in sys.argv:
            res, sid = mcp_call.call(sid, "tools/list", {}, endpoint=url)
            tools = res.get("result", {}).get("tools", [])
            print(f"# {len(tools)} tools", flush=True)
            for t in tools:
                print(f"{t['name']}\t{(t.get('description') or '')[:110]}")

        results = []
        for i, c in enumerate(calls, 1):
            tool, args = c["tool"], c.get("args", {})
            print(f"\n===== [{i}] {tool} {json.dumps(args)[:120]} =====", flush=True)
            try:
                res, sid = mcp_call.call(sid, "tools/call", {"name": tool, "arguments": args}, endpoint=url)
            except Exception as e:  # noqa: BLE001
                print(f"EXCEPTION: {e}")
                results.append({"tool": tool, "args": args, "error": str(e)})
                continue
            if "error" in res:
                print("RPC-ERROR:", json.dumps(res["error"])[:800])
                results.append({"tool": tool, "args": args, "error": res["error"]})
                continue
            texts = [
                it.get("text", "")
                for it in res.get("result", {}).get("content", [])
                if it.get("type") == "text"
            ]
            body = "\n".join(texts)
            is_err = res.get("result", {}).get("isError")
            print(body[:3000])
            if is_err:
                print(f"[isError={is_err}]")
            results.append({"tool": tool, "args": args, "isError": is_err, "text": body})
    finally:
        # The server binds ONE transport at a time: a session that is not
        # released bricks it for every later caller.
        if sid:
            mcp_call.close_session(sid, endpoint=url)

    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1, ensure_ascii=False)
        print(f"\n[saved {out_path}]")


if __name__ == "__main__":
    main()
