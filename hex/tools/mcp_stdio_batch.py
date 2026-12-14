#!/usr/bin/env python3
"""Run several MCP stdio calls in ONE session (the server keeps workspace state
between calls, so load_assembly must be followed by the other calls).

Usage: mcp_stdio_batch.py <cmd...> --file calls.json
where calls.json is a list of {"tool": name, "args": {...}}.

Exit codes:
    no --file, or no value for it -> exit 2   (usage)
    the calls file is not JSON     -> exit 2   (the reason is printed)
    the calls file is not a list   -> exit 2   (the reason is printed)
    a call is not an object        -> exit 2   (the reason is printed)
    the calls file cannot be read  -> exit 1   (the reason is printed)
    otherwise                      -> exit 0

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
---------------------------------------------
MEASURED 2026-12-14, before the fix:

    mcp_stdio_batch.py                          -> ValueError traceback, rc=1
    mcp_stdio_batch.py <cmd> --file             -> IndexError traceback, rc=1
    mcp_stdio_batch.py <cmd> --file <missing>   -> FileNotFoundError traceback, rc=1

The old code found `--file` with `argv.index("--file")`, which RAISES
ValueError when the flag is not there at all; that is now a stated usage
error instead.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp_stdio import StdioClient  # noqa: E402

USAGE = "usage: mcp_stdio_batch.py <cmd...> --file calls.json"


def parse_args(argv):
    """Read the command line.

    Returns `(cmd, calls_path, error)`.  `error` is None when the command
    line was good; otherwise it is the REASON the command line was
    refused, and the caller states it and exits 2.

    Nothing here can raise: a missing `--file`, a `--file` with no value
    and a missing command are all ANSWERED, never traced back.
    """
    if not argv:
        return None, None, USAGE
    if "--file" not in argv:
        return None, None, "no --file was given\n" + USAGE
    i = argv.index("--file")
    cmd = argv[:i]
    if i + 1 >= len(argv):
        return (None, None,
                "--file was given with no calls file\n" + USAGE)
    if not cmd:
        return (None, None,
                "no server command was given\n" + USAGE)
    return cmd, argv[i + 1], None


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
    cmd, calls_path, error = parse_args(sys.argv[1:])
    if error is not None:
        print(error)
        sys.exit(2)

    calls, err = load_calls(calls_path)
    if err is not None:
        message, code = err
        print(message)
        sys.exit(code)

    env = {}
    if os.environ.get("DS_DOTNET_ROOT"):
        env["DOTNET_ROOT"] = os.environ["DS_DOTNET_ROOT"]
    if os.environ.get("DS_PATH_PREPEND"):
        env["PATH"] = os.environ["DS_PATH_PREPEND"] + ":" + os.environ.get("PATH", "")

    try:
        c = StdioClient(cmd, env)
    except OSError as ex:
        print("cannot start the server %r: %s" % (cmd[0] if cmd else "", ex))
        sys.exit(1)
    try:
        init = c.initialize()
    except (RuntimeError, OSError) as ex:
        print("the server did not answer the handshake: %s" % ex)
        c.close()
        sys.exit(1)
    srv = init.get("result", {}).get("serverInfo", {})
    print(f"# server: {srv.get('name')} v{srv.get('version')}", flush=True)

    for n, call in enumerate(calls, 1):
        tool, args = call["tool"], call.get("args", {})
        print(f"\n===== [{n}] {tool} {json.dumps(args)[:150]} =====", flush=True)
        try:
            res = c.call(tool, args)
        except Exception as e:  # noqa: BLE001
            print("EXCEPTION:", e)
            continue
        if "error" in res:
            print("RPC-ERROR:", json.dumps(res["error"])[:600])
            continue
        for item in res.get("result", {}).get("content", []):
            if item.get("type") == "text":
                t = item["text"]
                print(t[:2600])
                if len(t) > 2600:
                    print(f"... [{len(t)} chars total]")
        if res.get("result", {}).get("isError"):
            print("[isError=true]")

    c.close()


if __name__ == "__main__":
    main()
