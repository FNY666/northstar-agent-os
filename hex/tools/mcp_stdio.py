#!/usr/bin/env python3
"""MCP stdio client: spawn a server process, do the initialize handshake,
call tools, print results. Used to validate MCP servers that only speak stdio.

Usage:
    mcp_stdio.py <cmd> [args...] --list
    mcp_stdio.py <cmd> [args...] --call <tool> '<json-args>'

Exit codes:
    no command at all          -> exit 2   (usage)
    --call with no tool name   -> exit 2   (usage)
    the args are not JSON       -> exit 2   (the reason is printed)
    the args are not an object  -> exit 2   (the reason is printed)
    the server could not start  -> exit 1   (the reason is printed)
    the server answered with a JSON-RPC error -> exit 1 (the error is printed)
    otherwise                   -> exit 0

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
---------------------------------------------
MEASURED 2026-12-14, before the fix:

    mcp_stdio.py <cmd> --call          -> IndexError traceback, rc=1
    mcp_stdio.py                       -> IndexError traceback, rc=1
    mcp_stdio.py <cmd> --call t '{x'   -> JSONDecodeError traceback, rc=1

A command that cannot be started is answered too: MEASURED, before the
fix, `mcp_stdio.py /nonexistent/binary --call t` died with a
FileNotFoundError traceback out of `subprocess.Popen`.
"""
import json
import os
import subprocess
import sys

SEP = "\n"

USAGE = ("usage: mcp_stdio.py <cmd> [args...] --list\n"
         "       mcp_stdio.py <cmd> [args...] --call <tool> '<json-args>'")


def parse_args(argv):
    """Read the command line.

    Returns `(cmd, tool, args, error)`.  `error` is None when the command
    line was good; otherwise it is the REASON the command line was
    refused, and the caller states it and exits 2.

    Nothing here can raise: a missing `--call` value, a missing command
    and a malformed json are all ANSWERED, never traced back.
    """
    if not argv:
        return None, None, None, USAGE
    if "--call" in argv:
        i = argv.index("--call")
        cmd = argv[:i]
        if i + 1 >= len(argv):
            return (None, None, None,
                    "--call was given with no tool name\n" + USAGE)
        if not cmd:
            return (None, None, None,
                    "no server command was given for --call\n" + USAGE)
        tool = argv[i + 1]
        if not tool.strip():
            return None, None, None, "the tool name is empty"
        args = {}
        if i + 2 < len(argv):
            raw = argv[i + 2]
            try:
                args = json.loads(raw)
            except ValueError as ex:
                return (None, None, None,
                        "the arguments are not JSON: %s" % ex)
            if not isinstance(args, dict):
                return (None, None, None,
                        "the arguments must be a JSON object, not a %s"
                        % type(args).__name__)
        return cmd, tool, args, None
    return argv, None, {}, None


class StdioClient:
    def __init__(self, cmd, env=None):
        e = dict(os.environ)
        if env:
            e.update(env)
        self.p = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=e,
        )
        self.nid = 0

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + SEP)
        self.p.stdin.flush()

    def _read(self):
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout")
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue  # server may log to stdout; skip non-JSON lines

    def request(self, method, params=None, timeout=180):
        self.nid += 1
        rid = self.nid
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            msg = self._read()
            if msg.get("id") == rid:
                return msg

    def notify(self, method, params=None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def initialize(self):
        res = self.request("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "platform-self-improve", "version": "1"},
        })
        self.notify("notifications/initialized")
        return res

    def call(self, name, args):
        return self.request("tools/call", {"name": name, "arguments": args})

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.terminate()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()

    def stderr(self):
        try:
            self.p.stderr.flush()
        except Exception:
            pass
        return ""


def main():
    cmd, tool, args, error = parse_args(sys.argv[1:])
    if error is not None:
        print(error)
        sys.exit(2)

    env = {}
    if os.environ.get("DS_DOTNET_ROOT"):
        env["DOTNET_ROOT"] = os.environ["DS_DOTNET_ROOT"]
    if os.environ.get("DS_PATH_PREPEND"):
        env["PATH"] = os.environ["DS_PATH_PREPEND"] + ":" + os.environ.get("PATH", "")

    try:
        c = StdioClient(cmd, env)
    except OSError as ex:
        # The command cannot be started (it does not exist, or is not
        # executable).  That is ANSWERED, not traced back.
        print("cannot start the server %r: %s" % (cmd[0] if cmd else "", ex))
        sys.exit(1)
    try:
        init = c.initialize()
    except (RuntimeError, OSError) as ex:
        print("the server did not answer the handshake: %s" % ex)
        c.close()
        sys.exit(1)
    srv = init.get("result", {}).get("serverInfo", {})
    print(f"# server: {srv.get('name')} v{srv.get('version')}", file=sys.stderr)

    if tool is None:
        try:
            res = c.request("tools/list")
        except (RuntimeError, OSError) as ex:
            print("the server did not answer the tool list: %s" % ex)
            c.close()
            sys.exit(1)
        tools = res.get("result", {}).get("tools", [])
        print(f"# {len(tools)} tools", file=sys.stderr)
        for t in tools:
            print(f"{t['name']}\t{(t.get('description') or '')[:120]}")
    else:
        try:
            res = c.call(tool, args)
        except (RuntimeError, OSError) as ex:
            print("the server did not answer the call: %s" % ex)
            c.close()
            sys.exit(1)
        if "error" in res:
            print("ERROR:", json.dumps(res["error"], indent=1)[:3000])
            c.close()
            sys.exit(1)
        for item in res.get("result", {}).get("content", []):
            if item.get("type") == "text":
                print(item["text"])
        if res.get("result", {}).get("isError"):
            print("[isError=true]", file=sys.stderr)
    c.close()


if __name__ == "__main__":
    main()
