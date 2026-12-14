"""v13.0 -- the decompile MCP server's session lifecycle.

This is the bug that bricked the platform's entire 321-tool surface: a
single shared `McpServer` connected to one transport, plus `transport.onclose`
assigned AFTER `server.connect()`, which replaced the MCP SDK's own
`onclose` wrapper.  The SDK's `Protocol.connect()` does:

    const _onclose = this.transport?.onclose;
    this._transport.onclose = () => { _onclose?.(); this._onclose(); };

so a later assignment of `transport.onclose` means `_onclose()` never runs,
`server._transport` is never cleared, and the NEXT `initialize()` fails with

    HTTP 500 transport error: Already connected to a transport.

and the map entry is never deleted, so `decompile_active_transports` grows
monotonically with orphaned transports.

THE TEST NEEDS THE SERVER.  It is therefore the one item in this suite
that is NOT self-contained.  It is handled honestly:

  * if the server is not running, the item SKIPS with a reason;
  * it never silently passes.

To run it:  tools/restart_decompile.sh 7777
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, skipped

URL = "http://127.0.0.1:7777/mcp"
HDR = {"Content-Type": "application/json",
       "Accept": "application/json, text/event-stream"}


def _post(payload, session=None):
    h = dict(HDR)
    if session:
        h["Mcp-Session-Id"] = session
    req = urllib.request.Request(URL, data=json.dumps(payload).encode(),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = r.read().decode("utf-8", "replace")
            sid = r.headers.get("Mcp-Session-Id")
    except urllib.error.HTTPError as e:
        return {"_http_error": e.code, "_body": e.read().decode()[:400]}, None
    if body.startswith("event:") or body.startswith("data:"):
        for line in body.split("\n"):
            if line.startswith("data:"):
                body = line[5:].strip()
                break
    try:
        return json.loads(body), sid
    except json.JSONDecodeError:
        return {"_raw": body[:400]}, sid


def _delete(session):
    req = urllib.request.Request(URL, headers={"Mcp-Session-Id": session},
                                 method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return repr(e)


def _metrics():
    try:
        t = urllib.request.urlopen("http://127.0.0.1:7777/metrics",
                                   timeout=15).read().decode()
    except Exception as e:
        return None, str(e)
    for line in t.split("\n"):
        if line.startswith("decompile_active_transports"):
            return int(line.split()[-1]), None
    return None, "metric not present"


def _server_up():
    try:
        urllib.request.urlopen("http://127.0.0.1:7777/healthz", timeout=10).read()
        return True
    except Exception:
        return False


def register(item):
    item("mcp.session.no.brick", "MCP session lifecycle",
         "20 initialize/list/DELETE cycles all succeed (no 'Already connected')",
         mcp_no_brick)
    item("mcp.session.no.leak", "MCP session lifecycle",
         "decompile_active_transports returns to baseline after the sessions",
         mcp_no_leak)


def mcp_no_brick():
    if not _server_up():
        return skipped("decompile MCP is not running on :7777 "
                       "(start it with tools/restart_decompile.sh 7777)")
    fails = []
    ntools = 0
    for i in range(20):
        res, sid = _post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18",
                                      "capabilities": {},
                                      "clientInfo": {"name": "regression",
                                                     "version": "1"}}})
        if res.get("_http_error"):
            fails.append("session %d initialize HTTP %s: %s"
                         % (i + 1, res["_http_error"], res["_body"][:120]))
            continue
        if not sid:
            fails.append("session %d: no Mcp-Session-Id returned" % (i + 1))
            continue
        _post({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
        res, sid = _post({"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                          "params": {}}, sid)
        if "result" not in res:
            fails.append("session %d tools/list failed: %s"
                         % (i + 1, str(res)[:160]))
            continue
        ntools = len(res["result"].get("tools", []))
        st = _delete(sid)
        if st != 200:
            fails.append("session %d DELETE returned %s" % (i + 1, st))
    lines = ["20 sessions attempted, tools listed per session: %d" % ntools,
             "failures: %d" % len(fails)]
    lines.extend(fails[:20])
    return (not fails), "\n".join(lines)


def mcp_no_leak():
    if not _server_up():
        return skipped("decompile MCP is not running on :7777")
    before, err = _metrics()
    if before is None:
        return skipped(err or "metric missing")
    for i in range(5):
        res, sid = _post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18",
                                      "capabilities": {},
                                      "clientInfo": {"name": "leak",
                                                     "version": "1"}}})
        if sid:
            _delete(sid)
    after, err2 = _metrics()
    lines = ["active_transports before: %s" % before,
             "active_transports after : %s" % after,
             "5 sessions opened and closed"]
    ok = (after is not None and after <= before)
    if not ok:
        lines.append("VIOLATION: the transport map grew (%s -> %s)" % (before, after))
    return ok, "\n".join(lines)
