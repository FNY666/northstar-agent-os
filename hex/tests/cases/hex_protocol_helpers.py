"""HEX -- PROTOCOL HELPERS teeth (slice 43)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import protocol_helpers as pr  # noqa: E402


def protocol_teeth():
    frame = pr.ws_encode("hello hex")
    decoded = pr.ws_decode(frame)
    ok = decoded == {"opcode": 1, "payload": b"hello hex"}
    big = pr.ws_decode(pr.ws_encode("x" * 300))
    ok = ok and big["payload"] == b"x" * 300
    ok = ok and pr.mcp_request("tools/list")["jsonrpc"] == "2.0"
    parsed = pr.oauth_parse(
        "https://idp.example/authorize?client_id=abc"
        "&redirect_uri=https://app.example/cb&state=s1&scope=openid")
    ok = ok and parsed["client_id"] == "abc"
    ok = ok and parsed["state"] == "s1"
    return ok, "protocol helpers ok"


def register(item):
    item("hex.protocol.helpers.teeth", "HEX protocol helpers",
         "websocket frame codec, MCP JSON-RPC, OAuth parse",
         protocol_teeth)
