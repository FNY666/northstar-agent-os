#!/usr/bin/env python3
"""HEX -- PROTOCOL HELPERS (slice 43, 2026-12-17).

Overnight gap list remainder: websocket frame encode/decode, MCP
JSON-RPC request building, OAuth authorize/callback parsing.  Pure
deterministic protocol mechanics, no network.
"""
import base64
import json
import struct
import sys
from urllib.parse import parse_qs, urlparse


def ws_encode(payload, opcode=1, mask_key=b"\x01\x02\x03\x04"):
    data = payload.encode() if isinstance(payload, str) else payload
    header = bytes([0x80 | opcode])
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
    if len(data) < 126:
        header += bytes([0x80 | len(data)])
    elif len(data) < 65536:
        header += bytes([0x80 | 126]) + struct.pack(">H", len(data))
    else:
        header += bytes([0x80 | 127]) + struct.pack(">Q", len(data))
    return header + mask_key + masked


def ws_decode(frame):
    opcode = frame[0] & 0x0F
    masked = bool(frame[1] & 0x80)
    length = frame[1] & 0x7F
    offset = 2
    if length == 126:
        length = struct.unpack(">H", frame[2:4])[0]
        offset = 4
    elif length == 127:
        length = struct.unpack(">Q", frame[2:10])[0]
        offset = 10
    mask = frame[offset:offset + 4] if masked else b""
    offset += 4 if masked else 0
    data = frame[offset:offset + length]
    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return {"opcode": opcode, "payload": data}


def mcp_request(method, params=None, req_id=1):
    return {"jsonrpc": "2.0", "id": req_id, "method": method,
            "params": params or {}}


def oauth_parse(url):
    parsed = urlparse(url)
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    return {"host": parsed.netloc, "path": parsed.path,
            "client_id": query.get("client_id"),
            "redirect_uri": query.get("redirect_uri"),
            "code": query.get("code"), "state": query.get("state"),
            "scope": query.get("scope")}


def main(argv):
    print(json.dumps(mcp_request("tools/list"), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
