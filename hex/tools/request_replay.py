#!/usr/bin/env python3
"""HEX -- REQUEST REPLAY: intercept, modify, replay, CSRF rotation.

Range-gap slice 24 (2026-12-16): POST body / headers / cookie / CSRF
rotation were all manual.  This replays a captured request with
modifications, keeps a cookie jar across replays, and auto-refreshes
CSRF tokens from responses (hidden field or header) into the next
request.  Scope: caller supplies the target; every replay is recorded
through TrafficRecorder when provided.
"""
import http.client
import json
import os
import re
import sys
from urllib.parse import urlencode, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_CSRF_FIELD = re.compile(
    r"""name=["'](?:csrf|_token|csrf_token|authenticity_token)["']"""
    r"""[^>]*value=["']([^"']+)["']""", re.I)
_CSRF_FIELD_REV = re.compile(
    r"""value=["']([^"']+)["'][^>]*name=["'](?:csrf|_token|csrf_token)["']""",
    re.I)


class ReplaySession:
    def __init__(self, recorder=None):
        self.cookies = {}
        self.csrf_token = None
        self.recorder = recorder

    def _absorb(self, headers, body):
        for key, value in headers:
            if key.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                if "=" in pair:
                    name, val = pair.split("=", 1)
                    self.cookies[name.strip()] = val.strip()
            if key.lower() in ("x-csrf-token", "x-xsrf-token"):
                self.csrf_token = value
        match = _CSRF_FIELD.search(body) or _CSRF_FIELD_REV.search(body)
        if match:
            self.csrf_token = match.group(1)

    def replay(self, method, url, headers=None, body=None,
               modify=None):
        """modify: dict of header overrides; body: dict or str.
        CSRF token is injected automatically when known."""
        parsed = urlparse(url)
        hdrs = dict(headers or {})
        if modify:
            hdrs.update(modify)
        if self.cookies and "Cookie" not in hdrs:
            hdrs["Cookie"] = "; ".join(
                "%s=%s" % kv for kv in sorted(self.cookies.items()))
        if isinstance(body, dict):
            body = dict(body)
            if self.csrf_token and not any(
                    "csrf" in k.lower() or k == "_token" for k in body):
                body["csrf_token"] = self.csrf_token
            body = urlencode(body)
            hdrs.setdefault("Content-Type",
                            "application/x-www-form-urlencoded")
        elif body is None:
            body = ""
        if self.csrf_token:
            hdrs.setdefault("X-CSRF-Token", self.csrf_token)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn_cls = http.client.HTTPSConnection \
            if parsed.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(parsed.hostname, parsed.port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            resp_headers = resp.getheaders()
        finally:
            conn.close()
        self._absorb(resp_headers, data)
        if self.recorder is not None:
            self.recorder.record(method, url, resp.status,
                                 req_headers=hdrs, req_body=body,
                                 resp_headers=dict(resp_headers),
                                 resp_body=data)
        return {"status": resp.status, "body": data,
                "headers": dict(resp_headers),
                "csrf_token": self.csrf_token,
                "cookies": dict(self.cookies)}


def main(argv):
    if len(argv) < 3:
        print("usage: request_replay.py METHOD URL", file=sys.stderr)
        return 2
    session = ReplaySession()
    print(json.dumps(session.replay(argv[1], argv[2]),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
