#!/usr/bin/env python3
"""HEX -- SPA API ENUMERATION (slice 45, 2026-12-18).

Platform discovers probe paths itself from SPA JS bundles instead of
Muse choosing them.  Extract /api/* routes, fetch calls, and route
paths; rank by sensitivity keywords.
"""
import re
import sys
import json

SENSITIVE = ("admin", "user", "order", "pay", "upload", "actuator",
             "debug", "config", "token", "cart")


def enum_apis(js_text):
    routes = set(re.findall(r'["\'`](/api/[A-Za-z0-9/_.\-]{1,80})["\'`]', js_text))
    routes |= set(re.findall(r'fetch\(["\'`](/[A-Za-z0-9/_.\-]{1,80})["\'`]', js_text))
    ranked = sorted(routes, key=lambda r: -sum(k in r for k in SENSITIVE))
    return ranked


def probe_plan(js_text, limit=20):
    return [{"kind": "probe", "path": p} for p in enum_apis(js_text)[:limit]]


def main(argv):
    print(json.dumps(probe_plan('fetch("/api/user/cart")'), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
