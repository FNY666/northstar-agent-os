#!/usr/bin/env python3
"""Fetch stars/pushed_at for many repos via the search API, one repo: per query.

Search bucket is 10/min unauthenticated, so this paces at ~6.5s per query.
Results are cached by gh.search, so re-runs are free.
"""
import sys
import time

import gh

names = sys.argv[1:]
for i, n in enumerate(names):
    if i:
        time.sleep(6.5)
    res = gh.search(f"repo:{n}", per_page=1)
    items = res.get("items", [])
    if items:
        it = items[0]
        print(f"{n:<50} stars={it['stars']:<8} push={it['pushed_at'][:10]}")
    else:
        print(f"{n:<50} NOT FOUND (status={res.get('status')})")
