#!/usr/bin/env python3
"""Run a batch of GitHub repo searches with pacing (search API: 10 req/min unauth)."""
import sys
import time

import gh

QUERIES = sys.argv[1:]
for i, q in enumerate(QUERIES):
    if i:
        time.sleep(7)
    res = gh.search(q, per_page=30)
    print(f"\n### QUERY: {q}  (total={res.get('total')}, status={res.get('status')})")
    if res.get("error"):
        print("  ERROR:", res["error"])
        continue
    for it in res["items"]:
        print(f"  {it['stars']:>7}  created={it['created_at'][:10]}  push={it['pushed_at'][:10]}  {it['repo']}")
        print(f"           :: {(it['desc'] or '')[:150]}")
