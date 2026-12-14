#!/usr/bin/env python3
"""Verify a list of repos: print compact verified facts (stars, pushed, license, archived)."""
import sys
import time

import gh

for full in sys.argv[1:]:
    r = gh.repo(full)
    if r["status"] != 200:
        print(f"!! {full}: NOT FOUND / {r['status']} ({r.get('error','')[:60]})")
        continue
    flags = []
    if r["archived"]:
        flags.append("ARCHIVED")
    if r["license"] in (None, "NOASSERTION"):
        flags.append("NO-LICENSE")
    print(
        f"OK {full:<45} stars={r['stars']:<7} push={r['pushed_at'][:10]} "
        f"lic={str(r['license']):<12} lang={str(r['language']):<10} {' '.join(flags)}"
    )
    print(f"   :: {(r['desc'] or '')[:160]}")
    time.sleep(0.4)
