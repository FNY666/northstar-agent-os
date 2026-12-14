#!/usr/bin/env python3
"""Hex -- sqlmap SQL-injection detector wrapper.

Purpose: detect (and confirm) SQL injection in a URL parameter.
Kali evidence (C:\\kali-test.log, TEST 2, 2026-12-04):
  sqlmap 1.10.8, `sqlmap -u "http://127.0.0.1:8001/?id=1" --batch
  --level=1 --risk=1 --timeout=30 --retries=1` against the local
  SQLite fixture found 4 injection types in 52 HTTP requests:
    boolean-based blind, error-based (SQLite >= 3.9),
    time-based blind, UNION query (3 columns); back-end DBMS SQLite.

Usage:
  python3 sqlmap_scan.py <url> [--level N] [--risk N] [--allow-remote]
  Default is --batch --level=1 --risk=1 --timeout=30 --retries=1,
  the exact template verified in the Kali test.

Exit: 0 = at least one injection point found; 1 = none found / tool
      error; 2 = bad usage / refused target; 127 = sqlmap missing.
"""
import argparse
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import check_local, require_binary, run_tool

TECHNIQUES = ("boolean-based blind", "error-based", "time-based blind",
              "UNION query", "stacked queries", "inline queries")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex sqlmap wrapper")
    ap.add_argument("url", help="target URL, e.g. http://127.0.0.1:8001/?id=1")
    ap.add_argument("--level", default="1")
    ap.add_argument("--risk", default="1")
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args(argv)
    host = re.sub(r"^https?://", "", args.url).split("/")[0].split(":")[0]
    check_local(host, args.allow_remote)
    sqlmap = require_binary("sqlmap")

    # Fresh output dir per run: without it sqlmap resumes a stored
    # session from a previous run and the output has no "injectable"
    # markers (it just reprints the stored injection points), which
    # made the regression test fail on its second run.
    outdir = tempfile.mkdtemp(prefix="hex-sqlmap-")
    cmd = [sqlmap, "-u", args.url, "--batch",
           "--level=%s" % args.level, "--risk=%s" % args.risk,
           "--timeout=30", "--retries=1",
           "--output-dir", outdir]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    # A run is evidence of injection when a technique is named AND the
    # output either says it is injectable/vulnerable or resumes stored
    # injection points from an earlier run.
    confirmed = ("injectable" in out or "vulnerable" in out
                 or "resumed the following injection point" in out)
    found = []
    for t in TECHNIQUES:
        if t in out and confirmed:
            found.append(t)
    m = re.search(r"back-end DBMS: (\w+)", out)
    print("KALI: INJECTION_TYPES %d" % len(found))
    for t in found:
        print("KALI: TECHNIQUE %s" % t)
    print("KALI: DBMS %s" % (m.group(1) if m else "unknown"))
    print("KALI: VULNERABLE %s" % ("yes" if found else "no"))
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
