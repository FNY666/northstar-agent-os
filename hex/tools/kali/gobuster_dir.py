#!/usr/bin/env python3
"""Hex -- Gobuster directory-enumeration wrapper.

Purpose: brute-force hidden directories / files on a web server.
Kali evidence (C:\\kali-test.log, TEST 6, 2026-12-04):
  gobuster 3.8.2, `gobuster dir -u http://127.0.0.1:8000/
  -w dirlist.txt --no-error` found:
    index.html (Status: 200), admin (Status: 301 -> /admin/),
    backup.zip (Status: 200).

Usage:
  python3 gobuster_dir.py <url> <wordlist> [--allow-remote]
  Default is `gobuster dir` with --no-error, the exact template
  verified in the Kali test.

Exit: 0 = at least one path found; 1 = none found / tool error;
      2 = bad usage / refused target; 127 = gobuster missing.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import check_local, require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex gobuster wrapper")
    ap.add_argument("url", help="base URL, e.g. http://127.0.0.1:8000/")
    ap.add_argument("wordlist", help="directory wordlist file")
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args(argv)
    host = re.sub(r"^https?://", "", args.url).split("/")[0].split(":")[0]
    check_local(host, args.allow_remote)
    gobuster = require_binary("gobuster")

    cmd = [gobuster, "dir", "-u", args.url, "-w", args.wordlist,
           "--no-error"]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    found = []
    for l in out.splitlines():
        m = re.match(r"^(\S+)\s+\(Status: (\d+)\)", l.strip())
        if m:
            found.append((m.group(1), m.group(2)))
    print("KALI: FOUND %d" % len(found))
    for path, status in found:
        print("KALI: PATH %s %s" % (path, status))
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
