#!/usr/bin/env python3
"""Hex -- Nikto web-vulnerability scanner wrapper.

Purpose: scan a web server for known issues (outdated software,
missing security headers, admin pages, dangerous files).
Kali evidence (C:\\kali-test.log, TEST 7, 2026-12-04):
  nikto 2.6.1, `nikto -h http://127.0.0.1:8000/` in 9 seconds,
  8142 requests, 9 items reported:
    SimpleHTTP/0.6 outdated; 5 missing security headers
    (x-content-type-options, strict-transport-security,
    referrer-policy, permissions-policy, content-security-policy);
    /admin/index.html admin page found; X-Frame-Options deprecated;
    X-Content-Type-Options not set.

Usage:
  python3 nikto_scan.py <url> [--tuning N] [--allow-remote]
  Default is `nikto -h <url>`, the exact template verified in Kali.
  --tuning N passes `-Tuning N` (e.g. 1 = interesting files /
  misconfiguration only).  The regression suite uses Tuning 1
  because the full scan is slow under load (it exceeded 600s on the
  dorm PC while GOAD work was running, vs 9s in the Kali functional
  test); Tuning 1 finishes in ~3s and still reports the security
  header findings.

Exit: 0 = scan completed and at least one finding reported;
      1 = no findings / tool error; 2 = bad usage / refused target;
      127 = nikto missing.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import check_local, require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex nikto wrapper")
    ap.add_argument("url", help="target URL, e.g. http://127.0.0.1:8000/")
    ap.add_argument("--tuning", default=None,
                    help="nikto -Tuning value, e.g. 1 (default: full scan)")
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args(argv)
    host = re.sub(r"^https?://", "", args.url).split("/")[0].split(":")[0]
    check_local(host, args.allow_remote)
    nikto = require_binary("nikto")

    cmd = [nikto, "-h", args.url]
    if args.tuning:
        cmd += ["-Tuning", args.tuning]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    findings = [l.strip() for l in out.splitlines()
                if l.strip().startswith("+ ") and "Target" not in l
                and "Server:" not in l and "Start Time" not in l
                and "End Time" not in l and "requests:" not in l
                and "host(s) tested" not in l]
    # nikto 2.6.1 (Kali) says "9 items reported"; nikto 2.1.5 (140)
    # says "4 item(s) reported".  Match both spellings; fall back to
    # the parsed finding lines if neither matches.
    m = re.search(r"(\d+) items?(\(s\))? reported", out)
    n = int(m.group(1)) if m else len(findings)
    print("KALI: ITEMS %d" % n)
    for f in findings[:20]:
        print("KALI: FINDING %s" % f[:200])
    return 0 if n > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
