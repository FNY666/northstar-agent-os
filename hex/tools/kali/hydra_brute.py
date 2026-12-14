#!/usr/bin/env python3
"""Hex -- Hydra credential-brute-force wrapper.

Purpose: test a login form / Basic Auth with a username + wordlist.
Kali evidence (C:\\kali-test.log, TEST 5, 2026-12-04):
  hydra v9.7, `hydra -l testuser -P wordlist.txt -s 8002 127.0.0.1
  http-get /` against the local Basic Auth fixture found
  `login: testuser  password: test123`, "1 valid password found",
  6 login tries in under a second.

Usage:
  python3 hydra_brute.py <target> <user> <wordlist> [--port N]
    [--service http-get] [--allow-remote]
  Default is http-get on port 8002 (the Kali fixture); pass --port
  and --service for other services (ssh, ftp, http-post-form, ...).

Exit: 0 = at least one valid credential found; 1 = none found /
      tool error; 2 = bad usage / refused target; 127 = hydra missing.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import check_local, require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex hydra wrapper")
    ap.add_argument("target", help="target host (default localhost-only)")
    ap.add_argument("user", help="username to try")
    ap.add_argument("wordlist", help="password wordlist file")
    ap.add_argument("--port", default="8002")
    ap.add_argument("--service", default="http-get",
                    help="hydra service module (default http-get)")
    ap.add_argument("--path", default="/",
                    help="service path (default /)")
    ap.add_argument("--allow-remote", action="store_true")
    args = ap.parse_args(argv)
    check_local(args.target, args.allow_remote)
    hydra = require_binary("hydra")

    cmd = [hydra, "-l", args.user, "-P", args.wordlist,
           "-s", args.port, args.target, args.service, args.path]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    found = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", out)
    m = re.search(r"(\d+) valid password", out)
    print("KALI: VALID %s" % (m.group(1) if m else "0"))
    for u, p in found:
        print("KALI: CREDENTIAL %s:%s" % (u, p))
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
