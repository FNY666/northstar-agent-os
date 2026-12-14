#!/usr/bin/env python3
"""Hex -- Metasploit module-search wrapper.

Purpose: search the Metasploit module database (exploits, auxiliaries,
payloads) by keyword, e.g. for a CVE or a service.
Kali evidence (C:\\kali-test.log, TEST 8, 2026-12-04):
  metasploit-framework 6.5.3-dev, `msfconsole -q -x
  "search ms17-010; exit"` returned 29 modules, including
  exploit/windows/smb/ms17_010_eternalblue,
  auxiliary/admin/smb/ms17_010_command,
  auxiliary/scanner/smb/smb_ms17_010,
  exploit/windows/smb/smb_doublepulsar_rce.

Usage:
  python3 msf_search.py <keyword> [--type exploit|auxiliary|payload]
  Default runs `msfconsole -q -x "search <keyword>; exit"`, the exact
  template verified in the Kali test.  msfconsole startup is slow
  (tens of seconds); the wrapper allows up to 10 minutes.

Exit: 0 = at least one module found; 1 = none found / tool error;
      2 = bad usage; 127 = msfconsole missing.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex metasploit wrapper")
    ap.add_argument("keyword", help="search keyword, e.g. ms17-010")
    ap.add_argument("--type", default=None,
                    help="module type filter: exploit, auxiliary, payload")
    args = ap.parse_args(argv)
    msf = require_binary("msfconsole")

    query = args.keyword
    if args.type:
        query = "type:%s %s" % (args.type, args.keyword)
    cmd = [msf, "-q", "-x", "search %s; exit" % query]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    modules = []
    for l in out.splitlines():
        m = re.match(r"^\s*\d+\s+(exploit|auxiliary|payload|encoder|nop|post)/\S+",
                     l)
        if m:
            modules.append(l.strip()[:160])
    # also accept the "N modules" summary if present
    m2 = re.search(r"(\d+)\s+modules?", out)
    print("KALI: MODULES %d" % len(modules))
    for mod in modules[:30]:
        print("KALI: MODULE %s" % mod)
    return 0 if modules else 1


if __name__ == "__main__":
    sys.exit(main())
