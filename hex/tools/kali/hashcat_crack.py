#!/usr/bin/env python3
"""Hex -- hashcat password-cracking wrapper.

Purpose: crack a password hash with a wordlist (dictionary attack).
Kali evidence (C:\\kali-test.log, TEST 3, 2026-12-04):
  hashcat v7.1.2, `hashcat -m 0 -a 0 hash_md5.txt wordlist.txt` then
  `--show` returned `5f4dcc3b5aa765d61d8327deb882cf99:password`
  (MD5("password"), wordlist contained password/test123/qwerty/...).

Usage:
  python3 hashcat_crack.py <hashfile> <wordlist> [--mode N]
    [--allow-remote]
  Default mode is 0 (MD5), attack mode 0 (straight dictionary),
  the exact template verified in the Kali test.

Exit: 0 = at least one hash cracked; 1 = none cracked / tool error;
      2 = bad usage; 127 = hashcat missing.
"""
import argparse
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex hashcat wrapper")
    ap.add_argument("hashfile", help="file with one hash per line")
    ap.add_argument("wordlist", help="wordlist file")
    ap.add_argument("--mode", default="0", help="hash type (default 0 = MD5)")
    args = ap.parse_args(argv)
    hashcat = require_binary("hashcat")

    pot = os.path.join(tempfile.mkdtemp(prefix="hex-hashcat-"), "pot")
    cmd = [hashcat, "-m", args.mode, "-a", "0", args.hashfile,
           args.wordlist, "--potfile-path", pot, "--quiet"]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=600)
    print(out, end="")
    show = [hashcat, "-m", args.mode, args.hashfile, "--show",
            "--potfile-path", pot]
    rc2, out2 = run_tool(show, timeout=120)
    print(out2, end="")
    cracked = [l.strip() for l in out2.splitlines()
               if l.strip() and ":" in l and not l.startswith("hashcat")]
    print("KALI: CRACKED %d" % len(cracked))
    for l in cracked:
        print("KALI: HASH %s" % l)
    return 0 if cracked else 1


if __name__ == "__main__":
    sys.exit(main())
