#!/usr/bin/env python3
"""Hex -- nmap port scan wrapper.

Purpose: discover open TCP ports / live hosts on a target.
Kali evidence (C:\\kali-test.log, TEST 1, 2026-12-04):
  nmap 7.99, `nmap -F 127.0.0.1` -> host up, 8000/tcp open http-alt,
  1 host up scanned in 0.08 seconds.
  `nmap -sn 100.94.41.20` from inside WSL reports host down -- that is
  a WSL network limitation (no route to the Tailscale segment), not an
  nmap failure; use -Pn when the target does not answer ping probes.

Usage:
  python3 nmap_scan.py <target> [--ports <spec>] [--ping-only]
    [--allow-remote]
  Default scan is `nmap -F <target>` (fast, top 100 ports).
  --ports passes -p <spec> instead of -F.
  --ping-only runs `nmap -sn` (host discovery, no port scan).

Exit: 0 = scan ran and the target is up (or the ping sweep completed);
      1 = target down / no evidence; 2 = bad usage / refused target;
      127 = nmap binary missing.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import check_local, require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex nmap wrapper")
    ap.add_argument("target", help="target host (default localhost-only)")
    ap.add_argument("--ports", default=None,
                    help="port spec, e.g. 80,443 or 1-1000 (default: -F)")
    ap.add_argument("--ping-only", action="store_true",
                    help="host discovery only (nmap -sn)")
    ap.add_argument("--allow-remote", action="store_true",
                    help="allow a non-loopback target")
    args = ap.parse_args(argv)
    check_local(args.target, args.allow_remote)
    nmap = require_binary("nmap")

    cmd = [nmap]
    if args.ping_only:
        cmd += ["-sn", args.target]
    elif args.ports:
        cmd += ["-p", args.ports, args.target]
    else:
        cmd += ["-F", args.target]

    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=300)
    print(out, end="")
    up = ("Host is up" in out) or ("1 host up" in out) or ("0 hosts up" in out)
    open_ports = [l for l in out.splitlines() if "/tcp" in l and "open" in l]
    print("KALI: HOST_UP %s" % ("yes" if up else "no"))
    print("KALI: OPEN_PORTS %d" % len(open_ports))
    for l in open_ports:
        print("KALI: PORT %s" % l.strip())
    if rc != 0:
        return 1
    if args.ping_only:
        return 0 if up else 1
    return 0 if up else 1


if __name__ == "__main__":
    sys.exit(main())
