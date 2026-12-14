#!/usr/bin/env python3
"""Hex -- tshark packet-capture wrapper (replaces the Wireshark GUI).

Purpose: capture network traffic to a pcap / print a packet summary.
This is the Hex capture entry point.  It deliberately uses tshark,
NOT the Wireshark GUI, because the GUI does not start under WSLg.

Kali evidence (C:\\kali-test.log, TEST 10, 2026-12-04):
  Wireshark 4.6.6 GUI: FAILED -- "This application failed to start
  because no Qt platform plugin could be initialized", Aborted.
  tshark on the same host: WORKS -- `tshark -i lo -c 4` captured 4
  packets on Loopback (TCP SYN, SYN-ACK, ACK, HTTP GET /) while
  curl hit the local fixtures.  `wireshark --version` itself works;
  only the GUI is broken.

Usage:
  python3 tshark_capture.py [--iface IFACE] [--count N] [--filter F]
    [--out FILE] [--duration S]
  Default: interface lo, count 4, no filter -- the exact template
  verified in the Kali test.  --out writes a pcap file; without it
  the capture is printed to stdout.  --duration caps the capture
  time (tshark -a duration:S).

Exit: 0 = at least one packet captured; 1 = none captured / tool
      error; 2 = bad usage; 127 = tshark missing.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import require_binary, run_tool


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex tshark wrapper")
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--count", type=int, default=4)
    ap.add_argument("--filter", default=None, help="capture filter, e.g. tcp")
    ap.add_argument("--out", default=None, help="write pcap to FILE")
    ap.add_argument("--duration", type=int, default=25,
                    help="max capture seconds (default 25)")
    args = ap.parse_args(argv)
    tshark = require_binary("tshark")

    cmd = [tshark, "-i", args.iface, "-c", str(args.count),
           "-a", "duration:%d" % args.duration]
    if args.filter:
        cmd += ["-f", args.filter]
    if args.out:
        cmd += ["-w", args.out]
    print("KALI: CMD %s" % " ".join(cmd))
    rc, out = run_tool(cmd, timeout=args.duration + 120)
    print(out, end="")
    pkts = re.findall(r"^\s*\d+\s+[\d.]+", out, re.M)
    m = re.search(r"(\d+) packets captured", out)
    n = int(m.group(1)) if m else len(pkts)
    print("KALI: PACKETS %d" % n)
    if args.out and os.path.exists(args.out):
        print("KALI: PCAP %s (%d bytes)" % (args.out,
                                            os.path.getsize(args.out)))
    return 0 if n > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
