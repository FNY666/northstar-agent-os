#!/usr/bin/env python3
"""HEX -- FIRMWARE + PCAP HELPERS (slice 47, 2026-12-18).

Hackerverse prep: magic identification, entropy, strings triage,
pcap protocol summary parsing.  Pure parsing, tools run isolated.
"""
import math
import re
from collections import Counter

MAGICS = [(b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"),
          (b"\x7fELF", "elf"), (b"hsqs", "squashfs"),
          (b"\x85\x19", "jffs2"), (b"UBI#", "ubi")]


def identify(data):
    for magic, name in MAGICS:
        if data.startswith(magic):
            return name
    return "unknown"


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def strings_triage(data, min_len=6):
    found = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    return [s.decode() for s in found
            if any(k in s.lower() for k in
                   (b"pass", b"admin", b"flag", b"key", b"http"))]


def pcap_summary(lines):
    protos = Counter()
    for line in lines:
        for p in ("TCP", "UDP", "HTTP", "DNS", "MQTT", "Modbus"):
            if p in line:
                protos[p] += 1
    return dict(protos)
