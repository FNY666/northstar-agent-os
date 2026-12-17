#!/usr/bin/env python3
"""HEX -- PWN/CRYPTO/FORENSICS HELPERS (slice 40, 2026-12-17).

Gap batch from real CyLab play: format-string positional parsing,
win/leave saved-rbp offset math, SSTI deleted-char construction,
pcapng magic + resume size check, DHT stats by source/type, Python
disassembly order, RSA factor verification p*q=n, chunked OCR plan,
exact-check mismatch early-switch signal.  Deterministic, evidence
returning, no guessing.
"""
import json
import re
import struct
import sys
from collections import Counter


def fmt_positions(payload):
    """Parse %N$s / %N$x positional format specifiers precisely."""
    return [{"pos": int(m.group(1)), "conv": m.group(2)}
            for m in re.finditer(r"%(\d+)\$([a-zA-Z])", payload)]


def leave_offset(saved_rbp, win_addr, word=8):
    """Offset from buffer start to saved RIP via leave;ret pivot."""
    return {"rbp_offset": saved_rbp, "rip_offset": saved_rbp + word,
            "win_addr": win_addr,
            "payload_len": saved_rbp + word + word}


def ssti_deleted_chars(template, deleted):
    """Rebuild SSTI payload avoiding deleted substrings by nesting."""
    payload = template
    for bad in deleted:
        if bad in payload and len(bad) > 1:
            mid = len(bad) // 2
            payload = payload.replace(bad, bad[:mid] + bad + bad[mid:])
    return {"payload": payload,
            "still_contains": [b for b in deleted
                               if b in payload and len(b) > 1]}


def pcapng_check(header_bytes, expected_size, actual_size):
    magic = header_bytes[:4] == b"\x0a\x0d\x0d\x0a"
    return {"pcapng": magic, "size_ok": expected_size == actual_size,
            "resume_from": actual_size if actual_size < expected_size
            else None}


def dht_stats(queries):
    """queries: [{src, type}] -> counts by source and type."""
    return {"by_src": dict(Counter(q["src"] for q in queries)),
            "by_type": dict(Counter(q["type"] for q in queries))}


def rsa_verify(n, p, q):
    return {"valid": p * q == n, "n": n, "p": p, "q": q}


def ocr_chunks(total_bytes, chunk=4_000_000):
    return [{"offset": i, "length": min(chunk, total_bytes - i)}
            for i in range(0, total_bytes, chunk)]


def exact_mismatch_switch(attempts, limit=3):
    """Old challenge exact-check keeps failing: switch early."""
    return {"switch": attempts >= limit, "attempts": attempts}


def main(argv):
    print(json.dumps(fmt_positions(argv[1] if len(argv) > 1 else ""),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
