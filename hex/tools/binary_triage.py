#!/usr/bin/env python3
"""HEX -- BINARY TRIAGE: reverse-engineering prioritization.

Fusion slice 34 (2026-12-16): binny/chimera-style reverse mechanisms
(mirrors text-only; original implementation) filling the Ghidra gap
without Ghidra itself (advisor HOLD stands): string/entropy/import
triage, interesting-function ranking by sink references, and a
decompiler-agnostic function summary record.  Static only, never
executes the sample.
"""
import hashlib
import json
import math
import re
import sys
from collections import Counter

_SINKS = ("strcpy", "strcat", "sprintf", "gets", "system", "popen",
          "exec", "memcpy", "alloca", "scanf")
_STRING = re.compile(rb"[\x20-\x7e]{6,}")


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total)
                for c in counts.values())


def triage(data):
    strings = [s.decode() for s in _STRING.findall(data)]
    sink_hits = sorted({sink for sink in _SINKS
                        if any(sink in s for s in strings)})
    urls = [s for s in strings if "http" in s][:20]
    return {"sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data), "entropy": round(entropy(data), 3),
            "packed_likely": entropy(data) > 7.2,
            "strings": len(strings), "sink_hits": sink_hits,
            "urls": urls}


def rank_functions(functions):
    """functions: [{name, calls:[...], size}]; rank by sink refs."""
    ranked = []
    for fn in functions:
        score = sum(3 for c in fn.get("calls", []) if c in _SINKS)
        score += 1 if fn.get("size", 0) > 2000 else 0
        ranked.append({"name": fn["name"], "score": score,
                       "sink_calls": [c for c in fn.get("calls", [])
                                      if c in _SINKS]})
    return sorted(ranked, key=lambda r: -r["score"])


def main(argv):
    if len(argv) < 2:
        print("usage: binary_triage.py FILE", file=sys.stderr)
        return 2
    with open(argv[1], "rb") as fh:
        print(json.dumps(triage(fh.read()), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
