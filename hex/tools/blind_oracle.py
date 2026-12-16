#!/usr/bin/env python3
"""HEX -- BLIND ORACLE: boolean/time blind extraction automation.

Range-gap slice 25 (2026-12-16): no helper when responses carry no
echo.  Caller supplies an oracle callable(condition)->bool for
boolean mode, or timing samples for time mode; extraction is binary
search per character with a query budget, and every query is counted
so cost is visible.  Authorized targets only; the oracle decides.
"""
import json
import string
import sys

CHARSET = string.printable.strip()


def extract_boolean(oracle, length, charset=CHARSET, budget=10000):
    """oracle(pos, char) -> True when secret[pos] <= char (comparison
    oracle) enabling binary search.  Returns (secret, queries)."""
    chars = sorted(set(charset))
    secret, queries = [], 0
    for pos in range(length):
        lo, hi = 0, len(chars) - 1
        while lo < hi:
            if queries >= budget:
                return "".join(secret), queries
            mid = (lo + hi) // 2
            queries += 1
            if oracle(pos, chars[mid]):
                hi = mid
            else:
                lo = mid + 1
        secret.append(chars[lo])
    return "".join(secret), queries


def classify_timing(samples, threshold):
    """samples: {condition: seconds}; returns {condition: bool}."""
    return {k: v >= threshold for k, v in samples.items()}


def main(argv):
    print(json.dumps({"mode": "library", "charset_size": len(set(CHARSET))},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
