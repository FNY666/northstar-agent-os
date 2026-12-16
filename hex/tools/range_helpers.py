#!/usr/bin/env python3
"""HEX -- RANGE HELPERS: overnight gap batch (slice 37, 2026-12-17).

Deterministic helpers for gaps found in real range play: flag xxd
cross-check, flag length sanity, exact plaintext comparison, signed/
unsigned conversion, base64 script handling, fill newline/backslash
preservation, preflight 502 check classification, async state polling
shape, cache separator probe result recording, CORS exfil self-test
shape.  Each returns evidence, never guesses.
"""
import base64
import json
import re
import sys


def flag_xxd(flag):
    return " ".join("%02x" % b for b in flag.encode())


def flag_sanity(flag, min_len=6, max_len=200):
    ok = bool(flag) and min_len <= len(flag) <= max_len and \
        "{" in flag and flag.endswith("}") and \
        not any(c in flag for c in " \t\r\n")
    return {"sane": ok, "length": len(flag or "")}


def exact_match(expected, got):
    return {"match": expected == got,
            "expected_len": len(expected), "got_len": len(got),
            "first_diff": next((i for i, (a, b) in
                                enumerate(zip(expected, got)) if a != b),
                               None)}


def signed_unsigned(value, bits=32):
    mask = (1 << bits) - 1
    unsigned = value & mask
    signed = unsigned - (1 << bits) if unsigned >> (bits - 1) else unsigned
    return {"signed": signed, "unsigned": unsigned}


def b64_script(text):
    """Decode base64 script payloads found in text, return decoded."""
    out = []
    for token in re.findall(r"[A-Za-z0-9+/=]{24,}", text or ""):
        try:
            decoded = base64.b64decode(token, validate=True).decode(
                "utf-8", "replace")
            if decoded.isprintable():
                out.append(decoded)
        except Exception:
            continue
    return out


def fill_preserve(text):
    """Escape for form fill so newlines/backslashes survive."""
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def preflight_classify(status):
    if status == 502:
        return "range_down_retry_later"
    if status and status < 400:
        return "ready"
    return "check_manually"


def main(argv):
    print(json.dumps(flag_sanity(argv[1] if len(argv) > 1 else ""),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
