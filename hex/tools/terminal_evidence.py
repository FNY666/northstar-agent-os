#!/usr/bin/env python3
"""HEX -- TERMINAL EVIDENCE: text capture instead of screenshots.

Range-gap slice 23 (2026-12-16): terminal output was screenshot+OCR,
error-prone.  This runs a command (argv, no shell), captures stdout /
stderr / exit code as text, hashes the bundle, and exports it as
evidence.  Exit 0 with empty output is recorded as observed-empty,
never as success.
"""
import hashlib
import json
import subprocess
import sys


def capture(argv, timeout=30, cwd=None):
    if not argv or not isinstance(argv, list):
        raise ValueError("argv list required, no shell strings")
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, cwd=cwd)
        out, err, code = proc.stdout, proc.stderr, proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) \
            else (exc.stdout or "")
        err = exc.stderr.decode() if isinstance(exc.stderr, bytes) \
            else (exc.stderr or "")
        code, timed_out = None, True
    bundle = {"argv": argv, "exit_code": code, "stdout": out,
              "stderr": err, "timed_out": timed_out,
              "observed_empty": code == 0 and not out.strip()}
    bundle["sha256"] = hashlib.sha256(json.dumps(
        bundle, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return bundle


def verify(bundle):
    body = {k: v for k, v in bundle.items() if k != "sha256"}
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest() == bundle.get("sha256")


def main(argv):
    if len(argv) < 2:
        print("usage: terminal_evidence.py -- cmd [args]", file=sys.stderr)
        return 2
    args = argv[2:] if argv[1] == "--" else argv[1:]
    print(json.dumps(capture(args), ensure_ascii=False, indent=1,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
