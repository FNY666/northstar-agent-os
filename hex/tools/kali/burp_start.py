#!/usr/bin/env python3
"""Hex -- Burp Suite launcher / liveness check.

Purpose: start Burp Suite (web proxy / interceptor) and confirm the
process stays alive.  Burp is a GUI tool; on the dorm PC it runs under
WSLg (DISPLAY=:0).  There is no headless mode -- this wrapper only
proves the binary launches and the JVM stays up, it does not drive
the GUI.

Kali evidence (C:\\kali-test.log, TEST 9, 2026-12-04):
  burpsuite (java -jar /usr/share/burpsuite/burpsuite.jar),
  `timeout 120 burpsuite` under DISPLAY=:0: process alive after 60s
  (pid 51991, java child 51992).  No CLI version flag exists.

Usage:
  python3 burp_start.py [--wait N] [--no-gui-check]
  Default waits 30s and reports whether the burpsuite/java process
  is still alive, then kills it.  --wait sets the observation window.
  The check requires a DISPLAY (WSLg on the dorm PC); without one
  it reports BINARY_PRESENT and skips the liveness probe.

Exit: 0 = process stayed alive (or binary present when no DISPLAY);
      1 = process died / not found; 2 = bad usage; 127 = burpsuite
      missing.
"""
import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import require_binary


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex burpsuite wrapper")
    ap.add_argument("--wait", type=int, default=30,
                    help="seconds to observe the process (default 30)")
    args = ap.parse_args(argv)
    burp = require_binary("burpsuite")
    print("KALI: BINARY %s" % burp)

    if not os.environ.get("DISPLAY"):
        print("KALI: NO_DISPLAY (WSLg not available; liveness probe skipped)")
        print("KALI: BINARY_PRESENT yes")
        return 0

    proc = subprocess.Popen([burp], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(args.wait)
    alive = _alive(proc.pid)
    print("KALI: ALIVE %s (pid %d, waited %ds)"
          % ("yes" if alive else "no", proc.pid, args.wait))
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    return 0 if alive else 1


if __name__ == "__main__":
    sys.exit(main())
