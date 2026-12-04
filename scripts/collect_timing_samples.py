#!/usr/bin/env python3
"""Collect timing samples for the user-enumeration oracle, for offline study.

This is a measurement tool, not a gate. It drives the loopback range the same
way the attack engine does and records the raw per-request durations for a
known and an unknown user, so that a judge can be chosen against real
samples instead of against intuition.

Usage:
    collect_timing_samples.py --rounds 12 --output samples.json

The output holds, per round and per range mode, the raw durations of the
known-user and unknown-user logins in both sampling orders.

What the measurements showed, so the tool is not re-run to rediscover it: on
an idle runner the two sides separate (the known user costs about 1.2ms
against about 0.5ms) and the ratio of medians stays between 0.79 and 1.24 on
the patched range and between 1.97 and 3.06 on the vulnerable one. Under load
the separation disappears: with one busy loop both sides sit around 57ms and
spread over 36ms to 78ms, which buries the 0.7ms the vulnerability adds, and
the vulnerable range then falls entirely below any useful threshold. The
signal is the server's extra work; the noise is the client's round trip, and
under load the round trip is queueing. Passing --load reproduces that.
"""

import argparse
import json
import os
import sys
import threading
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME = REPO_ROOT / "components" / "northstar-agent-runtime"
sys.path.insert(0, str(RUNTIME))

from attack_engine import _Transport  # noqa: E402
from loopback_range import LoopbackRange  # noqa: E402

KNOWN_USER = "ada"
UNKNOWN_USER = "nobody"
PAIRS = 7


def _login(transport, username):
    response = transport.fetch(
        "/login", method="POST", data={"username": username, "password": "wrong-password"}
    )
    return response.elapsed_s


def sample_interleaved(transport):
    known, unknown = [], []
    for _ in range(PAIRS):
        known.append(_login(transport, KNOWN_USER))
        unknown.append(_login(transport, UNKNOWN_USER))
    return known, unknown


def sample_block(transport):
    known = [_login(transport, KNOWN_USER) for _ in range(PAIRS)]
    unknown = [_login(transport, UNKNOWN_USER) for _ in range(PAIRS)]
    return known, unknown


def _spin():
    """A busy loop, so the measurement can be taken under CPU pressure."""
    while True:
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--load",
        type=int,
        default=0,
        help="number of busy loops to run alongside the measurement",
    )
    args = parser.parse_args()

    loaders = []
    for _ in range(args.load):
        loaders.append(threading.Thread(target=_spin, daemon=True))
    for loader in loaders:
        loader.start()

    result = {"patched": [], "vulnerable": []}
    for target in ("patched", "vulnerable"):
        with LoopbackRange(target) as range_:
            for _ in range(args.rounds):
                # A fresh transport per round: the request ceiling is a per
                # transport guard, and one long run would hit it long before
                # the samples are worth anything.
                transport = _Transport(range_.base_url)
                inter_known, inter_unknown = sample_interleaved(transport)
                block_known, block_unknown = sample_block(transport)
                result[target].append(
                    {
                        "interleaved": {"known": inter_known, "unknown": inter_unknown},
                        "block": {"known": block_known, "unknown": block_unknown},
                    }
                )

    payload = {
        "rounds": args.rounds,
        "pairs": PAIRS,
        "machine": os.uname().machine if hasattr(os, "uname") else "unknown",
        "samples": result,
    }
    Path(args.output).write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
