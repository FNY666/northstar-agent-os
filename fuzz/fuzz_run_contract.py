#!/usr/bin/env python3
"""ClusterFuzzLite / Atheris target for Northstar's untrusted-input parsers.

Real entry points under test (no product behaviour is changed):
  * components/northstar-run-contract/contract.py::decode_run_request
    (one JSON line from an untrusted caller -> validated run request)
  * components/northstar-run-contract/audit.py::iter_ndjson
    (NDJSON audit feed lines -> validated records; ValueError is the
    documented loud-failure path, anything else is a crash)

Invariants asserted here (a violation is a fuzz finding):
  * decode_run_request never raises and never returns ok=True for a
    request that validate_run_request rejects.
  * iter_ndjson only ever raises ValueError on damaged input.

Run modes:
  * Under ClusterFuzzLite/Atheris: normal libFuzzer entry point.
  * Standalone (no atheris installed): `python3 fuzz_run_contract.py
    --standalone [seconds]` mutates the seed corpus in-process for a
    bounded time and prints exec count; used for the first local run.
"""
from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (
    os.path.join(_HERE, "..", "components", "northstar-run-contract"),
    os.path.join(_HERE, "components", "northstar-run-contract"),
    _HERE,
):
    if os.path.isfile(os.path.join(_candidate, "contract.py")):
        sys.path.insert(0, os.path.normpath(_candidate))
        break

import audit  # noqa: E402
import contract  # noqa: E402

MAX_INPUT = 65_536


def test_one_input(data: bytes) -> None:
    if len(data) > MAX_INPUT:
        data = data[:MAX_INPUT]
    text = data.decode("utf-8", errors="replace")

    value, validation = contract.decode_run_request(text)
    if validation.ok:
        assert value is not None
        assert contract.validate_run_request(value).ok

    try:
        for _record in audit.iter_ndjson(text.splitlines()):
            pass
    except ValueError:
        pass  # documented loud failure on a damaged audit line


def _standalone(seconds: float) -> int:
    import random
    import time

    corpus_dir = os.path.join(_HERE, "corpus")
    seeds: list[bytes] = []
    if os.path.isdir(corpus_dir):
        for name in sorted(os.listdir(corpus_dir)):
            with open(os.path.join(corpus_dir, name), "rb") as fh:
                seeds.append(fh.read())
    if not seeds:
        seeds = [b"{}"]
    rng = random.Random(20261213)
    deadline = time.monotonic() + seconds
    execs = 0
    crashes = 0
    while time.monotonic() < deadline:
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 16)):
            if not data:
                break
            op = rng.randrange(4)
            pos = rng.randrange(len(data))
            if op == 0:
                data[pos] = rng.randrange(256)
            elif op == 1:
                del data[pos]
            elif op == 2:
                data.insert(pos, rng.randrange(256))
            else:
                data[pos:pos] = rng.choice(seeds)[: rng.randint(1, 64)]
        try:
            test_one_input(bytes(data))
        except Exception as exc:  # noqa: BLE001 - a crash is the finding
            crashes += 1
            path = os.path.join(_HERE, f"crash-{crashes}.bin")
            with open(path, "wb") as fh:
                fh.write(bytes(data))
            print(f"CRASH {type(exc).__name__}: {exc} input saved to {path}")
        execs += 1
    print(f"standalone fuzz: {execs} execs in {seconds:.0f}s, {crashes} crashes")
    return 1 if crashes else 0


def main() -> int:
    if "--standalone" in sys.argv:
        idx = sys.argv.index("--standalone")
        seconds = float(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else 60.0
        return _standalone(seconds)
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
