#!/usr/bin/env python3
"""Run static-evidence behavior simulators as isolated subprocesses."""
import base64
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIMS = ROOT / "work" / "sims"


def rollout(simulator, ciphertext_b64, timeout=5):
    """Call the simulator CLI with one base64 ciphertext; return plaintext bytes."""
    proc = subprocess.run(
        [sys.executable, "-I", str(SIMS / simulator / "simulator.py"), ciphertext_b64],
        cwd="/", env={"PATH": os.defpath, "PYTHONIOENCODING": "utf-8"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    if proc.returncode:
        raise RuntimeError("simulator failed: " + proc.stderr.decode("utf-8", "replace"))
    return base64.b64decode(proc.stdout.strip(), validate=True)


def evaluate(simulator, vectors):
    """Score held-out {ciphertext, plaintext} base64 vectors."""
    records = []
    for vector in vectors:
        got = rollout(simulator, vector["ciphertext"])
        expected = base64.b64decode(vector["plaintext"], validate=True)
        records.append({"match": got == expected, "expected_bytes": len(expected),
                        "actual_bytes": len(got)})
    return {"passed": sum(r["match"] for r in records), "total": len(records),
            "records": records}


def versions(simulator):
    return json.loads((SIMS / simulator / "versions.json").read_text())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: behavior_sim.py SIMULATOR CIPHERTEXT_BASE64")
    sys.stdout.buffer.write(rollout(sys.argv[1], sys.argv[2]))
