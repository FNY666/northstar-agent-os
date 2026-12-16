#!/usr/bin/env python3
"""Task 38 mutation check. Each mutant is applied to a SCRATCH COPY of the t38 directory under
/var/tmp/t38mut, never to the originals. The original rsv.py is hashed before and after the run.
A mutant is KILLED when test_t38.py exits non-zero on it. Every anchor must match exactly once."""
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "rsv.py")
WORK = "/var/tmp/t38mut"
WORLDS = "/var/tmp/t38x"

MUTANTS = {
    "M1_no_fence_recheck_at_consume": (
        "        if token < epoch:  # fence re-verified inside the atomic boundary\n",
        "        if False:\n"),
    "M2_no_fence_check_at_reserve": (
        "        if token < _epoch(c):\n            _rb(c)\n            return _rej(\"STALE_TOKEN\")\n        row = c.execute(\"SELECT eid,ehash,token,state",
        "        if False:\n            _rb(c)\n            return _rej(\"STALE_TOKEN\")\n        row = c.execute(\"SELECT eid,ehash,token,state"),
    "M3_advance_does_not_invalidate": (
        "\"UPDATE reservations SET state='INVALIDATED' WHERE state='RESERVED' AND token<?\", (new,)",
        "\"UPDATE reservations SET state='INVALIDATED' WHERE state='RESERVED' AND token<? AND 0\", (new,)"),
    "M4_no_expiry_check_at_consume": (
        "        if now > expires:\n            _rb(c)\n            return _rej(\"EXPIRED\")\n",
        ""),
    "M5_no_expiry_check_at_reclaim": (
        "now <= row[1]:", "False:"),
    "M6_mutation_before_fence_read": (
        "        epoch = _epoch(c)\n        if token < epoch:",
        "        epoch = _epoch(c) if False else token\n        if token < epoch:"),
    "M7_commit_before_mutation": (
        "        c.execute(\"INSERT INTO mutations(eid,payload,rid) VALUES(?,?,?)\", (eid, ehash, rid))\n        c.execute(\n            \"UPDATE reservations SET state='CONSUMED', epoch_at_consume=?, consumed_at=? WHERE rid=?\",\n            (epoch, now, rid),\n        )\n        yield \"written\"\n        if hook is not None:\n            hook(\"before_commit\")  # fault-injection point, inside the atomic boundary\n        c.execute(\"COMMIT\")\n",
        "        c.execute(\"UPDATE reservations SET state='CONSUMED', epoch_at_consume=?, consumed_at=? WHERE rid=?\", (epoch, now, rid))\n        c.execute(\"COMMIT\")\n        c.execute(\"BEGIN IMMEDIATE\")\n        c.execute(\"INSERT INTO mutations(eid,payload,rid) VALUES(?,?,?)\", (eid, ehash, rid))\n        yield \"written\"\n        if hook is not None:\n            hook(\"before_commit\")\n        c.execute(\"COMMIT\")\n"),
    "M8_no_consumption_record": (
        "        c.execute(\n            \"UPDATE reservations SET state='CONSUMED', epoch_at_consume=?, consumed_at=? WHERE rid=?\",\n            (epoch, now, rid),\n        )\n        yield \"written\"",
        "        yield \"written\""),
    "M9_begin_deferred": (
        "BEGIN_MODE = \"IMMEDIATE\"", "BEGIN_MODE = \"DEFERRED\""),
    "M10_replay_not_recognised": (
        "        if state == \"CONSUMED\":\n", "        if state == \"CONSUMED\" and False:\n"),
    "M11_revoke_ignores_lock_contention": (
        "def advance_epoch(c, new):\n    \"\"\"Raise the fence and invalidate every RESERVED reservation below it, in one transaction.\"\"\"\n    try:\n        c.execute(f\"BEGIN {BEGIN_MODE}\")\n    except sqlite3.OperationalError:\n        return _rej(\"CONTENTION\")",
        "def advance_epoch(c, new):\n    \"\"\"Raise the fence and invalidate every RESERVED reservation below it, in one transaction.\"\"\"\n    try:\n        c.execute(f\"BEGIN {BEGIN_MODE}\")\n    except sqlite3.OperationalError:\n        c.execute(\"UPDATE epoch SET value=? WHERE id=1\", (new,))\n        return (\"ADVANCED\", -1)"),
}


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def run_suite(dirpath):
    env = dict(os.environ, T38_EVIDENCE="/dev/null")
    p = subprocess.run([sys.executable, "-W", "ignore", os.path.join(dirpath, "test_t38.py")],
                       capture_output=True, text=True, env=env, timeout=900, cwd=dirpath)
    tail = (p.stderr or "").strip().splitlines()[-1:] if p.stderr else []
    return p.returncode, tail


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else None
    before = sha(SRC)
    results = []
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    for name, (old, new) in MUTANTS.items():
        d = os.path.join(WORK, name)
        shutil.copytree(HERE, d, ignore=shutil.ignore_patterns("__pycache__", "mutate_t38.py"))
        target = os.path.join(d, "rsv.py")
        src = open(target).read()
        n = src.count(old)
        if n != 1:
            results.append({"mutant": name, "status": "ANCHOR_ERROR", "matches": n})
            continue
        open(target, "w").write(src.replace(old, new))
        rc, tail = run_suite(d)
        results.append({"mutant": name, "status": "KILLED" if rc != 0 else "SURVIVED",
                        "rc": rc, "last_line": tail[0] if tail else ""})
    after = sha(SRC)
    shutil.rmtree(WORK, ignore_errors=True)
    summary = {
        "original_rsv_sha256_before": before,
        "original_rsv_sha256_after": after,
        "original_restored_bit_for_bit": before == after,
        "killed": sum(r["status"] == "KILLED" for r in results),
        "total": len(results),
        "results": results,
    }
    print(json.dumps(summary, indent=1))
    if out_path:
        with open(out_path, "w") as f:
            json.dump(summary, f, indent=1)


if __name__ == "__main__":
    main()
