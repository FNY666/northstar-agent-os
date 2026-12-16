#!/usr/bin/env python3
"""Task 39 T39-01: reproduce the ORIGINAL Task 34 concurrency test (T34_07) N times against a given
module directory. The test file is the unchanged test_t34.py from that directory.

Usage: repro_t34_07.py MODULE_DIR N OUT.json
Each run is one fresh process of `python3 -m unittest test_t34.T34_07`.
Records: pass/fail, failing message tail, and whether a controller process died with
"database is locked" (an unstructured SQLite error, rc != 0)."""
import json
import os
import subprocess
import sys

mod_dir, n, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
runs = []
for i in range(n):
    p = subprocess.run(
        [sys.executable, "-W", "ignore", "-m", "unittest", "test_t34.T34_07"],
        cwd=mod_dir, capture_output=True, text=True, timeout=600,
    )
    err = p.stderr
    locked = err.count("database is locked")
    status = "PASS" if p.returncode == 0 else "KILLED"
    tail = [ln for ln in err.splitlines() if ln.startswith(("FAIL:", "ERROR:", "AssertionError", "sqlite3."))]
    runs.append({"run": i + 1, "status": status, "rc": p.returncode,
                 "database_is_locked_lines": locked, "tail": tail[:3]})
summary = {
    "module_dir": os.path.abspath(mod_dir),
    "test": "test_t34.T34_07 (unchanged)",
    "runs": n,
    "killed": sum(1 for r in runs if r["status"] == "KILLED"),
    "passed": sum(1 for r in runs if r["status"] == "PASS"),
    "runs_with_lock_error": sum(1 for r in runs if r["database_is_locked_lines"] > 0),
    "details": runs,
}
with open(out, "w") as f:
    json.dump(summary, f, indent=1, sort_keys=True)
print(json.dumps({k: summary[k] for k in ("module_dir", "runs", "killed", "passed", "runs_with_lock_error")}))
