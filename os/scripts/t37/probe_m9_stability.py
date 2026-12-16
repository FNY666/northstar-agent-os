#!/usr/bin/env python3
"""Stability probe for mutant M9 (BEGIN DEFERRED instead of BEGIN IMMEDIATE) in t34.py.
The mutant was SURVIVED in the Task 34 run and KILLED in the Task 37 run. This runs the
concurrency test N times on the mutant to measure whether the kill is deterministic.
Scratch copy only; the original t34.py is never modified."""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5
work = tempfile.mkdtemp(prefix="m9probe_", dir="/var/tmp")
os.makedirs(os.path.join(work, "t34"))
os.makedirs(os.path.join(work, "t37"))
src = os.path.join(work, "t34", "t34.py")
shutil.copy(os.path.join(HERE, "..", "t34", "t34.py"), src)
shutil.copy(os.path.join(HERE, "..", "t34", "test_t34.py"), os.path.join(work, "t34", "test_t34.py"))
shutil.copy(os.path.join(HERE, "..", "t34", "controller_cli.py"), os.path.join(work, "t34", "controller_cli.py"))
text = open(src).read()
old = 'c.execute("BEGIN IMMEDIATE")'
assert text.count(old) == 1, text.count(old)
open(src, "w").write(text.replace(old, 'c.execute("BEGIN DEFERRED")'))

outcomes = []
for i in range(N):
    p = subprocess.run([sys.executable, os.path.join(work, "t34", "test_t34.py")],
                       capture_output=True, text=True, timeout=300, cwd=os.path.join(work, "t34"))
    concurrency = [ln for ln in p.stderr.splitlines() if "test_concurrent" in ln and ln.startswith(("FAIL", "ERROR"))]
    outcomes.append("KILLED" if p.returncode != 0 else "SURVIVED")
    print(f"run {i + 1}: rc={p.returncode} {outcomes[-1]} {concurrency[:1]}")
print("summary:", {k: outcomes.count(k) for k in set(outcomes)})
shutil.rmtree(work)
