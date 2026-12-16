#!/usr/bin/env python3
"""Build the Task 34 M9 mutant in a SCRATCH directory. The original os/scripts/t34 is never written.

M9 = the single `BEGIN IMMEDIATE` in t34._begin becomes `BEGIN DEFERRED`. This is the same mutation
as scripts/t34/mutate.py (M9). The anchor must match exactly once.

Usage: make_m9.py [DEST]    (default /var/tmp/t39/m9; original copied to /var/tmp/t39/orig)
"""
import hashlib
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.abspath(os.path.join(HERE, "..", "t34"))
DEST = sys.argv[1] if len(sys.argv) > 1 else "/var/tmp/t39/m9"
ORIG_COPY = "/var/tmp/t39/orig"
ANCHOR = 'c.execute("BEGIN IMMEDIATE")'
MUTANT = 'c.execute("BEGIN DEFERRED")'


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


before = sha(os.path.join(SRC, "t34.py"))
text = open(os.path.join(SRC, "t34.py")).read()
n = text.count(ANCHOR)
if n != 1:
    raise SystemExit("anchor matched %d times, expected 1" % n)
for d in (DEST, ORIG_COPY):
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(SRC, d, ignore=shutil.ignore_patterns("__pycache__"))
with open(os.path.join(DEST, "t34.py"), "w") as f:
    f.write(text.replace(ANCHOR, MUTANT))
after = sha(os.path.join(SRC, "t34.py"))
print("original_sha256=%s" % before)
print("unchanged_after=%s" % (before == after))
print("mutant_sha256=%s" % sha(os.path.join(DEST, "t34.py")))
print("mutant_dir=%s orig_copy_dir=%s" % (DEST, ORIG_COPY))
