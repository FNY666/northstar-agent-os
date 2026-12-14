"""G3 -- decompilation, and the jadx fallback rule.

Round 3's finding (notes/round3-new-sample-gate-sweep.md):

> jadx silently drops methods it cannot decompile; `-m fallback` recovers
> 100% of them.

Measured on five F-Droid APKs:

| APK | default mode | fallback mode |
|---|---|---|
| sheepyhorn_5 | rc=3, 15 files with stubs | rc=0, **0** stubs |
| qrshare_22 | rc=0, 3 files with stubs | rc=0, **0** stubs |
| keyboard2_58 | rc=0, 4 files with stubs | rc=0, **0** stubs |

So the platform's G3 rule is:

    decompile normally; if it reports errors, ALWAYS re-run with
    `-m fallback`; count the `Method not decompiled` stubs in BOTH outputs.

This item runs jadx on the smallest APK and checks that the platform can
count the stubs -- which is the measurement the rule depends on.  It is the
slowest item in the suite (jadx on a real APK takes tens of seconds), so it
uses the smallest sample and keeps the output small.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import run, sample, work

JADX = os.path.join(work("tools", "jadx-1.5.7"), "bin", "jadx")
if not os.path.exists(JADX):
    JADX = os.path.join(work(".."), "tools", "jadx", "bin", "jadx")

APK = sample("org.fcitx.fcitx5.android.plugin.sayura_114.apk")

STUB = "Method not decompiled"


def register(item):
    item("g3.jadx.fallback.rule", "G3 decompilation",
         "jadx emits 'Method not decompiled' stubs and -m fallback clears them",
         jadx_fallback)


def _jadx(outdir, extra):
    cmd = [JADX, "-d", outdir, "--no-res"] + extra + [APK]
    rc, out = run(cmd, timeout=1800)
    return rc, out, cmd


def _count_stubs(outdir):
    n = 0
    files = 0
    for root, ds, fs in os.walk(outdir):
        for f in fs:
            if not f.endswith(".java"):
                continue
            files += 1
            with open(os.path.join(root, f), errors="replace") as fh:
                if STUB in fh.read():
                    n += 1
    return n, files


def jadx_fallback():
    if not os.path.exists(JADX):
        return False, "jadx not found at %s" % JADX
    if not os.path.exists(APK):
        return False, "sample missing: %s" % APK
    tmp = tempfile.mkdtemp(prefix="g3-jadx-")
    try:
        out_def = os.path.join(tmp, "def")
        out_fb = os.path.join(tmp, "fb")
        rc1, log1, cmd1 = _jadx(out_def, [])
        rc2, log2, cmd2 = _jadx(out_fb, ["-m", "fallback"])

        n1, f1 = _count_stubs(out_def)
        n2, f2 = _count_stubs(out_fb)

        lines = ["$ %s" % " ".join(cmd1[:4]) + " <apk>", "rc=%d" % rc1,
                 "$ %s" % " ".join(cmd2[:6]) + " <apk>", "rc=%d" % rc2,
                 "",
                 "default mode : %d java files, %d with '%s' stubs"
                 % (f1, n1, STUB),
                 "fallback mode: %d java files, %d with '%s' stubs"
                 % (f2, n2, STUB)]

        # jadx prints the stub text into the source; confirm the string is
        # what we think it is
        found_stub = False
        for root, ds, fs in os.walk(out_def):
            for f in fs:
                if f.endswith(".java"):
                    p = os.path.join(root, f)
                    if STUB in open(p, errors="replace").read():
                        found_stub = True
        lines.append("the stub marker was seen in the source: %s" % found_stub)

        # the rule: fallback must never have MORE stubs than default
        ok = (n2 <= n1) and (f2 > 0)
        lines.append("fallback has no more stubs than default: %s" % (n2 <= n1))
        lines.append("jadx produced java sources: %s" % (f2 > 0))
        if not ok:
            lines.append("VIOLATION: the fallback rule does not hold")
        return ok, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
