"""G2 -- static triage: secret hunting and the URL allow-list.

Two things about the secret hunter are worth locking in, and one of them
is a bug that was already fixed once:

  * the URL allow-list must not swallow real endpoints -- `schemas.android.com`
    is noise, `example.com` is noise, but a bespoke host is the signal.
  * the S3 pattern must match BOTH forms:

        path style      https://s3[.REGION].amazonaws.com/BUCKET
        virtual host    https://BUCKET.s3[.REGION].amazonaws.com

    The old pattern only matched the virtual-host form, so a path-style S3
    URL was silently missed.

The negative control is the interesting half: a source tree that contains
ONLY allow-listed hosts must produce zero `http-url` hits.
"""
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import run, tool

SECRET_HUNT = tool("secret_hunt.py")


def register(item):
    item("g2.secret.hunt", "G2 static triage",
         "the secret hunter reports hits and counts what it scanned",
         hunt_runs)
    item("g2.secret.allowlist", "G2 static triage",
         "allow-listed hosts produce NO http-url hit (negative control)",
         hunt_allowlist)
    item("g2.secret.s3.both.forms", "G2 static triage",
         "both S3 URL forms are detected",
         hunt_s3_forms)
    item("g2.secret.decompiled.coverage", "G2 static triage",
         "decompiled DIVA credential literal is detected when raw APK strings miss it",
         hunt_decompiled_coverage)


def _hunt(root):
    rc, out = run([sys.executable, SECRET_HUNT, root], timeout=900)
    return rc, out


def hunt_runs():
    if not os.path.exists(SECRET_HUNT):
        return False, "missing %s" % SECRET_HUNT
    root = os.path.join(os.path.dirname(SECRET_HUNT), "..",
                        "work", "samples", "web-mermaid")
    if not os.path.isdir(root):
        return False, "missing source tree %s" % root
    rc, out = _hunt(root)
    lines = ["$ python3 secret_hunt.py %s" % root, "rc=%d" % rc] + \
        out.strip().split("\n")[:25]
    ok = "scanned_lines=" in out and "hits=" in out and rc == 0
    if not ok:
        lines.append("VIOLATION: the hunter did not report its counters")
    return ok, "\n".join(lines)


def hunt_allowlist():
    tmp = tempfile.mkdtemp(prefix="g2-hunt-")
    try:
        with open(os.path.join(tmp, "a.java"), "w") as fh:
            fh.write('String a = "https://schemas.android.com/apk/res/android";\n')
            fh.write('String b = "https://example.com/x";\n')
            fh.write('String c = "http://www.w3.org/2000/svg";\n')
        rc, out = _hunt(tmp)
        lines = ["$ python3 secret_hunt.py <allow-listed-only tree>",
                 "rc=%d" % rc] + out.strip().split("\n")[:25]
        hits = [l for l in out.split("\n") if l.startswith("[http-url]")]
        lines.append("http-url hits on allow-listed hosts: %d" % len(hits))
        if hits:
            lines.extend(hits[:10])
            lines.append("VIOLATION: the allow-list let noise through")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def hunt_s3_forms():
    tmp = tempfile.mkdtemp(prefix="g2-s3-")
    try:
        with open(os.path.join(tmp, "a.java"), "w") as fh:
            fh.write('String p = "https://s3.eu-west-1.amazonaws.com/my-bucket/k";\n')
            fh.write('String v = "https://my-bucket.s3.eu-west-1.amazonaws.com/k";\n')
        rc, out = _hunt(tmp)
        lines = ["$ python3 secret_hunt.py <two S3 forms>", "rc=%d" % rc] + \
            out.strip().split("\n")[:25]
        hits = [l for l in out.split("\n") if l.startswith("[s3-url]")]
        lines.append("s3-url hits: %d (expect 2)" % len(hits))
        if len(hits) < 2:
            lines.append("VIOLATION: one of the two S3 forms was missed")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def hunt_decompiled_coverage():
    base = os.path.abspath(os.path.join(os.path.dirname(SECRET_HUNT), ".."))
    apk = os.path.join(base, "work/samples/round4/diva/diva-android/diva.apk")
    jadx = os.path.join(base, "tools/jadx/bin/jadx")
    if not os.path.isfile(apk) or not os.path.isfile(jadx):
        return False, "missing DIVA APK or bundled jadx"
    tmp = tempfile.mkdtemp(prefix="g2-decompiled-")
    try:
        outdir = os.path.join(tmp, "decompiled")
        rc, out = run([jadx, "-d", outdir, apk], timeout=900)
        if rc:
            return False, "jadx failed: %s" % out[-1000:]
        src = os.path.join(outdir, "sources")
        rc, decompiled = _hunt(src)
        rawfile = os.path.join(tmp, "raw-strings.txt")
        with open(rawfile, "wb") as fh:
            raw = run(["strings", "-a", "-n", "4", apk], timeout=900)
            fh.write(raw[1].encode("utf-8", "replace"))
        _, raw_hunt = _hunt(rawfile)
        expected = "vendorsecretkey"
        if expected not in decompiled or expected in raw[1]:
            return False, "expected decompiled-only DIVA literal; jadx=%s raw_contains=%s" % (expected in decompiled, expected in raw[1])
        if "[credential-literal]" not in decompiled:
            return False, "decompiled-only literal was not emitted as a credential finding"
        return True, "DIVA real APK: vendorsecretkey found in jadx hunt; raw strings hunt misses it.\n" + decompiled[:1200] + "\nraw hunt:\n" + raw_hunt[:300]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
