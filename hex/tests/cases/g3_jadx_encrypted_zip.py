"""G3: PDX1-encrypted nested ZIP assets are removed before jadx sees APK."""
import os
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import sample, tool

JADX = tool("jadx", "bin", "jadx")
WRAPPER = tool("jadx_safe.py")
SAMPLES = [sample("round4", "xopprotector", "newpipe-xop.apk"),
           sample("round4", "xopprotector", "newpipe-unprotected.apk")]


def register(item):
    item("g3.jadx.encrypted.nested.zip", "G3 encrypted nested archive", 
         "filters PDX1 .zip entries before the archive parser sees packed and control APKs",
         run_case)


def run_case():
    lines = []
    for apk in SAMPLES:
        if not os.path.isfile(apk):
            return False, "missing real sample: " + apk
    with tempfile.TemporaryDirectory(prefix="g3-pdx1-regression-") as td:
        # This probe stands in for jadx's archive parser and rejects PDX1
        # data masquerading as a ZIP. It verifies the exact APK that the
        # wrapper hands off, without paying for a 15+ minute full decompile
        # in the deterministic regression suite.
        fake_jadx = os.path.join(td, "jadx_probe.py")
        with open(fake_jadx, "w") as fh:
            fh.write('''#!/usr/bin/env python3
import os, sys, zipfile
args = sys.argv[1:]
apk = args[-1]
out = args[args.index("-d") + 1]
with zipfile.ZipFile(apk) as z:
    bad = [i.filename for i in z.infolist()
           if i.filename.lower().endswith(".zip") and z.read(i).startswith(b"PDX1")]
if bad:
    print("probe: parser rejected encrypted .zip: " + ", ".join(bad), file=sys.stderr)
    sys.exit(41)
os.makedirs(os.path.join(out, "sources"), exist_ok=True)
open(os.path.join(out, "sources", "probe.java"), "w").write("class Probe {}\\n")
print("probe: accepted APK archive")
''')
        os.chmod(fake_jadx, 0o755)
        # Prove this parser probe rejects the unfiltered real packed APK.
        raw_out = os.path.join(td, "raw")
        raw = subprocess.run([fake_jadx, "-d", raw_out, SAMPLES[0]],
                             capture_output=True, text=True, timeout=30)
        if raw.returncode != 41 or "parser rejected encrypted .zip" not in raw.stderr:
            return False, "counterfactual parser did not reject raw PDX1 APK: rc=%d %s" % (
                raw.returncode, raw.stderr.strip())
        lines.append("counterfactual raw packed APK: parser_rc=%d (expected rejection)" % raw.returncode)
        for apk in SAMPLES:
            tag = os.path.basename(apk)
            out = os.path.join(td, tag)
            with zipfile.ZipFile(apk) as z:
                encrypted = [i.filename for i in z.infolist()
                             if i.filename.lower().endswith(".zip")
                             and z.read(i).startswith(b"PDX1")]
            cmd = [sys.executable, WRAPPER, "-d", out, "--jadx", fake_jadx,
                   "--no-res", "--threads-count", "2", apk]
            started = time.monotonic()
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                return False, "timeout: " + tag
            elapsed = time.monotonic() - started
            java_files = 0
            src = os.path.join(out, "sources")
            for root, _, files in os.walk(src):
                java_files += sum(f.endswith(".java") for f in files)
            filtered_line = "jadx-safe: filtered PDX1 .zip entries: "
            lines.append("%s: elapsed=%.3fs, wrapper_rc=%d, probe_java_files=%d, PDX1_entries=%s, filter_receipt=%s" %
                         (tag, elapsed, p.returncode, java_files,
                          encrypted or "none", filtered_line in p.stderr))
            # These assertions make the regression fail if the filter is
            # removed: packed Xop must contain a PDX1 *.zip and the wrapper
            # must explicitly report applying the filter before jadx runs.
            if (p.returncode != 0 or java_files == 0
                    or (encrypted and filtered_line not in p.stderr)
                    or (encrypted and not any(name in p.stderr for name in encrypted))):
                lines.append(p.stderr[-1200:])
                return False, "\n".join(lines)
    return True, "\n".join(lines)
