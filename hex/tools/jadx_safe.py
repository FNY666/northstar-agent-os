#!/usr/bin/env python3
"""Run jadx after filtering PDX1 encrypted assets misnamed as ZIP archives."""
import argparse
import os
import subprocess
import sys
import tempfile
import zipfile

PDX1_MAGIC = b"PDX1"


def prepare(apk, output):
    dropped = []
    with zipfile.ZipFile(apk) as src, zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            # Read by ZipInfo, not name: APKs can contain duplicate names,
            # and name lookup would otherwise fetch a different entry.
            data = src.read(info)
            if info.filename.lower().endswith(".zip") and data.startswith(PDX1_MAGIC):
                dropped.append(info.filename)
                continue
            dst.writestr(info, data)
    return dropped


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    parser.add_argument("-d", "--output", required=True)
    parser.add_argument("--jadx", default=os.path.join(os.path.dirname(__file__), "jadx", "bin", "jadx"))
    parser.add_argument("--no-res", action="store_true")
    parser.add_argument("--threads-count")
    args, extra = parser.parse_known_args(argv)
    if not zipfile.is_zipfile(args.apk):
        parser.error("input is not an APK/ZIP")
    os.makedirs(args.output, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hex-jadx-") as td:
        filtered = os.path.join(td, "filtered.apk")
        dropped = prepare(args.apk, filtered)
        print("jadx-safe: filtered PDX1 .zip entries: %s" % (", ".join(dropped) if dropped else "none"), file=sys.stderr)
        cmd = [args.jadx, "-d", args.output]
        if args.no_res:
            cmd.append("--no-res")
        if args.threads_count:
            cmd += ["--threads-count", args.threads_count]
        cmd += extra + [filtered]
        env = dict(os.environ)
        java_home = "/usr/lib/jvm/java-21-openjdk-arm64"
        if os.path.isdir(java_home):
            env["JAVA_HOME"] = java_home
            env["PATH"] = os.path.join(java_home, "bin") + os.pathsep + env.get("PATH", "")
        rc = subprocess.call(cmd, env=env)
        # jadx uses rc=3 for recoverable decompilation errors while still
        # producing the source tree; the caller can inspect that output.
        sources = os.path.join(args.output, "sources")
        if rc == 3 and os.path.isdir(sources) and any(
                f.endswith(".java") for _, _, files in os.walk(sources) for f in files):
            print("jadx-safe: jadx reported recoverable errors (rc=3); source tree retained", file=sys.stderr)
            return 0
        return rc


if __name__ == "__main__":
    sys.exit(main())
