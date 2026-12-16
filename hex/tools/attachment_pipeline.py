#!/usr/bin/env python3
"""HEX -- ATTACHMENT PIPELINE: receive, safely extract, static-audit.

Range-gap slice 22 (2026-12-16): browser downloads had no return path,
source-audit challenges dead-ended.  This receives an attachment file,
extracts zip/tar with zip-slip and size guards, then static-audits the
tree (routes via source_map, secret-shaped strings redacted in the
report).  Never executes attachment content.
"""
import hashlib
import json
import os
import re
import sys
import tarfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import source_map as sm  # noqa: E402

_SECRET = re.compile(r"(?i)(password|api[_-]?key|secret|token)"
                     r"(\s*[:=]\s*)(\S+)")


def receive(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return {"name": os.path.basename(path), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def safe_extract(path, dest, max_bytes=50_000_000):
    os.makedirs(dest, exist_ok=True)
    dest_real = os.path.realpath(dest)
    extracted, total = [], 0

    def guard(member_name, size):
        nonlocal total
        total += size
        if total > max_bytes:
            raise ValueError("attachment exceeds size cap")
        target = os.path.realpath(os.path.join(dest, member_name))
        if not target.startswith(dest_real + os.sep):
            raise ValueError("zip-slip member refused: %s" % member_name)
        return target

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                target = guard(info.filename, info.file_size)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    out.write(src.read())
                extracted.append(info.filename)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                target = guard(member.name, member.size)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(member)
                with open(target, "wb") as out:
                    out.write(src.read())
                extracted.append(member.name)
    else:
        raise ValueError("unsupported attachment type")
    return extracted


def static_audit(root):
    routes = sm.scan_tree(root)
    secrets = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if _SECRET.search(line):
                            secrets.append({
                                "file": os.path.relpath(path, root),
                                "line": i,
                                "redacted": _SECRET.sub(
                                    r"\1\2[REDACTED]", line.strip())})
            except OSError:
                continue
    return {"routes": routes, "secret_hits": secrets}


def process(path, dest):
    info = receive(path)
    info["extracted"] = safe_extract(path, dest)
    info["audit"] = static_audit(dest)
    return info


def main(argv):
    if len(argv) < 3:
        print("usage: attachment_pipeline.py file.zip dest",
              file=sys.stderr)
        return 2
    print(json.dumps(process(argv[1], argv[2]), ensure_ascii=False,
                     indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
