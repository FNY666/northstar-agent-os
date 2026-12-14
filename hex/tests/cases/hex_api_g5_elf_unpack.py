"""The G5 ELF-unpacking tool must RUN through the case/job API.

A registered adapter is a claim; a job whose report carries the recovered
OEP, the verdict, and the unpacked file is the evidence.

The fixture is SELF-BUILT: this test compiles a tiny C program with gcc,
packs it with upx, and runs the job against the packed copy.  Nothing
here depends on a sample that may be absent, and nothing outside the
test's own temporary directory is written.

It lives in its own file on purpose: `hex_api.py` and
`hex_api_registry_g6.py` are being edited by other windows, and a
half-written file is a suite that measures nothing.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import api, heartbeat, worker          # noqa: E402
from hexapi.store import Store                     # noqa: E402


class Harness:
    """A temporary store plus a live HTTP server on an ephemeral port."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="hexapi-elf-test-")
        self.db = os.path.join(self.dir, "hex.db")
        self.artifacts = os.path.join(self.dir, "artifacts")
        self.heartbeat_path = os.path.join(self.dir, "worker.heartbeat")
        self.store = Store(self.db)
        handler = api.make_handler(
            self.store,
            artifacts_root=self.artifacts,
            worker_heartbeat=lambda: heartbeat.age_seconds(
                self.heartbeat_path))
        from http.server import ThreadingHTTPServer
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        import threading
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        import time
        time.sleep(0.2)

    def close(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)

    def req(self, method, path, body=None):
        url = self.base + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as ex:
            try:
                return ex.code, json.loads(ex.read().decode() or "{}")
            except Exception:
                return ex.code, {}


C_SOURCE = r"""
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc > 1) printf("packed-sample: %s\n", argv[1]);
    return 0;
}
"""


def _fixture():
    """Compile and pack a tiny ELF.  Returns (dir, original, packed)."""
    d = tempfile.mkdtemp(prefix="hexapi-elf-fixture-")
    src = os.path.join(d, "sample.c")
    original = os.path.join(d, "sample")
    packed = os.path.join(d, "sample.packed")
    with open(src, "w") as fh:
        fh.write(C_SOURCE)
    cc = shutil.which("gcc") or shutil.which("cc")
    upx = shutil.which("upx")
    if cc is None or upx is None:
        shutil.rmtree(d, ignore_errors=True)
        return None, None, None, ("no gcc/upx on this host")
    r = subprocess.run([cc, "-O0", "-o", original, src],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        shutil.rmtree(d, ignore_errors=True)
        return None, None, None, "the C compiler failed: %s" % r.stderr[:200]
    r = subprocess.run([upx, "-1", "-o", packed, original],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not os.path.isfile(packed):
        shutil.rmtree(d, ignore_errors=True)
        return None, None, None, "upx could not pack the fixture"
    return d, original, packed, None


def elf_unpack_runs():
    """The G5 ELF unpacker must RUN through the API and report an OEP."""
    d, original, packed, err = _fixture()
    if err:
        return False, err
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "ELF unpack",
            "target": {"path": packed, "name": "sample.packed"}})
        if st != 201:
            return False, "the case was not created: %d %r" % (st, body)
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "elfunpack-1", "case_id": cid,
                       "tool_id": "g5.elf_unpack",
                       "params": {"original": original}})
        if st != 201:
            return False, "the job was not accepted: %d %r" % (st, b)
        jid = b["job"]["id"]
        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                    heartbeat_path=h.heartbeat_path)
        st, b = h.req("GET", "/api/jobs/%s" % jid)
        job = b["job"]
        res = job.get("result") or {}
        lines = ["job state=%s exit=%s" % (job["state"],
                                           res.get("exit_code"))]
        if job["state"] != "succeeded":
            lines.append("stdout: %s" % (res.get("stdout") or "")[:600])
            lines.append("stderr: %s" % (res.get("stderr") or "")[:600])
            return False, "\n".join(lines)

        outdir = os.path.join(h.artifacts, cid, jid)
        rpath = os.path.join(outdir, "g5-elf-unpack.json")
        if not os.path.isfile(rpath):
            return False, "no report at %s" % rpath
        with open(rpath) as fh:
            report = json.load(fh)
        lines.append("verdict=%s oep=%s source=%s"
                     % (report.get("verdict"), report.get("oep"),
                        report.get("oep_source")))
        if report.get("verdict") != "PACKED":
            return False, ("the job's verdict is %r, expected PACKED"
                           % report.get("verdict"))
        if report.get("oep") is None:
            return False, "the job reported no OEP"

        # the OEP must be the ORIGINAL file's entry point
        with open(original, "rb") as fh:
            raw = fh.read()
        want = int.from_bytes(raw[24:32], "little")
        if report["oep"] != want:
            return False, ("the job's OEP %#x is not the original entry "
                           "point %#x" % (report["oep"], want))
        lines.append("the OEP %#x equals the original entry point"
                     % report["oep"])

        # the unpacked file was written into the job's own directory
        ud = os.path.join(outdir, "unpacked")
        if not os.path.isdir(ud) or not os.listdir(ud):
            return False, "the unpacked file was not written into the "\
                "job's artifact directory"
        lines.append("the unpacked file was written into the job's own "
                     "directory")

        # and the round-trip check against the pre-pack original held
        if report.get("roundtrip") is not True:
            return False, ("the job did not verify the unpack against the "
                           "pre-pack original (roundtrip=%r)"
                           % report.get("roundtrip"))
        lines.append("the unpack was verified byte-identical to the "
                     "pre-pack original")
        return True, "\n".join(lines)
    finally:
        h.close()
        shutil.rmtree(d, ignore_errors=True)


def register(item):
    item("hexapi.g5.elf.unpack.runs",
         "Hex API -- G5 ELF unpacking",
         "the G5 ELF unpacker runs through the case/job API: the job "
         "succeeds, its report carries the recovered OEP, the OEP equals "
         "the original file's entry point, the unpacked file lands in the "
         "job's own artifact directory, and the unpack is verified "
         "byte-identical to the pre-pack original",
         elf_unpack_runs)
