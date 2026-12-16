#!/usr/bin/env python3
"""Mutation check for g2_model.py. Each mutant must be killed by test_g2.py.
Runs in a scratch copy so the original sources are never modified."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

MUTANTS = [
    (
        "M1_write_before_bad_mac_check",
        "        if not hmac.compare_digest(wm, wmac(wid, weid, wh, wg)):\n            raise Reject(\"WARRANT_BAD_MAC\")",
        "        s.execute(\"UPDATE warrants SET state='CONSUMED' WHERE wid=?\", (wid,))\n"
        "        if not hmac.compare_digest(wm, wmac(wid, weid, wh, wg)):\n            raise Reject(\"WARRANT_BAD_MAC\")",
    ),
    (
        "M2_no_resource_preflight",
        "            if gen < _res_max(r):\n                raise Reject(\"RESOURCE_STALE_TOKEN\")",
        "            pass",
    ),
    (
        "M3_no_effect_aborted_check",
        "            if e[1] == \"ABORTED\":\n                raise Reject(\"EFFECT_ABORTED\")",
        "            pass",
    ),
    (
        "M5_autocommit_external_write_before_reject",
        "        if not hmac.compare_digest(wm, wmac(wid, weid, wh, wg)):\n            raise Reject(\"WARRANT_BAD_MAC\")",
        "        _r = _db(d, \"resource.db\"); _r.execute(\"INSERT INTO applied(key,payload,token) VALUES('X','X',0)\"); _r.close()\n"
        "        if not hmac.compare_digest(wm, wmac(wid, weid, wh, wg)):\n            raise Reject(\"WARRANT_BAD_MAC\")",
    ),
    (
        "M4_no_witness_behind_check",
        "    if wv < local:\n        raise Reject(\"WITNESS_BEHIND_LOCAL\")",
        "    pass",
    ),
]


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    out = sys.argv[1]
    work = tempfile.mkdtemp(prefix="g2mut_", dir="/var/tmp")
    for name in ("g2_model.py", "test_g2.py"):
        shutil.copy(os.path.join(HERE, name), work)
    src_path = os.path.join(work, "g2_model.py")
    original = open(src_path).read()
    results = []
    for name, old, new in MUTANTS:
        n = original.count(old)
        if n != 1:
            results.append({"mutant": name, "status": "PATCH_ANCHOR_COUNT", "count": n})
            continue
        with open(src_path, "w") as f:
            f.write(original.replace(old, new))
        p = subprocess.run([sys.executable, os.path.join(work, "test_g2.py")],
                           capture_output=True, text=True, timeout=600, cwd=work)
        failing = [ln.split(" (")[0] for ln in p.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))]
        results.append({"mutant": name, "status": "KILLED" if p.returncode != 0 else "SURVIVED",
                        "failing": sorted(set(failing))})
    with open(src_path, "w") as f:
        f.write(original)
    summary = {"mutants": len(MUTANTS), "killed": sum(r["status"] == "KILLED" for r in results),
               "results": results}
    with open(out, "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
    print(json.dumps({"mutants": summary["mutants"], "killed": summary["killed"]}))
    for r in results:
        print(r["mutant"], r["status"], r.get("failing", ""))
    shutil.rmtree(work)


if __name__ == "__main__":
    main()
