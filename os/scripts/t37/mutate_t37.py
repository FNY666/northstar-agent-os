#!/usr/bin/env python3
"""Mutation check for the Task 37 fix in t34.py. Each mutant must be killed by test_t37.py.
Runs in a scratch copy (t34/ and t37/ layout preserved), so the original sources are never touched."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
T34 = os.path.join(HERE, "..", "t34", "t34.py")

MUTANTS = [
    (
        "M1_no_preflight_call",
        "            self._resource_preflight()\n            self._consume(wid)",
        "            self._consume(wid)",
    ),
    (
        "M2_preflight_is_noop",
        "        if self.gen < self.res.max_token():\n            raise Reject(\"RESOURCE_STALE_TOKEN\")",
        "        return None",
    ),
    (
        "M3_race_path_no_atomic_record",
        "                self._finish(eid, \"ABORTED\", \"REJECTED_BY_RESOURCE_FENCE\")\n                raise",
        "                raise",
    ),
    (
        "M4_race_path_returns_status_again",
        "                self._finish(eid, \"ABORTED\", \"REJECTED_BY_RESOURCE_FENCE\")\n                raise",
        "                return {\"status\": \"FENCED_BY_RESOURCE\", \"reject\": r.code}",
    ),
]


def sha(p):
    import hashlib
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    out = sys.argv[1]
    work = tempfile.mkdtemp(prefix="t37mut_", dir="/var/tmp")
    os.makedirs(os.path.join(work, "t34"))
    os.makedirs(os.path.join(work, "t37"))
    shutil.copy(T34, os.path.join(work, "t34", "t34.py"))
    shutil.copy(os.path.join(HERE, "test_t37.py"), os.path.join(work, "t37", "test_t37.py"))
    src = os.path.join(work, "t34", "t34.py")
    original = open(src).read()
    results = []
    for name, old, new in MUTANTS:
        n = original.count(old)
        if n != 1:
            results.append({"mutant": name, "status": "PATCH_ANCHOR_COUNT", "count": n})
            continue
        with open(src, "w") as f:
            f.write(original.replace(old, new))
        p = subprocess.run([sys.executable, os.path.join(work, "t37", "test_t37.py")],
                           capture_output=True, text=True, timeout=300)
        failing = sorted({ln.split(" (")[0] for ln in p.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))})
        results.append({"mutant": name, "status": "KILLED" if p.returncode != 0 else "SURVIVED",
                        "failing": failing})
    with open(src, "w") as f:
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
