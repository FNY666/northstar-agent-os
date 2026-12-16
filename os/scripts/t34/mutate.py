#!/usr/bin/env python3
"""Mutation check for t34.py. Each mutation must be killed (test suite fails).
Sources are restored bit-for-bit and verified by SHA-256 after every mutant."""
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "t34.py")

MUTANTS = [
    ("M1_no_warrant_single_use_guard", "AND state='ISSUED'", ""),
    ("M2_no_effect_table_guard", "            if e is not None:\n                if e[0] != ehash:", "            if False:\n                if e[0] != ehash:"),
    ("M3_resend_unknown_in_recover", 'out.append((eid, {"status": "UNKNOWN_KEPT_NOT_RESENT"}))',
     'out.append((eid, self._send(eid, ehash)))'),
    ("M4_no_fence_on_finish", "a stale controller cannot write.\"\"\"\n        _begin(self.c)\n        try:\n            self._fence()",
     "a stale controller cannot write.\"\"\"\n        _begin(self.c)\n        try:\n            pass"),
    ("M5_no_witness_behind_check_on_open", '        if w < local:\n            raise Reject("WITNESS_BEHIND_LOCAL")  # the witness is behind the local store',
     "        if False:\n            raise Reject(\"WITNESS_BEHIND_LOCAL\")  # the witness is behind the local store"),
    ("M6_takeover_does_not_fence_resource", "    res.fence(target)\n", "    pass\n"),
    ("M7_no_effect_hash_check", '                if e[0] != ehash:\n                    raise Reject("EFFECT_HASH_MISMATCH")',
     '                if False:\n                    raise Reject("EFFECT_HASH_MISMATCH")'),
    ("M8_no_warrant_mac_check", "        if not hmac.compare_digest(w_mac, warrant_mac(wid, w_eid, w_hash, w_gen)):",
     "        if False:"),
    ("M9_deferred_instead_of_immediate", 'c.execute("BEGIN IMMEDIATE")', 'c.execute("BEGIN DEFERRED")'),
]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def run_suite():
    p = subprocess.run([sys.executable, os.path.join(HERE, "test_t34.py")],
                       capture_output=True, text=True, timeout=900, cwd=HERE)
    failing = [ln.split(" (")[0] for ln in p.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))]
    return p.returncode, failing


def main():
    out_path = sys.argv[1]
    with open(SRC, "rb") as f:
        original = f.read()
    orig_sha = sha(SRC)
    results = []
    try:
        for name, old, new in MUTANTS:
            text = original.decode()
            n = text.count(old)
            if n != 1:
                results.append({"mutant": name, "status": "PATCH_ANCHOR_COUNT", "count": n})
                continue
            with open(SRC, "w") as f:
                f.write(text.replace(old, new))
            rc, failing = run_suite()
            results.append({"mutant": name, "status": "KILLED" if rc != 0 else "SURVIVED",
                            "failing_tests": failing})
            with open(SRC, "wb") as f:
                f.write(original)
            if sha(SRC) != orig_sha:
                raise SystemExit("RESTORE HASH MISMATCH after " + name)
    finally:
        with open(SRC, "wb") as f:
            f.write(original)
    restored = sha(SRC) == orig_sha
    killed = sum(1 for r in results if r["status"] == "KILLED")
    summary = {"source_sha256_before": orig_sha, "source_sha256_after": sha(SRC),
               "restored_bit_for_bit": restored, "mutants": len(MUTANTS),
               "killed": killed, "results": results}
    with open(out_path, "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
    print(json.dumps({k: summary[k] for k in ("restored_bit_for_bit", "mutants", "killed")}))
    for r in results:
        print(r["mutant"], r["status"], r.get("failing_tests", ""))


if __name__ == "__main__":
    main()
