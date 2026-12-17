#!/usr/bin/env python3
"""HEX -- EVIDENCE REFS + CHECKPOINT (slice 44, 2026-12-18).

From the Tianji 9-tool review (2026-12-12, interest-related, discounted):
Luanniao evidenceRefs + negative control + inconclusive + contamination
list; Lyan file-as-memory structured JSON checkpoint resume; windftsy
coverage matrix + cost accounting.  Original implementation.
"""
import hashlib
import json
import sys


def ref_id(payload):
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


class EvidenceRefs:
    def __init__(self):
        self.refs = {}
        self.contaminated = []

    def add(self, claim, evidence, negative_control=None):
        rid = ref_id(claim + evidence)
        self.refs[rid] = {
            "claim": claim, "evidence": evidence,
            "negative_control": negative_control,
            "verdict": "supported" if negative_control else "inconclusive",
        }
        return rid

    def contaminate(self, rid, reason):
        self.contaminated.append({"ref": rid, "reason": reason})
        if rid in self.refs:
            self.refs[rid]["verdict"] = "inconclusive"
        return rid

    def supported(self):
        return [r for r in self.refs.values()
                if r["verdict"] == "supported"]


def checkpoint(state):
    return json.dumps({"state": state,
                       "sha": ref_id(json.dumps(state, sort_keys=True))},
                      sort_keys=True)


def resume(blob):
    data = json.loads(blob)
    if ref_id(json.dumps(data["state"], sort_keys=True)) != data["sha"]:
        return None
    return data["state"]


def coverage_matrix(rows):
    total = sum(r["total"] for r in rows)
    done = sum(r["done"] for r in rows)
    return {"total": total, "done": done,
            "ratio": done / total if total else 0.0,
            "cost_tokens": sum(r.get("tokens", 0) for r in rows)}


def main(argv):
    print(json.dumps(coverage_matrix(
        [{"total": 10, "done": 7, "tokens": 100}]), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
