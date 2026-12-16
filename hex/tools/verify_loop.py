#!/usr/bin/env python3
"""HEX -- VERIFY LOOP: Plumb-style verification closure.

Fusion slice 21 (2026-12-16): mechanisms from Plumb (Apache-2.0,
read-only mirror studied as text; original Hex implementation) --
real deployment before analysis, live reproducer receipts bound by
hash, independent blind replay and falsification, complete reasoning
trace export.

Refusals: analysis cannot start until deployment readiness is
observed (process, port, baseline access); a finding is not verified
until an independent validator blind-replays it (validator receives
only the reproducer and target, never the finder's reasoning) and a
falsifier fails to refute it; traces are hash-chained so a run's
reasoning cannot be rewritten after the fact.
"""
import hashlib
import json
import sys


def _hash(obj):
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class VerifyLoop:
    def __init__(self, target):
        self.target = target
        self.deployment = None
        self.receipts = []
        self.trace = []

    def record_trace(self, actor, kind, content):
        entry = {"seq": len(self.trace) + 1, "actor": actor, "kind": kind,
                  "content": content,
                  "prev": self.trace[-1]["hash"] if self.trace else "0" * 64}
        entry["hash"] = _hash({k: v for k, v in entry.items()})
        self.trace.append(entry)
        return dict(entry)

    def verify_deployment(self, process_running, listening_ports,
                          baseline_ok, evidence_content):
        if not (process_running and listening_ports and baseline_ok):
            return {"ready": False,
                    "reason": "deployment not observed ready"}
        if not evidence_content:
            return {"ready": False, "reason": "no readiness evidence"}
        self.deployment = {
            "ports": sorted(listening_ports),
            "evidence_hash": hashlib.sha256(
                evidence_content.encode()).hexdigest()}
        self.record_trace("deployment", "readiness", str(self.deployment))
        return {"ready": True, **self.deployment}

    def live_receipt(self, finding_id, finder, reproducer, observed_output):
        if not self.deployment:
            raise ValueError("no verified deployment; analysis refused")
        receipt = {"finding_id": finding_id, "finder": finder,
                   "reproducer_hash": _hash(reproducer),
                   "observed_hash": hashlib.sha256(
                       observed_output.encode()).hexdigest(),
                   "target": self.target}
        receipt["hash"] = _hash(receipt)
        self.receipts.append(receipt)
        self.record_trace(finder, "receipt", finding_id)
        return dict(receipt)

    def blind_replay(self, finding_id, validator, replay_output):
        """Validator sees reproducer+target only; output must match the
        original observed hash for the finding to count as verified."""
        receipt = next((r for r in self.receipts
                        if r["finding_id"] == finding_id), None)
        if receipt is None:
            return {"verified": False, "reason": "no live receipt"}
        if not validator or validator == receipt["finder"]:
            return {"verified": False,
                    "reason": "validator must be independent"}
        matched = hashlib.sha256(
            replay_output.encode()).hexdigest() == receipt["observed_hash"]
        self.record_trace(validator, "blind_replay",
                          "%s matched=%s" % (finding_id, matched))
        return {"verified": matched, "finding_id": finding_id,
                "validator": validator}

    def falsify(self, finding_id, falsifier, refutation):
        receipt = next((r for r in self.receipts
                        if r["finding_id"] == finding_id), None)
        if receipt is None:
            return {"survives": False, "reason": "no live receipt"}
        if not falsifier or falsifier == receipt["finder"]:
            return {"survives": False, "reason": "falsifier independent"}
        survives = not refutation
        self.record_trace(falsifier, "falsification",
                          "%s survives=%s" % (finding_id, survives))
        return {"survives": survives, "finding_id": finding_id}

    def export_trace(self):
        return {"target": self.target, "trace": list(self.trace),
                "head": self.trace[-1]["hash"] if self.trace else "0" * 64}

    @staticmethod
    def verify_trace(export):
        prev = "0" * 64
        for entry in export.get("trace", []):
            if entry.get("prev") != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            if _hash(body) != entry.get("hash"):
                return False
            prev = entry["hash"]
        return export.get("head") == prev


def main(argv):
    if len(argv) < 2:
        print("usage: verify_loop.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    loop = VerifyLoop(case["target"])
    print(json.dumps(loop.verify_deployment(**case["deployment"]),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
