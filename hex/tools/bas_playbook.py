#!/usr/bin/env python3
"""HEX -- BAS PLAYBOOK: attack-simulation library with evidence verdicts.

Fusion slice 15 (2026-12-16): mechanism reverse-engineered from the
commercial BAS class (Cymulate / AttackIQ / SafeBreach / Picus) --
a versioned playbook library, expected-detection per step, and a
protected / missed / inconclusive verdict.  Original Hex
implementation; no vendor content.  Hex rules on top: every playbook
carries provenance and a recomputable content hash, destructive or
irreversible steps never enter a runnable plan without an approval
reference, "protected" requires evidence for every critical step and
an evaluator different from the executor, and skipped steps stay in
the coverage denominator.
"""
import hashlib
import json
import re
import sys

TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
OBSERVATIONS = {"blocked", "detected", "missed", "no_telemetry"}


def canonical_hash(obj):
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def validate_playbook(pb):
    errors = []
    for field in ("id", "title", "version", "source", "steps"):
        if not pb.get(field):
            errors.append("missing %s" % field)
    if pb.get("technique") and not TECHNIQUE.match(pb["technique"]):
        errors.append("technique must look like T1059 or T1059.001")
    seen = set()
    for step in pb.get("steps", []):
        sid = step.get("id")
        if not sid or sid in seen:
            errors.append("step id missing or duplicated: %r" % sid)
        seen.add(sid)
        if not step.get("action"):
            errors.append("step %s missing action" % sid)
        if not step.get("expected_detection"):
            errors.append("step %s missing expected_detection" % sid)
        if step.get("safety") not in ("reversible", "destructive",
                                      "irreversible"):
            errors.append("step %s safety must be declared" % sid)
    body = {k: v for k, v in pb.items() if k != "content_hash"}
    if pb.get("content_hash") and pb["content_hash"] != canonical_hash(body):
        errors.append("content_hash does not recompute")
    return errors


class PlaybookLibrary:
    def __init__(self):
        self.playbooks = {}   # (id, version) -> playbook

    def add(self, pb):
        errors = validate_playbook(pb)
        if errors:
            return {"status": "rejected", "errors": errors}
        key = (pb["id"], str(pb["version"]))
        digest = canonical_hash(
            {k: v for k, v in pb.items() if k != "content_hash"})
        existing = self.playbooks.get(key)
        if existing and existing["_hash"] != digest:
            return {"status": "rejected",
                    "errors": ["same id+version, different content"]}
        stored = dict(pb, _hash=digest)
        self.playbooks[key] = stored
        return {"status": "added", "hash": digest}

    def plan(self, pb_id, version, target, scope, approval_ref=""):
        pb = self.playbooks.get((pb_id, str(version)))
        if pb is None:
            return {"status": "rejected", "errors": ["unknown playbook"]}
        if target not in scope:
            return {"status": "rejected",
                    "errors": ["target %r outside scope" % target]}
        risky = [s["id"] for s in pb["steps"]
                 if s["safety"] != "reversible"]
        if risky and not approval_ref:
            return {"status": "rejected",
                    "errors": ["steps %s need approval_ref" % risky]}
        return {"status": "planned", "playbook": pb_id,
                "version": str(version), "target": target,
                "steps": [s["id"] for s in pb["steps"]],
                "hash": pb["_hash"]}


def evaluate(pb, observations, executor, evaluator, skipped=None):
    """observations: step_id -> {result, evidence_hash, evidence_content?}
    skipped: step_id -> {reason, approved_by} (approver != executor)."""
    skipped = skipped or {}
    reasons, per_step = [], {}
    if not executor or not evaluator or executor == evaluator:
        reasons.append("executor and evaluator must both be named and differ")
    for step in pb["steps"]:
        sid = step["id"]
        if sid in skipped:
            skip = skipped[sid]
            if not skip.get("reason") or \
                    skip.get("approved_by") in ("", executor, None):
                per_step[sid] = "inconclusive"
                reasons.append("skip of %s lacks reason/approver" % sid)
            else:
                per_step[sid] = "skipped"
            continue
        obs = observations.get(sid)
        if not obs or obs.get("result") not in OBSERVATIONS:
            per_step[sid] = "inconclusive"
            reasons.append("step %s has no valid observation" % sid)
            continue
        content = obs.get("evidence_content")
        digest = obs.get("evidence_hash", "")
        if content is None or \
                hashlib.sha256(content.encode("utf-8")).hexdigest() != digest:
            per_step[sid] = "inconclusive"
            reasons.append("step %s evidence does not recompute" % sid)
            continue
        per_step[sid] = obs["result"]
    critical = [s["id"] for s in pb["steps"] if s.get("critical", True)]
    if any(per_step[s] == "missed" for s in critical):
        verdict = "missed"
    elif reasons or any(per_step[s] in ("inconclusive", "no_telemetry",
                                        "skipped") for s in critical):
        verdict = "inconclusive"
    else:
        verdict = "protected"
    total = len(pb["steps"])
    covered = sum(1 for v in per_step.values()
                  if v in ("blocked", "detected", "missed"))
    return {"verdict": verdict, "per_step": per_step, "reasons": reasons,
            "coverage": {"covered": covered, "total": total,
                         "ratio": covered / total if total else 0.0}}


def main(argv):
    if len(argv) < 2:
        print("usage: bas_playbook.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    lib = PlaybookLibrary()
    out = {"add": lib.add(case["playbook"])}
    if out["add"]["status"] == "added":
        out["plan"] = lib.plan(case["playbook"]["id"],
                               case["playbook"]["version"],
                               case.get("target", ""), case.get("scope", []),
                               case.get("approval_ref", ""))
        out["evaluate"] = evaluate(case["playbook"],
                                   case.get("observations", {}),
                                   case.get("executor", ""),
                                   case.get("evaluator", ""),
                                   case.get("skipped"))
    print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
