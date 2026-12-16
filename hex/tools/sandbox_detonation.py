#!/usr/bin/env python3
"""HEX -- SANDBOX DETONATION: intake, isolation plan, behaviour verdict.

Fusion slice 17 (2026-12-16): mechanism from the sandbox class
(ANY.RUN / Joe Sandbox / CAPE) -- sample intake with hash binding, an
isolation checklist that must be complete before any detonation plan
exists, baseline-vs-run behaviour diff, and a verdict that cannot say
"clean" on partial telemetry.  Original Hex implementation.  This
module never executes a sample; it plans and judges, execution stays
in the isolated sandbox Hex already uses.
"""
import hashlib
import json
import sys

ISOLATION_REQUIRED = ("snapshot_restore", "egress_denied_or_sinkholed",
                      "no_production_credentials", "resource_caps",
                      "timeout_set", "telemetry_on")
EVENT_KINDS = {"process", "file", "network", "registry", "dns"}


def intake(sample_bytes, claimed_sha256, source):
    digest = hashlib.sha256(sample_bytes).hexdigest()
    if digest != claimed_sha256:
        return {"status": "rejected",
                "errors": ["sha256 mismatch: sample is not what was "
                           "claimed"]}
    if not source:
        return {"status": "rejected", "errors": ["provenance required"]}
    magic = sample_bytes[:4]
    kind = ("pe" if magic[:2] == b"MZ" else
            "elf" if magic == b"\x7fELF" else
            "zip/apk" if magic[:2] == b"PK" else "unknown")
    return {"status": "accepted", "sha256": digest,
            "size": len(sample_bytes), "kind": kind, "source": source}


def detonation_plan(sample, isolation, duration_secs):
    missing = [k for k in ISOLATION_REQUIRED if not isolation.get(k)]
    if sample.get("status") != "accepted":
        missing.append("sample not accepted at intake")
    if duration_secs <= 0:
        missing.append("duration must be positive")
    if missing:
        return {"status": "refused", "missing": missing}
    return {"status": "planned", "sha256": sample["sha256"],
            "duration_secs": duration_secs,
            "isolation": {k: True for k in ISOLATION_REQUIRED},
            "executes_here": False}


def _norm(events):
    out = set()
    for ev in events:
        if ev.get("kind") in EVENT_KINDS and ev.get("detail"):
            out.add((ev["kind"], ev["detail"].strip().lower()))
    return out


def verdict(baseline, run_events, telemetry_complete, ran_full_duration,
            negative_control_ok, submitter, evaluator):
    new = sorted(_norm(run_events) - _norm(baseline))
    by_kind = {}
    for kind, detail in new:
        by_kind.setdefault(kind, []).append(detail)
    reasons = []
    if not submitter or not evaluator or submitter == evaluator:
        reasons.append("submitter and evaluator must both be named and differ")
    suspicious = [d for k in ("network", "dns") for d in by_kind.get(k, [])]
    if new and (suspicious or len(new) >= 5):
        result = "suspicious"
    elif new:
        result = "behaviour_observed"
    elif not (telemetry_complete and ran_full_duration
              and negative_control_ok):
        result = "inconclusive"
        reasons.append("clean needs full duration, complete telemetry "
                       "and a passing negative control")
    elif reasons:
        result = "inconclusive"
    else:
        result = "clean"
    return {"verdict": result, "new_behaviour": by_kind,
            "new_count": len(new), "reasons": reasons}


def main(argv):
    if len(argv) < 2:
        print("usage: sandbox_detonation.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    sample = intake(case.get("sample_text", "").encode("utf-8"),
                    case.get("claimed_sha256", ""), case.get("source", ""))
    out = {"intake": sample}
    if sample["status"] == "accepted":
        out["plan"] = detonation_plan(sample, case.get("isolation", {}),
                                      case.get("duration_secs", 0))
        out["verdict"] = verdict(
            case.get("baseline", []), case.get("run_events", []),
            case.get("telemetry_complete", False),
            case.get("ran_full_duration", False),
            case.get("negative_control_ok", False),
            case.get("submitter", ""), case.get("evaluator", ""))
    print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
