#!/usr/bin/env python3
"""HEX -- the RETESTER: independent three-state finding re-verification.

Absorption note (2026-12-16, fusion slice 2): mechanism learned from
ARTEX's retester (agent/retester.go in BaaRai/ARTEX, AGPL-3.0) and the
WSARTEX design notes -- a retest runs in a session independent of the
original finding, the verdict is three-state, a negative control is
required, and only a "fixed" verdict changes the finding's disposition.
Original Hex implementation; no ARTEX code copied.  Hex already had an
AD-specific retest loop (tools/g4/ad_retest_loop.py); this is the generic
finding-level gate that was missing.

THE FAULTS THIS REFUSES
-----------------------
  1. SELF-CERTIFICATION.  The finder (or fixer) retests their own finding
     and declares it fixed.  Here retester_id must differ from finder_id.
  2. "IT FAILED ONCE, SO IT IS FIXED."  A single unmatched request, a WAF
     block, a missing login, or an unreachable target proves nothing.
     "fixed" requires: comparable environment confirmed, original trigger
     no longer works, AND a negative control (benign equivalent request)
     still works -- otherwise the verdict is downgraded to inconclusive,
     never accepted as claimed.
  3. EVIDENCE OVERWRITE.  The original evidence hash and every retest
     verdict are append-only history.  A retest never edits the original
     finding; only a fixed verdict flips disposition to "fixed", the
     other two verdicts keep the original disposition.
  4. PROSE AS EVIDENCE.  reproduced/fixed verdicts must cite a negative
     control with observed output and an evidence sha256; if evidence
     content is supplied it must recompute to that hash.
"""
import hashlib
import json
import re
import sys

VERDICTS = {"reproduced", "fixed", "inconclusive"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class RetestError(ValueError):
    pass


class Finding:
    def __init__(self, finding_id, finder_id, evidence_hash,
                 disposition="open", env_fingerprint="", trigger=""):
        if not _SHA256.match(evidence_hash or ""):
            raise RetestError("original evidence is not a sha256 hash")
        self.id = finding_id
        self.finder_id = finder_id
        self.evidence_hash = evidence_hash
        self.disposition = disposition
        self.history = []
        self.env_fingerprint = env_fingerprint
        self.trigger = trigger

    def to_dict(self):
        return {"id": self.id, "finder_id": self.finder_id,
                "evidence_hash": self.evidence_hash,
                "disposition": self.disposition,
                "history": list(self.history)}


def _check_evidence(evidence_hash, evidence_content):
    if not _SHA256.match(evidence_hash or ""):
        return "evidence is not a sha256 hash"
    if evidence_content is not None:
        digest = hashlib.sha256(
            str(evidence_content).encode("utf-8")).hexdigest()
        if digest != evidence_hash:
            return "evidence hash does not recompute from content"
    return None


def _canonical_principal(pid):
    p = str(pid).strip().lower()
    p = p.split("/session")[0]
    if "@" in p:
        local, _, domain = p.partition("@")
        p = local.split("+")[0] + "@" + domain
    return p


def retest(finding, retester_id, verdict, evidence_hash="",
           evidence_content=None, negative_control=None,
           comparable_env=False, trigger_still_works=None,
           blocked_reason="", env_fingerprint=""):
    """Record one independent retest.  Returns the recorded entry.

    The claimed verdict is never taken at face value: a "fixed" claim
    that does not meet the evidence bar is recorded as inconclusive
    with the downgrade reason, and disposition does not move.
    """
    if verdict not in VERDICTS:
        raise RetestError("unknown verdict: %r" % (verdict,))
    if _canonical_principal(retester_id) == _canonical_principal(
            finding.finder_id):
        raise RetestError(
            "self-certification refused: retester == finder (%s)"
            % retester_id)
    claimed = verdict
    reasons = []
    if verdict in ("reproduced", "fixed"):
        err = _check_evidence(evidence_hash, evidence_content)
        if err:
            reasons.append(err)
        nc = negative_control or {}
        if not nc.get("request") or not nc.get("observed"):
            reasons.append("negative control missing request/observed")
    if verdict == "fixed":
        if evidence_content is None:
            reasons.append("fixed requires recomputable evidence content")
        if finding.env_fingerprint and \
                env_fingerprint != finding.env_fingerprint:
            reasons.append("environment fingerprint mismatch")
        if finding.trigger and negative_control:
            trig_path = finding.trigger.split()[1] if len(
                finding.trigger.split()) > 1 else finding.trigger
            if trig_path not in str(negative_control.get("request", "")):
                reasons.append(
                    "negative control does not exercise the trigger path")
        if not comparable_env:
            reasons.append("comparable environment not confirmed")
        if trigger_still_works is not False:
            reasons.append("original trigger not shown to fail")
    if verdict == "reproduced" and trigger_still_works is not True:
        reasons.append("trigger not shown to still work")
    if verdict == "inconclusive" and not blocked_reason:
        reasons.append("inconclusive without a blocked reason")
    if reasons and verdict != "inconclusive":
        verdict = "inconclusive"
        blocked_reason = "; ".join(reasons)
    elif reasons:
        blocked_reason = (blocked_reason + "; " + "; ".join(reasons)).strip("; ")
    entry = {"retester_id": retester_id, "claimed": claimed,
             "verdict": verdict, "evidence_hash": evidence_hash or None,
             "negative_control": negative_control,
             "comparable_env": bool(comparable_env),
             "trigger_still_works": trigger_still_works,
             "blocked_reason": blocked_reason or None,
             "downgraded": verdict != claimed}
    finding.history.append(entry)
    if verdict == "fixed":
        finding.disposition = "fixed"
    # reproduced / inconclusive keep the original disposition, and the
    # original evidence hash is never touched.
    return entry


def main(argv):
    if len(argv) < 2:
        print("usage: retester.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    f = case["finding"]
    finding = Finding(f["id"], f["finder_id"], f["evidence_hash"],
                      f.get("disposition", "open"))
    for r in case.get("retests", []):
        retest(finding, **r)
    print(json.dumps(finding.to_dict(), ensure_ascii=False, indent=1,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
