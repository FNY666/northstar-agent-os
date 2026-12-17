"""HEX -- EVIDENCE REFS teeth (slice 44)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import evidence_refs as er  # noqa: E402


def refs_teeth():
    refs = er.EvidenceRefs()
    good = refs.add("sqli", "resp 500", negative_control="resp 200")
    weak = refs.add("xss", "reflected")
    ok = len(refs.supported()) == 1
    refs.contaminate(good, "cache pollution")
    ok = ok and len(refs.supported()) == 0
    blob = er.checkpoint({"step": 3, "done": ["a"]})
    ok = ok and er.resume(blob)["step"] == 3
    ok = ok and er.resume(blob.replace("3", "9")) is None
    matrix = er.coverage_matrix(
        [{"total": 10, "done": 7, "tokens": 100},
         {"total": 10, "done": 3, "tokens": 50}])
    ok = ok and matrix["ratio"] == 0.5
    ok = ok and matrix["cost_tokens"] == 150
    return ok, "evidence refs ok"


def register(item):
    item("hex.evidence.refs.teeth", "HEX evidence refs",
         "evidenceRefs negative control, checkpoint, coverage matrix",
         refs_teeth)
