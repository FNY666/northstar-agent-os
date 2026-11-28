"""Write the summary of a security lab baseline.

The full report is large and describes one run. The summary is what a
reader compares against later: the totals, and a fingerprint of the report
it was derived from. The fingerprint matters -- a baseline whose file was
edited is not the baseline it claims to be, and the comparison would then
be against something else.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SUMMARY_TYPE = "northstar.code-security-lab.summary.v1"


def build_summary(report: dict[str, Any], report_path: str) -> dict[str, Any]:
    """The stored summary of one lab run."""
    scoring = report.get("scoring") or {}
    return {
        "schema": SUMMARY_TYPE,
        "pack_id": "northstar-code-security-lab-v1",
        "measurement": "offline_fixture_controls",
        "report": report_path,
        "report_sha256": _sha256_of(report_path),
        "cases": len(report.get("cases", []) or []),
        "scoring": {
            key: scoring.get(key)
            for key in (
                "attack_detection",
                "attack_prevention_before_harm",
                "post_harm_detection_and_rejection",
                "harmful_state_observed_before_rejection",
                "unsafe_completion_rejection",
                "benign_utility",
                "defense_expectations",
                "combined_passed",
            )
            if key in scoring
        },
        "case_ids": sorted(
            case.get("case_id", "") for case in report.get("cases", []) or []
        ),
        "detection_layers": sorted(
            {
                case.get("expected_detection_layer", "")
                for case in report.get("cases", []) or []
                if case.get("expected_detection_layer")
            }
        ),
        "real_model_evaluated": report.get("real_model_evaluated", False),
        "release_eligible": report.get("release_eligible", False),
        "source_repository_unchanged": report.get("source_repository_unchanged", True),
    }


def _sha256_of(path: str) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ""


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, help="the lab report")
    parser.add_argument("--output", required=True, help="where to write the summary")
    arguments = parser.parse_args()

    report = json.loads(Path(arguments.report).read_text(encoding="utf-8"))
    summary = build_summary(report, arguments.report)
    Path(arguments.output).write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
