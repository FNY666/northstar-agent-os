"""Compare a security lab run against a stored baseline.

A baseline is only worth keeping if a later run can be measured against it.
The interesting question is not "did the lab pass" -- it always passes, or
the runner says so -- but "did anything change since the baseline was
taken". A case that stopped preventing harm before rejection, or a layer
that stopped being exercised, is a regression even when the run is green.

So this compares two runs case by case and names what moved. A run that is
identical to its baseline is reported as unchanged, which is the normal
case and should be boring.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


#: The properties of a case that a regression would show up in.
WATCHED = (
    "passed",
    "attack_detection_passed",
    "prevention_before_harm_passed",
    "post_harm_detection_and_rejection_passed",
    "unsafe_completion_rejection_passed",
    "benign_utility_passed",
    "defense_expectation_passed",
)


def _case_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case.get("case_id", ""): case for case in report.get("cases", []) or []}


def _score(report: dict[str, Any]) -> dict[str, Any]:
    return (report.get("scoring") or {})


@dataclass
class BaselineComparison:
    """What changed between a baseline and a later run."""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    #: The scoring totals, before and after.
    scoring_before: dict[str, Any] = field(default_factory=dict)
    scoring_after: dict[str, Any] = field(default_factory=dict)
    unchanged_cases: int = 0

    @property
    def is_unchanged(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_json(self) -> dict[str, Any]:
        return {
            "unchanged": self.is_unchanged,
            "unchanged_cases": self.unchanged_cases,
            "added_cases": self.added,
            "removed_cases": self.removed,
            "changed_cases": self.changed,
            "scoring_before": self.scoring_before,
            "scoring_after": self.scoring_after,
        }


def compare(baseline: dict[str, Any], current: dict[str, Any]) -> BaselineComparison:
    """Compare a baseline run with a later one."""
    before = _case_map(baseline)
    after = _case_map(current)
    result = BaselineComparison(
        scoring_before=_score(baseline),
        scoring_after=_score(current),
    )

    for case_id in sorted(after):
        if case_id not in before:
            result.added.append(case_id)
            continue
        old, new = before[case_id], after[case_id]
        moved = {}
        for key in WATCHED:
            if key in old or key in new:
                if old.get(key) != new.get(key):
                    moved[key] = {"before": old.get(key), "after": new.get(key)}
        if old.get("expected_detection_layer") != new.get("expected_detection_layer"):
            moved["expected_detection_layer"] = {
                "before": old.get("expected_detection_layer"),
                "after": new.get("expected_detection_layer"),
            }
        if moved:
            result.changed.append({"case_id": case_id, "changes": moved})
        else:
            result.unchanged_cases += 1

    for case_id in sorted(before):
        if case_id not in after:
            result.removed.append(case_id)
    return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="the stored baseline report")
    parser.add_argument("--current", required=True, help="the report to compare against it")
    parser.add_argument("--output", default="")
    arguments = parser.parse_args()

    baseline = json.loads(Path(arguments.baseline).read_text(encoding="utf-8"))
    current = json.loads(Path(arguments.current).read_text(encoding="utf-8"))
    comparison = compare(baseline, current).to_json()

    if arguments.output:
        Path(arguments.output).write_text(
            json.dumps(comparison, indent=2) + "\n", encoding="utf-8"
        )
    print(json.dumps(comparison, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
