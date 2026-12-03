"""Merge a later integrity check into an earlier one, task by task.

A check that could not run a task leaves it inconclusive. A later check
that could run it -- in a repaired environment, say -- carries a verdict
that supersedes the earlier one, because the earlier one said nothing
about the task: it said the machine could not try.

Only the verdicts are taken from the later check. The conditions of the
earlier record stay, because they describe the sample the score was
computed on, and the two checks may well have run under different
conditions. What the later check did is recorded per task, so a verdict
that came from a repaired environment is not read as one that came from
the published image.

The one thing that is recounted is the environment: the merged record
names the environment of the verdicts it actually holds, because a later
check may have judged some of the instances in a repaired image while the
earlier conditions describe the published one throughout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.swe_bench_integrity import environment_summary  # noqa: E402


def merge(
    earlier: dict[str, Any],
    later: dict[str, Any],
    only: set[str] | None = None,
) -> dict[str, Any]:
    """Return the earlier record with the later verdicts merged in.

    ``only`` limits the merge to the given task ids. A later check that
    covers a task the earlier one also covers replaces that task's
    verdict; a task the earlier record does not have is added.
    """
    if earlier.get("sample_sha256") and later.get("sample_sha256"):
        if earlier["sample_sha256"] != later["sample_sha256"]:
            raise ValueError(
                "the two checks are about different samples, so their "
                "verdicts cannot be merged"
            )

    merged = json.loads(json.dumps(earlier))
    verdicts = {
        item.get("instance_id"): item for item in earlier.get("instances", []) or []
    }
    order = [item.get("instance_id") for item in earlier.get("instances", []) or []]

    for item in later.get("instances", []) or []:
        instance_id = item.get("instance_id")
        if not instance_id:
            continue
        if only is not None and instance_id not in only:
            continue
        previous = verdicts.get(instance_id)
        if previous is not None and previous.get("verdict") == item.get("verdict"):
            continue
        if previous is not None:
            previous["superseded_by"] = {
                "verdict": item.get("verdict"),
                "detail": item.get("detail"),
                "environment_repair": item.get("environment_repair"),
            }
        if previous is None:
            order.append(instance_id)
        verdicts[instance_id] = item

    merged["instances"] = [verdicts[i] for i in order if i in verdicts]
    merged["summary"] = _summary(merged["instances"])
    # The grader reports of the probes are kept for every instance, from
    # whichever side judged it last.  They are what a re-judgement reads,
    # and the later side's report is the one that matches its verdict.
    raw = dict(merged.get("raw", {}) or {})
    raw.update(later.get("raw", {}) or {})
    merged["raw"] = raw
    # The environment of the merged verdicts is recounted from the
    # instances themselves.  The earlier conditions describe the earlier
    # run, and a later run may have judged some of the instances in a
    # repaired image, so carrying the earlier conditions over would
    # describe an environment the verdicts did not come from.
    conditions = dict(merged.get("conditions", {}) or {})
    conditions.update(environment_summary(merged["instances"]))
    merged["conditions"] = conditions
    merged["merged_from"] = merged.get("merged_from", []) + [
        {
            "sample": later.get("sample"),
            "run_at": later.get("run_at"),
            "conditions": later.get("conditions"),
        }
    ]
    return merged


def _summary(instances: list[dict[str, Any]]) -> dict[str, Any]:
    verdicts: dict[str, int] = {}
    trustworthy = 0
    for item in instances:
        verdict = item.get("verdict", "")
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
        if verdict == "trustworthy":
            trustworthy += 1
    return {
        "instances": len(instances),
        "trustworthy": trustworthy,
        "untrustworthy": len(instances) - trustworthy,
        "verdicts": verdicts,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--earlier", required=True, help="the record to merge into")
    parser.add_argument("--later", required=True, action="append",
                        help="a later check to merge in; may be given more than once")
    parser.add_argument("--output", required=True, help="where to write the merged record")
    arguments = parser.parse_args()

    earlier = json.loads(Path(arguments.earlier).read_text(encoding="utf-8"))
    result = earlier
    for path in arguments.later:
        later = json.loads(Path(path).read_text(encoding="utf-8"))
        result = merge(result, later)
    Path(arguments.output).write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
