"""Merge the ablation's parallel workers into one scorecard.

The ablation runs as several workers over disjoint run keys, because
seventeen sequential model runs take eight hours and the runs are
independent of each other.  Each worker writes its own raw file; this
merges them.

The merge is mechanical and refuses to guess: a key that appears in two
workers is an ERROR, not a last-writer-wins, because two workers
running the same key means the same measurement was taken twice and the
replicates are not independent.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation  # noqa: E402
import scorecard as scorecard_module  # noqa: E402
import drive_ablation  # noqa: E402


def load(raw_path: Path) -> list[dict]:
    if not raw_path.is_file():
        return []
    return json.loads(raw_path.read_text(encoding="utf-8"))


def merge(paths: list[Path]) -> tuple[list[dict], list[str]]:
    """Merge the raw files, reporting any key that appears twice."""
    merged: dict[tuple[str, str, int], dict] = {}
    problems: list[str] = []
    for path in paths:
        for document in load(path):
            key = (document["task_id"], document["condition"], document["replicate"])
            if key in merged:
                problems.append(
                    "run %s/%s/r%d appears in more than one worker" % key
                )
                continue
            merged[key] = document
    ordered = [merged[key] for key in sorted(merged)]
    return ordered, problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", nargs="*", type=Path, help="the workers' raw files")
    parser.add_argument("--out", type=Path, default=HERE / "ablation-results.json")
    args = parser.parse_args(argv)

    documents, problems = merge(args.raw)
    for problem in problems:
        print("merge: " + problem)
    if problems:
        return 1

    outcomes = [drive_ablation._outcome_from_dict(document) for document in documents]
    data = scorecard_module.scorecard(
        outcomes, listed_in_prompt=drive_ablation.LISTED_IN_PROMPT
    )
    args.out.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    merged_raw = args.out.with_suffix(".raw.json")
    merged_raw.write_text(
        json.dumps(documents, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"merged {len(outcomes)} runs")
    print(scorecard_module.render_markdown(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
