"""Re-judge a recorded run from its saved patch.

The judge scores an ARTEFACT -- the model's answer plus the check
outcomes -- not the run itself.  So a lost judge score can be
recovered from the saved patch, the same way a lost check score is.

This is the third thing the "keep the artefact, recompute the
measurement" discipline buys: the patch is the expensive part, and
every measurement taken from it is cheap to redo.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation  # noqa: E402
import blind_judge  # noqa: E402
import drive_ablation  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", nargs="*", type=Path, help="the workers' raw files")
    parser.add_argument("--model", default="claude-fable-5-2")
    args = parser.parse_args(argv)

    documents = []
    for path in args.raw:
        documents.extend(json.loads(path.read_text(encoding="utf-8")))

    for document in documents:
        if document.get("notes", {}).get("judge_score") is not None:
            print(f"judge already present: {document['task_id']} "
                  f"{document['condition']} r{document['replicate']}")
            continue
        spec = ablation.TaskSpec.load(document["task_id"])
        outcome = drive_ablation._outcome_from_dict(document)
        score = drive_ablation._judge(outcome, spec)
        document.setdefault("notes", {})["judge_score"] = score
        print(f"judge {document['task_id']} {document['condition']} "
              f"r{document['replicate']}: {score}")

    for path in args.raw:
        path.write_text(
            json.dumps(documents, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
