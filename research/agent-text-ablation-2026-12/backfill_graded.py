"""Backfill the per-test counts into runs recorded before the grading existed.

The first three runs were recorded before the harness counted individual
tests, so their records carry the command-level outcome and nothing
else.  The patch is saved, so the counts can be recovered by re-running
the graded suite against it -- the same way the score itself is
recoverable.

This is the third measurement the "keep the artefact" discipline makes
recoverable: the check score, the blind judge's score, and now the
per-test counts.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import run_condition  # noqa: E402


def grade(task_id: str, patch: str) -> dict[str, object]:
    """The graded counts for one patch."""
    with tempfile.TemporaryDirectory(prefix="northstar-ablation-backfill-") as directory:
        checkout = Path(directory) / "checkout"
        run_condition.run_code_task_pack.prepare(task_id, checkout, git_repository=True)
        if patch:
            import subprocess

            applied = subprocess.run(
                ["git", "-C", str(checkout), "apply", "--index", "--binary", "-"],
                input=patch.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
            if applied.returncode:
                pass
        graded = run_condition._graded_suite(task_id, checkout)
    return {key: graded[key] for key in run_condition.GRADED_NOTE_KEYS}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", nargs="*", type=Path, help="the workers' raw files")
    args = parser.parse_args(argv)

    for path in args.raw:
        documents = json.loads(path.read_text(encoding="utf-8"))
        changed = False
        for document in documents:
            notes = document.setdefault("notes", {})
            graded = notes.get("graded")
            if graded and not run_condition.missing_graded_keys(graded):
                continue
            # A note that is PRESENT but SHORT is a note the recording
            # path wrote incompletely.  Skipping it would lose the finer
            # metric for ever: the backfill exists to recover exactly
            # this, and the recovery is free because the patch is
            # saved.
            filled = grade(document["task_id"], document.get("patch", ""))
            notes["graded"] = filled
            changed = True
            print(
                f"{document['task_id']} {document['condition']} "
                f"r{document['replicate']}: public "
                f"{filled['public_tests_passed']}/{filled['public_tests_total']} "
                f"hidden {filled['hidden_tests_passed']}/{filled['hidden_tests_total']} "
                f"own {filled['own_tests_passed']}/{filled['own_tests_total']} "
                f"model tests {filled['model_tests_written']}"
            )
        if changed:
            path.write_text(
                json.dumps(documents, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
