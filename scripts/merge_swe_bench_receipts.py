#!/usr/bin/env python3
"""Join the per-instance receipts of a batch into one receipt per half.

The batch keeps one solve receipt and one evaluation receipt per instance,
so that an interrupted run can be resumed without redoing finished work.
A measurement record, though, has to describe one set of instances, so the
per-instance receipts are joined here into a single solve receipt and a
single evaluation receipt.

Only the instances that have both halves are joined: a measurement that
silently dropped half of its instances would not be a measurement of what
ran.  The script says which instances it left out and why.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def collect(out: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    """Return the joined solve receipt, the joined eval receipt and the gaps."""
    solve: dict[str, Any] = {}
    evaluate: dict[str, Any] = {}
    gaps: dict[str, str] = {}
    for path in sorted(out.glob("eval-*.json")):
        instance_id = path.stem[len("eval-"):]
        solve_path = out / f"solve-{instance_id}.json"
        if not solve_path.exists():
            gaps[instance_id] = "no solve receipt"
            continue
        eval_receipt = _load(path)
        solve_receipt = _load(solve_path)
        evaluate.setdefault("tasks", []).extend(eval_receipt.get("tasks", []))
        solve.setdefault("tasks", []).extend(solve_receipt.get("tasks", []))
    # The conditions of the first receipt describe the whole run: every
    # instance in a batch is solved with the same model and the same
    # settings.  They are checked rather than assumed.
    # A batch may hold instances solved by different models -- that happens
    # when one model could not solve some of them.  That is a fact about the
    # run, not a gap: it is recorded per instance instead of rejecting the
    # receipt.
    conditions = None
    per_instance_model: dict[str, str] = {}
    for path in sorted(out.glob("solve-*.json")):
        if path.name.endswith("-patches.json"):
            continue
        data = _load(path)
        found = data.get("conditions", {})
        instance_id = path.stem[len("solve-"):]
        model = found.get("model")
        if model:
            per_instance_model[instance_id] = model
        if conditions is None:
            conditions = found
            continue
        shared = set(conditions) & set(found)
        # The model is allowed to differ per instance; everything else has
        # to agree, or the receipt does not describe one run.  The sample's
        # task count is left out too: each per-instance receipt counts its
        # own one instance, and the merged receipt recounts them.
        differing = {k for k in shared
                     if conditions[k] != found[k] and k != "model"}
        if "sample" in differing:
            sample_a = conditions.get("sample") or {}
            sample_b = found.get("sample") or {}
            rest_a = {k: v for k, v in sample_a.items() if k != "task_count"}
            rest_b = {k: v for k, v in sample_b.items() if k != "task_count"}
            if rest_a == rest_b:
                differing.discard("sample")
        if differing:
            gaps[instance_id] = "conditions differ from the rest of the batch"
    if conditions is None:
        conditions = {}
    if len(set(per_instance_model.values())) > 1:
        conditions = dict(conditions)
        conditions["model_per_instance"] = per_instance_model
        counts: dict[str, int] = {}
        for m in per_instance_model.values():
            counts[m] = counts.get(m, 0) + 1
        conditions["model"] = "; ".join(
            f"{m} ({n} tasks)" for m, n in sorted(counts.items()))
        conditions["mixed_models"] = True
    if solve:
        solve["conditions"] = conditions
        solve["real_model_evaluated"] = all(
            _load(path).get("real_model_evaluated", False)
            for path in out.glob("solve-*.json")
            if not path.name.endswith("-patches.json")
        )
    # The evaluation half has its own conditions -- the harness version, the
    # docker platform, the sample it ran.  They describe the whole run, so
    # they are checked across the receipts and carried over.
    eval_conditions = None
    for path in sorted(out.glob("eval-*.json")):
        found = _load(path).get("conditions", {})
        if eval_conditions is None:
            eval_conditions = found
            continue
        shared = set(eval_conditions) & set(found)
        if any(eval_conditions[key] != found[key] for key in shared):
            gaps[path.stem[len("eval-"):]] = "evaluation conditions differ from the rest of the batch"
    if evaluate:
        evaluate["conditions"] = eval_conditions or {}
    # What the instances cost.  The per-instance receipts carry it; the
    # merged receipt says what the whole run cost.
    from swe_bench_cost import total_usage

    solve["cost"] = total_usage(solve.get("tasks", []))
    # The per-instance solve receipts each count the one instance they
    # solved.  The merged receipt describes all of them, so the count has
    # to say so.
    sample = conditions.get("sample")
    if isinstance(sample, dict) and "task_count" in sample:
        sample = dict(sample)
        sample["task_count"] = len(solve.get("tasks", []))
        conditions = dict(conditions)
        conditions["sample"] = sample
        solve["conditions"] = conditions
    return solve, evaluate, gaps


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", required=True, help="the directory the batch wrote to")
    parser.add_argument("--solve-output", required=True)
    parser.add_argument("--eval-output", required=True)
    arguments = parser.parse_args(argv)

    out = Path(arguments.batch)
    solve, evaluate, gaps = collect(out)
    if not solve.get("tasks"):
        print("no instance has both a solve receipt and an evaluation receipt")
        return 2
    Path(arguments.solve_output).write_text(
        json.dumps(solve, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    Path(arguments.eval_output).write_text(
        json.dumps(evaluate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    print(json.dumps({
        "instances": len(solve["tasks"]),
        "evaluations": len(evaluate.get("tasks", [])),
        "left_out": gaps,
    }, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
