#!/usr/bin/env python3
"""Join a later measurement of some instances into an earlier one.

The earlier record measured the whole sample with one model.  A later run
measured some of the same instances again, because the environment could not
run them the first time.  The later verdicts replace the earlier ones for
exactly those instances; everything else is carried over unchanged.

The merged record says which model produced each verdict, because the two
halves do not come from the same model and a single "model" field would
misreport that.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--earlier", required=True)
    ap.add_argument("--later", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    earlier = json.loads(Path(args.earlier).read_text(encoding="utf-8"))
    later = json.loads(Path(args.later).read_text(encoding="utf-8"))

    later_tasks = {t["instance_id"]: t for t in later.get("tasks", [])}
    # Which model produced each verdict of the later half.  The later
    # record may name it per instance, or on the task itself, or only as
    # one name for the whole half.  Reading it from the task alone finds
    # nothing in the common case, and the verdict then carries no model
    # at all.
    later_per_instance = dict(
        later.get("conditions", {}).get("model_per_instance", {}))
    merged_tasks = []
    replaced = []
    for t in earlier.get("tasks", []):
        iid = t["instance_id"]
        if iid in later_tasks:
            new = dict(t)
            new.update({k: v for k, v in later_tasks[iid].items() if k != "conditions"})
            model = (later_tasks[iid].get("model")
                     or later_per_instance.get(iid)
                     or later.get("conditions", {}).get("model"))
            if model:
                new["model"] = model
            else:
                new.pop("model", None)
            merged_tasks.append(new)
            replaced.append(iid)
        else:
            merged_tasks.append(t)

    conditions = dict(earlier.get("conditions", {}))
    earlier_model = conditions.get("model")
    later_model = later.get("conditions", {}).get("model")
    if not later_model:
        # The evaluation half may not name a model; the per-instance tasks
        # still do.
        named = {t.get("model") for t in later.get("tasks", []) if t.get("model")}
        if len(named) == 1:
            later_model = named.pop()
        elif named:
            later_model = "; ".join(sorted(named))
    # Which environment each instance was judged in.  The earlier half ran in
    # the published upstream images; a later half may have needed a repaired
    # image to run at all.  That difference changes what a verdict means, so
    # it has to be visible in the record rather than in a side note.
    env_per_instance: dict[str, str] = {}
    for t in earlier.get("tasks", []):
        env_per_instance[t["instance_id"]] = t.get("image") or earlier.get("conditions", {}).get(
            "environment", "published upstream image")
    for t in later.get("tasks", []):
        img = t.get("image")
        if img:
            env_per_instance[t["instance_id"]] = img
    if later_model and later_model != earlier_model:
        # The later record may itself be a mixed run; keep its per-instance
        # breakdown rather than flattening it into one name.
        per_instance = dict(later.get("conditions", {}).get("model_per_instance", {}))
        for t in later.get("tasks", []):
            per_instance.setdefault(t["instance_id"], t.get("model"))
        counts: dict[str, int] = {}
        for iid, t in enumerate(earlier.get("tasks", [])):
            model = per_instance.get(t["instance_id"], earlier_model)
            counts[model] = counts.get(model, 0) + 1
        conditions["model"] = "; ".join(
            f"{m} ({n} tasks)" for m, n in sorted(counts.items()))
        conditions["model_per_instance"] = {
            t["instance_id"]: per_instance.get(t["instance_id"], earlier_model)
            for t in earlier.get("tasks", [])}
        conditions["note"] = (
            "This record is not the score of one model. Most instances were "
            "scored by the model named first; the instances listed in "
            "model_per_instance with another name were scored by that other "
            "model, in a later run that was needed because the earlier "
            "environment could not run them at all.")
    # Record the environment each verdict came from.  When the halves were
    # judged in different environments the record has to say so: a verdict
    # from a repaired image is not directly comparable with one from the
    # published upstream image.
    conditions["environment_per_instance"] = dict(env_per_instance)
    # Which instances were judged in a repaired image is a fact the record
    # carries, not something to be guessed from the image tag: a tag says
    # what an image is called, and a name can be anything.  Reading it off
    # the field is what makes the count right.
    repaired_ids = set()
    for half in (earlier, later):
        for t in half.get("tasks", []):
            if t.get("environment_repair"):
                repaired_ids.add(t["instance_id"])
    if repaired_ids:
        repaired_count = sum(
            1 for iid in env_per_instance if iid in repaired_ids)
        upstream_count = len(env_per_instance) - repaired_count
        kinds = []
        if repaired_count:
            kinds.append(f"repaired derived image ({repaired_count} tasks)")
        if upstream_count:
            kinds.append(f"published upstream image ({upstream_count} tasks)")
        conditions["environment"] = "; ".join(kinds)
        if upstream_count:
            conditions["environment_note"] = (
                "The instances were judged in more than one environment.  The "
                "ones with a repaired image were judged in a derived image whose "
                "environment could run them at all; the published upstream image "
                "crashed on them.  environment_per_instance says which image each "
                "verdict came from, so the two groups are not read as one "
                "homogeneous run.")
        else:
            conditions["environment_note"] = (
                "Every instance was judged in a repaired derived image.  The "
                "published upstream image could not run them at all.")
    else:
        conditions["environment"] = "published upstream image"

    if later.get("conditions", {}).get("sample"):
        sample = dict(conditions.get("sample", {}))
        sample["sample_sha256"] = later["conditions"]["sample"]["sample_sha256"]
        conditions["sample"] = sample
        conditions["sample_sha256"] = later["conditions"]["sample"]["sample_sha256"]

    out = dict(earlier)
    out["tasks"] = merged_tasks
    out["conditions"] = conditions
    out["schema"] = earlier.get("schema")
    out["summary"] = _summary(merged_tasks, earlier.get("summary", {}))
    out["replaced_instances"] = replaced
    Path(args.output).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({"instances": len(merged_tasks),
                      "replaced": len(replaced),
                      "replaced_ids": replaced,
                      "model": conditions.get("model")}, indent=1))
    return 0


def _summary(tasks: list[dict[str, Any]], base: dict[str, Any]) -> dict[str, Any]:
    """Recount the summary from the merged tasks.

    A verdict is any outcome the harness decided about the model.  Only the
    outcomes that describe a problem with the run rather than with the model
    are not verdicts.
    """
    s = dict(base)
    resolved = sum(1 for t in tasks if t.get("outcome") == "RESOLVED_FULL")
    partial = sum(1 for t in tasks if t.get("outcome") == "RESOLVED_PARTIAL")
    verdicts = resolved + partial + sum(
        1 for t in tasks if t.get("outcome") == "RESOLVED_NO")
    s["checked"] = len(tasks)
    s["resolved_full"] = resolved
    s["resolved_partial"] = partial
    s["not_a_verdict"] = sum(1 for t in tasks
                              if t.get("outcome") not in
                              ("RESOLVED_FULL", "RESOLVED_PARTIAL", "RESOLVED_NO"))
    if len(tasks):
        s["resolved_rate"] = round(resolved / len(tasks), 4)
    if verdicts:
        s["resolved_rate_over_verdicts"] = round(resolved / verdicts, 4)
    return s


if __name__ == "__main__":
    raise SystemExit(main())
