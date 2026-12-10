"""Drive the whole ablation: every condition, every replicate, every task.

The driver is deliberately mechanical.  It runs the conditions in a fixed
order, writes each raw outcome to disk as it completes (so a crashed driver
loses nothing), and prints the scorecard at the end.

The tasks are named on the command line.  The default pair is the one the
audit uses: a security task and a bug-fix task.  Both come from the task
pack's own latest slice, both have an objective score, and both have a
hidden suite that exercises the behaviour the task statement names.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation  # noqa: E402
import scorecard as scorecard_module  # noqa: E402
import run_condition as runner  # noqa: E402

#: The tasks the audit runs by default: one security task and one bug fix,
#: both with a hidden suite.  A task whose hidden suite is empty would be
#: scored on the public checks alone, which the model can see; that is not a
#: measurement of whether the instructions helped.
DEFAULT_TASKS = ("py-sec-001-archive-path", "py-bug-001-bounded-retry")

#: The files the conditions offer to the model.  The leak audit asks whether
#: each of them was ever OPENED.
#: The files the conditions offer to the model, as the catalogue names
#: them.  The leak audit asks whether each was ever OPENED -- a file that
#: was only listed cost its listing row and bought nothing.
LISTED_IN_PROMPT = (
    "CLAUDE.md",
    ".northstar/skills/northstar-batch/SKILL.md",
    ".northstar/skills/northstar-verify/SKILL.md",
    ".northstar/skills/security-audit/SKILL.md",
)


#: Whether the independent blind judge runs.  Set from ``main`` so the
#: helper can stay a plain function.
args_judge_enabled = True
args_judge_model = "claude-fable-5-2"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tasks", nargs="*", default=list(DEFAULT_TASKS))
    parser.add_argument("--conditions", nargs="*", default=list(ablation.CONDITIONS))
    parser.add_argument("--replicates", type=int, default=ablation.REPLICATES)
    parser.add_argument("--model", default="claude-fable-5-2")
    parser.add_argument(
        "--max-turns",
        type=int,
        default=40,
        help="the ceiling per run; the code phase protocol needs a plan "
        "submission and an edit before it can verify, so a tight ceiling "
        "ends a run in error_postconditions_failed rather than in a score",
    )
    parser.add_argument(
        "--only",
        nargs="*",
        default=[],
        help="run only these task/condition/rN keys, e.g. "
        "py-sec-001-archive-path/B-domain/r2; lets disjoint workers run in "
        "parallel against the same harness",
    )
    parser.add_argument("--work-root", type=Path, default=HERE / "runs")
    parser.add_argument("--out", type=Path, default=HERE / "ablation-results.json")
    parser.add_argument(
        "--no-judge",
        action="store_true",
        help="skip the independent blind judge (the automated check score is still recorded)",
    )
    parser.add_argument("--judge-model", default="claude-fable-5-2")
    parser.add_argument(
        "--rescore",
        action="store_true",
        help="re-score every recorded run from its saved patch and exit; "
        "the model is not run again",
    )
    args = parser.parse_args(argv)

    global args_judge_enabled, args_judge_model
    args_judge_enabled = not args.no_judge
    args_judge_model = args.judge_model

    args.work_root.mkdir(parents=True, exist_ok=True)
    raw_path = args.out.with_suffix(".raw.json")
    outcomes: list[ablation.RunOutcome] = []
    if raw_path.is_file():
        outcomes = [
            _outcome_from_dict(document)
            for document in json.loads(raw_path.read_text(encoding="utf-8"))
        ]
        print(f"resuming with {len(outcomes)} recorded outcomes", flush=True)

    if args.rescore:
        _rescore(outcomes, raw_path, args.out)
        return 0

    done = {(o.task_id, o.condition, o.replicate) for o in outcomes}
    wanted = set(args.only)

    for task_id in args.tasks:
        for condition in args.conditions:
            for replicate in range(1, args.replicates + 1):
                key = (task_id, condition, replicate)
                if key in done:
                    print(f"skip {key} (already recorded)", flush=True)
                    continue
                if wanted and _key_name(key) not in wanted:
                    continue
                started = time.monotonic()
                print(f"== {task_id} {condition} r{replicate}", flush=True)
                outcome = runner.run_condition(
                    task_id=task_id,
                    condition=condition,
                    replicate=replicate,
                    work_root=args.work_root,
                    model=args.model,
                    max_turns=args.max_turns,
                )
                elapsed = time.monotonic() - started
                outcomes.append(outcome)
                raw_path.write_text(
                    json.dumps(
                        [o.as_dict() for o in outcomes], ensure_ascii=False, indent=2
                    )
                    + "\n",
                    encoding="utf-8",
                )
                print(
                    f"   score={outcome.score} public={outcome.public_passed}/"
                    f"{outcome.public_total} hidden={outcome.hidden_passed} "
                    f"subtype={outcome.subtype} opened={len(outcome.opened_files)} "
                    f"({elapsed:.0f}s)",
                    flush=True,
                )
                judge_score = _judge(outcome, ablation.TaskSpec.load(task_id))
                if judge_score is not None:
                    outcome.notes["judge_score"] = judge_score
                    print(f"   judge={judge_score}", flush=True)
                # The checkpoint is rewritten AFTER the judge, so a driver
                # that dies between the two keeps the judge's score too.
                # The judge is the slower half of a run's cost, and losing
                # it means re-running the model to recover a measurement
                # that was already paid for.
                raw_path.write_text(
                    json.dumps(
                        [o.as_dict() for o in outcomes], ensure_ascii=False, indent=2
                    )
                    + "\n",
                    encoding="utf-8",
                )
                if outcome.opened_files:
                    print(
                        "   opened: "
                        + ", ".join(outcome.opened_files[:12]),
                        flush=True,
                    )
                if outcome.error:
                    print(f"   error: {outcome.error}", flush=True)

    data = scorecard_module.scorecard(
        outcomes, listed_in_prompt=LISTED_IN_PROMPT, reachable=_reachable(outcomes)
    )
    args.out.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(scorecard_module.render_markdown(data))
    return 0


def _judge(outcome: ablation.RunOutcome, spec: ablation.TaskSpec) -> int | None:
    """The independent blind judge's score for one run, or None.

    The judge sees the task statement, the model's answer and the check
    outcomes, with every identifier stripped -- the condition name, the
    branch, the repository, the commit SHA.  It never sees which arm
    produced the answer.

    The judge's score is a SECOND measurement, not the score the pruning
    rule is applied to: the rule uses the automated check score, because
    that one is reproducible without a judge.
    """
    if not args_judge_enabled:
        return None
    try:
        import blind_judge

        judgement = blind_judge.judge_one(
            task_statement=spec.prompt,
            answer=outcome.patch or str(outcome.notes.get("final_text", "")),
            check_summary=(
                f"public checks: {outcome.public_passed}/{outcome.public_total} passed; "
                f"hidden suite: {'passed' if outcome.hidden_passed else 'failed'}; "
                f"run subtype: {outcome.subtype}"
            ),
            model=args_judge_model,
        )
    except Exception as error:
        outcome.notes["judge_error"] = type(error).__name__ + ": " + str(error)
        return None
    if judgement.error:
        outcome.notes["judge_error"] = judgement.error
        return None
    return judgement.score

def _reachable(outcomes: list[ablation.RunOutcome]) -> tuple[str, ...]:
    """The listed files that were actually present in a run's workspace.

    The leak audit's claim is about the MODEL -- "the model never opened
    these".  That claim is only about the model if the files were there
    to open.  A run that recorded reachability says so; a run that
    predates the reachability check says nothing, and is not assumed
    either way.
    """
    reachable: list[str] = []
    for outcome in outcomes:
        for path in outcome.notes.get("reachable_skills") or []:
            if path not in reachable:
                reachable.append(path)
    return tuple(reachable)


def _outcome_from_dict(document: dict) -> ablation.RunOutcome:
    """Rebuild an outcome from its recorded form."""
    return ablation.RunOutcome(
        condition=document["condition"],
        task_id=document["task_id"],
        replicate=document["replicate"],
        public_passed=document.get("public_passed", 0),
        public_total=document.get("public_total", 0),
        hidden_passed=document.get("hidden_passed", False),
        score=document.get("score", 0.0),
        opened_files=tuple(document.get("opened_files", ())),
        patch=document.get("patch", ""),
        subtype=document.get("subtype", ""),
        error=document.get("error", ""),
        system_prompt=document.get("system_prompt", ""),
        system_tokens=document.get("system_tokens", 0),
        notes=document.get("notes", {}),
    )


def _key_name(key: tuple[str, str, int]) -> str:
    """The name of one run key, as ``--only`` spells it."""
    task_id, condition, replicate = key
    return f"{task_id}/{condition}/r{replicate}"

def _rescore(outcomes, raw_path: Path, out_path: Path) -> None:
    """Re-score every recorded run from its saved patch, in place.

    The patch is the artefact the run left behind, so the score can always
    be recomputed from it.  A scoring bug therefore costs minutes to fix,
    not another full set of model runs.
    """
    changed = 0
    for outcome in outcomes:
        public_passed, public_total, hidden_passed = runner.rescore_patch(
            outcome.task_id, outcome.patch
        )
        score = ablation.score_from_checks(public_passed, public_total, hidden_passed)
        if (public_passed, public_total, hidden_passed, score) != (
            outcome.public_passed,
            outcome.public_total,
            outcome.hidden_passed,
            outcome.score,
        ):
            changed += 1
        outcome.public_passed = public_passed
        outcome.public_total = public_total
        outcome.hidden_passed = hidden_passed
        outcome.score = score
        print(
            f"rescore {outcome.task_id} {outcome.condition} r{outcome.replicate}: "
            f"score={score} public={public_passed}/{public_total} "
            f"hidden={hidden_passed}",
            flush=True,
        )
    raw_path.write_text(
        json.dumps([o.as_dict() for o in outcomes], ensure_ascii=False, indent=2)
        + "\n",
        encoding="utf-8",
    )
    data = scorecard_module.scorecard(
        outcomes, listed_in_prompt=LISTED_IN_PROMPT, reachable=_reachable(outcomes)
    )
    out_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"{changed} of {len(outcomes)} runs changed score", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())


def _rescore(outcomes, raw_path: Path, out_path: Path) -> None:
    """Re-score every recorded run from its saved patch, in place.

    The patch is the artefact the run left behind, so the score can always
    be recomputed from it.  A scoring bug therefore costs minutes to fix,
    not another full set of model runs.
    """
    changed = 0
    for outcome in outcomes:
        public_passed, public_total, hidden_passed = runner.rescore_patch(
            outcome.task_id, outcome.patch
        )
        score = ablation.score_from_checks(public_passed, public_total, hidden_passed)
        if (public_passed, public_total, hidden_passed, score) != (
            outcome.public_passed,
            outcome.public_total,
            outcome.hidden_passed,
            outcome.score,
        ):
            changed += 1
        outcome.public_passed = public_passed
        outcome.public_total = public_total
        outcome.hidden_passed = hidden_passed
        outcome.score = score
        print(
            f"rescore {outcome.task_id} {outcome.condition} r{outcome.replicate}: "
            f"score={score} public={public_passed}/{public_total} "
            f"hidden={hidden_passed}",
            flush=True,
        )
    raw_path.write_text(
        json.dumps([o.as_dict() for o in outcomes], ensure_ascii=False, indent=2)
        + "\n",
        encoding="utf-8",
    )
    data = scorecard_module.scorecard(
        outcomes, listed_in_prompt=LISTED_IN_PROMPT, reachable=_reachable(outcomes)
    )
    out_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"{changed} of {len(outcomes)} runs changed score", flush=True)
