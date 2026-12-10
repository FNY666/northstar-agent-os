"""Fill the audit report's scorecard section from the measured runs.

The scorecard is a table of numbers the tree cannot compute on its own
-- it needs the runs.  But once the runs are measured, the TABLE is
mechanical: it is the scorecard module's output, rendered into a
section of the report.  Filling it by hand is how a report ends up
quoting a median that no run produced.

So this writes the section from the measurement, and the report's own
check (`tests/agent_text_measurements.py`) can then verify that the
section it contains is the one the measurement produces.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ablation  # noqa: E402
import scorecard as scorecard_module  # noqa: E402
import drive_ablation  # noqa: E402

#: The placeholder the report carries where the scorecard goes.
MARKER = "<!-- SCORECARD -->"


def render_section(data: dict) -> str:
    """The scorecard section, as markdown."""
    lines: list[str] = []
    lines.append(MARKER)
    lines.append("")
    lines.append(
        "Pre-registered rule, fixed before any run: **the larger text set is "
        "deleted unless its median score is at least 2 points above the "
        "smaller text set's median.**"
    )
    lines.append("")
    lines.append(
        "| Condition | Runs | Median score | Mean | Public checks | Hidden suite "
        "| Per-test counts | Blind judge (median) | Instruction tokens |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|")
    order = (
        ablation.CONDITION_FULL,
        ablation.CONDITION_DOMAIN,
        ablation.CONDITION_MINIMAL,
    )
    for name in order:
        entry = data["conditions"].get(name)
        if entry is None:
            continue
        judges = entry.get("judge_scores") or []
        judge_median = ablation.median(judges) if judges else "—"
        public = entry["public_passed"]
        hidden = entry["hidden_passed"]
        tokens = entry["system_tokens"]
        graded = entry.get("graded_summary") or "—"
        lines.append(
            f"| `{name}` | {entry['runs']} | {entry['median']} | {entry['mean']} | "
            f"{sum(public)}/{len(public) if public else 0} | "
            f"{sum(1 for h in hidden if h)}/{len(hidden)} | {graded} | "
            f"{judge_median} | {tokens[0] if tokens else 0} |"
        )
    lines.append("")
    lines.append(
        "#### The finer measurement: the model's own tests"
    )
    lines.append("")
    lines.append(
        "The score can only be 0, 50 or 100, so an arm that passes every "
        "command is indistinguishable from another arm that passes every "
        "command.  This is the count of the model's OWN tests -- the ones the "
        "fixture did not define -- which is the spread the score cannot show.  "
        "It is a SECONDARY measurement: the pre-registered rule is applied to "
        "the score, not to this."
    )
    lines.append("")
    lines.append("| Condition | Runs | Model's own tests (median) | Range |")
    lines.append("|---|---|---|---|")
    for name in order:
        entry = data["conditions"].get(name)
        if entry is None:
            continue
        written = entry.get("model_tests_written") or []
        if not written:
            lines.append(f"| `{name}` | {entry['runs']} | not recorded | - |")
            continue
        lines.append(
            f"| `{name}` | {entry['runs']} | {entry.get('model_tests_median')} | "
            f"{min(written)}-{max(written)} |"
        )
    lines.append("")
    if data.get("verdicts"):
        lines.append("#### The rule, applied")
        lines.append("")
        lines.append(
            "| Larger text set | Smaller text set | Larger median | Smaller median "
            "| Margin | Keep the larger? |"
        )
        lines.append("|---|---|---|---|---|---|")
        for verdict in data["verdicts"]:
            lines.append(
                f"| `{verdict['larger']}` | `{verdict['smaller']}` | "
                f"{verdict['larger_median']} | {verdict['smaller_median']} | "
                f"{verdict['margin']} | "
                f"{'**yes**' if verdict['keep_larger'] else '**NO — prune**'} |"
            )
        lines.append("")
    if data.get("never_opened"):
        lines.append("#### Listed in the prompt, never opened")
        lines.append("")
        for path in data["never_opened"]:
            lines.append(f"* `{path}`")
        lines.append("")
    return "\n".join(lines)


def fill(report_path: Path, data: dict) -> bool:
    """Replace the scorecard section in the report.  True if it changed."""
    text = report_path.read_text(encoding="utf-8")
    section = render_section(data)
    pattern = re.compile(
        re.escape(MARKER) + r".*?(?=\n### |\n---|\Z)", re.DOTALL
    )
    if not pattern.search(text):
        raise SystemExit(f"{report_path}: the {MARKER} marker is not there")
    updated = pattern.sub(section.rstrip() + "\n", text, count=1)
    if updated == text:
        return False
    report_path.write_text(updated, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "raw", nargs="*", type=Path, help="the workers' raw files"
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=HERE.parents[1] / "docs" / "design" / "agent-text-audit.md",
    )
    args = parser.parse_args(argv)

    import merge_workers

    documents, problems = merge_workers.merge(args.raw)
    for problem in problems:
        print("merge: " + problem)
    if problems:
        return 1

    outcomes = [
        drive_ablation._outcome_from_dict(document) for document in documents
    ]
    data = scorecard_module.scorecard(
        outcomes,
        listed_in_prompt=drive_ablation.LISTED_IN_PROMPT,
        reachable=drive_ablation._reachable(outcomes),
    )
    changed = fill(args.report, data)
    print(f"scorecard filled from {len(outcomes)} runs (changed: {changed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
