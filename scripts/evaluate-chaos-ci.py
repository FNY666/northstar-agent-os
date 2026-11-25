#!/usr/bin/env python3
"""Run the offline chaos threshold evaluator as a CI/CD quality gate.

The script never contacts Alertmanager, PagerDuty, WeCom, or a bridge. A live
chaos runner must produce the JSON result first; this command only evaluates
that evidence and writes a machine-readable report plus an optional GitHub
Step Summary.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

# When invoked as ``python scripts/evaluate-chaos-ci.py`` Python puts only the
# scripts directory on sys.path. Add the checkout root explicitly so the
# evaluator works identically locally and in GitHub Actions.
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from examples.observability.chaos_thresholds import ABORT, PASS, WARN, Evaluation, evaluate


def _load_result(path: str) -> dict[str, Any]:
    raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("chaos result must be a JSON object")
    return value


def _write_json(path: str, payload: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _summary(result: dict[str, Any], evaluation: Evaluation) -> str:
    fault = result.get("fault", "unknown")
    lines = [
        "## Northstar chaos evaluation",
        "",
        f"- Fault: `{fault}`",
        f"- Verdict: **{evaluation.verdict.upper()}**",
        f"- PagerDuty created: `{bool(result.get('pagerduty_created', False))}`",
        f"- Outbox max depth: `{result.get('outbox_max_depth', 'n/a')}`",
        f"- Outbox oldest age: `{result.get('outbox_oldest_age_seconds', 'n/a')}s`",
        f"- Duplicate user-visible messages: `{result.get('duplicate_user_visible_messages', 'n/a')}`",
        "",
    ]
    if evaluation.reasons:
        lines.extend(["### Reasons", "", *[f"- `{reason}`" for reason in evaluation.reasons], ""])
    else:
        lines.extend(["No threshold violations detected.", ""])
    return "\n".join(lines)


def _emit_github_annotation(evaluation: Evaluation) -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    message = ", ".join(evaluation.reasons) or "chaos thresholds passed"
    command = "error" if evaluation.verdict == ABORT else "warning" if evaluation.verdict == WARN else "notice"
    print(f"::{command} title=Northstar chaos evaluation::{message}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", help="JSON result file, or '-' for stdin")
    parser.add_argument("--output", default="chaos-evaluation-report.json", help="Machine-readable report path")
    parser.add_argument(
        "--summary-file",
        default=os.environ.get("GITHUB_STEP_SUMMARY", ""),
        help="Markdown summary path; defaults to GITHUB_STEP_SUMMARY in Actions",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Return non-zero for WARN as well as ABORT; ABORT always fails",
    )
    args = parser.parse_args(argv)

    try:
        result = _load_result(args.result)
        evaluation = evaluate(result)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        report = {"evaluation": {"verdict": ABORT, "reasons": [f"invalid_input:{exc}"]}}
        _write_json(args.output, report)
        print(json.dumps(report, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2

    report = {"result": result, "evaluation": evaluation.as_dict()}
    _write_json(args.output, report)
    rendered_summary = _summary(result, evaluation)
    if args.summary_file:
        Path(args.summary_file).write_text(rendered_summary + "\n", encoding="utf-8")
    print(rendered_summary)
    _emit_github_annotation(evaluation)

    if evaluation.verdict == ABORT:
        return 2
    if evaluation.verdict == WARN and args.fail_on_warn:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
