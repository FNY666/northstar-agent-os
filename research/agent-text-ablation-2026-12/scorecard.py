"""The scorecard: turn the ablation's raw outcomes into the audit's report.

The scorecard answers four questions, and answers them from measurements
rather than impressions:

1. **Which documents were never opened?**  A file that was only *listed* in
   the prompt was never opened.  Its bytes were still spent on every run
   that listed it.
2. **Where did the extra text help?**  A condition whose median score beat
   the smaller condition's median by the pre-registered margin.
3. **Where did it hurt?**  A condition whose median was *below* the
   smaller condition's median -- the extra text made things worse, and no
   amount of "it is probably useful" survives that.
4. **What is pruned?**  Everything that did not pass the pre-registered
   rule.

The scorecard also reports the LEAK AUDIT: which files were in the prompt
versus which were actually opened.  A document that is listed but never
opened is a document whose only effect is the context it costs.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

import ablation


@dataclass
class ConditionScore:
    """The aggregated result for one condition."""

    condition: str
    scores: list[float] = field(default_factory=list)
    public_passed: list[int] = field(default_factory=list)
    hidden_passed: list[bool] = field(default_factory=list)
    system_tokens: list[int] = field(default_factory=list)
    opened_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    judge_scores: list[int] = field(default_factory=list)
    #: The per-test counts, when the run recorded them.  A run's score
    #: is the pack's command-level outcome, so it can only be 0, 50 or
    #: 100; the per-test counts are the finer measurement that can tell
    #: two arms apart when both of them pass every command.
    graded: list[dict[str, Any]] = field(default_factory=list)
    #: The listed files that were present in the agent's workspace.  A
    #: file that was never there was never "opened".
    reachable: list[str] = field(default_factory=list)
    #: The listed files that were advertised but absent.
    unreachable: list[str] = field(default_factory=list)
    #: The model's OWN tests, per run: the tests the fixture did not
    #: define.  This is the finer measurement -- the score can only be
    #: 0, 50 or 100, so an arm that passes every command is
    #: indistinguishable from another arm that passes every command.
    #: The count of the model's own tests is the spread the score
    #: cannot show.
    model_tests_written: list[int] = field(default_factory=list)

    @property
    def median(self) -> float:
        return ablation.median(self.scores)

    @property
    def graded_summary(self) -> str:
        """The per-test counts, as one cell: ``14/14, 3/3``."""
        if not self.graded:
            return "—"
        parts: list[str] = []
        for entry in self.graded:
            public = entry.get("public_tests_total")
            hidden = entry.get("hidden_tests_total")
            if not public and not hidden:
                continue
            pieces = []
            if public:
                pieces.append(f"{entry.get('public_tests_passed', 0)}/{public}")
            if hidden:
                pieces.append(f"{entry.get('hidden_tests_passed', 0)}/{hidden}")
            parts.append(", ".join(pieces))
        return "; ".join(parts) if parts else "—"

    @property
    def mean(self) -> float:
        return round(sum(self.scores) / len(self.scores), 2) if self.scores else 0.0

    @property
    def model_tests_median(self) -> float | None:
        """The median count of the model's own tests, or None.

        None means the runs did not record it, which is a different
        fact from a median of zero.  A report that says "the finer
        metric has no spread" must not be able to say it of a metric
        that was never measured.
        """
        if not self.model_tests_written:
            return None
        return ablation.median(self.model_tests_written)

    def as_dict(self) -> dict[str, Any]:
        return {
            "condition": self.condition,
            "runs": len(self.scores),
            "scores": self.scores,
            "median": self.median,
            "mean": self.mean,
            "public_passed": self.public_passed,
            "hidden_passed": self.hidden_passed,
            "system_tokens": self.system_tokens,
            "opened_files": sorted(set(self.opened_files)),
            "errors": self.errors,
            "judge_scores": self.judge_scores,
            "graded": self.graded,
            "graded_summary": self.graded_summary,
            "model_tests_written": self.model_tests_written,
            "model_tests_median": self.model_tests_median,
        }


def aggregate(outcomes: Iterable[ablation.RunOutcome]) -> dict[str, ConditionScore]:
    """Group raw outcomes by condition."""
    grouped: dict[str, ConditionScore] = {}
    for outcome in outcomes:
        entry = grouped.setdefault(outcome.condition, ConditionScore(outcome.condition))
        entry.scores.append(outcome.score)
        entry.public_passed.append(outcome.public_passed)
        entry.hidden_passed.append(outcome.hidden_passed)
        entry.system_tokens.append(outcome.system_tokens)
        entry.opened_files.extend(outcome.opened_files)
        judge = outcome.notes.get("judge_score")
        if isinstance(judge, int):
            entry.judge_scores.append(judge)
        graded = outcome.notes.get("graded")
        if isinstance(graded, dict):
            entry.graded.append(graded)
            written = graded.get("model_tests_written")
            if isinstance(written, int):
                entry.model_tests_written.append(written)
        reachable = outcome.notes.get("reachable_skills")
        if isinstance(reachable, list):
            entry.reachable.extend(str(path) for path in reachable)
        unreachable_paths = outcome.notes.get("unreachable_skills")
        if isinstance(unreachable_paths, list):
            entry.unreachable.extend(str(path) for path in unreachable_paths)
        if outcome.error:
            entry.errors.append(outcome.error)
    return grouped


def never_opened(
    grouped: dict[str, ConditionScore],
    listed_in_prompt: Sequence[str],
    *,
    reachable: Sequence[str] | None = None,
) -> list[str]:
    """The listed files that no run ever opened.

    This is the leak audit's answer: a file that was offered to the model
    and never opened cost context and bought nothing.

    THE COMPARISON IS ON THE BASENAME, because the catalogue names a skill
    by its path (``CLAUDE.md``, ``.northstar/skills/<name>/SKILL.md``) while
    the transcript records the path the model actually opened inside the
    workspace.  Matching on the basename keeps the two comparable without
    pretending the prefix is the same.

    The basename is only sound when it is UNIQUE.  Three different skills
    are all called ``SKILL.md``, so a bare basename match would mark all
    three as opened the moment one of them was opened -- and the leak
    audit would under-report exactly what it exists to find.  A basename
    that more than one listed file shares is therefore matched on the
    skill's own DIRECTORY NAME instead, which is the distinctive part of
    the path.

    ``reachable`` narrows the claim.  A file that was never present in
    the agent's workspace was not "opened" in any meaningful sense -- it
    was never there to open -- and a leak audit that cannot tell those
    apart measures the harness's plumbing instead of the model.  When the
    reachability is known, an UNREACHABLE file is reported separately
    rather than counted as a refusal to read.
    """
    opened: set[str] = set()
    for entry in grouped.values():
        for path in entry.opened_files:
            opened.add(path)
            opened.add(path.rsplit("/", 1)[-1])
    basenames = [path.rsplit("/", 1)[-1] for path in listed_in_prompt]
    shared = {base for base in basenames if basenames.count(base) > 1}
    never: list[str] = []
    for path in listed_in_prompt:
        base = path.rsplit("/", 1)[-1]
        if base in shared:
            # A shared basename: match on the skill's own directory name,
            # which is the distinctive part of the path.
            folder = path.rsplit("/", 2)[-2] if "/" in path else path
            if any(folder in opened_path for opened_path in opened):
                continue
        elif path in opened or base in opened:
            continue
        never.append(path)
    if reachable is None:
        return sorted(never)
    reachable_set = set(reachable)
    return sorted(path for path in never if path in reachable_set)


def unreachable(
    grouped: dict[str, ConditionScore],
    listed_in_prompt: Sequence[str],
    reachable: Sequence[str],
) -> list[str]:
    """The listed files that were never present in the agent's workspace.

    These are the files the catalogue offered and the model could not
    have opened, because the harness did not put them where the agent
    could reach them.  They are NOT evidence that the model declined to
    read them.

    An empty list is the honest state after the harness fix; a non-empty
    one means the catalogue is advertising paths that do not exist.
    """
    reachable_set = set(reachable)
    return sorted(path for path in listed_in_prompt if path not in reachable_set)


def scorecard(
    outcomes: Sequence[ablation.RunOutcome],
    *,
    listed_in_prompt: Sequence[str] = (),
    reachable: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Build the scorecard from the raw outcomes.

    ``reachable`` is the set of listed files that were actually present
    in the agent's workspace.  It is what makes the leak audit's claim
    about the MODEL rather than a claim about the HARNESS.
    """
    grouped = aggregate(outcomes)

    by_condition = {name: entry.as_dict() for name, entry in grouped.items()}

    verdicts: list[dict[str, Any]] = []
    full = grouped.get(ablation.CONDITION_FULL)
    minimal = grouped.get(ablation.CONDITION_MINIMAL)
    if full is not None and minimal is not None:
        verdicts.append(
            ablation.verdict(
                full.scores, minimal.scores, ablation.CONDITION_FULL, ablation.CONDITION_MINIMAL
            ).as_dict()
        )
    domain = grouped.get(ablation.CONDITION_DOMAIN)
    if domain is not None and minimal is not None:
        verdicts.append(
            ablation.verdict(
                domain.scores, minimal.scores, ablation.CONDITION_DOMAIN, ablation.CONDITION_MINIMAL
            ).as_dict()
        )

    return {
        "conditions": by_condition,
        "verdicts": verdicts,
        "never_opened": never_opened(
            grouped, listed_in_prompt, reachable=reachable
        ),
        "unreachable": unreachable(grouped, listed_in_prompt, reachable or ()),
        "listed_in_prompt": list(listed_in_prompt),
        "reachable_in_prompt": list(reachable or ()),
        "pruning_rule": ablation.PRUNING_RULE,
        "pruning_margin": ablation.PRUNING_MARGIN,
        "replicates": ablation.REPLICATES,
    }


def render_markdown(scorecard_data: dict[str, Any]) -> str:
    """Render the scorecard as the report's scorecard table."""
    lines: list[str] = []
    lines.append("## Scorecard")
    lines.append("")
    lines.append(f"Pre-registered pruning rule: **{scorecard_data['pruning_rule']}**.")
    lines.append("")
    lines.append(
        "| Condition | Runs | Median | Mean | Public checks passed | Hidden suite "
        "| Blind judge (median) | Instruction tokens |"
    )
    lines.append("|---|---|---|---|---|---|---|---|")
    for name, entry in scorecard_data["conditions"].items():
        public = entry["public_passed"]
        hidden = entry["hidden_passed"]
        tokens = entry["system_tokens"]
        judges = entry.get("judge_scores") or []
        judge_median = ablation.median(judges) if judges else "-"
        lines.append(
            f"| {name} | {entry['runs']} | {entry['median']} | {entry['mean']} | "
            f"{sum(public)}/{sum(public)} | {sum(1 for h in hidden if h)}/{len(hidden)} | "
            f"{judge_median} | {tokens[0] if tokens else 0} |"
        )
    lines.append("")
    lines.append("### The finer measurement: the model's own tests")
    lines.append("")
    lines.append(
        "The score can only be 0, 50 or 100, so an arm that passes every "
        "command is indistinguishable from another arm that passes every "
        "command. This is the count of the model's OWN tests -- the ones the "
        "fixture did not define -- which is the spread the score cannot show. "
        "It is a SECONDARY measurement: the pre-registered rule is applied to "
        "the score, not to this."
    )
    lines.append("")
    lines.append("| Condition | Runs | Model's own tests (median) | Range |")
    lines.append("|---|---|---|---|")
    for name, entry in scorecard_data["conditions"].items():
        written = entry.get("model_tests_written") or []
        if not written:
            lines.append(f"| {name} | {entry['runs']} | not recorded | - |")
            continue
        median = entry.get("model_tests_median")
        lines.append(
            f"| {name} | {entry['runs']} | {median} | "
            f"{min(written)}-{max(written)} |"
        )
    lines.append("")
    if scorecard_data["verdicts"]:
        lines.append("### The rule, applied")
        lines.append("")
        lines.append("| Larger set | Smaller set | Larger median | Smaller median | Margin | Keep larger? |")
        lines.append("|---|---|---|---|---|---|")
        for verdict in scorecard_data["verdicts"]:
            lines.append(
                f"| {verdict['larger']} | {verdict['smaller']} | {verdict['larger_median']} | "
                f"{verdict['smaller_median']} | {verdict['margin']} | "
                f"{'yes' if verdict['keep_larger'] else 'NO -- prune'} |"
            )
        lines.append("")
    if scorecard_data.get("unreachable"):
        lines.append("### Listed in the prompt, but NOT present in the agent's workspace")
        lines.append("")
        lines.append(
            "These were advertised to the model at paths that did not exist in its "
            "workspace. They cannot be counted as \"never opened\" -- they were never "
            "there to open. This is a harness fault, not a finding about the model."
        )
        lines.append("")
        for path in scorecard_data["unreachable"]:
            lines.append(f"- `{path}`")
        lines.append("")
    if scorecard_data["never_opened"]:
        lines.append("### Listed in the prompt, never opened")
        lines.append("")
        for path in scorecard_data["never_opened"]:
            lines.append(f"- `{path}`")
        lines.append("")
    return "\n".join(lines)
