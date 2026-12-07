"""The audit's own measurements, as an executable check.

The agent-text audit learned one failure mode that repeated throughout it:
**a document that quotes a number drifts from the code that produced it.**
The inventory quoted byte counts, the pruning table quoted before/after
sizes, the results table quoted a test count -- and each of those was a
hand-typed copy of something the tree can compute.

This module makes those copies checkable.  It does not check the prose is
*good*; it checks the prose is *true*.  A number stated in the audit's own
documents must agree with the number the repository computes, or the
check fails and names both values.

This is the brief's step 4 applied to the audit itself: a recurring
failure mode becomes a test, not another paragraph of prose.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]

#: The audit's report.
REPORT = Path("docs/design/agent-text-audit.md")


def _report_text(root: Path = ROOT) -> str:
    path = root / REPORT
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8")


def _section(text: str, heading: str) -> str:
    """The text of one section, up to the next heading of the same level.

    Scoping matters: the report carries several tables with similar
    shapes, and a check that reads the whole document will pick up the
    wrong rows.  The section is located by its own heading, so the check
    reads what it means to read.

    The heading's LEVEL is found first, so a ``###`` subsection is found
    as reliably as a ``##`` section, and the search stops at the next
    heading of that level rather than running to the end of the file.
    """
    lines = text.splitlines()
    level = None
    collected: list[str] = []
    inside = False
    for line in lines:
        match = re.match(r"^(#{2,6})\s+(.*)$", line)
        if match:
            marks, title = match.group(1), match.group(2).strip()
            if level is None:
                # The first heading that names what we want sets the level.
                title = re.sub(r"^\d+\.\s*", "", title)
                if not title.startswith(heading):
                    continue
                level = len(marks)
                inside = True
                continue
            if len(marks) <= level:
                break
        if inside:
            collected.append(line)
    return "\n".join(collected)


#: The pruning table's row format: ``| `path` | before | after | delta |``.
_TABLE_ROW = re.compile(
    r"^\|\s*`(?P<path>[^`]+)`\s*\|\s*(?P<before>\d+)\s*\|\s*(?P<after>\d+)\s*\|",
    re.MULTILINE,
)


def pruning_table(root: Path = ROOT) -> dict[str, tuple[int, int]]:
    """The report's pruning table: path -> (before bytes, after bytes)."""
    section = _section(_report_text(root), "What was pruned")
    rows: dict[str, tuple[int, int]] = {}
    for match in _TABLE_ROW.finditer(section):
        rows[match.group("path")] = (int(match.group("before")), int(match.group("after")))
    return rows


def pruning_drift(root: Path = ROOT) -> list[str]:
    """Rows whose ``after`` is not the file's current size.

    The ``after`` column is a claim about the tree as it stands now.  If
    the file has changed since the table was written, the table is stale
    and says something untrue about the repository.

    The lookup is by repository-relative PATH, not by basename: two
    files in different directories can share a basename, and matching on
    the basename would let one file's size answer for another's.
    """
    problems: list[str] = []
    for path, (_before, after) in sorted(pruning_table(root).items()):
        target = root / path
        if not target.is_file():
            problems.append(f"pruning table names a file that is not in the tree: {path}")
            continue
        actual = target.stat().st_size
        if actual != after:
            problems.append(
                f"pruning table says {path} is {after} bytes; the tree says {actual}"
            )
    return problems


def _total_claims(root: Path = ROOT) -> list[tuple[int, int]]:
    """The report's stated before/after totals."""
    section = _section(_report_text(root), "What was pruned")
    pattern = re.compile(
        r"\*\*Total\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*",
        re.MULTILINE,
    )
    return [(int(a), int(b)) for a, b in pattern.findall(section)]


def total_drift(root: Path = ROOT) -> list[str]:
    """The stated total does not equal the sum of the rows above it."""
    problems: list[str] = []
    rows = pruning_table(root)
    if not rows:
        return problems
    before = sum(value[0] for value in rows.values())
    after = sum(value[1] for value in rows.values())
    for claimed_before, claimed_after in _total_claims(root):
        if claimed_before != before or claimed_after != after:
            problems.append(
                f"the report's total says {claimed_before}->{claimed_after}; "
                f"the rows sum to {before}->{after}"
            )
    return problems


#: The per-line classification table's row format:
#: ``| `path` | bytes | restates | checkable | irreducible |``.
_CLASS_ROW = re.compile(
    r"^\|\s*`(?P<path>[^`]+)`\s*\|\s*(?P<bytes>\d+)\s*\|\s*(?P<restates>\d+)\s*\|\s*"
    r"(?P<checkable>\d+)\s*\|\s*(?P<irreducible>\d+)\s*\|",
    re.MULTILINE,
)


def classification_table(root: Path = ROOT) -> dict[str, tuple[int, int, int, int]]:
    """The report's per-line classification table."""
    section = _section(_report_text(root), "The classification is per LINE")
    rows: dict[str, tuple[int, int, int, int]] = {}
    for match in _CLASS_ROW.finditer(section):
        rows[match.group("path")] = (
            int(match.group("bytes")),
            int(match.group("restates")),
            int(match.group("checkable")),
            int(match.group("irreducible")),
        )
    return rows


def classification_drift(root: Path = ROOT) -> list[str]:
    """Rows whose byte count no longer matches the file on disk.

    The class columns are recomputed here too, from the same classifier
    the audit used.  A class column that drifts is worse than a stale
    byte count: it is the audit's central claim about the tree, and it
    would be wrong in the direction that matters.
    """
    problems: list[str] = []
    try:
        import agent_text_inventory as inventory
    except ImportError:  # pragma: no cover - the module ships beside this one
        return ["the inventory module is not importable"]

    for path, (size, restates, checkable, irreducible) in sorted(
        classification_table(root).items()
    ):
        target = root / path
        if not target.is_file():
            problems.append(f"classification table names a missing file: {path}")
            continue
        actual_size = target.stat().st_size
        if actual_size != size:
            problems.append(
                f"classification table says {path} is {size} bytes; "
                f"the tree says {actual_size}"
            )
        text = target.read_text(encoding="utf-8")
        computed = {"restates-code": 0, "mechanically-checkable": 0, "irreducible": 0}
        for assertion in inventory.assertions(text):
            computed[assertion.claim] = computed.get(assertion.claim, 0) + assertion.bytes
        actual = (
            computed.get(inventory.RESTATES_CODE, 0),
            computed.get(inventory.MECHANICALLY_CHECKABLE, 0),
            computed.get(inventory.IRREDUCIBLE, 0),
        )
        claimed = (restates, checkable, irreducible)
        if actual != claimed:
            problems.append(
                f"classification table for {path}: report says {claimed}; "
                f"the classifier says {actual}"
            )
    return problems


#: The scorecard's row format:
#: ``| `condition` | runs | median | mean | ... |``.
_SCORECARD_ROW = re.compile(
    r"^\|\s*`(?P<condition>[A-C]-[a-z]+)`\s*\|\s*(?P<runs>\d+)\s*\|\s*"
    r"(?P<median>[\d.]+)\s*\|\s*(?P<mean>[\d.]+)\s*\|",
    re.MULTILINE,
)

#: Where the measured runs live, relative to the repository root.
RUNS = Path("research/agent-text-ablation-2026-12/runs")


def scorecard_rows(root: Path = ROOT) -> dict[str, tuple[int, float, float]]:
    """The report's scorecard rows: condition -> (runs, median, mean)."""
    section = _section(_report_text(root), "The scorecard")
    rows: dict[str, tuple[int, float, float]] = {}
    for match in _SCORECARD_ROW.finditer(section):
        rows[match.group("condition")] = (
            int(match.group("runs")),
            float(match.group("median")),
            float(match.group("mean")),
        )
    return rows


def _measured_conditions(root: Path = ROOT) -> tuple[dict[str, list[float]], list[str]]:
    """The scores per condition, from the recorded runs.

    A run key that appears in two files is a problem, not a run counted
    twice: the ablation's merger refuses it for the same reason.  Two
    files claiming the same measurement mean the replicates are not
    independent, and every number below would be wrong.
    """
    runs = root / RUNS
    if not runs.is_dir():
        return {}, []
    scores: dict[str, list[float]] = {}
    problems: list[str] = []
    seen: dict[tuple[str, str, int], str] = {}
    for path in sorted(runs.glob("*.raw.json")):
        try:
            documents = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            problems.append(f"{path.name} is not valid JSON")
            continue
        for document in documents:
            condition = document.get("condition")
            if not condition:
                continue
            key = (
                document.get("task_id", ""),
                condition,
                document.get("replicate", 0),
            )
            if key in seen:
                problems.append(
                    f"run {key[0]}/{key[1]}/r{key[2]} is recorded in both "
                    f"{seen[key]} and {path.name}"
                )
                continue
            seen[key] = path.name
            scores.setdefault(condition, []).append(float(document.get("score") or 0.0))
    return scores, problems


def scorecard_drift(root: Path = ROOT) -> list[str]:
    """The report's scorecard does not match the recorded runs.

    The scorecard is generated from the runs by the ablation harness, so
    it is checkable like every other measurement in the report: the run
    count, the median and the mean must be the ones the recorded runs
    produce.
    """
    measured, problems = _measured_conditions(root)
    if not measured:
        return problems
    for condition, (runs, median, mean) in sorted(scorecard_rows(root).items()):
        scores = measured.get(condition)
        if not scores:
            problems.append(
                f"the scorecard reports {condition} but no recorded run produced it"
            )
            continue
        if runs != len(scores):
            problems.append(
                f"the scorecard says {condition} has {runs} runs; "
                f"{len(scores)} are recorded"
            )
        actual_median = _median(scores)
        actual_mean = round(sum(scores) / len(scores), 2)
        if median != actual_median:
            problems.append(
                f"the scorecard says {condition} has median {median}; "
                f"the runs give {actual_median}"
            )
        if mean != actual_mean:
            problems.append(
                f"the scorecard says {condition} has mean {mean}; "
                f"the runs give {actual_mean}"
            )
    return problems


def saturation_drift(root: Path = ROOT) -> list[str]:
    """The report's dynamic-range claim does not match the recorded runs.

    The audit's own scorecard says the score saturated -- every run
    earned every check -- and that the resulting margin is therefore
    uninformative.  A claim like that rots exactly like the prose the
    audit was commissioned to prune, so it is checked: the report's
    stated spread must be the spread the runs have.
    """
    section = _section(_report_text(root), "The result, and what it does")
    if "dynamic range" not in section:
        return []
    measured, _problems = _measured_conditions(root)
    if not measured:
        return []
    scores = [score for values in measured.values() for score in values]
    if not scores:
        return []
    spread = max(scores) - min(scores)
    stated = re.search(
        r"spread\s+across\s+all\s+(?:eighteen|\d+)\s+runs\s+is\s+\*\*zero\*\*",
        section,
    )
    if not stated:
        return []
    if spread != 0.0:
        return [
            f"the report says the score's spread is zero; the runs give {spread}"
        ]
    return []


def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (float(ordered[middle - 1]) + float(ordered[middle])) / 2.0


#: The conditions table's row format:
#: ``| **A-full** | ... | 5803 | 1444 |``.
_CONDITION_ROW = re.compile(
    r"^\|\s*\*\*(?P<condition>[ABC]-[a-z]+)\*\*\s*\|[^|]*\|\s*"
    r"(?P<bytes>\d+)\s*\|\s*(?P<tokens>\d+)\s*\|",
    re.MULTILINE,
)


def condition_table(root: Path = ROOT) -> dict[str, tuple[int, int]]:
    """The report's conditions table: condition -> (bytes, tokens)."""
    section = _section(_report_text(root), "The conditions")
    rows: dict[str, tuple[int, int]] = {}
    for match in _CONDITION_ROW.finditer(section):
        rows[match.group("condition")] = (
            int(match.group("bytes")),
            int(match.group("tokens")),
        )
    return rows


def _condition_text(root: Path, condition: str) -> str | None:
    """The instruction text the harness builds for one condition.

    The harness's own module is not imported here: it pulls in the task
    pack, which needs the whole repository.  The three arms are built
    from the text snapshot and the catalogue rows, and both are simple
    enough to reproduce here -- which is the point, because a second
    implementation of the same construction is a SECOND opinion on the
    numbers, not a copy of them.
    """
    snapshot = root / Path(
        "research/agent-text-ablation-2026-12/textsets"
    )
    if not snapshot.is_dir():
        return None
    root_instructions = snapshot / "CLAUDE.md"
    if not root_instructions.is_file():
        return None

    catalogue: list[str] = []
    for skill_file in sorted(snapshot.rglob("SKILL.md")):
        name, description = _frontmatter(skill_file)
        folder = name or skill_file.parent.name
        catalogue.append(
            json.dumps(
                {
                    "description": description,
                    "name": folder,
                    "path": f".northstar/skills/{folder}/SKILL.md",
                    "source": "workspace:.northstar",
                    "trust": "low",
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        )

    if condition == "A-full":
        parts = [root_instructions.read_text(encoding="utf-8"), "", "== Available skills =="]
        parts.extend(catalogue)
        return "\n".join(parts).strip() + "\n"
    if condition == "B-domain":
        parts = ["== Available skills =="]
        parts.extend(catalogue)
        return "\n".join(parts).strip() + "\n"
    if condition == "C-minimal":
        return (
            "You are a Northstar Agent OS coworker running inside a governed runtime.\n"
            "Read before you write. Prefer the narrowest tool call that answers the "
            "question.\n"
            "Finish with a short report: what you did, what you verified, what you did "
            "not verify.\n"
        )
    return None


def _frontmatter(path: Path) -> tuple[str, str]:
    """A SKILL.md's frontmatter name and description."""
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return "", ""
    parts = text.split("---", 2)
    if len(parts) < 3:
        return "", ""
    fields: dict[str, str] = {}
    for line in parts[1].splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields[key.strip()] = value.strip().strip('"').strip("'")
    return fields.get("name", ""), fields.get("description", "")


def condition_drift(root: Path = ROOT) -> list[str]:
    """The conditions table does not match what the harness builds.

    The table says what each arm's instruction text weighs.  The harness
    builds that text, so the table is checkable: the bytes and the
    tokens must be what the harness actually produces.
    """
    problems: list[str] = []
    for condition, (size, tokens) in sorted(condition_table(root).items()):
        instructions = _condition_text(root, condition)
        if instructions is None:
            continue
        actual_bytes = len(instructions.encode("utf-8"))
        actual_tokens = (len(instructions) + 3) // 4
        if actual_bytes != size:
            problems.append(
                f"the conditions table says {condition} is {size} bytes; "
                f"the text is {actual_bytes}"
            )
        if actual_tokens != tokens:
            problems.append(
                f"the conditions table says {condition} is {tokens} tokens; "
                f"the text is {actual_tokens}"
            )
    return problems


def component_diff_drift(root: Path = ROOT) -> list[str]:
    """The report's claim that the diff touches no component code.

    The runtime suite's 26 failures are described in the report as a
    CONTROL -- the same failures at the base commit and at HEAD -- and
    that is only true if the branch changes nothing under `components/`.
    The claim is therefore checkable: the diff against the base commit
    must not touch the component tree.

    The git commands run against the real repository and the report is
    read from ``root``, so the check can be exercised on a copy of the
    report without a second clone.
    """
    section = _section(_report_text(root), "Test results")
    if "changes nothing under" not in section:
        return []
    base = _base_commit(root)
    if base is None:
        return []
    result = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--name-only", base, "HEAD", "--", "components/"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    changed = [line for line in result.stdout.splitlines() if line.strip()]
    if changed:
        return [
            "the report says the diff changes nothing under components/, "
            "but these changed: " + ", ".join(changed[:5])
        ]
    return []


def _base_commit(root: Path) -> str | None:
    """The commit the branch's diff is measured against.

    The report names its base commit explicitly, so the check reads the
    name from the report rather than guessing: a check that guessed the
    base would be checking a different thing than the report claims.
    """
    text = _report_text(root)
    match = re.search(r"`([0-9a-f]{7,40})`, this branch's base commit", text)
    if not match:
        return None
    sha = match.group(1)
    exists = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", f"{sha}^{{commit}}"],
        capture_output=True,
        timeout=60,
    )
    return sha if exists.returncode == 0 else None


def all_problems(root: Path = ROOT) -> list[str]:
    """Every drift between the audit's stated numbers and the tree's."""
    problems: list[str] = []
    problems.extend(pruning_drift(root))
    problems.extend(total_drift(root))
    problems.extend(classification_drift(root))
    problems.extend(scorecard_drift(root))
    problems.extend(condition_drift(root))
    problems.extend(saturation_drift(root))
    problems.extend(component_diff_drift(root))
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="check the audit's own stated measurements against the tree"
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)

    problems = all_problems(args.root)
    if problems:
        for problem in problems:
            print("agent-text-measurements: " + problem)
        return 1
    print("agent-text-measurements: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
