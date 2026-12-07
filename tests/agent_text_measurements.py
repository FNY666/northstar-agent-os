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
import re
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
    """The text of one ``##`` section, up to the next ``##`` heading.

    Scoping matters: the report carries several tables with similar
    shapes, and a check that reads the whole document will pick up the
    wrong rows.  The section is located by its own heading, so the check
    reads what it means to read.
    """
    lines = text.splitlines()
    collected: list[str] = []
    inside = False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            title = line[3:].strip()
            # The report numbers its sections ("## 5. What was pruned"),
            # so the number is stripped before the title is matched.
            title = re.sub(r"^\d+\.\s*", "", title)
            inside = title.startswith(heading)
            continue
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


def all_problems(root: Path = ROOT) -> list[str]:
    """Every drift between the audit's stated numbers and the tree's."""
    problems: list[str] = []
    problems.extend(pruning_drift(root))
    problems.extend(total_drift(root))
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
