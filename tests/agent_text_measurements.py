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


def all_problems(root: Path = ROOT) -> list[str]:
    """Every drift between the audit's stated numbers and the tree's."""
    problems: list[str] = []
    problems.extend(pruning_drift(root))
    problems.extend(total_drift(root))
    problems.extend(classification_drift(root))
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
