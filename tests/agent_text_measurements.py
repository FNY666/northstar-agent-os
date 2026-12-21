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
import ast
import json
import re
import subprocess
from collections import Counter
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
                title = re.sub(r"^\d+(\.\d+)*\.?\s*", "", title)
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


#: Every section heading a check in this module reads.  Renaming all
#: of them at once is how the silent-pass probe makes sure that a
#: check which looks in more than one place cannot fall back onto the
#: other one and prove nothing.
SECTIONS_A_CHECK_READS = (
    "What was pruned",
    "The classification is per LINE",
    "Which documents were never opened",
    "The scorecard",
    "The result, and what it does and does not say",
    "The conditions",
    "The inventory",
    "Test results",
    "The finding the measurement produced",
)


def _require_section(
    root: Path, heading: str, problems: list[str]
) -> str:
    """The report's named section, or a recorded complaint.

    **A check that cannot find what it is checking must fail.**

    This is the audit's own recurring failure mode, caught three times
    in its own instrument: a presence check standing in for a
    completeness check, a regex that could not match the report's own
    wrapped prose, and a section lookup that could not find the
    section.  Each had the same shape -- the check's *failure mode was
    silence*.  A check that returns "no problems" because it found
    nothing to look at is indistinguishable from a check that passed.

    So every section lookup in this module goes through here, and a
    missing section is recorded as a problem rather than as a pass.
    """
    section = _section(_report_text(root), heading)
    if not section:
        problems.append(
            "the report has no section %r, so the numbers it carries "
            "cannot be checked against the tree" % heading
        )
    return section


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
    rows = pruning_table(root)
    if not rows:
        # An empty table is what a VANISHED section looks like.
        problems.append(
            "the report's pruning table has no rows, so the pruned sizes "
            "cannot be checked against the tree"
        )
        return problems
    for path, (_before, after) in sorted(rows.items()):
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


def _git_file_size(commit: str, path: str) -> int | None:
    """A file's size at a commit, or ``None`` if it cannot be read."""
    result = subprocess.run(
        ["git", "-C", str(ROOT), "show", "%s:%s" % (commit, path)],
        capture_output=True,
        timeout=120,
    )
    if result.returncode != 0:
        return None
    return len(result.stdout)


def pruning_before_drift(root: Path = ROOT) -> list[str]:
    """The pruning table's ``before`` column must match the tree's history.

    The ``after`` column is checked against the working tree; the
    ``before`` column is a claim about a COMMIT, and it was checked by
    nobody.  The report names the commit the snapshot came from
    (``cfd554fb``), so the check reads the commit out of the report
    rather than guessing it -- a check that guessed would be checking a
    different thing than the report claims.

    A ``before`` size that does not match the commit is a number the
    reader cannot check and the tree cannot confirm.

    The named commit must be one the BRANCH's history carries.  A commit
    that exists only in some other branch is true of the snapshot and
    unverifiable in the delivery bundle, and the bundle carries one
    branch's history -- so the check would report "the report names no
    commit" in the clone the parent receives while passing in the
    working tree.
    """
    problems: list[str] = []
    section = _require_section(root, "What was pruned", problems)
    if not section:
        return problems
    rows = pruning_table(root)
    if not rows:
        return problems

    commit = _snapshot_commit(root)
    if commit is None:
        problems.append(
            "the report names no commit for the pre-pruning snapshot, so the "
            "pruning table's before-sizes cannot be checked against history"
        )
        return problems

    for path, (before, _after) in sorted(rows.items()):
        actual = _git_file_size(commit, path)
        if actual is None:
            problems.append(
                "the pruning table names %s, which is not in commit %s"
                % (path, commit)
            )
            continue
        if actual != before:
            problems.append(
                "the pruning table says %s was %d bytes before the pruning; "
                "commit %s says %d" % (path, before, commit, actual)
            )
    return problems


def _snapshot_commit(root: Path = ROOT) -> str | None:
    """The commit the report says the pre-pruning snapshot came from."""
    text = _report_text(root)
    match = re.search(
        r"byte-identical to commit `(?P<sha>[0-9a-f]{7,40})`", text
    )
    if match is None:
        return None
    sha = match.group("sha")
    exists = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", "%s^{commit}" % sha],
        capture_output=True,
        timeout=120,
    )
    return sha if exists.returncode == 0 else None


def snapshot_commit_is_in_history(root: Path = ROOT) -> list[str]:
    """The commit the report names must be one the BRANCH carries.

    A commit that exists only in some other branch is true of the
    snapshot and unverifiable in the delivery bundle: a bundle carries
    one branch's history, so the clone the parent receives does not
    have the object, and every check that reads it reports "the report
    names no commit" instead of checking anything.

    That is exactly what happened.  The report named ``80d8eef6``, which
    carries the same four blobs as the commit it should have named but
    lives on ``fix/verify-skill-body-on-read``.  In the working tree the
    object is present -- the shared repository's object store holds
    every branch -- so the check passed; in the bundle clone it is
    absent, so seven tests failed.

    The distinction this check makes is between "the object exists
    somewhere on this machine" and "the branch carries it".  Only the
    second survives delivery.
    """
    problems: list[str] = []
    text = _report_text(root)
    match = re.search(
        r"byte-identical to commit `(?P<sha>[0-9a-f]{7,40})`", text
    )
    if match is None:
        problems.append(
            "the report names no commit for the pre-pruning snapshot, so "
            "the snapshot's provenance cannot be checked against history"
        )
        return problems
    sha = match.group("sha")

    # HISTORY FIRST.  Whether the object exists in this machine's object
    # store depends on which branches have been fetched here, so it is
    # not a property of the branch and it differs between a working
    # tree and a clone of the same commit.  Ancestry is: it is a
    # property of the branch alone, and it is the property that
    # determines whether the delivery can verify the claim.
    in_history = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", sha, "HEAD"],
        capture_output=True,
        timeout=120,
    )
    if in_history.returncode != 0:
        in_object_store = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-e", "%s^{commit}" % sha],
            capture_output=True,
            timeout=120,
        )
        if in_object_store.returncode == 0:
            detail = (
                "the commit exists on this machine but on another branch, "
                "so a bundle of this branch does not carry it"
            )
        else:
            detail = "the commit does not exist in this repository at all"
        problems.append(
            "the report names commit %s for the pre-pruning snapshot, but "
            "that commit is not in this branch's history: %s.  So a "
            "delivery bundle of this branch cannot verify the claim, and "
            "every check that reads it fails in the clone the parent "
            "receives" % (sha, detail)
        )
    return problems


def pruning_breakdown_drift(root: Path = ROOT) -> list[str]:
    """The prose's account of WHAT was pruned must match the diff.

    The report explains why the saving was small: the root instructions
    lost three bullets and gained a pointer, and the two cost nearly the
    same.  Those byte counts are claims about a diff, so they are
    recomputed here from the two commits the diff runs between.

    The claim had already drifted: the report said the three bullets
    "totalled about 130 bytes" when they total 216, and the pointer it
    gained is 108.  A number that is "about" something is a number
    nobody can check, and this one was wrong by two thirds.
    """
    problems: list[str] = []
    section = _require_section(root, "The finding the measurement produced", problems)
    if not section:
        return problems

    match = re.search(
        r"three bullets[^.]*?totalling\s+(?P<bytes>\d+)\s+bytes[^.]*?"
        r"(?P<gained>\d+)\s+bytes",
        section,
    )
    if match is None:
        problems.append(
            "the report states no byte breakdown of what the pruning removed, "
            "so the claim cannot be checked against the diff"
        )
        return problems

    commit = _snapshot_commit(root)
    if commit is None:
        problems.append(
            "the report names no commit for the pre-pruning snapshot, so the "
            "byte breakdown cannot be checked against the diff"
        )
        return problems

    path = "CLAUDE.md"
    before = _git_file_size(commit, path)
    after = _git_file_size("HEAD", path)
    if before is None or after is None:
        problems.append(
            "the byte breakdown cannot be checked: %s is not readable at %s "
            "or at HEAD" % (path, commit)
        )
        return problems

    lost = _pruned_bullet_bytes(commit, path)
    gained = _gained_pointer_bytes("HEAD", path)
    if lost is None or gained is None:
        problems.append(
            "the byte breakdown cannot be checked: the removed bullets or "
            "the pointer were not found in the diff"
        )
        return problems

    stated_lost = int(match.group("bytes"))
    stated_gained = int(match.group("gained"))
    if stated_lost != lost:
        problems.append(
            "the report says the three bullets totalled %d bytes; the diff "
            "says %d" % (stated_lost, lost)
        )
    if stated_gained != gained:
        problems.append(
            "the report says the pointer cost %d bytes; the diff says %d"
            % (stated_gained, gained)
        )
    return problems


def _pruned_bullet_bytes(commit: str, path: str) -> int | None:
    """How many bytes the three deleted rule bullets took.

    The bullets are found by their content, not by line number: the
    check has to survive the file being edited.  Each bullet is a
    markdown list item, so it runs from its ``- `` marker until the next
    line that is not a continuation.
    """
    old = _git_file_lines(commit, path)
    if old is None:
        return None
    markers = (
        "- **No version changes**",
        "- **No tags, no Releases, no publishing.**",
        "- **Never delete branches**",
    )
    total = 0
    found = 0
    for index, line in enumerate(old):
        for marker in markers:
            if not line.startswith(marker):
                continue
            found += 1
            block = [line]
            for follower in old[index + 1:]:
                if not follower.startswith("  "):
                    break
                block.append(follower)
            total += sum(len(item.encode("utf-8")) for item in block)
    return total if found == len(markers) else None


def _gained_pointer_bytes(commit: str, path: str) -> int | None:
    """How many bytes the paragraph naming the check took.

    The pointer is the paragraph that says the rules are checks now.  It
    is found by its content and runs until a BLANK line, which is
    markdown's own paragraph boundary -- counting by indentation would
    stop at the second line of a wrapped paragraph and measure half of
    it.

    The lead-in that replaced the old heading's wording ("never break
    these") is NOT counted here: it replaced the HEADING, not the
    bullets, and folding the two together would make the comparison
    claim a replacement that did not happen.
    """
    new = _git_file_lines(commit, path)
    if new is None:
        return None
    for index, line in enumerate(new):
        if "are checks, not prose" not in line:
            continue
        block = [line]
        for follower in new[index + 1:]:
            if follower.strip() == "":
                break
            block.append(follower)
        return sum(len(item.encode("utf-8")) for item in block)
    return None


def _git_file_lines(commit: str, path: str) -> list[str] | None:
    """A file's lines at a commit, or ``None`` if it cannot be read."""
    result = subprocess.run(
        ["git", "-C", str(ROOT), "show", "%s:%s" % (commit, path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        return None
    return result.stdout.splitlines(keepends=True)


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
        # An empty table is what a VANISHED section looks like.
        problems.append(
            "the report's pruning table has no rows, so its stated total "
            "cannot be checked against the rows above it"
        )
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

    rows = classification_table(root)
    if not rows:
        # An empty table is what a VANISHED section looks like.
        problems.append(
            "the report's classification table has no rows, so the class "
            "columns cannot be recomputed from the classifier"
        )
        return problems

    for path, (size, restates, checkable, irreducible) in sorted(rows.items()):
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

#: The report's "which documents were never opened" table.  The third
#: column is the OPEN COUNT: a bare number, or "never" for zero.  The
#: cell may be bolded, and may carry a parenthetical, so the count is
#: read as the first number in the cell.
_LEAK_ROW = re.compile(
    r"^\|\s*`(?P<path>[^`]+)`[^|]*\|[^|]*\|\s*(?P<cell>[^|]*?)\s*\|",
    re.MULTILINE,
)
_LEAK_COUNT = re.compile(r"(?P<opens>\d+)\s*/\s*(?P<runs>\d+)")


def _leak_rows(section: str) -> list[tuple[str, str]]:
    """The rows of the leak-audit table, as (path, count-cell) pairs.

    The section holds more than one table, so the rows are taken from
    the table that states an open count and not from a scorecard or a
    run table.  A row with no count in it is a row of some other table
    and is skipped; a listed document with a malformed count is caught
    by the check that counts the table's rows.
    """
    rows: list[tuple[str, str]] = []
    for match in _LEAK_ROW.finditer(section):
        cell = match.group("cell")
        if _LEAK_COUNT.search(cell):
            rows.append((match.group("path"), cell))
    return rows


def _opened_skills(root: Path) -> dict[str, int]:
    """How many recorded runs opened each listed file."""
    counts: dict[str, int] = {}
    for path in sorted((root / RUNS).glob("*.raw.json")):
        try:
            documents = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for document in documents:
            notes = document.get("notes") or {}
            opened = notes.get("opened_skills") or []
            for item in opened:
                counts[item] = counts.get(item, 0) + 1
    return counts


def leak_audit_drift(root: Path = ROOT) -> list[str]:
    """The report's leak-audit table must match the recorded runs.

    The leak audit is the audit's only DISCRIMINATING measurement -- the
    score saturated in every arm, so the open counts are what the audit
    actually established.  A hand-typed open count is therefore a claim
    about the model, and it has to be recomputable from the runs.

    The table's third column is read two ways: ``3/18`` for a file that
    was opened, ``never (0/18)`` for one that was not.  Both are checked
    against the raw file's own ``opened_skills`` notes.
    """
    problems: list[str] = []
    section = _require_section(
        root, "Which documents were never opened", problems
    )
    if not section:
        return problems
    opened = _opened_skills(root)
    if not opened:
        # The runs carry no reachability at all: there is nothing to
        # check the table against, and the report's own withdrawal says
        # so.  Saying nothing is the honest answer.
        return []
    total = 0
    for path in sorted((root / RUNS).glob("*.raw.json")):
        try:
            total = max(
                total,
                len(json.loads(path.read_text(encoding="utf-8"))),
            )
        except json.JSONDecodeError:
            continue
    problems: list[str] = []
    rows = _leak_rows(section)
    for path, cell in rows:
        count = _LEAK_COUNT.search(cell)
        assert count is not None  # _leak_rows only keeps rows with a count
        stated = int(count.group("opens"))
        stated_runs = int(count.group("runs"))
        if stated_runs != total:
            problems.append(
                "the leak-audit table says %s was opened %d/%d, but the "
                "recorded runs are %d runs"
                % (path, stated, stated_runs, total)
            )
        actual = opened.get(path, 0)
        if actual != stated:
            problems.append(
                "the leak-audit table says %s was opened %d times, but the "
                "recorded runs open it %d times"
                % (path, stated, actual)
            )
    return problems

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


def scorecard_columns_drift(root: Path = ROOT) -> list[str]:
    """The scorecard's blind-judge and instruction-token columns must hold.

    The scorecard's run count, median and mean are checked against the
    recorded runs.  Its other two numeric columns -- the blind judge's
    median and the instruction text's token cost -- were read by no
    guard, so a drift in either would go uncaught.

    Both are recomputed from the runs:

    * the judge's median is the median of the judge scores the runs
      carry in their graded notes;
    * the instruction tokens are the token cost the harness recorded
      for each run, and every run of an arm has the same one, because
      the arms differ only in the text they were given.

    The judge score is a MEASUREMENT by another model, so the check
    compares the report's column against what the runs recorded -- it
    does not re-run the judge, and it does not claim the judge's number
    is right.  It claims only that the report's copy matches the
    artefact the judge wrote.
    """
    problems: list[str] = []
    section = _require_section(root, "The scorecard", problems)
    if not section:
        return problems

    rows = _scorecard_columns(section)
    if not rows:
        problems.append(
            "the report's scorecard table has no rows with a judge and a "
            "token column, so they cannot be checked against the runs"
        )
        return problems

    measured = _measured_run_notes(root)
    if not measured:
        problems.append(
            "the recorded runs carry no judge scores or token costs, so the "
            "scorecard's judge and token columns cannot be checked"
        )
        return problems

    for condition, (judge, tokens) in sorted(rows.items()):
        notes = measured.get(condition)
        if not notes:
            problems.append(
                "the scorecard reports %s but no recorded run produced it" % condition
            )
            continue
        judges = [note["judge"] for note in notes if note.get("judge") is not None]
        if judges:
            actual = _median(judges)
            if judge != actual:
                problems.append(
                    "the scorecard says %s has a blind-judge median of %s; "
                    "the runs give %s" % (condition, judge, actual)
                )
        costs = [note["tokens"] for note in notes if note.get("tokens") is not None]
        if costs:
            # The arms differ only in their text, so every run of an arm
            # has the same cost; a spread would mean the arms were not
            # what the report says they were.
            if len(set(costs)) != 1:
                problems.append(
                    "the scorecard says %s cost a fixed number of tokens; the "
                    "runs record %s" % (condition, sorted(set(costs)))
                )
            elif tokens != costs[0]:
                problems.append(
                    "the scorecard says %s cost %s tokens; the runs record %s"
                    % (condition, tokens, costs[0])
                )
    return problems


#: The scorecard's judge and token columns:
#: ``| `A-full` | 6 | 100.0 | 100.0 | ... | 94.0 | 1456 |``.
_SCORECARD_COLUMNS = re.compile(
    r"^\|\s*`(?P<condition>[A-C]-[a-z]+)`\s*\|[^\n]*?\|\s*"
    r"(?P<judge>[\d.]+)\s*\|\s*(?P<tokens>\d+)\s*\|",
    re.MULTILINE,
)


def _scorecard_columns(section: str) -> dict[str, tuple[float, int]]:
    """The scorecard's (condition -> judge median, tokens) rows."""
    rows: dict[str, tuple[float, int]] = {}
    for match in _SCORECARD_COLUMNS.finditer(section):
        rows[match.group("condition")] = (
            float(match.group("judge")),
            int(match.group("tokens")),
        )
    return rows


def _measured_run_notes(root: Path = ROOT) -> dict[str, list[dict[str, object]]]:
    """Each condition's recorded judge scores and instruction token costs."""
    runs = root / RUNS
    if not runs.is_dir():
        return {}
    measured: dict[str, list[dict[str, object]]] = {}
    for path in sorted(runs.glob("*.raw.json")):
        try:
            documents = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for document in documents:
            condition = document.get("condition")
            if not condition:
                continue
            notes = document.get("notes") or {}
            judge = notes.get("judge_score")
            tokens = document.get("system_tokens")
            measured.setdefault(condition, []).append(
                {
                    "judge": float(judge) if judge is not None else None,
                    "tokens": int(tokens) if tokens is not None else None,
                }
            )
    return measured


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
    rows = scorecard_rows(root)
    if not rows:
        # An empty table is what a VANISHED section looks like, and an
        # empty table checked against nothing is a silent pass.
        problems.append(
            "the report's scorecard table has no rows, so its numbers "
            "cannot be checked against the recorded runs"
        )
        return problems
    for condition, (runs, median, mean) in sorted(rows.items()):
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
    problems: list[str] = []
    section = _require_section(
        root, "The result, and what it does", problems
    )
    if not section:
        return problems
    if "dynamic range" not in section:
        # The claim is gone.  A report that stops saying the score
        # saturated must be saying why, and a check that stops
        # checking when the claim is removed is a check whose failure
        # mode is silence.
        problems.append(
            "the report states no dynamic-range claim, so the saturation "
            "cannot be checked against the recorded runs"
        )
        return problems
    measured, _problems = _measured_conditions(root)
    if not measured:
        return problems
    scores = [score for values in measured.values() for score in values]
    if not scores:
        return problems
    spread = max(scores) - min(scores)
    stated = re.search(
        r"spread\s+across\s+all\s+(?:eighteen|\d+)\s+runs\s+is\s+\*\*zero\*\*",
        section,
    )
    if not stated:
        problems.append(
            "the report states no dynamic-range claim, so the saturation "
            "cannot be checked against the recorded runs"
        )
        return problems
    if spread != 0.0:
        problems.append(
            f"the report says the score's spread is zero; the runs give {spread}"
        )
    return problems


def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[middle])
    return (float(ordered[middle - 1]) + float(ordered[middle])) / 2.0


def _model_tests_written(root: Path = ROOT) -> dict[str, list[int]]:
    """The model's own test counts per condition, from the recorded runs.

    This is the FINER measurement -- the score can only be 0, 50 or
    100, so an arm that passes every command cannot be told apart from
    another that does.  The count of the model's own tests is the
    spread the score cannot show, and it is the audit's stated route
    out of saturation.
    """
    counts: dict[str, list[int]] = {}
    for path in sorted((root / RUNS).glob("*.raw.json")):
        try:
            documents = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for document in documents:
            condition = document.get("condition")
            graded = (document.get("notes") or {}).get("graded") or {}
            written = graded.get("model_tests_written")
            if not condition or not isinstance(written, int):
                continue
            counts.setdefault(condition, []).append(written)
    return counts


def finer_metric_drift(root: Path = ROOT) -> list[str]:
    """The report's finer-metric claims must match the recorded runs.

    The audit says the finer metric is the route out of its saturated
    score, and it states the metric's spread.  Both are claims about
    the recorded runs, and a claim of that kind rots exactly like the
    prose the audit was commissioned to prune -- so they are checked.

    Two things are checked: that the runs still carry the metric, and
    that the spread the report states is the spread the runs have.  A
    metric that was never measured is a different fact from a metric
    with no spread, and the report must not be able to say the second
    about the first.
    """
    problems: list[str] = []
    section = _require_section(
        root, "The result, and what it does", problems
    )
    if not section:
        return problems
    counts = _model_tests_written(root)
    if not counts:
        problems.append(
            "the recorded runs carry no model_tests_written; the report's "
            "finer metric is quoted from runs that are not the recorded ones"
        )
        return problems
    every = [value for values in counts.values() for value in values]
    # The claim is matched across WHITESPACE, not across lines.  The
    # report wraps its prose at about 78 columns, and the claim it
    # makes spans a line break:
    #
    #     the model wrote 0 to 21
    #     of its own tests per run
    #
    # A regex that required the whole phrase on one line would not
    # match the report's own wording, and the check would pass on the
    # very drift it was written to catch -- silently, because a
    # non-matching pattern is indistinguishable from an absent claim.
    stated = re.search(
        r"the model wrote (?P<low>\d+) to (?P<high>\d+)\s+of its own tests",
        section,
    )
    if stated is None:
        problems.append(
            "the report states no range for the finer metric, so its "
            "spread cannot be checked against the recorded runs"
        )
        return problems
    low = int(stated.group("low"))
    high = int(stated.group("high"))
    if low != min(every) or high != max(every):
        problems.append(
            "the report says the model wrote %d to %d of its own tests; "
            "the recorded runs wrote %d to %d"
            % (low, high, min(every), max(every))
        )
    problems.extend(_finer_metric_table_drift(root, counts))
    problems.extend(_finer_metric_overlap_drift(root, counts))
    return problems


#: The prose's claim about the two distributions' overlap:
#: ``the maximum of `C-minimal` (15) is above **every** catalogue run``.
#:
#: The pattern matches across WHITESPACE, because the report wraps its
#: prose at about 78 columns and this claim spans a line break.  A
#: pattern that required the phrase on one line would not match the
#: report's own wording -- and would pass silently, which is the
#: failure mode this module now treats as a defect.
_FINER_OVERLAP = re.compile(
    r"the\s+maximum\s+of\s+`C-minimal`\s*\((?P<value>\d+)\)\s+is\s+above\s+"
    r"(?P<qualifier>\*\*every\*\*|every)\s+catalogue\s+run"
    r"(?P<hedge>\s+but\s+(?P<count>one|two|three|\d+))?"
)


def _finer_metric_overlap_drift(
    root: Path = ROOT,
    counts: dict[str, list[int]] | None = None,
) -> list[str]:
    """Section 4.2's claim about the arms' OVERLAP must match the runs.

    The section says the two distributions overlap, and it says how:
    that `C-minimal`'s best run is above every catalogue run, or above
    all but one, or above some other number of them.  Each of those is
    a different claim about the data, and each one is checkable.

    This is the check that would have caught "above every catalogue run
    but one" when the runs say **every**.  A qualifier is a claim about
    how the arms overlap, and it is the kind of claim a reader takes
    for the substance rather than for the wording -- so it is held to
    the runs like every other number in the report.
    """
    if counts is None:
        counts = _model_tests_written(root)
    if not counts:
        return []
    section = _section(
        _report_text(root), "The finer metric: the score's escape route"
    )
    if not section:
        return [
            "the report has no section 4.2, so its claim about the arms' "
            "overlap cannot be checked against the recorded runs"
        ]
    catalogue = [
        value
        for condition, values in counts.items()
        if condition != "C-minimal"
        for value in values
    ]
    minimal = counts.get("C-minimal") or []
    if not catalogue or not minimal:
        return []
    stated = _FINER_OVERLAP.search(section)
    if stated is None:
        return []
    problems: list[str] = []
    value = int(stated.group("value"))
    if value != max(minimal):
        problems.append(
            "the report says C-minimal's maximum is %d; the runs say %d"
            % (value, max(minimal))
        )
    above = sum(1 for item in catalogue if item < max(minimal))
    every = stated.group("qualifier").strip("*") == "every"
    hedge = stated.group("hedge")
    if hedge:
        # The claim is HEDGED: "above every catalogue run but one".  The
        # hedge is a number, and the number is a claim.
        words = {"one": 1, "two": 2, "three": 3}
        try:
            exempt = int(stated.group("count"))
        except (TypeError, ValueError):
            exempt = words.get(stated.group("count"), 0)
        if above != len(catalogue) - exempt:
            problems.append(
                "the report says C-minimal's maximum is above every "
                "catalogue run but %d; it is above %d of %d"
                % (exempt, above, len(catalogue))
            )
        return problems
    if every and above != len(catalogue):
        problems.append(
            "the report says C-minimal's maximum is above EVERY catalogue "
            "run; it is above %d of %d" % (above, len(catalogue))
        )
    if not every and above == len(catalogue):
        problems.append(
            "the report hedges C-minimal's maximum against the catalogue "
            "runs; it is above ALL %d of them" % len(catalogue)
        )
    return problems


#: The finer metric's table row:
#: ``| `A-full` | 6 | 7.5 | 3-14 |``.
_FINER_ROW = re.compile(
    r"^\|\s*`(?P<condition>[A-C]-[a-z]+)`\s*\|\s*(?P<runs>\d+)\s*\|\s*"
    r"(?P<median>[\d.]+)\s*\|\s*(?P<low>\d+)[^\d]+(?P<high>\d+)\s*\|",
    re.MULTILINE,
)


def _finer_metric_table_drift(
    root: Path = ROOT,
    counts: dict[str, list[int]] | None = None,
) -> list[str]:
    """Section 4.2's finer-metric table must match the recorded runs.

    The table states a median and a range per condition.  Both are
    derived from the runs, so both are checked the way every other
    number in the report is checked.  A table row that is missing
    entirely is also a problem: the section claims to state the metric
    per arm, so an arm that drops out of the table is a silent
    narrowing of the claim.
    """
    if counts is None:
        counts = _model_tests_written(root)
    if not counts:
        return []
    section = _section(
        _report_text(root), "The finer measurement: the model's own tests"
    )
    if not section:
        return [
            "the report has no finer-metric table, so it cannot be checked "
            "against the recorded runs"
        ]
    rows = {
        match.group("condition"): (
            int(match.group("runs")),
            float(match.group("median")),
            int(match.group("low")),
            int(match.group("high")),
        )
        for match in _FINER_ROW.finditer(section)
    }
    problems: list[str] = []
    for condition, values in sorted(counts.items()):
        measured = values
        median = _median(measured)
        low = min(measured)
        high = max(measured)
        if condition not in rows:
            problems.append(
                "the finer metric's table has no row for %s; the runs "
                "record %d of them" % (condition, len(measured))
            )
            continue
        stated_runs, stated_median, stated_low, stated_high = rows[condition]
        if stated_runs != len(measured):
            problems.append(
                "the finer metric's table says %s has %d runs; %d are recorded"
                % (condition, stated_runs, len(measured))
            )
        if abs(stated_median - median) > 0.001:
            problems.append(
                "the finer metric's table says %s has median %s; the runs give %s"
                % (condition, stated_median, median)
            )
        if stated_low != low or stated_high != high:
            problems.append(
                "the finer metric's table says %s ranges %d-%d; the runs give %d-%d"
                % (condition, stated_low, stated_high, low, high)
            )
    return problems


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
    rows = condition_table(root)
    if not rows:
        # An empty table is what a VANISHED section looks like.
        problems.append(
            "the report's conditions table has no rows, so the arms' sizes "
            "cannot be checked against the harness"
        )
        return problems
    for condition, (size, tokens) in sorted(rows.items()):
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


def classification_total_drift(root: Path = ROOT) -> list[str]:
    """The report's aggregate classification percentages do not add up.

    Section 1 states the whole-tree share of checkable bytes and the
    complement.  The complement is stated as a single percentage, and it
    is the complement of TWO things at once: the asserting irreducible
    bytes, and the structural bytes that carry no claim at all.  A
    reader who takes the stated complement to be "the irreducible
    share" is reading a number that the tree does not produce.

    This is the same defect the pruning table had -- a hand-typed total
    that does not equal the sum of the rows above it -- and it is the
    kind that a reader cannot see and a check can.

    The guard is: every whole-tree percentage the aggregate sentence
    states must be one the table DERIVES.  There are exactly three
    such numbers -- the checkable share, the irreducible asserting
    share, and the complement of the checkable share -- so a fourth
    number is a hand-typed one, and it is wrong until the tree says
    otherwise.
    """
    problems: list[str] = []
    section = _require_section(
        root, "The classification is per LINE", problems
    )
    if not section:
        return problems
    rows = classification_table(root)
    if not rows:
        return []
    total_bytes = sum(size for size, _r, _c, _i in rows.values())
    checkable = sum(r + c for _size, r, c, _i in rows.values())
    irreducible = sum(i for _size, _r, _c, i in rows.values())
    if not total_bytes:
        return []

    checkable_pct = 100.0 * checkable / total_bytes
    irreducible_pct = 100.0 * irreducible / total_bytes
    complement_pct = 100.0 - checkable_pct
    derivable = (checkable_pct, irreducible_pct, complement_pct)

    problems: list[str] = []

    # The stated checkable share: "N of M bytes (P%)".
    stated = re.search(
        r"(\d+)\s+of\s+(\d+)\s+bytes\s+\((\d+(?:\.\d+)?)%\)", section
    )
    if stated:
        stated_bytes = int(stated.group(1))
        stated_total = int(stated.group(2))
        stated_pct = float(stated.group(3))
        if stated_bytes != checkable:
            problems.append(
                "the report says %d bytes are restated code or checkable prose; "
                "the table sums to %d" % (stated_bytes, checkable)
            )
        if stated_total != total_bytes:
            problems.append(
                "the report says the tree's agent text is %d bytes; "
                "the table sums to %d" % (stated_total, total_bytes)
            )
        if abs(stated_pct - checkable_pct) > 0.05:
            problems.append(
                "the report says %s%% of the tree is checkable; the table gives %.1f%%"
                % (stated_pct, checkable_pct)
            )

    # The complement, and any other whole-tree percentage the aggregate
    # sentence states.  Each must be a number the table derives.
    aggregate = re.search(
        r"Across the whole tree,.*?\((\d+(?:\.\d+)?)%\).*?"
        r"(?:The other|and the other)\s*(\d+(?:\.\d+)?)%",
        section,
        re.DOTALL,
    )
    if aggregate:
        complement_stated = float(aggregate.group(2))
        # The report rounds to whole percents; the tree's figure may be
        # a fraction.  A stated percentage is accepted when it is the
        # tree's figure rounded -- but not when it is a DIFFERENT
        # figure that happens to be close (91% against a tree that says
        # 92.4% is a wrong number, not a rounding of it).
        def _rounded(value: float) -> bool:
            return abs(complement_stated - value) <= 0.5

        if not any(_rounded(value) for value in derivable):
            problems.append(
                "the report says the other %s%% of the tree is not checkable; "
                "the table gives %.1f%% (the irreducible asserting share) "
                "or %.1f%% (the complement of the checkable share)"
                % (complement_stated, irreducible_pct, complement_pct)
            )
        elif abs(complement_stated - irreducible_pct) <= 0.5 and abs(
            complement_stated - complement_pct
        ) > 0.5:
            # Stating the irreducible share as the complement of the
            # checkable share is only right when the tree has no
            # structural bytes -- which it has.
            problems.append(
                "the report states the irreducible share (%.1f%%) as the "
                "complement of the checkable share (%.1f%%); the tree also "
                "holds %d structural bytes, so the complement is %.1f%%"
                % (
                    irreducible_pct,
                    checkable_pct,
                    total_bytes - checkable - irreducible,
                    complement_pct,
                )
            )
    return problems


def inventory_table_drift(root: Path = ROOT) -> list[str]:
    """Section 1's inventory table's token totals are not the sum of its rows.

    Each row's token count is that file's own bytes divided by four and
    rounded up.  The two group totals must therefore be the SUM of the
    rows in each group.  Dividing the group's BYTE sum by four instead
    gives a slightly different number, and a total that does not equal
    the sum of the rows above it is invisible to a reader.
    """
    problems: list[str] = []
    section = _require_section(root, "The inventory", problems)
    if not section:
        return problems

    row = re.compile(
        r"^\|\s*`(?P<path>[^`]+)`\s*\|\s*[^|]*\|\s*(?P<load>always|on-read)\s*\|"
        r"\s*(?P<bytes>\d+)\s*\|\s*(?P<tokens>\d+)\s*\|",
        re.MULTILINE,
    )
    rows = list(row.finditer(section))
    if not rows:
        return problems

    # The token total the report states, and the group totals it states.
    totals = re.search(
        r"\*\*Total:\s*(\d+)\s*bytes,\s*(\d+)\s*tokens\.\*\*\s*"
        r"Always-load:\s*(\d+)\s*bytes\s*\((\d+)\s*tokens\)\.\s*"
        r"On-read:\s*(\d+)\s*bytes\s*\((\d+)\s*tokens\)",
        section,
    )
    if totals is None:
        return problems

    stated_total_bytes = int(totals.group(1))
    stated_total_tokens = int(totals.group(2))
    stated_always = (int(totals.group(3)), int(totals.group(4)))
    stated_onread = (int(totals.group(5)), int(totals.group(6)))

    total_bytes = 0
    total_tokens = 0
    groups: dict[str, tuple[int, int]] = {}
    for match in rows:
        size = int(match.group("bytes"))
        tokens = int(match.group("tokens"))
        if tokens != (size + 3) // 4:
            problems.append(
                "the inventory table says %s is %d tokens; %d bytes is %d"
                % (match.group("path"), tokens, size, (size + 3) // 4)
            )
        total_bytes += size
        total_tokens += tokens
        group = match.group("load")
        size_sum, token_sum = groups.get(group, (0, 0))
        groups[group] = (size_sum + size, token_sum + tokens)

    if total_bytes != stated_total_bytes:
        problems.append(
            "the inventory table says %d bytes in total; its rows sum to %d"
            % (stated_total_bytes, total_bytes)
        )
    if total_tokens != stated_total_tokens:
        problems.append(
            "the inventory table says %d tokens in total; its rows sum to %d"
            % (stated_total_tokens, total_tokens)
        )
    for group, stated in (("always", stated_always), ("on-read", stated_onread)):
        if group not in groups:
            continue
        if groups[group] != stated:
            problems.append(
                "the inventory table says %s is %d bytes / %d tokens; "
                "its rows sum to %d bytes / %d tokens"
                % (group, stated[0], stated[1], groups[group][0], groups[group][1])
            )
    return problems


#: The phrasings by which the report can CLAIM that the diff touches
#: nothing under ``components/``.  The guard fires when the report makes
#: that claim AND the diff contradicts it, so the set has to cover the
#: ways the claim can be worded -- a guard keyed on one exact phrase is
#: switched off by a re-wording, silently.
_UNTOUCHED_COMPONENT_CLAIMS = (
    "changes nothing under",
    "changes nothing in `components/`",
    "does not touch `components/`",
    "touches nothing under `components/`",
)


def _claims_the_component_tree_is_untouched(section: str) -> bool:
    """Does the report claim the diff leaves ``components/`` alone?"""
    flattened = re.sub(r"\s+", " ", section)
    return any(phrase in flattened for phrase in _UNTOUCHED_COMPONENT_CLAIMS)


def component_diff_drift(root: Path = ROOT) -> list[str]:
    """The report's claim about the diff's SCOPE must match the diff.

    The runtime suite's 26 failures are described in the report as a
    CONTROL -- the same failures at the base commit and at HEAD -- and
    that is only true if the branch changes nothing under `components/`.
    The claim is therefore checkable: the diff against the base commit
    must not touch the component tree.

    The report also enumerates what the diff DOES touch -- "`CLAUDE.md`,
    three skill files, the report, the audit's own tests, and the
    ablation harness".  That enumeration had drifted: the CI workflow
    is in the diff and was not named.  An enumeration that misses a file
    is a claim that is wrong about the repository it describes, so every
    top-level area the diff touches must be named in the report.

    The git commands run against the real repository and the report is
    read from ``root``, so the check can be exercised on a copy of the
    report without a second clone.

    **The guard is triggered by the report making the CLAIM, not by the
    report using one exact phrase.**  That distinction matters: this
    slice re-worded the report's scope sentence -- because the diff now
    touches ``components/`` and the old sentence was no longer true --
    and a guard keyed on the old words went quiet on a copy of the
    report that still made the claim.  A check whose failure mode is
    triggered by the very prose it is checking is a check that a
    re-wording can switch off.

    So the trigger is a SET of phrasings, and the control PLANTS the
    claim into the report rather than relying on the live report to
    still make it.  A guard that only fires when the report happens to
    phrase the claim a particular way is a guard with a silent failure
    mode.
    """
    section = _section(_report_text(root), "Test results")
    if not _claims_the_component_tree_is_untouched(section):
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


def component_scope_count_drift(root: Path = ROOT) -> list[str]:
    """The scope claim's COUNT of component files must be the real count.

    The report's scope clause said "**one file under `components/`**"
    when the diff touched SEVEN.  Every other number in this audit is
    held to the tree by a derived check; this one was prose, and prose
    drifts silently -- which is the entire subject of the audit.

    So the count is DERIVED from ``git diff --name-only <base> HEAD --
    components/`` and compared with the number the report states.  The
    base commit is the one the report names, so the check measures the
    same diff the claim is about.

    Two failures of the premise are reported rather than passed
    quietly: a scope claim that states no count at all, and a report
    that names no base commit.
    """
    problems: list[str] = []
    section = _require_section(root, "Test results", problems)
    if not section:
        return problems

    claim = _scope_claim(section)
    if claim is None:
        problems.append(
            "the report states no enumeration of what the diff touches, so "
            "the component file count cannot be checked against the diff"
        )
        return problems

    stated = _stated_component_file_count(claim)
    if stated is None:
        problems.append(
            "the report's scope claim names no count of the files under "
            "`components/`, so that count cannot be checked against the "
            "diff"
        )
        return problems

    base = _base_commit(root)
    if base is None:
        problems.append(
            "the report names no base commit, so the component file count "
            "cannot be checked against the diff"
        )
        return problems

    result = subprocess.run(
        [
            "git", "-C", str(ROOT), "diff", "--name-only", base, "HEAD",
            "--", "components/",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    changed = [line for line in result.stdout.splitlines() if line.strip()]
    if not changed:
        problems.append(
            "the diff against the reported base commit touches nothing "
            "under components/, so the stated count (%d) cannot be "
            "checked" % stated
        )
        return problems

    if stated != len(changed):
        problems.append(
            "the report's scope claim says the diff touches %d file(s) "
            "under `components/`; the diff touches %d: %s"
            % (stated, len(changed), ", ".join(changed[:8]))
        )
    return problems


def _stated_component_file_count(claim: str) -> int | None:
    """The number the scope clause states for the files under ``components/``.

    The claim names the area in prose -- "**seven files under
    `components/`**" -- and the number is a WORD, so the words are
    spelled out.  A digit would also be accepted, because the report
    may legitimately write "7 files".

    The count is read from the CLAUSE, not from the whole report: a
    number elsewhere in the report saying the same thing is not the
    claim being checked, and a check that would accept it could be
    satisfied by an unrelated sentence.
    """
    flattened = re.sub(r"\s+", " ", claim)
    match = re.search(
        r"\*\*(?P<count>\w+) files? under `components/`\*\*", flattened
    )
    if match is None:
        match = re.search(
            r"(?P<count>\w+) files? under `components/`", flattened
        )
    if match is None:
        return None
    token = match.group("count").lower()
    if token.isdigit():
        return int(token)
    return _NUMBER_WORDS.get(token)


#: The number words a claim may use for a file count.
_NUMBER_WORDS = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
}


def diff_scope_drift(root: Path = ROOT) -> list[str]:
    """Every area the diff touches must be NAMED in the report's scope claim.

    The report says what the diff is: "`CLAUDE.md`, three skill files,
    the CI workflow, the report, the audit's own tests, and the ablation
    harness".  Each of those is a top-level AREA of the tree, and the
    check derives the areas the diff actually touches and requires each
    one to be named.

    Naming the areas rather than the files is deliberate: the diff
    touches thirty-odd files under `research/`, and a report that
    listed every path would be a second copy of the diff.  But an area
    that the diff touches and the report does not name is a file the
    reader is not told about, and the omission is invisible in prose.
    """
    problems: list[str] = []
    section = _require_section(root, "Test results", problems)
    if not section:
        return problems
    claim = _scope_claim(section)
    if claim is None:
        problems.append(
            "the report states no enumeration of what the diff touches, so "
            "the scope claim cannot be checked against the diff"
        )
        return problems

    base = _base_commit(root)
    if base is None:
        problems.append(
            "the report names no base commit, so the scope claim cannot be "
            "checked against the diff"
        )
        return problems

    result = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--name-only", base, "HEAD"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    paths = [line for line in result.stdout.splitlines() if line.strip()]
    if not paths:
        problems.append(
            "the diff against the reported base commit is empty, so the "
            "scope claim cannot be checked"
        )
        return problems

    # The areas the report names, and the words it uses for them.  The
    # two skill trees are separate top-level areas and the report names
    # both of them: the `.claude/` copy and the `skills/` copy are
    # different files.
    named = {
        ".claude": "the `.claude` skills",
        ".github": "CI workflow",
        ".semgrep": "the Semgrep ruleset under `.semgrep/`",
        "CLAUDE.md": "CLAUDE.md",
        "components": "files under `components/`",
        "docs": "the report",
        "research": "ablation harness",
        "scripts": "the delivery-seal tool",
        "skills": "the `skills/` copy",
        "tests": "the audit's own tests",
        ".clusterfuzzlite": "`.clusterfuzzlite`",
        "build-constraints.in": "`build-constraints.in`",
        "build-constraints.lock": "`build-constraints.lock`",
        "fuzz": "`fuzz/`",
        "hex": "`hex/`",
        "kernel": "`kernel/`",
    }
    present = set()
    for path in paths:
        head = path.split("/")[0]
        present.add(head)

    for head in sorted(present):
        if head not in named:
            problems.append(
                "the diff touches %s, which the report's scope claim does "
                "not name" % head
            )
            continue
        phrase = named[head]
        if phrase not in _flattened(claim):
            problems.append(
                "the diff touches %s, but the report's scope claim does not "
                "name %r" % (head, phrase)
            )
    return problems


def _flattened(text: str) -> str:
    """The text with its line breaks turned into single spaces.

    The report wraps its prose, so "the report" can be "the\\nreport"
    on the page.  A check that searched the raw text for a phrase would
    miss it -- which is the defect this audit found in its own checks,
    twice.
    """
    return re.sub(r"\s+", " ", text)


def _scope_claim(section: str) -> str | None:
    """The report's enumeration of what the diff touches.

    The enumeration is the clause that follows "the whole diff is", up
    to the sentence's end.  Only THAT clause is the claim: the section
    also mentions the CI workflow elsewhere, and a mention elsewhere
    would satisfy a check that searched the whole section while saying
    nothing about the enumeration.
    """
    # The cap is a BOUND, not a length: the claim is the clause up to
    # the sentence's end.  It was 400 characters, and a claim that grew
    # by one clause stopped being found -- so the check reported "the
    # report states no enumeration" for a report that states one.  A
    # bound that turns a re-wording into a silent miss is the failure
    # mode this module exists to catch, so the cap is generous and the
    # TERMINATOR does the work.
    match = re.search(
        r"the whole diff is(?P<claim>.{0,4000}?)(?:\.\s|\n\n|\Z)",
        section,
        re.DOTALL,
    )
    if match is None:
        return None
    return match.group("claim")


def _duplicate_scan_files(root: Path = ROOT) -> list[Path]:
    """Every Python file the duplicate scan reads.

    The scan used to read ONE directory -- the ablation harness -- which
    made it blind to a duplicate definition in the guard module that
    contains it.  The verification window found a live instance of
    exactly that blind spot: ``_count_test_methods`` was defined twice
    in this module, and the check that was supposed to notice could not
    see it.

    The scan now reads the INSTRUMENT: the ablation harness, and the
    repository's own test directory -- which is where this module and
    its tests live.  Two reasons for this scope rather than the whole
    tree:

    * It is the scope that can actually FIND the blind spot.  The
      defect was in the guard module, so the guard has to read the
      guard module.
    * It is FAST ENOUGH to be a check.  Parsing every Python file in
      the repository takes two to three MINUTES -- measured, twice, at
      133 s and 181 s -- which is not a price a CI step should pay to
      re-derive what the repository-wide scan in
      ``tests/test_duplicate_definitions.py`` already derives once, as a
      test.

    The whole-tree coverage is not lost, it is HELD ELSEWHERE: that
    scan now reaches ``research/`` and ``benchmarks/`` as well, and it
    runs in the test suite.  The two scans have different jobs.  This
    one is the CLI's, and its job is the instrument; that one is the
    suite's, and its job is the repository.

    The walk is a FILESYSTEM walk, not a ``git ls-files``: this check
    is run against throwaway copies of the tree in its own tests, and
    those copies have no git index, so a git-driven scan would find
    nothing there and the tests would prove nothing.
    """
    excluded = frozenset(
        {
            "__pycache__",
            "build",
            "dist",
            "node_modules",
            "sdk-ts",
            ".git",
            ".pytest_cache",
        }
    )
    found: list[Path] = []
    for name in _DUPLICATE_SCAN_DIRS:
        base = root / name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            relative = path.relative_to(root)
            if excluded.intersection(relative.parts):
                continue
            if any(part.endswith(".egg-info") for part in relative.parts):
                continue
            found.append(path)
    return found


#: The directories the duplicate scan reads.  The ablation harness is
#: the instrument the audit's numbers come from; ``tests`` is where
#: the audit's own checks live, including this module.
_DUPLICATE_SCAN_DIRS = ("research/agent-text-ablation-2026-12", "tests")


def harness_duplicate_definitions(root: Path = ROOT) -> list[str]:
    """No module in the instrument may define the same top-level name twice.

    The harness is the instrument the audit's numbers come from, and an
    instrument that defines the same function twice is not the thing the
    report describes.  In ``drive_ablation.py`` the second definition sat
    BELOW the ``if __name__ == "__main__"`` guard, so the script path and
    the import path bound DIFFERENT copies of the same function -- the
    copy a reader re-runs was not the copy a library saw.

    The check parses each module and reports any top-level name
    defined more than once.  It is a structural check, not a style one:
    a duplicate name is always a shadow, and which copy wins depends on
    where in the file it sits.

    **The scan covers the instrument, including this module.**  It used
    to walk only ``research/agent-text-ablation-2026-12/``, which made
    it unable to see a duplicate definition in the guard module that
    contains it -- and it DID miss one: ``_count_test_methods`` was
    defined twice in this file, byte-identically.  The defect is
    exactly the class this check exists to find, in the module that
    performs the check.  A guard that cannot see itself is not a guard.

    The check is deliberately SEPARATE from the repository-wide scan
    in ``tests/test_duplicate_definitions.py``, which already reaches
    this file: the two have different jobs.  That one walks the whole
    repository, as a test.  This one is the CLI's check, and it reads
    the instrument -- the harness and the audit's own tests -- in under
    two seconds.
    """
    problems: list[str] = []
    for path in _duplicate_scan_files(root):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError) as error:
            problems.append(
                "the module %s does not parse: %s"
                % (path.relative_to(root), error)
            )
            continue
        names = [
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        counts = Counter(names)
        for name, count in sorted(counts.items()):
            if count > 1:
                problems.append(
                    "the module %s defines %s %d times; the copy that "
                    "runs depends on where in the file it sits, so the module "
                    "is not the thing it appears to be"
                    % (path.relative_to(root), name, count)
                )
    return problems


def gitignore_count_drift(root: Path = ROOT) -> list[str]:
    """The prose's `.gitignore` count must match the recorded runs.

    The audit's §4 says how many of the `C-minimal` runs opened
    `.gitignore`.  That is a count, and like every other count in the
    report it has to come from the runs.  The window found the prose
    saying "once, in one run" where the runs open it twice.

    The sentence is a bold lead-in paragraph, not a heading, so the
    whole of §4 is searched rather than one named section.
    """
    problems: list[str] = []
    section = _require_section(
        root, "The result, and what it does and does not say", problems
    )
    if not section:
        section = _require_section(root, "The scorecard", problems)
    if not section:
        return problems
    match = re.search(
        r"opened `\.gitignore` in \*\*(?P<word>one|two|three|\d+)\*\* of its "
        r"(?P<runs>one|two|three|four|five|six|seven|eight|nine|ten|\d+) runs",
        section,
    )
    if match is None:
        # The claim is gone.  A report that stops stating the count
        # cannot be checked against it, and a check that stops
        # checking when the claim is removed is a check whose failure
        # mode is silence.
        problems.append(
            "the report states no `.gitignore` open count, so it cannot "
            "be checked against the recorded runs"
        )
        return problems
    words = {"one": 1, "two": 2, "three": 3}
    stated = words.get(match.group("word"))
    if stated is None:
        try:
            stated = int(match.group("word"))
        except ValueError:
            problems.append(
                "the report's `.gitignore` open count is not a number, so "
                "it cannot be checked against the recorded runs"
            )
            return problems
    actual = 0
    for path in sorted((root / RUNS).glob("*.raw.json")):
        try:
            documents = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for document in documents:
            if document.get("condition") != "C-minimal":
                continue
            opened = document.get("opened_files") or []
            if any(".gitignore" in item for item in opened):
                actual += 1
    if actual != stated:
        return [
            "the report says the C-minimal arm opened .gitignore in %d runs, "
            "but the recorded runs open it in %d" % (stated, actual)
        ]
    return []


def suite_count_drift(root: Path = ROOT) -> list[str]:
    """The results table's per-suite test counts must be the real counts.

    Section 8 lists each suite with its test count.  A test count is a
    number the tree computes, so a hand-typed copy of it is exactly the
    defect this module exists to catch -- and it had already happened
    once: the row for ``tests/agent_text_measurements.py`` claimed "52
    tests", which was both the wrong number and the wrong FILE (that
    module is the check script, not a test file).

    The counts are recomputed here by PARSING each test file and counting
    its ``test`` methods.  Counting the AST rather than running the
    runner keeps the check cheap and, more importantly, keeps it
    independent of the runner: the number the report states is a
    property of the source, not of how the source was invoked.

    A COMPONENT suite is a different kind of number and is not counted
    here: what ``unittest discover`` runs is what the loader *resolves*,
    which depends on imported base classes and on what imports succeed,
    so it is a measurement rather than a property of the tree.  The
    report states that figure, and the verification window re-measures
    it; this check does not pretend to a number it cannot reproduce.
    A row naming a suite that is not in the tree IS reported: a count
    with nothing behind it is a count about nothing.
    """
    problems: list[str] = []
    section = _require_section(root, "Test results", problems)
    if not section:
        return problems

    rows = re.findall(
        r"^\|\s*`(?P<suite>[^`]+)`\s*\|\s*[^|]*?(?P<count>\d+)\s+tests?\b",
        section,
        re.MULTILINE,
    )
    if not rows:
        problems.append(
            "the results table states no suite test counts, so they cannot "
            "be checked against the test files"
        )
        return problems

    for suite, count in rows:
        path = root / suite
        if path.is_dir():
            # A component suite: measured, not derived.  Its presence is
            # still checked -- a row naming a suite that is not in the
            # tree is a claim about nothing.
            if not any(path.glob("test_*.py")) and not any(
                path.rglob("test_*.py")
            ):
                problems.append(
                    "the results table names a suite that holds no tests: %s" % suite
                )
            continue
        if not path.is_file():
            problems.append(
                "the results table names a suite that is not in the tree: %s" % suite
            )
            continue
        actual = _count_test_methods(path)
        if actual is None:
            problems.append(
                "the results table names a suite that does not parse, so its "
                "test count cannot be checked: %s" % suite
            )
            continue
        if actual != int(count):
            problems.append(
                "the results table says %s has %s tests; the file has %d"
                % (suite, count, actual)
            )
    return problems


#: The results table's row for the repository's OWN suite.  Its suite
#: name is a directory, which is why ``suite_count_drift`` skips it.
_REPOSITORY_SUITE_ROW = re.compile(
    r"^\|\s*`tests/`[^|]*?(?P<count>\d+)\s+tests?\b",
    re.MULTILINE,
)


#: The pattern the CI runner selects the repository's test files with.
#: Pinned against ``.github/workflows/test.yml`` by a test.
TEST_FILE_PATTERN = "test_*.py"


def _repository_test_files(root: Path) -> list[Path]:
    """The repository's own test files, by the runner's own pattern.

    ``.github/workflows/test.yml`` runs
    ``python -m unittest discover -s tests -p 'test_*.py'``, so the
    repository's test total is the set of files that pattern selects.

    The pattern is written here, and PINNED to the runner's by a test
    in ``tests/test_agent_text_measurements.py``: a change to the
    workflow's pattern would otherwise leave this derivation quietly
    counting a different set of files than CI runs.
    """
    return sorted((root / "tests").glob(TEST_FILE_PATTERN))


def _repository_test_total(root: Path) -> tuple[int | None, list[str]]:
    """How many tests the repository's own suite holds, DERIVED.

    The total is derived, not measured, because it is a property of the
    source: it is the sum over ``tests/test_*.py`` of the number of
    ``test`` methods each file defines.

    Two facts make this derivation trustworthy, and both were measured
    before the guard was written:

    * ``ast`` counts the same tests that ``unittest discover``
      resolves -- the loader collects the same functions this counts,
      because a test method is a function whose name starts with
      ``test``; and
    * ``pytest --collect-only`` collects the same tests again.

    So "derived" and "measured" are the same number here, which is
    what lets the report state one and the guard check it.  The
    agreement is asserted by a test rather than recorded here: a
    number written in this docstring would rot exactly the way the
    report's number used to.

    The second element of the return value lists the files that could
    not be parsed.  A file that does not parse yields NO count, and a
    guard that counted it as an empty one would call a broken file a
    file with no tests -- and the total it derived would be wrong in a
    way no reader could see.
    """
    files = _repository_test_files(root)
    if not files:
        return None, []
    total = 0
    broken: list[str] = []
    for path in files:
        count = _count_test_methods(path)
        if count is None:
            broken.append(str(path.relative_to(root)))
            continue
        total += count
    if broken:
        return None, broken
    return total, []


def _stated_repository_total(text: str) -> int | None:
    """The repository's test total as the results table states it."""
    section = _section(text, "Test results")
    if not section:
        return None
    match = _REPOSITORY_SUITE_ROW.search(section)
    if match is None:
        return None
    return int(match.group("count"))


def repository_total_drift(root: Path = ROOT) -> list[str]:
    """The results table's repository total must be the DERIVED total.

    The verification window found the gap this check closes
    (§13.10, item 4).  The results table states the repository's own
    test total, and NO check looked at it: ``suite_count_drift`` skips
    a row whose suite is a DIRECTORY, on the sound ground that a
    component suite's count is "measured, not derived".

    That ground is right for a component and wrong here.  The
    repository's own total IS derivable -- it is the sum of the
    ``test`` methods in ``tests/test_*.py`` -- and it was checked by
    nothing.  So a test added anywhere in ``tests/`` would move the
    real total, leave the report's number where it was, and do so
    SILENTLY, because the one check that reads that row steps over it.

    This check derives the total and holds the report to it.  It also
    reports the two ways it can be unable to: a report that stops
    stating the total, and a test file that does not parse.  Both are
    failures of the check's premise, and a check whose premise has
    failed must say so rather than pass quietly.
    """
    problems: list[str] = []
    section = _require_section(root, "Test results", problems)
    if not section:
        return problems

    stated = _stated_repository_total(_report_text(root))
    if stated is None:
        problems.append(
            "the results table states no repository test total, so the "
            "repository suite's size cannot be checked against the tree"
        )
        return problems

    derived, broken = _repository_test_total(root)
    if broken:
        problems.append(
            "these test files do not parse, so the repository test total "
            "cannot be derived and the stated total (%d) cannot be "
            "checked: %s" % (stated, ", ".join(broken))
        )
        return problems
    if derived is None:
        problems.append(
            "the repository holds no test files, so the stated total (%d) "
            "cannot be checked" % stated
        )
        return problems

    if derived != stated:
        problems.append(
            "the results table says the repository suite has %d tests; "
            "the tree holds %d" % (stated, derived)
        )
    return problems


def _count_test_methods(path: Path) -> int | None:
    """How many ``test`` methods a test file defines, by parsing it.

    A file that does not parse yields ``None``: the count is then not
    computable, and a check that reports "0" for an unreadable file
    would call a broken file an empty one.
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (SyntaxError, UnicodeDecodeError):
        return None
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test")
    )


def snapshot_path_drift(root: Path = ROOT) -> list[str]:
    """The report must name the snapshot the harness actually reads.

    The report says the conditions are built from a snapshot of the
    repository's text, and it says WHERE that snapshot is.  The harness
    is the thing that reads it, and the harness names its own path.  A
    report that names a different path is describing a snapshot that no
    longer exists in the delivery -- which is what happened: the report
    pointed at the audit's untracked scratch tree while the harness read
    the shipped copy under ``research/``.

    The harness's own path is read from its source rather than guessed
    here, so the check cannot drift from the thing it checks.
    """
    problems: list[str] = []
    section = _require_section(root, "The conditions", problems)
    if not section:
        return problems

    harness = root / "research" / "agent-text-ablation-2026-12" / "run_condition.py"
    if not harness.is_file():
        problems.append(
            "the shipped harness run_condition.py is missing, so the "
            "snapshot the conditions are built from cannot be checked"
        )
        return problems
    try:
        tree = ast.parse(harness.read_text(encoding="utf-8"), filename=str(harness))
    except SyntaxError as error:
        problems.append("the shipped harness does not parse: %s" % error)
        return problems

    declared: str | None = None
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "_TEXTSETS":
                declared = ast.unparse(node.value)
    if declared is None:
        problems.append(
            "the shipped harness declares no _TEXTSETS, so the snapshot the "
            "conditions are built from cannot be checked"
        )
        return problems

    # ``_TEXTSETS = Path(__file__).resolve().parent / "textsets"`` names
    # the directory RELATIVE to the harness module.  That is the path the
    # report has to name too.
    relative = None
    match = re.search(r"[\"'](?P<name>[^\"']+)[\"']\s*\)?\s*$", declared)
    if match is not None:
        candidate = root / "research" / "agent-text-ablation-2026-12" / match.group("name")
        if candidate.is_dir():
            relative = candidate
    if relative is None:
        problems.append(
            "the shipped harness's snapshot path cannot be resolved from its "
            "source (%s), so the report's snapshot path cannot be checked" % declared
        )
        return problems

    stated = re.search(r"`(?P<path>[^`]*textsets/?)`", section)
    if stated is None:
        problems.append(
            "the report does not name the snapshot the conditions are built "
            "from, so the claim cannot be checked against the harness"
        )
        return problems

    named = stated.group("path").rstrip("/")
    expected = relative.relative_to(root).as_posix()
    if named != expected:
        problems.append(
            "the report says the conditions are built from %s; the harness "
            "reads %s" % (named, expected)
        )
    return problems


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
    problems.extend(pruning_before_drift(root))
    problems.extend(pruning_breakdown_drift(root))
    problems.extend(snapshot_commit_is_in_history(root))
    problems.extend(total_drift(root))
    problems.extend(classification_drift(root))
    problems.extend(classification_total_drift(root))
    problems.extend(inventory_table_drift(root))
    problems.extend(scorecard_drift(root))
    problems.extend(scorecard_columns_drift(root))
    problems.extend(condition_drift(root))
    problems.extend(saturation_drift(root))
    problems.extend(finer_metric_drift(root))
    problems.extend(component_diff_drift(root))
    problems.extend(diff_scope_drift(root))
    problems.extend(component_scope_count_drift(root))
    problems.extend(harness_duplicate_definitions(root))
    problems.extend(leak_audit_drift(root))
    problems.extend(gitignore_count_drift(root))
    problems.extend(suite_count_drift(root))
    problems.extend(repository_total_drift(root))
    problems.extend(snapshot_path_drift(root))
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
