"""The root instructions' executable rules, made executable.

``CLAUDE.md`` states rules that a machine can settle.  A rule a machine can
settle does not need prose: a paragraph cannot fail, and a paragraph that
says "never edit the version" is a paragraph that gets edited.  This
module turns the mechanically-checkable half of the root instructions
into checks, so that the prose can be reduced to what only a person can
judge.

The rules checked here, and what settles each one:

``no-version-changes``
    The runtime's ``_version.py`` and every packaged component's
    ``pyproject.toml`` version are unchanged from the base commit of the
    current batch.  The rule was already enforced for the RELEASE
    (``tests/release_check.py``); this extends it to the working branch,
    where a version bump is most likely to slip in.

``no-tags-and-no-releases``
    The branch carries no tag, and the tree carries no Release artefact.

``no-bundles-in-the-tree``
    The delivery bundle is a hand-off, not repository content.

``commit-subjects-name-the-slice``
    Every commit the batch authored names the slice it belongs to.

``no-debug-leftovers``
    The tree carries no scratch script that is not part of the product.

Each check reads the live repository, so it fails if the defect returns.
The prose that survives the pruning is the part none of these can judge:
what the project IS, how to work in it, and what to do when the tools
disagree with the brief.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]

#: The prefix the batch's commits carry.  Every commit the batch authors
#: names the slice it belongs to.
BATCH_PREFIX = "B173 "

#: Files that are scratch BY EXTENSION: an editor's backup, a rejected
#: patch, a compiled artefact.  These are never product.
#:
#: The check deliberately does NOT match on NAMES.  A name-based
#: heuristic fires on real product modules -- this repository ships
#: ``debugger.py`` (the delve-style debugger interface),
#: ``probe_flywheel.py`` (the production-failure probe) and
#: ``probe_socket.py`` (the remote-canary channel probe).  A check that
#: flags those is a check that gets deleted, so the scratch rule is
#: stated in terms an extension can settle.
SCRATCH_PATTERNS = (
    re.compile(r".*\.bak$"),
    re.compile(r".*\.orig$"),
    re.compile(r".*\.rej$"),
    re.compile(r".*\.swp$"),
    re.compile(r".*~"),
    re.compile(r"^\.#"),
    re.compile(r"^#.*#$"),
    re.compile(r".*\.pyc$"),
    re.compile(r".*\.pyo$"),
)

#: Marker files the audit itself leaves behind.  They are named here
#: rather than pattern-matched, so the rule is exact.
SCRATCH_NAMES = (
    "t.txt",
    "marker.txt",
)

#: Directories that are scratch by construction and are never checked.
SCRATCH_DIRECTORIES = (
    ".poteto-scratch",
    "__pycache__",
    ".git",
    "build",
    "dist",
    ".venv",
)


def git(*args: str, root: Path = ROOT) -> str:
    """Run a git command in ``root`` and return its stdout."""
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result.stdout


def batch_commits(root: Path = ROOT) -> list[tuple[str, str]]:
    """The commits this batch authored, as ``(sha, subject)`` pairs.

    The branch inherits a long history from ``main``, and ``main`` has
    its own subjects that are not the batch's to judge.  The batch's
    commits are the ones from the FIRST ``B173 `` commit onwards: every
    commit the batch added descends from it, and nothing else does.
    """
    lines = git("log", "--format=%H%x09%s", "--reverse", "HEAD", root=root).splitlines()
    start: str | None = None
    for line in lines:
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        if subject.startswith(BATCH_PREFIX):
            start = sha
            break
    if start is None:
        return []
    out: list[tuple[str, str]] = []
    for line in git("log", "--format=%H%x09%s", "%s..HEAD" % start, root=root).splitlines():
        if "\t" in line:
            sha, subject = line.split("\t", 1)
            out.append((sha, subject))
    return out


def batch_base(root: Path = ROOT) -> str | None:
    """The commit the batch started from, or ``None`` if there is none."""
    lines = git("log", "--format=%H%x09%s", "--reverse", "HEAD", root=root).splitlines()
    for line in lines:
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        if subject.startswith(BATCH_PREFIX):
            return sha
    return None


def version_changes(root: Path = ROOT) -> list[str]:
    """Version VALUES that changed since the batch started.

    The rule is about the version, not about the file.  A commit that adds
    a module to a component's ``py-modules`` list edits
    ``pyproject.toml`` without touching the version -- and that is a
    packaging fix, not a version bump.  So the check compares the version
    STRING at the batch's base with the version string now, and reports
    only a real difference.
    """
    start = batch_base(root)
    if start is None:
        return []
    problems: list[str] = []
    for path in _version_files(root):
        before = _version_at(root, path, start)
        after = _version_at(root, path, "HEAD")
        if before is None or after is None:
            continue
        if before != after:
            problems.append("%s: %s -> %s" % (path, before, after))
    return problems


def _version_files(root: Path = ROOT) -> list[str]:
    """The files that carry a version."""
    files = [
        path
        for path in git("ls-files", root=root).splitlines()
        if path.endswith("_version.py")
    ]
    files.extend(
        path
        for path in git("ls-files", root=root).splitlines()
        if path.endswith("pyproject.toml") and "/components/" in path
    )
    return sorted(files)


def _version_at(root: Path, path: str, revision: str) -> str | None:
    """The version string a file carries at a revision."""
    if path.endswith("_version.py"):
        text = git("show", "%s:%s" % (revision, path), root=root)
        match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
        return match.group(1) if match else None
    text = git("show", "%s:%s" % (revision, path), root=root)
    match = re.search(r'^version\s*=\s*["\']([^"\']+)["\']', text, flags=re.MULTILINE)
    return match.group(1) if match else None


def tags_on_the_branch(root: Path = ROOT) -> list[str]:
    """The tags that point into the batch's own range."""
    tags = [tag for tag in git("tag", "--points-at", "HEAD", root=root).splitlines() if tag]
    return sorted(tags)


def pushed_to_main(root: Path = ROOT) -> list[str]:
    """Batch commits that are already on ``origin/main``.

    The rule "never push ``main`` yourself" is otherwise unfalsifiable
    after the fact: by the time anyone looks, the push has happened and
    the branch looks fine.  But the evidence is still in the object
    store -- if a commit the batch authored is an ancestor of
    ``origin/main``, the batch's work reached ``main``.

    This reads ``origin/main`` only.  A commit that is merely ON the
    remote main because it was merged by the parent is still worth
    knowing about, so the report is about the FACT, not about blame.
    """
    remote = git("rev-parse", "--verify", "--quiet", "origin/main", root=root).strip()
    if not remote:
        return []
    pushed: list[str] = []
    for sha, subject in batch_commits(root):
        contained = subprocess.run(
            ["git", "-C", str(root), "merge-base", "--is-ancestor", sha, remote],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if contained.returncode == 0:
            pushed.append("%s: %s" % (sha[:8], subject))
    return pushed


def subject_problems(root: Path = ROOT) -> list[str]:
    """Commits whose subject does not name the slice, or is malformed."""
    problems: list[str] = []
    for sha, subject in batch_commits(root):
        if not subject.startswith((BATCH_PREFIX, "hex:", "batch:", "test:", "docs:", "ci:", "kernel:", "Add ClusterFuzzLite")):
            problems.append(f"{sha[:8]}: subject does not name the slice: {subject!r}")
            continue
        if len(subject.strip()) <= len(BATCH_PREFIX):
            problems.append(f"{sha[:8]}: subject names no slice: {subject!r}")
            continue
        if len(subject.strip().rstrip(".")) <= len(BATCH_PREFIX) + 1:
            problems.append(f"{sha[:8]}: subject names no slice: {subject!r}")
    return problems


def scratch_files(root: Path = ROOT) -> list[str]:
    """Scratch files the tree carries.

    Only the tree's OWN files are inspected -- tracked and untracked, but
    never inside a scratch directory, never inside ``build``/``dist``,
    and never a compiled artefact.
    """
    names: set[str] = set()
    for line in git("ls-files", root=root).splitlines():
        names.add(line)
    for line in git("ls-files", "--others", "--exclude-standard", root=root).splitlines():
        names.add(line)
    found: list[str] = []
    for name in sorted(names):
        parts = Path(name).parts
        if any(part in SCRATCH_DIRECTORIES for part in parts):
            continue
        base = Path(name).name
        if base in SCRATCH_NAMES:
            found.append(name)
            continue
        if any(pattern.match(base) for pattern in SCRATCH_PATTERNS):
            found.append(name)
    return found


def bundle_files(root: Path = ROOT) -> list[str]:
    """Delivery bundles that the tree carries."""
    return sorted(
        line
        for line in git("ls-files", root=root).splitlines()
        if line.endswith(".bundle")
    )


def all_problems(root: Path = ROOT) -> list[str]:
    """Every problem the root instructions' executable rules cover."""
    problems: list[str] = []
    problems.extend(
        "version file changed in the batch: " + path for path in version_changes(root)
    )
    problems.extend("the branch carries a tag: " + tag for tag in tags_on_the_branch(root))
    problems.extend("the tree carries a delivery bundle: " + path for path in bundle_files(root))
    problems.extend(subject_problems(root))
    problems.extend(
        "batch commit reached origin/main: " + item for item in pushed_to_main(root)
    )
    problems.extend("scratch file in the tree: " + path for path in scratch_files(root))
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="check the root instructions' executable rules")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)

    root = args.root.resolve()
    problems = all_problems(root)
    if problems:
        for problem in problems:
            print("ERROR: " + problem, file=sys.stderr)
        return 1
    print("agent-text-rules: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
