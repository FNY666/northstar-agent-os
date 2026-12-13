#!/usr/bin/env python3
"""Check that every third-party action the workflows use is pinned to a SHA.

A tag is a MOVING name.  `actions/checkout@v4` resolves, at run time, to
whatever commit the tag `v4` points at then, so the code that runs is not
the code anybody reviewed: the maintainer can move the tag, and the
repository's workflows change behaviour without a commit of their own.

The fix is the one GitHub's own hardening guide recommends: pin to a full
commit SHA, and keep the version in a comment beside it.  A SHA cannot be
moved or deleted, so the pin is the guarantee; the comment is what lets a
human (and a dependency updater) see which release the SHA is.

This check also catches the SHARPER version of the same defect: a ref
that does not exist at all.  `ossf/scorecard-action@v2` named a tag and
a branch that upstream never published, so the job could not start -- and
a workflow whose action cannot be resolved measures nothing while the
pipeline reads green.  A pinned SHA is by construction a ref that exists,
so requiring a SHA also closes the unresolvable-ref hole.

A third check covers the container image: `image: semgrep/semgrep:latest`
is the same moving name in a different place.  A container is pinned by
its manifest digest.

What this check does NOT do: it does not resolve the SHAs against
upstream.  A SHA is checked for SHAPE (40 hex characters) and for
carrying a version comment; whether it is the commit the comment claims
is a fact about the upstream repository, not about this tree, and
verifying it needs the network.  The SHAs in this tree were resolved
against their upstream tags when they were written down, and the audit
record in ``docs/design/ci-supply-chain-audit.md`` carries that
evidence.

Run: python3 scripts/check-ci-action-pins.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"

#: A `uses:` value: an owner/repo[/subpath]@ref, with an OPTIONAL
#: trailing comment.  The comment is where the version goes, so a
#: pattern that stopped at the ref would not see the pinned lines at all
#: -- and a check that does not see the pinned lines sees nothing.
_USES = re.compile(
    r"^(?P<indent>\s*)"
    r"(?:-\s+)?"
    r"uses:\s*"
    r"(?P<action>[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?)"
    r"@(?P<ref>[^\s#]+)"
    r"\s*(?P<comment>#.*)?$"
)

#: A full commit SHA: forty lowercase hex characters.
_SHA = re.compile(r"^[0-9a-f]{40}$")

#: An ABBREVIATED commit SHA: seven to thirty-nine hex characters.  It
#: is not a unique object name, and GitHub requires the full forty, so a
#: reference written this way does not resolve.
_ABBREVIATED_SHA = re.compile(r"^[0-9a-f]{7,39}$")

#: The version comment a pinned action carries: `# v4.4.0`.
_VERSION_COMMENT = re.compile(r"#\s*v?\d+(\.\d+)*\s*$")

#: A container image reference.
_IMAGE = re.compile(r"^(?P<indent>\s*)image:\s*(?P<image>\S+)\s*$")

#: A pinned container: `name@sha256:<64 hex>`.
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def workflow_files() -> list[Path]:
    """The workflow files, in a stable order."""
    if not WORKFLOWS.is_dir():
        return []
    return sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


def action_references(text: str) -> list[tuple[int, str, str, str]]:
    """Every ``uses:`` reference in a workflow.

    Returns ``(line number, action, ref, whole line)`` for each one.

    A commented-out step is NOT a reference: a line whose first
    non-space character is ``#`` is skipped, because a workflow may keep
    an old step in a comment and a check that read comments would demand
    pins for code that does not run.
    """
    found: list[tuple[int, str, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        match = _USES.match(line)
        if match is None:
            continue
        found.append(
            (
                number,
                match.group("action"),
                match.group("ref"),
                line.rstrip(),
            )
        )
    return found


def container_images(text: str) -> list[tuple[int, str, str]]:
    """Every ``image:`` reference in a workflow, as (line, image, line)."""
    found: list[tuple[int, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        match = _IMAGE.match(line)
        if match is None:
            continue
        found.append((number, match.group("image"), line.rstrip()))
    return found


def problems_for(path: Path, text: str | None = None) -> list[str]:
    """The pinning problems in one workflow.

    An empty list means the workflow satisfies every rule.
    """
    if text is None:
        text = path.read_text(encoding="utf-8")
    problems: list[str] = []
    for number, action, ref, line in action_references(text):
        if _SHA.match(ref):
            if not _VERSION_COMMENT.search(line):
                problems.append(
                    "%s:%d: %s is pinned to a SHA but carries no version "
                    "comment, so nobody can tell which release it is: %s"
                    % (path.name, number, action, line.strip())
                )
            continue
        if _ABBREVIATED_SHA.match(ref):
            problems.append(
                "%s:%d: %s is pinned to the ABBREVIATED SHA %r. An "
                "abbreviated SHA is not a unique object name, and GitHub "
                "requires the full 40 characters: %s"
                % (path.name, number, action, ref, line.strip())
            )
            continue
        problems.append(
            "%s:%d: %s is pinned to %r, which is a MOVING name, not a "
            "commit. Pin it to the full 40-character SHA of the release "
            "and keep the version in a comment beside it: %s"
            % (path.name, number, action, ref, line.strip())
        )
    for number, image, line in container_images(text):
        name, _, digest = image.partition("@")
        if _DIGEST.match(digest):
            continue
        problems.append(
            "%s:%d: the container image %r is pinned to a tag, which moves. "
            "Pin it to its manifest digest (name@sha256:...): %s"
            % (path.name, number, image, line.strip())
        )
    problems.extend(credential_problems(path, text))
    return problems


#: A checkout step, and the block that belongs to it.
_CHECKOUT = re.compile(
    r"^(?P<indent>\s*)(?:-\s+)?uses:\s*actions/checkout@[0-9a-f]{40}"
)


def credential_problems(path: Path, text: str) -> list[str]:
    """Every checkout that leaves the token in the working tree.

    ``actions/checkout`` writes the job's token into ``.git/config`` by
    default, so that a later step can push.  It removes it in the
    post-job step -- after the job's last step has run.  A workflow that
    never pushes does not need the credential, and a credential that is
    present for the whole job is a credential every later step can read.

    So every checkout must say ``persist-credentials: false``.  The
    exception is a workflow whose steps DO push, and there is none in
    this repository: nothing in any workflow commits, tags or pushes, and
    the one release step passes its token through ``GH_TOKEN``
    explicitly.
    """
    problems: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if _CHECKOUT.match(line) is None:
            continue
        base = len(line) - len(line.lstrip())
        block = []
        for nxt in lines[index + 1 :]:
            if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= base:
                break
            block.append(nxt)
        if any("persist-credentials: false" in entry for entry in block):
            continue
        problems.append(
            "%s:%d: this checkout persists the job token in .git/config for "
            "the whole job. Nothing in this workflow pushes, so it does "
            "not need the credential: add 'persist-credentials: false'"
            % (path.name, index + 1)
        )
    return problems


def all_problems() -> list[str]:
    """Every pinning problem in every workflow."""
    problems: list[str] = []
    for path in workflow_files():
        problems.extend(problems_for(path))
    return problems


def main() -> int:
    problems = all_problems()
    if problems:
        for problem in problems:
            print("CI ACTION PIN: %s" % problem, file=sys.stderr)
        print(
            "\n%d unpinned third-party action(s) or container image(s). A "
            "tag is a moving name: the code that runs is whatever the tag "
            "points at on the day the job starts."
            % len(problems),
            file=sys.stderr,
        )
        return 1
    print(
        "every third-party action is pinned to a commit SHA with a version "
        "comment, and every container image is pinned to a digest"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
