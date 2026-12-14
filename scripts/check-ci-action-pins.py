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
    # The action's path may be any number of segments deep.  A pattern
    # that allowed only ``owner/repo`` or ``owner/repo/subdir`` would
    # SKIP a reference like ``owner/repo/actions/thing`` -- and a check
    # that skips a reference it cannot name is a check that passes on
    # the very references it was written to catch.  The depth is
    # unbounded here; the segments are still restricted to the
    # characters GitHub allows in a path.
    r"(?P<action>[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)"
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


def _absent_surface_problems() -> list[str]:
    """Every governed surface that is not there.

    Measured, before this rule: with `.github/workflows/` deleted from
    the tree, this gate printed "every third-party action the workflows
    use is pinned to a commit SHA" and exited 0 -- over ZERO workflows.
    Every action in the repository was then unpinned, and nothing said
    so.

    A gate that reports its property over a surface that is NOT THERE has
    established nothing, so the workflows directory and at least one
    workflow in it are REQUIRED.
    """
    found: list[str] = []
    if not WORKFLOWS.is_dir():
        found.append(
            ".github/workflows does not exist. The gate cannot establish "
            "that every third-party action the workflows use is pinned "
            "when there are no workflows to read."
        )
        return found
    if not workflow_files():
        found.append(
            ".github/workflows contains no workflow. The gate cannot "
            "establish that every third-party action is pinned when "
            "there is no workflow to read."
        )
    return found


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


#: A container image named in a RUN step: `docker run ... semgrep/semgrep:1.2.3`.
#:
#: A workflow can pull an image two ways: a job-level `container:` key
#: and a `docker run` inside a `run:` step.  The first form is covered
#: by the `image:` rule; the second was not covered at all, and the
#: repository had no `docker run` until the Semgrep gate step needed
#: one -- so the rule was missing exactly when it first became
#: reachable.  A moving tag in a `docker run` is the same moving name
#: as a moving tag in an `image:` key, so it must be pinned the same way.
_RUN_IMAGE = re.compile(
    r"\bdocker\s+(?:run|pull)\b"
    r"(?P<args>[^\n]*)"
)

#: A `docker run` written with backslash line continuations is ONE
#: command, not several.  The command line in a workflow step is
#: routinely wrapped -- the Semgrep gate's own step is wrapped over five
#: lines -- so the image is often NOT on the physical line that starts
#: with `docker`.  Reading physical lines therefore misses the image
#: exactly when the command is wrapped.
_CONTINUATION = re.compile(r"\\\s*$")


def logical_lines(text: str) -> list[tuple[int, str]]:
    """The logical command lines of a workflow file.

    A line ending in a backslash continues the next one, and the
    continuation is joined with a space so the argument list is the one
    the shell would see.  The line number of the FIRST physical line of
    a logical line is kept, so a problem is reported where a reader
    would look for it.
    """
    joined: list[tuple[int, str]] = []
    number = 0
    pending: str | None = None
    pending_number = 0
    for physical in text.splitlines():
        number += 1
        if pending is None:
            pending_number = number
            pending = physical
        else:
            pending = pending + " " + physical.strip()
        if _CONTINUATION.search(pending):
            pending = pending[: pending.rindex("\\")]
            continue
        joined.append((pending_number, pending))
        pending = None
    if pending is not None:
        joined.append((pending_number, pending))
    return joined


#: The `docker` flags that take a value as a SEPARATE token.
#:
#: Named explicitly, because a flag that takes a value and a flag that
#: does not look the same on the command line.  `--rm` takes none, so
#: the token after it is the image; `--volume` takes one, so the token
#: after it is a host path and not the image.
#:
#: The list is complete enough that a value which LOOKS like an image
#: reference is not mistaken for one: `--publish 8080:80` and
#: `--add-host example:10.0.0.1` both carry a colon, and both would
#: otherwise be reported as an unpinned image.
_FLAG_TAKES_VALUE = {
    "--volume", "-v", "--name", "-n", "--entrypoint", "--workdir", "-w",
    "--env", "-e", "--user", "-u", "--network", "--memory", "--cpus",
    "--mount", "--platform", "--pull",
    "--publish", "-p", "--add-host", "--dns", "--dns-search", "--env-file",
    "--tmpfs", "--shm-size", "--label", "-l", "--link", "--log-driver",
    "--log-opt", "--security-opt", "--ulimit", "--device", "--sysctl",
    "--network-alias", "--stop-signal", "--userland-proxy",
}


#: A token that is a SHELL EXPANSION rather than a literal.
#:
#: `docker run --rm "$IMAGE"` names no image the gate can read, and
#: `docker run --rm "$(cat image.txt)"` names one the gate cannot
#: know.  The gate does not guess: a token that expands is not read as
#: an image, so the rule stays silent rather than reporting a name it
#: cannot check.
_EXPANSION = re.compile(r"[$(`]")


def _image_in_args(args: str) -> str | None:
    """The image reference in a `docker run`/`docker pull` argument list.

    The image is the FIRST argument after the flags that names a
    repository.  It must be the FIRST such argument and not the last:
    `docker run` puts the image before the command, and the command is
    often a PATH -- `python3 scripts/check-semgrep-rules-can-fire.py` --
    which carries a `/` and would otherwise be mistaken for an image.

    The flags and their values come first and are skipped: a
    `--volume host:container` argument carries a colon and would
    otherwise be mistaken for an image.
    """
    tokens = args.split()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token.startswith("-"):
            # A flag that TAKES A VALUE consumes the next token.  The
            # flags that take one are named: a boolean flag like `--rm`
            # takes none, and treating every flag as taking one would
            # swallow the image itself.
            if "=" not in token and token in _FLAG_TAKES_VALUE and index < len(tokens):
                index += 1
            continue
        if _EXPANSION.search(token):
            return None
        return token
    return None


def run_container_images(text: str) -> list[tuple[int, str, str]]:
    """Every container image a RUN step pulls, as (line, image, line).

    The image is the LAST token on the command line that looks like an
    image reference -- the one after the flags, which is where `docker
    run` expects it.  A `--volume host:container` argument carries a
    colon and could be mistaken for an image, so the candidates are
    collected and the last one that names a repository (a name with a
    `/` or a `:` or a digest) is taken.
    """
    found: list[tuple[int, str, str]] = []
    for number, line in logical_lines(text):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "docker" not in stripped or "run" not in stripped and "pull" not in stripped:
            continue
        match = _RUN_IMAGE.search(line)
        if match is None:
            continue
        candidate = _image_in_args(match.group("args"))
        if candidate is None:
            continue
        found.append((number, candidate, stripped))
    return found


def problems_for(path: Path, text: str | None = None) -> list[str]:
    """The pinning problems in one workflow.

    An empty list means the workflow satisfies every rule.
    """
    if text is None:
        text = path.read_text(encoding="utf-8")
    problems: list[str] = []
    for number, action, ref, line in action_references(text):
        if action.startswith("."):
            # A LOCAL reusable workflow: ``uses: ./.github/workflows/x.yml``
            # refers to a file in this repository, at this commit.  It
            # has no upstream ref to pin, and demanding a SHA of it
            # would be demanding something that does not exist.
            continue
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
    for number, image, line in run_container_images(text):
        name, _, digest = image.partition("@")
        if _DIGEST.match(digest):
            continue
        problems.append(
            "%s:%d: the container image %r a run step pulls is pinned to a "
            "tag, which moves. Pin it to its manifest digest "
            "(name@sha256:...): %s"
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
    problems = _absent_surface_problems()
    for path in workflow_files():
        problems.extend(problems_for(path))
    return problems


#: A checkout step that does the right thing, used as the base of the
#: self-test cases.
_GOOD_CHECKOUT = """\
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
"""

#: The self-test cases.  Each is ``(name, workflow text, expected
#: problem count)``.  A case with an expected count of zero must produce
#: zero problems, and a case with a count of one or more must produce
#: exactly that many -- so a rule that stopped firing fails the self
#: test, and a rule that started firing on clean input fails it too.
_SELF_TEST_CASES: list[tuple[str, str, int]] = [
    (
        "a clean pinned workflow has no problems",
        _GOOD_CHECKOUT,
        0,
    ),
    (
        "an action on a tag is a problem",
        _GOOD_CHECKOUT
        + "      - uses: actions/setup-python@v5\n",
        1,
    ),
    (
        "an action on a branch is a problem",
        _GOOD_CHECKOUT
        + "      - uses: actions/setup-python@main\n",
        1,
    ),
    (
        "an abbreviated SHA is a problem",
        _GOOD_CHECKOUT
        + "      - uses: actions/setup-python@11d5960 # v4.4.0\n",
        1,
    ),
    (
        "a SHA with no version comment is a problem",
        _GOOD_CHECKOUT
        + "      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065\n",
        1,
    ),
    (
        "a container image on a tag is a problem",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        image: semgrep/semgrep:latest\n",
        1,
    ),
    (
        "a container image a run step pulls on a tag is a problem",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        run: docker run --rm semgrep/semgrep:latest python3 x.py\n",
        1,
    ),
    (
        "a container image a run step pulls with no tag at all is a "
        "problem: a bare name resolves to :latest",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        run: docker run --rm alpine python3 x.py\n",
        1,
    ),
    (
        "a container image a run step pulls by shell expansion is not "
        "read, because the gate cannot check a name it cannot resolve",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        run: docker run --rem \"$IMAGE\" python3 x.py\n",
        0,
    ),
    (
        "a container image a run step pulls on a tag is a problem even "
        "when the command is wrapped over several lines",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        run: |\n"
        + "          docker run --rm \\\n"
        + "            --volume \"$GITHUB_WORKSPACE:/repo\" \\\n"
        + "            --workdir /repo \\\n"
        + "            semgrep/semgrep:latest \\\n"
        + "            python3 scripts/check-semgrep-rules-can-fire.py\n",
        1,
    ),
    (
        "a container image a run step pulls on a digest is clean",
        _GOOD_CHECKOUT
        + "      - name: scan\n"
        + "        run: docker run --rm --volume \"$GITHUB_WORKSPACE:/repo\" \\\n"
        + "          semgrep/semgrep@sha256:"
        + "6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 \\\n"
        + "          python3 scripts/check-semgrep-rules-can-fire.py\n",
        0,
    ),
    (
        "a checkout without persist-credentials false is a problem",
        "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
        1,
    ),
    (
        "an action FOUR path segments deep is still checked",
        _GOOD_CHECKOUT
        + "      - uses: google/clusterfuzzlite/actions/build_fuzzers@v1\n",
        1,
    ),
    (
        "a deep action on a SHA is clean",
        _GOOD_CHECKOUT
        + "      - uses: google/clusterfuzzlite/actions/build_fuzzers@"
        + "884713a6c30a92e5e8544c39945cd7cb630abcd1 # v1\n",
        0,
    ),
    (
        "a local reusable workflow has no upstream ref to pin",
        _GOOD_CHECKOUT
        + "      - uses: ./.github/workflows/other.yml\n",
        0,
    ),
    (
        "a commented-out step is not a reference",
        _GOOD_CHECKOUT
        + "      # - uses: actions/setup-python@v5\n",
        0,
    ),
    (
        "two unpinned actions are two problems",
        _GOOD_CHECKOUT
        + "      - uses: actions/setup-python@v5\n"
        + "      - uses: actions/setup-node@v4\n",
        2,
    ),
]


#: How many times the coverage check has RUN in this process.  A check on
#: the checks has the same shape as any other check -- it can be switched
#: off -- so the count is pinned.
_COVERAGE_CHECKS_RUN = 0


def _coverage_problems() -> list[str]:
    """The surfaces the gate must read, checked through its OWN entry point.

    The crafted cases call `problems_for` directly, so they can never see
    the CALLER stop calling it: a gate whose `all_problems` stopped
    reading the workflows still passes every crafted case, because every
    crafted case hands it the workflow.  That is the CI-30 finding, for
    the fifth time.

    So the coverage is checked by pointing the gate's OWN global at a
    crafted tree and calling it with no arguments.  The crafted tree here
    has NO workflows at all, which is the case this slice is about: a
    gate that reports "every action is pinned" over zero workflows has
    established nothing.
    """
    import tempfile

    global _COVERAGE_CHECKS_RUN
    _COVERAGE_CHECKS_RUN += 1

    found: list[str] = []
    saved = WORKFLOWS
    try:
        with tempfile.TemporaryDirectory() as directory:
            globals()["WORKFLOWS"] = Path(directory) / "workflows"
            reported = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved

    if not any("does not exist" in problem for problem in reported):
        found.append(
            "the gate's own entry point reported no problem for a tree "
            "whose workflows directory is ABSENT. A gate that reports "
            "every action is pinned over zero workflows has established "
            "nothing -- measured: with `.github/workflows/` deleted, the "
            "gate printed that every third-party action is pinned, and "
            "exited 0. (reported: %r)" % (reported,)
        )
    if _COVERAGE_CHECKS_RUN != 1:
        found.append(
            "the gate's own coverage: the coverage check ran %d time(s), "
            "not 1. A check on the checks can be switched off too, so the "
            "count is pinned." % _COVERAGE_CHECKS_RUN
        )
    return found


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch.

    A gate that has never been shown able to FAIL is a gate whose green
    is uninformative.  Each case here is a crafted input and the number
    of problems it must produce, so a rule that stops firing -- or a
    rule that starts firing on clean input -- is caught by running this,
    not by waiting for a real defect to reach the pipeline.

    The cases are CRUFT-free by construction: each one states the
    expected count, so a case cannot be satisfied by the gate simply
    reporting "some problem" for any input.
    """
    failures: list[str] = []
    for name, text, expected in _SELF_TEST_CASES:
        path = Path("self-test.yml")
        found = problems_for(path, text)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    failures.extend(_coverage_problems())
    if failures:
        for failure in failures:
            print("CI ACTION PIN SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "ci-action-pin self-test: %d case(s) passed" % len(_SELF_TEST_CASES)
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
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
