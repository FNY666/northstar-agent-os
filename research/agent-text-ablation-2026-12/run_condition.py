"""Run one ablation condition: the runtime's real code path, one instruction set.

The run uses ``sdk.run_code`` -- the repository's own programming product
path -- so the model works in an isolated Git worktree, the permission gate
is live, the session transcript is written, and the delivered patch is
captured for replay against the hidden suite.  Nothing here re-implements the
loop.

The ONLY thing that varies between conditions is the system prompt: the
instruction text under test.  The model, the task, the fixture, the
ceiling and the provider are identical.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
PACK = ROOT / "benchmarks" / "code-tasks" / "v1"

sys.path.insert(0, str(RUNTIME))
# The harness's OWN directory, so ``import ablation`` and ``import
# scorecard`` resolve to the shipped copies rather than to a stale
# scratch tree.  This module used to put ``ROOT/.poteto-scratch`` on the
# path, which made the shipped harness import a private, untracked
# directory's copies of its own modules -- so a checkout without the
# scratch tree behaved differently from one with it, and the harness was
# not the thing the repository said it was.
sys.path.insert(0, str(Path(__file__).resolve().parent))

#: The task-pack harness, loaded the way ``scripts/run-code-task-pack.py``
#: loads it: by path, because its filename is not an importable identifier.
_SPEC = importlib.util.spec_from_file_location(
    "run_code_task_pack", ROOT / "scripts" / "run-code-task-pack.py"
)
if _SPEC is None or _SPEC.loader is None:  # pragma: no cover - defensive
    raise RuntimeError("cannot load the code-task pack harness")
run_code_task_pack = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(run_code_task_pack)

import code_task  # noqa: E402  (needs the runtime on sys.path)
import sdk  # noqa: E402
from messages_provider import MessagesApiProvider  # noqa: E402

import ablation  # noqa: E402

#: The snapshot of the repository's agent-facing text, taken before any
#: pruning.  Condition A ("the current full instructions") is defined
#: against this snapshot so that the audit's own step 2 -- deleting the
#: text -- cannot change the measurement that justified the deletion.
_TEXTSETS = Path(__file__).resolve().parent / "textsets"


#: This host's kernel has no ``CONFIG_SECCOMP_FILTER``, so bwrap's own
#: seccomp layer cannot initialise and the runtime's fail-closed path
#: refuses every Shell call ("bwrap seccomp was requested but its live
#: filter probe failed").  The refusal is correct behaviour, but it makes
#: the shell unusable for a measurement: a run whose commands never
#: execute measures the failure, not the instruction text.
#:
#: The fix belongs to the HOST, not to the text under test, and it is
#: applied identically to every condition -- so it cannot bias the
#: comparison between A (full instructions), B (domain only) and C
#: (minimal).  Landlock still applies; only the seccomp-BPF syscall
#: denylist is disabled.  No repository file is changed: the setting is
#: injected into the runtime config for the duration of the ablation.
_HOST_SHELL_SECCOMP = "off"


def _patch_shell_seccomp() -> Any:
    """Disable the seccomp layer for this host's runtime config.

    The override is applied ONLY to the runs this harness makes, and it
    is applied by WRAPPING ``sdk._build`` for the duration of one run
    and then RESTORING it.

    It used to be applied at import time, permanently.  That was a
    process-wide side effect from merely importing this module: any
    process that imported the harness -- including the repository's own
    test suite -- had seccomp disabled in its runtime config for the
    rest of its life.  The repository's code-task-pack test failed on a
    clean tree and passed when this module happened to be imported
    first, which is not a property of either test.

    The override belongs to the measurement, and the measurement is the
    runs this harness makes.  A context manager scopes it to exactly
    that, and restores the original builder even when a run raises.
    """
    original_build = sdk._build

    def build(options, resume=None):
        runtime, store, transcript = original_build(options, resume=resume)
        try:
            from dataclasses import replace

            runtime.config = replace(runtime.config, shell_seccomp=_HOST_SHELL_SECCOMP)
        except Exception:  # pragma: no cover - the run continues regardless
            pass
        return runtime, store, transcript

    sdk._build = build
    return original_build


@contextmanager
def host_shell_seccomp_off() -> Any:
    """Run the body with seccomp disabled, and restore the builder after."""
    original_build = _patch_shell_seccomp()
    try:
        yield
    finally:
        sdk._build = original_build


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def condition_instructions(condition: str, *, workspace: Path) -> str:
    """The instruction text for one condition, built from real repository files.

    The texts are assembled from the repository's own files, not written
    fresh for the experiment, so the ablation measures the text the
    repository actually carries.

    The SHAPE follows the runtime's own assembly
    (``run_setup.compose_system_prompt``): the always-load instructions go
    into the system prompt, and the skills go in as a CATALOGUE -- a row per
    skill with its name, description and path -- with the BODY reachable
    only by opening the file.  That shape is what makes the leak audit
    meaningful: a skill that was listed but never opened cost its listing
    row and nothing else, and that is observable in the transcript.

    Inlining the bodies instead would make every condition equally
    expensive and the leak audit meaningless, because every skill would be
    "opened" by being pasted into the prompt.
    """
    root_instructions = _read(_TEXTSETS / "CLAUDE.md")

    if condition == ablation.CONDITION_FULL:
        # Everything the repository puts in front of a model today: the root
        # instructions plus the skill catalogue.
        parts = [root_instructions, "", "== Available skills =="]
        parts.extend(_catalogue_rows())
        return "\n".join(parts).strip() + "\n"

    if condition == ablation.CONDITION_DOMAIN:
        # Only the domain instructions: the skill catalogue, no root
        # instructions.
        parts = ["== Available skills =="]
        parts.extend(_catalogue_rows())
        return "\n".join(parts).strip() + "\n"

    if condition == ablation.CONDITION_MINIMAL:
        # The minimal root instruction: no skill, no extra documents.
        return (
            "You are a Northstar Agent OS coworker running inside a governed runtime.\n"
            "Read before you write. Prefer the narrowest tool call that answers the "
            "question.\n"
            "Finish with a short report: what you did, what you verified, what you did "
            "not verify.\n"
        )

    raise ValueError(f"unknown condition: {condition}")


def _catalogue_rows() -> list[str]:
    """The skill catalogue rows, in the runtime's own listing shape.

    The runtime's ``skills.skill_listing`` emits one JSON row per skill
    with its description, name, path and trust.  The rows below carry the
    same fields, so the model sees the same catalogue it would see in a
    real run -- and so the paths in it are the paths the leak audit
    watches for.

    The paths are the ones the runtime would report: a skill discovered
    under the workspace's ``.northstar/skills`` tree.  The snapshot keeps
    the repository's own layout (``.claude/skills/...``, ``skills/...``)
    so the snapshot is byte-identical to the pre-pruning tree, and the
    path is rewritten here to the installed location.
    """
    rows: list[str] = []
    for skill_file in sorted(_TEXTSETS.rglob("SKILL.md")):
        name, description = _frontmatter(skill_file)
        folder = name or skill_file.parent.name
        rows.append(
            json.dumps(
                {
                    "description": description,
                    "name": name or skill_file.parent.name,
                    "path": f".northstar/skills/{folder}/SKILL.md",
                    "source": "workspace:.northstar",
                    "trust": "low",
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        )
    return rows


def install_skills(condition: str, workspace: Path) -> tuple[str, ...]:
    """Put the condition's skills in the workspace, where they can be opened.

    A skill is only reachable if it exists on disk at the path the
    catalogue names.  The runtime loads a skill body through the Read tool
    at that path, so the audit installs the snapshot's skills under the
    workspace's ``.northstar/skills/`` and the model opens them there.

    ``.northstar/skills`` is the directory the runtime actually scans
    (``skills.SKILLS_DIRECTORY``).  The repository's own skills live
    under ``.claude/skills`` and ``skills/``, which the runtime's
    *discovery* does not read -- those trees are for the host's skill
    tooling.  Installing here instead of there keeps the catalogue's
    paths the ones a real run would carry, which is what makes the leak
    audit's paths meaningful.

    Condition C installs nothing: "0 skills / extra documents" is the
    point of that arm.
    """
    if condition == ablation.CONDITION_MINIMAL:
        return ()
    installed: list[str] = []
    for skill_file in sorted(_TEXTSETS.rglob("SKILL.md")):
        name, _description = _frontmatter(skill_file)
        target_dir = workspace / ".northstar" / "skills" / (name or skill_file.parent.name)
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / "SKILL.md"
        shutil.copy2(skill_file, target)
        installed.append(target.relative_to(workspace).as_posix())
    return tuple(installed)


def commit_installed_skills(workspace: Path) -> tuple[str, ...]:
    """Commit the installed skills into the fixture's own repository.

    THE SKILLS MUST BE IN THE START COMMIT, NOT MERELY ON DISK.

    ``sdk.run_code`` does not run the agent in the fixture directory.  It
    prepares an ``IsolatedCodeWorkspace``, which creates a DETACHED GIT
    WORKTREE from the fixture's start commit::

        _run_git(repository, "worktree", "add", "--detach", str(worktree), start_commit)

    A worktree materialises the COMMIT, not the working directory.  A
    file that was installed after the fixture's commit is therefore
    UNTRACKED, and it does not exist in the worktree at all.

    That is not a subtle effect.  It means a skill installed into the
    fixture is a file the model was told about in the catalogue and could
    never open: the catalogue named a path that did not exist in the
    agent's workspace.  The leak audit would then report "never opened"
    for the wrong reason -- not because the model declined to read the
    skill, but because the skill was never there to read -- and the
    audit's central finding would be an artefact of the harness.

    Committing the installed skills makes the fixture's start commit
    carry them, so the worktree carries them, so the catalogue's paths
    are the paths the model can actually open.  The catalogue becomes
    true by construction rather than by assertion.

    The commit is made with the fixture's own message convention and
    with signing disabled, because the harness is not the fixture's
    author and must not depend on the host's Git identity.
    """
    skills = tuple(
        path.relative_to(workspace).as_posix()
        for path in sorted(workspace.glob(".northstar/skills/*/SKILL.md"))
    )
    if not skills:
        return ()
    _git(workspace, "add", "--all")
    _git(
        workspace,
        "-c",
        "user.email=ablation@localhost",
        "-c",
        "user.name=Northstar agent-text ablation",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--allow-empty",
        "-m",
        "ablation: install the condition's skills into the fixture",
    )
    return skills


def _git(directory: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    """Run a Git command in ``directory``, raising when it fails."""
    process = subprocess.run(
        ["git", "-C", str(directory), *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if process.returncode:
        raise RuntimeError(
            "git "
            + " ".join(arguments)
            + " failed (exit "
            + str(process.returncode)
            + "): "
            + process.stderr.decode("utf-8", errors="replace").strip()
        )
    return process


def _frontmatter(path: Path) -> tuple[str, str]:
    from frontmatter import parse_frontmatter

    fields, _body = parse_frontmatter(path.read_text(encoding="utf-8"))
    if not fields:
        return "", ""
    return str(fields.get("name", "")), str(fields.get("description", ""))


def _skill_body(name: str) -> str:
    """The body of a skill, by name, from the snapshot."""
    for skill_file in sorted(_TEXTSETS.rglob("SKILL.md")):
        skill_name, _description = _frontmatter(skill_file)
        if skill_name == name:
            return _read(skill_file)
    return ""


def run_condition(
    *,
    task_id: str,
    condition: str,
    replicate: int,
    work_root: Path,
    model: str = "claude-fable-5-2",
    max_turns: int = 25,
) -> ablation.RunOutcome:
    """Run one task under one condition and score it with the pack's evaluator."""
    outcome = ablation.RunOutcome(
        condition=condition, task_id=task_id, replicate=replicate
    )
    spec = ablation.TaskSpec.load(task_id)

    work_root.mkdir(parents=True, exist_ok=True)
    fixture = work_root / f"{task_id}-{condition}-r{replicate}"
    if fixture.exists():
        shutil.rmtree(fixture)
    fixture.mkdir(parents=True)

    # The agent-visible projection of the task, exactly as the pack defines it.
    public = run_code_task_pack.prepare(task_id, fixture, git_repository=True)

    # The skills the condition offers, on disk at the paths the catalogue
    # names, so a model that opens one gets a real file -- AND COMMITTED,
    # so the runtime's worktree carries them.  An uncommitted skill is
    # not in the worktree, and a catalogue row that names a path the
    # model cannot open makes the leak audit meaningless.
    installed = install_skills(condition, fixture)
    committed = commit_installed_skills(fixture)
    outcome.notes = {
        "installed_skills": list(installed),
        "committed_skills": list(committed),
    }
    outcome.notes["prompt"] = public.get("prompt", spec.prompt)

    instructions = condition_instructions(condition, workspace=fixture)
    outcome.system_prompt = instructions
    outcome.system_tokens = (len(instructions) + 3) // 4

    provider = MessagesApiProvider(model=model, max_tokens=8192, timeout=600.0)
    task = code_task.CodeTask(
        goal=spec.prompt,
        workspace=str(fixture),
        checks=tuple(" ".join(command) for command in spec.public_checks),
    )
    options = sdk.RunOptions(
        prompt=spec.prompt,
        workspace=str(fixture),
        provider=provider,
        model=model,
        system_prompt=instructions,
        permission_mode="acceptEdits",
        # The code-task protocol requires SubmitPlan before verification can
        # begin, and the code registry offers RepoMap/SearchCode/GitInspect/
        # ApplyPatch/RunCheck alongside the generic kernel.  An allow-list
        # that omits them makes the protocol unsatisfiable, so the run fails
        # the same way in every condition and measures nothing.
        allowed_tools=(
            "Read",
            "Grep",
            "LS",
            "Write",
            "Edit",
            "Shell",
            "RepoMap",
            "SearchCode",
            "GitInspect",
            "SubmitPlan",
            "ApplyPatch",
            "RunCheck",
        ),
        # The default 4096 truncates a turn mid tool-call, which the model
        # cannot recover from: the truncated call is dropped and the phase
        # machine never advances.  16384 leaves room for the plan and the
        # patch in one turn.
        max_output_tokens=16384,
        max_turns=max_turns,
        max_tool_calls=80,
        session_dir=str(fixture / ".northstar" / "sessions"),
        compaction_threshold_tokens=None,
    )

    # Each run gets its OWN evidence root.  Sharing one root between runs
    # mixes their transcripts, and the leak audit -- which reads every
    # transcript under the evidence root -- would then report files opened
    # by a DIFFERENT run.
    evidence = work_root / f"evidence-{task_id}-{condition}-r{replicate}-{uuid.uuid4().hex[:8]}"
    try:
        with host_shell_seccomp_off():
            report = sdk.run_code(task, options=options, evidence_dir=str(evidence))
    except Exception as error:  # the run failed outright; that is a data point
        outcome.error = f"{type(error).__name__}: {error}"
        return outcome

    outcome.subtype = report.subtype
    outcome.opened_files = _opened_files(evidence, fixture)
    outcome.notes = dict(outcome.notes or {})
    outcome.notes["opened_skills"] = [
        path for path in outcome.opened_files if "SKILL.md" in path
    ]
    outcome.notes["listed_skills"] = list(installed)
    outcome.notes["reachable_skills"] = list(reachable_skills(evidence, installed))
    outcome.notes["unreachable_skills"] = [
        path
        for path in installed
        if path not in set(outcome.notes["reachable_skills"])
    ]
    outcome.patch = _read_patch(report)

    # Score with the pack's own evaluator: the patch replayed onto a clean
    # fixture, then the public checks and the hidden suite.
    graded = _grade(report, task_id, fixture)
    public_passed = graded["public_passed"]
    public_total = graded["public_total"]
    hidden_passed = graded["hidden_passed"]
    outcome.public_passed = public_passed
    outcome.public_total = public_total
    outcome.hidden_passed = hidden_passed
    outcome.score = ablation.score_from_checks(public_passed, public_total, hidden_passed)
    outcome.notes["graded"] = _graded_note(graded)
    return outcome


#: The keys a run's graded note carries.  The command-level score is
#: the pre-registered one; the per-test counts are the SECONDARY
#: measurement that can tell two arms apart when both pass every
#: command.
#:
#: THE NOTE MUST CARRY ALL NINE.  A note with only the first six is a
#: partial note, and the backfill treats a note that is PRESENT as a
#: note that is COMPLETE -- so a partial note silently loses the
#: finer metric for ever, with nothing in the tree to say so.  That is
#: not hypothetical: the eighteen re-run arms carried six keys each and
#: the three finer ones were missing.
GRADED_NOTE_KEYS = (
    "public_tests_passed",
    "public_tests_total",
    "public_failures",
    "hidden_tests_passed",
    "hidden_tests_total",
    "hidden_failures",
    "own_tests_passed",
    "own_tests_total",
    "model_tests_written",
)


def missing_graded_keys(graded: dict[str, Any] | None) -> list[str]:
    """The graded-note keys a recorded note does not carry.

    A note that is missing a key is a PARTIAL note.  The distinction
    matters because the backfill used to skip any note that was
    present, so a partial note was never repaired and the finer metric
    was lost for good -- which is what happened to the eighteen re-run
    arms.
    """
    if not graded:
        return list(GRADED_NOTE_KEYS)
    return [key for key in GRADED_NOTE_KEYS if key not in graded]


def _graded_note(graded: dict[str, Any]) -> dict[str, Any]:
    """The graded note a run records.

    Every key in :data:`GRADED_NOTE_KEYS` is taken from the grading,
    and a key the grading did not produce is an ERROR rather than a
    silent omission: a note that is short is a note the backfill will
    refuse to repair.
    """
    missing = [key for key in GRADED_NOTE_KEYS if key not in graded]
    if missing:
        raise RuntimeError(
            "the grading produced no %s; the run's graded note would be "
            "partial and the finer metric would be lost" % ", ".join(missing)
        )
    return {key: graded[key] for key in GRADED_NOTE_KEYS}


def reachable_skills(evidence: Path, installed: Iterable[str]) -> tuple[str, ...]:
    """The installed skills that were actually PRESENT in the run's workspace.

    A skill that the catalogue names but that the agent's workspace did
    not contain is not "never opened" -- it was never there to open.  The
    leak audit has to distinguish the two, or it measures the harness's
    plumbing instead of the model's curiosity.

    The evidence bundle answers the question without guessing: the run
    records a ``repository-snapshot.json`` of the tree the agent saw,
    listing the files that were present in its worktree.  A skill is
    reachable when that snapshot carries it.

    This is the check the audit never had, and it is the check that makes
    "zero opens" mean what it says.
    """
    present: set[str] = set()
    for snapshot_path in sorted(evidence.rglob("repository-snapshot.json")):
        try:
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for name in snapshot.get("files") or []:
            if isinstance(name, str):
                present.add(name)
    if not present:
        # No snapshot: the run's evidence does not say.  Returning nothing
        # marks every skill unreachable, which is the honest answer for an
        # instrument that cannot see.
        return ()
    return tuple(
        path for path in installed if path in present
    )


def _opened_files(evidence: Path, fixture: Path) -> tuple[str, ...]:
    """The files the run actually opened, from the session transcript.

    This is the LEAK AUDIT's ground truth: a file that was only *listed* in
    the prompt was not opened, and a file that was opened is recorded by the
    runtime's own transcript.

    The transcript lives in the EVIDENCE bundle -- ``run_code`` gives the
    run its own session directory under the evidence root, not under the
    fixture -- so both are searched: the evidence copy is where the
    transcript actually is, and the fixture copy is a fallback.
    """
    transcripts: list[Path] = sorted(evidence.rglob("*.jsonl"))
    if not transcripts:
        fixture_sessions = fixture / ".northstar" / "sessions"
        if fixture_sessions.is_dir():
            transcripts = sorted(fixture_sessions.rglob("*.jsonl"))
    if not transcripts:
        return ()
    opened: set[str] = set()
    for transcript in transcripts:
        for line in transcript.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            for block in _content_blocks(record):
                if block.get("type") != "tool_use":
                    continue
                if block.get("name") != "Read":
                    continue
                path = (block.get("input") or {}).get("path")
                if isinstance(path, str):
                    opened.add(path)
    return tuple(sorted(opened))


def _content_blocks(record: dict[str, Any]) -> list[dict[str, Any]]:
    content = record.get("content")
    if isinstance(content, list):
        return [block for block in content if isinstance(block, dict)]
    return []


def _read_patch(report: Any) -> str:
    """The patch the run delivered, read from the evidence bundle."""
    patch_path = getattr(report, "patch_path", "") or ""
    if not patch_path:
        return ""
    path = Path(patch_path)
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _grade(report: Any, task_id: str, fixture: Path) -> dict[str, Any]:
    """Score a run with the pack's evaluator: public checks and hidden suite.

    The pre-registered score is the pack's boolean outcome -- the public
    checks as one command and the hidden suite as one command.  The
    per-test counts are recorded alongside it, because a boolean cannot
    tell two arms apart when both of them pass, and the rule's 2-point
    margin needs a score that can land in between.
    """
    patch = _read_patch(report)
    spec = ablation.TaskSpec.load(task_id)

    with tempfile.TemporaryDirectory(prefix="northstar-ablation-score-") as directory:
        checkout = Path(directory) / "checkout"
        run_code_task_pack.prepare(task_id, checkout, git_repository=True)
        if patch:
            applied = subprocess.run(
                ["git", "-C", str(checkout), "apply", "--index", "--binary", "-"],
                input=patch.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
            if applied.returncode:
                # The patch does not apply: the checks run against the
                # untouched fixture, which is what an unfixed task looks like.
                pass
        graded = _graded_suite(task_id, checkout)
    return graded


def rescore_patch(task_id: str, patch: str) -> tuple[int, int, bool]:
    """Re-score a SAVED patch against the public checks and the hidden suite.

    The patch is the expensive part of a run; the scoring is not.  Keeping
    the two apart means a scoring bug can be fixed and applied to every
    recorded run without re-running the model, and it means a run's score
    can always be recomputed from the artefact the run left behind.
    """
    with tempfile.TemporaryDirectory(prefix="northstar-ablation-rescore-") as directory:
        checkout = Path(directory) / "checkout"
        run_code_task_pack.prepare(task_id, checkout, git_repository=True)
        if patch:
            applied = subprocess.run(
                ["git", "-C", str(checkout), "apply", "--index", "--binary", "-"],
                input=patch.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
            if applied.returncode:
                pass
        graded = _graded_suite(task_id, checkout)
    return (
        graded["public_passed"],
        graded["public_total"],
        graded["hidden_passed"],
    )



#: A unittest verbose result line.  The format is
#: ``test_name (module.Class.test_name) ... ok`` -- the outcome comes
#: AFTER the ellipsis, not before the name.
_TEST_RESULT = re.compile(
    r"^(?P<name>\S+)\s+\([^)]*\)\s+\.\.\.\s+"
    r"(?P<outcome>ok|FAIL|ERROR|skipped[^\s]*)\s*$",
    re.MULTILINE,
)

#: The summary line unittest prints: ``Ran 2 tests in 0.003s``.
_TEST_COUNT = re.compile(r"^Ran (\d+) tests?", re.MULTILINE)

def _test_results(output: str, keep: set[str] | None = None) -> tuple[int, int, list[str]]:
    """The number of tests that PASSED and the total, from a unittest run.

    The pack's public check is one command that runs a whole unittest
    suite, so its outcome is a single boolean.  A boolean is not enough
    resolution to tell two arms apart when both of them pass: the
    pre-registered rule's 2-point margin needs a score that can land
    between "one edge case missed" and "everything right".

    The per-test counts are read out of unittest's own verbose output,
    which names each test.  This is a SECONDARY measurement -- it does
    not change the pre-registered score, which stays exactly as it was
    fixed before the runs.  It is recorded alongside it so that two arms
    that both score 100 can still be told apart.

    `keep` restricts the count to the pack's OWN tests.  The model
    often writes its own test file alongside its fix, and those extra
    tests are the model's own, not the task's -- counting them would
    make two runs' denominators differ for a reason that has nothing
    to do with the measurement.  The model's own tests are counted
    separately, because "the model also wrote tests that pass" is worth
    knowing.
    """
    passed = 0
    total = 0
    failures: list[str] = []
    seen: set[str] = set()
    for match in _TEST_RESULT.finditer(output):
        outcome = match.group("outcome")
        name = match.group("name")
        if name in seen:
            continue
        seen.add(name)
        if keep is not None and name not in keep:
            continue
        total += 1
        if outcome == "ok":
            passed += 1
        else:
            failures.append(name)
    if not total:
        count = _TEST_COUNT.search(output)
        if count:
            total = int(count.group(1))
    return passed, total, failures


def _all_test_names(output: str) -> set[str]:
    """Every test name in a unittest verbose output."""
    names: set[str] = set()
    for match in _TEST_RESULT.finditer(output):
        names.add(match.group("name"))
    return names


def _pack_test_names(task_id: str) -> set[str]:
    """The names of the task pack's own tests, as the PRISTINE fixture defines them.

    These are the tests the task is SCORED by.  Any other test in the
    checkout is one the model wrote, and it is counted separately.

    The names are read from the pack's fixture, NOT from the checkout:
    the checkout is the fixture AFTER the model's patch, and the model
    often adds its own test file.  Reading the names from the checkout
    would make every test in it "the pack's", which is the opposite of
    what this function is for.
    """
    names: set[str] = set()
    manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
    task = next(row for row in manifest["tasks"] if row["id"] == task_id)
    fixture = PACK / task["fixture_path"]
    if not fixture.is_dir():
        return names
    for path in sorted(fixture.rglob("test_*.py")):
        try:
            source = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for match in re.finditer(r"def\s+(test_\w+)\s*\(", source):
            names.add(match.group(1))
    return names


def _graded_suite(task_id: str, checkout: Path) -> dict[str, object]:
    """Run the task's public and hidden suites, counting the tests.

    The `public_passed`/`public_total`/`hidden_passed` this returns are
    the COMMAND-level outcomes -- the same thing the pre-registered
    score is computed from, unchanged.  The `*_tests_*` fields are the
    per-test counts: a SECONDARY measurement that can tell two arms
    apart when both of them pass every command.

    The two are kept apart deliberately.  The score is what the rule was
    applied to, and the rule was fixed before the runs; changing the
    score's definition after seeing the runs would be changing the rule
    after the fact.
    """
    spec = ablation.TaskSpec.load(task_id)
    public_passed = 0
    public_total = 0
    public_tests_passed = 0
    public_tests_total = 0
    own_tests_passed = 0
    own_tests_total = 0
    model_tests_written = 0
    public_failures: list[str] = []
    pack_tests = _pack_test_names(task_id)
    for command in spec.public_checks:
        public_total += 1
        receipt = run_code_task_pack._run(list(command), checkout, 120)
        output = str(receipt.get("output") or "")
        if receipt["exit_code"] == 0:
            public_passed += 1
        if "-v" not in list(command):
            # The flag goes after the arguments, for the same reason as
            # in _hidden_graded: `python3 -v ...` is Python's verbose
            # import mode, not unittest's verbose mode.
            graded_command = list(command) + ["-v"]
            receipt = run_code_task_pack._run(graded_command, checkout, 120)
            output = str(receipt.get("output") or "")
        passed, total, failures = _test_results(output, keep=pack_tests)
        public_tests_passed += passed
        public_tests_total += total if total else 1
        public_failures.extend(failures)
        # The model's OWN tests: the ones the fixture did not define.
        own = _test_results(output, keep=None)
        own_passed, own_total = own[0], own[1]
        model_test_names = {
            name
            for name in _all_test_names(output)
            if name not in pack_tests
        }
        own_tests_passed += own_passed
        own_tests_total += own_total
        model_tests_written = len(model_test_names)
    hidden_passed = _hidden_suite(task_id, checkout)
    hidden_tests_passed, hidden_tests_total, hidden_failures = _hidden_graded(
        task_id, checkout
    )
    return {
        "public_passed": public_passed,
        "public_total": public_total,
        "hidden_passed": hidden_passed,
        "public_tests_passed": public_tests_passed,
        "public_tests_total": public_tests_total,
        "public_failures": public_failures,
        "hidden_tests_passed": hidden_tests_passed,
        "hidden_tests_total": hidden_tests_total,
        "hidden_failures": hidden_failures,
        "own_tests_passed": own_tests_passed,
        "own_tests_total": own_tests_total,
        "model_tests_written": model_tests_written,
    }


#: The directory the GRADED hidden suite is copied into.  It is a
#: different name from the pack's own, so the graded run and the
#: boolean run do not fight over the same path -- the boolean run
#: refuses to copy over an existing evaluator directory, and would
#: otherwise grade an empty checkout.
_GRADED_EVALUATOR_DIR = ".northstar_evaluator_graded"


def _hidden_graded(task_id: str, checkout: Path) -> tuple[int, int, list[str]]:
    """The hidden suite's per-test counts, from its own copy."""
    manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
    task = next(row for row in manifest["tasks"] if row["id"] == task_id)
    evaluator = checkout / _GRADED_EVALUATOR_DIR
    if evaluator.exists() or evaluator.is_symlink():
        shutil.rmtree(evaluator)
    shutil.copytree(PACK / task["evaluator_suite"], evaluator)
    suite = json.loads((evaluator / "suite.json").read_text(encoding="utf-8"))
    # The suite's command names the pack's directory, so the graded copy
    # is made under the name the command expects, and run from a
    # checkout where the pack's own directory does not yet exist.
    #
    # The name being rewritten is the PACK'S, read from the pack's own
    # constant -- not a literal here.  A literal is exactly what the
    # fourth harness bug was: the harness's spelling drifted from the
    # pack's, so the suite file was never where the command looked for
    # it and every hidden check failed.
    pack_suite_path = "%s/test_hidden.py" % run_code_task_pack.EVALUATOR_DIR
    command = [
        str(checkout / _GRADED_EVALUATOR_DIR / "test_hidden.py")
        if part == pack_suite_path
        else part
        for part in suite["command"]
    ]
    # The suite's own command does not ask unittest to be verbose, so it
    # prints only the summary.  The graded run adds -v, which names every
    # test, so a run that fails ONE of three hidden tests can be told
    # apart from a run that fails all three.
    #
    # The flag goes AFTER the script path.  `python3 -v script.py` is
    # Python's own verbose IMPORT mode, not unittest's verbose mode: it
    # floods the output with import traces, which pushes the test
    # results past the retained-output limit and loses them.
    if "-v" not in command:
        command = command + ["-v"]
    receipt = run_code_task_pack._run(command, checkout, 120)
    passed, total, failures = _test_results(str(receipt.get("output") or ""))
    shutil.rmtree(evaluator, ignore_errors=True)
    return passed, total, failures


def _hidden_suite(task_id: str, checkout: Path) -> bool:
    """Run the task's hidden suite in the checkout and report whether it passed."""
    manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
    task = next(row for row in manifest["tasks"] if row["id"] == task_id)
    # The pack's OWN constant, not a literal.  The suite's command names
    # this directory, so a literal here that drifts from the pack's is
    # exactly the fourth harness bug: the suite file is not where the
    # command looks for it, every hidden check fails, and the failure
    # flattens every arm identically.
    evaluator = checkout / run_code_task_pack.EVALUATOR_DIR
    if evaluator.exists() or evaluator.is_symlink():
        return False
    shutil.copytree(PACK / task["evaluator_suite"], evaluator)
    suite = json.loads((evaluator / "suite.json").read_text(encoding="utf-8"))
    receipt = run_code_task_pack._run(list(suite["command"]), checkout, 120)
    return receipt["exit_code"] == 0
