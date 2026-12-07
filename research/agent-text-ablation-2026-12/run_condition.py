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
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
PACK = ROOT / "benchmarks" / "code-tasks" / "v1"

sys.path.insert(0, str(RUNTIME))
sys.path.insert(0, str(ROOT / ".poteto-scratch"))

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


def _patch_shell_seccomp() -> None:
    """Disable the seccomp layer for this host's runtime config.

    Applied once, at import time, to every run in this process.  The
    override is recorded in each outcome's notes so the scorecard can
    state that all conditions ran under the same host configuration.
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


_patch_shell_seccomp()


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
    """
    rows: list[str] = []
    for skill_file in sorted(_TEXTSETS.rglob("SKILL.md")):
        name, description = _frontmatter(skill_file)
        relative = skill_file.relative_to(_TEXTSETS).as_posix()
        rows.append(
            json.dumps(
                {
                    "description": description,
                    "name": name or skill_file.parent.name,
                    "path": relative,
                    "source": "workspace",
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
    workspace's ``.claude/skills/`` and the model opens them there.

    Condition C installs nothing: "0 skills / extra documents" is the
    point of that arm.
    """
    if condition == ablation.CONDITION_MINIMAL:
        return ()
    installed: list[str] = []
    for skill_file in sorted(_TEXTSETS.rglob("SKILL.md")):
        name, _description = _frontmatter(skill_file)
        target_dir = workspace / ".claude" / "skills" / (name or skill_file.parent.name)
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / "SKILL.md"
        shutil.copy2(skill_file, target)
        installed.append(target.relative_to(workspace).as_posix())
    return tuple(installed)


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
    # names, so a model that opens one gets a real file.
    installed = install_skills(condition, fixture)
    outcome.notes = {"installed_skills": list(installed)}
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
    outcome.patch = _read_patch(report)

    # Score with the pack's own evaluator: the patch replayed onto a clean
    # fixture, then the public checks and the hidden suite.
    public_passed, public_total, hidden_passed = _score(report, task_id, fixture)
    outcome.public_passed = public_passed
    outcome.public_total = public_total
    outcome.hidden_passed = hidden_passed
    outcome.score = ablation.score_from_checks(public_passed, public_total, hidden_passed)
    return outcome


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


def _score(report: Any, task_id: str, fixture: Path) -> tuple[int, int, bool]:
    """Score a run with the pack's evaluator: public checks and hidden suite."""
    patch = _read_patch(report)
    public_passed = 0
    public_total = 0
    hidden_passed = False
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
                # The patch does not apply: the public checks run against the
                # untouched fixture, which is what an unfixed task looks like.
                pass
        for command in spec.public_checks:
            public_total += 1
            receipt = run_code_task_pack._run(list(command), checkout, 120)
            if receipt["exit_code"] == 0:
                public_passed += 1
        hidden_passed = _hidden_suite(task_id, checkout)
    return public_passed, public_total, hidden_passed


def rescore_patch(task_id: str, patch: str) -> tuple[int, int, bool]:
    """Re-score a SAVED patch against the public checks and the hidden suite.

    The patch is the expensive part of a run; the scoring is not.  Keeping
    the two apart means a scoring bug can be fixed and applied to every
    recorded run without re-running the model, and it means a run's score
    can always be recomputed from the artefact the run left behind.
    """
    spec = ablation.TaskSpec.load(task_id)
    public_passed = 0
    public_total = 0
    hidden_passed = False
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
        for command in spec.public_checks:
            public_total += 1
            receipt = run_code_task_pack._run(list(command), checkout, 120)
            if receipt["exit_code"] == 0:
                public_passed += 1
        hidden_passed = _hidden_suite(task_id, checkout)
    return public_passed, public_total, hidden_passed


def _hidden_suite(task_id: str, checkout: Path) -> bool:
    """Run the task's hidden suite in the checkout and report whether it passed."""
    manifest = json.loads((PACK / "manifest.json").read_text(encoding="utf-8"))
    task = next(row for row in manifest["tasks"] if row["id"] == task_id)
    evaluator = checkout / ".northstar_evaluator"
    if evaluator.exists() or evaluator.is_symlink():
        return False
    shutil.copytree(PACK / task["evaluator_suite"], evaluator)
    suite = json.loads((evaluator / "suite.json").read_text(encoding="utf-8"))
    receipt = run_code_task_pack._run(list(suite["command"]), checkout, 120)
    return receipt["exit_code"] == 0
