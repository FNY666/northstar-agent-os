"""Python API for one governed Northstar run — embed the loop, don't shell out.

This is the programmatic face of the runtime, kept deliberately thin over the
same machinery the CLI drives: build the registry, apply the permission
settings, run the loop, and hand back plain dicts.

Minimal usage (offline, deterministic — no API key):

.. code-block:: python

    import sdk

    report = sdk.run(prompt="Summarise notes.txt", workspace="examples/demo/workspace")
    print(report.subtype, report.exit_code, report.session_id)

Everything the CLI governs is available here: permission modes, allow/deny
lists, read-only, turn/tool/budget ceilings, halt-on-denial, a session
directory for the append-only transcript, subagent depth and workspace agent
files. Two entry points share one configuration:

* :func:`run` — run to completion, return a :class:`RunReport` with the full
  event list (``report.events`` are the same dicts ``--json`` emits);
* :func:`stream_run` — yield those dicts as they happen; the final dict is the
  ``result`` event (see :mod:`events` for the shape and ``EXIT_CODES``).

Deep configuration (AGENTS.md/context files, skills, MCP servers,
agent-definition runs) is intentionally left to the CLI: those
features are repository-level opinions, while this API is the stable
embedding contract.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator, Sequence

from events import EXIT_CODES, event_to_dict
from code_task import CodeRunReport, CodeTask, IsolatedCodeWorkspace, reconcile_code_evidence

DEFAULT_MODEL = "claude-sonnet-4-5"
_READ_ONLY_KINDS = ("edit", "write")


@dataclass
class RunOptions:
    """Everything :func:`run` / :func:`stream_run` need to start one run.

    Defaults mirror the CLI: ``scripted`` provider (offline, deterministic),
    ``default`` permission mode (mutating tools denied until allowed), no
    session directory (transcript not persisted).
    """

    prompt: str = ""
    workspace: str = "."
    provider: str | Any = "scripted"  # "scripted" | "anthropic" | a providers.base.Provider
    model: str = DEFAULT_MODEL
    system_prompt: str | None = None
    scripted_turns: Sequence[Any] | None = None  # scripted provider turns; None -> one text reply
    permission_mode: str = "default"
    dataflow_policy: Any = None  # a validated dataflow_policy.DataflowPolicy; opt-in
    can_use_tool: Any = None  # optional host approval callback (tool_name, tool_input, PermissionRequestContext) -> verdict
    allowed_tools: Sequence[str] = ()
    disallowed_tools: Sequence[str] = ()
    read_only: bool = False
    max_turns: int = 25
    max_tool_calls: int | None = 50
    max_budget_usd: float | None = None
    halt_on_denial: bool = False
    session_dir: str | None = None  # persist the append-only JSONL transcript here
    max_subagent_depth: int = 1
    allow_nested_delegation: bool = False
    compaction_threshold_tokens: int | None = 60_000  # None disables compaction
    max_output_tokens: int = 4096
    temperature: float | None = None  # sent to the provider when set; None leaves the endpoint default alone
    redact_tool_output: bool = False  # omit tool output bodies from the transcript
    redact_session_content: bool = False  # omit conversation bodies; disables transcript resume
    stream: bool = False  # yield stream_delta events while assistant text is produced (transcript unchanged)
    lock_session: bool = True  # claim the session transcript before appending to it; contention ends the run as error_session_busy (exit 7), writing nothing
    retry: Any = None  # a provider_retry.RetryPolicy for the transport; None means one request per turn (no waiting, no re-issues)
    session_lease_seconds: int = 900  # how long the claim promises liveness, renewed while the run lives; a live holder is never displaced
    workspace_agents: bool = True  # register .northstar/agents/*.md definitions
    checkpoint_turns: int = 0  # append a resumable boundary record every N turns (0 = off)
    resume_from: str | None = None  # session id to fork from its latest checkpoint; the parent file is never written
    allow_checkpoint_tool_replay: bool = False  # acknowledge possible replay of tools after the selected checkpoint
    verification_commands: Sequence[str] = ()  # host-owned checks run after the model stops
    require_verification: bool = False  # report success_unverified when no host-owned check exists
    code_tools: bool = False  # add the structured repository tool profile
    code_phase_machine: Any = None  # internal host-owned phase gate for run_code
    postconditions: Sequence[Any] = ()  # validated host-owned workspace checks evaluated after the run
    evidence_dir: str | None = None  # write a digest-first evidence bundle for this run
    evidence_required: bool = False  # evidence capture failure changes the terminal subtype
    shell_backend: str = "auto"  # auto (host-chosen) | process | bwrap; the sandbox backend the Shell tool uses
    shell_seccomp: str = "auto"  # auto (apply when supported) | on (require) | off
    shell_capdrop: str = "on"  # on (deny-all) | off; the capability-drop launcher the Shell tool uses


@dataclass
class RunReport:
    """Outcome of one completed run: structured summary + full event list."""

    subtype: str
    session_id: str
    num_turns: int
    duration_ms: int
    total_cost_usd: float
    total_usage: dict[str, Any]
    pricing_estimated: bool
    tool_calls: int
    errors: list[str]
    permission_denials: list[dict[str, Any]]
    events: list[dict[str, Any]] = field(default_factory=list)
    evidence: dict[str, Any] | None = None

    @property
    def is_error(self) -> bool:
        return self.subtype not in {"success", "success_unverified"}

    @property
    def exit_code(self) -> int:
        """Terminal exit code a wrapper should use (``events.EXIT_CODES``)."""
        return EXIT_CODES.get(self.subtype, 1)

    @property
    def result_event(self) -> dict[str, Any]:
        """The trailing ``result`` dict of :attr:`events`."""
        return self.events[-1] if self.events else {}


# -- construction -----------------------------------------------------------


def _build_provider(options: RunOptions) -> Any:
    if isinstance(options.provider, str):
        if options.provider == "scripted":
            from providers.scripted import ScriptedProvider

            turns = options.scripted_turns
            if turns is None:
                turns = [{"text": "(scripted reply: no turns configured; pass scripted_turns)"}]
            return ScriptedProvider(list(turns), model=options.model)
        if options.provider == "anthropic":
            try:
                from providers.anthropic import AnthropicProvider
            except ImportError as error:  # pragma: no cover - depends on extras
                raise ValueError(
                    "the 'anthropic' provider needs the optional dependency; "
                    "pip install northstar-agent-runtime[anthropic]"
                ) from error
            return AnthropicProvider(
                model=options.model,
                max_tokens=options.max_output_tokens,
                temperature=options.temperature,
            )
        raise ValueError(f"unknown provider {options.provider!r} (use 'scripted', 'anthropic' or a Provider instance)")
    return options.provider


def _apply_read_only(registry: Any, disallowed: list[str]) -> list[str]:
    """read_only refuses every default-registry tool whose kind is edit/write."""
    names = [spec.name for spec in registry.specs() if spec.kind in _READ_ONLY_KINDS]
    return list(dict.fromkeys([*disallowed, *names]))


def _build(options: RunOptions, resume: str | None = None) -> tuple[Any, Any, list[Any]]:
    """Assemble (runtime, session store) from options; raises ValueError on bad input.

    ``resume`` reopens the persisted session under its own id (the transcript is
    appended to the same file), matching the CLI's ``--resume`` semantics.
    """
    from agent_files import register_workspace_agents
    from agents import builtin_registry
    from loop import AgentRuntime, RuntimeConfig
    from permissions import subtract
    from sessions import SessionStore
    from tools import ToolLimits, build_code_registry, build_default_registry

    if not options.prompt.strip():
        raise ValueError("prompt must be non-empty text")

    registry = build_code_registry() if options.code_tools else build_default_registry()
    denied = _apply_read_only(registry, list(options.disallowed_tools)) if options.read_only else list(options.disallowed_tools)
    allowed = subtract(list(options.allowed_tools), denied)
    denied = tuple(dict.fromkeys(denied))

    agents = builtin_registry()
    if options.workspace_agents and options.workspace:
        register_workspace_agents(agents, options.workspace, known_tools=registry.names())

    config_kwargs: dict[str, Any] = {
        "model": options.model,
        "max_turns": options.max_turns,
        "max_tool_calls": options.max_tool_calls,
        "max_budget_usd": options.max_budget_usd,
        "permission_mode": options.permission_mode,
        "dataflow_policy": options.dataflow_policy,
        "allowed_tools": allowed,
        "disallowed_tools": denied,
        "workspace": options.workspace,
        "max_output_tokens": options.max_output_tokens,
        "compaction_threshold_tokens": options.compaction_threshold_tokens,
        "max_subagent_depth": options.max_subagent_depth,
        "allow_nested_delegation": options.allow_nested_delegation,
        "halt_on_denial": options.halt_on_denial,
        "tool_limits": ToolLimits(),
        "record_tool_output_in_session": not options.redact_tool_output,
        "redact_session_content": options.redact_session_content,
        "stream": options.stream,
        "verification_commands": tuple(options.verification_commands),
        "require_verification": options.require_verification,
        "postconditions": tuple(options.postconditions),
        "code_phase_machine": options.code_phase_machine,
        "evidence_dir": options.evidence_dir,
        "evidence_required": options.evidence_required,
        "shell_backend": options.shell_backend,
        "shell_seccomp": options.shell_seccomp,
        "shell_capdrop": options.shell_capdrop,
    }
    if options.system_prompt is not None:
        config_kwargs["system_prompt"] = options.system_prompt
    if options.code_tools:
        from code_task import append_code_protocol
        from loop import DEFAULT_SYSTEM_PROMPT

        config_kwargs["system_prompt"] = append_code_protocol(
            str(config_kwargs.get("system_prompt", DEFAULT_SYSTEM_PROMPT)),
            checks=tuple(options.verification_commands),
            plan_only=options.permission_mode == "plan" or options.read_only,
        )
    provider = _build_provider(options)

    if options.allow_checkpoint_tool_replay and not options.resume_from:
        raise ValueError("allow_checkpoint_tool_replay requires resume_from")

    # A checkpoint resume forks: new session id, new file, counters and cost carried
    # over from the parent, and the parent transcript never opened for writing.
    resume_transcript: list[Any] = []
    budget: Any = None
    if options.resume_from:
        from budget import Budget
        from checkpoints import CheckpointError, select as select_checkpoint
        from run_setup import checkpoint_usage

        if not options.session_dir:
            raise ValueError("resume_from needs session_dir to read the parent transcript from")
        try:
            from loop import AgentRuntime as _AR, RuntimeConfigurationError as _RCE  # noqa: F401 - parity of the raised type

            parent_store = SessionStore(options.session_dir, session_id=options.resume_from)
            records, _dropped = parent_store.read(options.resume_from)
            checkpoint = select_checkpoint(records)
        except (CheckpointError, OSError, ValueError) as error:
            # A store that refuses the parent history keeps its own name: the
            # caller must be able to tell "the store would not resume this"
            # from "the checkpoint was missing".
            from sessions import ResumeRefusedError

            if isinstance(error, ResumeRefusedError):
                raise
            raise ValueError(f"cannot resume from {options.resume_from!r}: {error}") from error
        if checkpoint is None:
            raise ValueError(
                f"session {options.resume_from!r} has no checkpoints: run it with checkpoint_turns=N first"
            )
        config_kwargs["resume_from"] = checkpoint
        config_kwargs["allow_checkpoint_tool_replay"] = options.allow_checkpoint_tool_replay
        config_kwargs["parent_session"] = options.resume_from
        config_kwargs["max_turns"] = max(int(options.max_turns), checkpoint.turns)
        budget = Budget(
            max_budget_usd=options.max_budget_usd,
            total_cost_usd=checkpoint.cost_usd,
            # One conversion from a checkpoint's recorded usage, shared with the CLI.
            total_usage=checkpoint_usage(checkpoint),
        )
        store = SessionStore(options.session_dir or None, session_id=None)
        resume_transcript = store.transcript(options.resume_from, require_integrity=True)
    else:
        store = SessionStore(options.session_dir or None, session_id=resume or None)
        if resume:
            from budget import Budget
            from sessions import session_spend
            records, _dropped = store.read(resume)
            spent, usage = session_spend(records)
            budget = Budget(
                max_budget_usd=options.max_budget_usd,
                total_cost_usd=spent,
                total_usage=usage,
            )
            resume_transcript = store.transcript(resume, require_integrity=True)
    if options.checkpoint_turns:
        config_kwargs["checkpoint_turns"] = options.checkpoint_turns
    if getattr(options, "retry", None) is not None:
        # Shallow on purpose: the SDK takes a policy object rather than a pile of transport
        # knobs, so the vocabulary of "what is retryable" lives in exactly one place.
        config_kwargs["retry"] = options.retry
    config_kwargs["lock_session"] = options.lock_session
    config_kwargs["session_lease_seconds"] = options.session_lease_seconds
    config_kwargs["session_id"] = store.session_id
    runtime = AgentRuntime(
        provider=provider,
        config=RuntimeConfig(**config_kwargs),
        tools=registry,
        can_use_tool=options.can_use_tool,
        sessions=store,
        agents=agents,
        budget=budget,
    )
    return runtime, store, resume_transcript


def _events(runtime: Any, prompt: str, resume: Sequence[Any] | None = None) -> Iterator[dict[str, Any]]:
    for event in runtime.run(prompt, resume=resume):
        yield event_to_dict(event)


def stream_run(options: RunOptions, resume: str | None = None) -> Iterator[dict[str, Any]]:
    """Run one governed loop, yielding each event as a plain dict.

    The final dict is the ``result`` event (``subtype``/``errors``/
    ``permission_denials``/``session_id`` ...). Pass ``resume`` with the id of
    a persisted session (``options.session_dir`` must be set) to continue from
    its transcript.

    With ``options.stream`` the assistant text also arrives as ``stream_delta`` dicts
    before the matching ``assistant`` event, and ``"".join(delta)`` equals that event's
    text (or is a prefix of it, once the runtime's per-turn cap has been reached). The
    loop still ends at exactly one ``result``, and ``run()`` reports the same numbers
    whether or not anything was streamed.
    """
    runtime, _store, resume_transcript = _build(options, resume=resume)
    yield from _events(runtime, options.prompt, resume_transcript)


def run(options: RunOptions, resume: str | None = None) -> RunReport:
    """Run one governed loop to completion and return its :class:`RunReport`.

    ``resume`` continues a persisted session (see :func:`stream_run`).
    """
    runtime, store, resume_transcript = _build(options, resume=resume)
    events: list[dict[str, Any]] = []
    result: dict[str, Any] | None = None
    for event_dict in _events(runtime, options.prompt, resume_transcript):
        events.append(event_dict)
        if event_dict.get("type") == "result":
            result = event_dict
    report = runtime.last_report
    if report is not None and report.result is not None and isinstance(result, dict):
        result = {
            **result,
            "subtype": report.result.subtype,
            "is_error": report.result.is_error,
            "errors": list(report.result.errors),
            "evidence": (
                report.evidence.as_dict()
                if report.evidence is not None
                else None
            ),
        }
        if events:
            final_event = event_to_dict(report.result)
            final_event["evidence"] = result["evidence"]
            events[-1] = final_event
    return RunReport(
        subtype=str(result.get("subtype", "")) if result else "",
        session_id=str(result.get("session_id", "")) if result else "",
        num_turns=int(result.get("num_turns", 0)) if result else 0,
        duration_ms=int(result.get("duration_ms", 0)) if result else 0,
        total_cost_usd=float(result.get("total_cost_usd", 0.0)) if result else 0.0,
        total_usage=dict(result.get("total_usage", {})) if result else {},
        pricing_estimated=bool(result.get("pricing_estimated", False)) if result else False,
        tool_calls=len(report.tool_calls) if report is not None else 0,
        errors=list(result.get("errors", [])) if result else [],
        permission_denials=list(result.get("permission_denials", [])) if result else [],
        events=events,
        evidence=(
            report.evidence.as_dict()
            if report is not None and report.evidence is not None
            else None
        ),
    )


def run_code(
    task: CodeTask,
    *,
    options: RunOptions | None = None,
    evidence_dir: str | None = None,
    keep_worktree: bool = False,
) -> CodeRunReport:
    """Run one programming task in an isolated Git worktree.

    ``options`` selects the provider and ceilings. The task owns the goal,
    source workspace and host-declared checks. Successful runs capture a patch
    and remove the disposable worktree unless ``keep_worktree`` is true; failed
    runs preserve it for reconciliation.
    """
    if not isinstance(task, CodeTask):
        raise TypeError("task must be a code_task.CodeTask")
    base = options or RunOptions()
    if base.prompt.strip() and base.prompt.strip() != task.goal:
        raise ValueError("RunOptions.prompt conflicts with CodeTask.goal")
    isolated = IsolatedCodeWorkspace(
        task.workspace,
        evidence_root=evidence_dir,
    ).prepare()
    assert isolated.worktree is not None
    assert isolated.evidence_dir is not None
    isolated.record_task(task)
    from code_task import CodePhaseMachine

    phases = CodePhaseMachine(
        run_id=isolated.run_id,
        evidence_dir=isolated.evidence_dir,
        plan_only=task.plan_only,
        worktree=isolated.worktree,
        start_commit=isolated.start_commit,
        check_inputs=task.check_inputs,
    )
    phases.start()

    allowed = tuple(base.allowed_tools)
    permission_mode = base.permission_mode
    read_only = base.read_only
    checks: Sequence[str] = task.checks
    require_verification = not task.plan_only
    if task.plan_only:
        permission_mode = "plan"
        read_only = True
        checks = ()
        require_verification = False
    else:
        if permission_mode == "default":
            permission_mode = "acceptEdits"
        for tool_name in ("Shell", "RunCheck"):
            if tool_name not in allowed and tool_name not in base.disallowed_tools:
                allowed = (*allowed, tool_name)

    configured = replace(
        base,
        prompt=task.goal,
        workspace=str(isolated.execution_root),
        permission_mode=permission_mode,
        allowed_tools=allowed,
        read_only=read_only,
        session_dir=str(isolated.session_dir),
        checkpoint_turns=base.checkpoint_turns or 1,
        verification_commands=tuple(checks),
        require_verification=require_verification,
        code_tools=True,
        code_phase_machine=phases,
    )
    report: RunReport | None = None
    patch_path = None
    verification_path = None
    phase_path = None
    verification_events: tuple[dict[str, Any], ...] = ()
    try:
        report = run(configured)
        verification_events = tuple(
            dict(event.get("data") or {})
            for event in report.events
            if event.get("type") == "system" and event.get("subtype") == "verification"
        )
        verification_path = isolated.record_verification(verification_events)
        phases.finish(report.subtype)
        phase_path = isolated.record_phases(phases)
        patch_path = isolated.capture(exit_code=report.exit_code, terminal=report.subtype)
        if report.exit_code == 0 and not keep_worktree:
            isolated.cleanup()
        else:
            isolated.preserve(
                reason=("operator requested keep_worktree" if report.exit_code == 0 else report.subtype)
            )
    except Exception:
        if phases.outcome is None:
            phases.finish("error_during_execution", reason="SDK orchestration raised")
        isolated.record_phases(phases)
        isolated.preserve(reason="SDK orchestration or evidence capture failed")
        raise

    return CodeRunReport(
        run_id=isolated.run_id,
        subtype=report.subtype,
        start_commit=isolated.start_commit,
        evidence_dir=str(isolated.evidence_dir),
        patch_path=str(patch_path),
        worktree=(
            None
            if report.exit_code == 0 and not keep_worktree
            else str(isolated.worktree)
        ),
        exit_code=report.exit_code,
        checks=verification_events,
        verification_path=str(verification_path),
        phase_path=str(phase_path),
        patch_replay_path=str(isolated.evidence_dir / "patch-replay.json") if (isolated.evidence_dir / "patch-replay.json").is_file() else "",
        patch_audit_path=str(isolated.evidence_dir / "patch-audit.json") if (isolated.evidence_dir / "patch-audit.json").is_file() else "",
        delivery_seal_path=str(isolated.evidence_dir / "delivery-seal.json") if (isolated.evidence_dir / "delivery-seal.json").is_file() else "",
        admission_path=str(isolated.evidence_dir / "admission.json") if (isolated.evidence_dir / "admission.json").is_file() else "",
    )


def reconcile_code_run(evidence_dir: str | Path) -> dict[str, Any]:
    """Classify an interrupted code run; never replay an unreceipted effect."""
    return reconcile_code_evidence(evidence_dir)
