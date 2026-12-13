"""Command-line entry point for the Northstar Agent OS.

Two surfaces share one gate:

* **Product path** (``agent``, ``resume``) — the next-gen Agent OS entry. Session
  transcripts and per-turn checkpoints are on by default so a task is auditable
  and resumable without rediscovering flags. See :mod:`product_path`.
* **Kernel path** (``run`` and the rest) — flag-explicit, embedding- and CI-safe.
  Nothing is implied; every ceiling and allow-list is named on the command line.

Both surfaces build a :class:`~loop.RuntimeConfig`, wire the provider, and stream
the same event sequence. Every interesting failure - an exhausted script, a
denied tool, a budget stop - still arrives as a ``ResultMessage`` and becomes an
exit code, so the shell can tell the outcomes apart:

=====  ==============================================
0      success
1      error_during_execution
2      error_max_turns
3      error_max_tool_calls
4      error_max_budget_usd
5      error_permission_denied
6      error_postconditions_failed (a --verify / [[verify]] check did not hold)
7      error_session_busy (another live run holds the session transcript)
8      error_evidence_incomplete (required evidence could not be captured)
9      error_cancelled (the host requested cancellation and the run stopped)
10     error_resume_conflict (durable journal/transcript reconciliation refused)
11     error_durable_unavailable (reserved for journal I/O failures)
64     usage or configuration error (nothing was run)
=====  ==============================================

Product path (what docs and ``make demo`` teach):

    northstar agent --workspace . --prompt "summarise README" --provider scripted --scripted-text "ok"
    northstar resume ns-... --workspace . --prompt "continue" --scripted-text "ok"

Kernel path (offline tests and embedding):

    python3 -m cli run --provider scripted --script demo.json --prompt "hi" \\
        --workspace /tmp/ws --deny-tool Write

``--deny-tool`` subtracts from the computed allow list instead of leaving a name
in both lists, because a name in both lists is an operator mistake the engine
would otherwise report as a policy conflict rather than doing what was asked.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from _version import __version__
from events import EXIT_CODES, event_to_dict
from doctor import add_arguments as add_doctor_arguments
from doctor import run_doctor
from providers.base import ResultMessage
from session_view import add_arguments as add_session_arguments
from audit_cli import add_audit_arguments
from plugin_load import add_plugin_arguments
from mcp_config import add_mcp_arguments, redact_http_url
from mcp_admission import add_admission_arguments
from skill_check import add_skills_arguments
from run_setup import (  # noqa: F401 - MUTATING_TOOLS and checkpoint_usage stay importable from cli
    MUTATING_TOOLS,
    HookSetup,
    PromptSetup,
    RunConfigurationError,
    checkpoint_usage,
    compose_system_prompt,
    load_hooks,
    load_plugins,
    load_policy,
    load_postconditions,
    load_workspace_agents,
    resolve_agent,
    resolve_ceilings,
    resolve_egress_target_scope,
    resolve_permission_mode,
    resolve_session,
    resolve_tool_access,
    validate_session_flags,
)
from run_setup import tool_lists as _tool_lists  # re-exported: tests import it from here

USAGE_ERROR = 64
#: Durable recovery outcomes use stable codes outside the legacy 0-9 range.
RESUME_CONFLICT = 10
DURABLE_UNAVAILABLE = 11


#: Product-facing program name. The legacy console script
#: ``northstar-agent-runtime`` still points here; argv[0] may be either.
PROG_NAME = "northstar"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG_NAME,
        description=(
            "Northstar Agent OS — governed AI coworker runtime. "
            "Prefer `agent` for day-to-day work; `run` is the explicit kernel path."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  northstar code --workspace . 'fix the failing parser test' --check 'pytest -q'\n"
            "  northstar code-reconcile ~/.local/state/northstar/code-runs/code-...\n"
            "  northstar agent --workspace . --prompt 'summarise README' --provider scripted --scripted-text ok\n"
            "  northstar resume latest --workspace . --prompt 'continue' --scripted-text ok\n"
            "  northstar resume ns-20260909T000000Z-abcd1234 --workspace . --prompt 'continue' --scripted-text ok\n"
            "  northstar run --provider scripted --script plan.json --prompt 'summarise README'\n"
            "  northstar run --workspace . --read-only --sidecar-socket /var/run/northstar-codex/sidecar.sock\n"
            "  northstar tools\n"
            "  northstar doctor --workspace .\n"
            "  northstar sessions list --workspace .\n"
            "  northstar bench\n"
            "  northstar security assess --text 'review this input'\n"
            "  northstar security exposure --findings findings.json\n"
            "  northstar security egress-watch --observations obs.json\n"
            "  northstar security redteam --range vulnerable --json\n"
            "  northstar agent --workspace . 'summarise README' --provider scripted --scripted-text ok\n"
            "  northstar new my-project\n"
            "  northstar plugin install ./my-bundle --workspace . && northstar plugin verify --workspace .\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROG_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command")

    # Product path: same flags as run, plus product-only opt-outs. Defaults are
    # applied in main() via product_path so argparse stays a pure flag surface.
    agent = sub.add_parser(
        "agent",
        help="product path: one governed coworker turn (session + checkpoints on by default)",
        description=(
            "Next-gen Agent OS entry. Identical governance to `run`, but session "
            "transcripts land under <workspace>/.northstar/sessions and a checkpoint "
            "is written every turn unless you opt out. Does not loosen permissions, "
            "enable hooks, or grant tools. A bare task string is accepted as a "
            "positional argument (equivalent to --prompt)."
        ),
    )
    agent.add_argument(
        "task",
        nargs="?",
        default="",
        help="optional task text (shorthand for --prompt; use --prompt-file - to read stdin)",
    )
    _add_run_arguments(agent)
    agent.add_argument(
        "--no-session",
        action="store_true",
        help="product opt-out: do not write a session transcript (kernel `run` default)",
    )
    agent.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="product opt-out: do not write per-turn checkpoints (kernel `run` default)",
    )

    code = sub.add_parser(
        "code",
        help="programming path: solve a repository task in an isolated Git worktree",
        description=(
            "Create a detached worktree from the exact current HEAD, run the governed "
            "agent there, execute host-declared checks inside the Shell sandbox, and "
            "deliver a patch plus evidence. The caller's checkout is never edited and "
            "no commit or push is created."
        ),
    )
    code.add_argument(
        "task",
        nargs="?",
        default="",
        help="software-engineering task (shorthand for --prompt)",
    )
    _add_run_arguments(code)
    code_group = code.add_argument_group("code task")
    code_group.add_argument(
        "--check",
        dest="checks",
        action="append",
        default=[],
        metavar="COMMAND",
        help=(
            "host-declared test/build/lint command; repeatable. Runs after the model "
            "stops, with network denied, and a failure demotes the run"
        ),
    )
    code_group.add_argument(
        "--check-input",
        dest="check_inputs",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "repository-relative file a host-declared check reads (check script, "
            "helper, fixture); repeatable. Each input is content-addressed at the "
            "starting commit and sealed; a delivery patch touching a pinned input "
            "fails verification"
        ),
    )
    code_group.add_argument(
        "--plan-only",
        action="store_true",
        help="understand and plan without allowing file edits or Shell execution",
    )
    code_group.add_argument(
        "--evidence-dir",
        default="",
        metavar="PATH",
        help="base directory for patches, sessions and manifests (default: XDG state directory)",
    )
    code_group.add_argument(
        "--keep-worktree",
        action="store_true",
        help="keep the isolated worktree after a successful run (failed runs are always kept)",
    )

    code_reconcile = sub.add_parser(
        "code-reconcile",
        help="classify an interrupted code run without replaying tool effects",
        description=(
            "Inspect manifest.json and phases.json in a code evidence directory. "
            "An effect with a start record but no completion record is reported "
            "for manual review and is never executed again by this command."
        ),
    )
    code_reconcile.add_argument("evidence_dir", help="one northstar code run evidence directory")

    acp = sub.add_parser(
        "acp",
        help="serve Northstar as a governed Agent Client Protocol (ACP v1) stdio agent",
        description=(
            "Expose Northstar over JSON-RPC 2.0 NDJSON stdin/stdout following ACP v1 "
            "(for Zed, JetBrains IDEs, and other ACP hosts) while strictly enforcing "
            "Northstar's host permission ceiling, tool budgets, workspace confinement, "
            "and fail-closed rejection of client-supplied MCP servers."
        ),
    )
    acp.add_argument(
        "--workspace",
        default="",
        help="pin an outer workspace root; every ACP session cwd must stay inside this directory",
    )
    acp.add_argument("--provider", choices=("scripted", "anthropic", "openai"), default="scripted")
    acp.add_argument("--model", default="", help="model name; empty selects the provider default")
    acp.add_argument("--base-url", default="", help="custom OpenAI-compatible base URL (openai provider)")
    acp.add_argument("--temperature", type=float, default=None, help="sampling temperature")
    acp.add_argument("--script", default="", help="JSON file of scripted turns (scripted provider only)")
    acp.add_argument("--scripted-text", default="", help="single scripted reply (scripted provider only)")
    acp.add_argument(
        "--permission-mode",
        choices=("plan", "default", "acceptEdits"),
        default="default",
        help="operator permission ceiling exposed over ACP (policy may only tighten; bypassPermissions is never exposed)",
    )
    acp.add_argument(
        "--interactive-permissions",
        action="store_true",
        help=(
            "opt-in: route per-call host approvals (mutating tools in default mode and dataflow "
            "escalations) to ACP session/request_permission instead of denying immediately; "
            "hard denials (plan/--read-only/--deny-tool/path bounds) still never ask"
        ),
    )
    acp.add_argument(
        "--permission-timeout-seconds",
        type=float,
        default=60.0,
        help="seconds to wait for a client response to session/request_permission before failing closed",
    )
    acp.add_argument(
        "--dataflow-policy",
        default="",
        metavar="PRESET_OR_PATH",
        help="enable deterministic dataflow / CaMeL taint policy: default, camel, camel-strict, or a TOML path",
    )
    acp.add_argument("--read-only", action="store_true", help="lock ACP sessions to plan (read-only) mode")
    acp.add_argument("--allow-tool", dest="allowed_tools", action="append", default=[], metavar="SPEC")
    acp.add_argument("--deny-tool", dest="disallowed_tools", action="append", default=[], metavar="SPEC")
    acp.add_argument("--max-turns", type=int, default=25, help="turn ceiling per session/prompt")
    acp.add_argument("--max-tool-calls", type=int, default=50, help="tool call ceiling per session/prompt (0 disables)")
    acp.add_argument("--max-budget-usd", type=float, default=None, help="USD ceiling per session/prompt")
    acp.add_argument("--max-output-tokens", type=int, default=4096)
    acp.add_argument("--sandbox", choices=("auto", "bwrap", "process"), default="auto")
    acp.add_argument("--seccomp", choices=("auto", "on", "off"), default="auto")
    acp.add_argument("--capdrop", default="on")
    acp.add_argument("--session-dir", default="", help="override transcript directory (default: <cwd>/.northstar/sessions)")
    acp.add_argument("--no-session", action="store_true", help="do not persist ACP session transcripts")
    acp.add_argument(
        "--run-evidence-dir",
        default="",
        metavar="PATH",
        help="write a sealed digest-first evidence bundle per ACP turn under <PATH>/<sessionId>/turn-NNNN",
    )
    acp.add_argument(
        "--evidence-required",
        action="store_true",
        help="fail a turn if evidence bundle capture fails (requires --run-evidence-dir)",
    )
    acp.add_argument(
        "--code-worktree",
        action="store_true",
        help=(
            "isolate each ACP session inside a detached Git worktree with an admission.json "
            "preflight receipt and per-turn delivery patch audit (leaves main checkout clean)"
        ),
    )
    acp.add_argument(
        "--keep-worktree",
        action="store_true",
        help="preserve isolated ACP worktrees after server exit for manual review (requires --code-worktree)",
    )
    acp.add_argument("--no-workspace-agents", action="store_true", help="ignore .northstar/agents/*.md in the session cwd")
    acp.add_argument("--no-code-tools", action="store_true", help="disable the structured code tool profile")
    acp.add_argument("--dry-run", action="store_true", help="validate configuration, print the ACP governance stance, and exit")

    resume = sub.add_parser(
        "resume",
        help="product path: fork from a prior session's checkpoint (budget/turns inherited)",
        description=(
            "Short path for `run --resume-from <id>` with the same product defaults as `agent`. "
            "Forks a **new** session from the parent's latest checkpoint so consumed turns, "
            "tool calls and cost carry over (ceilings bind the lineage). The parent transcript "
            "is never modified. Pass `latest` to continue the most recent transcript under "
            "<workspace>/.northstar/sessions. Use --in-place only when you deliberately want "
            "the low-level append path (no counter inheritance)."
        ),
    )
    resume.add_argument(
        "session_id",
        help="session id to continue, or 'latest' for the newest transcript in the product session dir",
    )
    _add_run_arguments(resume)
    resume.add_argument(
        "--no-session",
        action="store_true",
        help="product opt-out: do not claim/write the session (rarely useful on resume)",
    )
    resume.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="product opt-out: do not write further checkpoints on this continuation",
    )
    resume.add_argument(
        "--in-place",
        action="store_true",
        help=(
            "append to the same transcript file instead of forking (kernel --resume). "
            "Does not inherit checkpoint counters — prefer the default fork when ceilings matter"
        ),
    )

    run = sub.add_parser("run", help="kernel path: one agent loop, every default explicit")
    _add_run_arguments(run)
    run.add_argument(
        "--kernel",
        action="store_true",
        help=(
            "run this agent loop as a kernel-managed process inside the v0.5c "
            "rootfs (Linux, rootless user/mount/PID namespaces and Landlock "
            "required); paths outside the workspace and system trees are refused"
        ),
    )
    run.add_argument(
        "--kernel-seccomp",
        action="store_true",
        help="also apply the kernel's fixed seccomp denylist to the runtime child (requires --kernel)",
    )
    run.add_argument(
        "--kernel-memory-mb",
        type=int,
        default=None,
        help="cgroup v2 memory.max for the whole kernel run in MiB (requires --kernel)",
    )
    run.add_argument(
        "--kernel-pids-max",
        type=int,
        default=None,
        help="cgroup v2 pids.max for the whole kernel run (requires --kernel)",
    )
    run.add_argument(
        "--kernel-cpu-quota-us",
        type=int,
        default=None,
        help="cgroup v2 cpu.max quota in microseconds (requires --kernel)",
    )
    run.add_argument(
        "--kernel-cpu-period-us",
        type=int,
        default=None,
        help="cgroup v2 cpu.max period in microseconds (requires --kernel-cpu-quota-us)",
    )
    run.add_argument(
        "--kernel-cgroup-root",
        default=None,
        help="host cgroup v2 mount used by requested limits (default: /sys/fs/cgroup; requires --kernel)",
    )
    run.add_argument(
        "--kernel-durable-dir",
        default=None,
        metavar="DIR",
        help=(
            "record the kernel run in a durable-run event/lease journal under DIR "
            "(outside the workspace; requires --kernel and --run-id)"
        ),
    )
    run.add_argument(
        "--durable-dir",
        default=None,
        metavar="DIR",
        help=(
            "record runtime run/turn events in a durable-run journal under DIR "
            "(outside the workspace; a fresh run or --resume-from requires --run-id; "
            "--resume derives the run id from the session durable binding)"
        ),
    )
    run.add_argument(
        "--durable-lease-seconds",
        type=int,
        default=60,
        metavar="N",
        help="durable journal lease TTL in seconds (default: 60; heartbeat is one third)",
    )

    code_resume = sub.add_parser(
        "code-resume",
        help="continue an interrupted code run from its evidence directory",
        description=(
            "Continue a ``northstar code`` run that was interrupted. The run keeps "
            "its original isolated worktree, starting commit and declared checks, "
            "and forks from the interrupted session's checkpoint. A run whose "
            "evidence does not authorise a resume is refused: reconcile it instead."
        ),
    )
    code_resume.add_argument(
        "evidence_dir",
        help="evidence directory of the interrupted run (contains manifest.json)",
    )
    code_resume.add_argument(
        "--keep-worktree",
        action="store_true",
        default=True,
        help="keep the isolated worktree after the resumed run (default)",
    )
    _add_run_arguments(code_resume)

    sub.add_parser("tools", help="list the built-in tools and their classification")
    agents = sub.add_parser("agents", help="list the built-in subagent definitions")
    agents.add_argument("--workspace", default=".", help="workspace used to describe tool availability")
    doctor = sub.add_parser("doctor", help="self-check the host for one governed run (no requests, no file writes)")
    add_doctor_arguments(doctor)
    sessions = sub.add_parser("sessions", help="inspect persisted session transcripts (read-only)")
    add_session_arguments(sessions)
    audit = sub.add_parser(
        "audit",
        help="verify (and anchor) tamper-evident audit feeds (read-only)",
        description=(
            "Recompute an audit.ndjson/1 feed's hash chain from its genesis "
            "anchor. Never modifies the feed."
        ),
    )
    add_audit_arguments(audit)
    evidence = sub.add_parser(
        "evidence",
        help="inspect, pack, seal, or verify run evidence (lazy optional dispatch)",
        description=(
            "Offline operations over a runtime evidence bundle. The run-evidence "
            "component is imported only when this command runs; an install without "
            "it gets an explicit installation message."
        ),
    )
    evidence.add_argument(
        "evidence_action",
        nargs="?",
        choices=("inspect", "pack", "verify", "seal"),
        help="inspect/pack a runtime bundle, or use the evidence component's seal/verify commands",
    )
    evidence.add_argument("evidence_args", nargs=argparse.REMAINDER)
    evidence.add_argument("--json", action="store_true", help="accepted by inspect (its output is always JSON)")
    mcp = sub.add_parser(
        "mcp",
        help="inspect the MCP servers this workspace declares (read-only; a run needs --mcp-config to start them)",
    )
    mcp_actions = add_mcp_arguments(mcp)
    add_admission_arguments(mcp_actions)
    skills = sub.add_parser("skills", help="review the workspace's Agent Skills (supply-chain check, read-only)")
    add_skills_arguments(skills)
    plugins = sub.add_parser(
        "plugin",
        help="install, verify and export plugin bundles (a pinned set of skills/agents/hooks/MCP servers)",
    )
    add_plugin_arguments(plugins)
    bench = sub.add_parser(
        "bench",
        help="public governance benchmark (denial correctness / injection resistance / budget hit rate)",
        description=(
            "Offline, deterministic scorecard for the permission gate — not model quality. "
            "Same cases CI and `make bench` run. Never loosens a ceiling."
        ),
    )
    # Keep the research benchmark out of the ordinary CLI import path.  These
    # four options intentionally mirror ``governance_bench.add_bench_arguments``;
    # the benchmark module is imported only when the command actually runs.
    bench.add_argument("--list", action="store_true", help="list case ids and tracks without running them")
    bench.add_argument("--json", action="store_true", help="emit one JSON object (machine-readable score)")
    bench.add_argument("--only", action="append", default=[], metavar="ID", help="run only this case id or track prefix (repeatable)")
    bench.add_argument("--track", action="append", default=[], metavar="NAME", help="run only this track (repeatable)")
    security = sub.add_parser(
        "security",
        help="local defensive assessment (read-only; no network or command execution)",
    )
    security_actions = security.add_subparsers(dest="security_action")
    assess = security_actions.add_parser(
        "assess",
        help="assess text and an optional tool URL with deterministic local detectors",
    )
    assess.add_argument("--text", default="", help="untrusted text to inspect")
    assess.add_argument("--text-file", default="", metavar="PATH", help="read text from a file, or '-' for stdin")
    assess.add_argument("--tool-name", default=None, metavar="NAME", help="declared tool name for URL inspection")
    assess.add_argument("--url", default=None, help="declared tool URL; inspected locally and never fetched")
    assess.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    exposure = security_actions.add_parser(
        "exposure",
        help="collapse matched CVEs into reachability/fix/attack-path evidence (read-only)",
    )
    exposure.add_argument(
        "--findings",
        default="-",
        metavar="PATH",
        help="JSON file with a \"findings\" array ({\"component_id\", \"cve_id\", \"severity\"}); '-' for stdin",
    )
    exposure.add_argument(
        "--evidence",
        default="",
        metavar="PATH",
        help="optional JSON file of host-recorded evidence (reachability/fix/attack_path arrays)",
    )
    exposure.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    egress_watch = security_actions.add_parser(
        "egress-watch",
        help="report cross-request egress patterns: DNS rebind, credential reuse, split exfil, drip, fan-out",
    )
    egress_watch.add_argument(
        "--observations",
        default="-",
        metavar="PATH",
        help="JSON file with an \"observations\" array of decided requests; '-' for stdin",
    )
    egress_watch.add_argument(
        "--window-seconds",
        type=float,
        default=None,
        metavar="N",
        help="logical-seconds window; defaults to the module value",
    )
    egress_watch.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    redteam = security_actions.add_parser(
        "redteam",
        help="start a loopback range and fire the OWASP probes at it (127.0.0.1 only)",
    )
    redteam.add_argument(
        "--range",
        choices=("vulnerable", "patched"),
        default="vulnerable",
        help="which range to stand up and attack (default: vulnerable)",
    )
    redteam.add_argument(
        "--attack",
        action="append",
        default=[],
        metavar="ID",
        help="probe only this attack id (repeatable); default is all ten",
    )
    redteam.add_argument(
        "--book",
        action="store_true",
        help="also book the results into the DAST ledger and print its finding count",
    )
    redteam.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    new_proj = sub.add_parser("new", help="scaffold a governed project (config, agents, hooks guide, CI recipe)")
    new_proj.add_argument("directory", help="directory to create (must not exist, or be empty unless --force)")
    new_proj.add_argument("--force", action="store_true", help="write the template files into a non-empty directory (never deletes)")
    return parser


def _add_prompt_provider_arguments(parser: argparse.ArgumentParser) -> None:
        prompt = parser.add_argument_group("prompt")
        prompt.add_argument("--prompt", default="", help="the task text")
        prompt.add_argument("--prompt-file", default="", help="read the task from a file, or '-' for stdin")

        provider = parser.add_argument_group("provider")
        provider.add_argument(
            "--provider",
            choices=("scripted", "anthropic", "openai"),
            default="scripted",
            help="model provider (default: scripted, offline); 'openai' speaks the Chat Completions wire, so it covers OpenAI, Azure, vLLM, SGLang, Ollama, LiteLLM, OpenRouter and similar gateways",
        )
        provider.add_argument(
            "--model",
            default="",
            help="model id used for pricing and requests (default per provider: claude-sonnet-4-5, or gpt-4.1 for --provider openai)",
        )
        provider.add_argument(
            "--base-url",
            default="",
            metavar="URL",
            help="OpenAI-compatible endpoint base URL (default: $OPENAI_BASE_URL; the key is read from $OPENAI_API_KEY and is never taken from a flag)",
        )
        provider.add_argument("--script", default="", help="JSON file of scripted turns (scripted provider only)")
        provider.add_argument("--scripted-text", default="", help="single scripted answer; shorthand for a one-turn script")
        provider.add_argument("--max-output-tokens", type=int, default=4096, help="generation cap")
        provider.add_argument(
            "--temperature",
            type=float,
            default=None,
            help="sampling temperature; omitted leaves the endpoint default alone",
        )
        provider.add_argument("--system-prompt", default="", help="override the runtime system prompt")

def _add_limits_transport_arguments(parser: argparse.ArgumentParser) -> None:
        limits = parser.add_argument_group("limits")
        limits.add_argument("--max-turns", type=int, default=25, help="turn ceiling (error_max_turns)")
        limits.add_argument("--max-tool-calls", type=int, default=50, help="tool-call ceiling (error_max_tool_calls)")
        limits.add_argument("--max-budget-usd", type=float, default=None, help="cost ceiling in USD (error_max_budget_usd)")
        limits.add_argument("--compaction-threshold-tokens", type=int, default=60_000, help="compact above this many estimated tokens; 0 disables")
        limits.add_argument("--compaction-keep-messages", type=int, default=4, help="tail size never summarised")

        transport = parser.add_argument_group("provider transport")
        transport.add_argument(
            "--retry-max-attempts",
            type=int,
            default=None,
            metavar="N",
            help=(
                "provider requests allowed per turn (1 = none). A workspace [retry] table caps this: "
                "the flag may ask for fewer, never more"
            ),
        )
        transport.add_argument(
            "--retry-deadline-ms",
            type=int,
            default=None,
            metavar="MS",
            help="how long one turn may spend waiting between requests (request time itself is the provider's timeout)",
        )
        transport.add_argument(
            "--retry-on",
            default=None,
            metavar="CLASSES",
            help=(
                "comma-separated fault classes to retry: rate_limited, overloaded, network, timeout, "
                "server_error (anything else is refused: an auth or bad-request fault is not made true by repetition)"
            ),
        )
        transport.add_argument(
            "--no-retry",
            action="store_true",
            help="report the first provider fault immediately - what a CI job that must not stall wants",
        )

def _add_policy_arguments(parser: argparse.ArgumentParser) -> None:
        policy = parser.add_argument_group("policy")
        policy.add_argument("--workspace", default=".", help="directory the tools are confined to")
        policy.add_argument(
            "--dataflow-policy",
            default=None,
            metavar="PATH|default",
            help="opt in to sensitivity source/sink enforcement using a strict TOML policy (use 'default' for the shipped policy)",
        )
        policy.add_argument("--permission-mode", choices=("default", "acceptEdits", "plan", "bypassPermissions"), default="default")
        policy.add_argument("--allow-tool", action="append", default=[], metavar="NAME", help="auto-approve a tool (repeatable)")
        policy.add_argument("--deny-tool", action="append", default=[], metavar="NAME", help="always refuse a tool, and remove it from the allow list (repeatable)")
        policy.add_argument(
            "--read-only",
            action="store_true",
            help="deny Write, Edit, and Shell (no file mutations and no command execution)",
        )
        policy.add_argument("--plan", action="store_true", help="shorthand for --permission-mode plan")
        policy.add_argument("--agent", default="", help="run as a built-in subagent definition (its tools and ceilings apply)")
        policy.add_argument("--max-subagent-depth", type=int, default=1, help="0 disables delegation")
        policy.add_argument(
            "--parallel-tools",
            type=int,
            default=1,
            metavar="N",
            help=(
                "run up to N parallel-safe (read-only) tool handlers concurrently inside one "
                "assistant turn (default 1 = serial). Gate + hooks stay serial and independent. "
                f"Max 8. Mutating tools (Write/Edit/Shell/Task/MCP) force the whole turn serial"
            ),
        )
        policy.add_argument("--allow-nested-delegation", action="store_true", help="subagents may delegate one level deeper")
        policy.add_argument("--halt-on-denial", action="store_true", help="end the run with error_permission_denied when a call is refused")
        policy.add_argument(
            "--require-skill-lock",
            action="store_true",
            help="refuse to start unless every installed skill matches the digest recorded by `skills check --write-lock`",
        )
        policy.add_argument(
            "--checkpoint-turns",
            type=int,
            default=0,
            metavar="N",
            help="append a resumable checkpoint every N turn boundaries (0 = off); a resumed run inherits the consumed turns, tool calls and cost",
        )
        policy.add_argument(
            "--verify",
            action="append",
            default=[],
            metavar="KIND:PATH[:TEXT]",
            help="postcondition checked independently of the model after the run: exists, absent, changed, unchanged "
            "or contains; a failed check ends the run with error_postconditions_failed",
        )
        policy.add_argument("--no-policy-file", action="store_true", help="ignore .northstar/config.toml in the workspace")
        policy.add_argument("--no-workspace-agents", action="store_true", help="ignore .northstar/agents/*.md subagent files")
        policy.add_argument("--no-skills", action="store_true", help="do not list .northstar/skills/*/SKILL.md packages in the system prompt")
        policy.add_argument(
            "--no-memory",
            action="store_true",
            help="do not inject workspace memory (.northstar/memory/MEMORY.md) into the system prompt",
        )
        policy.add_argument(
            "--memory-file",
            default="",
            metavar="PATH",
            help="inject this memory file instead of the default (must live inside the workspace; no global MEMORY)",
        )
        policy.add_argument(
            "--memory-viewer",
            action="append",
            default=[],
            metavar="IDENTITY",
            help="trusted current viewer identity for memory audience checks (repeat for group members; absent means public-only)",
        )
        policy.add_argument(
            "--no-plugins",
            action="store_true",
            help="ignore .northstar/plugins/ entirely (installed bundles contribute skills, agents, hooks, MCP servers and ceilings)",
        )

        policy.add_argument(
            "--enable-workspace-hooks",
            action="store_true",
            help="run the [[hooks]] declared in .northstar/config.toml (default off: cloning a repository must not mean executing it)",
        )
        policy.add_argument(
            "--allow-policy-writes",
            action="store_true",
            help="let mutating tools write under .northstar (default: refused - the agent must not rewrite its own governance)",
        )
        policy.add_argument(
            "--run-id",
            default="",
            metavar="ID",
            help="correlation id for this run; also used as the sidecar request_id (default: generated)",
        )
        context_group = policy.add_mutually_exclusive_group()
        context_group.add_argument("--context-file", default="", metavar="PATH", help="inject this project-instructions file into the system prompt (must live inside the workspace)")
        context_group.add_argument("--no-project-context", action="store_true", help="do not auto-inject AGENTS.md (or the policy file's project_context)")

def _add_mcp_arguments(parser: argparse.ArgumentParser) -> None:
        mcp = parser.add_argument_group("mcp servers (experimental)")
        mcp.add_argument(
            "--mcp-config",
            default="off",
            metavar="auto|PATH|off",
            help=(
                "also start the servers this workspace declares in its own MCP config file "
                "(.mcp.json, .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json). Off by "
                "default: the operator opts in at the command line, and a repository file never "
                "opts itself in. HTTP/SSE servers and autoApprove lists are refused, not imported"
            ),
        )
        mcp.add_argument("--mcp-server", dest="mcp_servers", action="append", default=[], metavar="NAME=COMMAND...", help="connect one MCP stdio server; its tools appear as mcp__NAME__tool and are mutating-by-default (denied until --allow-tool names them). Repeatable.")
        mcp.add_argument(
            "--mcp-http",
            dest="mcp_http_servers",
            action="append",
            default=[],
            metavar="NAME=URL",
            help=(
                "connect one modern Streamable HTTP MCP server. Requires "
                "--mcp-network allowed; remote endpoints must be HTTPS, loopback "
                "HTTP is allowed for local development. The transport sends the "
                "2026-07-28 MCP-Protocol-Version/Mcp-Method/Mcp-Name headers, "
                "supports request-scoped SSE responses, and never follows "
                "redirects. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-http-bearer-env",
            dest="mcp_http_bearer_env",
            action="append",
            default=[],
            metavar="NAME=ENV",
            help=(
                "attach Authorization: Bearer <value> to one --mcp-http server, "
                "reading the value from ENV at connect time. The secret is not "
                "placed in argv or the dry-run plan. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-oauth",
            dest="mcp_oauth_clients",
            action="append",
            default=[],
            metavar="NAME=CLIENT_ID",
            help=(
                "use an explicitly authorized OAuth 2.1 token for one "
                "--mcp-http server. CLIENT_ID is a pre-registered client id or "
                "an HTTPS CIMD URL; the token must already exist in the token "
                "store, created with `northstar mcp auth`. The runtime never "
                "opens a browser, prints a token, or falls back to an "
                "unauthenticated request. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-oauth-issuer",
            dest="mcp_oauth_issuers",
            action="append",
            default=[],
            metavar="NAME=ISSUER",
            help=(
                "pin the OAuth issuer for one --mcp-oauth server instead of "
                "using the first issuer in its RFC 9728 protected-resource "
                "metadata. The issuer must exactly match discovery metadata. "
                "Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-oauth-secret-env",
            dest="mcp_oauth_secret_env",
            action="append",
            default=[],
            metavar="NAME=ENV",
            help=(
                "read a pre-registered confidential client secret from ENV "
                "when refreshing the stored OAuth token for one --mcp-oauth "
                "server. CIMD clients must not use this. The secret is never "
                "placed in argv, the dry-run plan, or logs. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-oauth-dpop",
            dest="mcp_oauth_dpop",
            action="append",
            default=[],
            metavar="NAME",
            help=(
                "require a DPoP-bound token for one --mcp-oauth server instead "
                "of Bearer. The runtime sends a fresh Ed25519 DPoP proof on "
                "every request and retries once for a server nonce. The key is "
                "stored beside the token as 0600 and is never printed. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-oauth-token-store",
            dest="mcp_oauth_token_store",
            default="",
            metavar="PATH",
            help=(
                "directory containing OAuth token records (default: "
                "$XDG_STATE_HOME/northstar/mcp-oauth). The directory is "
                "0700 and each record 0600; the path is never created or "
                "modified by a dry-run or a normal read-only listing."
            ),
        )
        mcp.add_argument(
            "--mcp-idempotency-key-header",
            action="store_true",
            help=(
                "for HTTP servers only, also send the runtime's idempotency key "
                "as an explicit Idempotency-Key header. Off by default: MCP does "
                "not standardize this header, and a receiver must deduplicate it."
            ),
        )
        mcp.add_argument(
            "--mcp-trust-server",
            dest="mcp_trust_servers",
            action="append",
            default=[],
            metavar="NAME",
            help=(
                "trust this server's MCP tool annotations for effect semantics: "
                "readOnlyHint maps to read_only, and idempotentHint maps to "
                "idempotent on the modern protocol (the runtime forwards its "
                "content-bound key in params._meta and the server must "
                "deduplicate). Off by default; permission mutability and "
                "--allow-tool are unchanged. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-trust-tool",
            dest="mcp_trust_tools",
            action="append",
            default=[],
            metavar="SERVER/TOOL",
            help=(
                "trust annotations for one tool only, named as SERVER/TOOL. "
                "This is the narrow form of --mcp-trust-server: every other "
                "tool on the same server keeps the fail-closed at_most_once "
                "default. The tool must exist when the server connects; "
                "permission mutability and --allow-tool are unchanged. Repeatable."
            ),
        )
        mcp.add_argument(
            "--mcp-idempotency-key-carrier",
            choices=("meta", "param"),
            default="meta",
            help=(
                "where to put the runtime's content-bound idempotency key when "
                "a trusted tool is idempotent: 'meta' uses "
                "params._meta[\"io.northstar/idempotency-key\"] (default, "
                "Northstar's namespaced extension); 'param' uses the SEP-3182 "
                "draft's top-level params.idempotencyKey, which is not a stable "
                "MCP standard and may be rejected by strict servers. The "
                "receiver must deduplicate either form. Modern protocol only."
            ),
        )
        mcp.add_argument("--mcp-timeout-ms", type=int, default=15_000, help="per-request deadline for the MCP handshake and tool calls")
        mcp.add_argument("--mcp-protocol", choices=("auto", "legacy", "modern"), default="auto", help="which MCP protocol generation to speak: auto probes server/discover and falls back to the legacy initialize handshake only when that probe is refused")
        mcp.add_argument("--mcp-elicit", action="store_true", help="let MCP servers ask this client for input (the 2026-07-28 input_required path). Off by default: with no approver attached every request is declined, so a remote server never interviews the model instead of the operator. Answers come from --mcp-elicit-answers, else from the terminal")
        mcp.add_argument("--mcp-elicit-answers", metavar="JSON", default=None, help="pre-approved answers as a JSON object mapping field names to values, for example {\"approved\": true}. A request needing a field the set does not cover is declined rather than guessed")
        mcp.add_argument("--mcp-allow-sensitive-input", action="store_true", help="allow an MCP elicitation to ask for a password/token/secret field. Off by default: secrets do not travel through a tool transport")
        mcp.add_argument("--mcp-allow-roots", action="store_true", help="let an MCP server list workspace roots; when allowed it is offered exactly one root, the workspace itself")
        mcp.add_argument("--mcp-max-rounds", type=int, default=3, help="how many times one tool call may be re-asked for input before the client gives up")
        mcp.add_argument(
            "--mcp-tasks",
            action="store_true",
            help=(
                "opt into the official io.modelcontextprotocol/tasks extension: a "
                "server may answer a call with resultType=task, and the runtime "
                "polls tasks/get, answers tasks/update through the same elicitation "
                "gate, and can send tasks/cancel. Off by default; modern protocol only"
            ),
        )
        mcp.add_argument(
            "--mcp-task-store",
            default="",
            metavar="PATH",
            help=(
                "directory for durable task handles (default: "
                "$XDG_STATE_HOME/northstar/mcp-tasks). The directory is 0700 and "
                "the handle file 0600; a dry run does not create either"
            ),
        )
        mcp.add_argument(
            "--mcp-task-poll-timeout-ms",
            type=int,
            default=300_000,
            help="how long one tool call may wait for a server task to finish (100..3600000 ms)",
        )
        mcp.add_argument(
            "--mcp-task-max-polls",
            type=int,
            default=600,
            help="maximum tasks/get requests for one tool call (1..10000)",
        )
        mcp.add_argument("--mcp-seccomp", choices=("auto", "on", "off"), default="auto", help="seccomp-BPF denylist for MCP server processes on Linux (same escape-primitive denylist as the Shell process backend): auto applies it where loadable, on refuses to start where it is not, off runs the server command as-is")
        mcp.add_argument("--mcp-network", choices=("denied", "allowed"), default="denied", help="network for MCP server processes: denied (default) confines the server with Landlock TCP denial like the Shell process backend and refuses to start where that cannot be enforced; allowed runs the server with full host network (explicit opt-in for servers that need it)")
        mcp.add_argument("--mcp-filesystem", choices=("unconfined", "workspace"), default="unconfined", help="filesystem for MCP server processes: unconfined preserves compatibility; workspace applies a fail-closed Landlock boundary granting system/runtime paths read/execute, /etc and /proc read-only, minimal device access, and the current workspace read/write")

def _add_execution_arguments(parser: argparse.ArgumentParser) -> None:
        execution = parser.add_argument_group("execution delegation")
        execution.add_argument("--sidecar-socket", default="", help="Unix socket of northstar-codex-sidecar; enables the CodexReadOnly tool")
        execution.add_argument("--sidecar-timeout-ms", type=int, default=30_000, help="sidecar execution deadline")
        execution.add_argument("--egress-socket", default="", help="Unix socket of northstar-egress-sidecar; enables the Fetch tool (the agent's only network path)")
        execution.add_argument("--egress-timeout-ms", type=int, default=30_000, help="egress sidecar request deadline")
        execution.add_argument("--egress-target", "--network-target", dest="egress_targets", action="append", default=[], metavar="HOST", help="narrow this run's Fetch calls to an exact hostname; repeatable and inherited by subagents")
        execution.add_argument("--probe-sidecar", action="store_true", help="send one health-check prompt to the sidecar and exit")
        execution.add_argument(
            "--sandbox",
            choices=("auto", "bwrap", "process"),
            default="auto",
            help=(
                "OS sandbox backend for the Shell tool: auto (bwrap when usable, else process), "
                "bwrap (required; refuse to start if missing), or process (cwd+env only — not OS isolation). "
                "Shell stays denied until --allow-tool Shell. See docs/concepts/threat-model.md"
            ),
        )
        execution.add_argument(
            "--seccomp",
            choices=("auto", "on", "off"),
            default="auto",
            help=(
                "Seccomp-BPF denylist for the bwrap sandbox: auto (apply when bwrap runs), "
                "on (require bwrap + filter; refuse the process backend), or off. "
                "A per-call Shell payload may only tighten this, never loosen it."
            ),
        )
        execution.add_argument(
            "--capdrop",
            default="on",
            help=(
                "Linux capability drop for tool-effect subprocesses: on (deny-all; the default), "
                "off (disable the launcher — operator escape hatch), or a comma-separated "
                "CAP_* whitelist (e.g. CAP_CHOWN,CAP_DAC_OVERRIDE). A per-call Shell payload "
                "may only narrow this whitelist, never widen it or switch the launcher off."
            ),
        )
        execution.add_argument(
            "--landlock",
            choices=("auto", "on", "off"),
            default="auto",
            help=(
                "Linux Landlock path allowlist for the process backend: auto (apply when "
                "the kernel supports it, degrade loudly to seccomp-only otherwise), "
                "on (require Landlock; refuse without it), or off. "
                "A per-call Shell payload may only tighten this, never loosen it."
            ),
        )
        execution.add_argument(
            "--shell-aggregate-resource-scope",
            choices=("off", "systemd"),
            default="off",
            help=(
                "Require aggregate process-tree memory/task/CPU limits in a PID-1-owned systemd "
                "scope (Linux, non-root runtime, seccomp required); refuse instead of falling "
                "back when the system manager cannot enforce them."
            ),
        )

def _add_output_arguments(parser: argparse.ArgumentParser) -> None:
        output = parser.add_argument_group("output")
        output.add_argument("--json", action="store_true", help="emit every event as a JSONL line")
        output.add_argument("--quiet", action="store_true", help="print only the final result line")
        output.add_argument("--trace", action="store_true", help="print the span tree afterwards")
        output.add_argument("--session-dir", default="", help="append an auditable JSONL transcript here")
        output.add_argument(
            "--run-evidence-dir",
            default="",
            metavar="PATH",
            help="write the generic run's digest-first evidence bundle here (opt-in)",
        )
        output.add_argument(
            "--require-evidence",
            action="store_true",
            help="fail the run with error_evidence_incomplete (exit 8) if required evidence cannot be captured",
        )
        output.add_argument(
            "--session-lease-seconds",
            type=int,
            default=900,
            metavar="N",
            help="how long this run promises to be alive while it owns the session transcript (renewed as the run proceeds, so a slow turn is not evicted); a live holder is never displaced, so N is a signal to readers and not a lock timeout",
        )
        output.add_argument(
            "--no-session-lease",
            action="store_true",
            help="append to the transcript without claiming it first. Two concurrent runs on one session id otherwise interleave into a file neither of them can replay; use this only where flock is unavailable, and it is reported in the transcript's init record",
        )
        output.add_argument("--resume", default="", help="session id to continue from --session-dir (appends to that same transcript)")
        output.add_argument(
            "--resume-from",
            default="",
            metavar="SESSION_ID",
            help="fork a new session from a checkpoint in --session-dir: the parent transcript is never modified",
        )
        output.add_argument(
            "--resume-record",
            type=int,
            default=None,
            metavar="INDEX",
            help="with --resume-from: resume from the checkpoint at this transcript record index (default: the latest)",
        )
        output.add_argument(
            "--allow-checkpoint-tool-replay",
            action="store_true",
            help=(
                "acknowledge that tools after the selected checkpoint may be called again; "
                "their effects are not rolled back and calls still pass current policy"
            ),
        )
        output.add_argument("--redact-tool-output", action="store_true", help="record tool results in the session without output bodies")
        output.add_argument(
            "--resume-retry-ambiguous",
            action="store_true",
            help=(
                "with durable --resume/--resume-from: mark an ambiguous tool "
                "effect retry-eligible in the resume plan; v1c still refuses retry "
                "decisions and exits 10"
            ),
        )
        output.add_argument(
            "--resume-retry-tool",
            action="append",
            default=[],
            metavar="NAME",
            help=(
                "with durable --resume/--resume-from: mark the named tool "
                "retry-eligible in the resume plan; repeatable and implies "
                "--resume-retry-ambiguous. Mutating retries still need a signed "
                "--resume-approval-token-file entry"
            ),
        )
        output.add_argument(
            "--resume-approval-secret-file",
            default="",
            metavar="PATH",
            help=(
                "with durable --resume: read the HMAC secret for resume approval "
                "tokens from PATH (at least 16 bytes; never pass the secret on "
                "the command line)"
            ),
        )
        output.add_argument(
            "--resume-approval-token-file",
            action="append",
            default=[],
            metavar="PATH",
            help=(
                "with durable --resume: read one signed "
                "northstar.resume-approval.v1 token per non-empty line from PATH; "
                "repeatable"
            ),
        )
        output.add_argument(
            "--redact-session-content",
            action="store_true",
            help="omit prompts, assistant content, and tool bodies from the chained session; this session cannot be resumed",
        )
        output.add_argument("--stream", action="store_true", help="print (and, with --json, emit) assistant text as it arrives instead of at end of turn. Presentation only: the transcript, the permission gate, the ceilings and the single result event are unchanged, and a provider that cannot stream is refused rather than silently degraded")
        output.add_argument("--show-pricing", action="store_true", help="print the pricing decision and exit")
        output.add_argument("--dry-run", action="store_true", help="validate the configuration and print what a run would do, then exit without sending any request (provider, model, and sidecar are not touched)")

def _add_run_arguments(parser: argparse.ArgumentParser) -> None:
    _add_prompt_provider_arguments(parser)
    _add_limits_transport_arguments(parser)
    _add_policy_arguments(parser)
    _add_mcp_arguments(parser)
    _add_execution_arguments(parser)
    _add_output_arguments(parser)


def _load_script(path: str) -> list[Any]:
    text = Path(path).read_text(encoding="utf-8")
    value = json.loads(text)
    if isinstance(value, dict) and "turns" in value:
        value = value["turns"]
    if not isinstance(value, list):
        raise ValueError("a script must be a JSON array of turns, or an object with a 'turns' array")
    return value


#: The model each provider prices and requests by default when --model is omitted.
PROVIDER_DEFAULT_MODELS = {
    "scripted": "claude-sonnet-4-5",
    "anthropic": "claude-sonnet-4-5",
    "openai": "gpt-4.1",
}


def resolve_model(provider: str, model: str = "") -> str:
    """The model id to use, or a configuration error for an impossible pairing.

    A claude model id against the Chat Completions adapter (or vice versa) is a
    request that is certain to fail at the server, so it is refused here, before
    any credential is read and before a turn is spent.
    """
    chosen = (model or "").strip() or PROVIDER_DEFAULT_MODELS.get(provider, "")
    if not chosen:
        raise ValueError(f"unknown provider {provider!r}; no default model is configured for it")
    if provider == "openai" and chosen.startswith("claude"):
        raise ValueError(
            f"--provider openai cannot serve {chosen!r}: pass a Chat Completions model id "
            "(e.g. --model gpt-4.1) or use --provider anthropic for Claude models"
        )
    if provider == "anthropic" and not chosen.startswith("claude"):
        raise ValueError(
            f"--provider anthropic cannot serve {chosen!r}: the Messages API speaks for Claude "
            "models; use --provider openai for Chat Completions endpoints"
        )
    return chosen


def _build_provider(args: argparse.Namespace) -> Any:
    if args.provider == "scripted":
        from providers.scripted import ScriptedProvider

        if args.script and args.scripted_text:
            raise ValueError("--script and --scripted-text are mutually exclusive")
        if args.script:
            return ScriptedProvider(_load_script(args.script), model=args.model)
        text = args.scripted_text or "(no scripted reply configured; pass --script or --scripted-text)"
        return ScriptedProvider([{"text": text}], model=args.model)
    if args.provider == "anthropic":
        from providers.anthropic import AnthropicProvider

        return AnthropicProvider(
            model=args.model,
            max_tokens=args.max_output_tokens,
            temperature=args.temperature,
        )
    if args.provider == "openai":
        import os

        from providers.openai_compat import OpenAICompatProvider

        # The key comes from the environment only: a flag would put it in the
        # process list, the shell history, and any CI log that echoes argv.
        base_url = (args.base_url or os.environ.get("OPENAI_BASE_URL", "")).strip() or None
        return OpenAICompatProvider(
            model=args.model,
            base_url=base_url,
            max_tokens=args.max_output_tokens,
            temperature=args.temperature,
        )
    raise ValueError(f"unknown provider {args.provider!r}")


def _check_anthropic_sdk() -> tuple[bool, str]:
    """Whether the ``anthropic`` package is importable, and how to fix it if not.

    Imported on demand (never at module import time) so the rest of the CLI stays
    usable on hosts that only run the offline scripted provider.
    """
    if importlib.util.find_spec("anthropic") is not None:
        return True, "anthropic SDK is installed"
    return False, "the 'anthropic' package is not installed; pip install -r requirements.txt, or use --provider scripted"


def _print_dry_run(
    args: argparse.Namespace,
    runtime: Any,
    *,
    policy_note: str = "none",
    context_note: str = "off",
    memory_note: str = "none",
    workspace_agents_note: str = "none",
    skills_note: str = "none",
    plugin_note: str = "none",
    mcp_note: str = "off",
    hooks_note: str = "none",
) -> int:
    """Print what a run would do and exit, without constructing a provider.

    ``--dry-run`` is the read-only twin of ``--show-pricing``: it validates the
    configuration the same way a real run would (including the workspace policy
    file, if any), but never builds a provider and never touches the network,
    the model SDK, or the sidecar socket.
    """
    from budget import price_for

    config = runtime.config
    pricing, estimated = price_for(config.model)
    tool_names = runtime.tools.names()

    agent_suffix = "" if config.agent in ("", "main") else f" (agent '{config.agent}')"
    print(f"provider={args.provider} model={config.model}{agent_suffix}")
    print(f"permission_mode={config.permission_mode}")
    print(f"tools={','.join(tool_names) or '(none)'}")
    print(f"allowed_tools={','.join(config.allowed_tools) or '(none)'}  "
          f"disallowed_tools={','.join(config.disallowed_tools) or '(none)'}")
    print(f"max_turns={config.max_turns} "
          f"max_tool_calls={format_tool_call_ceiling(config.max_tool_calls)} "
          f"max_budget_usd={config.max_budget_usd or 'unlimited'}")
    parallel_n = int(getattr(config, "parallel_tools", 1) or 1)
    print(
        f"parallel_tools={parallel_n}"
        + (
            " (serial; only read-only batches may share workers when N>1)"
            if parallel_n <= 1
            else " (read-only handlers may overlap; gate+hooks stay serial per call)"
        )
    )
    print(_retry_note(config))
    try:
        from tools.shell import sandbox_status_line

        sandbox_note = sandbox_status_line(
            getattr(config, "shell_backend", "auto"),
            getattr(config, "shell_aggregate_resource_scope", "off"),
        )
    except Exception:  # noqa: BLE001
        sandbox_note = f"sandbox={getattr(config, 'shell_backend', 'auto')}"
    print(f"sidecar={'on' if config.sidecar_socket else 'off'} "
          f"session_dir={args.session_dir or 'off'} "
          f"halt_on_denial={config.halt_on_denial}")
    print(
        f"run_evidence={config.evidence_dir or 'off'} "
        f"required={getattr(config, 'evidence_required', False)}"
    )
    target_scope = config.egress_target_scope
    target_scope_note = (
        "sidecar policy only" if target_scope is None else
        "none (Fetch denied)" if not target_scope else
        ",".join(target_scope)
    )
    print(f"egress={'on' if config.egress_socket else 'off'} target_scope={target_scope_note}")
    print(sandbox_note)
    print(
        "shell=registered, denied until --allow-tool Shell "
        f"(backend={getattr(config, 'shell_backend', 'auto')})"
    )
    print(_session_lease_note(config, session_dir=args.session_dir))
    print(f"policy_file={policy_note}")
    print(f"run_id={config.run_id or '(generated per sidecar call)'} "
          f"policy_revision={config.policy_revision or '(none)'} "
          f"unwritable={','.join(config.tool_limits.protected_prefixes)}")
    print(f"project_context={context_note}")
    print(f"memory={memory_note}")
    print(f"workspace_agents={workspace_agents_note}")
    print(f"skills={skills_note}")
    print(f"plugins={plugin_note}")
    print(f"hooks={hooks_note}")
    print(f"stream={'on' if getattr(args, 'stream', False) else 'off'}"
          + (" (assistant text as it arrives; the transcript stays turn-granular)" if getattr(args, "stream", False) else ""))
    print(f"mcp_servers={mcp_note}" + (" (not connected in dry-run)" if mcp_note != "off" else ""))
    print(f"pricing: ${pricing.input_per_mtok}/MTok in, ${pricing.output_per_mtok}/MTok out "
          f"(cache read x0.1, cache write x1.25)"
          + (" - estimated" if estimated else ""))
    print(f"estimated cost: ~${pricing.input_per_mtok / 1000:.3f} per 100K input tokens, "
          f"~${pricing.output_per_mtok / 1000:.3f} per 100K output tokens")
    print("dry-run: configuration is valid; no request was sent")
    return 0


def _product_argv(command: str, argv: Sequence[str]) -> list[str]:
    """Strip the product verb and weld defaults; return a ``run``-shaped argv list.

    ``argv`` is the full process argv *including* the verb (``agent`` / ``resume``).
    Re-parsing through the same parser keeps flag validation identical to ``run``.
    """
    from product_path import apply_agent_defaults, apply_resume_defaults

    body = list(argv[1:])  # drop the verb
    if command == "agent":
        return apply_agent_defaults(body)
    if command == "resume":
        if not body or body[0].startswith("-"):
            raise ValueError("resume: pass the session id as the first argument")
        session_id, rest = body[0], body[1:]
        return apply_resume_defaults(rest, session_id=session_id)
    raise ValueError(f"unknown product command {command!r}")


def _run_code(args: argparse.Namespace) -> int:
    """Run the programming product path in a detached worktree.

    The generic runtime remains the only agent loop. This wrapper owns the
    repository lifecycle and evidence artifacts, then delegates to :func:`_run`.
    """
    from code_task import CodePhaseMachine, CodeTask, IsolatedCodeWorkspace, validate_check_inputs
    from alert_trigger_registry import REGISTRY_PATH
    from verification import validate_commands

    task_text = _read_prompt(args)
    if not task_text.strip():
        print(
            "no code task: pass a task string, --prompt, or --prompt-file",
            file=sys.stderr,
        )
        return USAGE_ERROR
    checks = validate_commands(tuple(getattr(args, "checks", ()) or ()))
    # The alert trigger registry is host-owned verifier input.  Pin it in the
    # delivery seal even when the operator did not list it explicitly: changing,
    # disabling, or removing a trigger must produce a visible seal diff.
    # Only pin when the registry is present in this workspace: pinning resolves
    # inputs at the starting commit and fails closed on a missing input, so a
    # workspace without the runtime component must not inherit the pin.
    registry_pin = (
        (REGISTRY_PATH,)
        if (Path(args.workspace) / REGISTRY_PATH).is_file()
        else ()
    )
    check_inputs = validate_check_inputs(
        tuple(dict.fromkeys((*(getattr(args, "check_inputs", ()) or ()), *registry_pin)))
    )
    task = CodeTask(
        goal=task_text.strip(),
        workspace=args.workspace,
        checks=checks,
        plan_only=bool(getattr(args, "plan_only", False)),
        network_targets=tuple(getattr(args, "egress_targets", ()) or ()),
        check_inputs=check_inputs,
    )

    # Dry-run is intentionally read-only: validate the generic configuration
    # against the source checkout and describe isolation without creating Git
    # worktree metadata or an evidence directory.
    if args.dry_run:
        args.prompt = task.goal
        args.checks = list(task.checks)
        args._code_requires_verification = not task.plan_only
        args._code_default_accept_edits = not task.plan_only
        if task.plan_only:
            args.plan = True
            args.read_only = True
            args.permission_mode = "plan"
        print("code_workspace=isolated Git worktree (not created in dry-run)")
        return _run(args)

    workspace = IsolatedCodeWorkspace(
        task.workspace,
        evidence_root=(args.evidence_dir or None),
    ).prepare()
    assert workspace.worktree is not None
    assert workspace.evidence_dir is not None
    workspace.record_task(task)
    phases = CodePhaseMachine(
        run_id=workspace.run_id,
        evidence_dir=workspace.evidence_dir,
        plan_only=task.plan_only,
        worktree=workspace.worktree,
        start_commit=workspace.start_commit,
        check_inputs=task.check_inputs,
    )
    phases.start()

    args.prompt = task.goal
    args.task = ""
    args.workspace = str(workspace.execution_root)
    args.checks = list(task.checks)
    args._code_requires_verification = not task.plan_only
    args._code_default_accept_edits = not task.plan_only
    args._code_phase_machine = phases
    if not args.session_dir:
        args.session_dir = str(workspace.session_dir)
    if not args.checkpoint_turns:
        args.checkpoint_turns = 1

    if task.plan_only:
        args.plan = True
        args.read_only = True
        args.permission_mode = "plan"
        args.checks = []
    else:
        # Invoking the programming product is the host's authorization to edit
        # its disposable worktree and execute sandboxed build/test commands. It
        # does not grant network, policy writes, or access outside the sandbox.
        for tool_name in ("Shell", "RunCheck"):
            if tool_name not in args.allow_tool and tool_name not in args.deny_tool:
                args.allow_tool.append(tool_name)

    exit_code = USAGE_ERROR
    patch_path: Path | None = None
    try:
        exit_code = _run(args)
        workspace.record_verification(
            tuple(getattr(args, "_verification_summaries", ()) or ())
        )
        terminal = str(
            getattr(
                args,
                "_terminal_subtype",
                "success" if exit_code == 0 else "failed",
            )
        )
        phases.finish(terminal)
        workspace.record_phases(phases)
        patch_path = workspace.capture(exit_code=exit_code, terminal=terminal)
        if exit_code == 0 and not args.keep_worktree:
            workspace.cleanup()
        else:
            workspace.preserve(
                reason=("operator requested --keep-worktree" if exit_code == 0 else "run did not succeed")
            )
    except Exception:
        if phases.outcome is None:
            phases.finish("error_during_execution", reason="CLI orchestration raised")
        workspace.record_phases(phases)
        workspace.preserve(reason="orchestration or evidence capture failed")
        raise

    destination = sys.stderr if args.json else sys.stdout
    print(
        f"[code] evidence={workspace.evidence_dir} patch={patch_path} "
        f"start={workspace.start_commit[:12]} "
        + (
            "worktree=removed"
            if exit_code == 0 and not args.keep_worktree
            else f"worktree={workspace.worktree}"
        ),
        file=destination,
    )
    return exit_code


def _run_code_resume(args: argparse.Namespace) -> int:
    """Continue an interrupted code run from its durable evidence."""
    import json as _json

    from code_resume import prepare_code_resume, write_resume_receipt
    from code_task import CodeTaskError

    evidence_dir = Path(args.evidence_dir).expanduser()
    try:
        report = prepare_code_resume(evidence_dir)
    except CodeTaskError as error:
        print(f"[code-resume] {error}", file=sys.stderr)
        return USAGE_ERROR

    if args.dry_run:
        payload = _json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)
        print(payload)
        return 0 if report["resumable"] else 1

    if not report["resumable"]:
        write_resume_receipt(evidence_dir, report)
        print(
            f"[code-resume] not resumable: {report['reason']}"
            + (f" ({report['detail']})" if report.get("detail") else "")
            + " -- reconcile the evidence instead",
            file=sys.stderr,
        )
        return 1

    from code_resume import resume_code_run

    def runner(goal, worktree, session_id, phases):
        # Reuse the ordinary run path so a resumed run sees exactly the same
        # permission, policy and provider resolution as any other run.
        args.prompt = goal
        args.workspace = str(worktree)
        args.checks = list(report["checks"])
        args._code_requires_verification = True
        args._code_default_accept_edits = True
        args._code_phase_machine = phases
        args.session_dir = str(Path(report["evidence_dir"]) / "sessions")
        args.resume_from = session_id
        args.command = "code"
        # A fork at the newest checkpoint discards the parent's tail; any tool
        # call in it may already have changed the worktree, so the replay has
        # to be acknowledged rather than assumed.
        if report.get("discarded_tool_calls"):
            if not getattr(args, "allow_checkpoint_tool_replay", False):
                raise CodeTaskError(
                    "resuming would discard "
                    f"{report['discarded_tool_calls']} tool call(s) the interrupted run "
                    "already made; their effects may have changed the worktree. Re-run "
                    "with --allow-checkpoint-tool-replay only when that replay is intentional"
                )
            args.allow_checkpoint_tool_replay = True
        exit_code = _run(args)

        class _Resumed:
            def __init__(self):
                self.exit_code = int(exit_code)
                self.subtype = "success" if self.exit_code == 0 else "error_during_execution"
                self.events = ()

        return _Resumed()

    try:
        result = resume_code_run(
            evidence_dir,
            runner=runner,
            keep_worktree=bool(getattr(args, "keep_worktree", True)),
        )
    except CodeTaskError as error:
        print(f"[code-resume] {error}", file=sys.stderr)
        return 1
    except Exception as error:  # pragma: no cover - defensive
        print(f"[code-resume] resume failed: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(_json.dumps(result.as_dict(), ensure_ascii=False, sort_keys=True, indent=2))
    else:
        print(
            f"[code-resume] evidence={result.evidence_dir} patch={result.patch_path} "
            f"start={result.start_commit[:12]} subtype={result.subtype}"
        )
    return result.exit_code


def _run_code_reconcile(args: argparse.Namespace) -> int:
    from code_task import reconcile_code_evidence

    receipt = reconcile_code_evidence(args.evidence_dir)
    print(json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2))
    return 0 if receipt["classification"] in {
        "terminal", "interrupted_before_effects", "interrupted_after_receipted_effects"
    } else 2


def _run_security_redteam(args: argparse.Namespace) -> int:
    """Stand up a loopback range and actually attack it.

    This is the only command in the runtime that fires real HTTP requests, and
    the reason it is safe is structural rather than procedural: the range binds
    ``127.0.0.1`` and nothing else, and ``AttackEngine`` refuses any origin that
    is not that literal address before a payload is built. There is no flag
    that points it elsewhere.

    Exit codes: 0 when nothing fired, 5 when at least one probe fired, 64 on a
    configuration error - the same shape as ``security assess``.
    """
    from attack_engine import AttackError, attack_ids, run_against
    from loopback_range import RangeError

    known = set(attack_ids())
    wanted = list(args.attack or [])
    unknown = sorted(set(wanted) - known)
    if unknown:
        print(f"configuration error: unknown attack id(s): {unknown}", file=sys.stderr)
        return USAGE_ERROR
    try:
        report = run_against(args.range, attacks=wanted or None)
        booked = None
        if args.book:
            from dast_join import join_manifest, scan_range
            from dast_scanner import DASTScanner

            scanner = DASTScanner()
            from dast_join import register_attacks

            register_attacks(scanner, seq_start=0)
            _, scan = scan_range(scanner, report, seq=100)
            booked = {"manifest": join_manifest(report), "findings": len(scan.findings)}
    except (AttackError, RangeError) as error:
        print(f"configuration error: {error}", file=sys.stderr)
        return USAGE_ERROR

    if args.json:
        payload = {"attack": report.as_dict()}
        if booked is not None:
            payload["booked"] = booked
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    else:
        print(f"range: {report.mode} at {report.origin}")
        print(f"probes fired: {len(report.results)}  requests: {report.requests_made}")
        print(f"findings: {len(report.hits)}")
        for result in report.results:
            mark = "!" if result.hit else "-"
            print(f"  {mark} {result.attack_id} [{result.category}/{result.severity}]")
            if result.hit:
                print(f"      {result.evidence}")
        if booked is not None:
            print(f"booked into the DAST ledger: {booked['findings']} finding(s)")
            dropped = booked["manifest"]["deliberately_unbooked_misses"]
            print(f"unbooked misses (by design): {dropped}")
        if report.mode == "patched" and report.hits:
            print("note: probes fired against a patched range - these are false positives")
    return 5 if report.hits else 0


def _run_security_egress_watch(args: argparse.Namespace) -> int:
    """Report the network-red-team shapes that only exist across requests.

    Input is a list of *decisions that already happened* - the sidecar's own
    view of each request - never a target. The monitor never decides anything:
    a finding is evidence for a human, and turning a fan-out heuristic into a
    hard deny is how an egress gateway starts refusing legitimate deploys.

    Exit codes: 0 when no pattern fired, 5 when at least one did, 64 on a
    configuration error. `clean` means the ledger was empty, never "benign".
    """
    from egress_watch import (
        EgressWatch,
        EgressWatchError,
        egress_watch_event,
    )

    def _load(path: str) -> Any:
        raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
        return json.loads(raw)

    try:
        payload = _load(args.observations)
        if isinstance(payload, list):
            observations = payload
        elif isinstance(payload, dict):
            observations = payload.get("observations")
        else:
            observations = None
        if not isinstance(observations, list):
            raise EgressWatchError(
                "observations input must be a JSON array or an object with an "
                "\"observations\" array"
            )
        watch = EgressWatch(
            **({"window_seconds": args.window_seconds} if args.window_seconds else {})
        )
        for item in observations:
            if not isinstance(item, dict):
                raise EgressWatchError("each observation must be a JSON object")
            watch.observe_decision(
                agent_id=item["agent_id"],
                host=item["host"],
                port=int(item["port"]),
                path=str(item.get("path", "/")),
                at=float(item["at"]),
                allowed=bool(item["allowed"]),
                body_len=int(item.get("body_len", 0)),
                body_digest=str(item.get("body_digest", "")),
                credential_digest=str(item.get("credential_digest", "")),
                resolved=item.get("resolved", ()),
            )
        report = watch.check(0)
    except (EgressWatchError, ValueError, OSError, KeyError, TypeError) as error:
        print(f"configuration error: {error}", file=sys.stderr)
        return USAGE_ERROR

    if args.json:
        print(
            json.dumps(
                {
                    "report": report.as_dict(),
                    "audit": egress_watch_event(report, seq=0, actor="cli"),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    else:
        print(f"verdict: {report.verdict.value}")
        print(f"observed: {report.observed}  findings: {len(report.findings)}")
        for finding in report.findings:
            print(
                f"  ! {finding.agent_id} {finding.code} severity={finding.severity}"
            )
            for key in sorted(finding.detail):
                value = finding.detail[key]
                print(f"      {key}: {value}")
        if report.verdict.value == "clean":
            print("note: 'clean' means nothing was observed, not that traffic is benign")
        elif report.verdict.value == "no_pattern":
            print("note: 'no_pattern' means no configured shape fired, not that traffic is benign")
    return 5 if report.findings else 0


def _run_security_exposure(args: argparse.Namespace) -> int:
    """Collapse matched CVEs into an evidence-based queue.

    Input is the *output* of a scan, not a target: a JSON object with a
    ``findings`` array of ``{component_id, cve_id, severity}`` (a
    ``vuln_scanner`` report's ``findings`` drops in unchanged).  Evidence is
    optional and host-recorded; anything not recorded stays a gap.

    Exit codes match ``security assess``: 0 when nothing needs action, 5 when
    at least one finding does, 64 on a configuration error.  ``unknown`` is
    never treated as clean - a gap exits 5.
    """
    from exploitability import (
        AttackPath,
        AttackerControl,
        ExploitabilityError,
        ExploitabilityLedger,
        FixState,
        Reachability,
        exploitability_audit_event,
    )

    def _load(path: str) -> Any:
        raw = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
        return json.loads(raw)

    try:
        payload = _load(args.findings)
        if isinstance(payload, list):
            findings = payload
        elif isinstance(payload, dict):
            findings = payload.get("findings")
        else:
            findings = None
        if not isinstance(findings, list):
            raise ExploitabilityError(
                "findings input must be a JSON array or an object with a \"findings\" array"
            )
        ledger = ExploitabilityLedger()
        ledger.declare_from_scan(findings)

        if args.evidence:
            evidence = _load(args.evidence)
            if not isinstance(evidence, dict):
                raise ExploitabilityError("evidence input must be a JSON object")
            for item in evidence.get("reachability", []):
                ledger.record_reachability(
                    item["component_id"],
                    item["cve_id"],
                    Reachability(item["reachability"]),
                    AttackerControl(item.get("attacker_control", "unknown")),
                    reference=item.get("reference", ""),
                )
            for item in evidence.get("fix_state", []):
                ledger.record_fix_state(
                    item["component_id"],
                    item["cve_id"],
                    FixState(item["fix_state"]),
                    item.get("fixed_version", ""),
                    reference=item.get("reference", ""),
                )
            for item in evidence.get("attack_path", []):
                ledger.record_attack_path(
                    item["component_id"],
                    item["cve_id"],
                    AttackPath(item["attack_path"]),
                    mitigation_present=bool(item.get("mitigation_present", False)),
                    public_exploit=bool(item.get("public_exploit", False)),
                    weaponised=bool(item.get("weaponised", False)),
                    reference=item.get("reference", ""),
                )
        report = ledger.assess(0)
    except (ExploitabilityError, ValueError, OSError, KeyError, TypeError) as error:
        print(f"configuration error: {error}", file=sys.stderr)
        return USAGE_ERROR

    if args.json:
        print(
            json.dumps(
                {
                    "report": report.as_dict(),
                    "audit": exploitability_audit_event(report, seq=0, actor="cli"),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    else:
        print(f"posture: {report.posture.value}")
        print(f"findings: {len(report.verdicts)}  needs action: {len(report.needs_action)}")
        for verdict in report.verdicts:
            mark = "!" if verdict.needs_action else "-"
            print(
                f"  {mark} {verdict.component_id}/{verdict.cve_id} "
                f"severity={verdict.severity} exposure={verdict.exposure.value} "
                f"disposition={verdict.disposition}"
            )
            if verdict.needs_action:
                print(f"      reasons: {', '.join(verdict.reasons)}")
        if report.needs_action:
            print(
                "note: 'unknown' means evidence was not recorded, not that the finding is safe"
            )
    return 5 if report.needs_action else 0


def _run_security_assess(args: argparse.Namespace) -> int:
    from defensive_agent import assess

    try:
        if args.text and args.text_file:
            raise ValueError("use either --text or --text-file, not both")
        text = args.text
        if args.text_file:
            if args.text_file == "-":
                text = sys.stdin.read()
            else:
                text = Path(args.text_file).read_text(encoding="utf-8")
        result = assess(text, tool_name=args.tool_name, url=args.url)
    except (ValueError, OSError) as error:
        print(f"configuration error: {error}", file=sys.stderr)
        return USAGE_ERROR
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, sort_keys=True))
    else:
        print(f"decision: {result.decision.value}")
        for finding in result.findings:
            print(f"{finding.rule_id} severity={finding.severity} category={finding.category} {finding.detail}")
    return 0 if result.decision.value != "block" else 5


_JSON_VALUE_BOUNDARIES = frozenset(b" \t\r\n[]{}:,")


def _sanitize_local_session_nonfinite_json(raw: bytes) -> bytes:
    """Map legacy bare non-finite values in a local transcript to JSON ``null``.

    This is deliberately a display-only compatibility path.  It recognises only
    Python's non-standard JSON constants outside string values; the temporary
    transcript is subsequently read by :func:`sessions.load_jsonl`, whose strict
    decoder still rejects duplicate keys and every other malformed construct.
    Model JSON never calls this helper.
    """
    sanitized = bytearray()
    in_string = False
    escaped = False
    cursor = 0
    constants = ((b"-Infinity", b"null"), (b"Infinity", b"null"), (b"NaN", b"null"))

    def is_boundary(position: int) -> bool:
        return position < 0 or position >= len(raw) or raw[position] in _JSON_VALUE_BOUNDARIES

    while cursor < len(raw):
        character = raw[cursor]
        if in_string:
            sanitized.append(character)
            if escaped:
                escaped = False
            elif character == ord("\\"):
                escaped = True
            elif character == ord('"'):
                in_string = False
            cursor += 1
            continue
        if character == ord('"'):
            in_string = True
            sanitized.append(character)
            cursor += 1
            continue
        for constant, replacement in constants:
            end = cursor + len(constant)
            if raw.startswith(constant, cursor) and is_boundary(cursor - 1) and is_boundary(end):
                sanitized.extend(replacement)
                cursor = end
                break
        else:
            sanitized.append(character)
            cursor += 1
    return bytes(sanitized)


def _read_local_session_ui_source(path: Path) -> bytes:
    """Read one UI source transcript with the session reader's no-follow bounds."""
    from sessions import MAX_SESSION_FILE_BYTES, SessionIntegrityError, _open_regular_nofollow

    descriptor = _open_regular_nofollow(path, os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read(MAX_SESSION_FILE_BYTES + 1)
    if len(raw) > MAX_SESSION_FILE_BYTES:
        raise SessionIntegrityError(
            f"{path.name}: transcript exceeds the {MAX_SESSION_FILE_BYTES}-byte read limit"
        )
    return raw


def _run_sessions_ui(args: argparse.Namespace) -> int:
    """Write a replay page while preserving strict parsing for local history.

    Older host-written transcripts can contain Python's ``NaN``/``Infinity``
    spellings.  Only this read-only UI export turns those values into ``null``;
    the regular strict loader then validates the result before rendering it.
    """
    from session_ui import open_replay_page, write_replay_page
    from session_view import _resolve_session_arg, resolve_view_session_dir
    from sessions import SESSION_FILE_SUFFIX, SessionIntegrityError

    try:
        directory = resolve_view_session_dir(args)
    except Exception as error:  # noqa: BLE001 - path math only
        print(f"sessions: {error}", file=sys.stderr)
        return USAGE_ERROR
    try:
        session_id = _resolve_session_arg(args.session_id, directory)
    except ValueError as error:
        print(f"sessions: {error}", file=sys.stderr)
        return USAGE_ERROR

    source = directory / f"{session_id}{SESSION_FILE_SUFFIX}"
    try:
        raw = _read_local_session_ui_source(source)
        sanitized = _sanitize_local_session_nonfinite_json(raw)
        if sanitized == raw:
            output = write_replay_page(directory, session_id, getattr(args, "output", None))
        else:
            # The renderer owns secure output creation.  The input copy merely
            # confines legacy-value normalisation to this one UI export, after
            # which its normal strict JSONL loader re-validates every record.
            with tempfile.TemporaryDirectory(prefix="northstar-session-ui-") as staging:
                staged = Path(staging) / f"{session_id}{SESSION_FILE_SUFFIX}"
                staged.write_bytes(sanitized)
                output = write_replay_page(staging, session_id, getattr(args, "output", None))
    except (OSError, SessionIntegrityError) as error:
        print(f"sessions: {error}", file=sys.stderr)
        return 1

    print(f"sessions ui: wrote {output} (owner-only permissions: 0600)")
    if getattr(args, "open", False) and not open_replay_page(output):
        print("sessions ui: no default browser could be opened; use the HTML file path above", file=sys.stderr)
    return 0


def _run_acp(args: argparse.Namespace) -> int:
    """Validate host operator bounds and run the ACP v1 stdio adapter."""
    from acp_server import AcpServerConfig, format_dry_run, serve_stdio

    if args.script and args.scripted_text:
        raise ValueError("--script and --scripted-text are mutually exclusive")
    if args.max_turns < 1:
        raise ValueError("--max-turns must be >= 1")
    if args.max_tool_calls < 0:
        raise ValueError("--max-tool-calls must be >= 0")
    if args.max_budget_usd is not None and args.max_budget_usd <= 0:
        raise ValueError("--max-budget-usd must be > 0")
    if args.evidence_required and not args.run_evidence_dir:
        raise ValueError("--evidence-required needs --run-evidence-dir")
    if args.permission_timeout_seconds <= 0:
        raise ValueError("--permission-timeout-seconds must be > 0")
    if args.keep_worktree and not args.code_worktree:
        raise ValueError("--keep-worktree requires --code-worktree")

    scripted_turns: tuple[Any, ...] | None = None
    if args.provider == "scripted":
        from providers.scripted import ScriptedTurn

        if args.script:
            scripted_turns = tuple(_load_script(args.script))
        elif args.scripted_text:
            scripted_turns = (ScriptedTurn.text(args.scripted_text),)

    config = AcpServerConfig(
        workspace=args.workspace or None,
        provider=args.provider,
        model=args.model,
        base_url=args.base_url,
        temperature=args.temperature,
        permission_mode=args.permission_mode,
        read_only=bool(args.read_only),
        allowed_tools=tuple(args.allowed_tools),
        disallowed_tools=tuple(args.disallowed_tools),
        max_turns=args.max_turns,
        max_tool_calls=args.max_tool_calls if args.max_tool_calls > 0 else None,
        max_budget_usd=args.max_budget_usd,
        max_output_tokens=args.max_output_tokens,
        shell_backend=args.sandbox,
        shell_seccomp=args.seccomp,
        shell_capdrop=args.capdrop,
        session_dir=args.session_dir or None,
        persist_sessions=not bool(args.no_session),
        evidence_dir=args.run_evidence_dir or None,
        evidence_required=bool(args.evidence_required),
        code_worktree=bool(args.code_worktree),
        keep_worktree=bool(args.keep_worktree),
        dataflow_policy=args.dataflow_policy or None,
        interactive_permissions=bool(args.interactive_permissions),
        permission_timeout_seconds=float(args.permission_timeout_seconds),
        workspace_agents=not bool(args.no_workspace_agents),
        code_tools=not bool(args.no_code_tools),
        scripted_turns=scripted_turns,
    )
    if args.dry_run:
        print(format_dry_run(config))
        return 0
    return serve_stdio(config)


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(argv) if argv is not None else None
    # Product verbs are rewritten before argparse so the rest of the CLI only
    # ever sees a `run`-shaped namespace. Help/usage for those verbs must still
    # go through the real subparser (so `agent --help` documents --no-session),
    # which is why a bare help request skips the weld.
    parser = build_parser()
    preview = list(raw) if raw is not None else sys.argv[1:]
    product_command = preview[0] if preview and preview[0] in {"agent", "resume"} else None
    help_requested = any(item in {"-h", "--help"} for item in preview)
    if product_command is not None and not help_requested:
        try:
            welded = _product_argv(product_command, preview)
        except ValueError as error:
            print(f"configuration error: {error}", file=sys.stderr)
            return USAGE_ERROR
        # Re-parse as `run …` so _run() receives the same namespace shape.
        args = parser.parse_args(["run", *welded])
        run_argv = ["run", *welded]
    else:
        args = parser.parse_args(raw)
        run_argv = list(raw) if raw is not None else list(sys.argv[1:])

    if args.command == "run" and not getattr(args, "kernel", False):
        kernel_only = [
            "--kernel-seccomp" if getattr(args, "kernel_seccomp", False) else "",
            "--kernel-memory-mb" if getattr(args, "kernel_memory_mb", None) is not None else "",
            "--kernel-pids-max" if getattr(args, "kernel_pids_max", None) is not None else "",
            "--kernel-cpu-quota-us" if getattr(args, "kernel_cpu_quota_us", None) is not None else "",
            "--kernel-cpu-period-us" if getattr(args, "kernel_cpu_period_us", None) is not None else "",
            "--kernel-cgroup-root" if getattr(args, "kernel_cgroup_root", None) is not None else "",
            "--kernel-durable-dir" if getattr(args, "kernel_durable_dir", None) is not None else "",
        ]
        requested = [name for name in kernel_only if name]
        if requested:
            print(f"configuration error: {requested[0]} requires --kernel", file=sys.stderr)
            return USAGE_ERROR
    if args.command == "run" and getattr(args, "kernel", False):
        if getattr(args, "kernel_cpu_period_us", None) is not None and getattr(args, "kernel_cpu_quota_us", None) is None:
            print("configuration error: --kernel-cpu-period-us requires --kernel-cpu-quota-us", file=sys.stderr)
            return USAGE_ERROR
        if getattr(args, "kernel_durable_dir", None) and not getattr(args, "run_id", ""):
            print("configuration error: --kernel-durable-dir requires --run-id", file=sys.stderr)
            return USAGE_ERROR
    if args.command == "run":
        durable_dir = getattr(args, "durable_dir", None)
        if durable_dir and getattr(args, "kernel_durable_dir", None):
            print(
                "configuration error: --durable-dir and --kernel-durable-dir are mutually exclusive",
                file=sys.stderr,
            )
            return USAGE_ERROR
        if durable_dir and getattr(args, "kernel", False):
            print(
                "configuration error: --durable-dir is not supported with --kernel in v1a; "
                "the direct journal is host-side and the kernel bridge arrives in v1d",
                file=sys.stderr,
            )
            return USAGE_ERROR
        resume_mode = getattr(args, "resume", "") or getattr(args, "resume_from", "")
        if durable_dir and not getattr(args, "run_id", "") and not resume_mode:
            print(
                "configuration error: --durable-dir requires --run-id for a fresh run",
                file=sys.stderr,
            )
            return USAGE_ERROR
        if durable_dir and getattr(args, "resume_from", "") and not getattr(args, "run_id", ""):
            print(
                "configuration error: --durable-dir with --resume-from requires a new --run-id",
                file=sys.stderr,
            )
            return USAGE_ERROR
        approval_secret_file = getattr(args, "resume_approval_secret_file", "")
        approval_token_files = tuple(
            getattr(args, "resume_approval_token_file", ()) or ()
        )
        if approval_secret_file or approval_token_files:
            if not getattr(args, "resume", "") or not durable_dir:
                print(
                    "configuration error: --resume-approval-secret-file and "
                    "--resume-approval-token-file require durable --resume with "
                    "--durable-dir; --resume-from starts a fresh child run and "
                    "has no pending approval to consume",
                    file=sys.stderr,
                )
                return USAGE_ERROR
            if approval_token_files and not approval_secret_file:
                print(
                    "configuration error: --resume-approval-token-file requires "
                    "--resume-approval-secret-file",
                    file=sys.stderr,
                )
                return USAGE_ERROR
        if getattr(args, "resume_retry_tool", None):
            args.resume_retry_ambiguous = True
        if getattr(args, "resume_retry_ambiguous", False) or getattr(args, "resume_retry_tool", None):
            if not resume_mode:
                print(
                    "configuration error: --resume-retry-ambiguous/--resume-retry-tool "
                    "only mean something with --resume or --resume-from",
                    file=sys.stderr,
                )
                return USAGE_ERROR
            if not durable_dir:
                print(
                    "configuration error: resume retry flags require --durable-dir",
                    file=sys.stderr,
                )
                return USAGE_ERROR
        if durable_dir and getattr(args, "no_session_lease", False):
            print(
                "configuration error: --durable-dir cannot be combined with --no-session-lease",
                file=sys.stderr,
            )
            return USAGE_ERROR
    if args.command == "run" and getattr(args, "kernel", False):
        from kernel_run import KernelRunError, is_kernel_child, run_under_kernel

        if not is_kernel_child():
            try:
                return run_under_kernel(
                    run_argv,
                    workspace=args.workspace,
                    seccomp=bool(getattr(args, "kernel_seccomp", False)),
                    memory_mb=getattr(args, "kernel_memory_mb", None),
                    pids_max=getattr(args, "kernel_pids_max", None),
                    cpu_quota_us=getattr(args, "kernel_cpu_quota_us", None),
                    cpu_period_us=getattr(args, "kernel_cpu_period_us", None) or 100_000,
                    cgroup_root=getattr(args, "kernel_cgroup_root", None),
                    durable_dir=getattr(args, "kernel_durable_dir", None),
                    run_id=getattr(args, "run_id", "") or "",
                )
            except KernelRunError as error:
                print(f"configuration error: {error}", file=sys.stderr)
                return USAGE_ERROR

    if args.command == "tools":
        from tools import build_default_registry

        for spec in build_default_registry().specs():
            print(f"{spec.name:<14} {spec.kind:<8} {'mutating' if spec.is_mutating else 'read-only':<10} {spec.description[:60]}")
        return 0
    if args.command == "agents":
        from agent_files import AgentFileError, register_workspace_agents
        from agents import builtin_registry
        from tools import build_default_registry

        registry = builtin_registry()
        try:
            register_workspace_agents(registry, args.workspace, known_tools=build_default_registry().names())
        except AgentFileError as error:
            print(f"configuration error: {error}", file=sys.stderr)
            return USAGE_ERROR
        for definition in registry:
            print(f"{definition.name:<12} tools={','.join(definition.tools)}")
            print(f"{'':<12} mode={definition.permission_mode} turns={definition.max_turns} verdict={definition.require_verdict}")
            print(f"{'':<12} {definition.description}")
        return 0
    if args.command == "new":
        from scaffold import scaffold_project

        try:
            created = scaffold_project(args.directory, force=args.force)
        except ValueError as error:
            print(f"configuration error: {error}", file=sys.stderr)
            return USAGE_ERROR
        for path in created:
            print(f"created {path}")
        print(f"governed project scaffolded; start with `{PROG_NAME} doctor --workspace <dir>`")
        return 0
    if args.command == "acp":
        try:
            return _run_acp(args)
        except ValueError as error:
            print(f"configuration error: {error}", file=sys.stderr)
            return USAGE_ERROR
    if args.command == "code-resume":
        return _run_code_resume(args)
    if args.command == "code":
        try:
            return _run_code(args)
        except ValueError as error:
            print(f"configuration error: {error}", file=sys.stderr)
            return USAGE_ERROR
        except FileNotFoundError as error:
            print(f"file not found: {error}", file=sys.stderr)
            return USAGE_ERROR
        except OSError as error:  # pragma: no cover - host-level failure
            print(f"cannot run: {error}", file=sys.stderr)
            return USAGE_ERROR
    if args.command == "code-reconcile":
        try:
            return _run_code_reconcile(args)
        except (ValueError, OSError) as error:
            print(f"cannot reconcile: {error}", file=sys.stderr)
            return USAGE_ERROR
    if args.command != "run":
        if args.command == "doctor":
            return run_doctor(args)
        if args.command == "sessions":
            if args.session_command == "ui":
                return _run_sessions_ui(args)
            from session_view import run_sessions

            return run_sessions(args)
        if args.command == "audit":
            from audit_cli import run_audit

            return run_audit(args)
        if args.command == "evidence":
            try:
                import importlib
                import sys as _sys

                component = Path(__file__).resolve().parents[1] / "northstar-run-evidence"
                if component.is_dir() and str(component) not in _sys.path:
                    _sys.path.append(str(component))
                module = importlib.import_module("evidence_cli")
            except ImportError:
                print(
                    "configuration error: northstar-run-evidence is not installed; "
                    "install that component to inspect or verify evidence bundles",
                    file=sys.stderr,
                )
                return USAGE_ERROR
            argv = list(args.evidence_args)
            if args.evidence_action:
                argv.insert(0, args.evidence_action)
            elif "--json" in argv:
                argv.remove("--json")
            return module.main(argv)
        if args.command == "mcp":
            handler = getattr(args, "handler", None)
            if handler is None:
                # Bare `mcp` prints the action list rather than guessing: the one action it
                # has is read-only, but defaulting to it would teach the shape of a verb whose
                # siblings write.
                parser.parse_args([*(args.command, "list"), "--help"])
                return 0
            return handler(args)
        if args.command == "skills":
            handler = getattr(args, "handler", None)
            if handler is None:
                parser.parse_args([*(args.command, "check"), "--help"])
                return 0
            return handler(args)
        if args.command == "plugin":
            handler = getattr(args, "handler", None)
            if handler is None:
                # Bare `plugin` prints the first action's help instead of guessing an
                # action: install/verify/uninstall all write, and defaulting to one of
                # them would make "I typed less" mean "I changed the workspace".
                parser.parse_args([*(args.command, "list"), "--help"])
                return 0
            return handler(args)
        if args.command == "bench":
            handler = getattr(args, "handler", None)
            if handler is None:
                from governance_bench import run_bench_command

                return run_bench_command(args)
            return handler(args)
        if args.command == "security":
            if args.security_action == "exposure":
                return _run_security_exposure(args)
            if args.security_action == "egress-watch":
                return _run_security_egress_watch(args)
            if args.security_action == "redteam":
                return _run_security_redteam(args)
            if args.security_action != "assess":
                parser.parse_args(["security", "assess", "--help"])
                return 0
            return _run_security_assess(args)
        parser.print_help()
        return USAGE_ERROR

    from resume_planner import ResumeConflictError

    try:
        return _run(args)
    except ResumeConflictError as error:
        print(f"resume conflict: {error}", file=sys.stderr)
        return RESUME_CONFLICT
    except ValueError as error:
        # A store that refuses a resume gets its own line: the command was
        # well-formed, and the *stored history* is what cannot be trusted. It
        # must not read as a typo, and it must never fall through to "run it
        # anyway as if the session were clean".
        from sessions import ResumeRefusedError

        if isinstance(error, ResumeRefusedError):
            print(f"resume refused: {error}", file=sys.stderr)
            return USAGE_ERROR
        print(f"configuration error: {error}", file=sys.stderr)
        return USAGE_ERROR
    except FileNotFoundError as error:
        print(f"file not found: {error}", file=sys.stderr)
        return USAGE_ERROR
    except OSError as error:  # pragma: no cover - host-level failure
        print(f"cannot run: {error}", file=sys.stderr)
        return USAGE_ERROR


def _retry_policy(args: argparse.Namespace, policy: Any):
    """The run's transport policy: the workspace table, then the flags, clamped to the table.

    Order matters and is the same as every other ceiling here. The repository's ``[retry]``
    table is the promise; ``--retry-*`` may shorten it and cannot lengthen it, because a flag
    that could turn "this repo waits at most twice" into "wait eight times" would make the file
    decorative. ``--no-retry`` is not ``--retry-max-attempts 1`` in disguise: it also turns
    jitter off, so the run that wanted to see the first fault sees it as early as possible.
    """
    from provider_retry import RetryConfigurationError, RetryPolicy, merge_cli

    workspace_policy = RetryPolicy.from_mapping(getattr(policy, "retry", None))
    base = workspace_policy or RetryPolicy()
    retry_on = None
    if getattr(args, "retry_on", None):
        retry_on = tuple(item.strip() for item in str(args.retry_on).split(",") if item.strip())
        if not retry_on:
            raise RetryConfigurationError("--retry-on needs at least one fault class")
    return merge_cli(
        base,
        max_attempts=getattr(args, "retry_max_attempts", None),
        deadline_ms=getattr(args, "retry_deadline_ms", None),
        retry_on=retry_on,
        off=bool(getattr(args, "no_retry", False)),
    )


def format_tool_call_ceiling(value: "int | None") -> str:
    """How the resolved tool-call ceiling reads to a human.

    ``0`` and ``None`` are different policies - "no tool call at all" and "no ceiling" - and the
    loop enforces exactly that difference (``max_tool_calls is not None``), so printing 0 as
    "unlimited" made a dry-run describe a run that would refuse its first tool call. Saying
    ``(none allowed)`` out loud costs one word and removes the ambiguity.
    """
    if value is None:
        return "unlimited"
    if value == 0:
        return "0 (no tool call allowed)"
    return str(value)


def _retry_note(config: Any) -> str:
    """One dry-run line describing what a provider fault may cost this run."""
    retry = getattr(config, "retry", None)
    if retry is None:
        return "retry=off (one provider request per turn)"
    return retry.describe()


def _session_lease_note(config: Any, *, session_dir: str = "") -> str:
    """One dry-run line: could this run actually claim the transcript it means to write?

    A dry run probes the lock for the length of one syscall and drops it again, which
    answers a question no amount of config inspection can: *is another run in that file
    right now*. It is labelled "as of now" because it is a race, not a reservation - the
    load-bearing claim is the one the real run makes, and nothing here holds the file for
    anybody.
    """
    if not getattr(config, "lock_session", True):
        return "session_lease=off (--no-session-lease: the transcript is written unclaimed)"
    if not session_dir:
        return "session_lease=n/a (no --session-dir, so there is no transcript to guard)"
    from session_lease import LeaseError, inspect_lease, lease_path_for

    try:
        status = inspect_lease(lease_path_for(session_dir, config.session_id))
    except (LeaseError, OSError) as error:
        # Reporting "unknown" beats reporting "free": the second is an invitation.
        return f"session_lease=unknown (cannot read {session_dir}: {error})"
    ttl = getattr(config, "session_lease_seconds", 900)
    if status.locked:
        who = status.owner_id or "an unnamed run"
        return (
            f"session_lease=HELD by {who!r} as of now (this run would end with "
            "error_session_busy, exit 7, and write nothing)"
        )
    if status.metadata_readable and status.owner_id:
        return (
            f"session_lease=free (last owner {status.owner_id!r}); will claim for {ttl}s "
            "and renew as the run proceeds"
        )
    return f"session_lease=free; will claim for {ttl}s and renew as the run proceeds"


def _hooks_note(policy: Any, command_hooks: Sequence[Any], *, enabled: bool, plugin_hooks: int = 0) -> str:
    """One line for ``--dry-run``: what the repository declared, and whether it runs.

    The IGNORED case is spelled out on purpose. A repository that ships hooks
    and gets silence would assume they fired; a host that forgot the flag should
    see the gap in the plan, not discover it in an audit diff. Hooks contributed by
    installed bundles are counted in the same number, because the same flag gates them.
    """
    declared = (len(tuple(getattr(policy, "hooks", ()) or ())) if policy is not None else 0) + int(plugin_hooks)
    if declared == 0:
        return "none"
    if not enabled:
        return f"{declared} declared, IGNORED (pass --enable-workspace-hooks)"
    from command_hooks import summarise

    return summarise(command_hooks, enabled=True)


def _parse_mcp_servers(args: argparse.Namespace) -> list[tuple[str, list[str]]]:
    """Parse --mcp-server flags (NAME=COMMAND...) without touching the network."""
    from mcp_client import parse_mcp_flag

    return [parse_mcp_flag(value) for value in getattr(args, "mcp_servers", []) or []]


def _parse_mcp_http_servers(args: argparse.Namespace) -> list[tuple[str, str]]:
    """Parse --mcp-http flags without resolving DNS."""
    from mcp_client import parse_mcp_http_flag

    return [
        parse_mcp_http_flag(value)
        for value in getattr(args, "mcp_http_servers", []) or []
    ]


def _parse_mcp_http_bearer_env(args: argparse.Namespace) -> dict[str, str]:
    """Parse NAME=ENV declarations, keeping the secret out of argv."""
    result: dict[str, str] = {}
    for value in getattr(args, "mcp_http_bearer_env", []) or []:
        name, separator, variable = str(value).partition("=")
        if (
            not separator
            or not name
            or not variable
            or not variable.replace("_", "a").isalnum()
            or variable[0].isdigit()
        ):
            raise ValueError(
                f"--mcp-http-bearer-env expects NAME=ENV_VAR; got {value!r}"
            )
        if name in result:
            raise ValueError(f"--mcp-http-bearer-env declares {name!r} twice")
        result[name] = variable
    return result


def _parse_mcp_oauth_clients(args: argparse.Namespace) -> dict[str, str]:
    """Parse ``NAME=CLIENT_ID`` without reading a token or creating a directory.

    A client id is either a pre-registered opaque identifier or an HTTPS CIMD
    URL.  Only the latter has URL syntax worth validating here; the former is
    left to the authorization server, which must already know it.  In both
    cases whitespace and control characters are rejected so a value cannot
    smuggle a second argument or a header.
    """
    raw_clients = getattr(args, "mcp_oauth_clients", []) or []
    if not raw_clients:
        return {}
    from mcp_oauth import McpOAuthError, validate_cimd_client_id
    result: dict[str, str] = {}
    for value in raw_clients:
        name, separator, client_id = str(value).partition("=")
        if not separator or not name or not client_id:
            raise ValueError(f"--mcp-oauth expects NAME=CLIENT_ID; got {value!r}")
        if name in result:
            raise ValueError(f"--mcp-oauth declares {name!r} twice")
        if len(client_id) > 512 or any(
            ord(character) < 0x20 or character.isspace() for character in client_id
        ):
            raise ValueError(f"--mcp-oauth {name!r}: client id is empty or contains whitespace/control characters")
        if client_id.lower().startswith(("http://", "https://")):
            try:
                client_id = validate_cimd_client_id(client_id)
            except McpOAuthError as error:
                raise ValueError(f"--mcp-oauth {name!r}: {error}") from error
        result[name] = client_id
    return result


def _parse_mcp_oauth_issuers(args: argparse.Namespace) -> dict[str, str]:
    """Parse ``NAME=ISSUER`` and require an exact HTTPS issuer (loopback excepted)."""
    raw_issuers = getattr(args, "mcp_oauth_issuers", []) or []
    if not raw_issuers:
        return {}
    from mcp_oauth import McpOAuthError, validate_issuer
    result: dict[str, str] = {}
    for value in raw_issuers:
        name, separator, issuer = str(value).partition("=")
        if not separator or not name or not issuer:
            raise ValueError(f"--mcp-oauth-issuer expects NAME=ISSUER; got {value!r}")
        if name in result:
            raise ValueError(f"--mcp-oauth-issuer declares {name!r} twice")
        try:
            result[name] = validate_issuer(issuer, allow_loopback_http=True)
        except McpOAuthError as error:
            raise ValueError(f"--mcp-oauth-issuer {name!r}: {error}") from error
    return result


def _parse_mcp_oauth_secret_envs(args: argparse.Namespace) -> dict[str, str]:
    """Parse ``NAME=ENV`` for confidential-client refresh without reading ENV."""
    result: dict[str, str] = {}
    for value in getattr(args, "mcp_oauth_secret_env", []) or []:
        name, separator, variable = str(value).partition("=")
        if (
            not separator
            or not name
            or not variable
            or not variable.replace("_", "a").isalnum()
            or variable[0].isdigit()
        ):
            raise ValueError(
                f"--mcp-oauth-secret-env expects NAME=ENV_VAR; got {value!r}"
            )
        if name in result:
            raise ValueError(f"--mcp-oauth-secret-env declares {name!r} twice")
        result[name] = variable
    return result


def _parse_mcp_oauth_dpop_servers(args: argparse.Namespace) -> set[str]:
    """Parse the repeatable DPoP server list; it carries no key or token."""
    result: set[str] = set()
    for value in getattr(args, "mcp_oauth_dpop", []) or []:
        name = str(value)
        if not name or any(character.isspace() for character in name):
            raise ValueError(
                f"--mcp-oauth-dpop expects a server name; got {value!r}"
            )
        if name in result:
            raise ValueError(f"--mcp-oauth-dpop declares {name!r} twice")
        result.add(name)
    return result


def _mcp_oauth_token_store_path(args: argparse.Namespace) -> str:
    """Normalize the token-store path without touching the filesystem."""
    raw = str(getattr(args, "mcp_oauth_token_store", "") or "").strip()
    if not raw:
        return ""
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ValueError("--mcp-oauth-token-store must be an absolute path")
    return str(path)


def _mcp_task_store_path(args: argparse.Namespace) -> str:
    """The durable task-handle directory, normalized but never created here."""
    value = getattr(args, "mcp_task_store", "")
    # Tests and embedders may pass a mock namespace; only an actual string is
    # a configured path.  Treating a mock as a relative path would make a
    # harmless test double look like an unsafe store location.
    raw = value.strip() if isinstance(value, str) else ""
    if raw:
        path = Path(raw).expanduser()
        if not path.is_absolute():
            raise ValueError("--mcp-task-store must be an absolute path")
        return str(path)
    from mcp_tasks import default_task_store_path

    return str(default_task_store_path())


def _validate_mcp_task_options(args: argparse.Namespace) -> None:
    """Reject an unusable Tasks plan before a dry run can print it as healthy."""
    if not getattr(args, "mcp_tasks", False):
        return
    if getattr(args, "mcp_protocol", "auto") == "legacy":
        raise ValueError(
            "--mcp-tasks requires the modern protocol generation; legacy has no Tasks extension"
        )
    from mcp_tasks import MAX_MAX_POLLS, MAX_POLL_TIMEOUT_MS, MIN_POLL_TIMEOUT_MS

    timeout = getattr(args, "mcp_task_poll_timeout_ms", 300_000)
    if not MIN_POLL_TIMEOUT_MS <= timeout <= MAX_POLL_TIMEOUT_MS:
        raise ValueError(
            "--mcp-task-poll-timeout-ms must be between "
            f"{MIN_POLL_TIMEOUT_MS} and {MAX_POLL_TIMEOUT_MS}"
        )
    polls = getattr(args, "mcp_task_max_polls", 600)
    if not 1 <= polls <= MAX_MAX_POLLS:
        raise ValueError(f"--mcp-task-max-polls must be between 1 and {MAX_MAX_POLLS}")
    _mcp_task_store_path(args)


def _mcp_launch(args: argparse.Namespace) -> tuple[
    list[tuple[str, list[str]]], list[tuple[str, str]], dict[str, Any], Any
]:
    """The servers to start, plus the per-server settings an imported file supplied.

    Returns ``(stdio, http, launch, report)``. ``stdio`` keeps the ``(name, argv)`` shape every
    other caller of the MCP path uses - flags and plugin contributions both produce it - and
    ``http`` carries modern Streamable HTTP endpoints from the file. ``launch`` maps a server
    name to ``{"env", "cwd"}`` for stdio or ``{"headers"}`` for HTTP. Keeping the settings
    separate is deliberate: flag- and plugin-declared servers have neither.

    Two severities, matching :func:`mcp_config.read_document`. A file that cannot be
    *understood* is fatal: a run whose tool list differs silently from the one a reviewer
    approved is worse than no run. A file that describes one server we cannot start (an HTTP
    transport) is a loud warning instead, because that is a limitation of this runtime rather
    than a question about trust, and the other servers in the file are still the operator's.
    """
    from mcp_config import McpImport, McpConfigError, discover, read_document

    requested = str(getattr(args, "mcp_config", "off") or "off")
    servers = _parse_mcp_servers(args)
    if requested == "off":
        return servers, [], {}, None
    workspace = Path(str(getattr(args, "workspace", ".") or ".")).resolve()
    try:
        if requested == "auto":
            report = discover(workspace)
        else:
            found, refused, notes = read_document(workspace / requested, workspace=workspace)
            report = McpImport(servers=found, refused=refused, notes=notes, files=(requested,))
    except (McpConfigError, OSError, ValueError) as error:
        raise ValueError(f"mcp config: {error}") from error
    for why in report.refused:
        print(f"! mcp config: {why}", file=sys.stderr)
    for why in report.notes:
        print(f"- mcp config: {why}", file=sys.stderr)
    imported_http: list[tuple[str, str]] = []
    launch: dict[str, Any] = {}
    for server in report.servers:
        if server.is_http:
            imported_http.append((server.name, server.url))
            launch[server.name] = {"headers": server.headers_mapping}
        else:
            launch[server.name] = {"env": server.env_mapping, "cwd": server.cwd}
    clash = sorted({name for name, _argv in servers} & set(launch))
    if clash:
        raise ValueError(
            "mcp config: " + ", ".join(clash) + " declared by both --mcp-server and the workspace file; "
            "remove one - neither source may shadow the other's environment"
        )
    return (
        [*servers, *[(server.name, list(server.argv)) for server in report.servers if not server.is_http]],
        imported_http,
        launch,
        report,
    )


def _mcp_stance_note(args: argparse.Namespace) -> str:
    """How this run will treat a remote server's requests, in one line.

    Printed even when everything is default, because "off" is the interesting fact: an
    auditor reading a CI log should be able to tell that no MCP server could ask this
    run for anything.
    """
    answers = getattr(args, "mcp_elicit_answers", None)
    if not getattr(args, "mcp_elicit", False):
        elicit = "elicit=off→input_required is declined"
    elif answers:
        elicit = "elicit=on→pre-approved answers only"
    else:
        elicit = "elicit=on→terminal"
    trusted = sorted(set(getattr(args, "mcp_trust_servers", []) or []))
    trusted_tools = sorted(set(getattr(args, "mcp_trust_tools", []) or []))
    oauth_servers = sorted(
        {
            str(value).partition("=")[0]
            for value in getattr(args, "mcp_oauth_clients", []) or []
            if "=" in str(value)
        }
    )
    oauth_issuers = sorted(
        {
            str(value).partition("=")[0]
            for value in getattr(args, "mcp_oauth_issuers", []) or []
            if "=" in str(value)
        }
    )
    oauth_secrets = sorted(
        {
            str(value).partition("=")[0]
            for value in getattr(args, "mcp_oauth_secret_env", []) or []
            if "=" in str(value)
        }
    )
    oauth_dpop = sorted(_parse_mcp_oauth_dpop_servers(args))
    return ", ".join(
        [
            f"protocol={getattr(args, 'mcp_protocol', 'auto')}",
            elicit,
            f"trust={','.join(trusted) if trusted else 'off'}",
            f"trust_tools={','.join(trusted_tools) if trusted_tools else 'off'}",
            f"idempotency_key={getattr(args, 'mcp_idempotency_key_carrier', 'meta')}",
            f"idempotency_header={'on' if getattr(args, 'mcp_idempotency_key_header', False) else 'off'}",
            f"roots={'on' if getattr(args, 'mcp_allow_roots', False) else 'off'}",
            f"sensitive_input={'on' if getattr(args, 'mcp_allow_sensitive_input', False) else 'off'}",
            f"rounds={getattr(args, 'mcp_max_rounds', 3)}",
            f"tasks={'on' if getattr(args, 'mcp_tasks', False) else 'off'}",
            f"task_polls={getattr(args, 'mcp_task_max_polls', 600)}",
            f"network={getattr(args, 'mcp_network', 'denied')}",
            f"filesystem={getattr(args, 'mcp_filesystem', 'unconfined')}",
            f"oauth={','.join(oauth_servers) if oauth_servers else 'off'}",
            f"oauth_issuer={','.join(oauth_issuers) if oauth_issuers else 'discovered'}",
            f"oauth_secret={','.join(oauth_secrets) if oauth_secrets else 'off'}",
            f"oauth_dpop={','.join(oauth_dpop) if oauth_dpop else 'off'}",
        ]
    )


def _mcp_trusted_servers(
    args: Any, servers: Sequence[tuple[str, list[str]]]
) -> set[str]:
    """Return the explicitly trusted server names, rejecting unknown ones.

    A typo must not silently leave a server untrusted when the operator meant
    to trust it, including in a dry-run.  Validation happens before any server
    process is spawned.
    """
    trusted = set(getattr(args, "mcp_trust_servers", []) or []) if args is not None else set()
    known = {name for name, _command in servers}
    unknown = sorted(trusted - known)
    if unknown:
        raise ValueError(
            "mcp: --mcp-trust-server names an unknown server: "
            + ", ".join(repr(name) for name in unknown)
        )
    return trusted


def _mcp_trusted_tools(
    args: Any, servers: Sequence[tuple[str, list[str]]]
) -> set[tuple[str, str]]:
    """Return explicitly trusted ``(server, tool)`` pairs, rejecting typos.

    Tool existence cannot be checked before a server process has answered
    ``tools/list``; it is checked in ``_connect_mcp_clients`` before any spec is
    registered.  The server half and the syntax are checked here, before any
    process is spawned, so a typo cannot silently widen trust to another server.
    """
    raw = (getattr(args, "mcp_trust_tools", []) or []) if args is not None else []
    from mcp_client import parse_mcp_trust_tool

    known = {name for name, _command in servers}
    trusted: set[tuple[str, str]] = set()
    for value in raw:
        try:
            server, tool = parse_mcp_trust_tool(value)
        except ValueError as error:
            raise ValueError(f"mcp: --mcp-trust-tool {value!r}: {error}") from error
        if server not in known:
            raise ValueError(
                f"mcp: --mcp-trust-tool names an unknown server: {server!r}"
            )
        trusted.add((server, tool))
    return trusted


def _mcp_elicitor(args: argparse.Namespace) -> Any:
    """Build the approver that answers MCP input requests, if the operator allowed one."""
    if not getattr(args, "mcp_elicit", False):
        return None
    raw = getattr(args, "mcp_elicit_answers", None)
    if raw:
        from mcp_elicitation import make_answers_elicitor

        try:
            answers = json.loads(raw)
        except json.JSONDecodeError as error:
            raise ValueError(f"--mcp-elicit-answers is not valid JSON: {error}") from error
        if not isinstance(answers, dict):
            raise ValueError("--mcp-elicit-answers must be a JSON object of field names to values")
        return make_answers_elicitor(answers)
    import sys

    from mcp_elicitation import make_terminal_elicitor

    if not sys.stdin or not sys.stdin.isatty():
        # A governed run must never hang waiting for a human who is not there.
        raise ValueError(
            "--mcp-elicit needs a terminal or --mcp-elicit-answers: stdin is not interactive"
        )
    return make_terminal_elicitor()


def _connect_mcp_clients(
    servers: Sequence[tuple[str, list[str]]],
    timeout_ms: int,
    registry: Any,
    args: Any = None,
    launch: dict[str, Any] | None = None,
    http_servers: Sequence[tuple[str, str]] = (),
) -> list[Any]:
    """Connect each MCP server and register its tools (mcp__<server>__<tool>).

    Every tool is mutating-by-default and needs_workspace=False, so the runtime's
    permission gate denies it under 'default' until --allow-tool names it. On any
    failure the servers opened so far are closed before the error propagates.
    """
    from mcp_client import (
        McpHttpClient,
        McpStdioClient,
        mcp_tool_name,
        mcp_tool_specs,
    )

    http_servers = list(http_servers)
    http_server_names = [name for name, _endpoint in http_servers]
    if len(set(http_server_names)) != len(http_server_names):
        raise ValueError("MCP HTTP server names must be unique")
    stdio_server_names = {name for name, _command in servers}
    if stdio_server_names & set(http_server_names):
        raise ValueError("MCP server names must be unique across stdio and HTTP transports")
    known_servers = [
        *servers,
        *[(name, []) for name, _endpoint in http_servers],
    ]
    trusted_servers = _mcp_trusted_servers(args, known_servers)
    trusted_tools = _mcp_trusted_tools(args, known_servers)
    options: dict[str, Any] = {}
    if args is not None:
        options = {
            "protocol": getattr(args, "mcp_protocol", "auto"),
            "elicitor": _mcp_elicitor(args),
            "allow_sensitive_input": bool(getattr(args, "mcp_allow_sensitive_input", False)),
            "allow_roots": bool(getattr(args, "mcp_allow_roots", False)),
            "max_input_rounds": getattr(args, "mcp_max_rounds", 3),
            "idempotency_key_carrier": getattr(
                args, "mcp_idempotency_key_carrier", "meta"
            ),
            "allow_tasks": bool(getattr(args, "mcp_tasks", False)),
            "task_store_path": _mcp_task_store_path(args),
            "task_poll_timeout_ms": getattr(
                args, "mcp_task_poll_timeout_ms", 300_000
            ),
            "task_max_polls": getattr(args, "mcp_task_max_polls", 600),
            "seccomp": getattr(args, "mcp_seccomp", "auto"),
            "network": getattr(args, "mcp_network", "denied"),
            "filesystem": getattr(args, "mcp_filesystem", "unconfined"),
            "workspace_root": Path(args.workspace).resolve(),
        }
    clients: list[Any] = []
    extras = dict(launch or {})

    def register(client: Any, name: str) -> None:
        clients.append(client)
        if client.negotiation:
            print(f"[mcp] {name}: {client.negotiation}", file=sys.stderr)
        try:
            available = set(client.tool_names())
            for server, tool in sorted(trusted_tools):
                if server == name and tool not in available:
                    raise ValueError(
                        f"--mcp-trust-tool names an unknown tool: {server}/{tool}"
                    )
            narrow = {
                mcp_tool_name(server, tool)
                for server, tool in trusted_tools
                if server == name
            }
            for spec in mcp_tool_specs(
                client,
                trust_annotations=name in trusted_servers,
                trusted_tools=narrow,
            ):
                registry.register(spec, replace_existing=False)
        except ValueError as error:
            raise ValueError(f"mcp server {name!r}: cannot register tools: {error}") from error

    try:
        for name, command in servers:
            settings = dict(extras.get(name) or {})
            unknown = sorted(set(settings) - {"env", "cwd"})
            if unknown:
                raise ValueError(f"mcp server {name!r}: unknown launch setting {unknown[0]!r}")
            client = McpStdioClient(name, command, timeout_ms=timeout_ms, **settings, **options)
            client.connect()
            # Register the live client before any validation that can fail, so the
            # outer handler closes this process too, not only the servers opened
            # before it.
            register(client, name)

        if http_servers and args is None:
            raise ValueError("MCP HTTP servers require runtime options")
        if http_servers:
            if getattr(args, "mcp_protocol", "auto") not in ("auto", "modern"):
                raise ValueError("MCP HTTP servers require --mcp-protocol auto or modern")
            if getattr(args, "mcp_network", "denied") != "allowed":
                raise ValueError(
                    "MCP HTTP servers require --mcp-network allowed (explicit network opt-in)"
                )
            bearer_env = _parse_mcp_http_bearer_env(args)
            unknown_bearer = sorted(set(bearer_env) - {name for name, _ in http_servers})
            if unknown_bearer:
                raise ValueError(
                    "--mcp-http-bearer-env names an unknown HTTP server: "
                    + ", ".join(repr(name) for name in unknown_bearer)
                )
            oauth_clients = _parse_mcp_oauth_clients(args)
            oauth_issuers = _parse_mcp_oauth_issuers(args)
            oauth_secrets = _parse_mcp_oauth_secret_envs(args)
            oauth_dpop = _parse_mcp_oauth_dpop_servers(args)
            unknown_oauth = sorted(set(oauth_clients) - {name for name, _ in http_servers})
            if unknown_oauth:
                raise ValueError(
                    "--mcp-oauth names an unknown HTTP server: "
                    + ", ".join(repr(name) for name in unknown_oauth)
                )
            unknown_issuers = sorted(set(oauth_issuers) - set(oauth_clients))
            if unknown_issuers:
                raise ValueError(
                    "--mcp-oauth-issuer requires a matching --mcp-oauth client: "
                    + ", ".join(repr(name) for name in unknown_issuers)
                )
            unknown_secrets = sorted(set(oauth_secrets) - set(oauth_clients))
            if unknown_secrets:
                raise ValueError(
                    "--mcp-oauth-secret-env requires a matching --mcp-oauth client: "
                    + ", ".join(repr(name) for name in unknown_secrets)
                )
            unknown_dpop = sorted(oauth_dpop - set(oauth_clients))
            if unknown_dpop:
                raise ValueError(
                    "--mcp-oauth-dpop requires a matching --mcp-oauth client: "
                    + ", ".join(repr(name) for name in unknown_dpop)
                )
            if oauth_secrets:
                from mcp_oauth import is_cimd_client_id
            for name in sorted(oauth_secrets):
                if is_cimd_client_id(oauth_clients[name]):
                    raise ValueError(
                        f"mcp HTTP server {name!r}: CIMD clients must not use "
                        "--mcp-oauth-secret-env"
                    )
            oauth_store_path = _mcp_oauth_token_store_path(args)
            http_options = {
                "protocol": "modern",
                "elicitor": _mcp_elicitor(args),
                "allow_sensitive_input": bool(getattr(args, "mcp_allow_sensitive_input", False)),
                "allow_roots": bool(getattr(args, "mcp_allow_roots", False)),
                "max_input_rounds": getattr(args, "mcp_max_rounds", 3),
                "idempotency_key_carrier": getattr(
                    args, "mcp_idempotency_key_carrier", "meta"
                ),
                "idempotency_header": bool(
                    getattr(args, "mcp_idempotency_key_header", False)
                ),
                "allow_tasks": bool(getattr(args, "mcp_tasks", False)),
                "task_store_path": _mcp_task_store_path(args),
                "task_poll_timeout_ms": getattr(
                    args, "mcp_task_poll_timeout_ms", 300_000
                ),
                "task_max_polls": getattr(args, "mcp_task_max_polls", 600),
                "network": "allowed",
                "workspace_root": Path(args.workspace).resolve(),
            }
            for name, endpoint in http_servers:
                settings = dict(extras.get(name) or {})
                unknown = sorted(set(settings) - {"headers"})
                if unknown:
                    raise ValueError(
                        f"mcp HTTP server {name!r}: unknown launch setting {unknown[0]!r}"
                    )
                headers = dict(settings.get("headers") or {})
                token = ""
                if name in bearer_env:
                    variable = bearer_env[name]
                    token = os.environ.get(variable, "")
                    if not token:
                        raise ValueError(
                            f"mcp HTTP server {name!r}: environment variable "
                            f"{variable!r} is empty or unset"
                        )
                if token and any(key.lower() == "authorization" for key in headers):
                    raise ValueError(
                        f"mcp HTTP server {name!r}: both a bearer environment variable and "
                        "an Authorization header were supplied; keep one credential source"
                    )
                if name in oauth_clients and (
                    token or any(key.lower() == "authorization" for key in headers)
                ):
                    raise ValueError(
                        f"mcp HTTP server {name!r}: --mcp-oauth cannot be combined with "
                        "a bearer environment variable or an Authorization header; keep "
                        "one credential source"
                    )
                oauth_session = None
                if name in oauth_clients:
                    from mcp_oauth import (
                        McpOAuthSession,
                        OAuthTokenStore,
                        default_token_store_path,
                    )

                    oauth_secret = ""
                    if name in oauth_secrets:
                        variable = oauth_secrets[name]
                        oauth_secret = os.environ.get(variable, "")
                        if not oauth_secret:
                            raise ValueError(
                                f"mcp HTTP server {name!r}: environment variable "
                                f"{variable!r} is empty or unset"
                            )
                    oauth_session = McpOAuthSession(
                        OAuthTokenStore(oauth_store_path or default_token_store_path()),
                        client_id=oauth_clients[name],
                        resource=endpoint,
                        issuer=oauth_issuers.get(name, ""),
                        client_secret=oauth_secret,
                        dpop=name in oauth_dpop,
                        timeout_ms=timeout_ms,
                    )
                client = McpHttpClient(
                    name,
                    endpoint,
                    timeout_ms=timeout_ms,
                    bearer_token=token,
                    headers=headers,
                    oauth_session=oauth_session,
                    **http_options,
                )
                client.connect()
                register(client, name)
    except ValueError as error:
        for client in clients:
            client.close()
        raise ValueError(f"mcp: {error}") from error
    return clients


# ---------------------------------------------------------------------------------------
# The steps of `_run()`, in the order it calls them. Each step either returns what the next
# steps need or raises RunConfigurationError; none of them prints a configuration error
# itself, so the order of stderr lines is exactly the order of the calls in `_run()`.
# ---------------------------------------------------------------------------------------


def _read_prompt(args: argparse.Namespace) -> str:
    """The task text from --prompt, the product `agent TASK` positional, or --prompt-file.

    Returns an empty string when there is none; `_run()` reports that, because its message
    is a usage hint rather than a configuration error.
    """
    prompt = args.prompt
    # Product `agent TASK` lands as args.task after the product_path weld keeps it
    # as a trailing positional that argparse bound on the agent subparser — but the
    # weld re-parses as `run`, so the task is rewritten to --prompt up front. The
    # getattr below is the belt for any future weld that leaves the attribute.
    task = getattr(args, "task", "") or ""
    if task and not prompt:
        prompt = task
    if args.prompt_file:
        if args.prompt_file == "-":
            prompt = sys.stdin.read()
        else:
            prompt = Path(args.prompt_file).read_text(encoding="utf-8")
    if args.probe_sidecar and not prompt.strip():
        prompt = "Reply with OK"
    if not prompt.strip():
        # Minimal interaction: a bare `agent` on a TTY asks once instead of dumping
        # usage. Non-TTY (CI, pipes) stays a hard usage error so scripts never hang.
        if sys.stdin and sys.stdin.isatty() and not args.prompt_file:
            try:
                prompt = input(f"{PROG_NAME}> ").rstrip("\n")
            except EOFError:
                prompt = ""
    return prompt


def _resolve_mcp_servers(
    args: argparse.Namespace, plugins: Any, definition: Any
) -> tuple[list[tuple[str, list[str]]], list[tuple[str, str]], dict[str, Any], Any]:
    """``(stdio, http, launch, report)``: MCP servers from flags, config and plugins.

    Nothing is started here; `_run()` connects them only once it knows the run is real.
    """
    _validate_mcp_task_options(args)
    mcp_http = _parse_mcp_http_servers(args)
    config_requested = str(getattr(args, "mcp_config", "off") or "off") != "off"
    if (
        args.mcp_servers
        or mcp_http
        or config_requested
        or (plugins and plugins.mcp_servers)
    ) and definition is not None:
        # An agent-definition run fixes its tool subset by definition; silently
        # adding MCP tools to that subset would widen the declared policy.
        raise ValueError(
            "--mcp-server/--mcp-http/--mcp-config cannot be combined with an "
            "agent-definition run (its tool subset is fixed by the agent's definition); "
            "run without --agent to expose MCP tools on the main loop"
        )
    mcp_servers: list[tuple[str, list[str]]] = []
    mcp_launch: dict[str, Any] = {}
    mcp_report = None
    if args.mcp_servers or mcp_http or config_requested:
        mcp_servers, imported_http, mcp_launch, mcp_report = _mcp_launch(args)
        mcp_http = [*mcp_http, *imported_http]
    for server in (plugins.mcp_servers if plugins else ()):
        # A bundle's server enters the same list as an operator's flag, so it inherits the
        # whole rule set that comes with it: mutating by default, denied until named, and
        # closed on SIGTERM. Nothing here lets a plugin register a tool directly.
        mcp_servers.append((str(server["name"]), [str(server["command"]), *[str(a) for a in server.get("args") or ()]]))
    http_names = {name for name, _endpoint in mcp_http}
    if len(http_names) != len(mcp_http):
        raise ValueError("mcp: --mcp-http declares the same server name more than once")
    clash = sorted({name for name, _argv in mcp_servers} & http_names)
    if clash:
        raise ValueError(
            "mcp: " + ", ".join(clash) + " declared by both --mcp-http and another server source"
        )
    if mcp_http:
        # Dry-run is a plan, not a promise: refuse a plan whose HTTP servers
        # could never connect, instead of printing a healthy-looking note.
        if getattr(args, "mcp_network", "denied") != "allowed":
            raise ValueError(
                "MCP HTTP servers require --mcp-network allowed (explicit network opt-in)"
            )
        if getattr(args, "mcp_protocol", "auto") not in ("auto", "modern"):
            raise ValueError("MCP HTTP servers require --mcp-protocol auto or modern")
        bearer_env = _parse_mcp_http_bearer_env(args)
        unknown_bearer = sorted(set(bearer_env) - http_names)
        if unknown_bearer:
            raise ValueError(
                "--mcp-http-bearer-env names an unknown HTTP server: "
                + ", ".join(repr(name) for name in unknown_bearer)
            )
        oauth_clients = _parse_mcp_oauth_clients(args)
        oauth_issuers = _parse_mcp_oauth_issuers(args)
        oauth_secrets = _parse_mcp_oauth_secret_envs(args)
        oauth_dpop = _parse_mcp_oauth_dpop_servers(args)
        unknown_oauth = sorted(set(oauth_clients) - http_names)
        if unknown_oauth:
            raise ValueError(
                "--mcp-oauth names an unknown HTTP server: "
                + ", ".join(repr(name) for name in unknown_oauth)
            )
        unknown_issuers = sorted(set(oauth_issuers) - set(oauth_clients))
        if unknown_issuers:
            raise ValueError(
                "--mcp-oauth-issuer requires a matching --mcp-oauth client: "
                + ", ".join(repr(name) for name in unknown_issuers)
            )
        unknown_secrets = sorted(set(oauth_secrets) - set(oauth_clients))
        if unknown_secrets:
            raise ValueError(
                "--mcp-oauth-secret-env requires a matching --mcp-oauth client: "
                + ", ".join(repr(name) for name in unknown_secrets)
            )
        unknown_dpop = sorted(oauth_dpop - set(oauth_clients))
        if unknown_dpop:
            raise ValueError(
                "--mcp-oauth-dpop requires a matching --mcp-oauth client: "
                + ", ".join(repr(name) for name in unknown_dpop)
            )
        if oauth_secrets:
            from mcp_oauth import is_cimd_client_id
        for name in sorted(oauth_secrets):
            if is_cimd_client_id(oauth_clients[name]):
                raise ValueError(
                    f"mcp HTTP server {name!r}: CIMD clients must not use "
                    "--mcp-oauth-secret-env"
                )
        for name in sorted(oauth_clients):
            if name in bearer_env:
                raise ValueError(
                    f"mcp HTTP server {name!r}: --mcp-oauth cannot be combined with "
                    "--mcp-http-bearer-env; keep one credential source"
                )
            settings = dict(mcp_launch.get(name) or {})
            headers = dict(settings.get("headers") or {})
            if any(str(key).lower() == "authorization" for key in headers):
                raise ValueError(
                    f"mcp HTTP server {name!r}: --mcp-oauth cannot be combined with "
                    "an Authorization header; keep one credential source"
                )
        _mcp_oauth_token_store_path(args)
    return mcp_servers, mcp_http, mcp_launch, mcp_report


def _setup_notes(
    args: argparse.Namespace,
    *,
    policy: Any,
    prompt_setup: PromptSetup,
    workspace_agents: tuple[Any, ...],
    hooks: HookSetup,
    plugins: Any,
    mcp_servers: list[tuple[str, list[str]]],
    mcp_http_servers: list[tuple[str, str]],
    mcp_report: Any,
) -> dict[str, str]:
    """One human-readable line per configuration source, keyed as `_print_dry_run()` takes them."""
    context = prompt_setup.context
    skills = prompt_setup.skills
    if args.no_policy_file:
        policy_note = "none (--no-policy-file)"
    elif policy is not None:
        policy_note = (
            f"{policy.source} schema={policy.schema_version} revision={policy.revision or 'none'} "
            f"mode={policy.permission_mode or 'default'} "
            f"deny={','.join(policy.deny_tools) or 'none'} "
            f"read_only={bool(policy.read_only)} budget={policy.max_budget_usd or 'none'} "
            f"max_turns={policy.max_turns or 'none'} halt_on_denial={bool(policy.halt_on_denial)}"
        )
    else:
        policy_note = "none"
    if context is not None:
        context_note = f"{context.name} ({len(context.text)} chars from {context.path})" + (" [truncated]" if context.truncated else "")
    elif args.no_project_context and not args.context_file:
        context_note = "off (--no-project-context)"
    else:
        context_note = "off (no AGENTS.md in the workspace)"
    workspace_agents_note = ",".join(agent.name for agent in workspace_agents) or "none"
    hooks_note = _hooks_note(
        policy, hooks.command_hooks, enabled=args.enable_workspace_hooks, plugin_hooks=hooks.plugin_hook_count
    )
    skills_note = (f"{len(skills)} package(s): " + ", ".join(skill.name for skill in skills)) if skills else "none"
    if args.no_plugins:
        plugin_note = "off (--no-plugins)"
    elif plugins is not None and plugins.audit:
        plugin_note = (
            f"{len(plugins.audit)} bundle(s): "
            + ", ".join(f"{item['name']}@{item['version']} ({item['content_digest'][7:19]})" for item in plugins.audit)
        )
    else:
        plugin_note = "none (.northstar/plugins is empty)"
    if mcp_servers or mcp_http_servers:
        entries = [f"{name}={' '.join(command)}" for name, command in mcp_servers]
        entries.extend(
            f"http:{name}={redact_http_url(endpoint)}"
            for name, endpoint in mcp_http_servers
        )
        listed = ", ".join(entries)
        note = _mcp_stance_note(args)
        if mcp_report is not None:
            note += f"; config {mcp_report.summary()}"
        mcp_note = f"{listed} ({note})"
    else:
        mcp_note = "off"
    return {
        "policy_note": policy_note,
        "hooks_note": hooks_note,
        "context_note": context_note,
        "memory_note": prompt_setup.memory_note,
        "workspace_agents_note": workspace_agents_note,
        "skills_note": skills_note,
        "plugin_note": plugin_note,
        "mcp_note": mcp_note,
    }


def _stream_events(args: argparse.Namespace, runtime: Any, store: Any, prompt: str) -> int:
    """Run the prompt, print every event as it arrives, then the one-line summary; return the exit code."""
    if args.resume_from:
        resume = store.transcript(args.resume_from, require_integrity=True)
    else:
        resume = store.transcript(args.resume, require_integrity=True) if args.resume else None
    exit_code = 0
    result = None
    stream_open = False
    args._verification_summaries = []
    for event in runtime.run(prompt, resume=resume):
        if args.json:
            print(json.dumps(event_to_dict(event), ensure_ascii=False, sort_keys=True))
        else:
            _print_event(event, quiet=args.quiet, stream_open=stream_open)
        # The assistant event that follows its own deltas must not print the same
        # text a second time; the one that does not must print it normally. Tracking
        # "did the previous event stream" is the whole rule, and it lives here rather
        # than in the printer so the printer stays a pure function of one event.
        stream_open = type(event).__name__ == "StreamDelta"
        if type(event).__name__ == "SystemMessage" and event.subtype == "verification":
            args._verification_summaries.append(dict(event.data or {}))
        if isinstance(event, ResultMessage):
            result = event
            args._terminal_subtype = event.subtype
            exit_code = EXIT_CODES.get(event.subtype, 1)
    if args.trace:
        print(runtime.tracer.tree())
    # --quiet suppresses the narration, not the result: a script wrapping the
    # CLI still gets exactly one line to parse, including the session id.
    if result is not None and not args.json:
        report = runtime.last_report
        tool_calls = len(report.tool_calls) if report is not None else 0
        print(
            f"\n[{result.subtype}] turns={result.num_turns} tool_calls={tool_calls} "
            f"cost=${result.total_cost_usd:.6f}"
            + (" (pricing estimated)" if result.pricing_estimated else "")
            + f" session={result.session_id}"
        )
        # A run that ended in error must say why; the summary line alone is a
        # dead end for whoever is reading a CI log.
        for message in result.errors:
            print(f"  ! {message}", file=sys.stderr)
        for denial in result.permission_denials:
            name = denial.get("tool", "?") if isinstance(denial, dict) else getattr(denial, "tool", "?")
            print(f"  ! refused: {name}", file=sys.stderr)
    return exit_code


def _load_runtime_journal() -> tuple[Any, Any]:
    """Import the durable-run writer without making it a hard dependency.

    Prefer the installed module (both components can live in site-packages),
    then fall back to the sibling checkout used by the monorepo and tests.
    """
    import sys as _sys

    try:
        from runtime_journal import RuntimeJournal, RuntimeJournalError
        return RuntimeJournal, RuntimeJournalError
    except ImportError as installed_error:
        component = Path(__file__).resolve().parents[1] / "northstar-durable-run"
        if not component.is_dir():
            raise RunConfigurationError(
                "northstar-durable-run is not installed; install that component "
                "to use --durable-dir"
            ) from installed_error
        if str(component) not in _sys.path:
            _sys.path.insert(0, str(component))
        try:
            from runtime_journal import RuntimeJournal, RuntimeJournalError
        except ImportError as error:
            raise RunConfigurationError(
                f"northstar-durable-run could not be loaded: {error}"
            ) from error
    return RuntimeJournal, RuntimeJournalError


def _run(args: argparse.Namespace) -> int:
    from agents import builtin_registry
    from loop import AgentRuntime, RuntimeConfig, RuntimeConfigurationError
    from tools import ToolLimits, build_code_registry, build_default_registry

    try:
        args.model = resolve_model(args.provider, args.model)
    except ValueError as error:
        raise RunConfigurationError(str(error)) from error

    args._reviewed_skill_digests = None
    if args.require_skill_lock:
        from skill_check import run_lock_status
        from skill_audit import load_lock, lock_path_for

        lock_path = lock_path_for(args.workspace)
        pins = load_lock(lock_path)["skills"] if lock_path.exists() else {}
        args._reviewed_skill_digests = {
            key: str(value.get("digest", "")) if isinstance(value, dict) else ""
            for key, value in pins.items()
        }
        locked, detail = run_lock_status(args.workspace)
        if not locked:
            raise RunConfigurationError(f"skill review is required and failed: {detail}")

    prompt = _read_prompt(args)
    if not prompt.strip():
        print(
            "no prompt: pass a task string, --prompt, --prompt-file, or --probe-sidecar "
            "(on a TTY, bare `agent` also reads one line)",
            file=sys.stderr,
        )
        return USAGE_ERROR

    registry = (
        build_code_registry()
        if getattr(args, "command", "") == "code"
        else build_default_registry()
    )
    agents = builtin_registry()
    plugins = load_plugins(args, registry)
    workspace_agents = load_workspace_agents(args, agents, registry, plugins)
    policy = load_policy(args, registry, agents)
    hooks = load_hooks(args, policy, plugins, registry)
    postconditions = load_postconditions(args, policy)

    mode = resolve_permission_mode(args, policy, plugins)
    # `acceptEdits` is a product default, not an explicit operator override.
    # Apply it only after workspace policy and plugins have had the chance to
    # tighten the run to plan mode.
    if bool(getattr(args, "_code_default_accept_edits", False)) and mode == "default":
        mode = "acceptEdits"
    allowed, denied = resolve_tool_access(args, registry, policy, plugins)
    definition, registry, allowed = resolve_agent(args, policy, agents, registry, allowed)
    try:
        mcp_servers, mcp_http_servers, mcp_launch, mcp_report = _resolve_mcp_servers(
            args, plugins, definition
        )
    except ValueError as error:
        raise RunConfigurationError(str(error)) from error
    try:
        known_mcp_servers = [
            *mcp_servers,
            *[(name, []) for name, _endpoint in mcp_http_servers],
        ]
        _mcp_trusted_servers(args, known_mcp_servers)
        _mcp_trusted_tools(args, known_mcp_servers)
    except ValueError as error:
        raise RunConfigurationError(str(error)) from error
    ceilings = resolve_ceilings(args, definition, policy, plugins)

    try:
        from provider_retry import RetryConfigurationError

        retry_policy = _retry_policy(args, policy)
    except RetryConfigurationError as error:
        raise RunConfigurationError(str(error)) from error
    config_kwargs: dict[str, Any] = {
        "retry": retry_policy,
        "model": (definition.model if definition and definition.model else args.model),
        "max_turns": ceilings.max_turns,
        "max_tool_calls": ceilings.max_tool_calls,
        "max_budget_usd": ceilings.max_budget_usd,
        "permission_mode": definition.permission_mode if definition else mode,
        "allowed_tools": allowed,
        "disallowed_tools": denied,
        "workspace": args.workspace,
        "max_output_tokens": args.max_output_tokens,
        "compaction_threshold_tokens": ceilings.compaction_threshold or None,
        "compaction_keep_messages": args.compaction_keep_messages,
        "max_subagent_depth": args.max_subagent_depth,
        "allow_nested_delegation": args.allow_nested_delegation,
        "halt_on_denial": ceilings.halt_on_denial,
        "tool_limits": ToolLimits(
            # The agent's own governance is unwritable unless a human explicitly
            # says otherwise for this run (see tools.ToolLimits for why).
            protected_prefixes=(".git",) if args.allow_policy_writes else (".git", ".northstar"),
            memory_viewers=tuple(getattr(args, "memory_viewer", ()) or ()),
        ),
        "record_tool_output_in_session": not args.redact_tool_output,
        "redact_session_content": args.redact_session_content,
        "stream": args.stream,
        "verification_commands": tuple(getattr(args, "checks", ()) or ()),
        "require_verification": bool(getattr(args, "_code_requires_verification", False)),
        "code_phase_machine": getattr(args, "_code_phase_machine", None),
    }
    if args.dataflow_policy:
        try:
            from dataflow_policy import DataflowPolicy, DataflowPolicyError

            if args.dataflow_policy == "default":
                config_kwargs["dataflow_policy"] = DataflowPolicy.default()
            elif args.dataflow_policy == "camel":
                config_kwargs["dataflow_policy"] = DataflowPolicy.camel_default()
            elif args.dataflow_policy == "camel-strict":
                config_kwargs["dataflow_policy"] = DataflowPolicy.camel_strict()
            else:
                config_kwargs["dataflow_policy"] = DataflowPolicy.from_toml_file(args.dataflow_policy)
        except (DataflowPolicyError, OSError) as error:
            raise RunConfigurationError(f"invalid dataflow policy: {error}") from error
    if postconditions:
        config_kwargs["postconditions"] = postconditions
    if args.run_id:
        config_kwargs["run_id"] = args.run_id
    if getattr(args, "durable_dir", None):
        config_kwargs["durable_dir"] = args.durable_dir
        config_kwargs["durable_lease_seconds"] = int(args.durable_lease_seconds)
        config_kwargs["durable_resume"] = bool(args.resume)
        config_kwargs["resume_retry_ambiguous"] = bool(
            getattr(args, "resume_retry_ambiguous", False)
        )
        config_kwargs["resume_retry_tools"] = tuple(
            getattr(args, "resume_retry_tool", ()) or ()
        )
        approval_secret_file = getattr(args, "resume_approval_secret_file", "")
        if approval_secret_file:
            try:
                secret = Path(approval_secret_file).read_text(encoding="utf-8").strip()
            except OSError as error:
                raise RunConfigurationError(
                    f"cannot read resume approval secret file {approval_secret_file!r}: "
                    f"{error}"
                ) from error
            if len(secret.encode("utf-8")) < 16:
                raise RunConfigurationError(
                    "resume approval secret file must contain at least 16 bytes"
                )
            config_kwargs["resume_approval_secret"] = secret
        tokens: list[str] = []
        for token_file in getattr(args, "resume_approval_token_file", ()) or ():
            try:
                text = Path(token_file).read_text(encoding="utf-8")
            except OSError as error:
                raise RunConfigurationError(
                    f"cannot read resume approval token file {token_file!r}: {error}"
                ) from error
            for line in text.splitlines():
                token = line.strip()
                if token:
                    tokens.append(token)
        if tokens:
            config_kwargs["resume_approval_tokens"] = tuple(tokens)
    if policy is not None and policy.revision:
        config_kwargs["policy_revision"] = policy.revision
    if definition:
        config_kwargs["agent"] = definition.name
        config_kwargs["allow_delegation"] = definition.allow_delegation and args.max_subagent_depth > 0
    prompt_setup = compose_system_prompt(args, definition, policy, plugins)
    config_kwargs["skill_digests"] = prompt_setup.skill_digests
    if prompt_setup.system_prompt is not None:
        config_kwargs["system_prompt"] = prompt_setup.system_prompt
    if getattr(args, "command", "") == "code":
        from code_task import append_code_protocol
        from loop import DEFAULT_SYSTEM_PROMPT

        config_kwargs["system_prompt"] = append_code_protocol(
            str(config_kwargs.get("system_prompt", DEFAULT_SYSTEM_PROMPT)),
            checks=tuple(getattr(args, "checks", ()) or ()),
            plan_only=bool(getattr(args, "plan_only", False)),
        )
    if args.sidecar_socket:
        config_kwargs["sidecar_socket"] = args.sidecar_socket
        config_kwargs["sidecar_timeout_ms"] = args.sidecar_timeout_ms
    if args.egress_socket:
        config_kwargs["egress_socket"] = args.egress_socket
        config_kwargs["egress_timeout_ms"] = args.egress_timeout_ms
    egress_target_scope = resolve_egress_target_scope(args.egress_targets, policy)
    if egress_target_scope is not None:
        config_kwargs["egress_target_scope"] = egress_target_scope
    config_kwargs["shell_backend"] = getattr(args, "sandbox", "auto") or "auto"
    config_kwargs["shell_seccomp"] = getattr(args, "seccomp", "auto") or "auto"
    config_kwargs["shell_capdrop"] = getattr(args, "capdrop", "on") or "on"
    config_kwargs["shell_landlock"] = getattr(args, "landlock", "auto") or "auto"
    config_kwargs["shell_aggregate_resource_scope"] = getattr(args, "shell_aggregate_resource_scope", "off") or "off"
    config_kwargs["parallel_tools"] = int(getattr(args, "parallel_tools", 1) or 1)
    if getattr(args, "run_evidence_dir", ""):
        config_kwargs["evidence_dir"] = args.run_evidence_dir
        config_kwargs["evidence_required"] = bool(getattr(args, "require_evidence", False))
    elif getattr(args, "require_evidence", False):
        raise RunConfigurationError("--require-evidence needs --run-evidence-dir")

    validate_session_flags(args, ceilings)
    session = resolve_session(args, ceilings)
    config_kwargs.update(session.config_updates)
    try:
        config = RuntimeConfig(**config_kwargs)
    except RuntimeConfigurationError as error:
        raise RunConfigurationError(str(error)) from error

    notes = _setup_notes(
        args,
        policy=policy,
        prompt_setup=prompt_setup,
        workspace_agents=workspace_agents,
        hooks=hooks,
        plugins=plugins,
        mcp_servers=mcp_servers,
        mcp_http_servers=mcp_http_servers,
        mcp_report=mcp_report,
    )

    provider = _build_provider(args)
    step_journal = None
    if config.durable_dir is not None:
        RuntimeJournal, RuntimeJournalError = _load_runtime_journal()
        if config.durable_parent is not None:
            from resume_planner import ResumeConflictError
            from runtime_journal import verify_checkpoint_binding

            try:
                verify_checkpoint_binding(
                    config.durable_dir,
                    run_id=config.durable_parent["parent_run_id"],
                    sequence=config.durable_parent["parent_sequence"],
                    head_digest=config.durable_parent["parent_head_digest"],
                )
            except Exception as error:  # noqa: BLE001 - a fork must not guess
                raise ResumeConflictError(
                    f"parent journal does not match the checkpoint binding: "
                    f"{type(error).__name__}: {error}"
                ) from error

        try:
            step_journal = RuntimeJournal.for_runtime(
                config.durable_dir,
                run_id=str(config.run_id),
                session_id=session.store.session_id,
                workspace=config.workspace or ".",
                parent_run_id=(
                    config.durable_parent.get("parent_run_id")
                    if config.durable_parent is not None
                    else None
                ),
                lease_ttl_seconds=config.durable_lease_seconds,
            )
        except (RuntimeJournalError, ValueError, OSError) as error:
            raise RunConfigurationError(
                f"durable journal could not be configured: {error}"
            ) from error
    inherited_dataflow = None
    if config.dataflow_policy is not None and prompt_setup.memory_audience:
        from dataflow_policy import SessionDataflow

        inherited_dataflow = SessionDataflow.from_memory_audience(
            config.dataflow_policy, prompt_setup.memory_audience
        )
    runtime = AgentRuntime(
        provider=provider,
        config=config,
        tools=registry,
        sessions=session.store,
        agents=agents,
        hooks=hooks.registry,
        budget=session.resume_budget,
        dataflow=inherited_dataflow,
        step_journal=step_journal,
    )

    if args.show_pricing:
        print(json.dumps(runtime.pricing(), indent=2, sort_keys=True))
        return 0
    if args.dry_run:
        # Never constructs the provider and never connects MCP servers:
        # configuration is validated above, so a healthy configuration prints a
        # plan and exits 0 before any request or child process.
        return _print_dry_run(args, runtime, **notes)
    if args.probe_sidecar:
        if args.provider == "anthropic":
            sdk_ok, message = _check_anthropic_sdk()
            if not sdk_ok:
                print(message, file=sys.stderr)
                return USAGE_ERROR
        if runtime.sidecar is None:
            print("--probe-sidecar needs --sidecar-socket", file=sys.stderr)
            return USAGE_ERROR
        probe = runtime.sidecar.probe()
        print(json.dumps(probe.as_dict(), indent=2, sort_keys=True))
        return 0 if probe.ok else 1

    # Connect MCP servers only now (never for --dry-run/--show-pricing/--probe):
    # each remote tool lands in the run's registry as a mutating-by-default
    # mcp__<server>__<tool> spec and still crosses the permission gate and hooks.
    mcp_clients: list[Any] = []
    if mcp_servers or mcp_http_servers:
        try:
            mcp_clients = _connect_mcp_clients(
                mcp_servers,
                args.mcp_timeout_ms,
                registry,
                args,
                mcp_launch,
                mcp_http_servers,
            )
        except ValueError as error:
            raise RunConfigurationError(str(error)) from error
    try:
        return _stream_events(args, runtime, session.store, prompt)
    finally:
        for client in mcp_clients:
            client.close()


def _print_event(event: Any, *, quiet: bool = False, stream_open: bool = False) -> None:
    """Render one event for a human terminal.

    ``stream_open`` means "the text of this assistant turn has already been printed as it
    arrived", so the assembled message closes the line instead of repeating it. It is
    passed in rather than remembered here so this function stays stateless.
    """
    kind = type(event).__name__
    if kind == "StreamDelta":
        if not quiet:
            sys.stdout.write(event.text)
            sys.stdout.flush()
        return
    if quiet and kind != "ResultMessage":
        return
    if kind == "SystemMessage":
        if event.subtype == "init":
            print(f"· session {event.data.get('session_id')} provider={event.data.get('provider')} model={event.data.get('model')}")
            print(f"· tools {', '.join(event.data.get('tools', ()))}")
            print(f"· permission_mode={event.data.get('permission_mode')} sidecar={'on' if event.data.get('sidecar') else 'off'}")
        elif event.subtype == "compact_boundary":
            print(f"· compacted {event.data.get('dropped_messages')} message(s): {event.data.get('tokens_before')} -> {event.data.get('tokens_after')} est. tokens")
        elif event.content:
            print(f"· {event.content}")
        return
    if kind == "AssistantMessage":
        for block in event.content:
            name = type(block).__name__
            if name == "TextBlock" and block.text:
                if stream_open:
                    # End the line the last delta left open; do not re-print the text.
                    print()
                    stream_open = False
                else:
                    print(block.text)
            elif name == "ToolUseBlock":
                print(f"→ {block.name} {json.dumps(block.input, ensure_ascii=False, sort_keys=True)[:160]}")
        return
    if kind == "UserMessage":
        for block in event.content:
            if type(block).__name__ == "ToolResultBlock":
                if getattr(block, "synthetic", False):
                    marker = "interrupted"
                else:
                    marker = "error" if block.is_error else "ok"
                text = " ".join(block.display_text().split())
                print(f"← {marker}: {text[:160]}" + ("..." if len(text) > 160 else ""))
        return
    if kind == "ResultMessage":
        return


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess in tests
    raise SystemExit(main())
