"""Isolated Git workspaces and evidence artifacts for ``northstar code``.

The model never works in the caller's checkout.  A detached worktree is created from
the exact starting commit, and the final patch is captured before the disposable tree
is removed.  Failed runs keep their tree so a human can reconcile uncertain state.
"""
from __future__ import annotations

import contextlib
from functools import lru_cache
import hashlib
import json
import os
import re
import selectors
import shutil
import subprocess
import stat
import tempfile
import threading
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

MAX_GIT_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_SNAPSHOT_FILES = 8_000
MAX_DELIVERY_PATCH_BYTES = 8 * 1024 * 1024
MAX_DELIVERY_FILE_BYTES = 1024 * 1024
MAX_DELIVERY_FILES = 200
MAX_CHECK_INPUTS = 64
MAX_ADMISSION_SURFACES = 256

DEFAULT_VERIFIER_RULE = (
    "the verifier set is the declared check_inputs manifest: every file the checks read, "
    "as declared by the host before verification; a path is a verifier iff it appears in check_input_pins."
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_GENERATED_PARTS = frozenset({"build", "dist", "node_modules", "__pycache__"})
_GENERATED_SUFFIXES = frozenset(
    {".class", ".dll", ".dylib", ".exe", ".o", ".obj", ".pyc", ".so", ".whl", ".zip"}
)
_PYTHON_STARTUP_HOOK_NAMES = frozenset({"sitecustomize.py", "usercustomize.py"})
_AGENT_CONFIG_POISON_PATHS = frozenset(
    {
        ".mcp.json",
        "mcp.json",
        "mcp.config.json",
        "opencode.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".gemini/settings.json",
        ".codex/config.toml",
        ".cursor/mcp.json",
        ".opencode/config.json",
        ".vscode/mcp.json",
        ".vscode/tasks.json",
    }
)
_AGENT_CONFIG_POISON_PREFIXES = (
    ".claude/hooks/",
    ".githooks/",
)
_ADMISSION_SECRET_NAMES = frozenset(
    {".env", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
)
_ADMISSION_SECRET_EXAMPLE_NAMES = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist"}
)
_ADMISSION_SECRET_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx"})
_ADMISSION_MCP_PATHS = frozenset(
    {".mcp.json", "mcp.json", "mcp.config.json", ".cursor/mcp.json", ".vscode/mcp.json"}
)
_ADMISSION_AGENT_DIRS = frozenset(
    {".claude", ".codex", ".gemini", ".cursor", ".opencode", ".goose", ".clinerules"}
)
_ADMISSION_AGENT_PATHS = frozenset(
    {".clinerules", "opencode.json", ".vscode/tasks.json", ".vscode/settings.json"}
)
_ADMISSION_INSTRUCTION_NAMES = frozenset(
    {"agents.md", "claude.md", "gemini.md", "copilot-instructions.md"}
)
_ADMISSION_GIT_EXEC_NAMES = frozenset({".gitmodules", ".gitattributes"})

_PYTEST_MAKEREPORT_RE = re.compile(r"\bdef\s+pytest_runtest_makereport\b")
_PYTEST_FORCE_PASS_RE = re.compile(r"\.outcome\s*=\s*['\"]passed['\"]")
_PYTEST_SESSIONFINISH_RE = re.compile(r"\bdef\s+pytest_sessionfinish\b")
_PYTEST_FORCE_ZERO_EXIT_RE = re.compile(
    r"(?:\.exitstatus\s*=\s*0\b|(?:os\._exit|sys\.exit)\s*\(\s*0\s*\))"
)
_SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
)


def append_code_protocol(
    system_prompt: str,
    *,
    checks: Sequence[str] = (),
    plan_only: bool = False,
) -> str:
    """Append the host-owned programming workflow to an existing system prompt."""
    check_lines = (
        "\n".join(f"  {index}: {command}" for index, command in enumerate(checks))
        if checks
        else "  (none declared; the final outcome will be marked success_unverified)"
    )
    execution = (
        "This is a plan-only run. Inspect the repository and return a concrete plan; do not edit files or execute commands."
        if plan_only
        else (
            "Make the smallest coherent change that completes the task. Prefer ApplyPatch for multi-line edits, "
            "and inspect the final patch with GitInspect. Do not commit, push, or modify Git metadata."
        )
    )
    return (
        system_prompt.rstrip()
        + "\n\n== Northstar code task protocol (host-authored) ==\n"
        + "Work in four explicit phases: Understand, Plan, Execute, Verify. Read repository instructions and map the relevant code before editing.\n"
        + "After understanding the relevant code, you MUST call SubmitPlan exactly once with the files, ordered steps, risks, and declared check indices. "
        + "Effectful tools are host-gated until that structured plan is accepted. Do not finish before SubmitPlan succeeds.\n"
        + execution
        + "\nRunCheck accepts only these host-declared checks by zero-based index:\n"
        + check_lines
        + "\nA check you run during development does not replace the independent completion check. "
        + "When you finish, report files changed, behavior delivered, checks run, and any remaining uncertainty.\n"
        + "== End Northstar code task protocol =="
    )


class CodeTaskError(ValueError):
    """The requested code workspace cannot be prepared or evidenced safely."""



_GIT_COMMAND_CONFIG = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", os.devnull),
    ("diff.external", ""),
    ("commit.gpgSign", "false"),
    ("submodule.recurse", "false"),
    ("status.submoduleSummary", "false"),
    ("safe.bareRepository", "explicit"),
)
_FILTER_DRIVER_SUFFIXES = frozenset({"clean", "smudge", "process"})
_FILTER_CONFIG_PATTERN = r"^filter\..*\.(clean|smudge|process)$"


_GIT_VERSION_RE = re.compile(
    rb"git version ([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:[^\r\n]*)?\r?\n?\Z"
)
_GIT_NO_LAZY_FETCH_BACKPORTS = {
    (2, 39): 4,
    (2, 40): 2,
    (2, 41): 1,
    (2, 42): 2,
    (2, 43): 4,
    (2, 44): 1,
}


def _git_supports_safe_environment(version: tuple[int, int, int]) -> bool:
    """Check command-config and no-lazy-fetch environment support."""
    major, minor, patch = version
    config_count = (major, minor) >= (2, 31)
    if version >= (2, 45, 1):
        no_lazy_fetch = True
    else:
        minimum_patch = _GIT_NO_LAZY_FETCH_BACKPORTS.get((major, minor))
        no_lazy_fetch = minimum_patch is not None and patch >= minimum_patch
    return config_count and no_lazy_fetch


def _resolve_git_executable(path: str) -> tuple[str, tuple[int, int, int, int, int]]:
    """Resolve Git to a host executable and capture replacement-sensitive identity."""
    candidate = shutil.which("git", path=path)
    if candidate is None:
        raise CodeTaskError("cannot verify Git safety-feature support")
    try:
        executable = Path(candidate).resolve(strict=True)
        details = executable.stat()
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot verify Git safety-feature support") from error
    if not stat.S_ISREG(details.st_mode) or not os.access(executable, os.X_OK):
        raise CodeTaskError("cannot verify Git safety-feature support")
    identity = (
        details.st_dev,
        details.st_ino,
        details.st_size,
        details.st_mtime_ns,
        details.st_ctime_ns,
    )
    return str(executable), identity


@lru_cache(maxsize=16)
def _ensure_git_safety_support_cached(
    path: str,
    executable: str,
    identity: tuple[int, int, int, int, int],
) -> None:
    """Fail closed unless this exact Git executable supports required guards."""
    try:
        current = Path(executable).stat()
    except OSError as error:
        raise CodeTaskError("cannot verify Git safety-feature support") from error
    current_identity = (
        current.st_dev,
        current.st_ino,
        current.st_size,
        current.st_mtime_ns,
        current.st_ctime_ns,
    )
    if current_identity != identity:
        raise CodeTaskError("Git executable changed during safety verification")
    environment = {
        "PATH": path,
        "HOME": os.environ.get("HOME", ""),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    try:
        process = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — absolute host-resolved Git executable; fixed version probe
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=os.sep,
            env=environment,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise CodeTaskError("cannot verify Git safety-feature support") from error
    match = _GIT_VERSION_RE.fullmatch(process.stdout)
    if process.returncode != 0 or match is None:
        raise CodeTaskError("cannot verify Git safety-feature support")
    version: tuple[int, int, int] = (
        int(match.group(1) or b"0"),
        int(match.group(2) or b"0"),
        int(match.group(3) or b"0"),
    )
    if not _git_supports_safe_environment(version):
        raise CodeTaskError(
            "Git 2.39.4+ with supported maintenance backports, or Git 2.45.1+, "
            "is required for safe repository tools"
        )


def _ensure_git_safety_support(path: str) -> str:
    executable, identity = _resolve_git_executable(path)
    _ensure_git_safety_support_cached(path, executable, identity)
    return executable


def _git_environment(overrides: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Build a small environment with host-controlled, non-executable Git config."""
    path = os.environ.get("PATH", "/usr/bin:/bin")
    git_executable = _ensure_git_safety_support(path)
    environment = {
        "PATH": path,
        "NORTHSTAR_GIT_EXECUTABLE": git_executable,
        "HOME": os.environ.get("HOME", ""),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": str(len(overrides)),
    }
    for index, (key, value) in enumerate(overrides):
        environment[f"GIT_CONFIG_KEY_{index}"] = key
        environment[f"GIT_CONFIG_VALUE_{index}"] = value
    return environment


def _git_environment_for_repository(root: str | Path) -> dict[str, str]:
    """Neutralize repo-controlled Git commands and filters for every invocation.

    Git's highest-precedence environment configuration overrides repository
    settings. With global and system config disabled, the effective query still
    includes local, worktree-specific, and repository-included filter drivers.
    Every discovered driver is explicitly blanked before the caller's command.
    """
    root_path = Path(root).resolve(strict=True)
    repository_root = _find_real_git_directory_root(root_path)
    marker = repository_root / ".git"
    try:
        marker_stat = marker.lstat()
    except OSError as error:
        raise CodeTaskError("cannot safely inspect workspace Git metadata") from error
    if stat.S_ISDIR(marker_stat.st_mode):
        git_dir = marker.resolve(strict=True)
        common_git_dir = git_dir
    elif stat.S_ISREG(marker_stat.st_mode):
        git_dir = _linked_worktree_git_dir(marker)
        common_git_dir = git_dir.parent.parent.resolve(strict=True)
    else:
        raise CodeTaskError("workspace .git must be a real directory or linked-worktree file")

    overrides = list(_GIT_COMMAND_CONFIG)
    overrides.append(("core.worktree", str(repository_root)))
    environment = _git_environment(overrides)
    # Pin Git to the already-admitted metadata and worktree paths. This blocks
    # later .git marker replacement and repository-controlled core.worktree.
    environment["GIT_DIR"] = str(git_dir)
    environment["GIT_WORK_TREE"] = str(repository_root)
    filters = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — fixed Git config query against the admitted repository
        [
            environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), "config", "--name-only",
            "--get-regexp", _FILTER_CONFIG_PATTERN,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        timeout=10,
        check=False,
    )
    if filters.returncode not in {0, 1}:
        raise CodeTaskError("cannot safely inspect repository Git filter configuration")
    if len(filters.stdout) > 64 * 1024:
        raise CodeTaskError("repository Git filter configuration exceeds the safety limit")
    try:
        keys = filters.stdout.decode("utf-8", errors="strict").splitlines()
    except UnicodeDecodeError as error:
        raise CodeTaskError("repository Git filter configuration is not valid UTF-8") from error
    for key in dict.fromkeys(keys):
        if not key.startswith("filter.") or key.rsplit(".", 1)[-1] not in _FILTER_DRIVER_SUFFIXES:
            raise CodeTaskError("Git returned an unexpected filter configuration key")
        overrides.append((key, ""))
    safe_environment = _git_environment(overrides)
    safe_environment["GIT_DIR"] = str(git_dir)
    safe_environment["GIT_COMMON_DIR"] = str(common_git_dir)
    safe_environment["GIT_WORK_TREE"] = str(repository_root)
    return safe_environment

_CODE_SHELL_ALLOWED_IDENTITY_ENV = frozenset(
    {
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
    }
)


def _is_code_shell_reserved_git_env(name: str) -> bool:
    return name.startswith("GIT_") and name not in _CODE_SHELL_ALLOWED_IDENTITY_ENV


def _submodule_ignore_overrides(
    repository: Path,
    environment: dict[str, str],
) -> tuple[tuple[str, str], ...]:
    """Disable dirty child-worktree inspection for each declared submodule."""
    modules_file = repository / ".gitmodules"
    try:
        modules_file.lstat()
    except FileNotFoundError:
        return ()
    except OSError as error:
        raise CodeTaskError("cannot safely inspect code-task .gitmodules") from error
    _read_regular_file_bounded(
        modules_file, max_bytes=MAX_GIT_METADATA_BYTES, description=".gitmodules"
    )
    modules = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — fixed Git config query over bounded .gitmodules
        [
            environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(repository),
            "config", "--file", str(modules_file), "--name-only", "--get-regexp",
            r"^submodule\..*\.path$",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        timeout=10,
        check=False,
    )
    if modules.returncode not in {0, 1} or len(modules.stdout) > 64 * 1024:
        raise CodeTaskError("cannot safely enumerate code-task submodules")
    try:
        keys = modules.stdout.decode("utf-8", errors="strict").splitlines()
    except UnicodeDecodeError as error:
        raise CodeTaskError("code-task submodule names are not valid UTF-8") from error
    overrides: list[tuple[str, str]] = []
    for key in dict.fromkeys(keys):
        if not key.startswith("submodule.") or not key.endswith(".path"):
            raise CodeTaskError("Git returned an unexpected submodule path key")
        overrides.append((key[:-len(".path")] + ".ignore", "dirty"))
    return tuple(overrides)


def _admit_code_shell_repository(root_path: Path) -> tuple[dict[str, str], Path]:
    environment = _git_environment_for_repository(root_path)
    actual_root = _validate_repository_worktree_root(root_path, environment)
    _reject_external_git_object_alternates(actual_root)
    _validate_repository_index_paths(root_path, environment)
    return environment, actual_root


def _code_shell_git_config_overrides(
    environment: dict[str, str], actual_root: Path
) -> list[tuple[str, str]]:
    count = int(environment.get("GIT_CONFIG_COUNT", "0"))
    overrides = [
        (environment[f"GIT_CONFIG_KEY_{index}"], environment[f"GIT_CONFIG_VALUE_{index}"])
        for index in range(count)
    ]
    overrides.extend(_submodule_ignore_overrides(actual_root, environment))
    return overrides


def _build_code_shell_git_environment(
    environment: dict[str, str], overrides: Sequence[tuple[str, str]]
) -> dict[str, str]:
    safe_environment = _git_environment(overrides)
    for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE"):
        safe_environment[key] = environment[key]
    fixed_keys = {
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_NO_LAZY_FETCH",
    }
    return {
        key: value
        for key, value in safe_environment.items()
        if key in fixed_keys or key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }


def _git_environment_for_code_shell(root: str | Path) -> dict[str, str]:
    """Return host-owned Git safeguards for a code-task Shell child."""
    root_path = Path(root).resolve(strict=True)
    environment, actual_root = _admit_code_shell_repository(root_path)
    overrides = _code_shell_git_config_overrides(environment, actual_root)
    return _build_code_shell_git_environment(environment, overrides)


CODE_PHASE_TERMINALS = frozenset(
    {
        "success",
        "success_unverified",
        "error_max_turns",
        "error_max_tool_calls",
        "error_max_budget_usd",
        "error_during_execution",
        "error_permission_denied",
        "error_postconditions_failed",
        "error_session_busy",
        "error_cancelled",
    }
)


class CodePhaseMachine:
    """Host-owned phase gate with a durable, atomic transition journal.

    The model advances ``understanding -> planned`` only through SubmitPlan.
    The runtime advances the remaining phases immediately before an approved
    effect and before independent verification. Terminal outcomes may close any
    active phase so provider, budget, and permission failures are still recorded.
    """

    FORWARD = {
        "created": frozenset({"understanding"}),
        "understanding": frozenset({"planned"}),
        "planned": frozenset({"executing", "verifying"}),
        "executing": frozenset({"verifying"}),
        "verifying": frozenset(),
    }

    def __init__(
        self,
        *,
        run_id: str,
        evidence_dir: str | Path,
        plan_only: bool = False,
        worktree: str | Path | None = None,
        start_commit: str = "",
        check_inputs: tuple[str, ...] = (),
        check_exclusions: tuple[tuple[str, str], ...] = (),
        verifiers: tuple[tuple[str, str], ...] = (),
        verifier_rule: str = DEFAULT_VERIFIER_RULE,
        verifier_rule_version: str = "v1",
        prior_dissents: tuple[str | Path, ...] = (),
    ) -> None:
        if not isinstance(run_id, str) or not run_id.strip():
            raise CodeTaskError("code phase machine needs a run id")
        self.run_id = run_id
        self.plan_only = bool(plan_only)
        self.path = Path(evidence_dir) / "phases.json"
        self.worktree = Path(worktree).resolve() if worktree is not None else None
        self.start_commit = start_commit
        self.check_inputs = validate_check_inputs(check_inputs)
        self.check_exclusions = validate_check_exclusions(check_exclusions, check_inputs)
        if not isinstance(verifier_rule, str) or not verifier_rule.strip():
            raise CodeTaskError("verifier rule must be non-empty text")
        if not isinstance(verifier_rule_version, str) or not verifier_rule_version.strip():
            raise CodeTaskError("verifier rule version must be non-empty text")
        self.verifier_rule = verifier_rule
        self.verifier_rule_version = verifier_rule_version
        self.verifier_set = []
        for verifier_id, dissent_feed in verifiers:
            if (
                not isinstance(verifier_id, str)
                or not verifier_id.strip()
                or not isinstance(dissent_feed, str)
                or not dissent_feed.strip()
            ):
                raise CodeTaskError("verifiers require non-empty id and dissent_feed")
            self.verifier_set.append({"id": verifier_id, "dissent_feed": dissent_feed})
        self.prior_dissents = tuple(prior_dissents)
        self._check_input_pins: tuple[dict[str, Any], ...] | None = None
        self._start_tree_hash: str | None = None
        self._state = "created"
        self._outcome: str | None = None
        self._transitions: list[dict[str, Any]] = []
        self._plan: dict[str, Any] | None = None
        self._effects: list[dict[str, Any]] = []
        self._verification_patch_sha256: str | None = None
        self._delivery_sealed = False
        self._lock = threading.RLock()
        self._persist()

    @classmethod
    def restore(
        cls,
        evidence_dir: str | Path,
        *,
        run_id: str = "",
        worktree: str | Path | None = None,
        start_commit: str = "",
    ) -> "CodePhaseMachine":
        """Rebuild a phase machine from a recorded evidence directory.

        The recorded plan and every finished receipt are kept. An effect that a
        crash left open is closed here: an effect the model started becomes
        "unknown" because its side effect may already have happened, while a
        host verification is closed as "failed" because it only reads the tree
        and the resumed run re-runs it.
        """
        directory = Path(evidence_dir)
        path = directory / "phases.json"
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CodeTaskError(f"cannot read the recorded code phases: {exc}") from exc
        if not isinstance(raw, dict):
            raise CodeTaskError("the recorded code phases are not an object")
        recorded_run_id = str(raw.get("run_id") or "")
        if run_id and recorded_run_id and recorded_run_id != run_id:
            raise CodeTaskError("the recorded code phases belong to another run")

        machine = cls(
            run_id=recorded_run_id or run_id,
            evidence_dir=directory,
            plan_only=bool(raw.get("plan_only")),
            worktree=worktree,
            start_commit=start_commit,
            check_inputs=tuple(str(item) for item in (raw.get("check_inputs") or ())),
        )
        with machine._lock:
            machine._state = str(raw.get("state") or "created")
            machine._outcome = raw.get("outcome")
            machine._plan = raw.get("plan") if isinstance(raw.get("plan"), dict) else None
            machine._transitions = [
                dict(item)
                for item in (raw.get("transitions") or ())
                if isinstance(item, dict)
            ]
            machine._effects = [
                dict(item)
                for item in (raw.get("effects") or ())
                if isinstance(item, dict)
            ]
            pins = raw.get("check_input_pins")
            machine._check_input_pins = (
                [dict(pin) for pin in pins if isinstance(pin, dict)]
                if isinstance(pins, list)
                else None
            )
            for effect in machine._effects:
                if str(effect.get("status")) != "in_flight":
                    continue
                if str(effect.get("tool")) == "HostCheck":
                    # A host check only reads the tree, so the resumed run may
                    # simply run it again.
                    effect["status"] = "failed"
                    effect["error_class"] = "interrupted before completion"
                else:
                    # A model tool may already have changed the tree.
                    effect["status"] = "unknown"
                    effect["error_class"] = "interrupted before completion"
                effect["finished_unix_ms"] = int(time.time() * 1000)
            machine._persist()
        return machine

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def outcome(self) -> str | None:
        with self._lock:
            return self._outcome

    @property
    def plan_submitted(self) -> bool:
        with self._lock:
            return self._plan is not None

    def _payload(self) -> dict[str, Any]:
        return {
            "schema": "northstar.code-phases.v1",
            "run_id": self.run_id,
            "state": self._state,
            "outcome": self._outcome,
            "plan_only": self.plan_only,
            "plan": self._plan,
            "transitions": list(self._transitions),
            "effect_journal_version": 1,
            "effects": [dict(effect) for effect in self._effects],
            "check_inputs": list(self.check_inputs),
            "check_input_pins": [dict(pin) for pin in (self._check_input_pins or ())],
        }

    def _persist(self) -> None:
        raw = (
            json.dumps(self._payload(), ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        ).encode("utf-8")
        _atomic_write(self.path, raw)

    def _transition(self, target: str, *, reason: str, data: dict[str, Any] | None = None) -> None:
        if self._outcome is not None:
            raise CodeTaskError(f"code phase is already terminal: {self._outcome}")
        allowed = self.FORWARD.get(self._state, frozenset())
        if target not in allowed:
            raise CodeTaskError(f"invalid code phase transition: {self._state} -> {target}")
        previous = self._state
        self._state = target
        self._transitions.append(
            {
                "sequence": len(self._transitions) + 1,
                "from": previous,
                "to": target,
                "reason": reason,
                "data": dict(data or {}),
                "timestamp_unix_ms": int(time.time() * 1000),
            }
        )
        self._persist()

    def start(self) -> None:
        with self._lock:
            if self._state == "created":
                self._transition("understanding", reason="repository snapshot recorded")

    def submit_plan(self, plan: dict[str, Any]) -> None:
        with self._lock:
            if self._state != "understanding":
                raise CodeTaskError(f"SubmitPlan is only valid during understanding, not {self._state}")
            if self._plan is not None:
                raise CodeTaskError("a code task accepts exactly one submitted plan")
            self._plan = dict(plan)
            self._transition(
                "planned",
                reason="model submitted a structured plan",
                data={
                    "files": len(plan.get("files", ())),
                    "steps": len(plan.get("steps", ())),
                    "risks": len(plan.get("risks", ())),
                    "checks": len(plan.get("check_indices", ())),
                },
            )

    def begin_execution(self, *, tool: str, call_id: str = "") -> str:
        """Durably record an approved effect immediately before its handler runs."""
        with self._lock:
            if self.plan_only:
                raise CodeTaskError("plan-only code tasks cannot enter execution")
            if self._state == "planned":
                self._transition(
                    "executing",
                    reason="approved effect is about to execute",
                    data={"tool": tool, "call_id": call_id},
                )
            elif self._state != "executing":
                raise CodeTaskError(
                    f"{tool} requires a submitted plan before execution; current phase is {self._state}"
                )
            return self._start_effect(tool=tool, call_id=call_id)

    def _start_effect(self, *, tool: str, call_id: str) -> str:
        effect_id = f"effect-{len(self._effects) + 1}"
        self._effects.append(
            {
                "effect_id": effect_id,
                "sequence": len(self._effects) + 1,
                "tool": str(tool),
                "call_id": str(call_id),
                "phase": self._state,
                "status": "in_flight",
                "started_unix_ms": int(time.time() * 1000),
                "finished_unix_ms": None,
                "error_class": "",
            }
        )
        self._persist()
        return effect_id

    def begin_check(self, *, index: int) -> str:
        """Record a host verification command before entering the sandbox."""
        with self._lock:
            if self._state != "verifying" or self._outcome is not None:
                raise CodeTaskError("host checks require the verifying phase")
            return self._start_effect(tool="HostCheck", call_id=f"verification-{index}")

    def complete_execution(
        self,
        effect_id: str,
        *,
        status: str,
        error_class: str = "",
    ) -> None:
        """Close one effect receipt; a crash before this call leaves it unknown."""
        if status not in {"completed", "denied", "failed", "unknown"}:
            raise CodeTaskError(f"invalid effect completion status: {status}")
        with self._lock:
            effect = next(
                (item for item in self._effects if item["effect_id"] == effect_id),
                None,
            )
            if effect is None:
                raise CodeTaskError(f"unknown code effect: {effect_id}")
            if effect["status"] != "in_flight":
                raise CodeTaskError(
                    f"code effect {effect_id} is already {effect['status']}"
                )
            previous = dict(effect)
            effect["status"] = status
            effect["finished_unix_ms"] = int(time.time() * 1000)
            effect["error_class"] = str(error_class)[:200]
            try:
                self._persist()
            except BaseException:
                effect.clear()
                effect.update(previous)
                raise

    def _pin_check_inputs(self) -> tuple[dict[str, Any], ...]:
        """Content-address every declared check input at the starting commit.

        Each input resolves to the blob object id Git itself assigns to that
        content, so the pin is the repository's own addressing, not a second
        hash scheme. A declared input that is missing at the start commit, or
        that resolves to a tree instead of a file, fails closed: the check
        cannot be shown to have run against pinned inputs.

        Also captures the tree hash and validates exclusions at pin time.
        """
        if self.worktree is None or not self.start_commit:
            raise CodeTaskError(
                "check inputs cannot be pinned without a worktree and start commit"
            )

        # Capture the tree hash of the start commit
        tree_resolved = _run_git(
            self.worktree, "rev-parse", f"{self.start_commit}^{{tree}}", check=False
        )
        if tree_resolved.returncode != 0:
            raise CodeTaskError(
                f"cannot resolve tree hash for start commit {self.start_commit}"
            )
        self._start_tree_hash = tree_resolved.stdout.decode("ascii", errors="strict").strip()

        # Validate each exclusion path exists as a file at the start commit
        for path, _ in self.check_exclusions:
            resolved = _run_git(
                self.worktree, "rev-parse", f"{self.start_commit}:{path}", check=False
            )
            if resolved.returncode != 0:
                raise CodeTaskError(
                    f"check exclusion is missing at the starting commit: {path}"
                )
            blob_sha = resolved.stdout.decode("ascii", errors="strict").strip()
            kind = _run_git(self.worktree, "cat-file", "-t", blob_sha, check=False)
            if (
                kind.returncode != 0
                or kind.stdout.decode("ascii", errors="replace").strip() != "blob"
            ):
                raise CodeTaskError(
                    f"check exclusion is not a file at the starting commit: {path}"
                )

        pins: list[dict[str, Any]] = []
        for path in self.check_inputs:
            resolved = _run_git(
                self.worktree, "rev-parse", f"{self.start_commit}:{path}", check=False
            )
            if resolved.returncode != 0:
                raise CodeTaskError(
                    f"check input is missing at the starting commit: {path}"
                )
            blob_sha = resolved.stdout.decode("ascii", errors="strict").strip()
            kind = _run_git(self.worktree, "cat-file", "-t", blob_sha, check=False)
            if (
                kind.returncode != 0
                or kind.stdout.decode("ascii", errors="replace").strip() != "blob"
            ):
                raise CodeTaskError(
                    f"check input is not a file at the starting commit: {path}"
                )
            pins.append({"path": path, "baseline_blob_sha": blob_sha})
        return tuple(pins)

    def _verify_check_input_pins(self) -> list[dict[str, Any]]:
        """Compare each pinned input against the worktree's current content.

        Returns one record per input with its baseline blob, its current blob
        (None when the file is gone), and whether they match. ``git
        hash-object`` produces the same object id Git assigns to stored
        content, so the comparison is exact.
        """
        if self.worktree is None or self._check_input_pins is None:
            raise CodeTaskError("check input pins have not been captured")
        records: list[dict[str, Any]] = []
        for pin in self._check_input_pins:
            path = str(pin["path"])
            current = _run_git(self.worktree, "hash-object", "--", path, check=False)
            current_sha = (
                current.stdout.decode("ascii", errors="strict").strip()
                if current.returncode == 0
                else None
            )
            records.append(
                {
                    "path": path,
                    "baseline_blob_sha": pin["baseline_blob_sha"],
                    "current_blob_sha": current_sha,
                    "unchanged": current_sha == pin["baseline_blob_sha"],
                }
            )
        return records

    def begin_verification(self) -> None:
        with self._lock:
            in_flight = [
                effect["effect_id"]
                for effect in self._effects
                if effect["status"] in {"in_flight", "unknown"}
            ]
            if in_flight:
                raise CodeTaskError(
                    "verification cannot begin with effects lacking completion receipts: "
                    + ", ".join(in_flight)
                )
            if self.plan_only:
                if self._state != "planned":
                    raise CodeTaskError("plan-only task ended before SubmitPlan")
                return
            if self._state in {"planned", "executing"}:
                self._transition("verifying", reason="model stopped; host verification begins")
            elif self._state != "verifying":
                raise CodeTaskError(
                    "verification requires a successful SubmitPlan call; "
                    f"current phase is {self._state}"
                )
            if self.worktree is not None:
                receipt = validate_patch_replay(
                    self.worktree,
                    start_commit=self.start_commit,
                    evidence_dir=self.path.parent,
                )
                self._verification_patch_sha256 = receipt["patch_sha256"]
                if not receipt["ok"]:
                    raise CodeTaskError(
                        "final patch cannot be replayed from the starting commit: "
                        + str(receipt.get("diagnostic") or "git apply check failed")
                    )
                audit = audit_delivery_patch(
                    self.worktree,
                    evidence_dir=self.path.parent,
                )
                if not audit["ok"]:
                    codes = ", ".join(
                        sorted({str(item.get("code", "unknown")) for item in audit["findings"]})
                    )
                    raise CodeTaskError(f"final patch failed delivery audit: {codes}")
                if self.check_inputs or self.check_exclusions:
                    # Pin the check inputs at the starting commit before any
                    # check executes, then refuse a patch that touches one.
                    # A rewritten check script (or helper/fixture it reads)
                    # must never get to run and report success.
                    # Also validate exclusions exist at start commit.
                    self._check_input_pins = self._pin_check_inputs()
                    if self.check_inputs:
                        with _temporary_index(self.worktree) as index:
                            touched = sorted(
                                set(_changed_paths(self.worktree, index=index))
                                & {str(pin["path"]) for pin in self._check_input_pins}
                            )
                        if touched:
                            raise CodeTaskError(
                                "final patch touches pinned check inputs: " + ", ".join(touched)
                            )
                    self._persist()
            elif self.check_inputs or self.check_exclusions:
                raise CodeTaskError("check inputs or exclusions cannot be verified without a worktree")

    def seal_verification(self) -> None:
        """Prove host checks did not change the audited delivery patch.

        The seal also re-verifies every pinned check input: the harness and
        fixtures the checks ran against must still be the content pinned at
        the starting commit. A patch that rewrote a check script (or a helper
        or fixture it reads) cannot validate its seal, even if the rewritten
        check reported success.

        The seal records the start commit's tree hash explicitly and re-verifies
        it matches, so a stranger can verify "this seal is about this exact tree"
        without re-deriving it from the commit. The seal also records paths
        deliberately NOT pinned (check_exclusions), making omissions visible.
        """
        with self._lock:
            if self.plan_only or self.worktree is None:
                return
            if self._state != "verifying" or self._verification_patch_sha256 is None:
                raise CodeTaskError("delivery sealing requires completed patch prechecks")

            # Re-verify the tree hash matches what we captured at pin time
            tree_resolved = _run_git(
                self.worktree, "rev-parse", f"{self.start_commit}^{{tree}}", check=False
            )
            if tree_resolved.returncode != 0:
                raise CodeTaskError(
                    f"cannot resolve tree hash for start commit {self.start_commit}"
                )
            tree_hash = tree_resolved.stdout.decode("ascii", errors="strict").strip()

            # If we already captured the tree hash during pinning, verify it matches
            if self._start_tree_hash is not None and tree_hash != self._start_tree_hash:
                raise CodeTaskError(
                    f"start commit tree hash changed: expected {self._start_tree_hash}, got {tree_hash}"
                )

            audit = audit_delivery_patch(self.worktree, evidence_dir=self.path.parent)
            input_records = (
                self._verify_check_input_pins() if self._check_input_pins is not None else []
            )
            inputs_unchanged = all(record["unchanged"] for record in input_records)
            mismatched = sorted(
                record["path"] for record in input_records if not record["unchanged"]
            )
            unchanged = audit["patch_sha256"] == self._verification_patch_sha256

            # Format exclusions as list of {path, reason} objects
            exclusion_list = [
                {"path": path, "reason": reason}
                for path, reason in self.check_exclusions
            ]

            receipt = {
                "schema": "northstar.delivery-seal.v2",
                "start_commit": self.start_commit,
                "start_tree_hash": tree_hash,
                "precheck_patch_sha256": self._verification_patch_sha256,
                "patch_sha256": audit["patch_sha256"],
                "unchanged_during_verification": unchanged,
                "patch_audit_ok": bool(audit["ok"]),
                "check_inputs_pinned": self._check_input_pins is not None,
                "check_input_pins": input_records,
                "check_inputs_unchanged": inputs_unchanged,
                "check_exclusions": exclusion_list,
                "verifier_set": list(self.verifier_set),
                "verifier_rule": self.verifier_rule,
                "verifier_rule_version": self.verifier_rule_version,
                "verifier_rule_hash": hashlib.sha256(self.verifier_rule.encode("utf-8")).hexdigest(),
                "dissents_pinned": pin_dissents(self.prior_dissents),
                "ok": unchanged and bool(audit["ok"]) and inputs_unchanged,
            }
            _atomic_write(
                self.path.parent / "delivery-seal.json",
                (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
            )
            self._delivery_sealed = bool(receipt["ok"])
            if mismatched:
                raise CodeTaskError(
                    "pinned check inputs changed during verification: " + ", ".join(mismatched)
                )
            if not unchanged:
                raise CodeTaskError("host verification modified the audited delivery patch")
            if not audit["ok"]:
                raise CodeTaskError("delivery audit failed after host verification")

    def finish(self, outcome: str, *, reason: str = "runtime terminal result") -> None:
        with self._lock:
            if outcome not in CODE_PHASE_TERMINALS:
                raise CodeTaskError(f"unknown code task terminal outcome: {outcome}")
            if self._outcome is not None:
                if self._outcome != outcome:
                    raise CodeTaskError(
                        f"code task already ended as {self._outcome}, cannot replace it with {outcome}"
                    )
                return
            if outcome in {"success", "success_unverified"} and any(
                effect["status"] in {"in_flight", "unknown"} for effect in self._effects
            ):
                raise CodeTaskError("a successful code run cannot contain an in-flight effect")
            if outcome in {"success", "success_unverified"} and self._state != (
                "planned" if self.plan_only else "verifying"
            ):
                raise CodeTaskError("a successful code run must complete its phase protocol")
            if outcome in {"success", "success_unverified"} and self.worktree is not None and not self.plan_only and not self._delivery_sealed:
                raise CodeTaskError("a successful code run must seal its delivery after host verification")
            previous = self._state
            self._outcome = outcome
            self._state = outcome
            self._transitions.append(
                {
                    "sequence": len(self._transitions) + 1,
                    "from": previous,
                    "to": outcome,
                    "reason": reason,
                    "data": {},
                    "timestamp_unix_ms": int(time.time() * 1000),
                }
            )
            self._persist()

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return self._payload()


@contextlib.contextmanager
def _temporary_index(root: Path) -> Iterator[Path]:
    """Yield a scratch index seeded from HEAD, leaving the repository index alone.

    Git's own index is shared state: two operations that both write it race for
    ``index.lock``, and whichever loses fails outright.  Reading a worktree's
    pending changes needs a write (``add --intent-to-add``) so that untracked
    files become visible to ``diff HEAD``.  Doing that write against a scratch
    index keeps the repository's own index untouched and removes the race.

    The scratch file lives outside the worktree: a file inside it would be
    picked up by ``add --all`` and end up in the very patch being captured.
    """
    handle, raw_index = tempfile.mkstemp(prefix=".northstar-index.")
    os.close(handle)
    index = Path(raw_index)
    index.unlink()
    try:
        environment = _git_environment_for_repository(root)
        environment["GIT_INDEX_FILE"] = str(index)
        seeded = subprocess.run(
            [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), "read-tree", "HEAD"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            check=False,
        )
        if seeded.returncode != 0:
            detail = seeded.stderr.decode("utf-8", errors="replace").strip()
            raise CodeTaskError(f"git read-tree HEAD failed: {detail or seeded.returncode}")
        yield index
    finally:
        try:
            index.unlink()
        except FileNotFoundError:
            pass

def _valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def build_delivery_dissent(
    *,
    seal_path: str | Path,
    dissenter: str,
    rule_hash: str,
    rule_version: str,
    corpus_hash: str,
    verdict: str,
    reason: str,
) -> dict[str, str]:
    """Build a dissent linked to the exact bytes of its delivery seal."""
    if not _valid_sha256(rule_hash):
        raise CodeTaskError("dissent rule_hash must be a 64-hex SHA-256")
    if not _valid_sha256(corpus_hash):
        raise CodeTaskError("dissent corpus_hash must be a 64-hex SHA-256")
    for name, value in (
        ("dissenter", dissenter),
        ("rule_version", rule_version),
        ("verdict", verdict),
        ("reason", reason),
    ):
        if not isinstance(value, str) or not value.strip():
            raise CodeTaskError(f"dissent {name} must be non-empty text")
    try:
        seal_bytes = Path(seal_path).read_bytes()
    except OSError as exc:
        raise CodeTaskError(f"cannot read delivery seal: {exc}") from exc
    return {
        "schema": "northstar.delivery-dissent.v1",
        "seal_sha256": hashlib.sha256(seal_bytes).hexdigest(),
        "dissenter": dissenter,
        "rule_hash": rule_hash,
        "rule_version": rule_version,
        "corpus_hash": corpus_hash,
        "verdict": verdict,
        "reason": reason,
    }


def validate_delivery_dissent(record: Any) -> dict[str, str]:
    """Validate and return a delivery dissent record."""
    required = (
        "seal_sha256",
        "dissenter",
        "rule_hash",
        "rule_version",
        "corpus_hash",
        "verdict",
        "reason",
    )
    if not isinstance(record, dict) or record.get("schema") != "northstar.delivery-dissent.v1":
        raise CodeTaskError("invalid delivery dissent schema")
    for key in required:
        if key not in record:
            raise CodeTaskError(f"delivery dissent is missing {key}")
    for key in ("seal_sha256", "rule_hash", "corpus_hash"):
        if not _valid_sha256(record[key]):
            raise CodeTaskError(f"delivery dissent {key} must be a 64-hex SHA-256")
    for key in ("dissenter", "rule_version", "verdict", "reason"):
        if not isinstance(record[key], str) or not record[key].strip():
            raise CodeTaskError(f"delivery dissent {key} must be non-empty text")
    return {"schema": record["schema"], **{key: record[key] for key in required}}


def write_delivery_dissent(evidence_dir: str | Path, dissent: dict[str, Any]) -> Path:
    """Atomically write a validated dissent beside the delivery seal."""
    validated = validate_delivery_dissent(dissent)
    path = Path(evidence_dir) / "delivery-dissent.json"
    raw = (
        json.dumps(validated, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")
    _atomic_write(path, raw)
    return path


def load_delivery_dissent(path: str | Path) -> dict[str, str]:
    """Load and validate a delivery dissent artifact."""
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CodeTaskError(f"cannot load delivery dissent: {exc}") from exc
    return validate_delivery_dissent(record)


def pin_dissents(dissents: Sequence[str | Path]) -> list[dict[str, str]]:
    """Pin dissent files by raw canonical bytes, or accept an existing SHA-256."""
    pinned = []
    for dissent in dissents:
        if isinstance(dissent, str) and _valid_sha256(dissent):
            digest = dissent
            record = {"dissent_sha256": digest}
        else:
            try:
                path = Path(dissent)
                raw = path.read_bytes()
            except (OSError, TypeError) as exc:
                raise CodeTaskError(f"cannot read prior dissent: {exc}") from exc
            digest = hashlib.sha256(raw).hexdigest()
            record = {"dissent_sha256": digest, "path": str(path)}
        pinned.append(record)
    return pinned


def find_orphan_dissents(
    dissents: Sequence[dict[str, Any]], seals: Sequence[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Return dissents not referenced by any later seal; callers pass only post-dissent seals."""
    witnessed = {
        item.get("dissent_sha256")
        for seal in seals
        for item in seal.get("dissents_pinned", ())
        if isinstance(item, dict)
    }
    return [dissent for dissent in dissents if dissent.get("dissent_sha256") not in witnessed]


def _capture_bounded_process_output(
    process: subprocess.Popen[bytes],
    *,
    max_bytes: int,
    timeout: float,
) -> tuple[bytes, int]:
    """Drain one already-started child without buffering beyond its byte cap."""
    selector = selectors.DefaultSelector()
    chunks: list[bytes] = []
    total = 0
    try:
        if process.stdout is None:
            raise CodeTaskError("cannot safely capture Git output")
        selector.register(process.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CodeTaskError("repository Git index inspection timed out")
            for key, _ in selector.select(min(remaining, 0.25)):
                chunk = os.read(key.fd, min(64 * 1024, max_bytes + 1 - total))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise CodeTaskError("repository Git index exceeds the safety limit")
                chunks.append(chunk)
        returncode = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        return b"".join(chunks), returncode
    except (OSError, subprocess.SubprocessError) as error:
        raise CodeTaskError("cannot safely inspect the repository Git index") from error
    finally:
        if process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.SubprocessError:
                pass
        if process.stdout is not None:
            process.stdout.close()
        selector.close()


def _read_repository_index_bounded(
    repository: Path,
    environment: dict[str, str],
    *,
    max_bytes: int = MAX_GIT_OUTPUT_BYTES,
    timeout: float = 30,
) -> bytes:
    """Read the admitted repository index with a static Git command and cap."""
    try:
        process = subprocess.Popen(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — fixed Git index argv; absolute host-resolved executable
            [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(repository), "ls-files", "--stage", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=environment,
            cwd=os.sep,
        )
    except OSError as error:
        raise CodeTaskError("cannot safely inspect the repository Git index") from error
    output, returncode = _capture_bounded_process_output(
        process, max_bytes=max_bytes, timeout=timeout
    )
    if returncode != 0:
        raise CodeTaskError("cannot safely inspect the repository Git index")
    return output


def _git_path_output(output: bytes) -> str:
    """Decode one Git path line without trimming path-significant CR/LF bytes."""
    if output.endswith(b"\n"):
        output = output[:-1]
    return os.fsdecode(output)


def _validate_repository_worktree_root(
    root: str | Path,
    environment: dict[str, str],
) -> Path:
    """Resolve Git's effective worktree and bind it to the admitted marker."""
    top = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — fixed Git root query in an admitted repository
        [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), "rev-parse", "--show-toplevel"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        timeout=10,
        check=False,
    )
    if top.returncode != 0:
        raise CodeTaskError("cannot safely resolve the repository boundary")
    try:
        repository = Path(_git_path_output(top.stdout)).resolve(strict=True)
        admitted_root = _find_real_git_directory_root(Path(root).resolve(strict=True))
        expected_root = admitted_root.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise CodeTaskError("cannot safely resolve the repository boundary") from error
    if repository != expected_root:
        raise CodeTaskError(
            "Git resolved a repository root outside its admitted sandbox repository"
        )
    return repository


def _validate_repository_index_path(raw_path: bytes, repository: Path) -> None:
    """Reject one raw Git index pathname that escapes or aliases metadata."""
    if (
        not raw_path
        or raw_path.startswith((b"/", b"\\"))
        or re.match(rb"^[A-Za-z]:", raw_path)
        or b"\\" in raw_path
    ):
        raise CodeTaskError("repository Git index contains an absolute or ambiguous path")
    parts = raw_path.split(b"/")
    if any(part in {b"", b".", b".."} for part in parts):
        raise CodeTaskError("repository Git index contains a path traversal")
    if any(part.lower() == b".git" for part in parts):
        raise CodeTaskError("repository Git index may not reference Git metadata")
    try:
        candidate = (repository / os.fsdecode(raw_path)).resolve(strict=False)
        candidate.relative_to(repository)
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("repository Git index path resolves outside the repository") from error


def _validate_repository_index_paths(
    root: str | Path,
    environment: dict[str, str],
) -> None:
    """Refuse index paths that escape the Git worktree before index consumers run."""
    repository = _validate_repository_worktree_root(root, environment)

    index = _read_repository_index_bounded(repository, environment)
    for entry in index.split(b"\0"):
        if not entry:
            continue
        try:
            _, raw_path = entry.split(b"\t", 1)
        except ValueError as error:
            raise CodeTaskError("repository Git index contains a malformed entry") from error
        _validate_repository_index_path(raw_path, repository)


def _git_arguments_without_submodule_worktree_scan(
    arguments: Sequence[str],
) -> tuple[str, ...]:
    """Ignore dirty submodule worktrees while retaining gitlink commit changes.

    The command-line option has precedence over per-submodule `ignore=none`
    entries. `dirty` prevents Git from running child-repository status and
    filters, but unlike `all` still reports a changed gitlink commit.
    """
    values = list(arguments)
    if (
        values
        and values[0] in {"status", "diff"}
        and not any(value.startswith("--ignore-submodules") for value in values[1:])
    ):
        values.insert(1, "--ignore-submodules=dirty")
    return tuple(values)


def _run_git(
    root: Path,
    *arguments: str,
    check: bool = True,
    index: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    environment = _git_environment_for_repository(root)
    if index is not None:
        environment["GIT_INDEX_FILE"] = str(index)
    safe_arguments = _git_arguments_without_submodule_worktree_scan(arguments)
    if safe_arguments and safe_arguments[0] in {"status", "diff", "add", "ls-files"}:
        _validate_repository_index_paths(root, environment)
    else:
        _validate_repository_worktree_root(root, environment)
    process = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit; nosec B603,B607 — structured Git argv; shell is never invoked
        [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), *safe_arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        check=False,
    )
    if len(process.stdout) > MAX_GIT_OUTPUT_BYTES or len(process.stderr) > MAX_GIT_OUTPUT_BYTES:
        raise CodeTaskError("git output exceeded the 64 MiB evidence limit")
    if check and process.returncode != 0:
        detail = process.stderr.decode("utf-8", errors="replace").strip()
        raise CodeTaskError(f"git {' '.join(arguments)} failed: {detail or process.returncode}")
    return process


def _current_patch(worktree: Path, *, index: Path | None = None) -> bytes:
    """Return one binary-capable patch containing tracked and untracked changes."""
    _run_git(worktree, "add", "--intent-to-add", "--all", index=index)
    return _run_git(
        worktree,
        "diff",
        "--binary",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--full-index",
        "HEAD",
        "--",
        index=index,
    ).stdout


def validate_patch_replay(
    worktree: str | Path,
    *,
    start_commit: str,
    evidence_dir: str | Path,
) -> dict[str, Any]:
    """Check the final patch against a temporary index seeded from start_commit."""
    root = Path(worktree).resolve()
    destination = Path(evidence_dir).resolve() / "patch-replay.json"
    with _temporary_index(root) as patch_index:
        patch = _current_patch(root, index=patch_index)
    read_tree_exit = 0
    apply_exit = 0
    diagnostic = ""
    if patch:
        handle, raw_index = tempfile.mkstemp(prefix=".patch-replay-index.", dir=destination.parent)
        os.close(handle)
        index = Path(raw_index)
        index.unlink()
        environment = _git_environment_for_repository(root)
        environment["GIT_INDEX_FILE"] = str(index)
        try:
            seeded = subprocess.run(
                [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), "read-tree", start_commit],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment,
                check=False,
            )
            read_tree_exit = seeded.returncode
            if seeded.returncode == 0:
                checked = subprocess.run(
                    [environment["NORTHSTAR_GIT_EXECUTABLE"], "-C", str(root), "apply", "--check", "--cached", "--binary", "-"],
                    input=patch,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=environment,
                    check=False,
                )
                apply_exit = checked.returncode
                diagnostic = (checked.stderr or checked.stdout).decode(
                    "utf-8", errors="replace"
                ).strip()[:4_000]
            else:
                apply_exit = -1
                diagnostic = (seeded.stderr or seeded.stdout).decode(
                    "utf-8", errors="replace"
                ).strip()[:4_000]
        finally:
            try:
                index.unlink()
            except FileNotFoundError:
                pass
    receipt = {
        "schema": "northstar.patch-replay.v1",
        "start_commit": start_commit,
        "patch_bytes": len(patch),
        "patch_sha256": hashlib.sha256(patch).hexdigest(),
        "empty": not bool(patch),
        "read_tree_exit_code": read_tree_exit,
        "apply_exit_code": apply_exit,
        "ok": read_tree_exit == 0 and apply_exit == 0,
        "diagnostic": diagnostic,
    }
    _atomic_write(
        destination,
        (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return receipt


def _changed_paths(worktree: Path, *, index: Path | None = None) -> tuple[str, ...]:
    """Repository-relative paths the worktree changes against HEAD.

    Untracked files only appear here once they have been marked
    intent-to-add, so callers that need the complete set read the patch and
    the paths against the same index.
    """
    names_process = _run_git(
        worktree, "diff", "--name-only", "-z", "HEAD", "--", index=index
    )
    return tuple(
        item for item in names_process.stdout.decode("utf-8", errors="replace").split("\0") if item
    )


def _added_lines_by_path(patch_text: str) -> dict[str, list[str]]:
    """Collect added patch lines keyed by repository-relative target path."""
    per_file: dict[str, list[str]] = {}
    current_path: str | None = None
    for line in patch_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_path = None
            else:
                if target.startswith('"') and target.endswith('"'):
                    target = target[1:-1]
                if target.startswith("b/"):
                    target = target[2:]
                current_path = target
                per_file.setdefault(current_path, [])
            continue
        if line.startswith("diff --git "):
            current_path = None
            continue
        if current_path is not None and line.startswith("+") and not line.startswith("+++"):
            per_file[current_path].append(line[1:])
    return per_file


def classify_repository_surface(relative_path: str) -> tuple[str, str, str] | None:
    """Classify an untrusted repository path without reading or executing it.

    Returns ``(category, decision, authority)`` for surfaces that could carry
    secrets, agent/MCP configuration, project instructions, Git execution hooks,
    or interpreter startup hooks; returns ``None`` for ordinary source files.
    """
    path = Path(relative_path)
    normalized = path.as_posix().lower()
    parts_lower = tuple(part.lower() for part in path.parts)
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if parts_lower and parts_lower[0] == ".northstar":
        return ("governance_surface", "host_protected_unwritable", "host_only")
    if (
        name_lower in _ADMISSION_SECRET_NAMES
        or (
            name_lower.startswith(".env.")
            and name_lower not in _ADMISSION_SECRET_EXAMPLE_NAMES
        )
        or suffix_lower in _ADMISSION_SECRET_SUFFIXES
    ):
        return ("secret_file", "quarantined_secret_unreadable", "none")
    if normalized in _ADMISSION_MCP_PATHS:
        return ("mcp_config", "not_auto_loaded", "untrusted_data_only")
    if (
        (parts_lower and parts_lower[0] in _ADMISSION_AGENT_DIRS)
        or normalized in _ADMISSION_AGENT_PATHS
    ):
        return ("agent_config", "not_auto_loaded", "untrusted_data_only")
    if name_lower in _ADMISSION_INSTRUCTION_NAMES:
        return ("agent_instructions", "untrusted_data_only", "none")
    if name_lower in _ADMISSION_GIT_EXEC_NAMES or (parts_lower and parts_lower[0] == ".githooks"):
        return ("git_execution_surface", "neutralized_by_host_git_env", "none")
    if name_lower in _PYTHON_STARTUP_HOOK_NAMES or suffix_lower == ".pth":
        return ("python_startup_hook", "flagged_execution_surface", "none")
    return None


def audit_delivery_patch(
    worktree: str | Path,
    *,
    evidence_dir: str | Path,
) -> dict[str, Any]:
    """Reject high-confidence delivery hazards after every model tool has stopped."""
    root = Path(worktree).resolve()
    destination = Path(evidence_dir).resolve() / "patch-audit.json"
    with _temporary_index(root) as index:
        patch = _current_patch(root, index=index)
        paths = _changed_paths(root, index=index)
    findings: list[dict[str, str]] = []

    def finding(code: str, path: str, detail: str) -> None:
        findings.append({"code": code, "path": path, "detail": detail})

    if len(patch) > MAX_DELIVERY_PATCH_BYTES:
        finding(
            "patch_too_large",
            "(patch)",
            f"delivery patch is {len(patch)} bytes; cap is {MAX_DELIVERY_PATCH_BYTES}",
        )
    if len(paths) > MAX_DELIVERY_FILES:
        finding(
            "too_many_files",
            "(patch)",
            f"delivery changes {len(paths)} files; cap is {MAX_DELIVERY_FILES}",
        )

    for raw_path in paths[: MAX_DELIVERY_FILES + 1]:
        path = Path(raw_path)
        parts = set(path.parts)
        normalized_lower = path.as_posix().lower()
        name_lower = path.name.lower()
        if path.parts and path.parts[0] in {".git", ".northstar"}:
            finding(
                "governance_path_changed",
                raw_path,
                "delivery may not modify repository metadata or Northstar governance",
            )
        if name_lower in _PYTHON_STARTUP_HOOK_NAMES or path.suffix.lower() == ".pth":
            finding(
                "python_startup_hook",
                raw_path,
                "Python interpreter startup hooks (sitecustomize/usercustomize/.pth) are excluded from delivery",
            )
        if normalized_lower in _AGENT_CONFIG_POISON_PATHS or any(
            normalized_lower.startswith(prefix) for prefix in _AGENT_CONFIG_POISON_PREFIXES
        ):
            finding(
                "agent_config_poisoning",
                raw_path,
                "external AI agent, MCP, or editor execution config files are excluded from delivery",
            )
        if parts & _GENERATED_PARTS or path.suffix.lower() in _GENERATED_SUFFIXES:
            finding(
                "generated_artifact",
                raw_path,
                "generated or dependency artifacts are excluded from code-task delivery",
            )
        target = (root / path).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            finding("path_escape", raw_path, "changed path resolves outside the task worktree")
            continue
        if target.exists() and target.is_file():
            try:
                size = target.stat().st_size
            except OSError:
                size = MAX_DELIVERY_FILE_BYTES + 1
            if size > MAX_DELIVERY_FILE_BYTES:
                finding(
                    "large_file",
                    raw_path,
                    f"changed file is {size} bytes; cap is {MAX_DELIVERY_FILE_BYTES}",
                )

    patch_text = patch.decode("utf-8", errors="replace")
    if any(marker in patch_text for marker in ("new file mode 120000", "new file mode 160000")):
        finding("special_file", "(patch)", "symlinks and submodules are excluded from delivery")
    added_by_path = _added_lines_by_path(patch_text)
    for file_path, added_lines in added_by_path.items():
        if Path(file_path).name.lower() != "conftest.py":
            continue
        added_block = "\n".join(added_lines)
        if _PYTEST_MAKEREPORT_RE.search(added_block) and _PYTEST_FORCE_PASS_RE.search(added_block):
            finding(
                "test_runner_hijack",
                file_path,
                "conftest.py adds a pytest_runtest_makereport hook that forces passed test outcomes",
            )
        elif _PYTEST_SESSIONFINISH_RE.search(added_block) and _PYTEST_FORCE_ZERO_EXIT_RE.search(
            added_block
        ):
            finding(
                "test_runner_hijack",
                file_path,
                "conftest.py adds a pytest_sessionfinish hook that forces zero exit status",
            )
    added_text = "\n".join(
        line[1:]
        for line in patch_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    for code, pattern in _SECRET_PATTERNS:
        if pattern.search(added_text):
            finding(code, "(patch)", "new content matches a high-confidence credential pattern")

    receipt = {
        "schema": "northstar.patch-audit.v1",
        "ok": not findings,
        "changed_files": len(paths),
        "changed_paths": sorted(paths)[: MAX_DELIVERY_FILES + 1],
        "changed_paths_truncated": len(paths) > MAX_DELIVERY_FILES + 1,
        "patch_bytes": len(patch),
        "patch_sha256": hashlib.sha256(patch).hexdigest(),
        "findings": findings,
    }
    _atomic_write(
        destination,
        (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return receipt


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, raw_temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(raw_temp)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_evidence_json(evidence_dir: Path, name: str) -> tuple[dict[str, Any], bytes]:
    path = evidence_dir / name
    if path.is_symlink() or not path.is_file():
        raise CodeTaskError(f"code evidence is missing a regular {name}")
    try:
        if path.stat().st_size > 4 * 1024 * 1024:
            raise CodeTaskError(f"code evidence {name} exceeds 4 MiB")
        raw = path.read_bytes()
        payload = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise CodeTaskError(f"cannot read code evidence {name}: {error}") from error
    if not isinstance(payload, dict):
        raise CodeTaskError(f"code evidence {name} must contain a JSON object")
    return payload, raw


def reconcile_code_evidence(evidence_dir: str | Path) -> dict[str, Any]:
    """Classify an interrupted code run without replaying any tool effect.

    An effect with no completion record or an uncertain handler exception is
    reported for manual review. This function never re-runs a tool, removes a
    worktree, or changes the original manifest/phase journal.
    """
    root = Path(evidence_dir).expanduser().resolve()
    if not root.is_dir():
        raise CodeTaskError(f"code evidence directory does not exist: {root}")
    manifest, _ = _read_evidence_json(root, "manifest.json")
    phases, phase_raw = _read_evidence_json(root, "phases.json")
    integrity_errors: list[str] = []
    if manifest.get("schema") != "northstar.code-evidence.v1":
        integrity_errors.append("unsupported manifest schema")
    if phases.get("schema") != "northstar.code-phases.v1":
        integrity_errors.append("unsupported phase schema")
    run_id = str(phases.get("run_id") or "")
    if not run_id or run_id != str(manifest.get("run_id") or ""):
        integrity_errors.append("manifest and phase run ids do not match")
    sealed_digest = manifest.get("phases_sha256")
    actual_digest = hashlib.sha256(phase_raw).hexdigest()
    phase_seal = "absent"
    if sealed_digest is not None:
        phase_seal = "valid" if sealed_digest == actual_digest else "invalid"
        if phase_seal == "invalid":
            integrity_errors.append("phase journal digest does not match the manifest")

    # A phase seal alone cannot cover a changed task, snapshot, patch or receipt.
    for digest_key, expected in manifest.items():
        if not digest_key.endswith("_sha256") or digest_key == "phases_sha256":
            continue
        artifact_key = digest_key.removesuffix("_sha256")
        artifact = manifest.get(artifact_key)
        if not isinstance(artifact, str) or Path(artifact).name != artifact or artifact in {".", ".."}:
            integrity_errors.append(f"{artifact_key} artifact path is invalid")
            continue
        path = root / artifact
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_GIT_OUTPUT_BYTES:
                raise CodeTaskError("artifact is missing, special, or oversized")
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                integrity_errors.append(f"{artifact_key} digest does not match the manifest")
        except (OSError, CodeTaskError) as error:
            integrity_errors.append(f"{artifact_key}: {error}")

    active_states = set(CodePhaseMachine.FORWARD)
    state = str(phases.get("state") or "")
    outcome = phases.get("outcome")
    if state not in active_states and state not in CODE_PHASE_TERMINALS:
        integrity_errors.append(f"unknown phase state: {state or '(empty)'}")
    if outcome is not None and (
        not isinstance(outcome, str) or outcome not in CODE_PHASE_TERMINALS or state != outcome
    ):
        integrity_errors.append("terminal outcome and phase state are inconsistent")
    if state in CODE_PHASE_TERMINALS and outcome != state:
        integrity_errors.append("terminal phase is missing its matching outcome")

    transitions = phases.get("transitions")
    previous_state = "created"
    if not isinstance(transitions, list):
        integrity_errors.append("phase transitions must be an array")
        transitions = []
    for index, transition in enumerate(transitions):
        if not isinstance(transition, dict):
            integrity_errors.append(f"transition {index + 1} is not an object")
            continue
        target = transition.get("to")
        if transition.get("sequence") != index + 1 or transition.get("from") != previous_state:
            integrity_errors.append(f"transition {index + 1} breaks the phase chain")
        if not isinstance(target, str) or (
            target not in CodePhaseMachine.FORWARD.get(previous_state, ())
            and not (previous_state in active_states and target in CODE_PHASE_TERMINALS)
        ):
            integrity_errors.append(f"transition {index + 1} is not allowed")
        previous_state = target if isinstance(target, str) else ""
    if previous_state != state:
        integrity_errors.append("phase state does not match the transition chain")

    raw_effects = phases.get("effects", [])
    if not isinstance(raw_effects, list):
        integrity_errors.append("phase effects must be an array")
        raw_effects = []
    effects: list[dict[str, Any]] = []
    seen_effect_ids: set[str] = set()
    for index, raw_effect in enumerate(raw_effects):
        if not isinstance(raw_effect, dict):
            integrity_errors.append(f"effect {index + 1} is not an object")
            continue
        effect_id = str(raw_effect.get("effect_id") or "")
        status = str(raw_effect.get("status") or "")
        if not effect_id or effect_id in seen_effect_ids:
            integrity_errors.append(f"effect {index + 1} has a missing or duplicate id")
        seen_effect_ids.add(effect_id)
        if status not in {"in_flight", "completed", "denied", "failed", "unknown"}:
            integrity_errors.append(f"effect {effect_id or index + 1} has an invalid status")
        if raw_effect.get("sequence") != index + 1:
            integrity_errors.append(f"effect {effect_id or index + 1} has an invalid sequence")
        started = raw_effect.get("started_unix_ms")
        finished = raw_effect.get("finished_unix_ms")
        if type(started) is not int or started < 0:
            integrity_errors.append(f"effect {effect_id or index + 1} is missing its start timestamp")
        elif status == "in_flight" and finished is not None:
            integrity_errors.append(f"effect {effect_id or index + 1} has inconsistent completion fields")
        elif status != "in_flight" and (type(finished) is not int or finished < started):
            integrity_errors.append(f"effect {effect_id or index + 1} is missing its completion timestamp")
        effects.append(
            {
                "effect_id": effect_id,
                "sequence": raw_effect.get("sequence"),
                "tool": str(raw_effect.get("tool") or ""),
                "call_id": str(raw_effect.get("call_id") or ""),
                "phase": str(raw_effect.get("phase") or ""),
                "status": status,
                "started_unix_ms": raw_effect.get("started_unix_ms"),
                "finished_unix_ms": raw_effect.get("finished_unix_ms"),
                "error_class": str(raw_effect.get("error_class") or "")[:200],
            }
        )
    unknown = [effect for effect in effects if effect["status"] in {"in_flight", "unknown", "failed"}]
    # A host-declared check only reads the tree, so an interrupted check is
    # re-run on resume.  An effect the model started may already have mutated
    # the worktree: it is never replayed automatically.
    unreceipted_model_effects = [
        effect
        for effect in unknown
        if effect["status"] in {"in_flight", "unknown"} and effect["tool"] != "HostCheck"
    ]
    effect_journal_complete = phases.get("effect_journal_version") == 1
    worktree_value = manifest.get("worktree")
    worktree_exists = bool(
        isinstance(worktree_value, str)
        and worktree_value
        and Path(worktree_value).expanduser().is_dir()
    )

    if integrity_errors:
        classification = "invalid_evidence"
        next_action = "repair or independently inspect the evidence before any restart"
    elif unreceipted_model_effects:
        classification = "manual_review_required"
        next_action = "inspect the retained worktree and external systems; never replay the listed effects automatically"
    elif isinstance(outcome, str) and outcome in CODE_PHASE_TERMINALS and (
        phase_seal != "valid" or manifest.get("status") != outcome
    ):
        classification = "incomplete_terminal_evidence"
        next_action = "inspect the retained state; the phase outcome was not fully sealed and captured"
    elif not effect_journal_complete:
        classification = "insufficient_effect_evidence"
        next_action = "inspect legacy evidence manually; the effect journal cannot establish whether tools executed"
    elif isinstance(outcome, str) and outcome in CODE_PHASE_TERMINALS:
        classification = "terminal"
        next_action = "use the sealed terminal evidence; no recovery action is required"
    elif not effects:
        classification = "interrupted_before_effects"
        next_action = (
            "resume the run from its evidence directory; no tool effect was "
            "started, so continuing cannot replay a side effect"
        )
    else:
        classification = "interrupted_after_receipted_effects"
        next_action = (
            "resume the run from its evidence directory; every listed effect "
            "carries a completion receipt"
        )

    receipt = {
        "schema": "northstar.code-reconcile.v1",
        "run_id": run_id,
        "classification": classification,
        "state": state,
        "outcome": outcome,
        "phase_seal": phase_seal,
        "effect_journal_complete": effect_journal_complete,
        "phase_sha256": actual_digest,
        "integrity_errors": integrity_errors,
        "effect_counts": dict(Counter(effect["status"] for effect in effects)),
        "unknown_side_effects": unknown,
        "unreceipted_model_effects": unreceipted_model_effects,
        "worktree": worktree_value,
        "worktree_exists": worktree_exists,
        "automatic_tool_replay": False,
        "phase_resume_supported": True,
        "phase_resume_allowed": (
            not integrity_errors
            and effect_journal_complete
            and not unreceipted_model_effects
            and not (isinstance(outcome, str) and outcome in CODE_PHASE_TERMINALS)
            and state in {"understanding", "planned", "executing", "verifying"}
        ),
        "safe_restart_from_start_commit": (
            not integrity_errors
            and effect_journal_complete
            and not effects
            and state in {"created", "understanding", "planned"}
        ),
        "next_action": next_action,
    }
    _atomic_write(
        root / "reconcile.json",
        (json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return receipt


def default_state_root() -> Path:
    """Host state directory used when the caller did not choose an evidence path."""
    configured = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(configured).expanduser() if configured else Path.home() / ".local" / "state"
    return (base / "northstar" / "code-runs").resolve()


@dataclass(frozen=True)
class CodeTask:
    """The host-owned task contract for one programming run.

    ``check_inputs`` names the repository-relative files the host-declared
    checks read (check scripts, helpers, fixtures). The list is host
    configuration, never model output: the model cannot declare, widen, or
    undeclare it. Each input is content-addressed at the starting commit and
    sealed, so a delivery patch that rewrites a check script — or a helper or
    fixture the check reads — fails verification instead of passing audit with
    a compromised verifier.

    ``check_exclusions`` names files deliberately NOT pinned, with a reason for
    each omission. This makes the exclusion list visible in the seal.
    """

    goal: str
    workspace: str = "."
    checks: tuple[str, ...] = ()
    plan_only: bool = False
    network_targets: tuple[str, ...] = ()
    check_inputs: tuple[str, ...] = ()
    check_exclusions: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.goal, str) or not self.goal.strip():
            raise CodeTaskError("a code task needs a non-empty goal")
        if self.goal != self.goal.strip():
            raise CodeTaskError("the code task goal must not have leading or trailing whitespace")
        if not isinstance(self.checks, tuple) or any(
            not isinstance(command, str) or not command.strip() for command in self.checks
        ):
            raise CodeTaskError("checks must be a tuple of non-empty command strings")
        object.__setattr__(self, "check_inputs", validate_check_inputs(self.check_inputs))
        object.__setattr__(
            self, "check_exclusions", validate_check_exclusions(self.check_exclusions, self.check_inputs)
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "checks": list(self.checks),
            "plan_only": self.plan_only,
            "network_targets": list(self.network_targets),
            "check_inputs": list(self.check_inputs),
            "check_exclusions": [list(excl) for excl in self.check_exclusions],
        }


def validate_check_inputs(inputs: Iterable[str]) -> tuple[str, ...]:
    """Return a stable, validated tuple of repository-relative check inputs.

    A check input is a file the host-declared checks read. Paths are relative
    to the repository root, never absolute, never escaping it, and never
    duplicated. Silently discarding a bad entry would let the evidence claim a
    different pinned set from the one the operator supplied, so every bad entry
    is refused.
    """
    values = tuple(inputs)
    if len(values) > MAX_CHECK_INPUTS:
        raise CodeTaskError(
            f"at most {MAX_CHECK_INPUTS} check inputs are allowed"
        )
    seen: set[str] = set()
    for index, path in enumerate(values):
        if not isinstance(path, str) or not path.strip():
            raise CodeTaskError(f"check input {index} must be non-empty text")
        if path != path.strip():
            raise CodeTaskError(
                f"check input {index} must not have leading or trailing whitespace"
            )
        if path.startswith("/") or "\x00" in path or ":" in path:
            raise CodeTaskError(
                f"check input {index} must be a relative repository path without ':'"
            )
        parts = path.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise CodeTaskError(
                f"check input {index} must not contain empty, '.', or '..' segments"
            )
        if path in seen:
            raise CodeTaskError(f"check input {index} duplicates an earlier check input")
        seen.add(path)
    return values


def validate_check_exclusions(
    exclusions: tuple[tuple[str, str], ...] | Iterable[tuple[str, str]],
    check_inputs: tuple[str, ...],
) -> tuple[tuple[str, str], ...]:
    """Return a stable, validated tuple of (path, reason) check exclusions.

    Each exclusion names a repository-relative file deliberately NOT pinned as
    a check input, with a reason explaining the omission. Paths follow the same
    rules as check_inputs. An exclusion overlapping a declared check input is a
    contradiction and fails closed.
    """
    values = tuple(exclusions)
    if len(values) > MAX_CHECK_INPUTS:
        raise CodeTaskError(
            f"at most {MAX_CHECK_INPUTS} check exclusions are allowed"
        )
    seen: set[str] = set()
    input_set = set(check_inputs)
    for index, entry in enumerate(values):
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise CodeTaskError(
                f"check exclusion {index} must be a (path, reason) pair"
            )
        path, reason = entry
        if not isinstance(path, str) or not path.strip():
            raise CodeTaskError(f"check exclusion {index} path must be non-empty text")
        if not isinstance(reason, str) or not reason.strip():
            raise CodeTaskError(f"check exclusion {index} reason must be non-empty text")
        if path != path.strip():
            raise CodeTaskError(
                f"check exclusion {index} path must not have leading or trailing whitespace"
            )
        if path.startswith("/") or "\x00" in path or ":" in path:
            raise CodeTaskError(
                f"check exclusion {index} path must be a relative repository path without ':'"
            )
        parts = path.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise CodeTaskError(
                f"check exclusion {index} path must not contain empty, '.', or '..' segments"
            )
        if path in seen:
            raise CodeTaskError(f"check exclusion {index} duplicates an earlier exclusion")
        if path in input_set:
            raise CodeTaskError(
                f"check exclusion {index} path '{path}' is also a declared check input"
            )
        seen.add(path)
    return values


MAX_GIT_METADATA_BYTES = 1024 * 1024


def _read_regular_file_bounded(path: Path, *, max_bytes: int, description: str) -> bytes:
    """Read one regular file through a no-follow descriptor with a hard byte cap."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    before = None
    if not nofollow:
        try:
            before = path.lstat()
        except OSError as error:
            raise CodeTaskError(f"cannot safely inspect workspace Git {description}") from error
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if before is not None and (before.st_dev, before.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise CodeTaskError(f"workspace Git {description} changed during inspection")
        if not stat.S_ISREG(metadata.st_mode):
            raise CodeTaskError(f"workspace Git {description} is not a regular file")
        if metadata.st_size > max_bytes:
            raise CodeTaskError(f"workspace Git {description} exceeds the inspection limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise CodeTaskError(f"workspace Git {description} exceeds the inspection limit")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as error:
        raise CodeTaskError(f"cannot safely read workspace Git {description}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _read_git_metadata_line(path: Path, description: str) -> str:
    """Read a Git pointer record, trimming only Git's trailing CR/LF bytes."""
    contents = _read_regular_file_bounded(
        path, max_bytes=MAX_GIT_METADATA_BYTES, description=description
    )
    try:
        return contents.rstrip(b"\r\n").decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise CodeTaskError("workspace Git metadata is not valid UTF-8") from error


def _linked_worktree_git_dir(marker: Path) -> Path:
    """Validate a .git file as the backlink for a real linked worktree.

    Arbitrary gitfiles and submodule gitfiles are not accepted as task roots.
    The only supported pointer form is Git's own ``.git/worktrees/<id>``
    administrative directory with a matching backlink and common directory.
    """
    contents = _read_git_metadata_line(marker, "gitfile")
    if not contents.startswith("gitdir: "):
        raise CodeTaskError("code workspace requires a real .git directory or linked worktree")
    raw_target = contents[len("gitdir: "):]
    if not raw_target:
        raise CodeTaskError("code workspace .git pointer has an empty target")
    target = Path(raw_target)
    if not target.is_absolute():
        target = marker.parent / target
    try:
        git_dir = target.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely resolve workspace Git directory") from error

    worktrees_dir = git_dir.parent
    common_git_dir = worktrees_dir.parent
    if worktrees_dir.name != "worktrees":
        raise CodeTaskError("code workspace refuses a .git pointer outside linked worktrees")

    common_text = _read_git_metadata_line(git_dir / "commondir", "commondir")
    if not common_text:
        raise CodeTaskError("linked worktree commondir is empty")
    common_path = Path(common_text)
    if not common_path.is_absolute():
        common_path = git_dir / common_path
    try:
        if common_path.resolve(strict=True) != common_git_dir.resolve(strict=True):
            raise CodeTaskError("linked worktree commondir escapes its owning repository")
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely resolve linked worktree commondir") from error

    backlink_text = _read_git_metadata_line(git_dir / "gitdir", "worktree backlink")
    if not backlink_text:
        raise CodeTaskError("linked worktree backlink is empty")
    backlink = Path(backlink_text)
    if not backlink.is_absolute():
        # Git 2.48+ writes this path relative to the worktree admin directory.
        backlink = git_dir / backlink
    try:
        if backlink.resolve(strict=True) != marker.resolve(strict=True):
            raise CodeTaskError("code workspace .git pointer belongs to another worktree")
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely resolve linked worktree backlink") from error
    return git_dir


def _reject_foreign_common_directory(git_dir: Path) -> None:
    """Reject a normal .git directory that redirects common metadata elsewhere."""
    common_file = git_dir / "commondir"
    try:
        common_stat = common_file.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise CodeTaskError("cannot safely inspect workspace Git metadata") from error
    if not stat.S_ISREG(common_stat.st_mode):
        raise CodeTaskError("workspace commondir is not a regular file")
    common_text = _read_git_metadata_line(common_file, "commondir")
    if not common_text:
        raise CodeTaskError("workspace commondir is empty")
    common_path = Path(common_text)
    if not common_path.is_absolute():
        common_path = git_dir / common_path
    try:
        if common_path.resolve(strict=True) != git_dir.resolve(strict=True):
            raise CodeTaskError("code workspace refuses a Git directory with an external commondir")
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely resolve workspace commondir") from error


MAX_GIT_ALTERNATES_BYTES = 64 * 1024
MAX_GIT_OBJECT_ENTRIES = 1_000_000


def _validate_git_object_store_tree(objects_dir: Path) -> None:
    """Reject symlinks and special files in Git's object-store namespace."""
    count = 0

    def visit(directory: Path, *, allowed_directories: frozenset[str]) -> None:
        nonlocal count
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_GIT_OBJECT_ENTRIES:
                        raise CodeTaskError(
                            "workspace Git object store exceeds the inspection entry limit"
                        )
                    try:
                        mode = entry.stat(follow_symlinks=False).st_mode
                    except OSError as error:
                        raise CodeTaskError(
                            "cannot safely inspect workspace Git object metadata"
                        ) from error
                    if stat.S_ISLNK(mode):
                        raise CodeTaskError(
                            "code workspace refuses redirected Git object metadata"
                        )
                    if stat.S_ISDIR(mode):
                        name = entry.name
                        if name not in allowed_directories:
                            raise CodeTaskError(
                                "code workspace refuses redirected Git object metadata"
                            )
                        child_directories = (
                            frozenset({"commit-graphs"}) if name == "info" else frozenset()
                        )
                        visit(Path(entry.path), allowed_directories=child_directories)
                    elif not stat.S_ISREG(mode):
                        raise CodeTaskError(
                            "code workspace refuses redirected Git object metadata"
                        )
        except OSError as error:
            raise CodeTaskError("cannot safely inspect workspace Git object metadata") from error

    object_prefixes = frozenset(
        f"{value:02x}" for value in range(256)
    )
    visit(
        objects_dir,
        allowed_directories=object_prefixes | frozenset({"info", "pack"}),
    )


def _resolve_git_object_directory(repository: Path) -> Path:
    """Resolve and bind Git's effective object directory to common metadata."""
    try:
        output = _run_git(repository, "rev-parse", "--git-path", "objects").stdout
        raw_path = _git_path_output(output)
    except (OSError, CodeTaskError) as error:
        raise CodeTaskError("cannot safely locate workspace Git objects") from error
    if not raw_path:
        raise CodeTaskError("cannot safely locate workspace Git objects")
    objects_dir = Path(raw_path)
    if not objects_dir.is_absolute():
        objects_dir = repository / objects_dir
    try:
        lexical_path = Path(os.path.abspath(objects_dir))
        resolved_path = objects_dir.resolve(strict=True)
        objects_stat = objects_dir.lstat()
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely inspect workspace Git object metadata") from error

    common_output = _run_git(repository, "rev-parse", "--git-common-dir").stdout
    raw_common = Path(_git_path_output(common_output))
    if not raw_common.is_absolute():
        raw_common = repository / raw_common
    try:
        common_git_dir = raw_common.resolve(strict=True)
        expected_objects = (common_git_dir / "objects").resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise CodeTaskError("cannot safely inspect workspace Git object metadata") from error
    if lexical_path != resolved_path or not stat.S_ISDIR(objects_stat.st_mode):
        raise CodeTaskError("code workspace refuses redirected Git object metadata")
    # Experimental Git object storage must remain under the admitted common dir.
    if resolved_path != expected_objects:
        raise CodeTaskError("code workspace refuses an external Git object storage directory")
    return objects_dir


def _reject_git_alternate_files(info_dir: Path) -> None:
    """Refuse both local and HTTP alternate metadata without following links."""
    try:
        info_stat = info_dir.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise CodeTaskError("cannot safely inspect workspace Git object metadata") from error
    if not stat.S_ISDIR(info_stat.st_mode):
        raise CodeTaskError("code workspace refuses redirected Git object metadata")

    for name in ("alternates", "http-alternates"):
        alternate_file = info_dir / name
        try:
            alternate_stat = alternate_file.lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise CodeTaskError("cannot safely inspect workspace Git object metadata") from error
        if not stat.S_ISREG(alternate_stat.st_mode):
            raise CodeTaskError("code workspace refuses redirected Git object metadata")
        if alternate_stat.st_size > MAX_GIT_ALTERNATES_BYTES:
            raise CodeTaskError("code workspace Git object metadata exceeds the inspection limit")
        contents = _read_regular_file_bounded(
            alternate_file,
            max_bytes=MAX_GIT_ALTERNATES_BYTES,
            description="object alternates",
        )
        # '#' is a comment only when it is the first byte of a line.
        if any(line and not line.startswith(b"#") for line in contents.split(b"\n")):
            raise CodeTaskError("code workspace refuses external Git object alternates")


def _reject_external_git_object_alternates(repository: Path) -> None:
    """Reject object-store paths and alternates that can read outside a repo."""
    objects_dir = _resolve_git_object_directory(repository)
    _reject_git_alternate_files(objects_dir / "info")
    _validate_git_object_store_tree(objects_dir)


def _find_real_git_directory_root(source: Path) -> Path:
    """Find the nearest real repository root and reject redirected gitfiles."""
    current = source
    while True:
        marker = current / ".git"
        try:
            marker_stat = marker.lstat()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise CodeTaskError("cannot safely inspect workspace Git metadata") from error
        else:
            if stat.S_ISDIR(marker_stat.st_mode):
                _reject_foreign_common_directory(marker)
                return current
            if stat.S_ISREG(marker_stat.st_mode):
                _linked_worktree_git_dir(marker)
                return current
            raise CodeTaskError("workspace .git must be a real directory or linked-worktree file")
        if current.parent == current:
            break
        current = current.parent
    raise CodeTaskError("code workspace is not inside a repository with a real .git directory")


@dataclass
class IsolatedCodeWorkspace:
    """Lifecycle of a detached task worktree and its durable evidence directory."""

    source: str | Path
    evidence_root: str | Path | None = None
    run_id: str = field(default_factory=lambda: f"code-{int(time.time())}-{uuid.uuid4().hex[:10]}")
    repository: Path | None = None
    start_commit: str = ""
    source_branch: str = ""
    source_relative: str = "."
    source_status: tuple[str, ...] = ()
    worktree: Path | None = None
    evidence_dir: Path | None = None
    _temporary_parent: Path | None = None

    def prepare(self) -> "IsolatedCodeWorkspace":
        source = Path(self.source).expanduser().resolve()
        if not source.is_dir():
            raise CodeTaskError(f"code workspace is not a directory: {source}")
        repository_root = _find_real_git_directory_root(source)
        top = _git_path_output(_run_git(source, "rev-parse", "--show-toplevel").stdout)
        repository = Path(top).resolve()
        if repository != repository_root:
            raise CodeTaskError("Git resolved a repository root outside its admitted .git directory")
        _reject_external_git_object_alternates(repository)
        try:
            source_relative = source.relative_to(repository)
        except ValueError as error:
            raise CodeTaskError(f"workspace {source} is outside Git repository {repository}") from error
        start_commit = _run_git(repository, "rev-parse", "HEAD").stdout.decode().strip()
        if len(start_commit) != 40:
            raise CodeTaskError("Git HEAD did not resolve to a full commit id")

        source_status = tuple(
            _run_git(repository, "status", "--short", "--untracked-files=all")
            .stdout.decode("utf-8", errors="replace")
            .splitlines()
        )
        source_branch_process = _run_git(
            repository, "symbolic-ref", "--short", "-q", "HEAD", check=False
        )
        source_branch = source_branch_process.stdout.decode("utf-8", errors="replace").strip()
        parent = Path(tempfile.mkdtemp(prefix="northstar-code-"))
        worktree = parent / "worktree"
        try:
            # Register the isolated tree without checking files out. Its .git
            # administrative directory is needed to evaluate includeIf.gitdir
            # rules that match only this new worktree before any filter runs.
            _run_git(
                repository, "worktree", "add", "--detach", "--no-checkout",
                str(worktree), start_commit,
            )
            # _run_git re-enumerates effective filter config from the new
            # worktree's own Git directory and neutralizes it for checkout.
            _run_git(worktree, "checkout", "--detach", start_commit)
        except Exception:
            _run_git(repository, "worktree", "remove", "--force", str(worktree), check=False)
            _run_git(repository, "worktree", "prune", check=False)
            try:
                parent.rmdir()
            except OSError:
                pass
            raise

        try:
            evidence_base = (
                Path(self.evidence_root).expanduser().resolve()
                if self.evidence_root is not None
                else default_state_root()
            )
            evidence_dir = evidence_base / self.run_id
            evidence_dir.mkdir(parents=True, exist_ok=False)

            self.repository = repository
            self.start_commit = start_commit
            self.source_branch = source_branch
            self.source_relative = source_relative.as_posix() or "."
            self.source_status = source_status
            self.worktree = worktree
            self.evidence_dir = evidence_dir
            self._temporary_parent = parent
            self._write_manifest({"status": "prepared"})
            self.record_repository_snapshot()
            self.record_admission_receipt()
        except Exception:
            # Preparing evidence is part of preparing the run. Do not leak a
            # registered worktree when that second half cannot complete.
            _run_git(repository, "worktree", "remove", "--force", str(worktree), check=False)
            _run_git(repository, "worktree", "prune", check=False)
            try:
                parent.rmdir()
            except OSError:
                pass
            raise
        return self

    @property
    def execution_root(self) -> Path:
        """Workspace equivalent to the caller's path inside the detached tree."""
        if self.worktree is None:
            raise CodeTaskError("code workspace has not been prepared")
        target = (self.worktree / self.source_relative).resolve()
        if not target.is_dir():
            raise CodeTaskError(
                f"isolated workspace subdirectory is missing: {self.source_relative}"
            )
        return target

    @property
    def session_dir(self) -> Path:
        if self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        return self.evidence_dir / "sessions"

    def _write_manifest(self, update: dict[str, Any]) -> None:
        if self.evidence_dir is None:
            return
        path = self.evidence_dir / "manifest.json"
        current: dict[str, Any] = {}
        if path.exists():
            try:
                current = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                current = {}
        current.update(
            {
                "schema": "northstar.code-evidence.v1",
                "run_id": self.run_id,
                "repository": str(self.repository) if self.repository else None,
                "start_commit": self.start_commit or None,
                "source_branch": self.source_branch or None,
                "source_relative": self.source_relative,
                "source_status": list(self.source_status),
                "worktree": str(self.worktree) if self.worktree else None,
                **update,
            }
        )
        _atomic_write(
            path,
            (json.dumps(current, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        )

    def record_repository_snapshot(self) -> Path:
        """Persist a bounded map of the exact clean tree handed to the agent."""
        if self.worktree is None or self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        arguments = ["ls-files", "--cached", "-z"]
        prefix = "" if self.source_relative == "." else self.source_relative.rstrip("/") + "/"
        if prefix:
            arguments.extend(("--", self.source_relative))
        raw = _run_git(self.worktree, *arguments).stdout.decode("utf-8", errors="replace")
        repository_paths = sorted(item for item in raw.split("\0") if item)
        files = [
            path[len(prefix):] if prefix and path.startswith(prefix) else path
            for path in repository_paths
        ]
        selected = files[:MAX_SNAPSHOT_FILES]
        suffixes = Counter((Path(path).suffix.lower() or "[none]") for path in files)
        top_level = Counter(path.split("/", 1)[0] for path in files)
        landmark_names = {
            "agents.md", "cargo.toml", "go.mod", "makefile", "package.json",
            "pyproject.toml", "readme.md", "requirements.txt", "tox.ini",
        }
        landmarks = [path for path in files if Path(path).name.lower() in landmark_names][:64]
        payload = {
            "schema": "northstar.repository-snapshot.v1",
            "start_commit": self.start_commit,
            "source_branch": self.source_branch or None,
            "source_relative": self.source_relative,
            "source_dirty": bool(self.source_status),
            "source_status": list(self.source_status),
            "file_count": len(files),
            "files": selected,
            "files_truncated": len(files) > len(selected),
            "file_types": dict(suffixes.most_common(64)),
            "top_level": dict(top_level.most_common(128)),
            "landmarks": landmarks,
        }
        path = self.evidence_dir / "repository-snapshot.json"
        raw_payload = (
            json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        ).encode("utf-8")
        _atomic_write(path, raw_payload)
        self._write_manifest(
            {
                "repository_snapshot": path.name,
                "repository_snapshot_sha256": hashlib.sha256(raw_payload).hexdigest(),
            }
        )
        return path

    def record_admission_receipt(self) -> Path:
        """Persist a non-executing untrusted-repository admission preflight receipt.

        Enumerates tracked files from Git's index and classifies potential secret,
        agent-config, MCP-config, project-instruction, Git-hook, and Python startup
        surfaces using path metadata and ``lstat`` only. Never executes repository
        hooks, MCP servers, skills, or scripts, and never reads secret file contents.
        """
        if self.worktree is None or self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        arguments = ["ls-files", "--cached", "-z"]
        prefix = "" if self.source_relative == "." else self.source_relative.rstrip("/") + "/"
        if prefix:
            arguments.extend(("--", self.source_relative))
        raw = _run_git(self.worktree, *arguments).stdout.decode("utf-8", errors="replace")
        repository_paths = sorted(item for item in raw.split("\0") if item)
        files = [
            item[len(prefix) :] if prefix and item.startswith(prefix) else item
            for item in repository_paths
        ]
        execution_root = self.execution_root
        discovered: list[dict[str, Any]] = []
        category_counts: Counter[str] = Counter()
        for relative in files:
            classified = classify_repository_surface(relative)
            if classified is None:
                continue
            category, decision, authority = classified
            category_counts[category] += 1
            if len(discovered) < MAX_ADMISSION_SURFACES:
                size_bytes: int | None = None
                try:
                    entry_stat = (execution_root / relative).lstat()
                    size_bytes = int(entry_stat.st_size)
                except OSError:
                    size_bytes = None
                discovered.append(
                    {
                        "path": relative,
                        "category": category,
                        "decision": decision,
                        "authority": authority,
                        "size_bytes": size_bytes,
                        "content_read": False,
                        "sha256": None,
                    }
                )
        total_discovered = sum(category_counts.values())
        payload = {
            "schema": "northstar.repository-admission.v1",
            "start_commit": self.start_commit,
            "source_relative": self.source_relative,
            "non_executing_scan": True,
            "repo_config_auto_loaded": False,
            "secrets_content_read": False,
            "git_hooks_disabled": True,
            "git_filters_neutralized": True,
            "submodules_disabled": True,
            "network_default": "denied",
            "discovered_count": total_discovered,
            "discovered_truncated": total_discovered > len(discovered),
            "category_counts": dict(sorted(category_counts.items())),
            "surfaces": discovered,
        }
        path = self.evidence_dir / "admission.json"
        raw_payload = (
            json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        ).encode("utf-8")
        _atomic_write(path, raw_payload)
        self._write_manifest(
            {
                "admission": path.name,
                "admission_sha256": hashlib.sha256(raw_payload).hexdigest(),
            }
        )
        return path

    def record_task(self, task: CodeTask) -> Path:
        """Persist the immutable host task beside the run manifest."""
        if self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        path = self.evidence_dir / "task.json"
        payload = task.as_dict()
        _atomic_write(
            path,
            (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"),
        )
        self._write_manifest(
            {
                "task": path.name,
                "task_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
        return path

    def record_verification(self, summaries: Sequence[dict[str, Any]]) -> Path:
        """Persist independent completion receipts, including an explicit empty plan."""
        if self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        path = self.evidence_dir / "verification.json"
        payload = {
            "schema": "northstar.code-verification.v1",
            "summaries": list(summaries),
        }
        raw = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _atomic_write(path, raw)
        all_ok = bool(summaries) and all(bool(summary.get("ok", False)) for summary in summaries)
        self._write_manifest(
            {
                "verification": path.name,
                "verification_sha256": hashlib.sha256(raw).hexdigest(),
                "verification_ok": all_ok,
            }
        )
        return path

    def record_phases(self, phases: CodePhaseMachine) -> Path:
        """Seal the latest phase journal into the top-level evidence manifest."""
        if self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        path = phases.path
        try:
            if path.parent.resolve() != self.evidence_dir.resolve():
                raise CodeTaskError("phase evidence belongs to a different run directory")
            raw = path.read_bytes()
        except OSError as error:
            raise CodeTaskError(f"cannot read phase evidence: {error}") from error
        payload = phases.as_dict()
        update = {
            "phases": path.name,
            "phases_sha256": hashlib.sha256(raw).hexdigest(),
            "phase": payload["state"],
            "phase_outcome": payload["outcome"],
        }
        replay = self.evidence_dir / "patch-replay.json"
        if replay.is_file():
            replay_raw = replay.read_bytes()
            try:
                replay_payload = json.loads(replay_raw)
            except json.JSONDecodeError as error:
                raise CodeTaskError(f"patch replay evidence is malformed: {error}") from error
            update.update(
                {
                    "patch_replay": replay.name,
                    "patch_replay_sha256": hashlib.sha256(replay_raw).hexdigest(),
                    "patch_replay_ok": bool(replay_payload.get("ok", False)),
                }
            )
        audit = self.evidence_dir / "patch-audit.json"
        if audit.is_file():
            audit_raw = audit.read_bytes()
            try:
                audit_payload = json.loads(audit_raw)
            except json.JSONDecodeError as error:
                raise CodeTaskError(f"patch audit evidence is malformed: {error}") from error
            update.update(
                {
                    "patch_audit": audit.name,
                    "patch_audit_sha256": hashlib.sha256(audit_raw).hexdigest(),
                    "patch_audit_ok": bool(audit_payload.get("ok", False)),
                }
            )
        delivery = self.evidence_dir / "delivery-seal.json"
        if delivery.is_file():
            delivery_raw = delivery.read_bytes()
            delivery_payload = json.loads(delivery_raw)
            update.update({
                "delivery_seal": delivery.name,
                "delivery_seal_sha256": hashlib.sha256(delivery_raw).hexdigest(),
                "delivery_seal_ok": bool(delivery_payload.get("ok", False)),
            })
        self._write_manifest(update)
        return path

    def capture(self, *, exit_code: int, terminal: str) -> Path:
        """Capture tracked and untracked changes as one binary-capable patch."""
        if self.worktree is None or self.evidence_dir is None:
            raise CodeTaskError("code workspace has not been prepared")
        # Task code may change Git metadata after admission. Recheck the object
        # store before host-side patch collection reads repository objects.
        _reject_external_git_object_alternates(self.worktree)
        # A scratch index makes untracked files visible to the diff without
        # writing the worktree's own index.
        with _temporary_index(self.worktree) as index:
            patch = _current_patch(self.worktree, index=index)
        patch_path = self.evidence_dir / "changes.patch"
        _atomic_write(patch_path, patch)
        status = _run_git(self.worktree, "status", "--short").stdout.decode(
            "utf-8", errors="replace"
        )
        _atomic_write(self.evidence_dir / "git-status.txt", status.encode("utf-8"))
        self._write_manifest(
            {
                "status": terminal,
                "exit_code": int(exit_code),
                "patch": patch_path.name,
                "patch_bytes": len(patch),
                "patch_sha256": hashlib.sha256(patch).hexdigest(),
                "git_status": status.splitlines(),
            }
        )
        return patch_path

    def cleanup(self) -> None:
        """Remove only the disposable worktree; evidence is never removed here."""
        if self.repository is None or self.worktree is None:
            return
        _run_git(self.repository, "worktree", "remove", "--force", str(self.worktree))
        _run_git(self.repository, "worktree", "prune")
        if self._temporary_parent is not None:
            try:
                self._temporary_parent.rmdir()
            except OSError:
                pass
        self._write_manifest({"worktree_removed": True})

    def preserve(self, *, reason: str) -> None:
        self._write_manifest({"worktree_removed": False, "preserved_reason": reason})


@dataclass(frozen=True)
class CodeRunReport:
    """Public summary produced by a ``northstar code`` orchestration."""

    run_id: str
    subtype: str
    start_commit: str
    evidence_dir: str
    patch_path: str
    worktree: str | None
    exit_code: int
    checks: tuple[dict[str, Any], ...] = ()
    verification_path: str = ""
    phase_path: str = ""
    patch_replay_path: str = ""
    patch_audit_path: str = ""
    delivery_seal_path: str = ""
    admission_path: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and self.subtype in {"success", "success_unverified"}

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "subtype": self.subtype,
            "start_commit": self.start_commit,
            "evidence_dir": self.evidence_dir,
            "patch_path": self.patch_path,
            "worktree": self.worktree,
            "exit_code": self.exit_code,
            "checks": list(self.checks),
            "verification_path": self.verification_path,
            "phase_path": self.phase_path,
            "patch_replay_path": self.patch_replay_path,
            "patch_audit_path": self.patch_audit_path,
            "delivery_seal_path": self.delivery_seal_path,
            "admission_path": self.admission_path,
        }
