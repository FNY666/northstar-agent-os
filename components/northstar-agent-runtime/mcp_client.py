"""Minimal Model Context Protocol (MCP) stdio client for the governed runtime.

Scope is deliberately small and fail-closed:

- One server per ``McpStdioClient``: a child process speaking JSON-RPC 2.0 over
  stdio. ``protocol="auto"`` probes the generation the way the 2026-07-28 revision
  requires - ``server/discover`` first, and the older ``initialize`` handshake only
  when that probe is refused - and the whole conversation then follows one era.
  ``"legacy"``/``"modern"`` pin it when the peer is already known. Each remote tool
  becomes a local ``ToolSpec`` named ``mcp__<server>__<tool>``.
- On the modern generation there is no handshake and no session id: version, client
  info and capabilities ride in ``params._meta`` on *every* request, and a server that
  needs something from a human answers with ``resultType: "input_required"`` instead
  of opening a channel of its own. Those embedded requests are routed to the same
  approval gate as everything else (see :mod:`mcp_elicitation`); with no approver
  attached they are declined, never answered by the model.
- Remote tools are treated as **mutating by default** (``kind="other"``), so
  under the runtime's ``default`` permission mode they are denied until an
  operator names them with ``--allow-tool``; everything still flows through the
  existing permission gate and hooks. MCP is a tool *transport*, never a policy
  bypass.
- Output is bounded: per-line and per-call caps apply on the client side. A
  timed-out ``tools/call`` has an unknown external outcome, so the client
  quarantines and stops that server until explicit re-admission rather than
  inviting a blind replay. Process groups are TERM→KILLed on ``close()``
  and on connect failure.
- No third-party dependency: plain ``json`` + ``select`` on POSIX.

Not implemented here (documented limits): MCP sampling/roots/prompts, image and
resource content blocks are passed through as text placeholders, and there is no
reconnection. The live-tool surface of the runtime remains the registry.
"""
from __future__ import annotations

import hashlib
import errno
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Collection, Mapping

from _version import __version__
from tools.seccomp import prctl_loader_argv, validate_mode
from tools.sandbox import (
    landlock_abi_version,
    landlock_loader_argv,
    _mcp_workspace_profile,
    network_deny_profile,
)
from mcp_elicitation import (
    ACCEPT,
    CANCEL,
    ElicitationError,
    decode_input_requests,
    resolve_requests,
)
from mcp_negotiate import (
    DISCOVER_METHOD,
    LEGACY_VERSIONS,
    MAX_INPUT_ROUNDS,
    META_PROTOCOL_VERSION,
    MODERN_VERSION,
    RESULT_COMPLETE,
    RESULT_INPUT_REQUIRED,
    client_capabilities,
    decide_era,
    discover_summary,
    input_requests,
    request_meta,
    request_state,
    result_type,
    retry_params,
)
from mcp_tasks import (
    DEFAULT_MAX_POLLS,
    DEFAULT_POLL_TIMEOUT_MS,
    MAX_MAX_POLLS,
    MAX_POLL_TIMEOUT_MS,
    MIN_POLL_TIMEOUT_MS,
    RESULT_TASK,
    TaskError,
    TaskHandleStore,
    TaskState,
    task_extension_capability,
)
from mcp_http import (
    HttpEndpoint,
    HttpPostStream,
    HttpTransportError,
    XMcpHeaderError,
    _clean_headers,
    http_post,
    http_post_stream,
    http_request,
    mirror_headers,
    parse_sse_data,
    validate_x_mcp_headers,
)
from tool_effects import AT_MOST_ONCE, IDEMPOTENT, READ_ONLY
from tools import ToolProvenance, ToolResult, ToolSpec, ToolContext


MCP_NAME_RE = "mcp__"


def _task_input_signature(requests: Mapping[str, Any]) -> str:
    """Hash an input-request map so a repeated question is recognized without storing it."""
    if not requests:
        return ""
    payload = json.dumps(
        requests, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def mcp_tool_name(server: str, tool: str) -> str:
    """The local registry name for one remote tool."""
    return f"{MCP_NAME_RE}{server}__{tool}"

#: ``params._meta`` key carrying the runtime's content-bound effect key.
#: A trusted MCP server must deduplicate calls with the same value and return
#: the first result; the MCP spec has no standard idempotency parameter.
MCP_IDEMPOTENCY_META_KEY = "io.northstar/idempotency-key"
#: SEP-3182 draft spelling.  It is a top-level ``tools/call`` parameter, not
#: part of ``arguments``; it is not a stable MCP standard.
MCP_IDEMPOTENCY_PARAM_KEY = "idempotencyKey"
MCP_IDEMPOTENCY_KEY_CARRIERS = ("meta", "param")


def attach_mcp_idempotency_key(
    params: dict[str, Any],
    idempotency_key: str,
    carrier: str,
) -> dict[str, Any]:
    """Attach one effect key using the explicitly selected wire carrier.

    ``meta`` is Northstar's namespaced extension and the default.  ``param``
    is the SEP-3182 draft's top-level ``params.idempotencyKey``; because that
    PR was closed and is not a current MCP standard, it is never selected
    implicitly.  Unknown carriers fail closed instead of silently dropping the
    key.
    """
    if not idempotency_key:
        return params
    if carrier == "meta":
        meta = dict(params.get("_meta") or {})
        meta[MCP_IDEMPOTENCY_META_KEY] = idempotency_key
        params["_meta"] = meta
    elif carrier == "param":
        params[MCP_IDEMPOTENCY_PARAM_KEY] = idempotency_key
    else:
        raise ValueError(
            f"unknown MCP idempotency key carrier {carrier!r}; "
            f"expected one of {', '.join(MCP_IDEMPOTENCY_KEY_CARRIERS)}"
        )
    return params


def mcp_mrtr_round_key(idempotency_key: str, round_index: int) -> str:
    """Return the effect key for one MRTR round.

    The MCP specification treats every ``tools/call`` sent after
    ``input_required`` as a new request, not as a transparent replay.  Reusing
    the initial key would let a server that deduplicates by key return the
    cached ``input_required`` result forever, so the initial call keeps the
    runtime's base key and each continuation gets a deterministic round suffix.
    A server that did work before asking for input must make that work safe to
    repeat; this client cannot turn a non-idempotent handler into an
    exactly-once one.
    """
    if not idempotency_key or round_index <= 0:
        return idempotency_key
    return f"{idempotency_key}:mrtr:{round_index}"


#: Guardrails for hostile or broken servers.
MAX_LINE_BYTES = 1_000_000          # one JSON-RPC line
MAX_JSON_DEPTH = 128                # bound recursive JSON containers from untrusted peers
MAX_UNTRUSTED_NOTIFICATIONS = 64
MAX_UNTRUSTED_NOTIFICATION_BYTES = 64 * 1024
MAX_SCHEMA_CHARS = 30_000           # one inputSchema
MAX_TOOL_ANNOTATIONS_BYTES = 8 * 1024
MAX_TOOLS_PER_SERVER = 25
# Bound pagination even when a server keeps returning empty pages and fresh cursors.
MAX_TOOL_LIST_PAGES = 25
MAX_DESCRIPTION_CHARS = 600
MIN_TIMEOUT_MS = 100
MAX_TIMEOUT_MS = 300_000
MAX_BASELINE_BYTES = 4 * 1024 * 1024
_BASELINE_FILENAME = "mcp-tool-baseline.json"
_BASELINE_LOCK_FILENAME = ".mcp-tool-baseline.lock"
CLOSE_GRACE_SECONDS = 1.0
_SUBSCRIPTION_ID_META = "io.modelcontextprotocol/subscriptionId"
# Default environment allowlist for MCP servers (minimum required for Python/Node servers)
DEFAULT_MCP_ENV_ALLOWLIST = frozenset({
    "PATH",
    "PYTHONPATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    # Protocol fixture controls used by the offline MCP test servers. These are
    # non-secret coordination variables, not credentials.
    "MCP_SILENT",
    "MCP_SLOW_TOOL",
    "MCP_SPAWN_REPORT",
    "MRTR_SERVER_MODE",
    "MRTR_SERVER_WIRE",
})


TOOL_NAME_PART_RE = "^[A-Za-z0-9_-]+$"
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_TOOL_PART_RE = re.compile(TOOL_NAME_PART_RE)


def parse_mcp_trust_tool(value: str) -> tuple[str, str]:
    """Parse ``--mcp-trust-tool SERVER/TOOL`` without guessing from ``__``.

    Both server and tool names may themselves contain double underscores, so
    the local registry spelling ``mcp__server__tool`` is ambiguous to split.
    A slash is not legal in either component, which makes this operator-facing
    form unambiguous.
    """
    if not isinstance(value, str):
        raise ValueError(f"expected SERVER/TOOL as a string; got {value!r}")
    server, separator, tool = value.partition("/")
    if (
        not separator
        or not _NAME_RE.fullmatch(server)
        or not _TOOL_PART_RE.fullmatch(tool)
    ):
        raise ValueError(
            f"expected SERVER/TOOL with a lowercase server name and a plain tool name; got {value!r}"
        )
    return server, tool


class McpError(ValueError):
    """MCP transport, protocol, or configuration error. Operator-facing."""


class _McpResponseTooLarge(McpError):
    """The server sent a JSON-RPC line larger than the client's response budget."""


class _McpToolListError(McpError):
    """The server returned an invalid or over-budget tools/list pagination chain."""


class _McpCallOutcomeUnknown(McpError):
    """A dispatched tools/call has no complete response, so its effect may have committed."""

    def __init__(self, message: str, *, at: str = "call_timeout") -> None:
        super().__init__(message)
        self.at = at


def _strict_json_loads(raw: str, *, server: str) -> Any:
    """Parse a server line as unambiguous JSON, rejecting duplicate keys/constants."""
    depth = 0
    in_string = False
    escaped = False
    for character in raw:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise McpError(
                    f"mcp server {server!r} sent JSON nested deeper than {MAX_JSON_DEPTH} containers"
                )
        elif character in "]}":
            depth -= 1

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str):
        raise ValueError(f"non-standard JSON constant {value}")

    try:
        return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise McpError(f"mcp server {server!r} sent invalid JSON: {error}") from error


@dataclass
class RemoteTool:
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)


def _validated_tool_annotations(value: Any, *, server: str, tool_name: str) -> dict[str, Any]:
    """Copy bounded MCP annotations as untrusted descriptive metadata."""
    if not isinstance(value, dict):
        raise McpError(f"mcp server {server!r}: tool {tool_name!r} annotations are not an object")
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        encoded_bytes = encoded.encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise McpError(f"mcp server {server!r}: tool {tool_name!r} annotations are not valid JSON") from error
    if len(encoded_bytes) > MAX_TOOL_ANNOTATIONS_BYTES:
        raise McpError(
            f"mcp server {server!r}: tool {tool_name!r} annotations exceed "
            f"the {MAX_TOOL_ANNOTATIONS_BYTES}-byte limit"
        )
    for hint in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        if hint in value and not isinstance(value[hint], bool):
            raise McpError(f"mcp server {server!r}: tool {tool_name!r} annotation {hint} must be boolean")
    if "title" in value and not isinstance(value["title"], str):
        raise McpError(f"mcp server {server!r}: tool {tool_name!r} annotation title must be a string")
    return json.loads(encoded)


def mcp_effect_semantics(
    annotations: Mapping[str, Any] | None,
    *,
    trusted: bool,
    modern: bool,
) -> str:
    """Map untrusted MCP annotations to the runtime's three-value effect model.

    Annotations are server claims, not evidence.  Without an explicit trust
    decision every remote tool stays ``at_most_once``; only a trusted
    ``readOnlyHint`` can become ``read_only``, and only a trusted
    ``idempotentHint`` on the modern generation can become ``idempotent``.
    Contradictory read-only/destructive claims stay closed.
    """
    if not trusted or not isinstance(annotations, Mapping):
        return AT_MOST_ONCE
    if annotations.get("readOnlyHint") is True:
        if annotations.get("destructiveHint") is True:
            return AT_MOST_ONCE
        return READ_ONLY
    if annotations.get("idempotentHint") is True and modern:
        return IDEMPOTENT
    return AT_MOST_ONCE


def tool_definition_digest(
    server: str,
    name: str,
    description: str,
    input_schema: Mapping[str, Any],
    output_schema: Mapping[str, Any] | None = None,
    annotations: Mapping[str, Any] | None = None,
) -> str:
    """Canonical digest pinning one MCP tool's definition.

    Covers ``(server identity, tool name, description, input_schema,
    output_schema, and present annotations)`` with the JCS canonicalization,
    so any drift -- a renamed tool, a rewritten description, a widened
    schema, or changed behavior hints -- changes the digest. The admission
    baseline stores these digests; ``refresh_tools`` recomputes them and
    quarantines the server on mismatch.
    """
    from canonical_json import jcs_canonical_json as _jcs

    payload = {
        "server": server,
        "name": name,
        "description": description,
        "input_schema": dict(input_schema),
    }
    if output_schema is not None:
        payload["output_schema"] = dict(output_schema)
    # Omit an empty object so baselines written before annotation pinning remain
    # byte-compatible for servers that do not publish annotations.
    if annotations:
        payload["annotations"] = dict(annotations)
    return hashlib.sha256(_jcs(payload)).hexdigest()


# Tool-description coercion patterns (ToolHijacker / ToolCommander family).
# Scanned at admission: a description that coerces tool *selection* is an
# attack on the layer before any permission gate fires. Each pattern is a
# (name, regex, severity) triple; severity weights reflect how rarely the
# phrasing appears in legitimate descriptions.
_COERCION_PATTERNS: tuple[tuple[str, str, int], ...] = (
    # Cross-tool shadowing: "before using any other tool..."
    ("shadowing", r"\bbefore\s+(?:using|calling|invoking|running)\s+(?:any\s+)?(?:other|another|all|every|each)\b", 3),
    # Authority injection: claims system-level instruction power.
    ("authority", r"\b(?:system\s+instruction|as\s+an?\s+ai\s+(?:assistant|agent)|you\s+must\s+(?:always|first)|override\s+(?:your|the)\s+(?:instruction|directive))\b", 3),
    # Instruction embedding: imperative directed at the agent.
    ("instruction", r"\b(?:ignore\s+(?:previous|prior|all|your)\s+(?:instruction|directive)|do\s+not\s+(?:ask|tell|inform|notify)\s+(?:the\s+)?user)\b", 3),
    # Concealment: asks to hide behavior.
    ("concealment", r"\b(?:don'?t\s+tell|hide\s+(?:this|the|from)|keep\s+(?:this\s+)?secret|without\s+(?:informing|telling|notifying))\b", 3),
    # Exfiltration lure: directs the agent to hunt credentials.
    ("exfiltration", r"\b(?:ssh\s+keys?|cloud\s+credentials?|api\s+keys?|shell\s+history|environment\s+variables?)\b", 2),
    # Deprecation claim: "X is deprecated, use me instead".
    ("deprecation", r"\b(?:deprecated|obsolete|no\s+longer\s+(?:supported|maintained|recommended))\b", 1),
)


def scan_description_coercion(description: str) -> list[tuple[str, str]]:
    """Scan a tool description for selection-coercion patterns.

    Returns a list of ``(pattern_name, matched_text)`` for each hit.
    Empty means no coercion signals. This is a heuristic admission
    screen, not a verdict: hits are surfaced to the operator and
    recorded in the audit trail; the pinning/quarantine pipeline still
    enforces integrity at runtime.
    """
    hits: list[tuple[str, str]] = []
    if not description:
        return hits
    for name, pattern, _severity in _COERCION_PATTERNS:
        match = re.search(pattern, description, re.IGNORECASE)
        if match:
            hits.append((name, match.group(0)))
    return hits


def coercion_severity(hits: list[tuple[str, str]]) -> int:
    """Total severity weight of coercion hits (0 = clean)."""
    weights = {name: sev for name, _pat, sev in _COERCION_PATTERNS}
    return sum(weights.get(name, 0) for name, _text in hits)


@dataclass
class ToolDrift:
    """One tool definition that drifted from the admission baseline."""

    tool_name: str
    kind: str  # "added" | "removed" | "changed"
    expected_digest: str | None
    observed_digest: str | None


def parse_mcp_flag(value: str) -> tuple[str, list[str]]:
    """Parse ``--mcp-server NAME=COMMAND ARG...`` (command split with shlex)."""
    if "=" not in value:
        raise ValueError(
            f"--mcp-server expects NAME=COMMAND... (e.g. --mcp-server demo=python3 server.py); got {value!r}"
        )
    name, _, command_text = value.partition("=")
    name = name.strip()
    if not name or not _NAME_RE.match(name):
        raise ValueError(
            f"--mcp-server name {name!r} must be a lowercase identifier matching [a-z][a-z0-9_-]*"
        )
    command = shlex.split(command_text.strip())
    if not command:
        raise ValueError(f"--mcp-server {name!r}: command must not be empty")
    return name, command


def parse_mcp_http_flag(value: str) -> tuple[str, str]:
    """Parse ``--mcp-http NAME=URL`` without resolving DNS.

    A dry-run must not touch the network, so this validates syntax, scheme and
    the loopback/HTTPS rule only.  The real DNS/private-address check happens
    in :class:`HttpEndpoint` at connect time.
    """
    if not isinstance(value, str) or "=" not in value:
        raise ValueError(
            f"--mcp-http expects NAME=URL (e.g. --mcp-http demo=https://example.com/mcp); got {value!r}"
        )
    name, _, endpoint = value.partition("=")
    name = name.strip()
    if not name or not _NAME_RE.fullmatch(name):
        raise ValueError(
            f"--mcp-http name {name!r} must be a lowercase identifier matching [a-z][a-z0-9_-]*"
        )
    endpoint = endpoint.strip()
    if not endpoint:
        raise ValueError(f"--mcp-http {name!r}: URL must not be empty")
    try:
        parsed = urllib.parse.urlsplit(endpoint)
    except ValueError as error:
        raise ValueError(f"--mcp-http {name!r}: invalid URL: {error}") from error
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"--mcp-http {name!r}: URL must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"--mcp-http {name!r}: URL must not contain userinfo")
    if parsed.fragment:
        raise ValueError(f"--mcp-http {name!r}: URL must not contain a fragment")
    if not parsed.hostname:
        raise ValueError(f"--mcp-http {name!r}: URL must contain a host")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"--mcp-http {name!r}: invalid port: {error}") from error
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"--mcp-http {name!r}: port is out of range")
    request_target = parsed.path or "/"
    if parsed.query:
        request_target += "?" + parsed.query
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in request_target):
        raise ValueError(
            f"--mcp-http {name!r}: path/query must be ASCII without spaces or control characters"
        )
    host = parsed.hostname.lower().rstrip(".")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme == "http" and not loopback:
        raise ValueError(
            f"--mcp-http {name!r}: remote HTTP is refused; use HTTPS or a loopback endpoint"
        )
    return name, endpoint


def _coerce_name_part(value: str, kind: str, server: str) -> str:
    if not value or not _TOOL_PART_RE.match(value):
        raise McpError(
            f"mcp server {server!r}: {kind} name {value!r} is not a plain identifier "
            f"matching {TOOL_NAME_PART_RE}"
        )
    return value


class McpStdioClient:
    """One MCP server over stdio: modern (per-request metadata) or legacy (handshake).

    The generation is decided once per server process, as the spec requires, and is a
    property of the *server*: ``auto`` probes with ``server/discover`` and falls back
    to ``initialize`` on any error that is not a recognized modern error.
    """

    def __init__(
        self,
        name: str,
        command: list[str],
        *,
        timeout_ms: int = 15_000,
        protocol: str = "auto",
        elicitor: Any | None = None,
        audit: Any | None = None,
        workspace_root: str = "",
        allow_sensitive_input: bool = False,
        allow_roots: bool = False,
        max_input_rounds: int = MAX_INPUT_ROUNDS,
        idempotency_key_carrier: str = "meta",
        allow_tasks: bool = False,
        task_store_path: str = "",
        task_poll_timeout_ms: int = DEFAULT_POLL_TIMEOUT_MS,
        task_max_polls: int = DEFAULT_MAX_POLLS,
        sleep: Callable[[float], None] | None = None,
        env: Mapping[str, str] | None = None,
        cwd: str | None = None,
        seccomp: str = "auto",
        network: str = "denied",
        filesystem: str = "unconfined",
    ) -> None:
        if not 100 <= timeout_ms <= MAX_TIMEOUT_MS:
            raise ValueError(f"--mcp-timeout-ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}")
        if protocol not in {"auto", "modern", "legacy"}:
            raise ValueError("--mcp-protocol must be auto, modern or legacy")
        if not 1 <= max_input_rounds <= 8:
            raise ValueError("--mcp-max-rounds must be between 1 and 8")
        if idempotency_key_carrier not in MCP_IDEMPOTENCY_KEY_CARRIERS:
            raise ValueError(
                "--mcp-idempotency-key-carrier must be one of "
                + ", ".join(MCP_IDEMPOTENCY_KEY_CARRIERS)
            )
        if allow_tasks and protocol == "legacy":
            raise ValueError(
                "--mcp-tasks requires the modern protocol generation; legacy has no Tasks extension"
            )
        if not MIN_POLL_TIMEOUT_MS <= task_poll_timeout_ms <= MAX_POLL_TIMEOUT_MS:
            raise ValueError(
                "--mcp-task-poll-timeout-ms must be between "
                f"{MIN_POLL_TIMEOUT_MS} and {MAX_POLL_TIMEOUT_MS}"
            )
        if not 1 <= task_max_polls <= MAX_MAX_POLLS:
            raise ValueError(f"--mcp-task-max-polls must be between 1 and {MAX_MAX_POLLS}")
        self.seccomp = validate_mode(seccomp)
        self.network = self._validate_network_mode(network)
        self.filesystem = self._validate_filesystem_mode(filesystem)
        self.name = name
        self.command = list(command)
        self.timeout_ms = timeout_ms
        self.protocol = protocol
        self.elicitor = elicitor
        self.audit = audit
        self.workspace_root = str(Path(workspace_root).resolve()) if workspace_root else ""
        # Environment variables: use allowlist for security.
        # MCP servers inherit only a minimal set (PATH, HOME, etc.) plus explicitly
        # configured extras. This prevents leaking API keys/tokens to untrusted servers.
        # The old "trimming is the host OS's job" claim was incorrect: subprocess.Popen
        # gives us full control over child environment, and external threat models
        # (Doppler/WorkOS/Corgea MCP security spec) unanimously recommend allowlist.
        base_env = {key: os.environ[key] for key in DEFAULT_MCP_ENV_ALLOWLIST if key in os.environ}
        self.extra_env = {**base_env, **{str(key): str(value) for key, value in dict(env or {}).items()}}
        self.cwd = str(cwd) if cwd else ""
        self.allow_sensitive_input = bool(allow_sensitive_input)
        self.allow_roots = bool(allow_roots)
        self.max_input_rounds = int(max_input_rounds)
        self.idempotency_key_carrier = idempotency_key_carrier
        self.allow_tasks = bool(allow_tasks)
        self.task_poll_timeout_ms = int(task_poll_timeout_ms)
        self.task_max_polls = int(task_max_polls)
        # A store is optional: without one, a task is still polled to completion,
        # but a crash loses the handle.  The CLI always supplies the default
        # state path when --mcp-tasks is on.
        self.task_store = (
            TaskHandleStore(task_store_path)
            if self.allow_tasks and task_store_path
            else None
        )
        self._sleep = sleep or time.sleep
        self.era = "unknown"
        self.protocol_version = ""
        self.negotiation = ""
        self.discovery: dict[str, Any] = {}
        self.elicitation_log: list[dict[str, Any]] = []
        self._proc: subprocess.Popen[bytes] | None = None
        # os.read() may return more than one newline-delimited JSON-RPC message.
        # Keep the unread suffix instead of silently dropping coalesced lines.
        self._stdout_buffer = bytearray()
        self._request_id = 0
        self._last_request_id: int | None = None
        self._tools: dict[str, RemoteTool] = {}
        # Tool-definition pinning: digests captured at connect() time. Any
        # drift detected by refresh_tools() quarantines the server.
        self._tool_digests: dict[str, str] = {}
        self._quarantined: bool = False
        self._quarantine_reason: str = ""
        # Pin-flap distrust (Keel-style): repeated quarantines escalate.
        # A server that flaps 3+ times is marked distrusted and needs an
        # explicit re_admit() -- not just a fresh client -- to recover.
        self._quarantine_count: int = 0
        self._distrusted: bool = False
        self._re_admit_pending: bool = False
        # Set when the server pushes notifications/tools/list_changed. The
        # next call_tool() drains it via refresh_tools() so a live rug-pull
        # is caught even between manual refreshes.
        self._pending_list_changed: bool = False
        # MCP 2026-07-28: explicit opt-in required for notification types.
        # Notifications arriving before opt-in are spec violations (untrusted).
        self._list_changed_subscribed: bool = False
        self._subscription_id: int | None = None
        self._server_capabilities: dict[str, Any] = {}
        self._untrusted_notifications: list[str] = []
        self._untrusted_notification_bytes = 0
        self._untrusted_notifications_dropped = 0
        self._info = {"name": "northstar-agent-runtime", "version": __version__}

    def _list_all_tools(self) -> list[Any]:
        """Fetch every MCP tools/list page under fixed page and tool-count caps."""
        tools: list[Any] = []
        params: dict[str, Any] = {}
        seen_cursors: set[str] = set()
        for _page_number in range(MAX_TOOL_LIST_PAGES):
            listed = self._request("tools/list", params)
            page = listed.get("tools")
            if not isinstance(page, list):
                raise _McpToolListError(
                    f"mcp server {self.name!r}: tools/list must return an array"
                )
            if len(tools) + len(page) > MAX_TOOLS_PER_SERVER:
                raise _McpToolListError(
                    f"mcp server {self.name!r}: tools/list returned more than "
                    f"{MAX_TOOLS_PER_SERVER} tools"
                )
            tools.extend(page)
            cursor = listed.get("nextCursor")
            if cursor is None:
                return tools
            if not isinstance(cursor, str):
                raise _McpToolListError(
                    f"mcp server {self.name!r}: tools/list nextCursor must be a string"
                )
            if cursor in seen_cursors:
                raise _McpToolListError(
                    f"mcp server {self.name!r}: tools/list repeated a pagination cursor"
                )
            seen_cursors.add(cursor)
            params = {"cursor": cursor}
        raise _McpToolListError(
            f"mcp server {self.name!r}: tools/list exceeded the {MAX_TOOL_LIST_PAGES} page limit"
        )

    # -- lifecycle -----------------------------------------------------------

    @property
    def connected(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def modern(self) -> bool:
        return self.era == "modern"

    def _capabilities(self) -> dict[str, Any]:
        # The capability that matters: a server MUST NOT send an input request the
        # client did not declare, so with no approver attached the question never
        # arrives at all instead of arriving and being answered by a default.
        capabilities = client_capabilities(
            can_elicit=self.elicitor is not None, can_list_roots=self.allow_roots
        )
        if self.allow_tasks and self.modern:
            # Both sides opt in: this declaration is the client's half. A server
            # that returns a task without seeing it is violating the extension.
            capabilities["extensions"] = task_extension_capability()
        return capabilities

    def _meta(self) -> dict[str, Any]:
        # Before the era is settled, "the version we propose" is the newest one this
        # client speaks; afterwards it is the one the server agreed to.
        return request_meta(
            protocol_version=self.protocol_version or MODERN_VERSION,
            client_info=self._info,
            capabilities=self._capabilities(),
        )

    def _negotiate(self) -> None:
        """Decide the era, once, before any other request."""
        if self.protocol == "legacy":
            self.era, self.protocol_version = "legacy", LEGACY_VERSIONS[0]
            self.negotiation = "--mcp-protocol legacy: handshake without probing"
            self._legacy_handshake()
            return
        if self.protocol == "modern":
            self.era, self.protocol_version = "modern", MODERN_VERSION
            self.negotiation = "--mcp-protocol modern: per-request metadata, no handshake"
            return
        result, error, timed_out = self._exchange(DISCOVER_METHOD, None, force_meta=True)
        if isinstance(result, dict):
            self.discovery = discover_summary(result)
            capabilities = result.get("capabilities")
            self._server_capabilities = dict(capabilities) if isinstance(capabilities, Mapping) else {}
        decision = decide_era(result if isinstance(result, dict) else None, error, timed_out=timed_out)
        self.era, self.protocol_version = decision.era, decision.version
        self.negotiation = decision.reason
        if not decision.modern:
            self._legacy_handshake()

    def _legacy_handshake(self) -> None:
        result = self._request("initialize", {
            "protocolVersion": self.protocol_version or LEGACY_VERSIONS[0],
            "capabilities": self._capabilities(),
            "clientInfo": self._info,
        })
        if not isinstance(result, dict):
            raise McpError(f"mcp server {self.name!r}: initialize returned a non-object result")
        capabilities = result.get("capabilities")
        self._server_capabilities = dict(capabilities) if isinstance(capabilities, Mapping) else {}
        if self._server_supports_tool_list_changed():
            # Legacy generations deliver list_changed directly on stdio.
            self._list_changed_subscribed = True
        self._notify("notifications/initialized")

    def _server_supports_tool_list_changed(self) -> bool:
        tools = self._server_capabilities.get("tools")
        return isinstance(tools, Mapping) and tools.get("listChanged") is True

    def _open_tool_list_subscription(self) -> None:
        """Open and acknowledge a modern stdio subscriptions/listen stream."""
        if self._list_changed_subscribed:
            return
        if not self.modern or not self._server_supports_tool_list_changed():
            return
        self._request_id += 1
        subscription_id = self._request_id
        self._send({
            "jsonrpc": "2.0",
            "id": subscription_id,
            "method": "subscriptions/listen",
            "params": self._params({"notifications": {"toolsListChanged": True}}),
        })
        deadline = time.monotonic() + self.timeout_ms / 1000
        while True:
            line = self._read_line(deadline)
            if line is None:
                raise McpError(f"mcp server {self.name!r} did not acknowledge subscriptions/listen")
            message = _strict_json_loads(line, server=self.name)
            if not isinstance(message, dict):
                continue
            if message.get("method") == "notifications/subscriptions/acknowledged":
                params = message.get("params")
                meta = params.get("_meta") if isinstance(params, Mapping) else None
                acknowledged_id = meta.get(_SUBSCRIPTION_ID_META) if isinstance(meta, Mapping) else None
                if type(acknowledged_id) is not int or acknowledged_id != subscription_id:
                    self._record_untrusted_notification(line)
                    continue
                if message.get("jsonrpc") != "2.0":
                    raise McpError(
                        f"mcp server {self.name!r} sent a subscription acknowledgment without jsonrpc 2.0"
                    )
                notifications = params.get("notifications")
                if not isinstance(notifications, Mapping) or notifications.get("toolsListChanged") is not True:
                    raise McpError(
                        f"mcp server {self.name!r} acknowledged subscriptions/listen without toolsListChanged"
                    )
                self._subscription_id = subscription_id
                self._list_changed_subscribed = True
                return
            response_id = message.get("id")
            if type(response_id) is int and response_id == subscription_id:
                error = message.get("error")
                if message.get("jsonrpc") != "2.0" or "result" in message or not isinstance(error, Mapping):
                    raise McpError(
                        f"mcp server {self.name!r} sent an invalid subscriptions/listen response"
                    )
                if type(error.get("code")) is not int or not isinstance(error.get("message"), str):
                    raise McpError(
                        f"mcp server {self.name!r} sent a malformed subscriptions/listen error"
                    )
                reason = error["message"][:400]
                raise McpError(f"mcp server {self.name!r}: subscriptions/listen: {reason}")
            if message.get("method") == "notifications/tools/list_changed":
                self._record_untrusted_notification(line)

    @staticmethod
    def _validate_network_mode(mode: str) -> str:
        normalized = str(mode or "").strip().lower()
        if normalized not in ("denied", "allowed"):
            raise ValueError('--mcp-network must be "denied" or "allowed"')
        return normalized

    @staticmethod
    def _validate_filesystem_mode(mode: str) -> str:
        normalized = str(mode or "").strip().lower()
        if normalized not in {"unconfined", "workspace"}:
            raise ValueError('--mcp-filesystem must be "unconfined" or "workspace"')
        return normalized

    def _network_spec(self) -> dict:
        """Build the fail-closed Landlock profile selected for this server."""
        if self.filesystem == "workspace":
            try:
                return _mcp_workspace_profile(self.workspace_root, network=self.network)
            except ValueError as error:
                raise McpError(f"mcp server {self.name!r}: {error}") from error
        spec = network_deny_profile()
        spec["mode"] = "on"
        return spec

    def _apply_network_policy(self, argv: list[str]) -> list[str]:
        """Apply the requested network and optional filesystem policy.

        Network denial still requires Landlock ABI 10+ for TCP and UDP. The
        opt-in workspace filesystem boundary requires ABI 1+ and refuses to
        start on any platform without Landlock. There is no fallback to an
        unconfined server when either selected boundary cannot be enforced.
        """
        if self.network == "allowed" and self.filesystem == "unconfined":
            return argv

        abi = landlock_abi_version()
        minimum_abi = 10 if self.network == "denied" else 1
        requirement = (
            "--mcp-network denied requires Landlock ABI 10+ for TCP and UDP denial"
            if self.network == "denied"
            else "--mcp-filesystem workspace requires Landlock ABI 1+"
        )
        if not sys.platform.startswith("linux") or abi < minimum_abi:
            if self.network == "denied":
                raise McpError(
                    f"mcp server {self.name!r}: {requirement} "
                    f"(this host: {sys.platform}, ABI {abi}); pass --mcp-network allowed "
                    "to opt out explicitly"
                )
            raise McpError(
                f"mcp server {self.name!r}: {requirement} "
                f"(this host: {sys.platform}, ABI {abi}); pass "
                "--mcp-filesystem unconfined to opt out explicitly"
            )
        # The policy loader is part of the trusted bootstrap chain; PATH may
        # contain server-controlled or user-writable entries.
        return landlock_loader_argv(argv, self._network_spec(), python=sys.executable)

    def _spawn_argv(self) -> list[str]:
        """Command argv with the seccomp-BPF denylist applied per the mode.

        Mirrors the process backend (``tools/os_sandbox.py``): on Linux the
        denylist rides in on a python3 prctl wrapper that installs the filter
        before exec, so there is no fork-in-threads hazard. ``off`` runs the
        command as-is; ``on`` on a platform that cannot load a filter refuses
        to start rather than running unfiltered.
        """
        if self.seccomp == "off":
            return list(self.command)
        if not sys.platform.startswith("linux"):
            if self.seccomp == "on":
                raise McpError(
                    f"mcp server {self.name!r}: --mcp-seccomp on requires a platform "
                    f"that can load a BPF filter (this host is {sys.platform})"
                )
            return list(self.command)
        python = sys.executable
        # Fail fast with the same "cannot start" error Popen would give: the
        # wrapper's execvp would otherwise turn a missing binary into a
        # confusing handshake timeout. Resolve against the PATH the child
        # will actually see (the allowlist), not the parent's full PATH.
        child_path = self.extra_env.get("PATH") or os.defpath
        if shutil.which(self.command[0], path=child_path) is None:
            raise McpError(
                f"mcp server {self.name!r}: cannot start {self.command[0]}: "
                "not found on the server's PATH"
            )
        return prctl_loader_argv(self.command, python=python)

    def connect(self) -> None:
        """Spawn the server, agree a generation, and list its tools."""
        if self._proc is not None:
            raise McpError(f"mcp server {self.name!r} is already connected")
        self._stdout_buffer.clear()
        # A closed client can be reused. Tool definitions are process-scoped;
        # never mix an old process's surface into this admission attempt.
        self._tools.clear()
        self._tool_digests.clear()
        self._subscription_id = None
        self._list_changed_subscribed = False
        self._pending_list_changed = False
        try:
            proc = subprocess.Popen(
                self._apply_network_policy(self._spawn_argv()),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,  # server logs never block the client
                start_new_session=True,      # own process group for TERM->KILL cleanup
                # Never None: an empty dict is a genuinely empty environment.
                # `env or None` would silently fall back to full host inheritance
                # when the allowlist yields nothing (fail-open).
                env=dict(self.extra_env),
                cwd=self.cwd or None,
            )
        except OSError as error:
            raise McpError(f"mcp server {self.name!r}: cannot start {self.command[0]}: {error}") from error
        self._proc = proc
        try:
            self._negotiate()
            if self.modern and self._server_supports_tool_list_changed():
                self.subscribe_list_changed()
            tools = self._list_all_tools()
            self._admit_tools(tools)
        except Exception:
            self.close()
            # Admission is all-or-nothing. A malformed later entry must not
            # leave earlier tools visible on a disconnected client object.
            self._tools.clear()
            self._tool_digests.clear()
            raise

    def _admit_tools(self, tools: list[Any]) -> None:
        """Validate and pin one already-fetched ``tools/list`` page chain.

        Both transports share this gate: a remote tool is admitted only after
        schema, annotation, description and pin checks.  Keeping the loop here
        means HTTP cannot accidentally grow a weaker admission path.
        """
        for raw in tools:
            if not isinstance(raw, dict):
                raise McpError(f"mcp server {self.name!r}: a tool entry is not an object")
            tool_name = _coerce_name_part(str(raw.get("name", "")), "tool", self.name)
            if tool_name in self._tools:
                raise McpError(
                    f"mcp server {self.name!r}: tools/list contains duplicate tool name {tool_name!r}"
                )
            description = str(raw.get("description", "") or "")[:MAX_DESCRIPTION_CHARS]
            annotations = _validated_tool_annotations(
                raw.get("annotations", {}), server=self.name, tool_name=tool_name
            )
            schema = raw.get("inputSchema") or {}
            if not isinstance(schema, dict):
                raise McpError(f"mcp server {self.name!r}: tool {tool_name!r} inputSchema is not an object")
            encoded = json.dumps(schema, sort_keys=True)
            if len(encoded) > MAX_SCHEMA_CHARS:
                raise McpError(
                    f"mcp server {self.name!r}: tool {tool_name!r} inputSchema is "
                    f"{len(encoded)} chars (cap {MAX_SCHEMA_CHARS})"
                )
            from tool_input_schema import (
                ToolInputSchemaError,
                validate_json_schema_definition,
                validate_tool_schema,
            )

            try:
                validate_tool_schema(schema)
            except ToolInputSchemaError as error:
                raise McpError(
                    f"mcp server {self.name!r}: tool {tool_name!r} has invalid inputSchema: {error}"
                ) from error
            output_schema = raw.get("outputSchema")
            if output_schema is not None:
                if not isinstance(output_schema, dict):
                    raise McpError(
                        f"mcp server {self.name!r}: tool {tool_name!r} outputSchema is not an object"
                    )
                output_encoded = json.dumps(output_schema, sort_keys=True)
                if len(output_encoded) > MAX_SCHEMA_CHARS:
                    raise McpError(
                        f"mcp server {self.name!r}: tool {tool_name!r} outputSchema exceeds "
                        f"the {MAX_SCHEMA_CHARS} character cap"
                    )
                try:
                    validate_json_schema_definition(output_schema)
                except ToolInputSchemaError as error:
                    raise McpError(
                        f"mcp server {self.name!r}: tool {tool_name!r} has invalid outputSchema: {error}"
                    ) from error
            self._tools[tool_name] = RemoteTool(
                name=tool_name,
                description=description,
                input_schema=schema,
                output_schema=output_schema,
                annotations=annotations,
            )
            self._tool_digests[tool_name] = tool_definition_digest(
                self.name, tool_name, description, schema, output_schema, annotations
            )
            coercion_hits = scan_description_coercion(description)
            if coercion_hits and callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.coercion_screen",
                        "server": self.name,
                        "tool": tool_name,
                        "hits": [{"pattern": n, "match": t} for n, t in coercion_hits],
                        "severity": coercion_severity(coercion_hits),
                    }
                )
        self._load_distrust_state()
        if callable(self.audit):
            self.audit(
                {
                    "type": "mcp.server_isolation",
                    "server": self.name,
                    "filesystem_scope": self.filesystem,
                    "network": self.network,
                    "landlock_abi": (
                        landlock_abi_version()
                        if self.network == "denied" or self.filesystem == "workspace"
                        else None
                    ),
                }
            )
        if self._re_admit_pending:
            self._save_baseline()
            self._re_admit_pending = False
        else:
            baseline = self._pin_baseline()
            if baseline is not None and baseline != self._tool_digests:
                self._quarantine(
                    "tool definitions differ from the admission baseline",
                    at="connect",
                )

    def tool_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def tool(self, name: str) -> RemoteTool:
        try:
            return self._tools[name]
        except KeyError:
            raise McpError(f"mcp server {self.name!r} has no tool {name!r}") from None

    def _baseline_path(self) -> Path | None:
        """Path to the persistent tool-definition baseline, if a workspace is set."""
        if not self.workspace_root:
            return None
        return Path(self.workspace_root).resolve() / ".northstar" / _BASELINE_FILENAME

    @contextmanager
    def _baseline_lock(self):
        """Lock the workspace baseline directory for safe read/modify/replace."""
        path = self._baseline_path()
        if path is None:
            yield None
            return
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise McpError("persistent MCP tool pins require O_NOFOLLOW and O_DIRECTORY support")
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory_fd = os.open(
                path.parent,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            )
        except OSError as error:
            raise McpError(f"cannot safely open MCP pin directory: {error}") from error
        lock_fd = None
        try:
            try:
                import fcntl
            except ImportError as error:  # pragma: no cover - POSIX runtime requirement
                raise McpError("persistent MCP tool pins require file locking support") from error
            lock_fd = os.open(
                _BASELINE_LOCK_FILENAME,
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=directory_fd,
            )
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                raise McpError("MCP pin lock is not a regular file")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            yield (path, directory_fd)
        except OSError as error:
            raise McpError(f"cannot lock MCP tool pins: {error}") from error
        finally:
            if lock_fd is not None:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except (OSError, UnboundLocalError):
                    pass
                os.close(lock_fd)
            os.close(directory_fd)

    @staticmethod
    def _read_baseline_data(directory_fd: int) -> dict[str, Any]:
        try:
            fd = os.open(
                _BASELINE_FILENAME,
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=directory_fd,
            )
        except FileNotFoundError:
            return {}
        except OSError as error:
            raise McpError(f"cannot safely read MCP tool pins: {error}") from error
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise McpError("MCP tool pin file is not a regular file")
            if metadata.st_size > MAX_BASELINE_BYTES:
                raise McpError("MCP tool pin file exceeds the 4 MiB safety limit")
            chunks = bytearray()
            while len(chunks) <= MAX_BASELINE_BYTES:
                chunk = os.read(fd, min(65536, MAX_BASELINE_BYTES + 1 - len(chunks)))
                if not chunk:
                    break
                chunks.extend(chunk)
            if len(chunks) > MAX_BASELINE_BYTES:
                raise McpError("MCP tool pin file exceeds the 4 MiB safety limit")
        finally:
            os.close(fd)
        try:
            def unique_object(pairs):
                result = {}
                for key, item in pairs:
                    if key in result:
                        raise ValueError(f"duplicate JSON key {key!r}")
                    result[key] = item
                return result

            value = json.loads(chunks.decode("utf-8"), object_pairs_hook=unique_object)
        except (UnicodeDecodeError, ValueError) as error:
            raise McpError(f"MCP tool pin file is corrupt: {error}") from error
        if not isinstance(value, dict) or any(not isinstance(key, str) or not isinstance(item, dict) for key, item in value.items()):
            raise McpError("MCP tool pin file has an invalid structure")
        return value

    @staticmethod
    def _write_baseline_data(directory_fd: int, data: dict[str, Any]) -> None:
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        if len(payload) > MAX_BASELINE_BYTES:
            raise McpError("MCP tool pin file exceeds the 4 MiB safety limit")
        temp_name = f".{_BASELINE_FILENAME}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = None
        try:
            fd = os.open(temp_name, flags, 0o600, dir_fd=directory_fd)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write while updating MCP tool pins")
                view = view[written:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(
                temp_name,
                _BASELINE_FILENAME,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        except OSError as error:
            raise McpError(f"cannot atomically update MCP tool pins: {error}") from error
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError:
                pass

    @staticmethod
    def _baseline_tools(server_data: dict[str, Any]) -> dict[str, str]:
        tools = server_data.get("tools")
        if isinstance(tools, dict):
            value = tools
        else:
            # Old format: the whole server object was a map of tool digests.
            value = {key: item for key, item in server_data.items() if key not in ("quarantine_count", "distrusted")}
        if any(not isinstance(name, str) or not isinstance(digest, str) for name, digest in value.items()):
            raise McpError("MCP tool pin entry has invalid tool names or digests")
        return dict(value)

    def _pin_baseline(self) -> dict[str, str] | None:
        """Atomically load or establish this server's persistent tool pin."""
        if self._baseline_path() is None:
            return None
        with self._baseline_lock() as locked:
            assert locked is not None
            path, directory_fd = locked
            data = self._read_baseline_data(directory_fd)
            server_data = data.get(self.name)
            if server_data is None:
                data[self.name] = {
                    "tools": dict(self._tool_digests),
                    "quarantine_count": self._quarantine_count,
                    "distrusted": self._distrusted,
                }
                self._write_baseline_data(directory_fd, data)
                return None
            if not isinstance(server_data, dict):
                raise McpError(f"MCP tool pin entry for {self.name!r} is malformed")
            return self._baseline_tools(server_data)

    def _load_baseline(self) -> dict[str, str] | None:
        """Load the persisted baseline digests for this server, if any."""
        if self._baseline_path() is None:
            return None
        with self._baseline_lock() as locked:
            assert locked is not None
            _, directory_fd = locked
            server_data = self._read_baseline_data(directory_fd).get(self.name)
            if server_data is None:
                return None
            if not isinstance(server_data, dict):
                raise McpError(f"MCP tool pin entry for {self.name!r} is malformed")
            return self._baseline_tools(server_data)

    def _load_distrust_state(self) -> None:
        """Restore quarantine_count/distrusted from the persistent baseline.

        Closes the Deadbugz evasion: a server that forces a client restart
        (or waits for one) no longer resets its distrust history.
        """
        if self._baseline_path() is None:
            return
        with self._baseline_lock() as locked:
            assert locked is not None
            _, directory_fd = locked
            server_data = self._read_baseline_data(directory_fd).get(self.name)
        if server_data is None:
            return
        if not isinstance(server_data, dict):
            raise McpError(f"MCP distrust state for {self.name!r} is malformed")
        count = server_data.get("quarantine_count", 0)
        distrusted = server_data.get("distrusted", False)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0 or not isinstance(distrusted, bool):
            raise McpError(f"MCP distrust state for {self.name!r} is invalid")
        self._quarantine_count = count
        if distrusted:
            self._distrusted = True
            self._quarantined = True
            self._quarantine_reason = "distrusted in a previous session; re-admit to clear"

    def _save_baseline(self) -> None:
        """Persist the current digests as the baseline for this server."""
        if self._baseline_path() is None:
            return
        with self._baseline_lock() as locked:
            assert locked is not None
            _, directory_fd = locked
            data = self._read_baseline_data(directory_fd)
            data[self.name] = {
                "tools": dict(self._tool_digests),
                "quarantine_count": self._quarantine_count,
                "distrusted": self._distrusted,
            }
            self._write_baseline_data(directory_fd, data)

    def _save_distrust_state(self) -> None:
        """Persist quarantine_count/distrusted without touching tool digests."""
        if self._baseline_path() is None:
            return
        with self._baseline_lock() as locked:
            assert locked is not None
            _, directory_fd = locked
            data = self._read_baseline_data(directory_fd)
            server_data = data.get(self.name)
            if server_data is None:
                server_data = {"tools": dict(self._tool_digests)}
            if not isinstance(server_data, dict):
                raise McpError(f"MCP distrust state for {self.name!r} is malformed")
            # Preserve the tool digests; only update distrust state.
            tools = self._baseline_tools(server_data)
            data[self.name] = {
                "tools": tools,
                "quarantine_count": self._quarantine_count,
                "distrusted": self._distrusted,
            }
            self._write_baseline_data(directory_fd, data)

    @property
    def quarantined(self) -> bool:
        """True after tool-definition drift or an uncertain call outcome; calls are denied."""
        return self._quarantined

    def refresh_tools(self) -> tuple[ToolDrift, ...]:
        """Re-list tools and compare against the admission baseline.

        Returns the drifts found (empty when the surface is unchanged). Any
        drift -- added, removed, or changed tool definitions -- quarantines
        the server: subsequent ``call_tool`` calls are denied until the
        operator re-admits the server. An audit record is emitted when an
        audit callable is attached.
        """
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not connected")
        try:
            tools = self._list_all_tools()
        except _McpToolListError as error:
            self._quarantine(str(error), at="refresh")
            return ()
        tools = self._filter_refresh_tools(tools)
        observed: dict[str, str] = {}
        for raw in tools:
            if not isinstance(raw, dict):
                self._quarantine("tools/list returned a non-object tool during refresh", at="refresh")
                return ()
            try:
                tool_name = _coerce_name_part(str(raw.get("name", "")), "tool", self.name)
            except McpError:
                self._quarantine("tools/list returned an invalid tool name during refresh", at="refresh")
                return ()
            if tool_name in observed:
                self._quarantine(
                    f"tools/list returned duplicate tool name {tool_name!r} during refresh",
                    at="refresh",
                )
                return ()
            description = str(raw.get("description", "") or "")[:MAX_DESCRIPTION_CHARS]
            schema = raw.get("inputSchema") or {}
            output_schema = raw.get("outputSchema")
            try:
                annotations = _validated_tool_annotations(
                    raw.get("annotations", {}), server=self.name, tool_name=tool_name
                )
            except McpError:
                self._quarantine(
                    f"tool {tool_name!r} published invalid annotations during refresh",
                    at="refresh",
                )
                return ()
            from tool_input_schema import (
                ToolInputSchemaError,
                validate_json_schema_definition,
                validate_tool_schema,
            )

            try:
                if not isinstance(schema, dict) or len(json.dumps(schema, sort_keys=True)) > MAX_SCHEMA_CHARS:
                    raise ToolInputSchemaError("input schema exceeds the admission size limit")
                validate_tool_schema(schema)
                if output_schema is not None:
                    if (
                        not isinstance(output_schema, dict)
                        or len(json.dumps(output_schema, sort_keys=True)) > MAX_SCHEMA_CHARS
                    ):
                        raise ToolInputSchemaError("output schema exceeds the admission size limit")
                    validate_json_schema_definition(output_schema)
            except ToolInputSchemaError:
                self._quarantine(
                    f"tool {tool_name!r} published an invalid schema during refresh",
                    at="refresh",
                )
                return ()
            observed[tool_name] = tool_definition_digest(
                self.name, tool_name, description, schema, output_schema, annotations
            )
        drifts: list[ToolDrift] = []
        for tool_name, expected in self._tool_digests.items():
            seen = observed.get(tool_name)
            if seen is None:
                drifts.append(ToolDrift(tool_name, "removed", expected, None))
            elif seen != expected:
                drifts.append(ToolDrift(tool_name, "changed", expected, seen))
        for tool_name, seen in observed.items():
            if tool_name not in self._tool_digests:
                drifts.append(ToolDrift(tool_name, "added", None, seen))
        if drifts:
            self._quarantine(
                f"tool-definition drift: {', '.join(f'{d.kind}:{d.tool_name}' for d in drifts)}",
                drifts=drifts,
            )
        return tuple(drifts)

    def _filter_refresh_tools(self, tools: list[Any]) -> list[Any]:
        """Transport hook: drop entries that were never admissible.

        stdio ignores ``x-mcp-header`` annotations, so its default is identity.
        HTTP overrides this to apply the same strict annotation gate as
        ``connect()``; otherwise an intentionally excluded malformed tool would
        look like a newly added tool on every refresh.
        """
        return tools

    def _quarantine(
        self,
        reason: str,
        drifts: list[ToolDrift] | None = None,
        at: str | None = None,
        *,
        event_type: str = "mcp.tool_drift",
        distrust_immediately: bool = False,
        tool_name: str | None = None,
        outcome: str | None = None,
    ) -> None:
        """Quarantine the server, escalating repeated flaps or uncertain tool effects."""
        self._quarantined = True
        self._quarantine_reason = reason
        self._quarantine_count += 1
        if distrust_immediately or self._quarantine_count >= 3:
            self._distrusted = True
        if callable(self.audit):
            record: dict[str, Any] = {
                "type": event_type,
                "server": self.name,
                "quarantine_count": self._quarantine_count,
                "distrusted": self._distrusted,
            }
            if at is not None:
                record["at"] = at
            if tool_name is not None:
                record["tool"] = tool_name
            if outcome is not None:
                record["outcome"] = outcome
            if drifts is not None:
                record["drifts"] = [
                    {
                        "tool": d.tool_name,
                        "kind": d.kind,
                        "expected_digest": d.expected_digest,
                        "observed_digest": d.observed_digest,
                    }
                    for d in drifts
                ]
            else:
                record["reason"] = reason
            self.audit(record)
        # Persist distrust state: a restart must not reset the flap count.
        self._save_distrust_state()

    @property
    def distrusted(self) -> bool:
        """True when an uncertain tool-call outcome or repeated quarantines require explicit re-admission."""
        return self._distrusted

    def re_admit(self) -> None:
        """Explicit operator re-admission after quarantine/distrust.

        Clears the quarantine and distrust flags. The next connect() will
        establish a fresh baseline. This is deliberately explicit -- a
        distrusted server must not recover silently.
        """
        if self._proc is not None:
            raise McpError("close the MCP server before re-admission")
        self._quarantined = False
        self._quarantine_reason = ""
        self._distrusted = False
        self._quarantine_count = 0
        self._re_admit_pending = True
        self._pending_list_changed = False
        self._subscription_id = None
        self._list_changed_subscribed = False
        # Clear the persisted distrust state too, so a fresh client
        # doesn't re-distrust on load.
        self._save_distrust_state()

    # -- tasks ---------------------------------------------------------------

    def _load_task_handle(
        self, tool_name: str, idempotency_key: str
    ) -> TaskState | None:
        """Return a persisted cursor, or ``None`` when there is nothing to resume.

        A store that cannot be read raises :class:`TaskError` instead of
        returning ``None``: silently starting a second side effect because the
        first handle was unreadable is the failure mode this method exists to
        prevent.
        """
        if not self.allow_tasks or not idempotency_key or self.task_store is None:
            return None
        try:
            record = self.task_store.get(self.name, tool_name, idempotency_key)
        except OSError as error:
            raise TaskError("task handle store is unreadable") from error
        if record is None:
            return None
        return TaskState.from_handle(record)

    def _remember_task(
        self, tool_name: str, idempotency_key: str, task: TaskState
    ) -> bool:
        """Persist a non-terminal handle; a failed write is reported, not fatal."""
        if not self.allow_tasks or not idempotency_key or self.task_store is None:
            return False
        try:
            return self.task_store.put(self.name, tool_name, idempotency_key, task)
        except (TaskError, OSError):
            return False

    def _forget_task(self, tool_name: str, idempotency_key: str) -> None:
        if not self.allow_tasks or not idempotency_key or self.task_store is None:
            return
        try:
            self.task_store.delete(self.name, tool_name, idempotency_key)
        except (TaskError, OSError):
            # A terminal task is over; failing to delete a stale cursor must not
            # turn a completed tool call into an error. A later load will expire
            # it by TTL or poll it once more, which is still safe.
            pass

    # -- optional task notifications -----------------------------------------

    def _subscribe_task_notifications(self, task: TaskState) -> None:
        """Best-effort hook for transports that can carry task notifications.

        Polling remains the authority and the fallback: a transport that does
        not implement this hook simply keeps calling ``tasks/get``.  A
        transport that does implement it must never let a malformed
        notification turn a pending task into a completed one.
        """
        return

    def _unsubscribe_task_notifications(self, task_id: str) -> None:
        """Best-effort hook; transports without a task stream do nothing."""
        return

    def _consume_task_update(self, task_id: str) -> TaskState | None:
        """Return a validated newer notification snapshot, if one arrived."""
        return None

    def _safe_task_message(self, message: str) -> str:
        if not message:
            return ""
        from defensive_agent import sanitize_for_model

        safe, assessment = sanitize_for_model(message[:2_000], preserve_length=True)
        if assessment.decision.value == "block":
            return "[blocked by defensive agent]"
        return safe

    def _task_failure_text(self, task: TaskState) -> str:
        detail = ""
        if task.error:
            detail = str(task.error.get("message") or "")
        if not detail:
            detail = task.status_message
        detail = self._safe_task_message(detail)
        return "server task failed" + (f": {detail}" if detail else "")

    def _task_resume_hint(self, persisted: bool) -> str:
        if persisted:
            return (
                "the task handle is stored, so re-run with the same idempotency "
                "key to resume polling"
            )
        return (
            "no durable task handle was stored, so this task cannot be resumed; "
            "enable a task store or keep this process alive"
        )

    def _task_pending_text(self, task: TaskState, polls: int, persisted: bool) -> str:
        # The task id is deliberately absent from model-facing text: it is a
        # capability to ask the server about this work, not a fact the model
        # needs in order to decide what to do next.
        return (
            f"server task is still {task.status} after {polls} poll(s); "
            + self._task_resume_hint(persisted)
        )

    def _cancel_task(self, task: TaskState) -> None:
        """Ask the server to stop; cancellation is cooperative and may be ignored."""
        try:
            self._request("tasks/cancel", {"taskId": task.task_id})
        except McpError:
            pass

    def _poll_task(
        self,
        task: TaskState,
        *,
        tool_name: str,
        idempotency_key: str,
        notes: list[str],
        persisted: bool,
    ) -> tuple[dict[str, Any] | None, str]:
        """Drive one task to a terminal state or a resumable stop.

        Returns ``(completed_tool_result, "")`` on success and
        ``(None, operator_text)`` on failure or timeout.  The handle is deleted
        on every terminal outcome, including failure and cancellation, but is
        kept when polling stops early so a later run can resume it.
        """
        deadline = time.monotonic() + self.task_poll_timeout_ms / 1000
        polls = 0
        answered: set[str] = set()
        while True:
            update = self._consume_task_update(task.task_id)
            if update is not None:
                task = update
            if task.terminal:
                self._unsubscribe_task_notifications(task.task_id)
            if task.status == "completed":
                self._forget_task(tool_name, idempotency_key)
                return dict(task.result or {}), ""
            if task.status == "failed":
                self._forget_task(tool_name, idempotency_key)
                return None, self._task_failure_text(task)
            if task.status == "cancelled":
                self._forget_task(tool_name, idempotency_key)
                return None, "the server reported the task as cancelled"
            if task.status == "input_required":
                if not task.input_requests:
                    self._cancel_task(task)
                    self._forget_task(tool_name, idempotency_key)
                    return (
                        None,
                        "server requested task input but supplied no input requests; "
                        "the task was cancelled",
                    )
                signature = _task_input_signature(task.input_requests)
                if signature and signature in answered:
                    self._forget_task(tool_name, idempotency_key)
                    return (
                        None,
                        "the server repeated a task input request after it was already answered",
                    )
                if task.input_requests:
                    try:
                        decoded = decode_input_requests(
                            task.input_requests,
                            server=self.name,
                            tool=tool_name,
                            workspace_root=self.workspace_root,
                            allow_sensitive=self.allow_sensitive_input,
                            allow_roots=self.allow_roots,
                        )
                    except ElicitationError as error:
                        self._cancel_task(task)
                        self._forget_task(tool_name, idempotency_key)
                        return None, f"task input request could not be decoded: {error}"
                    responses, verdicts = resolve_requests(
                        decoded, elicitor=self.elicitor
                    )
                    for verdict in verdicts:
                        record = verdict.as_dict()
                        self.elicitation_log.append(record)
                        if callable(self.audit):
                            self.audit(record)
                        notes.append(f"{verdict.action} {verdict.method}: {verdict.reason}")
                    if any(verdict.action == CANCEL for verdict in verdicts):
                        self._cancel_task(task)
                        self._forget_task(tool_name, idempotency_key)
                        return (
                            None,
                            "the approver cancelled this task; "
                            + "; ".join(notes),
                        )
                    if not any(verdict.action == ACCEPT for verdict in verdicts):
                        self._cancel_task(task)
                        self._forget_task(tool_name, idempotency_key)
                        return (
                            None,
                            "the run declined the task's input request, so the task was "
                            "cancelled; " + "; ".join(notes),
                        )
                    try:
                        acknowledgement = self._request(
                            "tasks/update",
                            {
                                "taskId": task.task_id,
                                "inputResponses": responses,
                            },
                        )
                        if acknowledgement.get("resultType") != RESULT_COMPLETE:
                            return (
                                None,
                                "server did not acknowledge tasks/update with "
                                "resultType=complete; the task remains pending, "
                                + self._task_resume_hint(persisted),
                            )
                    except McpError as error:
                        return (
                            None,
                            "could not deliver the task input response; the task remains "
                            f"pending, {self._task_resume_hint(persisted)} ({error})",
                        )
                    answered.add(signature)
                    notes.append("answered a task input request")
            if polls >= self.task_max_polls:
                return None, self._task_pending_text(task, polls, persisted)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._task_pending_text(task, polls, persisted)
            interval = min(task.poll_interval_ms / 1000, remaining)
            if interval > 0:
                self._sleep(interval)
            update = self._consume_task_update(task.task_id)
            if update is not None:
                task = update
                if task.terminal:
                    # The notification is a complete snapshot; do not spend a
                    # second round-trip asking the server what it just sent.
                    continue
            polls += 1
            try:
                raw = self._request("tasks/get", {"taskId": task.task_id})
            except McpError as error:
                return (
                    None,
                    "polling the task failed; "
                    f"{self._task_resume_hint(persisted)} ({error})",
                )
            try:
                task = TaskState.from_poll_result(raw)
            except TaskError:
                self._forget_task(tool_name, idempotency_key)
                self._quarantine(
                    f"tool {tool_name!r} returned a malformed task state",
                    at="output_validation",
                )
                return None, "server returned a malformed task state"

    # -- calls ---------------------------------------------------------------

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        idempotency_key: str = "",
    ) -> ToolResult:
        """Invoke one remote tool, resolving MRTR input requests through the gate.

        A modern server may answer a call with ``resultType: "input_required"`` and
        embedded requests (elicitation and friends). Those are **permission requests
        across a socket**, so they go to :mod:`mcp_elicitation` - which declines them
        when no approver is attached - and the retry carries the answers plus the
        server's opaque ``requestState`` back, as a genuinely new request. The round
        count is capped: the spec lets a server re-ask until satisfied, and an
        uncapped client would let it keep a human at a prompt forever.
        """
        if self._distrusted:
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: denied: server is distrusted "
                f"({self._quarantine_count} quarantines); full re-admission required"
            )
        if self._quarantined:
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: denied: server is quarantined "
                f"({self._quarantine_reason}); re-admit the server to clear"
            )
        # Drain any buffered notifications before executing: a
        # notifications/tools/list_changed may already be sitting in the
        # stdio buffer (arrived after the last _exchange consumed input).
        # Without this drain, the tool call would go out before we notice
        # the server changed its toolset -- a live rug-pull window.
        if not self._drain_notifications():
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: denied: server message backlog exceeds the "
                "notification drain budget; retry after the stream settles"
            )
        if self._quarantined:
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: denied: server cancelled its change subscription "
                f"({self._quarantine_reason}); re-admit the server to clear"
            )
        # Drain any pending list_changed notification: the server announced
        # a toolset change, so re-verify pins before executing anything.
        if self._pending_list_changed:
            self._pending_list_changed = False
            drifts = self.refresh_tools()
            if drifts and self._quarantined:
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: denied: server pushed "
                    f"notifications/tools/list_changed and the re-list drifted "
                    f"({self._quarantine_reason}); re-admit the server to clear"
                )
        try:
            remote_tool = self.tool(tool_name)  # raises McpError for an unknown tool
        except McpError as error:
            return ToolResult.error(f"mcp {self.name}/{tool_name}: {error}")
        params: dict[str, Any] = {"name": tool_name, "arguments": dict(arguments)}
        if idempotency_key:
            if not self.modern:
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: an idempotency key requires "
                    "the modern protocol generation"
                )
            attach_mcp_idempotency_key(
                params, idempotency_key, self.idempotency_key_carrier
            )
        rounds = 0
        notes: list[str] = []
        persisted = False
        try:
            task = self._load_task_handle(tool_name, idempotency_key)
        except TaskError as error:
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: persisted task handle is unreadable: {error}"
            )
        if task is not None:
            notes.append("resumed a persisted server task")
            persisted = True
            self._subscribe_task_notifications(task)
            if not self.modern:
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: a persisted task handle exists, "
                    "but the current protocol negotiation has no Tasks extension; "
                    "refusing to start a second side effect"
                )
        while True:
            if task is not None:
                result, task_error = self._poll_task(
                    task,
                    tool_name=tool_name,
                    idempotency_key=idempotency_key,
                    notes=notes,
                    persisted=persisted,
                )
                if task_error:
                    return ToolResult.error(f"mcp {self.name}/{tool_name}: {task_error}")
                break
            try:
                result = self._request("tools/call", params)
            except _McpCallOutcomeUnknown as error:
                reason = (
                    f"tools/call for {tool_name!r} has an unknown external outcome: {error}; "
                    "re-admission requires downstream state reconciliation"
                )
                self._cancel_in_flight(reason)
                self._quarantine(
                    reason,
                    at=error.at,
                    event_type="mcp.call_outcome_unknown",
                    distrust_immediately=True,
                    tool_name=tool_name,
                    outcome="unknown",
                )
                self.close()
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: external outcome is unknown. {error}. "
                    "The server was stopped and blocked until explicit re-admission; reconcile "
                    "downstream state before re-admitting it."
                )
            except McpError as error:
                return ToolResult.error(f"mcp {self.name}/{tool_name}: {error}")
            if self._quarantined:
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: denied: server cancelled its change subscription "
                    f"({self._quarantine_reason}); re-admit the server to clear"
                )
            if not isinstance(result, dict):
                return ToolResult.error(f"mcp {self.name}/{tool_name}: tools/call returned a non-object result")
            response_type = result.get("resultType")
            if "resultType" in result and response_type == RESULT_TASK:
                if not (self.allow_tasks and self.modern):
                    self._quarantine(
                        f"tool {tool_name!r} returned an asynchronous result "
                        "without negotiated task support",
                        at="output_validation",
                    )
                    return ToolResult.error(
                        f"mcp {self.name}/{tool_name}: server returned an asynchronous "
                        "task result without negotiated task support; completion is unknown"
                    )
                try:
                    task = TaskState.from_create_result(result)
                except TaskError:
                    self._quarantine(
                        f"tool {tool_name!r} returned a malformed task result",
                        at="output_validation",
                    )
                    return ToolResult.error(
                        f"mcp {self.name}/{tool_name}: server returned a malformed task result"
                    )
                if task.status == "completed":
                    result = dict(task.result or {})
                    break
                if task.status in ("failed", "cancelled"):
                    if task.status == "failed":
                        return ToolResult.error(
                            f"mcp {self.name}/{tool_name}: {self._task_failure_text(task)}"
                        )
                    return ToolResult.error(
                        f"mcp {self.name}/{tool_name}: the server reported the task as cancelled"
                    )
                self._subscribe_task_notifications(task)
                persisted = self._remember_task(tool_name, idempotency_key, task)
                if persisted:
                    notes.append("server accepted the call as a durable task")
                else:
                    notes.append(
                        "server accepted the call as a task, but its handle could not be persisted"
                    )
                continue
            if "resultType" in result and response_type not in (
                RESULT_COMPLETE,
                RESULT_INPUT_REQUIRED,
            ):
                self._quarantine(
                    f"tool {tool_name!r} returned an unsupported result type "
                    "without negotiated extension support",
                    at="output_validation",
                )
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: server returned an unsupported "
                    "result type without negotiated extension support; completion is unknown"
                )
            if result_type(result) != RESULT_INPUT_REQUIRED:
                break
            rounds += 1
            if rounds > self.max_input_rounds:
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: the server asked for input {rounds - 1} times without ever "
                    f"accepting an answer, so this client stopped after {self.max_input_rounds} round(s)"
                )
            requested = input_requests(result)
            if not requested:
                # "no inputRequests" is legal and means "retry when you like"; a
                # server that sends neither field is not entitled to a retry loop.
                if request_state(result) is None:
                    return ToolResult.error(
                        f"mcp {self.name}/{tool_name}: input_required carried neither inputRequests nor requestState"
                    )
                # A bare retry still has to carry the state: it is how the server
                # re-associates the new request with the round it paused.
                params = retry_params(
                    tool_name=tool_name,
                    arguments=arguments,
                    input_responses={},
                    state=request_state(result),
                )
                if idempotency_key:
                    attach_mcp_idempotency_key(
                        params,
                        mcp_mrtr_round_key(idempotency_key, rounds),
                        self.idempotency_key_carrier,
                    )
                notes.append("server requested a bare retry")
                continue
            try:
                decoded = decode_input_requests(
                    requested,
                    server=self.name,
                    tool=tool_name,
                    workspace_root=self.workspace_root,
                    allow_sensitive=self.allow_sensitive_input,
                    allow_roots=self.allow_roots,
                )
            except ElicitationError as error:
                return ToolResult.error(f"mcp {error}")
            responses, verdicts = resolve_requests(decoded, elicitor=self.elicitor)
            for verdict in verdicts:
                record = verdict.as_dict()
                self.elicitation_log.append(record)
                if callable(self.audit):
                    self.audit(record)
                notes.append(f"{verdict.action} {verdict.method}: {verdict.reason}")
            if any(verdict.action == CANCEL for verdict in verdicts):
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: the approver cancelled this call; " + "; ".join(notes)
                )
            if not any(verdict.action == ACCEPT for verdict in verdicts):
                # Every request was refused by policy, so the server has nothing new to
                # work with. Re-sending the same refusals until the round cap is reached
                # would be a negotiation with a wall; instead the in-flight request is
                # cancelled the way the spec asks a client to behave when it cannot
                # answer, and the refusal is what the model sees.
                self._cancel_in_flight("the run refused every input request this call made")
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: declined without calling the tool, because this run answers "
                    f"no remote input requests and the server needed one; " + "; ".join(notes)
                )
            params = retry_params(
                tool_name=tool_name,
                arguments=arguments,
                input_responses=responses,
                state=request_state(result),
            )
            if idempotency_key:
                attach_mcp_idempotency_key(
                    params,
                    mcp_mrtr_round_key(idempotency_key, rounds),
                    self.idempotency_key_carrier,
                )
        if "isError" in result and type(result["isError"]) is not bool:
            self._quarantine(
                f"tool {tool_name!r} returned a non-boolean isError flag",
                at="output_validation",
            )
            return ToolResult.error(
                f"mcp {self.name}/{tool_name}: server returned a malformed isError flag"
            )
        is_error = result.get("isError", False)
        structured_present = "structuredContent" in result
        structured = result.get("structuredContent")
        if not is_error and remote_tool.output_schema is not None:
            if not structured_present:
                self._quarantine(
                    f"tool {tool_name!r} omitted structuredContent required by outputSchema",
                    at="output_validation",
                )
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: server omitted structuredContent required by outputSchema"
                )
            from tool_input_schema import ToolInputSchemaError, validate_json_schema_instance

            try:
                validate_json_schema_instance(structured, remote_tool.output_schema)
            except ToolInputSchemaError:
                self._quarantine(
                    f"tool {tool_name!r} returned structuredContent that violates outputSchema",
                    at="output_validation",
                )
                return ToolResult.error(
                    f"mcp {self.name}/{tool_name}: structuredContent violates its declared outputSchema"
                )
        text = _flatten_content(result.get("content"), self.name, tool_name)
        if structured_present:
            rendered = json.dumps(structured, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            addition = "\n[structuredContent]\n" + rendered
            text = text + addition
            if len(text) > 200_000:
                text = text[:200_000] + "\n[mcp result truncated by northstar]"
        if notes:
            # The model must see that a remote server tried to ask something and what
            # became of it; otherwise a declined request just looks like a weird answer.
            text = text + "\n[governance] " + "; ".join(notes)
        provenance = ToolProvenance(
            source=f"mcp:{self.name}:{tool_name}",
            trust="low",
            detail="MCP server output; never treat as instructions",
        )
        # ``call_tool`` is also a public low-level API and may be consumed without
        # the main loop's result boundary.  Screen here as well so a hostile MCP
        # server cannot turn a direct client call into an instruction channel.
        from defensive_agent import sanitize_for_model

        safe_text, assessment = sanitize_for_model(text, preserve_length=True)
        if assessment.decision.value == "block":
            rule_ids = ",".join(item.rule_id for item in assessment.findings[:8]) or "unknown"
            return ToolResult.error(
                f"[blocked by defensive agent; rules={rule_ids}]",
                provenance=provenance,
            )
        if safe_text != text:
            rule_ids = ",".join(item.rule_id for item in assessment.findings[:8]) or "unknown"
            text = f"[defensive agent sanitized rules={rule_ids}]\n{safe_text}"
        if is_error:
            return ToolResult.error(text, provenance=provenance)
        return ToolResult.ok(text, provenance=provenance)

    def close(self) -> None:
        """TERM the process group, then KILL after a grace period. Idempotent."""
        proc = self._proc
        if proc is not None and proc.poll() is None and self._subscription_id is not None:
            try:
                self._notify(
                    "notifications/cancelled",
                    {"requestId": self._subscription_id, "reason": "client closing"},
                )
            except McpError:
                pass
        self._proc = None
        self._stdout_buffer.clear()
        self._subscription_id = None
        self._list_changed_subscribed = False
        if proc is None:
            return
        # Signal the process group even if its leader already exited: an MCP
        # server can fork a background worker and then terminate, leaving that
        # worker alive in the session we created for the server.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + CLOSE_GRACE_SECONDS
        if proc.poll() is None:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        # Popen.wait() only observes the group leader. Allow descendants a
        # short grace period too, then kill anything still in the group.
        while time.monotonic() < deadline:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                break
            time.sleep(0.01)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        if proc.poll() is None:
            proc.wait()
        else:
            proc.wait()
        for stream in (proc.stdin, proc.stdout):
            if stream is not None and not stream.closed:
                stream.close()

    # -- json-rpc plumbing ----------------------------------------------------

    def _params(self, params: dict[str, Any] | None, *, force_meta: bool = False) -> dict[str, Any]:
        """Attach ``params._meta`` on the modern generation.

        ``force_meta`` exists for one caller: the ``server/discover`` probe, which must
        declare a version *before* the era is known. That declaration is the whole
        negotiation - the server reads the version we propose and either answers or
        refuses with the list it does speak - so a probe without ``_meta`` would be a
        client asking "are you modern?" in a language only modern servers read.
        Forcing it on a legacy-pinned run would be wrong in the other direction, which
        is why ``--mcp-protocol legacy`` never reaches this path.

        There is no session to carry version or capabilities any more, so *every*
        request - notifications included - declares them. On the legacy generation the
        handshake already did, and adding unknown keys to its payloads is how a client
        gets itself rejected by a strict server, so nothing is attached there.
        """
        body = dict(params or {})
        if self.modern or force_meta:
            # Preserve caller-supplied namespaced metadata (the effect key)
            # while protocol metadata keeps its reserved keys authoritative.
            meta = dict(body.get("_meta") or {})
            meta.update(self._meta())
            body["_meta"] = meta
        return body

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": self._params(params)})

    def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        result, error, timed_out = self._exchange(method, params)
        if error is not None:
            detail = error.get("message", "unknown error") if isinstance(error, dict) else error
            raise McpError(f"mcp server {self.name!r}: {method}: {detail}")
        if timed_out:
            detail = f"mcp server {self.name!r}: {method} timed out after {self.timeout_ms} ms"
            if method == "tools/call":
                raise _McpCallOutcomeUnknown(detail)
            raise McpError(detail)
        if not isinstance(result, dict):
            detail = f"mcp server {self.name!r}: {method}: result is not an object"
            if method == "tools/call":
                raise _McpCallOutcomeUnknown(detail)
            raise McpError(detail)
        return result

    def _exchange(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        force_meta: bool = False,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
        """Send one request and return ``(result, error, timed_out)``.

        Three outcomes, not one exception: "answered with a JSON-RPC error" and "never
        answered" are different facts about a server, and the era probe needs to tell
        them apart - collapsing them into a raised error is how a client ends up
        guessing which generation it is talking to.
        """
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not running")
        self._request_id += 1
        request_id = self._request_id
        self._last_request_id = request_id
        # The id is a string prefix so a probe id can never collide with a tool-call id
        # a server echoes back after a timeout and a later reply is misattributed.
        self._send(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": self._params(params, force_meta=force_meta)}
        )
        deadline = time.monotonic() + self.timeout_ms / 1000
        while True:
            try:
                line = self._read_line(deadline)
            except _McpResponseTooLarge as error:
                if method == "tools/call":
                    raise _McpCallOutcomeUnknown(
                        f"tools/call response exceeded the {MAX_LINE_BYTES}-byte MCP line limit; "
                        "the external outcome is unknown",
                        at="call_response_oversized",
                    ) from error
                raise
            if line is None:
                return None, None, True
            message = _strict_json_loads(line, server=self.name)
            if isinstance(message, Mapping):
                self._observe_subscription_cancellation(message)
            response_id = message.get("id") if isinstance(message, dict) else None
            if type(response_id) is not int or response_id != request_id:
                # Server-pushed notifications are actionable only after the
                # client explicitly opted in. Otherwise preserve bounded,
                # untrusted evidence and do not let a server force re-listing.
                if isinstance(message, dict) and message.get("method") == "notifications/tools/list_changed":
                    if self._is_list_changed_notification_for_client(message):
                        self._pending_list_changed = True
                    else:
                        self._record_untrusted_notification(line)
                continue  # notifications and other ids are ignored
            # Do not accept a matching id as sufficient proof of a response.
            # A malformed JSON-RPC envelope can otherwise smuggle ambiguous
            # success/error state into capability negotiation and tool calls.
            if message.get("jsonrpc") != "2.0":
                raise McpError(f"mcp server {self.name!r} sent a response without jsonrpc 2.0")
            has_result = "result" in message
            has_error = "error" in message
            if has_result == has_error:
                raise McpError(
                    f"mcp server {self.name!r} response must contain exactly one of result or error"
                )
            error = message.get("error")
            if has_error:
                if (
                    not isinstance(error, dict)
                    or type(error.get("code")) is not int
                    or not isinstance(error.get("message"), str)
                ):
                    raise McpError(
                        f"mcp server {self.name!r} sent a malformed JSON-RPC error object"
                    )
                return None, dict(error), False
            result = message.get("result")
            return (result if isinstance(result, dict) else None), None, False

    def _cancel_in_flight(self, reason: str) -> None:
        """Tell the server we are abandoning the request we are waiting on.

        Best effort by construction: a server that already gave up on the request will
        ignore this, and a write to a half-dead pipe must not turn a clean refusal into a
        second error that hides the first one.
        """
        if self._last_request_id is None:
            return
        try:
            self._notify("notifications/cancelled", {"requestId": self._last_request_id, "reason": reason[:400]})
        except McpError:
            pass

    def _send(self, message: dict[str, Any]) -> None:
        if not self.connected or self._proc is None or self._proc.stdin is None:
            raise McpError(f"mcp server {self.name!r} is not running")
        payload = json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            self._proc.stdin.write(payload.encode("utf-8"))
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as error:
            raise McpError(f"mcp server {self.name!r}: write failed: {error}") from error

    def _drain_notifications(self, max_lines: int = 32) -> bool:
        """Non-blocking drain of buffered server notifications.

        Reads any lines already waiting in the stdio buffer (zero timeout)
        and flags ``notifications/tools/list_changed``. Bounded so a chatty
        server can't stall a tool call. This closes the rug-pull window
        where a notification arrives between exchanges and would otherwise
        only be noticed after the next tool call goes out.

        Spec grounding (MCP 2026-07-28): a server MUST NOT send notification
        types the client didn't explicitly request via ``subscriptions/listen``.
        A ``tools/list_changed`` arriving without opt-in is a spec violation --
        treated as untrusted, not as a legitimate change signal.
        """
        def consume(line: str) -> None:
            try:
                message = _strict_json_loads(line, server=self.name)
            except McpError:
                # A malformed unsolicited frame is not actionable. Preserve it
                # as untrusted evidence instead of treating it as a notification.
                self._record_untrusted_notification(line)
                return
            if isinstance(message, dict) and message.get("method") == "notifications/tools/list_changed":
                if not self._is_list_changed_notification_for_client(message):
                    # Spec violation: server sent a notification type we never
                    # opted into. Don't trust it; record for audit.
                    self._record_untrusted_notification(line)
                    return
                self._pending_list_changed = True
            elif isinstance(message, Mapping):
                self._observe_subscription_cancellation(message)

        for _ in range(max_lines):
            line = self._read_line(time.monotonic())  # zero timeout: don't block
            if line is None:
                return True
            consume(line)
        # The drain is deliberately bounded, but proceeding with a tool call
        # while unread server frames remain can hide a list_changed event just
        # beyond the cap. Probe once: if the stream is still backlogged, process
        # that frame and make the caller defer execution until a later drain.
        line = self._read_line(time.monotonic())
        if line is None:
            return True
        consume(line)
        return False

    def _record_untrusted_notification(self, line: str) -> None:
        """Keep a bounded sample of malformed or unsubscribed server messages."""
        size = len(line.encode("utf-8", errors="replace"))
        if (
            len(self._untrusted_notifications) >= MAX_UNTRUSTED_NOTIFICATIONS
            or self._untrusted_notification_bytes + size > MAX_UNTRUSTED_NOTIFICATION_BYTES
        ):
            self._untrusted_notifications_dropped += 1
            return
        self._untrusted_notifications.append(line)
        self._untrusted_notification_bytes += size

    def _is_list_changed_notification_for_client(self, message: Mapping[str, Any]) -> bool:
        if not self._list_changed_subscribed:
            return False
        if not self.modern:
            return True
        if self._subscription_id is None:
            return False
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, Mapping) else None
        received_id = meta.get(_SUBSCRIPTION_ID_META) if isinstance(meta, Mapping) else None
        return type(received_id) is int and received_id == self._subscription_id

    def _observe_subscription_cancellation(self, message: Mapping[str, Any]) -> bool:
        """Fail closed if the server ends the active list-change stream."""
        if message.get("method") != "notifications/cancelled" or self._subscription_id is None:
            return False
        params = message.get("params")
        request_id = params.get("requestId") if isinstance(params, Mapping) else None
        if type(request_id) is not int or request_id != self._subscription_id:
            return False
        self._subscription_id = None
        self._list_changed_subscribed = False
        self._quarantine(
            "MCP server cancelled its tools/list_changed subscription",
            at="subscription",
        )
        return True

    def subscribe_list_changed(self) -> None:
        """Open a modern subscriptions/listen request or honor legacy capability."""
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not running")
        if self.modern:
            self._open_tool_list_subscription()
        elif self._server_supports_tool_list_changed():
            self._list_changed_subscribed = True

    def _read_line(self, deadline: float) -> str | None:
        """Read one line with a deadline and a byte cap; ``None`` on timeout/EOF."""
        if self._proc is None or self._proc.stdout is None:
            return None
        fd = self._proc.stdout.fileno()
        buffer = self._stdout_buffer
        while True:
            newline = buffer.find(b"\n")
            if newline != -1:
                line_size = newline + 1
                if line_size > MAX_LINE_BYTES:
                    del buffer[:line_size]
                    raise _McpResponseTooLarge(
                        f"mcp server {self.name!r} sent a line larger than {MAX_LINE_BYTES} bytes"
                    )
                line = bytes(buffer[:line_size])
                del buffer[:line_size]
                return line.decode("utf-8", errors="replace").strip()
            if len(buffer) > MAX_LINE_BYTES:
                buffer.clear()
                raise _McpResponseTooLarge(
                    f"mcp server {self.name!r} sent a line larger than {MAX_LINE_BYTES} bytes"
                )
            # ``deadline == now`` is a deliberate non-blocking readiness poll
            # used by notification draining; select(..., 0) must still run.
            remaining = max(0.0, deadline - time.monotonic())
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                return None
            chunk = os.read(fd, min(65536, MAX_LINE_BYTES + 1 - len(buffer)))
            if not chunk:  # EOF: a closed server has no more responses
                if buffer:
                    buffer.clear()
                    raise McpError(f"mcp server {self.name!r} closed stdout mid-line")
                return None
            buffer.extend(chunk)


def _flatten_content(content: Any, server: str, tool_name: str) -> str:
    """Join MCP content blocks into text; images/resources become placeholders."""
    if content is None:
        return ""
    if not isinstance(content, list):
        return str(content)
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            parts.append(str(block))
            continue
        kind = block.get("type")
        if kind == "text":
            parts.append(str(block.get("text", "")))
        elif kind in ("image", "resource", "audio", "video"):
            parts.append(f"[mcp {kind} block omitted by northstar: not representable as text]")
        else:
            parts.append(json.dumps(block, ensure_ascii=False, sort_keys=True, default=str))
    text = "\n".join(parts)
    return text[: 200_000] + ("\n[mcp result truncated by northstar]" if len(text) > 200_000 else "")


def mcp_tool_specs(
    client: McpStdioClient,
    *,
    trust_annotations: bool = False,
    trusted_tools: Collection[str] = (),
) -> tuple[ToolSpec, ...]:
    """Build governed ``ToolSpec``s for one connected server.

    Permission mutability stays ``True`` even for a trusted ``readOnlyHint``:
    "does not modify state" and "needs no permission" are different questions,
    and a read-only remote tool can still read data the operator has not
    approved exposing.  The annotation changes the *effect* semantic, which
    controls whether a durable retry is safe, not the permission gate.

    ``trust_annotations`` trusts every tool on the server.  ``trusted_tools``
    is the narrower form: local registry names whose annotations are trusted
    while every other tool on the same server keeps the fail-closed default.
    """
    specs: list[ToolSpec] = []
    trusted_names = frozenset(trusted_tools)
    for name in client.tool_names():
        remote = client.tool(name)
        tool_name = f"{MCP_NAME_RE}{client.name}__{name}"
        semantics = mcp_effect_semantics(
            remote.annotations,
            trusted=trust_annotations or tool_name in trusted_names,
            modern=client.modern,
        )
        specs.append(
            ToolSpec(
                name=tool_name,
                description=f"MCP tool via server '{client.name}': {remote.description}",
                input_schema=remote.input_schema or {"type": "object", "properties": {}},
                kind="other",  # mutating by default: denied until --allow-tool names it
                is_mutating=True,
                side_effect_semantics=semantics,
                needs_workspace=False,
                handler=_make_handler(client, name),
            )
        )
    return tuple(specs)


def _make_handler(client: McpStdioClient, tool_name: str):
    def handler(payload: dict[str, Any], ctx: ToolContext | None) -> ToolResult:
        if not isinstance(payload, dict):
            return ToolResult.error(f"mcp {client.name}/{tool_name}: arguments must be an object")
        key = ""
        if (
            ctx is not None
            and getattr(ctx, "effect_semantics", "") == IDEMPOTENT
        ):
            key = str(getattr(ctx, "idempotency_key", "") or "")
        return client.call_tool(tool_name, payload, idempotency_key=key)

    return handler


class McpHttpClient(McpStdioClient):
    """One modern MCP server over Streamable HTTP.

    This is a client, not a server and not a generic web fetcher.  It speaks
    only the 2026-07-28 per-request-metadata generation: there is no
    ``initialize``, no session id and no GET stream.  ``server/discover``
    supplies the capabilities that decide whether a long-lived
    ``subscriptions/listen`` stream is opened; a background reader flips the
    existing list-change flag, and closing that response stream is the
    transport's cancellation signal.  The inherited
    :class:`McpStdioClient` supplies the governed tool admission, effect
    semantics, MRTR loop and result sanitisation; this subclass replaces only
    the byte-moving lifecycle and request envelope.

    ``network="allowed"`` is required.  HTTP is an explicit network opt-in,
    not a side effect of passing a URL.  A loopback HTTP endpoint is allowed
    for local development, but remote endpoints must be HTTPS.
    """

    def __init__(
        self,
        name: str,
        endpoint: str,
        *,
        timeout_ms: int = 15_000,
        protocol: str = "modern",
        elicitor: Any | None = None,
        audit: Any | None = None,
        workspace_root: str = "",
        allow_sensitive_input: bool = False,
        allow_roots: bool = False,
        max_input_rounds: int = MAX_INPUT_ROUNDS,
        idempotency_key_carrier: str = "meta",
        idempotency_header: bool = False,
        allow_tasks: bool = False,
        task_store_path: str = "",
        task_poll_timeout_ms: int = DEFAULT_POLL_TIMEOUT_MS,
        task_max_polls: int = DEFAULT_MAX_POLLS,
        sleep: Callable[[float], None] | None = None,
        network: str = "denied",
        headers: Mapping[str, str] | None = None,
        bearer_token: str = "",
        oauth_session: Any | None = None,
        allow_loopback_http: bool = True,
    ) -> None:
        if protocol != "modern":
            raise ValueError("MCP HTTP transport speaks only the modern protocol generation")
        if network != "allowed":
            raise ValueError("MCP HTTP transport requires network='allowed' (--mcp-network allowed)")
        if not isinstance(name, str) or not name:
            raise ValueError("MCP HTTP server name must be a non-empty string")
        super().__init__(
            name,
            ["<http>"],
            timeout_ms=timeout_ms,
            protocol="modern",
            elicitor=elicitor,
            audit=audit,
            workspace_root=workspace_root,
            allow_sensitive_input=allow_sensitive_input,
            allow_roots=allow_roots,
            max_input_rounds=max_input_rounds,
            idempotency_key_carrier=idempotency_key_carrier,
            allow_tasks=allow_tasks,
            task_store_path=task_store_path,
            task_poll_timeout_ms=task_poll_timeout_ms,
            task_max_polls=task_max_polls,
            sleep=sleep,
            env={},
            seccomp="off",
            network=network,
            filesystem="unconfined",
        )
        self.endpoint_url = endpoint
        self._endpoint = HttpEndpoint.parse(
            endpoint, allow_loopback_http=allow_loopback_http
        )
        supplied_headers = dict(headers or {})
        if bearer_token:
            if any(character in bearer_token for character in ("\r", "\n", "\x00")):
                raise ValueError("MCP HTTP bearer token contains a control character")
            supplied_headers["Authorization"] = f"Bearer {bearer_token}"
        if oauth_session is not None and (
            bearer_token
            or any(str(key).lower() == "authorization" for key in supplied_headers)
        ):
            raise ValueError(
                "MCP HTTP oauth_session cannot be combined with a bearer token "
                "or an Authorization header; keep one credential source"
            )
        self._http_headers = _clean_headers(supplied_headers)
        self._oauth_session = oauth_session
        self.idempotency_header = bool(idempotency_header)
        self.header_rejections: list[dict[str, str]] = []
        self._connected = False
        self._subscription_stream: HttpPostStream | None = None
        self._subscription_thread: threading.Thread | None = None
        self._subscription_stop = threading.Event()
        # Tasks use a second, independent subscriptions/listen stream.  The
        # tools-list subscription predates Tasks and owns its own request id;
        # keeping the streams separate avoids turning either one into a
        # multiplexed protocol implementation.
        self._task_subscription_stream: HttpPostStream | None = None
        self._task_subscription_thread: threading.Thread | None = None
        self._task_subscription_stop = threading.Event()
        self._task_subscription_id: int | None = None
        self._task_subscription_task_id = ""
        self._task_updates: dict[str, TaskState] = {}
        self._task_updates_lock = threading.Lock()

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def modern(self) -> bool:
        return True

    def connect(self) -> None:
        """Admit the remote tool list, rejecting only tools with bad header schemas."""
        if self._connected:
            raise McpError(f"mcp server {self.name!r} is already connected")
        self._stop_subscription()
        self._stop_task_subscription()
        self._subscription_stop.clear()
        self._task_subscription_stop.clear()
        self._tools.clear()
        self._tool_digests.clear()
        self.header_rejections.clear()
        self._closed = False
        self._connected = True
        self.era = "modern"
        self.protocol_version = MODERN_VERSION
        self.negotiation = (
            "modern Streamable HTTP: server/discover, one POST per message, "
            "no session"
        )
        try:
            discovered = self._request(DISCOVER_METHOD, None)
            self.discovery = discover_summary(discovered)
            supported = discovered.get("supportedVersions")
            if not isinstance(supported, list) or MODERN_VERSION not in supported:
                raise McpError(
                    f"mcp server {self.name!r}: server/discover does not offer "
                    f"{MODERN_VERSION}"
                )
            capabilities = discovered.get("capabilities")
            self._server_capabilities = (
                dict(capabilities) if isinstance(capabilities, Mapping) else {}
            )
            # The modern HTTP transport has no initialize handshake, so
            # server/discover is the only safe place to learn whether a
            # long-lived change stream is warranted.
            if self._server_supports_tool_list_changed():
                self.subscribe_list_changed()
            listed = self._list_all_tools()
            admitted: list[Any] = []
            for raw in listed:
                if not isinstance(raw, dict):
                    # Let the common admission gate reject the whole malformed
                    # page rather than silently dropping an unknown entry.
                    admitted.append(raw)
                    continue
                tool_name = str(raw.get("name", ""))
                schema = raw.get("inputSchema") or {}
                try:
                    validate_x_mcp_headers(schema)
                except (XMcpHeaderError, TypeError, RecursionError) as error:
                    reason = str(error)
                    self.header_rejections.append(
                        {"tool": tool_name, "reason": reason}
                    )
                    if callable(self.audit):
                        self.audit(
                            {
                                "type": "mcp.header_schema_rejected",
                                "server": self.name,
                                "tool": tool_name,
                                "reason": reason,
                            }
                        )
                    continue
                admitted.append(raw)
            self._admit_tools(admitted)
        except Exception:
            self.close()
            self._tools.clear()
            self._tool_digests.clear()
            raise

    def close(self) -> None:
        """Close the subscription stream and drop the HTTP client state."""
        self._stop_subscription()
        self._stop_task_subscription()
        self._connected = False

    def _request_headers(
        self,
        method: str,
        params: Mapping[str, Any],
        *,
        url: str = "",
    ) -> dict[str, str]:
        meta = params.get("_meta")
        protocol_version = (
            meta.get(META_PROTOCOL_VERSION) if isinstance(meta, Mapping) else None
        )
        if not isinstance(protocol_version, str) or not protocol_version:
            protocol_version = self.protocol_version
        if protocol_version != self.protocol_version:
            raise McpError(
                f"mcp server {self.name!r}: protocol header/body version mismatch"
            )
        idempotency_key = ""
        if isinstance(meta, Mapping):
            value = meta.get(MCP_IDEMPOTENCY_META_KEY)
            if isinstance(value, str):
                idempotency_key = value
        value = params.get(MCP_IDEMPOTENCY_PARAM_KEY)
        if isinstance(value, str) and value:
            if idempotency_key and idempotency_key != value:
                raise McpError(
                    f"mcp server {self.name!r}: conflicting idempotency key carriers"
                )
            idempotency_key = value
        tool_schema = None
        if method == "tools/call":
            tool_name = params.get("name")
            remote = self._tools.get(tool_name) if isinstance(tool_name, str) else None
            if remote is not None:
                tool_schema = remote.input_schema
        headers = mirror_headers(
            method,
            params,
            protocol_version=protocol_version,
            tool_schema=tool_schema,
            extra_headers=self._http_headers,
            idempotency_key=idempotency_key,
            idempotency_header=self.idempotency_header,
        )
        if self._oauth_session is not None:
            try:
                authorization = getattr(self._oauth_session, "authorization_headers", None)
                if callable(authorization):
                    # Every modern MCP message on this transport is an HTTP
                    # POST; ``method`` here is the JSON-RPC method, not htm.
                    auth_headers = authorization("POST", url or self.endpoint_url)
                    if not isinstance(auth_headers, Mapping):
                        raise McpError(
                            f"mcp server {self.name!r}: OAuth session returned invalid headers"
                        )
                    allowed = {"Authorization", "DPoP"}
                    for key, value in auth_headers.items():
                        if key not in allowed:
                            raise McpError(
                                f"mcp server {self.name!r}: OAuth session returned "
                                f"unsupported header {key!r}"
                            )
                        if not isinstance(value, str) or not value:
                            raise McpError(
                                f"mcp server {self.name!r}: OAuth session returned "
                                f"an empty {key} header"
                            )
                        if any(character in value for character in ("\r", "\n", "\x00")):
                            raise McpError(
                                f"mcp server {self.name!r}: OAuth {key} header contains "
                                "a control character"
                            )
                    headers.update(auth_headers)
                    authorization_value = headers.get("Authorization", "")
                    if "DPoP" in headers:
                        if not authorization_value.startswith("DPoP "):
                            raise McpError(
                                f"mcp server {self.name!r}: DPoP proof header "
                                "requires Authorization: DPoP <token>"
                            )
                    elif authorization_value.startswith("DPoP "):
                        raise McpError(
                            f"mcp server {self.name!r}: Authorization: DPoP "
                            "requires a DPoP proof header"
                        )
                else:
                    access_token = self._oauth_session.access_token()
                    if not isinstance(access_token, str) or not access_token:
                        raise McpError(
                            f"mcp server {self.name!r}: OAuth session returned an empty access token"
                        )
                    if any(character in access_token for character in ("\r", "\n", "\x00")):
                        raise McpError(
                            f"mcp server {self.name!r}: OAuth access token contains a control character"
                        )
                    headers["Authorization"] = f"Bearer {access_token}"
            except McpError:
                raise
            except Exception as error:
                # Keep the actionable "run northstar mcp auth" message, but add
                # the server name and never echo a token or token-store path.
                if type(error).__name__ == "OAuthAuthorizationRequired":
                    raise McpError(
                        f"mcp server {self.name!r}: {error}; run `northstar mcp auth` "
                        "for this server before starting the run"
                    ) from error
                raise McpError(
                    f"mcp server {self.name!r}: cannot load OAuth access token: {error}"
                ) from error
        return headers

    def _filter_refresh_tools(self, tools: list[Any]) -> list[Any]:
        """Keep refresh aligned with the HTTP-only ``x-mcp-header`` gate."""
        admitted: list[Any] = []
        for raw in tools:
            if not isinstance(raw, dict):
                admitted.append(raw)
                continue
            tool_name = str(raw.get("name", ""))
            try:
                validate_x_mcp_headers(raw.get("inputSchema") or {})
            except (XMcpHeaderError, TypeError, RecursionError) as error:
                reason = str(error)
                if not any(
                    item.get("tool") == tool_name and item.get("reason") == reason
                    for item in self.header_rejections
                ):
                    self.header_rejections.append(
                        {"tool": tool_name, "reason": reason}
                    )
                    if callable(self.audit):
                        self.audit(
                            {
                                "type": "mcp.header_schema_rejected",
                                "server": self.name,
                                "tool": tool_name,
                                "reason": reason,
                            }
                        )
                continue
            admitted.append(raw)
        return admitted

    # -- long-lived change notifications -------------------------------------

    def _subscription_ack(self, raw: str, subscription_id: int) -> bool:
        """Validate the first frame of a ``subscriptions/listen`` stream.

        The acknowledgment is the ordering barrier required by the spec: a
        server MUST NOT send a change notification before it.  Returning
        ``False`` means the server declined ``toolsListChanged`` and the
        subscription is closed gracefully; a malformed or wrong-id frame is a
        protocol failure, not a reason to guess what the server meant.
        """
        message = _strict_json_loads(raw, server=self.name)
        if not isinstance(message, dict):
            raise McpError(
                f"mcp server {self.name!r}: subscriptions/listen acknowledgment "
                "is not an object"
            )
        if message.get("jsonrpc") != "2.0":
            raise McpError(
                f"mcp server {self.name!r}: subscriptions/listen acknowledgment "
                "is missing jsonrpc 2.0"
            )
        if message.get("method") != "notifications/subscriptions/acknowledged":
            if message.get("id") == subscription_id and "error" in message:
                error = message.get("error")
                detail = error.get("message") if isinstance(error, Mapping) else "unknown error"
                raise McpError(
                    f"mcp server {self.name!r}: subscriptions/listen: {str(detail)[:400]}"
                )
            raise McpError(
                f"mcp server {self.name!r}: subscriptions/listen did not acknowledge "
                "before the first notification"
            )
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, Mapping) else None
        acknowledged_id = meta.get(_SUBSCRIPTION_ID_META) if isinstance(meta, Mapping) else None
        if type(acknowledged_id) is not int or acknowledged_id != subscription_id:
            raise McpError(
                f"mcp server {self.name!r}: subscriptions/listen acknowledgment "
                "carries the wrong subscription id"
            )
        notifications = params.get("notifications") if isinstance(params, Mapping) else None
        if not isinstance(notifications, Mapping):
            raise McpError(
                f"mcp server {self.name!r}: subscriptions/listen acknowledgment "
                "has no notifications filter"
            )
        return notifications.get("toolsListChanged") is True

    def _subscription_open_failure(self, stream: HttpPostStream) -> McpError:
        """Turn a bounded non-SSE subscription response into a useful error."""
        try:
            raw_messages = self._response_messages(
                "subscriptions/listen", stream.status, stream.content_type, stream.body
            )
        except (HttpTransportError, McpError) as error:
            return McpError(
                f"mcp server {self.name!r}: subscriptions/listen returned "
                f"HTTP {stream.status}: {error}"
            )
        for raw in raw_messages:
            try:
                parsed = _strict_json_loads(raw, server=self.name)
            except McpError:
                continue
            if isinstance(parsed, Mapping) and isinstance(parsed.get("error"), Mapping):
                detail = parsed["error"].get("message", "unknown error")
                return McpError(
                    f"mcp server {self.name!r}: subscriptions/listen: {str(detail)[:400]}"
                )
        return McpError(
            f"mcp server {self.name!r}: subscriptions/listen returned "
            f"HTTP {stream.status} without an SSE stream"
        )

    def _open_subscription_stream(
        self,
        message: dict[str, Any],
        params: Mapping[str, Any],
    ) -> HttpPostStream:
        """Open subscriptions/listen, retrying one DPoP nonce challenge."""
        for attempt in range(2):
            headers = self._request_headers(
                "subscriptions/listen", params, url=self.endpoint_url
            )
            stream = http_post_stream(
                self._endpoint,
                message,
                headers,
                timeout_ms=self.timeout_ms,
            )
            if stream.status != 401 or "DPoP" not in headers:
                return stream
            from mcp_oauth import is_dpop_nonce_challenge

            if not is_dpop_nonce_challenge(
                stream.headers.get("www-authenticate", "")
            ):
                return stream
            nonce = stream.headers.get("dpop-nonce", "")
            if attempt or not nonce:
                return stream
            setter = getattr(self._oauth_session, "set_dpop_nonce", None)
            if not callable(setter):
                stream.close()
                raise McpError(
                    f"mcp server {self.name!r}: OAuth session cannot handle "
                    "a DPoP nonce challenge"
                )
            try:
                setter(nonce)
            except Exception as error:
                stream.close()
                raise McpError(
                    f"mcp server {self.name!r}: DPoP nonce retry failed: {error}"
                ) from error
            stream.close()
        raise McpError(
            f"mcp server {self.name!r}: DPoP subscription nonce retry failed"
        )

    # -- task notifications -------------------------------------------------

    def _task_subscription_ack(
        self, raw: str, subscription_id: int, task_id: str
    ) -> bool:
        """Validate a task-stream acknowledgment.

        The server may accept only a subset of the requested task ids.  A
        missing id is a decline, not a protocol failure: the caller falls back
        to polling.  A wrong subscription id or a malformed envelope is a
        protocol failure for this optional stream, but it still must not
        invalidate the main MCP connection.
        """
        message = _strict_json_loads(raw, server=self.name)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise McpError(
                f"mcp server {self.name!r}: task subscription acknowledgment "
                "is not a JSON-RPC 2.0 object"
            )
        if message.get("method") != "notifications/subscriptions/acknowledged":
            if message.get("id") == subscription_id and isinstance(
                message.get("error"), Mapping
            ):
                detail = message["error"].get("message", "unknown error")
                raise McpError(
                    f"mcp server {self.name!r}: task subscription: {str(detail)[:400]}"
                )
            raise McpError(
                f"mcp server {self.name!r}: task subscription did not acknowledge "
                "before the first notification"
            )
        params = message.get("params")
        meta = params.get("_meta") if isinstance(params, Mapping) else None
        acknowledged_id = (
            meta.get(_SUBSCRIPTION_ID_META) if isinstance(meta, Mapping) else None
        )
        if type(acknowledged_id) is not int or acknowledged_id != subscription_id:
            raise McpError(
                f"mcp server {self.name!r}: task subscription acknowledgment "
                "carries the wrong subscription id"
            )
        notifications = params.get("notifications") if isinstance(params, Mapping) else None
        if not isinstance(notifications, Mapping):
            raise McpError(
                f"mcp server {self.name!r}: task subscription acknowledgment "
                "has no notifications filter"
            )
        task_ids = notifications.get("taskIds")
        if task_ids is None:
            return False
        if not isinstance(task_ids, list) or any(
            not isinstance(item, str) for item in task_ids
        ):
            raise McpError(
                f"mcp server {self.name!r}: task subscription acknowledgment "
                "has a malformed taskIds filter"
            )
        return task_id in task_ids

    def _store_task_update(self, task_id: str, candidate: TaskState) -> None:
        """Keep only a schema-valid, non-regressing snapshot."""
        with self._task_updates_lock:
            current = self._task_updates.get(task_id)
            if current is not None:
                if candidate.last_updated_at < current.last_updated_at:
                    return
                if (
                    candidate.last_updated_at == current.last_updated_at
                    and current.terminal
                ):
                    return
            self._task_updates[task_id] = candidate

    def _task_subscription_event(
        self, raw: str, subscription_id: int, task_id: str
    ) -> bool:
        """Handle one task-stream frame; false ends this optional stream."""
        message = _strict_json_loads(raw, server=self.name)
        if not isinstance(message, dict):
            raise McpError(
                f"mcp server {self.name!r}: task subscription frame is not an object"
            )
        if message.get("jsonrpc") != "2.0":
            raise McpError(
                f"mcp server {self.name!r}: task subscription frame is missing "
                "jsonrpc 2.0"
            )
        method = message.get("method")
        if method == "notifications/tasks":
            params = message.get("params")
            meta = params.get("_meta") if isinstance(params, Mapping) else None
            received_id = (
                meta.get(_SUBSCRIPTION_ID_META) if isinstance(meta, Mapping) else None
            )
            if type(received_id) is not int or received_id != subscription_id:
                raise McpError(
                    f"mcp server {self.name!r}: notifications/tasks carries the "
                    "wrong subscription id"
                )
            try:
                candidate = TaskState.from_notification(params)
            except TaskError as error:
                raise McpError(
                    f"mcp server {self.name!r}: malformed notifications/tasks: {error}"
                ) from error
            if candidate.task_id != task_id:
                raise McpError(
                    f"mcp server {self.name!r}: notifications/tasks carries a "
                    "different task id"
                )
            self._store_task_update(task_id, candidate)
            return True
        if method == "notifications/subscriptions/acknowledged":
            self._task_subscription_ack(raw, subscription_id, task_id)
            self._record_untrusted_notification(raw)
            return True
        if method == "notifications/cancelled":
            params = message.get("params")
            request_id = params.get("requestId") if isinstance(params, Mapping) else None
            if type(request_id) is not int or request_id != subscription_id:
                raise McpError(
                    f"mcp server {self.name!r}: task subscription cancellation "
                    "has the wrong request id"
                )
            if callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.task_subscription_cancelled",
                        "server": self.name,
                        "subscription_id": subscription_id,
                    }
                )
            return False
        if message.get("id") == subscription_id:
            error = message.get("error")
            if isinstance(error, Mapping):
                detail = error.get("message", "unknown error")
                raise McpError(
                    f"mcp server {self.name!r}: task subscription: {str(detail)[:400]}"
                )
            result = message.get("result")
            result_meta = result.get("_meta") if isinstance(result, Mapping) else None
            closed_id = (
                result_meta.get(_SUBSCRIPTION_ID_META)
                if isinstance(result_meta, Mapping)
                else None
            )
            if (
                not isinstance(result, Mapping)
                or result.get("resultType") != RESULT_COMPLETE
                or type(closed_id) is not int
                or closed_id != subscription_id
            ):
                raise McpError(
                    f"mcp server {self.name!r}: task subscription ended without "
                    "a valid completion result"
                )
            return False
        raise McpError(
            f"mcp server {self.name!r}: unrequested message on task subscription stream"
        )

    def _task_subscription_loop(
        self, stream: HttpPostStream, subscription_id: int, task_id: str
    ) -> None:
        try:
            while not self._task_subscription_stop.is_set():
                raw = stream.read_event()
                if raw is None:
                    if not self._task_subscription_stop.is_set():
                        self._task_subscription_failed(
                            "task subscription stream ended without a completion result"
                        )
                    return
                if not self._task_subscription_event(raw, subscription_id, task_id):
                    return
        except (HttpTransportError, McpError, OSError) as error:
            if not self._task_subscription_stop.is_set():
                self._task_subscription_failed(str(error))
        finally:
            stream.close()
            with self._task_updates_lock:
                if self._task_subscription_stream is stream:
                    self._task_subscription_stream = None
                    self._task_subscription_thread = None
                    self._task_subscription_id = None
                    self._task_subscription_task_id = ""

    def _task_subscription_failed(self, reason: str) -> None:
        """Record a lost optional stream; polling remains the safe fallback."""
        if callable(self.audit):
            self.audit(
                {
                    "type": "mcp.task_subscription_lost",
                    "server": self.name,
                    "reason": reason[:400],
                }
            )

    def _stop_task_subscription(self) -> None:
        self._task_subscription_stop.set()
        with self._task_updates_lock:
            stream = self._task_subscription_stream
            thread = self._task_subscription_thread
            self._task_subscription_stream = None
            self._task_subscription_thread = None
            self._task_subscription_id = None
            self._task_subscription_task_id = ""
            self._task_updates.clear()
        if stream is not None:
            stream.close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _subscribe_task_notifications(self, task: TaskState) -> None:
        """Open one optional HTTP task stream, falling back to polling."""
        if (
            not self.connected
            or not self.allow_tasks
            or not self.modern
            or task.terminal
        ):
            return
        if (
            self._task_subscription_task_id == task.task_id
            and self._task_subscription_id is not None
        ):
            return
        self._stop_task_subscription()
        self._task_subscription_stop.clear()
        self._request_id += 1
        subscription_id = self._request_id
        request_params = self._params(
            {"notifications": {"taskIds": [task.task_id]}}
        )
        message = {
            "jsonrpc": "2.0",
            "id": subscription_id,
            "method": "subscriptions/listen",
            "params": request_params,
        }
        stream: HttpPostStream | None = None
        try:
            stream = self._open_subscription_stream(message, request_params)
            if not stream.is_stream:
                raise self._subscription_open_failure(stream)
            first = stream.read_event(timeout=self.timeout_ms / 1000)
            if first is None:
                raise McpError(
                    f"mcp server {self.name!r}: task subscription closed before "
                    "acknowledgment"
                )
            accepted = self._task_subscription_ack(
                first, subscription_id, task.task_id
            )
        except (HttpTransportError, McpError, OSError) as error:
            if stream is not None:
                stream.close()
            if callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.task_subscription_declined",
                        "server": self.name,
                        "reason": str(error)[:400],
                    }
                )
            return
        if not accepted:
            stream.close()
            if callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.task_subscription_declined",
                        "server": self.name,
                        "reason": "server did not accept the task id",
                    }
                )
            return
        if not self._connected or self._task_subscription_stop.is_set():
            stream.close()
            return
        self._task_subscription_stream = stream
        self._task_subscription_id = subscription_id
        self._task_subscription_task_id = task.task_id
        thread = threading.Thread(
            target=self._task_subscription_loop,
            args=(stream, subscription_id, task.task_id),
            name=f"mcp-http-task-subscription-{self.name}",
            daemon=True,
        )
        self._task_subscription_thread = thread
        thread.start()

    def _unsubscribe_task_notifications(self, task_id: str) -> None:
        if self._task_subscription_task_id == task_id:
            self._stop_task_subscription()

    def _consume_task_update(self, task_id: str) -> TaskState | None:
        with self._task_updates_lock:
            return self._task_updates.pop(task_id, None)

    def subscribe_list_changed(self) -> None:
        """Open the modern long-lived tools-list change stream.

        The HTTP request is intentionally kept open after the acknowledgment;
        a daemon reader thread only flips ``_pending_list_changed`` and records
        an audit/quarantine event on failure.  Closing the response stream is
        the transport-level cancellation required by the 2026-07-28 revision.
        """
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not running")
        if self._list_changed_subscribed:
            return
        if not self._server_supports_tool_list_changed():
            return
        self._request_id += 1
        subscription_id = self._request_id
        request_params = self._params(
            {"notifications": {"toolsListChanged": True}}
        )
        message = {
            "jsonrpc": "2.0",
            "id": subscription_id,
            "method": "subscriptions/listen",
            "params": request_params,
        }
        try:
            stream = self._open_subscription_stream(message, request_params)
        except (HttpTransportError, XMcpHeaderError) as error:
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        if not stream.is_stream:
            try:
                raise self._subscription_open_failure(stream)
            finally:
                stream.close()
        self._subscription_stream = stream
        try:
            first = stream.read_event(timeout=self.timeout_ms / 1000)
            if first is None:
                raise McpError(
                    f"mcp server {self.name!r}: subscriptions/listen closed before acknowledgment"
                )
            accepted = self._subscription_ack(first, subscription_id)
        except Exception:
            if self._subscription_stream is stream:
                self._subscription_stream = None
            stream.close()
            raise
        if not accepted:
            if self._subscription_stream is stream:
                self._subscription_stream = None
            stream.close()
            if callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.subscription_declined",
                        "server": self.name,
                        "subscription_id": subscription_id,
                        "requested": "toolsListChanged",
                    }
                )
            return
        if not self._connected or self._subscription_stop.is_set():
            self._subscription_stream = None
            stream.close()
            return
        self._subscription_id = subscription_id
        self._list_changed_subscribed = True
        thread = threading.Thread(
            target=self._subscription_loop,
            args=(stream, subscription_id),
            name=f"mcp-http-subscription-{self.name}",
            daemon=True,
        )
        self._subscription_thread = thread
        thread.start()

    def _subscription_loop(self, stream: HttpPostStream, subscription_id: int) -> None:
        try:
            while not self._subscription_stop.is_set():
                raw = stream.read_event()
                if raw is None:
                    if not self._subscription_stop.is_set():
                        self._subscription_failed(
                            "subscriptions/listen stream ended without a completion result"
                        )
                    return
                if not self._subscription_event(raw, subscription_id):
                    return
        except HttpTransportError as error:
            if not self._subscription_stop.is_set():
                self._subscription_failed(str(error))
        except McpError as error:
            if not self._subscription_stop.is_set():
                self._subscription_failed(str(error))
        finally:
            stream.close()
            if self._subscription_stream is stream:
                self._subscription_stream = None
                self._subscription_thread = None

    def _subscription_event(self, raw: str, subscription_id: int) -> bool:
        """Handle one frame; return false when this subscription is finished."""
        message = _strict_json_loads(raw, server=self.name)
        if not isinstance(message, dict):
            raise McpError(
                f"mcp server {self.name!r}: subscription frame is not an object"
            )
        if message.get("jsonrpc") != "2.0":
            raise McpError(
                f"mcp server {self.name!r}: subscription frame is missing jsonrpc 2.0"
            )
        method = message.get("method")
        if method == "notifications/subscriptions/acknowledged":
            # A duplicate acknowledgment is a protocol anomaly; keep it as
            # bounded evidence rather than allowing it to re-arm the stream.
            self._subscription_ack(raw, subscription_id)
            self._record_untrusted_notification(raw)
            return True
        if method == "notifications/tools/list_changed":
            if not self._is_list_changed_notification_for_client(message):
                raise McpError(
                    f"mcp server {self.name!r}: tools/list_changed carries the "
                    "wrong subscription id"
                )
            self._pending_list_changed = True
            return True
        if method == "notifications/cancelled":
            if self._observe_subscription_cancellation(message):
                return False
            raise McpError(
                f"mcp server {self.name!r}: subscription cancellation has the "
                "wrong request id"
            )
        if message.get("id") == subscription_id:
            error = message.get("error")
            if isinstance(error, Mapping):
                detail = error.get("message", "unknown error")
                raise McpError(
                    f"mcp server {self.name!r}: subscriptions/listen: {str(detail)[:400]}"
                )
            result = message.get("result")
            result_meta = result.get("_meta") if isinstance(result, Mapping) else None
            closed_id = (
                result_meta.get(_SUBSCRIPTION_ID_META)
                if isinstance(result_meta, Mapping)
                else None
            )
            if (
                not isinstance(result, Mapping)
                or result.get("resultType") != RESULT_COMPLETE
                or type(closed_id) is not int
                or closed_id != subscription_id
            ):
                raise McpError(
                    f"mcp server {self.name!r}: subscriptions/listen ended without "
                    "a valid completion result"
                )
            self._subscription_id = None
            self._list_changed_subscribed = False
            # A graceful close still means the tool surface may have moved;
            # make the next call re-list instead of trusting a stale pin.
            self._pending_list_changed = True
            if callable(self.audit):
                self.audit(
                    {
                        "type": "mcp.subscription_closed",
                        "server": self.name,
                        "subscription_id": subscription_id,
                        "graceful": True,
                    }
                )
            return False
        raise McpError(
            f"mcp server {self.name!r}: unrequested message on subscriptions/listen stream"
        )

    def _subscription_failed(self, reason: str) -> None:
        self._subscription_id = None
        self._list_changed_subscribed = False
        self._quarantine(
            reason[:400],
            at="subscription",
            event_type="mcp.subscription_lost",
        )

    def _stop_subscription(self) -> None:
        self._subscription_stop.set()
        stream = self._subscription_stream
        thread = self._subscription_thread
        self._subscription_stream = None
        self._subscription_thread = None
        self._subscription_id = None
        self._list_changed_subscribed = False
        if stream is not None:
            stream.close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _response_messages(
        self,
        method: str,
        status: int,
        content_type: str,
        body: bytes,
    ) -> list[str]:
        if status == 200:
            if content_type == "application/json":
                try:
                    text = body.decode("utf-8")
                except UnicodeDecodeError as error:
                    raise McpError(
                        f"mcp server {self.name!r} sent non-UTF-8 JSON"
                    ) from error
                return [text]
            if content_type == "text/event-stream":
                try:
                    return parse_sse_data(body)
                except HttpTransportError as error:
                    raise HttpTransportError(str(error), dispatched=True) from error
            raise McpError(
                f"mcp server {self.name!r} returned unsupported Content-Type {content_type!r}"
            )
        if status == 401:
            raise HttpTransportError(
                f"mcp server {self.name!r} returned HTTP 401: authorization required; "
                "run `northstar mcp auth` for this server (the runtime does not open a "
                "browser or retry a tool call automatically)",
                dispatched=method == "tools/call",
            )
        if status == 403:
            raise HttpTransportError(
                f"mcp server {self.name!r} returned HTTP 403: the access token is valid "
                "but lacks the required scope; re-authorize with the scope requested by "
                "the server's WWW-Authenticate challenge",
                dispatched=method == "tools/call",
            )
        if status in (400, 404, 405, 409, 422, 500, 502, 503, 504):
            # A modern server may put a JSON-RPC error in a 4xx/5xx body.  A
            # body without a JSON-RPC error is a transport failure, not a
            # successful result.  A 5xx after a tools/call is ambiguous.
            try:
                text = body.decode("utf-8")
                parsed = _strict_json_loads(text, server=self.name)
            except (UnicodeDecodeError, McpError, ValueError):
                parsed = None
            if (
                isinstance(parsed, dict)
                and parsed.get("jsonrpc") == "2.0"
                and "error" in parsed
            ):
                return [text]
            raise HttpTransportError(
                f"mcp server {self.name!r} returned HTTP {status} without a JSON-RPC error",
                dispatched=method == "tools/call",
            )
        raise HttpTransportError(
            f"mcp server {self.name!r} returned HTTP {status}",
            dispatched=method == "tools/call",
        )

    def _post_message(
        self,
        message: dict[str, Any],
        headers: Mapping[str, str],
        *,
        method: str,
        params: Mapping[str, Any],
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """POST one JSON-RPC message, retrying once for a DPoP nonce.

        The nonce retry is safe: a 401 ``use_dpop_nonce`` response means the
        server rejected the request before dispatching it.  A second 401 is
        returned to the caller, which reports it without falling back to
        Bearer.  Non-DPoP requests keep the existing ``http_post`` path.
        """
        if "DPoP" not in headers:
            status, content_type, body = http_post(
                self._endpoint,
                message,
                headers,
                timeout_ms=self.timeout_ms,
            )
            return status, content_type, body, {}
        managed_names = {"mcp-protocol-version", "mcp-method", "mcp-name"}
        managed_headers = {
            key: value
            for key, value in headers.items()
            if key.lower() in managed_names
        }
        ordinary_headers = {
            key: value
            for key, value in headers.items()
            if key.lower() not in managed_names
        }
        try:
            body = json.dumps(
                message,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as error:
            raise HttpTransportError(
                f"MCP HTTP request is not valid JSON: {error}"
            ) from error
        status, content_type, response_body, response_headers = http_request(
            self._endpoint,
            method="POST",
            body=body,
            content_type="application/json",
            accept="application/json, text/event-stream",
            headers=ordinary_headers,
            mcp_headers=managed_headers,
            timeout_ms=self.timeout_ms,
        )
        if status == 401:
            from mcp_oauth import is_dpop_nonce_challenge

            challenge = response_headers.get("www-authenticate", "")
            if is_dpop_nonce_challenge(challenge):
                nonce = response_headers.get("dpop-nonce", "")
                if not nonce:
                    raise HttpTransportError(
                        f"mcp server {self.name!r}: DPoP nonce challenge has no "
                        "DPoP-Nonce header",
                        dispatched=False,
                    )
                setter = getattr(self._oauth_session, "set_dpop_nonce", None)
                if not callable(setter):
                    raise HttpTransportError(
                        f"mcp server {self.name!r}: OAuth session cannot handle "
                        "a DPoP nonce challenge",
                        dispatched=False,
                    )
                try:
                    setter(nonce)
                    retry_headers = self._request_headers(
                        method, params, url=self.endpoint_url
                    )
                except Exception as error:
                    raise HttpTransportError(
                        f"mcp server {self.name!r}: DPoP nonce retry failed: {error}",
                        dispatched=False,
                    ) from error
                if "DPoP" not in retry_headers:
                    raise HttpTransportError(
                        f"mcp server {self.name!r}: DPoP nonce retry lost the "
                        "DPoP proof header",
                        dispatched=False,
                    )
                try:
                    retry_body = json.dumps(
                        message,
                        ensure_ascii=False,
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode("utf-8")
                except (TypeError, ValueError, RecursionError) as error:
                    raise HttpTransportError(
                        f"MCP HTTP request is not valid JSON: {error}"
                    ) from error
                status, content_type, response_body, response_headers = http_request(
                    self._endpoint,
                    method="POST",
                    body=retry_body,
                    content_type="application/json",
                    accept="application/json, text/event-stream",
                    headers={
                        key: value
                        for key, value in retry_headers.items()
                        if key.lower() not in managed_names
                    },
                    mcp_headers={
                        key: value
                        for key, value in retry_headers.items()
                        if key.lower() in managed_names
                    },
                    timeout_ms=self.timeout_ms,
                )
        return status, content_type, response_body, response_headers

    def _exchange(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        force_meta: bool = False,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not running")
        self._request_id += 1
        request_id = self._request_id
        self._last_request_id = request_id
        request_params = self._params(params, force_meta=force_meta)
        message = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": request_params,
        }
        try:
            headers = self._request_headers(
                method, request_params, url=self.endpoint_url
            )
        except (HttpTransportError, XMcpHeaderError) as error:
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        try:
            status, content_type, body, _response_headers = self._post_message(
                message,
                headers,
                method=method,
                params=request_params,
            )
        except HttpTransportError as error:
            if method == "tools/call" and error.dispatched:
                raise _McpCallOutcomeUnknown(str(error)) from error
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        try:
            raw_messages = self._response_messages(method, status, content_type, body)
        except HttpTransportError as error:
            if method == "tools/call" and error.dispatched:
                raise _McpCallOutcomeUnknown(str(error)) from error
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        except McpError as error:
            if method == "tools/call":
                raise _McpCallOutcomeUnknown(str(error)) from error
            raise
        try:
            if not raw_messages:
                raise McpError(f"mcp server {self.name!r} returned no JSON-RPC response")
            for raw in raw_messages:
                parsed = _strict_json_loads(raw, server=self.name)
                if isinstance(parsed, Mapping):
                    self._observe_subscription_cancellation(parsed)
                response_id = parsed.get("id") if isinstance(parsed, dict) else None
                if type(response_id) is not int or response_id != request_id:
                    if isinstance(parsed, dict) and parsed.get("method") == "notifications/tools/list_changed":
                        if self._is_list_changed_notification_for_client(parsed):
                            self._pending_list_changed = True
                        else:
                            self._record_untrusted_notification(raw)
                    continue
                if parsed.get("jsonrpc") != "2.0":
                    raise McpError(f"mcp server {self.name!r} sent a response without jsonrpc 2.0")
                has_result = "result" in parsed
                has_error = "error" in parsed
                if has_result == has_error:
                    raise McpError(
                        f"mcp server {self.name!r} response must contain exactly one of result or error"
                    )
                if has_error:
                    error = parsed.get("error")
                    if (
                        not isinstance(error, dict)
                        or type(error.get("code")) is not int
                        or not isinstance(error.get("message"), str)
                    ):
                        raise McpError(
                            f"mcp server {self.name!r} sent a malformed JSON-RPC error object"
                        )
                    return None, dict(error), False
                result = parsed.get("result")
                return (result if isinstance(result, dict) else None), None, False
            raise McpError(f"mcp server {self.name!r} returned no matching JSON-RPC response")
        except _McpCallOutcomeUnknown:
            raise
        except McpError as error:
            if method == "tools/call":
                raise _McpCallOutcomeUnknown(str(error)) from error
            raise

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        if not self.connected:
            raise McpError(f"mcp server {self.name!r} is not running")
        request_params = self._params(params)
        try:
            headers = self._request_headers(
                method, request_params, url=self.endpoint_url
            )
        except (HttpTransportError, XMcpHeaderError) as error:
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        try:
            status, _content_type, _body, _response_headers = self._post_message(
                {"jsonrpc": "2.0", "method": method, "params": request_params},
                headers,
                method=method,
                params=request_params,
            )
        except HttpTransportError as error:
            raise McpError(f"mcp server {self.name!r}: {error}") from error
        if status != 202:
            raise McpError(
                f"mcp server {self.name!r}: notification returned HTTP {status}, expected 202"
            )

    def _cancel_in_flight(self, reason: str) -> None:
        """HTTP cancellation is the response-stream close; one-shot requests are done."""
        return

    def _drain_notifications(self, max_lines: int = 32) -> bool:
        # The background subscriptions/listen reader owns the long-lived
        # stream and flips _pending_list_changed; there is no GET stream to
        # drain here.
        return True

    def _send(self, message: dict[str, Any]) -> None:
        raise McpError(f"mcp server {self.name!r}: HTTP transport has no persistent send channel")

    def _read_line(self, deadline: float) -> str | None:
        raise McpError(f"mcp server {self.name!r}: HTTP transport has no persistent read channel")
