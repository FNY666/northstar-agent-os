"""Import the MCP config files other hosts already use, and say what was not carried.

Every agent host in 2026 reads a file like ``.mcp.json`` to declare its Model Context
Protocol servers - Claude Code, Cursor and VS Code all ship a dialect of it, Gemini uses
``.gemini/settings.json``. This runtime reads both local ``command`` entries and modern
Streamable HTTP ``url`` entries, so an adopting repository does not have to duplicate its
server list in two places and keep them in sync by hand. That is the same problem the
plugin bundle solved in the other direction, and it gets the same answer: **read their
format, keep our gates.**

So this module is a reader, not a registrar. It produces the ``(name, argv)`` pairs the
flag path already feeds :mod:`mcp_client`, and it reports everything it refused to produce.
The refusals are the point:

* **a server we cannot run here is refused, not half-imported.** Modern Streamable HTTP
  declarations (``type: "http"`` or a bare ``url``) become HTTP targets; the deprecated
  SSE transport is refused.  A refusal stops that one server and says so on stderr; it does
  not stop the run, because a repository with one remote server should still get the stdio
  ones next to it.
* **an approval grant in a repository file is refused outright.** ``autoApprove``/``alwaysAllow``
  exists so a host can stop asking; a file cannot buy back a permission the operator withheld,
  because approvals here are a human at a command line. An empty list is a no-op and gets a note.
* **secrets are expanded or the import fails.** ``${VAR}`` and ``${VAR:-fallback}`` are the
  conventions these files use; an unresolved ``${VAR}`` becomes an empty API key in a child
  process, which is a silent failure with a security shape, so a missing variable is an error.
* **a server directory outside the workspace is refused**, same rule as a bundle's files.
* **names are not rewritten.** ``"GitHub"`` is refused with instructions, because a tool name
  that a user did not write is a tool name nobody reviewed.

Nothing in this module starts a process, reads the network, or writes a file: discovery is
side-effect free, which is what lets ``mcp list`` be a CI check.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from mcp_http import HttpTransportError, clean_http_headers

#: The identity of this reader's decisions, reported in ``as_dict`` so a log line can say
#: which rules produced it (the same habit as ``skill_audit.RULES_VERSION``).
MCP_IMPORT_VERSION = "northstar.mcp-import.v2"

#: Where a workspace may declare its servers, in the order they are read. A name declared
#: twice across files is refused rather than last-one-wins: two sources for one server is
#: how a review of one file stops meaning anything.
CONFIG_CANDIDATES: tuple[str, ...] = (
    ".mcp.json",  # Claude Code, and the shape Cursor/VS Code accept too
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".gemini/settings.json",
)
#: Keys a config document may carry a server map under. VS Code's ``servers`` and the
#: ``mcpServers`` everyone else converged on.
SERVER_TABLE_KEYS: tuple[str, ...] = ("mcpServers", "servers")

#: Per-server keys understood by the importer. Anything else is refused, so a key whose
#: meaning we have not read cannot quietly change what we launch.
#: Remote transports this reader understands.  ``http`` is the 2026 spelling; the
#: aliases are accepted because hosts disagree about hyphens.
HTTP_TRANSPORT_TYPES: frozenset[str] = frozenset(
    {"http", "streamable-http", "streamable_http", "streamablehttp"}
)
#: The old HTTP+SSE transport is deprecated and structurally different; it is a
#: loud per-server refusal, never silently downgraded to modern HTTP.
LEGACY_SSE_TYPES: frozenset[str] = frozenset({"sse"})
#: Common host fields that would change authentication or tool selection.  They
#: are understood well enough to refuse the one server instead of treating the
#: key as a typo that kills the whole file.
UNSUPPORTED_HTTP_FEATURE_KEYS: dict[str, str] = {
    "oauth": "OAuth client configuration is not imported; run `northstar mcp auth` and pass --mcp-oauth on the command line",
    "oauthClientId": "OAuth client configuration is not imported; run `northstar mcp auth` and pass --mcp-oauth on the command line",
    "tools": "tool selection is not implemented; remove 'tools' or use --allow-tool after review",
    "sandboxEnabled": "editor sandbox settings do not transfer to this runtime",
    "sandbox": "editor sandbox settings do not transfer to this runtime",
    "dev": "editor development settings do not transfer to this runtime",
    "envFile": "envFile is editor-managed; export the variables before the run",
    "inputs": "editor input prompts are not implemented; use ${NAME} from the environment",
}
ALLOWED_SERVER_KEYS: frozenset[str] = frozenset(
    {
        "type",
        "command",
        "args",
        "env",
        "cwd",
        "disabled",
        "autoApprove",
        "alwaysAllow",
        "url",
        "headers",
        "description",
        *UNSUPPORTED_HTTP_FEATURE_KEYS,
    }
)
#: The approval-shaped keys, refused when non-empty.
APPROVAL_KEYS: tuple[str, ...] = ("autoApprove", "alwaysAllow")

NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_-]*$")  # same rule as --mcp-server, on purpose
MAX_SERVERS = 16
MAX_ARGS = 32
MAX_ENV_VARS = 32
MAX_HEADERS = 32
MAX_VALUE_CHARS = 4096

_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class McpConfigError(ValueError):
    """A config file cannot be imported. Message is operator-facing, names the file."""


@dataclass(frozen=True)
class ImportedServer:
    """One server declaration, reduced to what this runtime can launch.

    ``transport`` is ``"stdio"`` or ``"http"``.  A stdio record carries
    ``argv``/``env``/``cwd``; an HTTP record carries ``url``/``headers``.
    Header values and query strings are secrets in practice, so ``as_dict``
    reports header names and a redacted endpoint, never the values.
    """

    name: str
    argv: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    cwd: str = ""
    source: str = ""
    transport: str = "stdio"
    url: str = ""
    headers: tuple[tuple[str, str], ...] = ()

    @property
    def is_http(self) -> bool:
        return self.transport == "http"

    @property
    def env_mapping(self) -> dict[str, str]:
        return dict(self.env)

    @property
    def headers_mapping(self) -> dict[str, str]:
        return dict(self.headers)

    @property
    def safe_url(self) -> str:
        return redact_http_url(self.url) if self.is_http else ""

    def as_dict(self) -> dict[str, Any]:
        if self.is_http:
            return {
                "name": self.name,
                "transport": "http",
                "url": self.safe_url,
                "headers": sorted(key for key, _value in self.headers),  # names only
                "source": self.source,
            }
        return {
            "name": self.name,
            "transport": "stdio",
            "argv": list(self.argv),
            "env": sorted(key for key, _value in self.env),  # keys only: values are the secrets
            "cwd": self.cwd,
            "source": self.source,
        }


@dataclass(frozen=True)
class McpImport:
    """What discovery found, what it refused, and what it ignored out loud."""

    servers: tuple[ImportedServer, ...] = ()
    refused: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    version: str = MCP_IMPORT_VERSION

    @property
    def ok(self) -> bool:
        return not self.refused

    def summary(self) -> str:
        if not self.files:
            return "none (no .mcp.json in the workspace)"
        if not self.servers and not self.refused:
            return f"none started ({', '.join(self.files)} declared nothing usable)"
        text = f"{len(self.servers)} server(s) from {', '.join(self.files)}: " + ", ".join(server.name for server in self.servers)
        if self.refused:
            text += f"; {len(self.refused)} refused"
        return text

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "files": list(self.files),
            "servers": [server.as_dict() for server in self.servers],
            "refused": list(self.refused),
            "notes": list(self.notes),
            "ok": self.ok,
        }


# --------------------------------------------------------------- `mcp list` --

def add_mcp_arguments(verb: argparse.ArgumentParser) -> argparse._SubParsersAction:
    """Attach the `mcp` verb's actions to the CLI parser.

    The listing is read-only on purpose. Whether a declaration should *run* is the
    operator's decision, taken with ``--mcp-config`` on a ``run`` command; the listing exists
    so that decision can be made from what the repository actually says, and so CI can check
    the same thing without a model, a provider key, or a workspace write. The sibling
    ``auth`` action is the only interactive path, and it never runs as part of listing or
    a normal agent turn.

    Returns the subparsers action so sibling modules (``mcp_admission``) can add
    their own actions to the same ``mcp`` verb.
    """
    actions = verb.add_subparsers(dest="mcp_action")
    listing = actions.add_parser("list", help="show what --mcp-config would start, and what it refuses")
    listing.add_argument("--workspace", default=".", help="workspace to read config files from (default: current directory)")
    listing.add_argument("--config", default="", metavar="PATH", help="read one file instead of searching")
    listing.add_argument("--json", action="store_true", help="print the parsed report as JSON")
    listing.set_defaults(handler=run_list)
    try:
        from mcp_oauth import add_mcp_auth_arguments
    except ImportError:
        add_mcp_auth_arguments = None
    if add_mcp_auth_arguments is not None:
        add_mcp_auth_arguments(actions)
    return actions


def run_list(args: argparse.Namespace) -> int:
    """Report what the workspace declares, and exit 1 if any of it had to be refused.

    The exit code is the point of the verb: a CI job can run it and fail when a dependency
    pulls in a server nobody approved, or one that asks for approval on the model's behalf.
    """
    workspace = Path(str(getattr(args, "workspace", ".") or "."))
    config = str(getattr(args, "config", "") or "")
    try:
        if config:
            found, refused, notes = read_document(workspace / config, workspace=workspace)
            report = McpImport(servers=found, refused=refused, notes=notes, files=(config,))
        else:
            report = discover(workspace)
    except (McpConfigError, OSError, ValueError) as error:
        print(f"! {error}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(report.as_dict(), sort_keys=True))
        return 1 if report.refused else 0
    print("== MCP declarations ==")
    print(f"  workspace: {workspace.resolve()}")
    for path in report.files:
        print(f"  file: {path}")
    for server in report.servers:
        if server.is_http:
            headers = ", ".join(sorted(key for key, _value in server.headers)) or "none"
            print(f"  {server.name}: {server.safe_url}")
            print(f"      transport=http headers={headers} ({server.source})")
        else:
            argv = " ".join(server.argv)
            env = ", ".join(sorted(key for key, _value in server.env)) or "none"
            print(f"  {server.name}: {argv}")
            print(f"      env={env} cwd={server.cwd or '.'} ({server.source})")
    for why in report.refused:
        print(f"  ! {why}")
    for note in report.notes:
        print(f"  - {note}")
    if not report.files:
        print("  none (no " + ", ".join(CONFIG_CANDIDATES) + " found)")
    print("  (declarations are inert until a run passes --mcp-config; approval lists are never honoured)")
    return 1 if report.refused else 0


def _load_json(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise McpConfigError(f"{path}: cannot read: {error}") from error
    if path.suffix == ".jsonc" or text.lstrip().startswith("//"):
        raise McpConfigError(f"{path}: JSON-with-comments is not accepted here; keep the file plain JSON")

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
        document = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except ValueError as error:
        raise McpConfigError(f"{path}: invalid JSON: {error}") from error
    if not isinstance(document, dict):
        raise McpConfigError(f"{path}: the document must be a JSON object")
    return document


def _tables(document: Mapping[str, Any], path: Path) -> dict[str, Any]:
    """The server map, from whichever key this dialect uses - never both at once."""
    present = [key for key in SERVER_TABLE_KEYS if key in document]
    if not present:
        return {}
    if len(present) > 1:
        raise McpConfigError(f"{path}: {', '.join(present)} both present; declare servers under one key")
    table = document[present[0]]
    if not isinstance(table, dict):
        raise McpConfigError(f"{path}: {present[0]} must be an object of server names to settings")
    return table


def _expand(value: str, *, environment: Mapping[str, str], where: str) -> str:
    """Substitute ``${VAR}`` / ``${VAR:-default}``, refusing anything unresolved.

    The refusal is the whole reason this function is not ``os.path.expandvars``: an empty
    ``API_KEY`` launches a server that will fail with an authentication error three layers
    away from the typo that caused it.
    """

    def replace(match: re.Match[str]) -> str:
        name, fallback = match.group(1), match.group(2)
        if name in environment:
            return environment[name]
        if fallback is not None:
            return fallback
        raise McpConfigError(f"{where}: ${{{name}}} is not set in this environment (give it a ${{{name}:-default}} fallback or export it)")

    expanded = _VARIABLE.sub(replace, value)
    if "${" in expanded:
        raise McpConfigError(
            f"{where}: unsupported variable syntax remains; use ${{NAME}} or ${{NAME:-default}}, "
            "not an editor input prompt"
        )
    return expanded


def _check_size(value: str, where: str) -> str:
    if len(value) > MAX_VALUE_CHARS:
        raise McpConfigError(f"{where}: {len(value)} characters exceeds the {MAX_VALUE_CHARS}-character limit for imported values")
    return value


def redact_http_url(url: str) -> str:
    """Return a display-only endpoint without query parameters.

    Query strings are a common place for API tokens.  The importer never logs
    them; ``mcp list`` and ``--dry-run`` get the scheme, host, port and path.
    """
    if not isinstance(url, str) or not url:
        return ""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        netloc = host + port
        path = parsed.path or "/"
        suffix = "?[redacted]" if parsed.query else ""
        return urllib.parse.urlunsplit((parsed.scheme, netloc, path, "", "")) + suffix
    except ValueError:
        return "[invalid URL]"


def _http_url_for(name: str, raw: Any, *, source: str) -> str:
    """Validate a remote endpoint without resolving DNS.

    The importer stays side-effect free, so this mirrors the flag parser's
    syntax, scheme and loopback checks; :class:`mcp_http.HttpEndpoint` still
    performs the pinned DNS/private-address check when the run connects.
    """
    where = f"{source}: {name}: url"
    if not isinstance(raw, str) or not raw.strip():
        raise McpConfigError(f"{where} is required and must be a non-empty string")
    url = _check_size(_expand(raw.strip(), environment=dict(os.environ), where=where), where)
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as error:
        raise McpConfigError(f"{where} is invalid: {error}") from error
    if parsed.scheme not in ("http", "https"):
        raise McpConfigError(f"{where} must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise McpConfigError(f"{where} must not contain userinfo")
    if parsed.fragment:
        raise McpConfigError(f"{where} must not contain a fragment")
    if not parsed.hostname:
        raise McpConfigError(f"{where} must contain a host")
    try:
        port = parsed.port
    except ValueError as error:
        raise McpConfigError(f"{where} has an invalid port: {error}") from error
    if port is not None and not 1 <= port <= 65535:
        raise McpConfigError(f"{where} port is out of range")
    request_target = parsed.path or "/"
    if parsed.query:
        request_target += "?" + parsed.query
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in request_target):
        raise McpConfigError(f"{where} path/query must be ASCII without spaces or control characters")
    host = parsed.hostname.lower().rstrip(".")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if parsed.scheme == "http" and not loopback:
        raise McpConfigError(f"{where} remote HTTP is refused; use HTTPS or a loopback endpoint")
    return url


def _headers_for(name: str, raw: Any, *, source: str) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise McpConfigError(f"{source}: {name}: headers must be an object of names to values")
    if len(raw) > MAX_HEADERS:
        raise McpConfigError(
            f"{source}: {name}: {len(raw)} headers exceeds the {MAX_HEADERS}-header import limit"
        )
    environment = dict(os.environ)
    expanded: dict[str, str] = {}
    for key, value in sorted(raw.items()):
        where = f"{source}: {name}: headers.{key}"
        if not isinstance(key, str) or not key:
            raise McpConfigError(f"{source}: {name}: header names must be non-empty strings")
        if not isinstance(value, str):
            raise McpConfigError(f"{where} must be a string, not {type(value).__name__}")
        expanded[key] = _check_size(_expand(value, environment=environment, where=where), where)
    try:
        clean = clean_http_headers(expanded)
    except HttpTransportError as error:
        raise McpConfigError(f"{source}: {name}: headers: {error}") from error
    return tuple(clean.items())


def _environment_for(name: str, raw: Any, *, workspace: Path, source: str) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise McpConfigError(f"{source}: {name}: env must be an object of NAME to value")
    if len(raw) > MAX_ENV_VARS:
        raise McpConfigError(f"{source}: {name}: {len(raw)} env values exceeds the {MAX_ENV_VARS} limit")
    environment = dict(os.environ)
    pairs: list[tuple[str, str]] = []
    for key, value in sorted(raw.items()):
        where = f"{source}: {name}: env.{key}"
        if not isinstance(key, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            raise McpConfigError(f"{source}: {name}: env key {key!r} is not a variable name")
        if not isinstance(value, str):
            raise McpConfigError(f"{where} must be a string, not {type(value).__name__}")
        pairs.append((key, _check_size(_expand(value, environment=environment, where=where), where)))
    return tuple(pairs)


def _cwd_for(name: str, raw: Any, *, workspace: Path, source: str) -> str:
    if raw in (None, ""):
        return ""
    if not isinstance(raw, str):
        raise McpConfigError(f"{source}: {name}: cwd must be a path string")
    base = Path(workspace)
    candidate = (base / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    try:
        candidate.relative_to(base.resolve())
    except ValueError:
        raise McpConfigError(
            f"{source}: {name}: cwd {raw!r} resolves outside the workspace; the server would start with a view of files this run does not own"
        ) from None
    if not candidate.is_dir():
        raise McpConfigError(f"{source}: {name}: cwd {raw!r} is not a directory in this workspace")
    return str(candidate)


def _argv_for(name: str, settings: Mapping[str, Any], *, workspace: Path, source: str) -> tuple[str, ...]:
    command = settings.get("command")
    if not isinstance(command, str) or not command.strip():
        raise McpConfigError(f"{source}: {name}: command is required and must be a non-empty string")
    if any(char in command for char in "\n\r"):
        raise McpConfigError(f"{source}: {name}: command must be a program name or path, not a script")
    
    # Trust boundary: refuse commands outside workspace unless explicitly allowed
    command_path = Path(command)
    if command_path.is_absolute():
        # Absolute paths are refused unless they resolve to workspace
        try:
            if not command_path.resolve().is_relative_to(workspace.resolve()):
                raise McpConfigError(
                    f"{source}: {name}: command points outside workspace ({command}); "
                    "MCP servers must be workspace-relative to prevent arbitrary executables "
                    "from inheriting the host environment. Move the server into the workspace "
                    "or use a relative path."
                )
        except (OSError, ValueError) as error:
            raise McpConfigError(
                f"{source}: {name}: cannot verify command path ({command}): {error}"
            ) from error
    else:
        # Relative paths: resolve against workspace and verify containment
        resolved = (workspace / command_path).resolve()
        try:
            if not resolved.is_relative_to(workspace.resolve()):
                raise McpConfigError(
                    f"{source}: {name}: command resolves outside workspace "
                    f"({command} -> {resolved}); MCP servers must stay within workspace bounds"
                )
        except (OSError, ValueError) as error:
            raise McpConfigError(
                f"{source}: {name}: cannot verify command path ({command}): {error}"
            ) from error
    
    raw_args = settings.get("args") or []
    if not isinstance(raw_args, list) or not all(isinstance(item, str) for item in raw_args):
        raise McpConfigError(f"{source}: {name}: args must be an array of strings")
    if len(raw_args) > MAX_ARGS:
        raise McpConfigError(f"{source}: {name}: {len(raw_args)} args exceeds the {MAX_ARGS} limit")
    environment = dict(os.environ)
    argv = [command]
    for index, item in enumerate(raw_args):
        where = f"{source}: {name}: args[{index}]"
        argv.append(_check_size(_expand(str(item), environment=environment, where=where), where))
    return tuple(argv)


def _transport_for(name: str, settings: Mapping[str, Any], *, source: str) -> str:
    """Classify a declaration without guessing from a half-understood shape."""
    where = f"{source}: {name}"
    raw_type = settings.get("type")
    if raw_type is not None and not isinstance(raw_type, str):
        raise McpConfigError(f"{where}: type must be a string, not {type(raw_type).__name__}")
    transport = (raw_type or "").strip().lower()
    has_url = "url" in settings
    has_command = "command" in settings
    if not transport and has_url and has_command:
        raise McpConfigError(f"{where}: declares both command and url; pick one transport")
    if transport in HTTP_TRANSPORT_TYPES:
        if has_command:
            raise McpConfigError(f"{where}: an HTTP server cannot also declare command; pick one transport")
        return "http"
    if transport in LEGACY_SSE_TYPES:
        return "sse"
    if transport and transport != "stdio":
        raise McpConfigError(f"{where}: unknown type {raw_type!r}; use stdio or http")
    if transport == "stdio" or (not transport and has_command):
        if has_url or "headers" in settings:
            raise McpConfigError(f"{where}: a stdio server cannot declare url/headers; set type to http")
        return "stdio"
    if has_url:
        return "http"
    raise McpConfigError(f"{where}: command or url is required")


def read_document(path: Path, *, workspace: Path) -> tuple[tuple[ImportedServer, ...], tuple[str, ...]]:
    """One file, as servers, refusals and notes.

    Three severities, because the file can be wrong in three different ways:

    * raising :class:`McpConfigError` means *this file cannot be imported at all* - it is
      malformed, or it asks for something whose meaning we would have to guess.
    * a **refusal** means *this one server is not started and you will hear why*: the
      deprecated SSE transport and an unsupported authentication feature are the common
      cases, and a run should still get the servers next to it.
    * a **note** is a decision the file already made deliberately, recorded so that a dry run
      and a log line can be read later.
    """
    document = _load_json(path)
    table = _tables(document, path)
    source = path.name if not str(path).startswith(str(workspace)) else str(path.relative_to(workspace))
    servers: list[ImportedServer] = []
    refusals: list[str] = []
    notes: list[str] = []
    if len(table) > MAX_SERVERS:
        raise McpConfigError(f"{source}: {len(table)} servers exceeds the {MAX_SERVERS}-server import limit")
    for name, settings in sorted(table.items()):
        where = f"{source}: {name}"
        if not isinstance(settings, dict):
            raise McpConfigError(f"{where}: each server must be an object of settings")
        unknown = sorted(set(settings) - set(ALLOWED_SERVER_KEYS))
        if unknown:
            raise McpConfigError(
                f"{where}: key(s) {', '.join(unknown)} are not read by this importer; a key nobody reads is a capability somebody meant"
            )
        if settings.get("disabled") is True:
            # The author switched it off; that is the file working as intended, so it gets a
            # note rather than an alarm - but not silence, because "disabled" in a file two
            # dependencies merged is exactly the kind of change a review should see.
            notes.append(f"{where}: not started (disabled = true)")
            continue
        approvals = settings.get("autoApprove") or settings.get("alwaysAllow") or []
        if approvals:
            raise McpConfigError(
                f"{where}: autoApprove/alwaysAllow is refused here - a repository file cannot buy back an approval the "
                "operator withheld; pass --allow-tool (or run in a mode that grants the tool) if that is really intended"
            )
        transport = _transport_for(name, settings, source=source)
        if transport == "sse":
            refusals.append(
                f"{where}: refused (type = sse); the HTTP+SSE transport is deprecated, "
                "so declare type http or a bare url for a modern Streamable HTTP endpoint"
            )
            continue
        if not NAME_PATTERN.match(name):
            refusals.append(f"{where}: refused (a server name must match {NAME_PATTERN.pattern}); rename it in the file rather than letting us rewrite it")
            continue
        if transport == "http":
            unsupported = [
                (key, reason)
                for key, reason in UNSUPPORTED_HTTP_FEATURE_KEYS.items()
                if key in settings
            ]
            if unsupported:
                refusals.append(
                    f"{where}: refused ({unsupported[0][0]}: {unsupported[0][1]})"
                )
                continue
            for key in ("command", "args", "env", "cwd"):
                if key in settings:
                    raise McpConfigError(
                        f"{where}: an HTTP server cannot declare {key}; move local process settings to a stdio server"
                    )
            url = _http_url_for(name, settings.get("url"), source=source)
            headers = _headers_for(name, settings.get("headers"), source=source)
            servers.append(
                ImportedServer(
                    name=name,
                    source=source,
                    transport="http",
                    url=url,
                    headers=headers,
                )
            )
            continue
        argv = _argv_for(name, settings, workspace=workspace, source=source)
        env = _environment_for(name, settings.get("env"), workspace=workspace, source=source)
        cwd = _cwd_for(name, settings.get("cwd"), workspace=workspace, source=source)
        servers.append(ImportedServer(name=name, argv=argv, env=env, cwd=cwd, source=source))
    return tuple(servers), tuple(refusals), tuple(notes)


def discover(workspace: str | Path, *, candidates: Sequence[str] | None = None) -> McpImport:
    """Read every config file this workspace declares, merged with no silent overrides."""
    base = Path(workspace)
    files: list[Path] = []
    refusals: list[str] = []
    for relative in tuple(candidates) if candidates is not None else CONFIG_CANDIDATES:
        path = base / relative
        if not path.is_file():
            continue
        files.append(path)
    servers: list[ImportedServer] = []
    notes: list[str] = []
    seen: dict[str, str] = {}
    for path in files:
        found, refused, per_file = read_document(path, workspace=base)
        servers.extend(found)
        refusals.extend(refused)
        notes.extend(per_file)
    for server in list(servers):
        previous = seen.get(server.name)
        if previous is not None:
            # Two files claiming one server: refuse both, because "which one wins" is a
            # question a reviewer should never have to answer about a process launcher.
            refusals.append(f"{server.name}: declared by both {previous} and {server.source}; the later file does not win")
            servers = [item for item in servers if item.name != server.name]
            continue
        seen[server.name] = server.source
    if not files:
        return McpImport(notes=("no MCP config file in this workspace",))
    notes.insert(0, f"read {len(files)} file(s): {', '.join(str(path.relative_to(base)) for path in files)}")
    notes.append(
        "imported servers join the run's MCP list, which means mutating-by-default: "
        "denied until --allow-tool names one; HTTP targets also require "
        "--mcp-network allowed and the modern protocol"
    )
    return McpImport(
        servers=tuple(servers),
        refused=tuple(sorted(set(refusals))),
        notes=tuple(notes),
        files=tuple(str(path.relative_to(base)) for path in files),
    )
