"""Explicit OAuth 2.1 / CIMD authorization for modern MCP HTTP.

This module implements the client half of the MCP 2026-07-28 authorization
profile without turning a remote server into a silent browser-launch or token
store.  The pieces are deliberately separate:

* protected-resource metadata discovery (RFC 9728), including a 401
  ``WWW-Authenticate`` challenge;
* authorization-server metadata discovery (RFC 8414 and OIDC discovery);
* Client ID Metadata Document (CIMD) validation, with pre-registered public
  clients as the explicit fallback;
* authorization-code + PKCE S256 on a loopback callback, with RFC 8707
  ``resource`` on both the authorization and token requests;
* a 0600 token store keyed by issuer, client and resource, with refresh-token
  rotation and no plaintext token in argv or logs.

The implementation is public-client first.  A pre-registered confidential
client can supply a secret from an environment variable; CIMD documents must
not contain shared secrets.  Dynamic Client Registration is intentionally not
implemented: MCP 2026-07-28 deprecates it in favour of CIMD, and silently
creating a new registration would be a different authorization decision.

Production discovery and token endpoints must be HTTPS.  Loopback HTTP is
accepted only for local development and tests, matching the transport's
existing loopback exception.  Tokens are bearer credentials: this module does
not log them, put them in URLs, or send them to a different issuer/resource.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

import ed25519
from mcp_http import HttpEndpoint, HttpTransportError, http_get, http_post_form, http_request

OAUTH_SCHEMA = "northstar.mcp-oauth.v1"
OAUTH_TOKEN_SCHEMA = "northstar.mcp-oauth-token.v1"
DPOP_KEY_SCHEMA = "northstar.mcp-dpop-key.v1"
DPOP_ALG = "EdDSA"
DEFAULT_OAUTH_TIMEOUT_MS = 15_000
DEFAULT_CALLBACK_TIMEOUT_SECONDS = 300
MAX_OAUTH_DOCUMENT_BYTES = 1_000_000
MAX_OAUTH_TOKEN_CHARS = 64 * 1024
MAX_OAUTH_SCOPE_CHARS = 4_096
MAX_OAUTH_REDIRECT_CHARS = 2_048
MAX_OAUTH_CLIENT_ID_CHARS = 2_048
MAX_OAUTH_RECORD_BYTES = 128 * 1024
MAX_DPOP_KEY_BYTES = 8 * 1024
MAX_DPOP_NONCE_CHARS = 4_096
_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_UNRESERVED_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_DPOP_JKT_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class McpOAuthError(ValueError):
    """Authorization or OAuth protocol failure."""


class OAuthAuthorizationRequired(McpOAuthError):
    """The server needs a token and the caller must run the explicit auth flow."""


class OAuthCallbackError(McpOAuthError):
    """The loopback authorization callback was rejected or timed out."""


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str, where: str, *, expected_length: int | None = None) -> bytes:
    if not isinstance(value, str) or not value or not _BASE64URL_RE.fullmatch(value):
        raise McpOAuthError(f"{where} must be unpadded base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeError) as error:
        raise McpOAuthError(f"{where} is not valid base64url") from error
    if _b64url_encode(decoded) != value:
        raise McpOAuthError(f"{where} is not canonical base64url")
    if expected_length is not None and len(decoded) != expected_length:
        raise McpOAuthError(f"{where} must decode to {expected_length} bytes")
    return decoded


def _validate_dpop_nonce(nonce: str) -> str:
    if not isinstance(nonce, str) or not nonce:
        raise McpOAuthError("DPoP nonce must be a non-empty string")
    if len(nonce) > MAX_DPOP_NONCE_CHARS:
        raise McpOAuthError("DPoP nonce is too long")
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in nonce):
        raise McpOAuthError("DPoP nonce contains whitespace or a control character")
    return nonce


def _dpop_htu(url: str) -> str:
    """The RFC 9449 ``htu`` value: absolute URI without query or fragment."""
    _require_ascii_url(url, "DPoP htu")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise McpOAuthError("DPoP htu must be an absolute http or https URL")
    if parsed.username is not None or parsed.password is not None:
        raise McpOAuthError("DPoP htu must not contain userinfo")
    if parsed.fragment:
        raise McpOAuthError("DPoP htu must not contain a fragment")
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError as error:
        raise McpOAuthError(f"DPoP htu has an invalid port: {error}") from error
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), host.lower() + port, parsed.path or "/", "", "")
    )


@dataclass(frozen=True)
class DpopKey:
    """An Ed25519 DPoP key pair; the private seed is never rendered by repr."""

    seed: bytes = field(repr=False)
    public_key: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.seed, bytes) or len(self.seed) != 32:
            raise McpOAuthError("DPoP Ed25519 private seed must be 32 bytes")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise McpOAuthError("DPoP Ed25519 public key must be 32 bytes")
        if ed25519.public_key(self.seed) != self.public_key:
            raise McpOAuthError("DPoP public key does not match the private seed")

    @classmethod
    def generate(cls) -> "DpopKey":
        seed = secrets.token_bytes(32)
        return cls(seed=seed, public_key=ed25519.public_key(seed))

    @classmethod
    def from_seed(cls, seed: bytes) -> "DpopKey":
        if not isinstance(seed, bytes) or len(seed) != 32:
            raise McpOAuthError("DPoP Ed25519 private seed must be 32 bytes")
        return cls(seed=seed, public_key=ed25519.public_key(seed))

    @property
    def alg(self) -> str:
        return DPOP_ALG

    def jwk(self) -> dict[str, str]:
        return {
            "crv": "Ed25519",
            "kty": "OKP",
            "x": _b64url_encode(self.public_key),
        }

    def thumbprint(self) -> str:
        # RFC 7638: required members only, lexicographic order, no whitespace.
        canonical = json.dumps(
            self.jwk(), ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ).encode("ascii")
        return _b64url_encode(hashlib.sha256(canonical).digest())

    def as_record(self, *, issuer: str, client_id: str) -> dict[str, Any]:
        return {
            "schema": DPOP_KEY_SCHEMA,
            "issuer": issuer,
            "client_id": client_id,
            "alg": self.alg,
            "d": _b64url_encode(self.seed),
            "x": _b64url_encode(self.public_key),
            "jkt": self.thumbprint(),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "DpopKey":
        if record.get("schema") != DPOP_KEY_SCHEMA:
            raise McpOAuthError("DPoP key record has an unsupported schema")
        if record.get("alg") != DPOP_ALG:
            raise McpOAuthError(f"DPoP key record alg must be {DPOP_ALG}")
        seed = _b64url_decode(record.get("d"), "DPoP key d", expected_length=32)
        public_key = _b64url_decode(record.get("x"), "DPoP key x", expected_length=32)
        key = cls(seed=seed, public_key=public_key)
        jkt = record.get("jkt")
        if not isinstance(jkt, str) or not _DPOP_JKT_RE.fullmatch(jkt):
            raise McpOAuthError("DPoP key record jkt is invalid")
        if not hmac.compare_digest(jkt, key.thumbprint()):
            raise McpOAuthError("DPoP key record jkt does not match the public key")
        return key


def dpop_proof(
    key: DpopKey,
    *,
    htm: str,
    htu: str,
    access_token: str = "",
    nonce: str = "",
    now: float | None = None,
    jti: str | None = None,
) -> str:
    """Create a fresh RFC 9449 DPoP proof JWT for one request."""
    if not isinstance(htm, str) or not re.fullmatch(r"[A-Z]+", htm):
        raise McpOAuthError("DPoP htm must be an uppercase HTTP method")
    if access_token:
        if not isinstance(access_token, str) or any(
            ord(character) < 0x21 or ord(character) > 0x7E
            for character in access_token
        ):
            raise McpOAuthError("DPoP access token contains whitespace or a control character")
    if nonce:
        _validate_dpop_nonce(nonce)
    timestamp = time.time() if now is None else float(now)
    if not math.isfinite(timestamp):
        raise McpOAuthError("DPoP iat must be finite")
    proof_id = secrets.token_urlsafe(32) if jti is None else jti
    if not isinstance(proof_id, str) or not proof_id or len(proof_id) > 256:
        raise McpOAuthError("DPoP jti is invalid")
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in proof_id):
        raise McpOAuthError("DPoP jti contains whitespace or a control character")
    header = {
        "typ": "dpop+jwt",
        "alg": key.alg,
        "jwk": key.jwk(),
    }
    payload: dict[str, Any] = {
        "jti": proof_id,
        "htm": htm,
        "htu": _dpop_htu(htu),
        "iat": int(timestamp),
    }
    if access_token:
        payload["ath"] = _b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())
    if nonce:
        payload["nonce"] = nonce
    signing_input = (
        _b64url_encode(
            json.dumps(header, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
        )
        + "."
        + _b64url_encode(
            json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
        )
    )
    signature = ed25519.sign(key.seed, signing_input.encode("ascii"))
    return signing_input + "." + _b64url_encode(signature)


def is_dpop_nonce_challenge(header: str) -> bool:
    """Whether a WWW-Authenticate header asks for a DPoP nonce retry."""
    if not isinstance(header, str) or not header:
        return False
    has_scheme = re.search(r"(?i)(?:^|,)\s*DPoP(?:\s+|$)", header) is not None
    has_error = re.search(r'(?i)\berror\s*=\s*"?use_dpop_nonce"?', header) is not None
    return has_scheme and has_error


def _safe_url(url: str) -> str:
    """A display URL without query or userinfo, for errors and audit output."""
    try:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        return urllib.parse.urlunsplit((parsed.scheme, host + port, parsed.path or "/", "", ""))
    except ValueError:
        return "[invalid URL]"


def _require_ascii_url(value: str, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise McpOAuthError(f"{where} must be a non-empty URL")
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in value):
        raise McpOAuthError(f"{where} must be ASCII without spaces or control characters")
    try:
        urllib.parse.urlsplit(value)
    except ValueError as error:
        raise McpOAuthError(f"{where} is invalid: {error}") from error
    return value


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").lower().rstrip(".")
    if normalized == "localhost":
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _constant_time_equal(left: str, right: str) -> bool:
    """Compare two query values without raising on non-ASCII attacker input."""
    try:
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    except (AttributeError, UnicodeError):
        return False


def _validate_http_endpoint_url(
    url: str,
    where: str,
    *,
    allow_loopback_http: bool = True,
) -> str:
    _require_ascii_url(url, where)
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise McpOAuthError(f"{where} must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise McpOAuthError(f"{where} must not contain userinfo")
    if parsed.fragment:
        raise McpOAuthError(f"{where} must not contain a fragment")
    if not parsed.hostname:
        raise McpOAuthError(f"{where} has no host")
    try:
        port = parsed.port
    except ValueError as error:
        raise McpOAuthError(f"{where} has an invalid port: {error}") from error
    if port is not None and not 1 <= port <= 65535:
        raise McpOAuthError(f"{where} port is out of range")
    if parsed.scheme == "http":
        if not allow_loopback_http or not _is_loopback_host(parsed.hostname):
            raise McpOAuthError(f"{where} must use HTTPS (loopback HTTP is development-only)")
    return url


def validate_cimd_client_id(client_id: str) -> str:
    """Validate the HTTPS Client Identifier URL from the CIMD draft."""
    _require_ascii_url(client_id, "OAuth CIMD client_id")
    parsed = urllib.parse.urlsplit(client_id)
    if parsed.scheme != "https":
        raise McpOAuthError("OAuth CIMD client_id must use https")
    if parsed.username is not None or parsed.password is not None:
        raise McpOAuthError("OAuth CIMD client_id must not contain userinfo")
    if parsed.fragment:
        raise McpOAuthError("OAuth CIMD client_id must not contain a fragment")
    if not parsed.hostname:
        raise McpOAuthError("OAuth CIMD client_id has no host")
    if not parsed.path or parsed.path == "/":
        raise McpOAuthError("OAuth CIMD client_id must contain a path component other than '/'")
    if parsed.query:
        raise McpOAuthError("OAuth CIMD client_id must not contain a query component")
    for segment in parsed.path.split("/"):
        if segment in (".", ".."):
            raise McpOAuthError("OAuth CIMD client_id must not contain dot path components")
    if len(client_id) > MAX_OAUTH_CLIENT_ID_CHARS:
        raise McpOAuthError("OAuth CIMD client_id is too long")
    return client_id


def is_cimd_client_id(client_id: str) -> bool:
    """Whether *client_id* is an HTTPS URL, not merely a case-sensitive prefix."""
    if not isinstance(client_id, str):
        return False
    try:
        return urllib.parse.urlsplit(client_id).scheme == "https"
    except ValueError:
        return False


def validate_issuer(issuer: str, *, allow_loopback_http: bool = True) -> str:
    _validate_http_endpoint_url(issuer, "OAuth issuer", allow_loopback_http=allow_loopback_http)
    parsed = urllib.parse.urlsplit(issuer)
    if parsed.query or parsed.fragment:
        raise McpOAuthError("OAuth issuer must not contain a query or fragment")
    if parsed.path and not parsed.path.startswith("/"):
        raise McpOAuthError("OAuth issuer path must be absolute")
    return issuer


def validate_redirect_uri(redirect_uri: str) -> str:
    _require_ascii_url(redirect_uri, "OAuth redirect_uri")
    parsed = urllib.parse.urlsplit(redirect_uri)
    if parsed.scheme not in ("http", "https"):
        raise McpOAuthError("OAuth redirect_uri must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise McpOAuthError("OAuth redirect_uri must not contain userinfo")
    if parsed.fragment:
        raise McpOAuthError("OAuth redirect_uri must not contain a fragment")
    if not parsed.hostname or not parsed.path:
        raise McpOAuthError("OAuth redirect_uri must contain a host and path")
    try:
        port = parsed.port
    except ValueError as error:
        raise McpOAuthError(f"OAuth redirect_uri has an invalid port: {error}") from error
    if parsed.scheme == "http":
        if not _is_loopback_host(parsed.hostname):
            raise McpOAuthError("OAuth redirect_uri HTTP is allowed only on loopback")
        if port is None:
            raise McpOAuthError("OAuth loopback redirect_uri must include an explicit port")
    if len(redirect_uri) > MAX_OAUTH_REDIRECT_CHARS:
        raise McpOAuthError("OAuth redirect_uri is too long")
    return redirect_uri


def validate_canonical_resource(resource: str, *, allow_loopback_http: bool = True) -> str:
    _validate_http_endpoint_url(resource, "OAuth resource", allow_loopback_http=allow_loopback_http)
    parsed = urllib.parse.urlsplit(resource)
    if parsed.fragment:
        raise McpOAuthError("OAuth resource must not contain a fragment")
    return resource


@dataclass(frozen=True)
class OAuthChallenge:
    resource_metadata_url: str = ""
    scope: str = ""
    scheme: str = "Bearer"
    raw: Mapping[str, str] = field(default_factory=dict, repr=False)


def parse_www_authenticate(
    header: str,
    *,
    schemes: Sequence[str] = ("Bearer",),
) -> OAuthChallenge:
    """Parse Bearer (or explicitly allowed DPoP) challenge parameters.

    The parser is intentionally small but handles quoted commas and escapes,
    which are common in ``scope`` and ``resource_metadata`` values.  It stops
    when another scheme starts rather than treating that scheme as a parameter.
    """
    if not isinstance(header, str) or not header.strip():
        raise McpOAuthError("OAuth challenge header is empty")
    allowed = tuple(str(scheme) for scheme in schemes)
    if not allowed or any(not scheme for scheme in allowed):
        raise McpOAuthError("OAuth challenge scheme list is empty")
    pattern = (
        r"(?i)(?:^|,)\s*(?P<scheme>"
        + "|".join(re.escape(scheme) for scheme in allowed)
        + r")(?:\s+|$)"
    )
    match = re.search(pattern, header)
    if not match:
        raise McpOAuthError("OAuth challenge does not use an accepted scheme")
    text = header[match.end() :]
    params: dict[str, str] = {}
    index = 0
    while index < len(text):
        while index < len(text) and text[index] in " \t,":
            index += 1
        if index >= len(text):
            break
        name_match = _TOKEN_RE.match(text, index)
        if not name_match:
            break
        name = name_match.group(0).lower()
        index = name_match.end()
        while index < len(text) and text[index] in " \t":
            index += 1
        if index >= len(text) or text[index] != "=":
            break
        index += 1
        while index < len(text) and text[index] in " \t":
            index += 1
        if index < len(text) and text[index] == '"':
            index += 1
            value_chars: list[str] = []
            closed = False
            while index < len(text):
                character = text[index]
                if character == "\\":
                    index += 1
                    if index >= len(text):
                        raise McpOAuthError("OAuth challenge has a truncated quoted escape")
                    value_chars.append(text[index])
                    index += 1
                    continue
                if character == '"':
                    index += 1
                    closed = True
                    break
                value_chars.append(character)
                index += 1
            if not closed:
                raise McpOAuthError("OAuth challenge has an unterminated quoted value")
            value = "".join(value_chars)
        else:
            value_match = _TOKEN_RE.match(text, index)
            if not value_match:
                raise McpOAuthError("OAuth challenge has an invalid parameter value")
            value = value_match.group(0)
            index = value_match.end()
        if name in params:
            raise McpOAuthError(f"OAuth challenge repeats parameter {name!r}")
        params[name] = value
        while index < len(text) and text[index] in " \t":
            index += 1
        if index < len(text) and text[index] != ",":
            break
    if not params:
        raise McpOAuthError("OAuth challenge has no parameters")
    resource_metadata = params.get("resource_metadata", "")
    if resource_metadata:
        _validate_http_endpoint_url(
            resource_metadata, "OAuth resource_metadata", allow_loopback_http=True
        )
    return OAuthChallenge(
        resource_metadata_url=resource_metadata,
        scope=params.get("scope", ""),
        scheme=match.group("scheme").lower(),
        raw=params,
    )


@dataclass(frozen=True)
class ProtectedResourceMetadata:
    resource: str
    authorization_servers: tuple[str, ...]
    scopes_supported: tuple[str, ...]
    metadata_url: str
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class AuthorizationServerMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    scopes_supported: tuple[str, ...]
    code_challenge_methods_supported: tuple[str, ...]
    token_endpoint_auth_methods_supported: tuple[str, ...]
    client_id_metadata_document_supported: bool
    authorization_response_iss_parameter_supported: bool
    dpop_signing_alg_values_supported: tuple[str, ...] = ()
    registration_endpoint: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class OAuthDiscovery:
    protected_resource: ProtectedResourceMetadata
    authorization_server: AuthorizationServerMetadata
    challenge: OAuthChallenge


def _json_object(
    status: int,
    content_type: str,
    body: bytes,
    *,
    where: str,
    not_found: bool = False,
    require_success: bool = True,
) -> Mapping[str, Any]:
    if status == 404 and not_found:
        raise FileNotFoundError(where)
    if require_success and status != 200:
        raise McpOAuthError(f"{where} returned HTTP {status}")
    if content_type != "application/json" and not content_type.endswith("+json"):
        raise McpOAuthError(f"{where} returned unsupported Content-Type {content_type!r}")
    if len(body) > MAX_OAUTH_DOCUMENT_BYTES:
        raise McpOAuthError(f"{where} response is too large")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise McpOAuthError(f"{where} returned invalid JSON: {error}") from error
    if not isinstance(payload, dict):
        raise McpOAuthError(f"{where} must return a JSON object")
    return payload


def _fetch_json(
    url: str,
    *,
    where: str,
    timeout_ms: int,
    allow_loopback_http: bool,
    not_found: bool = False,
) -> Mapping[str, Any]:
    try:
        endpoint = HttpEndpoint.parse(url, allow_loopback_http=allow_loopback_http)
        status, content_type, body, _headers = http_get(endpoint, timeout_ms=timeout_ms)
    except HttpTransportError as error:
        raise McpOAuthError(f"{where} fetch failed: {error}") from error
    return _json_object(
        status,
        content_type,
        body,
        where=where,
        not_found=not_found,
    )


def protected_resource_metadata_urls(resource_url: str) -> tuple[str, ...]:
    parsed = urllib.parse.urlsplit(resource_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or "/"
    if path != "/":
        path = path.rstrip("/")
        first = f"{base}/.well-known/oauth-protected-resource{path}"
        second = f"{base}/.well-known/oauth-protected-resource"
        return (first, second)
    return (f"{base}/.well-known/oauth-protected-resource",)


def authorization_server_metadata_urls(issuer: str) -> tuple[str, ...]:
    parsed = urllib.parse.urlsplit(issuer)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or ""
    if path and path != "/":
        path = path.rstrip("/")
        return (
            f"{base}/.well-known/oauth-authorization-server{path}",
            f"{base}{path}/.well-known/openid-configuration",
        )
    return (
        f"{base}/.well-known/oauth-authorization-server",
        f"{base}/.well-known/openid-configuration",
    )


def _discover_protected_resource(
    resource_url: str,
    *,
    resource_metadata_url: str = "",
    timeout_ms: int,
    allow_loopback_http: bool,
) -> ProtectedResourceMetadata:
    urls = (
        (resource_metadata_url,)
        if resource_metadata_url
        else protected_resource_metadata_urls(resource_url)
    )
    found: Mapping[str, Any] | None = None
    metadata_url = ""
    last_error: Exception | None = None
    for url in urls:
        try:
            found = _fetch_json(
                url,
                where="OAuth protected resource metadata",
                timeout_ms=timeout_ms,
                allow_loopback_http=allow_loopback_http,
                not_found=True,
            )
            metadata_url = url
            break
        except FileNotFoundError as error:
            last_error = error
            continue
    if found is None:
        raise McpOAuthError(
            f"OAuth protected resource metadata was not found"
            + (f" (last: {last_error})" if last_error else "")
        )
    resource = found.get("resource")
    if not isinstance(resource, str) or resource != resource_url:
        raise McpOAuthError(
            "OAuth protected resource metadata resource does not match the MCP endpoint"
        )
    servers = found.get("authorization_servers")
    if not isinstance(servers, list) or not servers:
        raise McpOAuthError("OAuth protected resource metadata has no authorization_servers")
    issuer_list: list[str] = []
    for issuer in servers:
        if not isinstance(issuer, str):
            raise McpOAuthError("OAuth protected resource metadata has a non-string issuer")
        issuer_list.append(validate_issuer(issuer, allow_loopback_http=allow_loopback_http))
    scopes = found.get("scopes_supported", [])
    if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
        raise McpOAuthError("OAuth protected resource metadata has invalid scopes_supported")
    return ProtectedResourceMetadata(
        resource=resource,
        authorization_servers=tuple(issuer_list),
        scopes_supported=tuple(scopes),
        metadata_url=metadata_url,
        raw=found,
    )


def _discover_authorization_server(
    issuer: str,
    *,
    timeout_ms: int,
    allow_loopback_http: bool,
) -> AuthorizationServerMetadata:
    found: Mapping[str, Any] | None = None
    for url in authorization_server_metadata_urls(issuer):
        try:
            candidate = _fetch_json(
                url,
                where="OAuth authorization server metadata",
                timeout_ms=timeout_ms,
                allow_loopback_http=allow_loopback_http,
                not_found=True,
            )
        except FileNotFoundError:
            continue
        candidate_issuer = candidate.get("issuer")
        if not isinstance(candidate_issuer, str) or candidate_issuer != issuer:
            raise McpOAuthError(
                "OAuth authorization server metadata issuer does not match the selected issuer"
            )
        found = candidate
        break
    if found is None:
        raise McpOAuthError("OAuth authorization server metadata was not found")
    authorization_endpoint = found.get("authorization_endpoint")
    token_endpoint = found.get("token_endpoint")
    if not isinstance(authorization_endpoint, str) or not isinstance(token_endpoint, str):
        raise McpOAuthError(
            "OAuth authorization server metadata must contain authorization_endpoint and token_endpoint"
        )
    authorization_endpoint = _validate_http_endpoint_url(
        authorization_endpoint,
        "OAuth authorization_endpoint",
        allow_loopback_http=allow_loopback_http,
    )
    token_endpoint = _validate_http_endpoint_url(
        token_endpoint,
        "OAuth token_endpoint",
        allow_loopback_http=allow_loopback_http,
    )
    methods = found.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        raise McpOAuthError(
            "OAuth authorization server metadata must advertise PKCE S256; refusing to proceed"
        )
    response_types = found.get("response_types_supported", ["code"])
    if not isinstance(response_types, list) or "code" not in response_types:
        raise McpOAuthError("OAuth authorization server does not support response_type=code")
    grant_types = found.get("grant_types_supported", ["authorization_code"])
    if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
        raise McpOAuthError("OAuth authorization server does not support authorization_code")
    auth_methods = found.get("token_endpoint_auth_methods_supported", ["client_secret_basic"])
    if not isinstance(auth_methods, list) or not all(
        isinstance(method, str) for method in auth_methods
    ):
        raise McpOAuthError(
            "OAuth authorization server metadata has invalid token_endpoint_auth_methods_supported"
        )
    scopes = found.get("scopes_supported", [])
    if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
        raise McpOAuthError("OAuth authorization server metadata has invalid scopes_supported")
    dpop_algs = found.get("dpop_signing_alg_values_supported", [])
    if not isinstance(dpop_algs, list) or not all(isinstance(alg, str) for alg in dpop_algs):
        raise McpOAuthError(
            "OAuth authorization server metadata has invalid dpop_signing_alg_values_supported"
        )
    return AuthorizationServerMetadata(
        issuer=issuer,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        scopes_supported=tuple(scopes),
        code_challenge_methods_supported=tuple(str(item) for item in methods),
        token_endpoint_auth_methods_supported=tuple(auth_methods),
        client_id_metadata_document_supported=(
            found.get("client_id_metadata_document_supported") is True
        ),
        authorization_response_iss_parameter_supported=(
            found.get("authorization_response_iss_parameter_supported") is True
        ),
        dpop_signing_alg_values_supported=tuple(dpop_algs),
        registration_endpoint=str(found.get("registration_endpoint") or ""),
        raw=found,
    )


def discover_oauth(
    resource_url: str,
    *,
    challenge: OAuthChallenge | None = None,
    issuer: str = "",
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
    allow_loopback_http: bool = True,
) -> OAuthDiscovery:
    """Discover RFC 9728 metadata and the selected authorization server."""
    validate_canonical_resource(resource_url, allow_loopback_http=allow_loopback_http)
    challenge = challenge or OAuthChallenge()
    protected = _discover_protected_resource(
        resource_url,
        resource_metadata_url=challenge.resource_metadata_url,
        timeout_ms=timeout_ms,
        allow_loopback_http=allow_loopback_http,
    )
    if issuer:
        validate_issuer(issuer, allow_loopback_http=allow_loopback_http)
        if issuer not in protected.authorization_servers:
            raise McpOAuthError(
                "the requested OAuth issuer is not listed by the protected resource metadata"
            )
        selected = issuer
    else:
        selected = protected.authorization_servers[0]
    server = _discover_authorization_server(
        selected,
        timeout_ms=timeout_ms,
        allow_loopback_http=allow_loopback_http,
    )
    return OAuthDiscovery(protected, server, challenge)


def probe_oauth_challenge(
    endpoint_url: str,
    *,
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
    allow_loopback_http: bool = True,
) -> OAuthChallenge | None:
    """Send a harmless modern ``server/discover`` probe without credentials.

    Returns ``None`` when the endpoint answers without an authorization
    challenge.  A 401/403 with ``WWW-Authenticate: Bearer`` is parsed; other
    statuses fail closed.  This request has no external effect.
    """
    validate_canonical_resource(endpoint_url, allow_loopback_http=allow_loopback_http)
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {
                    "name": "Northstar",
                    "version": "0.1.0.dev0",
                },
            }
        },
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    try:
        endpoint = HttpEndpoint.parse(endpoint_url, allow_loopback_http=allow_loopback_http)
        status, _content_type, _body, headers = http_request(
            endpoint,
            method="POST",
            body=body,
            content_type="application/json",
            accept="application/json, text/event-stream",
            mcp_headers={
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "server/discover",
            },
            timeout_ms=timeout_ms,
        )
    except HttpTransportError as error:
        raise McpOAuthError(f"OAuth challenge probe failed: {error}") from error
    if status not in (401, 403):
        if status == 200:
            return None
        raise McpOAuthError(f"OAuth challenge probe returned HTTP {status}")
    challenge_header = headers.get("www-authenticate", "")
    if not challenge_header:
        raise McpOAuthError("OAuth challenge response has no WWW-Authenticate header")
    return parse_www_authenticate(
        challenge_header, schemes=("Bearer", "DPoP")
    )


def _validate_cimd_document(
    document: Mapping[str, Any],
    *,
    client_id: str,
    redirect_uri: str,
) -> None:
    if document.get("client_id") != client_id:
        raise McpOAuthError("CIMD document client_id does not match the client_id URL")
    client_name = document.get("client_name")
    if not isinstance(client_name, str) or not client_name.strip():
        raise McpOAuthError("CIMD document must contain a non-empty client_name")
    redirects = document.get("redirect_uris")
    if not isinstance(redirects, list) or not all(isinstance(item, str) for item in redirects):
        raise McpOAuthError("CIMD document must contain a redirect_uris array")
    if redirect_uri not in redirects:
        raise McpOAuthError("CIMD document does not register the requested redirect_uri")
    if "client_secret" in document or "client_secret_expires_at" in document:
        raise McpOAuthError("CIMD document must not contain a client secret")
    auth_method = document.get("token_endpoint_auth_method")
    if auth_method is not None and auth_method != "none":
        raise McpOAuthError("CIMD document must use token_endpoint_auth_method=none")
    auth_methods = document.get("token_endpoint_auth_methods_supported")
    if auth_methods is not None and (
        not isinstance(auth_methods, list)
        or not auth_methods
        or any(method != "none" for method in auth_methods)
    ):
        raise McpOAuthError("CIMD document must support only public-client authentication")
    if "jwks" in document or "jwks_uri" in document:
        raise McpOAuthError("CIMD private_key_jwt is not implemented in this slice")
    application_type = document.get("application_type")
    if application_type is not None and application_type not in ("native", "web"):
        raise McpOAuthError("CIMD application_type must be native or web")
    grant_types = document.get("grant_types", ["authorization_code"])
    if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
        raise McpOAuthError("CIMD document must support authorization_code")
    response_types = document.get("response_types", ["code"])
    if not isinstance(response_types, list) or "code" not in response_types:
        raise McpOAuthError("CIMD document must support response_type=code")


def fetch_cimd_document(
    client_id: str,
    *,
    redirect_uri: str,
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
) -> Mapping[str, Any]:
    validate_cimd_client_id(client_id)
    try:
        endpoint = HttpEndpoint.parse(client_id, allow_loopback_http=False)
        status, content_type, body, _headers = http_get(endpoint, timeout_ms=timeout_ms)
    except HttpTransportError as error:
        raise McpOAuthError(f"CIMD fetch failed: {error}") from error
    document = _json_object(
        status,
        content_type,
        body,
        where="CIMD document",
    )
    _validate_cimd_document(document, client_id=client_id, redirect_uri=redirect_uri)
    return document


@dataclass(frozen=True)
class OAuthToken:
    access_token: str = field(repr=False)
    token_type: str
    expires_at: float
    refresh_token: str = field(default="", repr=False)
    scope: str = ""
    issuer: str = ""
    resource: str = ""
    client_id: str = ""
    token_endpoint: str = ""
    redirect_uri: str = ""
    dpop_jkt: str = ""

    def is_expired(self, *, now: float | None = None, leeway: float = 60.0) -> bool:
        if not self.expires_at:
            return False
        return self.expires_at <= (now if now is not None else time.time()) + leeway

    def as_record(self) -> dict[str, Any]:
        return {
            "schema": OAUTH_TOKEN_SCHEMA,
            "issuer": self.issuer,
            "resource": self.resource,
            "client_id": self.client_id,
            "token_endpoint": self.token_endpoint,
            "redirect_uri": self.redirect_uri,
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_at": self.expires_at,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
            "dpop_jkt": self.dpop_jkt,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "OAuthToken":
        if record.get("schema") != OAUTH_TOKEN_SCHEMA:
            raise McpOAuthError("OAuth token store record has an unsupported schema")
        values: dict[str, Any] = {}
        for name in (
            "issuer",
            "resource",
            "client_id",
            "token_endpoint",
            "redirect_uri",
            "access_token",
            "token_type",
            "scope",
            "dpop_jkt",
        ):
            value = record.get(name, "")
            if not isinstance(value, str):
                raise McpOAuthError(f"OAuth token store field {name} must be a string")
            values[name] = value
        if not values["access_token"] or len(values["access_token"]) > MAX_OAUTH_TOKEN_CHARS:
            raise McpOAuthError("OAuth token store access_token is missing or too long")
        if any(
            ord(character) < 0x21 or ord(character) > 0x7E
            for character in values["access_token"]
        ):
            raise McpOAuthError(
                "OAuth token store access_token contains whitespace or a control character"
            )
        token_type = values["token_type"].lower()
        if token_type not in ("bearer", "dpop"):
            raise McpOAuthError("OAuth token store token_type must be Bearer or DPoP")
        if token_type == "dpop":
            if not _DPOP_JKT_RE.fullmatch(values["dpop_jkt"]):
                raise McpOAuthError(
                    "OAuth token store DPoP token must carry a valid dpop_jkt binding"
                )
        elif values["dpop_jkt"]:
            raise McpOAuthError("OAuth token store Bearer token must not carry a dpop_jkt")
        expires_at = record.get("expires_at", 0)
        if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool):
            raise McpOAuthError("OAuth token store expires_at must be a number")
        if not math.isfinite(float(expires_at)):
            raise McpOAuthError("OAuth token store expires_at must be finite")
        refresh_token = record.get("refresh_token", "")
        if not isinstance(refresh_token, str) or len(refresh_token) > MAX_OAUTH_TOKEN_CHARS:
            raise McpOAuthError("OAuth token store refresh_token is invalid")
        return cls(
            access_token=values["access_token"],
            token_type=values["token_type"],
            expires_at=float(expires_at),
            refresh_token=refresh_token,
            scope=values["scope"],
            issuer=values["issuer"],
            resource=values["resource"],
            client_id=values["client_id"],
            token_endpoint=values["token_endpoint"],
            redirect_uri=values["redirect_uri"],
            dpop_jkt=values["dpop_jkt"],
        )


def default_token_store_path() -> Path:
    base = os.environ.get("XDG_STATE_HOME", "").strip()
    candidate = Path(base).expanduser() if base else None
    root = (
        candidate
        if candidate is not None and candidate.is_absolute()
        else Path.home() / ".local" / "state"
    )
    return root / "northstar" / "mcp-oauth"


class OAuthTokenStore:
    """0600, atomically replaced token records keyed by issuer/client/resource."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser()

    def _key(self, issuer: str, client_id: str, resource: str) -> str:
        material = "\n".join((issuer, client_id, resource)).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def path_for(self, issuer: str, client_id: str, resource: str) -> Path:
        return self.root / f"{self._key(issuer, client_id, resource)}.json"

    def _dpop_key_path(self, issuer: str, client_id: str) -> Path:
        material = "\n".join(("dpop", issuer, client_id)).encode("utf-8")
        return self.root / f"dpop-{hashlib.sha256(material).hexdigest()}.json"

    def load_dpop_key(self, *, issuer: str, client_id: str) -> DpopKey | None:
        self._check_root()
        path = self._dpop_key_path(issuer, client_id)
        try:
            return self._read_dpop_key(path, issuer=issuer, client_id=client_id)
        except FileNotFoundError:
            return None

    def load_or_create_dpop_key(self, *, issuer: str, client_id: str) -> DpopKey:
        """Load or create the one Ed25519 key bound to this issuer/client pair."""
        with self.lock():
            path = self._dpop_key_path(issuer, client_id)
            try:
                return self._read_dpop_key(path, issuer=issuer, client_id=client_id)
            except FileNotFoundError:
                key = DpopKey.generate()
                self._save_dpop_key_locked(key, issuer=issuer, client_id=client_id)
                return key

    def _read_dpop_key(self, path: Path, *, issuer: str, client_id: str) -> DpopKey:
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise McpOAuthError("DPoP key record must be a regular file, not a symlink")
        if info.st_mode & 0o077:
            raise McpOAuthError("DPoP key record must be 0600")
        if info.st_size > MAX_DPOP_KEY_BYTES:
            raise McpOAuthError("DPoP key record is too large")
        try:
            text = path.read_text(encoding="utf-8")
            record = json.loads(text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise McpOAuthError(f"DPoP key record is unreadable: {error}") from error
        if not isinstance(record, dict):
            raise McpOAuthError("DPoP key record must be a JSON object")
        if record.get("issuer") != issuer or record.get("client_id") != client_id:
            raise McpOAuthError("DPoP key record binding does not match the request")
        return DpopKey.from_record(record)

    def _save_dpop_key_locked(self, key: DpopKey, *, issuer: str, client_id: str) -> Path:
        """Write a DPoP key while the caller holds :meth:`lock`."""
        self._ensure_root()
        path = self._dpop_key_path(issuer, client_id)
        if path.exists() and path.is_symlink():
            raise McpOAuthError("refusing to replace a symlinked DPoP key record")
        payload = json.dumps(
            key.as_record(issuer=issuer, client_id=client_id),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        if len(payload) > MAX_DPOP_KEY_BYTES:
            raise McpOAuthError("DPoP key record is too large")
        descriptor, temp_name = tempfile.mkstemp(prefix=".dpop-", dir=self.root)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            try:
                directory = os.open(self.root, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                pass
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        return path

    def _ensure_root(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check_root()
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def _check_root(self) -> None:
        if not self.root.exists():
            return
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise McpOAuthError("OAuth token store root must be a real directory")
        if info.st_mode & 0o077:
            raise McpOAuthError("OAuth token store directory must not be group/world accessible")

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        self._ensure_root()
        lock_path = self.root / ".lock"
        descriptor = os.open(
            lock_path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            try:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX)
            except ImportError:
                pass
            yield
        finally:
            try:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
            os.close(descriptor)

    def _read(self, path: Path) -> OAuthToken:
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise McpOAuthError("OAuth token store record must be a regular file, not a symlink")
        if info.st_mode & 0o077:
            raise McpOAuthError("OAuth token store record must be 0600")
        if info.st_size > MAX_OAUTH_RECORD_BYTES:
            raise McpOAuthError("OAuth token store record is too large")
        try:
            text = path.read_text(encoding="utf-8")
            record = json.loads(text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise McpOAuthError(f"OAuth token store record is unreadable: {error}") from error
        if not isinstance(record, dict):
            raise McpOAuthError("OAuth token store record must be a JSON object")
        return OAuthToken.from_record(record)

    def load(
        self,
        *,
        client_id: str,
        resource: str,
        issuer: str = "",
    ) -> OAuthToken | None:
        self._check_root()
        if issuer:
            path = self.path_for(issuer, client_id, resource)
            try:
                token = self._read(path)
            except FileNotFoundError:
                return None
            if token.issuer != issuer or token.client_id != client_id or token.resource != resource:
                raise McpOAuthError("OAuth token store record binding does not match the request")
            return token
        candidates: list[OAuthToken] = []
        if self.root.exists():
            for path in self.root.glob("*.json"):
                if path.name.startswith("dpop-"):
                    continue
                try:
                    token = self._read(path)
                except FileNotFoundError:
                    continue
                if token.client_id == client_id and token.resource == resource:
                    candidates.append(token)
        if len(candidates) > 1:
            raise McpOAuthError(
                "OAuth token store has multiple issuers for this client/resource; "
                "pass --issuer to `northstar mcp auth` or --mcp-oauth-issuer to the run"
            )
        return candidates[0] if candidates else None

    def save(self, token: OAuthToken) -> Path:
        self._validate_token_record(token)
        with self.lock():
            return self._save_locked(token)

    def _validate_token_record(self, token: OAuthToken) -> None:
        if not token.issuer or not token.client_id or not token.resource or not token.token_endpoint:
            raise McpOAuthError("OAuth token record is missing issuer/client/resource/token_endpoint")
        OAuthToken.from_record(token.as_record())

    def _save_locked(self, token: OAuthToken) -> Path:
        """Write a record while the caller holds :meth:`lock`."""
        self._ensure_root()
        path = self.path_for(token.issuer, token.client_id, token.resource)
        if path.exists() and path.is_symlink():
            raise McpOAuthError("refusing to replace a symlinked OAuth token record")
        payload = json.dumps(
            token.as_record(),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        if len(payload) > MAX_OAUTH_RECORD_BYTES:
            raise McpOAuthError("OAuth token record is too large")
        descriptor, temp_name = tempfile.mkstemp(prefix=".token-", dir=self.root)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            try:
                directory = os.open(self.root, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                pass
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        return path


def _token_payload(
    payload: Mapping[str, Any],
    *,
    issuer: str,
    client_id: str,
    resource: str,
    token_endpoint: str,
    redirect_uri: str,
    expected_dpop: bool = False,
    dpop_jkt: str = "",
    now: float | None = None,
) -> OAuthToken:
    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise McpOAuthError("OAuth token response has no access_token")
    if len(access_token) > MAX_OAUTH_TOKEN_CHARS:
        raise McpOAuthError("OAuth access_token is too long")
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in access_token):
        raise McpOAuthError("OAuth access_token contains whitespace or a control character")
    token_type = payload.get("token_type")
    if not isinstance(token_type, str) or token_type.lower() not in ("bearer", "dpop"):
        raise McpOAuthError("OAuth token response token_type must be Bearer or DPoP")
    if expected_dpop:
        if token_type.lower() != "dpop":
            raise McpOAuthError(
                "OAuth token response is Bearer even though DPoP was requested; "
                "refusing to downgrade"
            )
        if not _DPOP_JKT_RE.fullmatch(dpop_jkt):
            raise McpOAuthError("OAuth DPoP token response has no valid dpop_jkt")
    elif token_type.lower() != "bearer":
        raise McpOAuthError(
            "OAuth token response is DPoP but the request did not use a DPoP key"
        )
    expires_in = payload.get("expires_in", 0)
    if expires_in is None:
        expires_in = 0
    if (
        not isinstance(expires_in, (int, float))
        or isinstance(expires_in, bool)
        or expires_in < 0
        or not math.isfinite(float(expires_in))
    ):
        raise McpOAuthError("OAuth token response expires_in must be a non-negative number")
    issued = time.time() if now is None else now
    refresh_token = payload.get("refresh_token", "")
    if refresh_token is None:
        refresh_token = ""
    if not isinstance(refresh_token, str) or len(refresh_token) > MAX_OAUTH_TOKEN_CHARS:
        raise McpOAuthError("OAuth token response refresh_token is invalid")
    scope = payload.get("scope", "")
    if scope is None:
        scope = ""
    if not isinstance(scope, str) or len(scope) > MAX_OAUTH_SCOPE_CHARS:
        raise McpOAuthError("OAuth token response scope is invalid")
    return OAuthToken(
        access_token=access_token,
        token_type=token_type,
        expires_at=float(issued + expires_in) if expires_in else 0.0,
        refresh_token=refresh_token,
        scope=scope,
        issuer=issuer,
        resource=resource,
        client_id=client_id,
        token_endpoint=token_endpoint,
        redirect_uri=redirect_uri,
        dpop_jkt=dpop_jkt if expected_dpop else "",
    )


def _post_token_request(
    token_endpoint: str,
    form: Sequence[tuple[str, str]],
    *,
    client_id: str,
    client_secret: str,
    timeout_ms: int,
    allow_loopback_http: bool,
    dpop_key: DpopKey | None = None,
) -> Mapping[str, Any]:
    endpoint = HttpEndpoint.parse(token_endpoint, allow_loopback_http=allow_loopback_http)

    def request_once(nonce: str) -> tuple[int, Mapping[str, Any], Mapping[str, str]]:
        headers: dict[str, str] = {}
        if client_secret:
            # RFC 6749 section 2.3.1: form-encode both values before Basic base64.
            credentials = (
                f"{urllib.parse.quote_plus(client_id, safe='')}:"
                f"{urllib.parse.quote_plus(client_secret, safe='')}"
            )
            headers["Authorization"] = "Basic " + base64.b64encode(
                credentials.encode("utf-8")
            ).decode("ascii")
        if dpop_key is not None:
            headers["DPoP"] = dpop_proof(
                dpop_key,
                htm="POST",
                htu=token_endpoint,
                nonce=nonce,
            )
        try:
            status, content_type, body, response_headers = http_post_form(
                endpoint,
                form,
                headers=headers,
                timeout_ms=timeout_ms,
            )
        except HttpTransportError as error:
            raise McpOAuthError(f"OAuth token request failed: {error}") from error
        return (
            status,
            _json_object(
                status,
                content_type,
                body,
                where="OAuth token endpoint",
                require_success=False,
            ),
            response_headers,
        )

    status, payload, response_headers = request_once("")
    if (
        dpop_key is not None
        and status == 400
        and payload.get("error") == "use_dpop_nonce"
    ):
        nonce = response_headers.get("dpop-nonce", "")
        _validate_dpop_nonce(nonce)
        status, payload, response_headers = request_once(nonce)
    if "error" in payload:
        error = payload.get("error")
        description = payload.get("error_description", "")
        if not isinstance(error, str):
            error = "unknown_error"
        if not isinstance(description, str):
            description = ""
        raise McpOAuthError(f"OAuth token endpoint returned {error}" + (f": {description}" if description else ""))
    if status != 200:
        raise McpOAuthError(f"OAuth token endpoint returned HTTP {status}")
    return payload


def exchange_authorization_code(
    *,
    token_endpoint: str,
    code: str,
    redirect_uri: str,
    client_id: str,
    code_verifier: str,
    resource: str,
    issuer: str,
    client_secret: str = "",
    dpop_key: DpopKey | None = None,
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
    allow_loopback_http: bool = True,
) -> OAuthToken:
    form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", code_verifier),
        ("resource", resource),
    ]
    payload = _post_token_request(
        token_endpoint,
        form,
        client_id=client_id,
        client_secret=client_secret,
        timeout_ms=timeout_ms,
        allow_loopback_http=allow_loopback_http,
        dpop_key=dpop_key,
    )
    return _token_payload(
        payload,
        issuer=issuer,
        client_id=client_id,
        resource=resource,
        token_endpoint=token_endpoint,
        redirect_uri=redirect_uri,
        expected_dpop=dpop_key is not None,
        dpop_jkt=dpop_key.thumbprint() if dpop_key is not None else "",
    )


def refresh_access_token(
    *,
    token: OAuthToken,
    client_secret: str = "",
    dpop_key: DpopKey | None = None,
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
    allow_loopback_http: bool = True,
) -> OAuthToken:
    if not token.refresh_token:
        raise OAuthAuthorizationRequired("OAuth token has no refresh_token; run `northstar mcp auth`")
    is_dpop = token.token_type.lower() == "dpop"
    if is_dpop and dpop_key is None:
        raise OAuthAuthorizationRequired(
            "stored OAuth token is DPoP-bound but no DPoP key was provided; "
            "run `northstar mcp auth --dpop`"
        )
    if not is_dpop and dpop_key is not None:
        raise McpOAuthError("refusing to attach a DPoP key to a Bearer token refresh")
    if is_dpop and not hmac.compare_digest(token.dpop_jkt, dpop_key.thumbprint()):
        raise McpOAuthError("stored DPoP token is bound to a different key")
    form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", token.refresh_token),
        ("client_id", token.client_id),
        ("resource", token.resource),
    ]
    payload = _post_token_request(
        token.token_endpoint,
        form,
        client_id=token.client_id,
        client_secret=client_secret,
        timeout_ms=timeout_ms,
        allow_loopback_http=allow_loopback_http,
        dpop_key=dpop_key,
    )
    refreshed = _token_payload(
        payload,
        issuer=token.issuer,
        client_id=token.client_id,
        resource=token.resource,
        token_endpoint=token.token_endpoint,
        redirect_uri=token.redirect_uri,
        expected_dpop=is_dpop,
        dpop_jkt=dpop_key.thumbprint() if dpop_key is not None else "",
    )
    if is_dpop and not hmac.compare_digest(refreshed.dpop_jkt, dpop_key.thumbprint()):
        raise McpOAuthError("refreshed DPoP token is bound to a different key")
    if not refreshed.refresh_token:
        # Some servers do not rotate on every refresh; retaining the old token
        # is safer than losing the only way to refresh.  If it was rotated and
        # omitted, the next refresh fails closed with invalid_grant.
        refreshed = OAuthToken(
            access_token=refreshed.access_token,
            token_type=refreshed.token_type,
            expires_at=refreshed.expires_at,
            refresh_token=token.refresh_token,
            scope=refreshed.scope,
            issuer=refreshed.issuer,
            resource=refreshed.resource,
            client_id=refreshed.client_id,
            token_endpoint=refreshed.token_endpoint,
            redirect_uri=refreshed.redirect_uri,
            dpop_jkt=refreshed.dpop_jkt,
        )
    return refreshed


class LoopbackCallbackServer:
    """One-shot loopback redirect receiver for the authorization code flow."""

    def __init__(
        self,
        redirect_uri: str,
        *,
        expected_state: str,
        expected_issuer: str,
        require_issuer: bool = False,
        timeout_seconds: float = DEFAULT_CALLBACK_TIMEOUT_SECONDS,
    ) -> None:
        self.redirect_uri = validate_redirect_uri(redirect_uri)
        parsed = urllib.parse.urlsplit(redirect_uri)
        if parsed.scheme != "http":
            raise McpOAuthError(
                "OAuth callback redirect_uri must use http on a loopback host"
            )
        normalized_host = (parsed.hostname or "").lower().rstrip(".")
        if not _is_loopback_host(normalized_host):
            raise McpOAuthError("OAuth callback redirect_uri must use a loopback host")
        host = "127.0.0.1" if normalized_host == "localhost" else normalized_host
        if not host:
            raise McpOAuthError("OAuth callback host is missing")
        if parsed.port is None:
            raise McpOAuthError("OAuth callback redirect_uri must include an explicit port")
        self._expected_state = expected_state
        self._expected_issuer = expected_issuer
        self._require_issuer = bool(require_issuer)
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._path = parsed.path or "/"
        self._query = parsed.query
        self._expected_query = tuple(
            urllib.parse.parse_qsl(self._query, keep_blank_values=True)
        )
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._done = threading.Event()
        self._code = ""
        self._error = ""
        self._lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "NorthstarOAuth/1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _respond(self, status: int, text: str) -> None:
                body = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != owner._path:
                    self._respond(404, "not the OAuth callback")
                    return
                actual_pairs = urllib.parse.parse_qsl(
                    parsed.query, keep_blank_values=True
                )
                if any(pair not in actual_pairs for pair in owner._expected_query):
                    self._respond(404, "not the OAuth callback")
                    return
                query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                state = (query.get("state") or [""])[0]
                if not _constant_time_equal(state, owner._expected_state):
                    with owner._lock:
                        owner._error = "OAuth state mismatch in authorization response"
                    self._respond(400, "OAuth state mismatch")
                    owner._done.set()
                    return
                issuer = (query.get("iss") or [""])[0]
                if not issuer and owner._require_issuer:
                    with owner._lock:
                        owner._error = "OAuth authorization response omitted the required iss parameter"
                    self._respond(400, "OAuth issuer is required")
                    owner._done.set()
                    return
                if issuer and not _constant_time_equal(issuer, owner._expected_issuer):
                    with owner._lock:
                        owner._error = "OAuth issuer mismatch in authorization response"
                    self._respond(400, "OAuth issuer mismatch")
                    owner._done.set()
                    return
                error = (query.get("error") or [""])[0]
                if error:
                    description = (query.get("error_description") or [""])[0]
                    with owner._lock:
                        owner._error = f"OAuth authorization failed: {error}" + (
                            f": {description}" if description else ""
                        )
                    self._respond(400, "OAuth authorization was not completed")
                    owner._done.set()
                    return
                code = (query.get("code") or [""])[0]
                if not code:
                    with owner._lock:
                        owner._error = "OAuth callback has no authorization code"
                    self._respond(400, "OAuth callback has no code")
                    owner._done.set()
                    return
                with owner._lock:
                    owner._code = code
                self._respond(200, "Authorization received. You can close this window.")
                owner._done.set()

        class _CallbackHTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

        self._server = _CallbackHTTPServer((host, parsed.port), Handler)
        self._server.daemon_threads = True

    def __repr__(self) -> str:
        return f"LoopbackCallbackServer(redirect_uri={self.redirect_uri!r})"

    def start(self) -> "LoopbackCallbackServer":
        if self._server is None:
            raise McpOAuthError("OAuth callback server is closed")
        if self._thread is not None:
            raise McpOAuthError("OAuth callback server is already running")
        self._thread = threading.Thread(
            target=self._serve,
            name="northstar-oauth-callback",
            daemon=True,
        )
        self._thread.start()
        return self

    def _serve(self) -> None:
        deadline = time.monotonic() + self._timeout_seconds
        server = self._server
        if server is None:
            return
        while not self._done.is_set() and time.monotonic() < deadline:
            server.timeout = min(1.0, max(0.05, deadline - time.monotonic()))
            try:
                server.handle_request()
            except OSError as error:
                with self._lock:
                    self._error = f"OAuth callback server failed: {error}"
                self._done.set()
                return

    def wait(self) -> str:
        if self._thread is None:
            raise McpOAuthError("OAuth callback server has not been started")
        if not self._done.wait(self._timeout_seconds + 1):
            raise OAuthCallbackError("OAuth callback timed out")
        with self._lock:
            if self._error:
                raise OAuthCallbackError(self._error)
            code = self._code
        if not code:
            raise OAuthCallbackError("OAuth callback produced no code")
        return code

    def close(self) -> None:
        self._done.set()
        server, self._server = self._server, None
        if server is not None:
            try:
                server.server_close()
            except Exception:
                pass
        thread, self._thread = self._thread, None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)


@dataclass(frozen=True)
class AuthorizationTransaction:
    authorization_url: str
    state: str = field(repr=False)
    code_verifier: str = field(repr=False)
    redirect_uri: str
    issuer: str
    token_endpoint: str
    client_id: str
    resource: str
    scopes: tuple[str, ...]
    callback: LoopbackCallbackServer = field(repr=False)
    client_secret: str = field(default="", repr=False)
    dpop_key: DpopKey | None = field(default=None, repr=False)
    timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS
    allow_loopback_http: bool = True


class OAuthClient:
    """Explicit authorization-code + PKCE client for one MCP resource."""

    def __init__(
        self,
        resource: str,
        client_id: str,
        redirect_uri: str,
        *,
        issuer: str = "",
        scope: str = "",
        client_secret: str = "",
        dpop: bool = False,
        token_store: OAuthTokenStore | None = None,
        timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
        callback_timeout_seconds: float = DEFAULT_CALLBACK_TIMEOUT_SECONDS,
        allow_loopback_http: bool = True,
    ) -> None:
        self.resource = validate_canonical_resource(
            resource, allow_loopback_http=allow_loopback_http
        )
        self.client_id = client_id
        self.redirect_uri = validate_redirect_uri(redirect_uri)
        self.issuer = issuer
        self.scope = scope
        self.client_secret = client_secret
        self.dpop = bool(dpop)
        self.token_store = token_store
        self.timeout_ms = timeout_ms
        self.callback_timeout_seconds = callback_timeout_seconds
        self.allow_loopback_http = allow_loopback_http
        if client_secret and is_cimd_client_id(client_id):
            raise McpOAuthError("CIMD clients must not use a client secret")
        if self.dpop and token_store is None:
            raise McpOAuthError("DPoP requires a token store for the persistent key pair")
        if not isinstance(client_id, str) or not client_id or len(client_id) > MAX_OAUTH_CLIENT_ID_CHARS:
            raise McpOAuthError("OAuth client_id is missing or too long")
        if any(ord(character) < 0x21 or ord(character) > 0x7E for character in client_id):
            raise McpOAuthError("OAuth client_id contains whitespace or a control character")
        if is_cimd_client_id(client_id):
            validate_cimd_client_id(client_id)

    def __repr__(self) -> str:
        return (
            f"OAuthClient(resource={self.resource!r}, "
            f"client_id={self.client_id!r}, issuer={self.issuer!r})"
        )

    def _scopes(self, discovery: OAuthDiscovery) -> tuple[str, ...]:
        raw = self.scope.strip()
        if raw:
            values = tuple(part for part in raw.split() if part)
        elif discovery.challenge.scope.strip():
            values = tuple(discovery.challenge.scope.split())
        else:
            values = discovery.protected_resource.scopes_supported
        if any(len(value) > MAX_OAUTH_SCOPE_CHARS for value in values):
            raise McpOAuthError("OAuth scope value is too long")
        if any(
            not value
            or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
            for value in values
        ):
            raise McpOAuthError("OAuth scope contains whitespace or a control character")
        if len(" ".join(values)) > MAX_OAUTH_SCOPE_CHARS:
            raise McpOAuthError("OAuth scope list is too long")
        return values

    def begin_authorization(self) -> AuthorizationTransaction:
        challenge = probe_oauth_challenge(
            self.resource,
            timeout_ms=self.timeout_ms,
            allow_loopback_http=self.allow_loopback_http,
        )
        if challenge is None:
            raise McpOAuthError(
                "MCP endpoint did not require authorization; do not configure OAuth for an open endpoint"
            )
        discovery = discover_oauth(
            self.resource,
            challenge=challenge,
            issuer=self.issuer,
            timeout_ms=self.timeout_ms,
            allow_loopback_http=self.allow_loopback_http,
        )
        if is_cimd_client_id(self.client_id):
            if not discovery.authorization_server.client_id_metadata_document_supported:
                raise McpOAuthError(
                    "authorization server does not advertise CIMD support; use a pre-registered client_id"
                )
            fetch_cimd_document(
                self.client_id,
                redirect_uri=self.redirect_uri,
                timeout_ms=self.timeout_ms,
            )
        elif self.client_secret:
            if "client_secret_basic" not in discovery.authorization_server.token_endpoint_auth_methods_supported:
                raise McpOAuthError(
                    "authorization server does not advertise client_secret_basic for this client"
                )
        elif "none" not in discovery.authorization_server.token_endpoint_auth_methods_supported:
            raise McpOAuthError(
                "authorization server does not advertise public-client token_endpoint_auth_method=none"
            )
        scopes = self._scopes(discovery)
        dpop_key: DpopKey | None = None
        if self.dpop:
            advertised = discovery.authorization_server.dpop_signing_alg_values_supported
            if DPOP_ALG not in advertised:
                raise McpOAuthError(
                    "authorization server does not advertise DPoP "
                    f"{DPOP_ALG}; refusing to downgrade to Bearer"
                )
            assert self.token_store is not None
            dpop_key = self.token_store.load_or_create_dpop_key(
                issuer=discovery.authorization_server.issuer,
                client_id=self.client_id,
            )
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        if not _UNRESERVED_RE.fullmatch(verifier):
            raise McpOAuthError("internal PKCE verifier contains an invalid character")
        code_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        callback = LoopbackCallbackServer(
            self.redirect_uri,
            expected_state=state,
            expected_issuer=discovery.authorization_server.issuer,
            require_issuer=discovery.authorization_server.authorization_response_iss_parameter_supported,
            timeout_seconds=self.callback_timeout_seconds,
        ).start()
        try:
            authorization_url = build_authorization_url(
                discovery.authorization_server.authorization_endpoint,
                client_id=self.client_id,
                redirect_uri=self.redirect_uri,
                scopes=scopes,
                state=state,
                code_challenge=code_challenge,
                resource=self.resource,
                dpop_jkt=dpop_key.thumbprint() if dpop_key is not None else "",
            )
        except Exception:
            callback.close()
            raise
        return AuthorizationTransaction(
            authorization_url=authorization_url,
            state=state,
            code_verifier=verifier,
            redirect_uri=self.redirect_uri,
            issuer=discovery.authorization_server.issuer,
            token_endpoint=discovery.authorization_server.token_endpoint,
            client_id=self.client_id,
            resource=self.resource,
            scopes=scopes,
            callback=callback,
            client_secret=self.client_secret,
            dpop_key=dpop_key,
            timeout_ms=self.timeout_ms,
            allow_loopback_http=self.allow_loopback_http,
        )

    def complete_authorization(self, transaction: AuthorizationTransaction) -> OAuthToken:
        try:
            code = transaction.callback.wait()
            token = exchange_authorization_code(
                token_endpoint=transaction.token_endpoint,
                code=code,
                redirect_uri=transaction.redirect_uri,
                client_id=transaction.client_id,
                code_verifier=transaction.code_verifier,
                resource=transaction.resource,
                issuer=transaction.issuer,
                client_secret=transaction.client_secret,
                dpop_key=transaction.dpop_key,
                timeout_ms=transaction.timeout_ms,
                allow_loopback_http=transaction.allow_loopback_http,
            )
            if self.token_store is not None:
                self.token_store.save(token)
            return token
        finally:
            transaction.callback.close()

    def authorize(
        self,
        *,
        opener: Callable[[str], Any] | None = None,
        announce: Callable[[str], None] | None = None,
        open_browser: bool = True,
    ) -> OAuthToken:
        transaction = self.begin_authorization()
        try:
            message = (
                "Open this URL to authorize Northstar (the code is bound to this "
                "PKCE verifier and loopback callback):\n" + transaction.authorization_url
            )
            if announce is not None:
                announce(message)
            else:
                print(message, file=sys.stderr)
            if not open_browser:
                pass
            elif opener is not None:
                opener(transaction.authorization_url)
            else:
                try:
                    webbrowser.open(transaction.authorization_url, new=2)
                except Exception:
                    pass
            return self.complete_authorization(transaction)
        except Exception:
            transaction.callback.close()
            raise


def build_authorization_url(
    authorization_endpoint: str,
    *,
    client_id: str,
    redirect_uri: str,
    scopes: Sequence[str],
    state: str,
    code_challenge: str,
    resource: str,
    dpop_jkt: str = "",
) -> str:
    parsed = urllib.parse.urlsplit(authorization_endpoint)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query.extend(
        [
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("state", state),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
            ("resource", resource),
        ]
    )
    if scopes:
        query.append(("scope", " ".join(scopes)))
    if dpop_jkt:
        if not _DPOP_JKT_RE.fullmatch(dpop_jkt):
            raise McpOAuthError("authorization dpop_jkt is invalid")
        query.append(("dpop_jkt", dpop_jkt))
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query), "")
    )


class McpOAuthSession:
    """Non-interactive token access for one MCP HTTP server.

    The session never starts a browser.  If no token exists, or a token expires
    without a refresh token, it raises :class:`OAuthAuthorizationRequired` so
    the CLI can tell the operator to run ``northstar mcp auth`` explicitly.
    """

    def __init__(
        self,
        store: OAuthTokenStore,
        *,
        client_id: str,
        resource: str,
        issuer: str = "",
        client_secret: str = "",
        dpop: bool = False,
        timeout_ms: int = DEFAULT_OAUTH_TIMEOUT_MS,
        allow_loopback_http: bool = True,
    ) -> None:
        if not isinstance(client_id, str) or not client_id or len(client_id) > MAX_OAUTH_CLIENT_ID_CHARS:
            raise McpOAuthError("OAuth client_id is missing or too long")
        if any(ord(character) < 0x21 or ord(character) > 0x7E for character in client_id):
            raise McpOAuthError("OAuth client_id contains whitespace or a control character")
        if is_cimd_client_id(client_id):
            validate_cimd_client_id(client_id)
            if client_secret:
                raise McpOAuthError("CIMD clients must not use a client secret")
        if timeout_ms <= 0:
            raise McpOAuthError("OAuth timeout_ms must be positive")
        self.store = store
        self.client_id = client_id
        self.resource = validate_canonical_resource(
            resource, allow_loopback_http=allow_loopback_http
        )
        self.issuer = (
            validate_issuer(issuer, allow_loopback_http=allow_loopback_http)
            if issuer
            else ""
        )
        self.client_secret = client_secret
        self.dpop = bool(dpop)
        self.timeout_ms = timeout_ms
        self.allow_loopback_http = allow_loopback_http
        self._dpop_nonce = ""

    def __repr__(self) -> str:
        return (
            f"McpOAuthSession(resource={self.resource!r}, "
            f"client_id={self.client_id!r}, issuer={self.issuer!r})"
        )

    def _load(self) -> OAuthToken:
        token = self.store.load(
            client_id=self.client_id,
            resource=self.resource,
            issuer=self.issuer,
        )
        if token is None:
            raise OAuthAuthorizationRequired(
                "no OAuth token is stored for this MCP server; run `northstar mcp auth` first"
            )
        if self.issuer and token.issuer != self.issuer:
            raise OAuthAuthorizationRequired(
                "stored OAuth token belongs to a different issuer; re-run `northstar mcp auth`"
            )
        token_type = token.token_type.lower()
        if self.dpop and token_type != "dpop":
            raise OAuthAuthorizationRequired(
                "stored OAuth token is Bearer but DPoP was requested; "
                "run `northstar mcp auth --dpop`"
            )
        if not self.dpop and token_type == "dpop":
            raise OAuthAuthorizationRequired(
                "stored OAuth token is DPoP-bound; pass --mcp-oauth-dpop for this server "
                "or re-run `northstar mcp auth` without --dpop"
            )
        if self.dpop:
            self._dpop_key_for(token)
        return token

    def _dpop_key_for(self, token: OAuthToken) -> DpopKey:
        if token.token_type.lower() != "dpop":
            raise OAuthAuthorizationRequired("stored OAuth token is not DPoP-bound")
        key = self.store.load_dpop_key(
            issuer=token.issuer,
            client_id=token.client_id,
        )
        if key is None:
            raise OAuthAuthorizationRequired(
                "DPoP token has no matching key record; run `northstar mcp auth --dpop`"
            )
        if not hmac.compare_digest(token.dpop_jkt, key.thumbprint()):
            raise OAuthAuthorizationRequired(
                "DPoP token is bound to a different key; run `northstar mcp auth --dpop`"
            )
        return key

    def _current_token(self) -> OAuthToken:
        token = self._load()
        if not token.is_expired():
            return token
        if not token.refresh_token:
            raise OAuthAuthorizationRequired(
                "stored OAuth token has expired and has no refresh_token; run `northstar mcp auth`"
            )
        with self.store.lock():
            current = self._load()
            if not current.is_expired():
                return current
            key = self._dpop_key_for(current) if self.dpop else None
            refreshed = refresh_access_token(
                token=current,
                client_secret=self.client_secret,
                dpop_key=key,
                timeout_ms=self.timeout_ms,
                allow_loopback_http=self.allow_loopback_http,
            )
            self.store._save_locked(refreshed)
            return refreshed

    def access_token(self) -> str:
        return self._current_token().access_token

    def set_dpop_nonce(self, nonce: str) -> None:
        """Remember a resource-server nonce for the next DPoP proof."""
        if not self.dpop:
            raise McpOAuthError("cannot set a DPoP nonce on a Bearer OAuth session")
        self._dpop_nonce = _validate_dpop_nonce(nonce)

    def authorization_headers(self, method: str, url: str) -> dict[str, str]:
        """Return the credential headers for one HTTP request.

        DPoP proofs are request-specific: callers must not cache or reuse the
        returned ``DPoP`` header for a different method or URL.
        """
        token = self._current_token()
        if self.dpop:
            key = self._dpop_key_for(token)
            proof = dpop_proof(
                key,
                htm=method,
                htu=url,
                access_token=token.access_token,
                nonce=self._dpop_nonce,
            )
            return {
                "Authorization": f"DPoP {token.access_token}",
                "DPoP": proof,
            }
        return {"Authorization": f"Bearer {token.access_token}"}


def add_mcp_auth_arguments(actions: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Add the explicit ``northstar mcp auth`` action to the mcp verb."""
    parser = actions.add_parser(
        "auth",
        help="run OAuth 2.1 + PKCE for one HTTP MCP server and store the token (0600)",
        description=(
            "Discover RFC 9728 protected-resource metadata and RFC 8414/OIDC "
            "authorization-server metadata, then run an explicit authorization-code "
            "flow with PKCE S256 on a loopback callback. CIMD client IDs are "
            "HTTPS URLs; a pre-registered public client ID is also accepted. "
            "The token store is 0600 and never printed. --dpop requests an "
            "EdDSA sender-constrained token when the authorization server "
            "advertises it."
        ),
    )
    parser.add_argument("--server", required=True, metavar="NAME=URL", help="HTTP MCP server to authorize, in the same NAME=URL form as --mcp-http")
    parser.add_argument("--client-id", required=True, metavar="ID", help="CIMD HTTPS client_id URL or a pre-registered public client ID")
    parser.add_argument("--redirect-uri", required=True, metavar="URI", help="registered loopback redirect URI, for example http://127.0.0.1:8765/callback")
    parser.add_argument("--issuer", default="", metavar="URL", help="select one authorization server from the protected resource metadata (default: first)")
    parser.add_argument("--scope", default="", metavar="SCOPES", help="space-delimited scopes; default: challenge scope, then protected resource scopes_supported")
    parser.add_argument("--client-secret-env", default="", metavar="ENV", help="read a pre-registered confidential client secret from ENV; never put it in argv")
    parser.add_argument("--dpop", action="store_true", help="request a DPoP-bound token using a persistent Ed25519 key (requires authorization-server EdDSA support)")
    parser.add_argument("--token-store", default="", metavar="DIR", help="0600 token directory (default: $XDG_STATE_HOME/northstar/mcp-oauth)")
    parser.add_argument("--no-browser", action="store_true", help="print the authorization URL instead of opening a browser")
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_CALLBACK_TIMEOUT_SECONDS, help="how long to wait for the loopback callback")
    parser.add_argument("--json", action="store_true", help="emit a safe JSON summary without token values")
    parser.set_defaults(handler=run_auth)
    return parser


def run_auth(args: argparse.Namespace) -> int:
    """CLI handler for ``northstar mcp auth``."""
    try:
        from mcp_client import parse_mcp_http_flag

        name, endpoint = parse_mcp_http_flag(str(args.server))
        if args.timeout_seconds <= 0 or args.timeout_seconds > 86_400:
            raise McpOAuthError("--timeout-seconds must be between 1 and 86400")
        secret = ""
        if args.client_secret_env:
            variable = str(args.client_secret_env)
            if not variable.replace("_", "a").isalnum() or variable[0].isdigit():
                raise McpOAuthError("--client-secret-env must name a valid environment variable")
            secret = os.environ.get(variable, "")
            if not secret:
                raise McpOAuthError(f"environment variable {variable!r} is empty or unset")
        store_root = Path(str(args.token_store or default_token_store_path())).expanduser()
        if not store_root.is_absolute():
            raise McpOAuthError("--token-store must be an absolute path")
        store = OAuthTokenStore(store_root)
        client = OAuthClient(
            endpoint,
            str(args.client_id),
            str(args.redirect_uri),
            issuer=str(args.issuer or ""),
            scope=str(args.scope or ""),
            client_secret=secret,
            dpop=bool(getattr(args, "dpop", False)),
            token_store=store,
            callback_timeout_seconds=float(args.timeout_seconds),
        )
        token = client.authorize(
            opener=None if args.no_browser else webbrowser.open,
            open_browser=not bool(args.no_browser),
        )
        summary = {
            "server": name,
            "resource": token.resource,
            "issuer": token.issuer,
            "client_id": token.client_id,
            "scope": token.scope,
            "expires_at": token.expires_at,
            "refresh_token": bool(token.refresh_token),
            "dpop": token.token_type.lower() == "dpop",
            "token_store": str(store.root),
            "status": "authorized",
        }
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        else:
            print(
                f"authorized {name}: issuer={token.issuer} "
                f"scope={token.scope or 'none'} expires_at={token.expires_at or 'unknown'} "
                f"refresh={'yes' if token.refresh_token else 'no'} "
                f"dpop={'yes' if token.token_type.lower() == 'dpop' else 'no'} "
                f"store={store.root}"
            )
        return 0
    except (McpOAuthError, ValueError, OSError) as error:
        print(f"! mcp auth: {error}", file=sys.stderr)
        return 1


__all__ = [
    "AuthorizationServerMetadata",
    "AuthorizationTransaction",
    "DEFAULT_CALLBACK_TIMEOUT_SECONDS",
    "DEFAULT_OAUTH_TIMEOUT_MS",
    "DPOP_ALG",
    "DPOP_KEY_SCHEMA",
    "DpopKey",
    "LoopbackCallbackServer",
    "McpOAuthError",
    "McpOAuthSession",
    "OAuthAuthorizationRequired",
    "OAuthCallbackError",
    "OAuthChallenge",
    "OAuthClient",
    "OAuthDiscovery",
    "OAuthToken",
    "OAuthTokenStore",
    "ProtectedResourceMetadata",
    "add_mcp_auth_arguments",
    "authorization_server_metadata_urls",
    "build_authorization_url",
    "default_token_store_path",
    "discover_oauth",
    "dpop_proof",
    "exchange_authorization_code",
    "fetch_cimd_document",
    "is_cimd_client_id",
    "is_dpop_nonce_challenge",
    "parse_www_authenticate",
    "probe_oauth_challenge",
    "protected_resource_metadata_urls",
    "refresh_access_token",
    "run_auth",
    "validate_canonical_resource",
    "validate_cimd_client_id",
    "validate_issuer",
    "validate_redirect_uri",
]
