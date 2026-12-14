"""Modern MCP Streamable HTTP transport primitives.

The 2026-07-28 revision is deliberately *not* the 2025 session transport:

* one JSON-RPC message per HTTP POST; no ``initialize`` and no
  ``Mcp-Session-Id``;
* ``Accept: application/json, text/event-stream`` on every POST;
* ``MCP-Protocol-Version``, ``Mcp-Method`` and (for named calls) ``Mcp-Name``
  mirror the body for intermediaries;
* a response is either one JSON object or a request-scoped SSE stream ending
  in the JSON-RPC response;
* tool parameters annotated with ``x-mcp-header`` are mirrored into
  ``Mcp-Param-*`` headers, with the sentinel/base64 encoding from the spec.

This module is the network and header layer, not the governed MCP client.  It
is fail-closed by construction:

* HTTPS is required for non-loopback endpoints; plain HTTP is accepted only
  for explicit loopback development endpoints;
* the URL is resolved once and the socket is pinned to the checked address, so
  a DNS rebinding answer cannot swap in a private address between validation
  and connect (TLS still verifies the original hostname);
* redirects are never followed;
* private, loopback, link-local and reserved addresses are rejected unless
  the endpoint itself is explicitly loopback;
* bodies, SSE events and headers are bounded.

The remaining limits are documented rather than hidden: this is not an OAuth
client and it does not implement the deprecated 2024-11-05 HTTP+SSE transport.
Request-scoped SSE responses and the long-lived ``subscriptions/listen``
response stream are both supported; the latter has no resumability because the
2026-07-28 revision removed ``Last-Event-ID``.
"""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

#: One JSON-RPC response or one SSE stream.  The MCP client has its own
#: per-message cap; this one bounds what the socket can make us buffer first.
MAX_HTTP_BODY_BYTES = 1_000_000
MAX_SSE_EVENTS = 256
MAX_SSE_LINE_BYTES = 1_000_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_HTTP_HEADERS = 64
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEADER_VALUE_RE = re.compile(r"^[\x20-\x7e\t]*$")
_SAFE_HEADER_VALUE_RE = re.compile(r"^[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?$")
_BASE64_SENTINEL = "=?base64?"
_BASE64_SUFFIX = "?="
_MAX_JS_SAFE_INTEGER = 2**53 - 1

#: Methods whose body name/URI must be mirrored in ``Mcp-Name``.
_NAME_HEADER_SOURCES: dict[str, str] = {
    "tools/call": "name",
    "resources/read": "uri",
    "prompts/get": "name",
    # Tasks requests are routed by task id, not by the tool that created the
    # task.  The 2026-07-28 extension makes this a MUST for Streamable HTTP:
    # a load balancer must be able to send every poll/update/cancel for one
    # task to the instance that holds its state.
    "tasks/get": "taskId",
    "tasks/update": "taskId",
    "tasks/cancel": "taskId",
}

#: A caller may supply auth and routing headers, but never these.
_RESERVED_HEADERS = frozenset(
    {
        "accept",
        "connection",
        "content-length",
        "content-type",
        "host",
        "mcp-method",
        "mcp-name",
        "mcp-protocol-version",
        "mcp-session-id",
        "idempotency-key",
        "transfer-encoding",
    }
)


class HttpTransportError(ValueError):
    """The HTTP transport failed before or after dispatch.

    ``dispatched`` is true once the request body has been written to a socket.
    The MCP client uses it to distinguish a configuration failure from an
    unknown external outcome; a transport never retries by itself.
    """

    def __init__(self, message: str, *, dispatched: bool = False) -> None:
        super().__init__(message)
        self.dispatched = dispatched


class XMcpHeaderError(ValueError):
    """A tool's ``x-mcp-header`` annotations are invalid."""


@dataclass(frozen=True)
class HttpEndpoint:
    """A validated, DNS-pinned MCP endpoint."""

    url: str
    scheme: str
    host: str
    port: int
    request_target: str
    pinned_ip: str
    server_hostname: str

    @classmethod
    def parse(
        cls,
        url: str,
        *,
        allow_loopback_http: bool = True,
        resolver: Any = socket.getaddrinfo,
    ) -> "HttpEndpoint":
        if not isinstance(url, str) or not url:
            raise HttpTransportError("MCP HTTP endpoint must be a non-empty URL")
        if any(character in url for character in ("\r", "\n", "\x00")):
            raise HttpTransportError("MCP HTTP endpoint contains a control character")
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError as error:
            raise HttpTransportError(f"invalid MCP HTTP endpoint: {error}") from error
        if parsed.scheme not in ("http", "https"):
            raise HttpTransportError("MCP HTTP endpoint must use http or https")
        if parsed.username is not None or parsed.password is not None:
            raise HttpTransportError("MCP HTTP endpoint must not contain userinfo")
        if parsed.fragment:
            raise HttpTransportError("MCP HTTP endpoint must not contain a fragment")
        if not parsed.hostname:
            raise HttpTransportError("MCP HTTP endpoint has no host")
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as error:
            raise HttpTransportError(f"invalid MCP HTTP endpoint port: {error}") from error
        if not 1 <= port <= 65535:
            raise HttpTransportError("MCP HTTP endpoint port is out of range")
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as error:
            raise HttpTransportError(f"invalid MCP HTTP endpoint hostname: {error}") from error
        if not host:
            raise HttpTransportError("MCP HTTP endpoint has no host")
        path = parsed.path or "/"
        if not path.startswith("/"):
            raise HttpTransportError("MCP HTTP endpoint path must be absolute")
        request_target = path
        if parsed.query:
            request_target += "?" + parsed.query
        if any(ord(character) < 0x21 or ord(character) > 0x7E for character in request_target):
            raise HttpTransportError(
                "MCP HTTP endpoint path/query must be ASCII without spaces or control characters"
            )
        try:
            addresses = resolver(host, port, type=socket.SOCK_STREAM)
        except OSError as error:
            raise HttpTransportError(f"cannot resolve MCP HTTP endpoint host {host!r}: {error}") from error
        pinned = _select_pinned_address(
            addresses,
            host=host,
            scheme=parsed.scheme,
            allow_loopback_http=allow_loopback_http,
        )
        return cls(
            url=url,
            scheme=parsed.scheme,
            host=host,
            port=port,
            request_target=request_target,
            pinned_ip=pinned,
            server_hostname=host,
        )


def _select_pinned_address(
    addresses: Sequence[Any],
    *,
    host: str,
    scheme: str,
    allow_loopback_http: bool,
) -> str:
    """Pick one checked address, or refuse the whole host.

    Refusing every answer when *any* answer is private is deliberate: a split
    DNS answer with one public and one private address must not let the caller
    choose the public one and then race the resolver.
    """
    candidates: list[str] = []
    for item in addresses or ():
        try:
            sockaddr = item[4]
            address = str(sockaddr[0]).split("%", 1)[0]
            ip = ipaddress.ip_address(address)
        except (IndexError, TypeError, ValueError):
            continue
        candidates.append(str(ip))
    if not candidates:
        raise HttpTransportError(f"MCP HTTP endpoint host {host!r} has no usable address")

    try:
        loopback_host = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback_host = host in {"localhost", "localhost."}
    loopback_candidates = [address for address in candidates if ipaddress.ip_address(address).is_loopback]
    if loopback_host or loopback_candidates:
        if not allow_loopback_http:
            raise HttpTransportError("loopback MCP HTTP endpoints are disabled")
        if loopback_candidates and not loopback_host:
            # A public-looking hostname that resolves to loopback is a DNS
            # rebinding / local-service probe, not a development endpoint.
            raise HttpTransportError(
                f"MCP HTTP endpoint host {host!r} resolves to loopback but is not a loopback address"
            )
        if len(loopback_candidates) != len(candidates):
            raise HttpTransportError(
                f"MCP HTTP endpoint host {host!r} mixes loopback and non-loopback addresses"
            )
        return loopback_candidates[0]

    if scheme != "https":
        raise HttpTransportError("remote MCP HTTP endpoints must use HTTPS")
    for address in candidates:
        if not ipaddress.ip_address(address).is_global:
            raise HttpTransportError(
                f"MCP HTTP endpoint host {host!r} resolves to a non-public address ({address})"
            )
    return candidates[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _clean_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {}
    if headers is None:
        return clean
    if len(headers) > MAX_HTTP_HEADERS:
        raise HttpTransportError(f"too many MCP HTTP headers (cap {MAX_HTTP_HEADERS})")
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not _HEADER_NAME_RE.fullmatch(raw_name):
            raise HttpTransportError(f"invalid MCP HTTP header name {raw_name!r}")
        lowered_name = raw_name.lower()
        if lowered_name in _RESERVED_HEADERS or lowered_name.startswith("mcp-param-"):
            raise HttpTransportError(f"MCP HTTP header {raw_name!r} is managed by the transport")
        if not isinstance(raw_value, str):
            raise HttpTransportError(f"MCP HTTP header {raw_name!r} must be a string")
        if len(raw_value) > MAX_HEADER_VALUE_CHARS:
            raise HttpTransportError(f"MCP HTTP header {raw_name!r} is too long")
        if not _HEADER_VALUE_RE.fullmatch(raw_value):
            raise HttpTransportError(f"MCP HTTP header {raw_name!r} contains a control character")
        if raw_name.lower() in {name.lower() for name in clean}:
            raise HttpTransportError(f"duplicate MCP HTTP header {raw_name!r}")
        clean[raw_name] = raw_value
    return clean


def clean_http_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Admit caller-supplied headers under the transport's caps.

    Config importers use this before a server is started so a bad header is a
    configuration error at launch, not a surprise after the first POST.  The
    same function remains the single gate for programmatic clients.
    """
    return _clean_headers(headers)


def http_post(
    endpoint: HttpEndpoint,
    payload: Mapping[str, Any],
    headers: Mapping[str, str],
    *,
    timeout_ms: int,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, str, bytes]:
    """POST one JSON-RPC message and return ``(status, content_type, body)``.

    Redirects are not followed: a 3xx is returned to the caller, which rejects
    it.  A body larger than :data:`MAX_HTTP_BODY_BYTES` is refused before it is
    parsed.
    """
    try:
        body = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise HttpTransportError(f"MCP HTTP request is not valid JSON: {error}") from error
    if len(body) > MAX_HTTP_BODY_BYTES:
        raise HttpTransportError("MCP HTTP request body exceeds the 1 MiB cap")
    merged = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Connection": "close",
        **headers,
    }
    if len(merged) > MAX_HTTP_HEADERS:
        raise HttpTransportError(f"too many MCP HTTP headers (cap {MAX_HTTP_HEADERS})")
    timeout = max(0.1, timeout_ms / 1000)
    connection: http.client.HTTPConnection
    if endpoint.scheme == "https":
        context = ssl_context or ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = _PinnedHTTPSConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
            context=context,
        )
    else:
        connection = _PinnedHTTPConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
        )
    try:
        try:
            # Connect explicitly so a refused DNS/TCP/TLS handshake is known
            # to have produced no request bytes.  Once the socket exists, any
            # later send failure is ambiguous for a mutating tools/call.
            connection.connect()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(f"MCP HTTP connection failed: {error}") from error
        try:
            connection.request("POST", endpoint.request_target, body=body, headers=merged)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP request failed: {error}", dispatched=True
            ) from error
        try:
            response = connection.getresponse()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(f"MCP HTTP response failed: {error}", dispatched=True) from error
        response_headers = response.getheaders()
        if len(response_headers) > MAX_HTTP_HEADERS:
            raise HttpTransportError(
                f"MCP HTTP response has too many headers (cap {MAX_HTTP_HEADERS})",
                dispatched=True,
            )
        for header_name, header_value in response_headers:
            if len(header_value) > MAX_HEADER_VALUE_CHARS:
                raise HttpTransportError(
                    f"MCP HTTP response header {header_name!r} is too long",
                    dispatched=True,
                )
        content_type = str(response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        length_header = response.getheader("Content-Length")
        if length_header:
            try:
                length = int(length_header)
            except ValueError as error:
                raise HttpTransportError(
                    "MCP HTTP response has an invalid Content-Length",
                    dispatched=True,
                ) from error
            if length > MAX_HTTP_BODY_BYTES:
                raise HttpTransportError(
                    "MCP HTTP response exceeds the 1 MiB cap",
                    dispatched=True,
                )
        try:
            response_body = response.read(MAX_HTTP_BODY_BYTES + 1)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(f"MCP HTTP response body failed: {error}", dispatched=True) from error
        if len(response_body) > MAX_HTTP_BODY_BYTES:
            raise HttpTransportError("MCP HTTP response exceeds the 1 MiB cap", dispatched=True)
        return response.status, content_type, response_body
    finally:
        connection.close()


def _response_header_map(
    response_headers: Sequence[tuple[str, str]],
) -> dict[str, str]:
    """Lower-case response headers, joining repeats for challenge parsing."""
    result: dict[str, str] = {}
    for raw_name, raw_value in response_headers:
        name = str(raw_name).lower()
        value = str(raw_value)
        if len(value) > MAX_HEADER_VALUE_CHARS:
            raise HttpTransportError(
                f"MCP HTTP response header {raw_name!r} is too long",
                dispatched=True,
            )
        if name in result:
            result[name] = f"{result[name]}, {value}"
            if len(result[name]) > MAX_HEADER_VALUE_CHARS:
                raise HttpTransportError(
                    f"MCP HTTP response header {raw_name!r} is too long",
                    dispatched=True,
                )
        else:
            result[name] = value
    return result


def http_request(
    endpoint: HttpEndpoint,
    *,
    method: str,
    body: bytes = b"",
    content_type: str = "",
    accept: str = "application/json",
    headers: Mapping[str, str] | None = None,
    mcp_headers: Mapping[str, str] | None = None,
    timeout_ms: int = 15_000,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, str, bytes, dict[str, str]]:
    """One bounded HTTP request with pinned DNS and no redirect following.

    This is the OAuth/discovery sibling of :func:`http_post`. It deliberately
    returns response headers because RFC 9728 puts the protected-resource
    metadata URL in ``WWW-Authenticate``. It is not a general-purpose HTTP
    client: methods are limited to GET/POST, bodies and headers are bounded,
    and a 3xx response is returned to the caller instead of being followed.
    """
    normalized_method = method.upper()
    if normalized_method not in {"GET", "POST"}:
        raise HttpTransportError("MCP HTTP request method must be GET or POST")
    if not isinstance(body, bytes):
        raise HttpTransportError("MCP HTTP request body must be bytes")
    if len(body) > MAX_HTTP_BODY_BYTES:
        raise HttpTransportError("MCP HTTP request body exceeds the 1 MiB cap")
    merged: dict[str, str] = {
        "Accept": accept,
        "Connection": "close",
    }
    if content_type:
        merged["Content-Type"] = content_type
    merged.update(_clean_headers(headers))
    if mcp_headers:
        managed = {"mcp-method", "mcp-name", "mcp-protocol-version"}
        for raw_name, raw_value in mcp_headers.items():
            if (
                not isinstance(raw_name, str)
                or raw_name.lower() not in managed
            ):
                raise HttpTransportError(
                    f"MCP HTTP probe header {raw_name!r} is not a managed MCP header"
                )
            if not isinstance(raw_value, str) or not _HEADER_VALUE_RE.fullmatch(raw_value):
                raise HttpTransportError(
                    f"MCP HTTP probe header {raw_name!r} contains a control character"
                )
            if raw_name.lower() in {name.lower() for name in merged}:
                raise HttpTransportError(f"duplicate MCP HTTP probe header {raw_name!r}")
            merged[raw_name] = raw_value
    if len(merged) > MAX_HTTP_HEADERS:
        raise HttpTransportError(f"too many MCP HTTP headers (cap {MAX_HTTP_HEADERS})")
    timeout = max(0.1, timeout_ms / 1000)
    connection: http.client.HTTPConnection
    if endpoint.scheme == "https":
        context = ssl_context or ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = _PinnedHTTPSConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
            context=context,
        )
    else:
        connection = _PinnedHTTPConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
        )
    try:
        try:
            connection.connect()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(f"MCP HTTP connection failed: {error}") from error
        try:
            connection.request(
                normalized_method,
                endpoint.request_target,
                body=body if normalized_method == "POST" else None,
                headers=merged,
            )
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP request failed: {error}", dispatched=True
            ) from error
        try:
            response = connection.getresponse()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP response failed: {error}", dispatched=True
            ) from error
        response_headers = response.getheaders()
        if len(response_headers) > MAX_HTTP_HEADERS:
            raise HttpTransportError(
                f"MCP HTTP response has too many headers (cap {MAX_HTTP_HEADERS})",
                dispatched=True,
            )
        header_map = _response_header_map(response_headers)
        content_type_value = str(
            response.getheader("Content-Type") or ""
        ).split(";", 1)[0].strip().lower()
        length_header = response.getheader("Content-Length")
        if length_header:
            try:
                length = int(length_header)
            except ValueError as error:
                raise HttpTransportError(
                    "MCP HTTP response has an invalid Content-Length",
                    dispatched=True,
                ) from error
            if length > MAX_HTTP_BODY_BYTES:
                raise HttpTransportError(
                    "MCP HTTP response exceeds the 1 MiB cap",
                    dispatched=True,
                )
        try:
            response_body = response.read(MAX_HTTP_BODY_BYTES + 1)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP response body failed: {error}", dispatched=True
            ) from error
        if len(response_body) > MAX_HTTP_BODY_BYTES:
            raise HttpTransportError(
                "MCP HTTP response exceeds the 1 MiB cap", dispatched=True
            )
        return response.status, content_type_value, response_body, header_map
    finally:
        connection.close()


def http_get(
    endpoint: HttpEndpoint,
    *,
    headers: Mapping[str, str] | None = None,
    timeout_ms: int = 15_000,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, str, bytes, dict[str, str]]:
    """GET a discovery document with the transport's SSRF and size bounds."""
    return http_request(
        endpoint,
        method="GET",
        headers=headers,
        timeout_ms=timeout_ms,
        ssl_context=ssl_context,
    )


def http_post_form(
    endpoint: HttpEndpoint,
    form: Sequence[tuple[str, str]],
    *,
    headers: Mapping[str, str] | None = None,
    timeout_ms: int = 15_000,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, str, bytes, dict[str, str]]:
    """POST an application/x-www-form-urlencoded OAuth request."""
    pairs: list[tuple[str, str]] = []
    for name, value in form:
        if not isinstance(name, str) or not name:
            raise HttpTransportError("OAuth form parameter name must be a non-empty string")
        if not isinstance(value, str):
            raise HttpTransportError(f"OAuth form parameter {name!r} must be a string")
        pairs.append((name, value))
    body = urllib.parse.urlencode(pairs).encode("ascii")
    return http_request(
        endpoint,
        method="POST",
        body=body,
        content_type="application/x-www-form-urlencoded",
        accept="application/json",
        headers=headers,
        timeout_ms=timeout_ms,
        ssl_context=ssl_context,
    )


class HttpPostStream:
    """A bounded reader for one HTTP response, including a long-lived SSE body.

    ``http.client`` buffers the response headers but leaves the body on the
    socket.  For ``subscriptions/listen`` that body is intentionally unbounded:
    the caller reads one event at a time and closes the stream to cancel the
    subscription.  A non-SSE response is read to ``body`` and the connection is
    closed immediately, so error responses cannot leak a socket.
    """

    def __init__(
        self,
        connection: http.client.HTTPConnection,
        response: http.client.HTTPResponse,
        *,
        status: int,
        content_type: str,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self._connection = connection
        self._response = response
        self.status = status
        self.content_type = content_type
        self.body = body
        self.headers = dict(headers or {})
        self._closed = False

    @property
    def is_stream(self) -> bool:
        return self.status == 200 and self.content_type == "text/event-stream"

    def read_event(self, timeout: float | None = None) -> str | None:
        """Return the next SSE ``data`` payload, ``None`` on clean EOF.

        Comments (including keep-alives) and non-``data`` fields are ignored.
        The socket timeout is deliberately short so a closing subscription is
        observable even when the server is quiet; ``timeout`` is a caller-level
        deadline for the first event, not a socket lifetime.
        """
        if not self.is_stream:
            raise HttpTransportError("MCP HTTP response is not an SSE stream", dispatched=True)
        if self._closed:
            return None
        deadline = time.monotonic() + timeout if timeout is not None else None
        data_lines: list[str] = []
        data_chars = 0
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                raise HttpTransportError("MCP SSE event timed out", dispatched=True)
            try:
                raw = self._response.readline(MAX_SSE_LINE_BYTES + 1)
            except socket.timeout:
                # A quiet long-lived stream is normal.  A caller waiting for the
                # first event still needs its deadline; the background reader
                # retries until close() makes the socket fail.
                if deadline is not None and time.monotonic() >= deadline:
                    raise HttpTransportError("MCP SSE event timed out", dispatched=True)
                continue
            except (OSError, ValueError, AttributeError, http.client.HTTPException) as error:
                raise HttpTransportError(
                    f"MCP SSE response read failed: {error}", dispatched=True
                ) from error
            if not raw:
                if data_lines:
                    return "\n".join(data_lines)
                return None
            if len(raw) > MAX_SSE_LINE_BYTES:
                raise HttpTransportError("MCP SSE line exceeds the 1 MiB cap", dispatched=True)
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError as error:
                raise HttpTransportError(
                    f"MCP SSE response is not UTF-8: {error}", dispatched=True
                ) from error
            if line.endswith("\n"):
                line = line[:-1]
            if line.endswith("\r"):
                line = line[:-1]
            if not line:
                if data_lines:
                    return "\n".join(data_lines)
                continue
            if line.startswith(":"):
                continue
            field, separator, value = line.partition(":")
            if not separator:
                value = ""
            if value.startswith(" "):
                value = value[1:]
            if field == "data":
                data_lines.append(value)
                data_chars += len(value) + 1
                if data_chars > MAX_HTTP_BODY_BYTES:
                    raise HttpTransportError(
                        "MCP SSE event exceeds the 1 MiB cap", dispatched=True
                    )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._response.close()
        except (OSError, ValueError, AttributeError, http.client.HTTPException):
            pass
        try:
            self._connection.close()
        except (OSError, ValueError, AttributeError, http.client.HTTPException):
            pass


def http_post_stream(
    endpoint: HttpEndpoint,
    payload: Mapping[str, Any],
    headers: Mapping[str, str],
    *,
    timeout_ms: int,
    ssl_context: ssl.SSLContext | None = None,
) -> HttpPostStream:
    """POST one message and leave an SSE body open for incremental reads.

    The request body/header checks and pinned TLS connection are the same as
    :func:`http_post`; the only difference is that a 200 ``text/event-stream``
    response is not consumed.  Non-SSE responses are bounded and read to
    completion so the caller can parse a JSON-RPC error before closing.
    """
    try:
        body = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:
        raise HttpTransportError(f"MCP HTTP request is not valid JSON: {error}") from error
    if len(body) > MAX_HTTP_BODY_BYTES:
        raise HttpTransportError("MCP HTTP request body exceeds the 1 MiB cap")
    merged = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Connection": "close",
        **headers,
    }
    if len(merged) > MAX_HTTP_HEADERS:
        raise HttpTransportError(f"too many MCP HTTP headers (cap {MAX_HTTP_HEADERS})")
    timeout = max(0.1, timeout_ms / 1000)
    connection: http.client.HTTPConnection
    if endpoint.scheme == "https":
        context = ssl_context or ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = _PinnedHTTPSConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
            context=context,
        )
    else:
        connection = _PinnedHTTPConnection(
            endpoint.server_hostname,
            endpoint.port,
            pinned_ip=endpoint.pinned_ip,
            timeout=timeout,
        )
    try:
        try:
            connection.connect()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(f"MCP HTTP connection failed: {error}") from error
        try:
            connection.request("POST", endpoint.request_target, body=body, headers=merged)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP request failed: {error}", dispatched=True
            ) from error
        try:
            response = connection.getresponse()
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            raise HttpTransportError(
                f"MCP HTTP response failed: {error}", dispatched=True
            ) from error
        response_headers = response.getheaders()
        if len(response_headers) > MAX_HTTP_HEADERS:
            raise HttpTransportError(
                f"MCP HTTP response has too many headers (cap {MAX_HTTP_HEADERS})",
                dispatched=True,
            )
        for header_name, header_value in response_headers:
            if len(header_value) > MAX_HEADER_VALUE_CHARS:
                raise HttpTransportError(
                    f"MCP HTTP response header {header_name!r} is too long",
                    dispatched=True,
                )
        content_type = str(response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
        length_header = response.getheader("Content-Length")
        if length_header:
            try:
                length = int(length_header)
            except ValueError as error:
                raise HttpTransportError(
                    "MCP HTTP response has an invalid Content-Length",
                    dispatched=True,
                ) from error
            if length > MAX_HTTP_BODY_BYTES:
                raise HttpTransportError(
                    "MCP HTTP response exceeds the 1 MiB cap",
                    dispatched=True,
                )
        stream = HttpPostStream(
            connection,
            response,
            status=response.status,
            content_type=content_type,
            headers=_response_header_map(response_headers),
        )
        if stream.is_stream:
            # Let a quiet subscription be interrupted by close() without
            # making the initial acknowledgment wait a full network timeout.
            try:
                if connection.sock is not None:
                    connection.sock.settimeout(min(0.25, timeout))
            except (OSError, ValueError):
                pass
            return stream
        try:
            response_body = response.read(MAX_HTTP_BODY_BYTES + 1)
        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            stream.close()
            raise HttpTransportError(
                f"MCP HTTP response body failed: {error}", dispatched=True
            ) from error
        if len(response_body) > MAX_HTTP_BODY_BYTES:
            stream.close()
            raise HttpTransportError("MCP HTTP response exceeds the 1 MiB cap", dispatched=True)
        stream.body = response_body
        stream.close()
        return stream
    except Exception:
        connection.close()
        raise


def parse_sse_data(body: bytes) -> list[str]:
    """Extract bounded ``data`` payloads from a completed SSE response.

    Comments, event names and ids are ignored.  The transport deliberately
    does not implement resumability: the 2026-07-28 revision removed
    ``Last-Event-ID``.  A stream without a terminating blank line still yields
    its final buffered event, which is how many simple servers close.
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise HttpTransportError(f"MCP SSE response is not UTF-8: {error}") from error
    events: list[str] = []
    data_lines: list[str] = []
    data_chars = 0
    # SSE lines end at LF; a preceding CR is part of the line ending, not a
    # general Unicode line break.  ``splitlines()`` would also split on
    # U+0085/U+2028, which are ordinary data characters to an SSE parser.
    for raw_line in text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if not line:
            if data_lines:
                events.append("\n".join(data_lines))
                data_lines = []
                data_chars = 0
                if len(events) > MAX_SSE_EVENTS:
                    raise HttpTransportError("MCP SSE response exceeds the event cap")
            continue
        if line.startswith(":"):
            continue
        field, separator, value = line.partition(":")
        if not separator:
            value = ""
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            data_lines.append(value)
            data_chars += len(value) + 1
            if data_chars > MAX_HTTP_BODY_BYTES:
                raise HttpTransportError("MCP SSE event exceeds the 1 MiB cap")
    if data_lines:
        events.append("\n".join(data_lines))
    if len(events) > MAX_SSE_EVENTS:
        raise HttpTransportError("MCP SSE response exceeds the event cap")
    return events


def encode_mcp_header_value(value: str) -> str:
    """Encode a header value using the spec's Base64 sentinel when needed."""
    if not isinstance(value, str):
        raise HttpTransportError("MCP header source value must be a string")
    plain = bool(_SAFE_HEADER_VALUE_RE.fullmatch(value))
    if plain and not (value.startswith(_BASE64_SENTINEL) and value.endswith(_BASE64_SUFFIX)):
        return value
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"{_BASE64_SENTINEL}{encoded}{_BASE64_SUFFIX}"


def _schema_type(node: Mapping[str, Any]) -> str:
    value = node.get("type")
    if value not in ("string", "integer", "boolean"):
        raise XMcpHeaderError("x-mcp-header requires type string, integer or boolean")
    return str(value)


def _contains_header_annotation(value: Any) -> bool:
    if isinstance(value, Mapping):
        if "x-mcp-header" in value:
            return True
        return any(_contains_header_annotation(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_header_annotation(item) for item in value)
    return False


def validate_x_mcp_headers(schema: Mapping[str, Any]) -> dict[tuple[str, ...], str]:
    """Return ``property path -> header name`` or reject the tool definition.

    The spec permits annotations only on statically reachable object
    properties.  Arrays, composition keywords, conditionals and ``$ref`` are
    rejected if they contain an annotation; a malformed tool is excluded by
    the HTTP client instead of being silently called without its headers.
    """
    if not isinstance(schema, Mapping):
        raise XMcpHeaderError("inputSchema must be an object")
    found: dict[tuple[str, ...], str] = {}
    seen_names: set[str] = set()

    def walk(node: Any, path: tuple[str, ...]) -> None:
        if not isinstance(node, Mapping):
            raise XMcpHeaderError("schema properties must be objects")
        if "x-mcp-header" in node:
            if not path:
                raise XMcpHeaderError("x-mcp-header cannot annotate the schema root")
            header = node["x-mcp-header"]
            if not isinstance(header, str) or not header or not _HEADER_NAME_RE.fullmatch(header):
                raise XMcpHeaderError(f"invalid x-mcp-header name at {'.'.join(path)}")
            if header.lower() in seen_names:
                raise XMcpHeaderError(f"duplicate x-mcp-header name {header!r}")
            _schema_type(node)
            seen_names.add(header.lower())
            found[path] = header
        # The specification only permits annotations reached through a chain
        # of ``properties`` keys.  Scan every other keyword -- including ones
        # this client does not otherwise understand -- so an annotation under
        # ``additionalProperties``, ``$defs`` or a vendor extension cannot be
        # silently ignored.
        for keyword, child in node.items():
            if keyword in ("properties", "x-mcp-header"):
                continue
            if _contains_header_annotation(child):
                raise XMcpHeaderError(
                    f"x-mcp-header is not allowed under {keyword!r} at {'.'.join(path) or '<root>'}"
                )
        properties = node.get("properties")
        if properties is None:
            return
        if not isinstance(properties, Mapping):
            raise XMcpHeaderError("schema properties must be an object")
        for name, child in properties.items():
            if not isinstance(name, str) or not name:
                raise XMcpHeaderError("schema property names must be non-empty strings")
            walk(child, (*path, name))

    walk(schema, ())
    return found


def extract_x_mcp_header_values(
    schema: Mapping[str, Any],
    arguments: Mapping[str, Any],
) -> dict[str, str]:
    """Build ``Mcp-Param-*`` values from one call's arguments."""
    if not isinstance(arguments, Mapping):
        raise HttpTransportError("MCP tool arguments must be an object")
    result: dict[str, str] = {}
    for path, header in validate_x_mcp_headers(schema).items():
        value: Any = arguments
        present = True
        for part in path:
            if not isinstance(value, Mapping) or part not in value:
                present = False
                break
            value = value[part]
        if not present or value is None:
            continue
        node: Any = schema
        for part in path:
            node = node["properties"][part]
        expected = _schema_type(node)
        if expected == "boolean":
            if type(value) is not bool:
                raise HttpTransportError(f"MCP header parameter {'.'.join(path)} must be boolean")
            encoded = "true" if value else "false"
        elif expected == "integer":
            if type(value) is not int:
                raise HttpTransportError(f"MCP header parameter {'.'.join(path)} must be integer")
            if abs(value) > _MAX_JS_SAFE_INTEGER:
                raise HttpTransportError(
                    f"MCP header parameter {'.'.join(path)} is outside the JavaScript safe integer range"
                )
            encoded = str(value)
        else:
            if not isinstance(value, str):
                raise HttpTransportError(f"MCP header parameter {'.'.join(path)} must be string")
            encoded = value
        result[f"Mcp-Param-{header}"] = encode_mcp_header_value(encoded)
    return result


def mirror_headers(
    method: str,
    params: Mapping[str, Any],
    *,
    protocol_version: str,
    tool_schema: Mapping[str, Any] | None = None,
    extra_headers: Mapping[str, str] | None = None,
    idempotency_key: str = "",
    idempotency_header: bool = False,
) -> dict[str, str]:
    """Build the modern HTTP headers for one JSON-RPC request.

    This is pure and testable: the caller supplies the already-attached
    ``params._meta`` and the tool's schema, so header/body consistency can be
    checked without a socket.
    """
    headers = _clean_headers(extra_headers)
    headers["MCP-Protocol-Version"] = protocol_version
    headers["Mcp-Method"] = method
    source = _NAME_HEADER_SOURCES.get(method)
    if source:
        value = params.get(source)
        if not isinstance(value, str) or not value:
            raise HttpTransportError(f"{method} requires a non-empty params.{source} for Mcp-Name")
        headers["Mcp-Name"] = encode_mcp_header_value(value)
    if method == "tools/call":
        arguments = params.get("arguments")
        if not isinstance(arguments, Mapping):
            raise HttpTransportError("tools/call requires object params.arguments")
        if tool_schema is not None:
            headers.update(extract_x_mcp_header_values(tool_schema, arguments))
    if idempotency_header and idempotency_key:
        headers["Idempotency-Key"] = encode_mcp_header_value(idempotency_key)
    for name, value in headers.items():
        if len(value) > MAX_HEADER_VALUE_CHARS:
            raise HttpTransportError(f"MCP HTTP header {name!r} is too long")
    return headers
