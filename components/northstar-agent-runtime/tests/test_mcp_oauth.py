"""OAuth 2.1 + CIMD tests for modern MCP HTTP.

The integration fixture is a real loopback HTTP server: discovery, the 401
challenge, the authorization callback and the token endpoint all cross a
socket.  That keeps the assertions on the actual wire contract (PKCE S256,
RFC 8707 ``resource``, exact issuer/state checks) instead of on a mock that
could agree with a broken implementation.
"""
from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

from cli import (
    USAGE_ERROR,
    _connect_mcp_clients,
    _mcp_oauth_token_store_path,
    _parse_mcp_oauth_clients,
    _parse_mcp_oauth_dpop_servers,
    _parse_mcp_oauth_issuers,
    _parse_mcp_oauth_secret_envs,
    main,
)
from mcp_client import McpError, McpHttpClient
from mcp_oauth import (
    McpOAuthError,
    McpOAuthSession,
    OAuthAuthorizationRequired,
    OAuthCallbackError,
    OAuthClient,
    OAuthToken,
    OAuthTokenStore,
    LoopbackCallbackServer,
    _validate_cimd_document,
    discover_oauth,
    fetch_cimd_document,
    is_cimd_client_id,
    parse_www_authenticate,
    probe_oauth_challenge,
    refresh_access_token,
    run_auth,
    validate_canonical_resource,
    validate_cimd_client_id,
    validate_issuer,
    validate_redirect_uri,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _token() -> OAuthToken:
    return OAuthToken(
        access_token="access-test-token",
        token_type="Bearer",
        expires_at=0.0,
        refresh_token="refresh-test-token",
        scope="mcp.read",
        issuer="https://issuer.example",
        resource="https://resource.example/mcp",
        client_id="client-123",
        token_endpoint="http://127.0.0.1:9/token",
        redirect_uri="http://127.0.0.1:8765/callback",
    )


class ParseChallengeTests(unittest.TestCase):
    def test_quoted_commas_and_escapes(self) -> None:
        challenge = parse_www_authenticate(
            'Bearer resource_metadata="https://as.example/prm?x=1,2", '
            'scope="read,write", error="insufficient_scope"'
        )
        self.assertEqual(challenge.resource_metadata_url, "https://as.example/prm?x=1,2")
        self.assertEqual(challenge.scope, "read,write")
        self.assertEqual(challenge.raw["error"], "insufficient_scope")

    def test_repeated_parameter_is_refused(self) -> None:
        with self.assertRaises(McpOAuthError):
            parse_www_authenticate('Bearer scope="a", scope="b"')

    def test_non_bearer_is_refused(self) -> None:
        with self.assertRaises(McpOAuthError):
            parse_www_authenticate('Basic realm="example"')

    def test_dpop_challenge_is_accepted_only_when_requested(self) -> None:
        with self.assertRaises(McpOAuthError):
            parse_www_authenticate('DPoP algs="EdDSA"')
        challenge = parse_www_authenticate(
            'DPoP resource_metadata="https://as.example/prm", algs="EdDSA"',
            schemes=("Bearer", "DPoP"),
        )
        self.assertEqual(challenge.scheme, "dpop")
        self.assertEqual(challenge.resource_metadata_url, "https://as.example/prm")
        self.assertEqual(challenge.raw["algs"], "EdDSA")

    def test_remote_plain_http_resource_metadata_is_refused(self) -> None:
        with self.assertRaises(McpOAuthError):
            parse_www_authenticate(
                'Bearer resource_metadata="http://metadata.example/prm"'
            )


class UrlValidationTests(unittest.TestCase):
    def test_cimd_requires_https_and_a_path(self) -> None:
        self.assertEqual(
            validate_cimd_client_id("https://client.example/client.json"),
            "https://client.example/client.json",
        )
        for value in (
            "http://client.example/client.json",
            "https://client.example/",
            "https://client.example",
            "https://user:pass@client.example/client.json",
            "https://client.example/client.json#fragment",
            "https://client.example/a/../client.json",
            "https://client.example/client.json?query=1",
        ):
            with self.subTest(value=value), self.assertRaises(McpOAuthError):
                validate_cimd_client_id(value)

    def test_issuer_is_https_except_loopback(self) -> None:
        self.assertEqual(validate_issuer("https://issuer.example"), "https://issuer.example")
        self.assertEqual(validate_issuer("http://127.0.0.1:8765"), "http://127.0.0.1:8765")
        with self.assertRaises(McpOAuthError):
            validate_issuer("http://issuer.example")
        with self.assertRaises(McpOAuthError):
            validate_issuer("https://issuer.example/?query=1")

    def test_cimd_detection_is_scheme_case_insensitive(self) -> None:
        self.assertTrue(is_cimd_client_id("https://client.example/client.json"))
        self.assertTrue(is_cimd_client_id("HTTPS://client.example/client.json"))
        self.assertFalse(is_cimd_client_id("client-123"))
        self.assertFalse(is_cimd_client_id("http://client.example/client.json"))

    def test_redirect_uri_is_loopback_or_https_with_port(self) -> None:
        self.assertEqual(
            validate_redirect_uri("http://127.0.0.1:8765/callback"),
            "http://127.0.0.1:8765/callback",
        )
        with self.assertRaises(McpOAuthError):
            validate_redirect_uri("http://127.0.0.1/callback")
        with self.assertRaises(McpOAuthError):
            validate_redirect_uri("http://remote.example/callback")
        with self.assertRaises(McpOAuthError):
            validate_redirect_uri("http://127.0.0.1:8765/callback#fragment")

    def test_canonical_resource_is_exact(self) -> None:
        self.assertEqual(
            validate_canonical_resource("https://mcp.example/mcp"),
            "https://mcp.example/mcp",
        )
        with self.assertRaises(McpOAuthError):
            validate_canonical_resource("https://mcp.example/mcp#fragment")


class CimdDocumentTests(unittest.TestCase):
    def _document(self, **overrides: Any) -> dict[str, Any]:
        document: dict[str, Any] = {
            "client_id": "https://client.example/client.json",
            "client_name": "Northstar Test Client",
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }
        document.update(overrides)
        return document

    def test_valid_public_client_document(self) -> None:
        _validate_cimd_document(
            self._document(),
            client_id="https://client.example/client.json",
            redirect_uri="http://127.0.0.1:8765/callback",
        )

    def test_client_id_must_match_exactly(self) -> None:
        with self.assertRaises(McpOAuthError):
            _validate_cimd_document(
                self._document(client_id="https://client.example/other.json"),
                client_id="https://client.example/client.json",
                redirect_uri="http://127.0.0.1:8765/callback",
            )

    def test_secret_and_non_public_auth_are_refused(self) -> None:
        for overrides in (
            {"client_secret": "secret"},
            {"token_endpoint_auth_method": "client_secret_basic"},
            {"token_endpoint_auth_methods_supported": ["client_secret_basic"]},
            {"jwks_uri": "https://client.example/jwks.json"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(McpOAuthError):
                _validate_cimd_document(
                    self._document(**overrides),
                    client_id="https://client.example/client.json",
                    redirect_uri="http://127.0.0.1:8765/callback",
                )

    def test_redirect_must_be_registered(self) -> None:
        with self.assertRaises(McpOAuthError):
            _validate_cimd_document(
                self._document(redirect_uris=["http://127.0.0.1:9999/callback"]),
                client_id="https://client.example/client.json",
                redirect_uri="http://127.0.0.1:8765/callback",
            )

    def test_fetch_validates_the_document_and_does_not_accept_secrets(self) -> None:
        with patch("mcp_oauth.HttpEndpoint.parse", return_value=object()):
            with patch(
                "mcp_oauth.http_get",
                return_value=(
                    200,
                    "application/json",
                    _json_bytes(self._document()),
                    {},
                ),
            ):
                document = fetch_cimd_document(
                    "https://client.example/client.json",
                    redirect_uri="http://127.0.0.1:8765/callback",
                )
                self.assertEqual(document["client_name"], "Northstar Test Client")
            with patch(
                "mcp_oauth.http_get",
                return_value=(
                    200,
                    "application/json",
                    _json_bytes(self._document(client_secret="leak")),
                    {},
                ),
            ):
                with self.assertRaises(McpOAuthError):
                    fetch_cimd_document(
                        "https://client.example/client.json",
                        redirect_uri="http://127.0.0.1:8765/callback",
                    )


class TokenStoreTests(unittest.TestCase):
    def test_store_is_0600_and_binds_issuer_client_resource(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-store-") as root:
            store = OAuthTokenStore(root)
            token = _token()
            path = store.save(token)
            self.assertEqual(stat.S_IMODE(Path(root).stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            loaded = store.load(
                issuer=token.issuer,
                client_id=token.client_id,
                resource=token.resource,
            )
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.access_token, token.access_token)  # type: ignore[union-attr]
            self.assertEqual(
                store.load(
                    issuer=token.issuer,
                    client_id="other-client",
                    resource=token.resource,
                ),
                None,
            )

    def test_store_refuses_symlink_and_group_readable_record(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-store-") as root:
            store = OAuthTokenStore(root)
            token = _token()
            path = store.save(token)
            target = Path(root) / "target.json"
            target.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
            path.unlink()
            path.symlink_to(target)
            with self.assertRaises(McpOAuthError):
                store.load(
                    issuer=token.issuer,
                    client_id=token.client_id,
                    resource=token.resource,
                )
            path.unlink()
            path.write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(path, 0o640)
            with self.assertRaises(McpOAuthError):
                store.load(
                    issuer=token.issuer,
                    client_id=token.client_id,
                    resource=token.resource,
                )

    def test_refresh_token_rotation_and_retention(self) -> None:
        token = _token()
        with patch("mcp_oauth.http_post_form") as post:
            post.return_value = (
                200,
                "application/json",
                _json_bytes(
                    {
                        "access_token": "new-access",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "rotated-refresh",
                    }
                ),
                {},
            )
            refreshed = refresh_access_token(
                token=token, allow_loopback_http=True
            )
            form = post.call_args.args[1]
            self.assertIn(("resource", token.resource), form)
            self.assertIn(("refresh_token", token.refresh_token), form)
            self.assertEqual(refreshed.access_token, "new-access")
            self.assertEqual(refreshed.refresh_token, "rotated-refresh")

        with patch("mcp_oauth.http_post_form") as post:
            post.return_value = (
                200,
                "application/json",
                _json_bytes(
                    {
                        "access_token": "new-access-2",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                ),
                {},
            )
            retained = refresh_access_token(token=token, allow_loopback_http=True)
            self.assertEqual(retained.refresh_token, token.refresh_token)

    def test_token_endpoint_error_is_reported_not_misread_as_success(self) -> None:
        token = _token()
        with patch("mcp_oauth.http_post_form") as post:
            post.return_value = (
                400,
                "application/json",
                _json_bytes(
                    {
                        "error": "invalid_grant",
                        "error_description": "refresh token expired",
                    }
                ),
                {},
            )
            with self.assertRaises(McpOAuthError) as caught:
                refresh_access_token(token=token, allow_loopback_http=True)
            self.assertIn("invalid_grant", str(caught.exception))

    def test_runtime_session_refreshes_and_persists_a_rotated_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-refresh-") as root:
            store = OAuthTokenStore(root)
            expired = OAuthToken(
                access_token="old-access",
                token_type="Bearer",
                expires_at=time.time() - 10,
                refresh_token="old-refresh",
                issuer="https://issuer.example",
                resource="https://resource.example/mcp",
                client_id="client-123",
                token_endpoint="http://127.0.0.1:9/token",
            )
            store.save(expired)
            session = McpOAuthSession(
                store,
                client_id=expired.client_id,
                resource=expired.resource,
                issuer=expired.issuer,
            )
            refreshed = OAuthToken(
                access_token="new-access",
                token_type="Bearer",
                expires_at=time.time() + 3600,
                refresh_token="new-refresh",
                issuer=expired.issuer,
                resource=expired.resource,
                client_id=expired.client_id,
                token_endpoint=expired.token_endpoint,
            )
            with patch("mcp_oauth.refresh_access_token", return_value=refreshed) as refresh:
                self.assertEqual(session.access_token(), "new-access")
                refresh.assert_called_once()
            loaded = store.load(
                issuer=expired.issuer,
                client_id=expired.client_id,
                resource=expired.resource,
            )
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.access_token, "new-access")  # type: ignore[union-attr]
            self.assertEqual(loaded.refresh_token, "new-refresh")  # type: ignore[union-attr]

    def test_expired_token_without_refresh_requires_explicit_auth(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-refresh-") as root:
            store = OAuthTokenStore(root)
            store.save(
                OAuthToken(
                    access_token="old-access",
                    token_type="Bearer",
                    expires_at=time.time() - 10,
                    issuer="https://issuer.example",
                    resource="https://resource.example/mcp",
                    client_id="client-123",
                    token_endpoint="http://127.0.0.1:9/token",
                )
            )
            session = McpOAuthSession(
                store,
                client_id="client-123",
                resource="https://resource.example/mcp",
                issuer="https://issuer.example",
            )
            with self.assertRaises(OAuthAuthorizationRequired):
                session.access_token()

    def test_reprs_do_not_expose_a_client_secret(self) -> None:
        secret = "super-secret-value"
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-repr-") as root:
            client = OAuthClient(
                "https://resource.example/mcp",
                "client-123",
                "http://127.0.0.1:8765/callback",
                client_secret=secret,
            )
            session = McpOAuthSession(
                OAuthTokenStore(root),
                client_id="client-123",
                resource="https://resource.example/mcp",
                client_secret=secret,
            )
            self.assertNotIn(secret, repr(client))
            self.assertNotIn(secret, repr(session))

    def test_token_record_rejects_non_finite_expiry(self) -> None:
        for value in (float("nan"), float("inf")):
            record = _token().as_record()
            record["expires_at"] = value
            with self.subTest(value=value), self.assertRaises(McpOAuthError):
                OAuthToken.from_record(record)


class _OAuthHandler(BaseHTTPRequestHandler):
    server_version = "northstar-oauth-test/1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _json(self, status: int, payload: Any, headers: dict[str, str] | None = None) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"  # type: ignore[attr-defined]

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/prm":
            self._json(
                200,
                {
                    "resource": self._base() + "/mcp",
                    "authorization_servers": [self._base()],
                    "scopes_supported": ["mcp.read"],
                },
            )
            return
        if parsed.path == "/.well-known/oauth-protected-resource":
            self._json(
                200,
                {
                    "resource": self._base() + "/mcp",
                    "authorization_servers": [self._base()],
                    "scopes_supported": ["mcp.read"],
                },
            )
            return
        if parsed.path == "/.well-known/oauth-authorization-server":
            metadata: dict[str, Any] = {
                "issuer": self._base(),
                "authorization_endpoint": self._base() + "/authorize",
                "token_endpoint": self._base() + "/token",
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "client_id_metadata_document_supported": bool(
                    self.server.cimd_supported  # type: ignore[attr-defined]
                ),
                "authorization_response_iss_parameter_supported": bool(
                    self.server.iss_supported  # type: ignore[attr-defined]
                ),
                "scopes_supported": ["mcp.read"],
            }
            if not self.server.pkce:  # type: ignore[attr-defined]
                metadata.pop("code_challenge_methods_supported")
            self._json(200, metadata)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length)
        if parsed.path == "/token":
            form = urllib.parse.parse_qs(raw.decode("utf-8"), keep_blank_values=True)
            self.server.token_requests.append(form)  # type: ignore[attr-defined]
            self._json(
                200,
                {
                    "access_token": "access-test-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "refresh-test-token",
                    "scope": "mcp.read",
                },
            )
            return
        if parsed.path != "/mcp":
            self._json(404, {"error": "not found"})
            return
        authorization = self.headers.get("Authorization", "")
        if authorization != "Bearer access-test-token":
            self._json(
                401,
                {"error": "authorization required"},
                {
                    "WWW-Authenticate": 'Bearer resource_metadata="'
                    + self._base()
                    + '/prm", scope="mcp.read"'
                },
            )
            return
        try:
            message = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad json"})
            return
        self.server.requests.append(  # type: ignore[attr-defined]
            {
                "headers": {key.lower(): value for key, value in self.headers.items()},
                "body": message,
            }
        )
        method = message.get("method")
        request_id = message.get("id")
        if method == "server/discover":
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "complete",
                        "supportedVersions": ["2026-07-28"],
                        "capabilities": {},
                    },
                },
            )
            return
        if method == "tools/list":
            self._json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "tools": [
                            {
                                "name": "echo",
                                "description": "echo",
                                "inputSchema": {"type": "object", "properties": {}},
                            }
                        ]
                    },
                },
            )
            return
        self._json(
            200,
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": "method not found"},
            },
        )


class LoopbackIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _OAuthHandler)
        self.server.requests = []  # type: ignore[attr-defined]
        self.server.token_requests = []  # type: ignore[attr-defined]
        self.server.cimd_supported = True  # type: ignore[attr-defined]
        self.server.iss_supported = True  # type: ignore[attr-defined]
        self.server.pkce = True  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.resource = self.base + "/mcp"
        self.issuer = self.base

    def _callback_url(self) -> str:
        return f"http://127.0.0.1:{_free_port()}/callback"

    def _hit(self, url: str) -> int:
        parsed = urllib.parse.urlsplit(url)
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=2)
        try:
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
            connection.request("GET", target)
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_probe_and_discovery_use_the_401_challenge(self) -> None:
        challenge = probe_oauth_challenge(self.resource)
        self.assertIsNotNone(challenge)
        assert challenge is not None
        self.assertEqual(challenge.resource_metadata_url, self.base + "/prm")
        self.assertEqual(challenge.scope, "mcp.read")
        self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]
        discovery = discover_oauth(self.resource, challenge=challenge)
        self.assertEqual(discovery.protected_resource.resource, self.resource)
        self.assertEqual(discovery.authorization_server.issuer, self.issuer)
        self.assertIn("S256", discovery.authorization_server.code_challenge_methods_supported)
        self.assertTrue(discovery.authorization_server.client_id_metadata_document_supported)
        self.assertTrue(
            discovery.authorization_server.authorization_response_iss_parameter_supported
        )

    def test_missing_pkce_is_refused(self) -> None:
        self.server.pkce = False  # type: ignore[attr-defined]
        with self.assertRaises(McpOAuthError):
            discover_oauth(self.resource)

    def test_unknown_pinned_issuer_is_refused(self) -> None:
        with self.assertRaises(McpOAuthError):
            discover_oauth(self.resource, issuer=self.base + "/other")

    def test_cimd_requires_authorization_server_advertisement(self) -> None:
        self.server.cimd_supported = False  # type: ignore[attr-defined]
        client = OAuthClient(
            self.resource,
            "https://client.example/client.json",
            self._callback_url(),
        )
        with self.assertRaises(McpOAuthError):
            client.begin_authorization()

    def test_cimd_authorization_url_uses_the_https_client_id(self) -> None:
        callback_url = self._callback_url()
        document = {
            "client_id": "https://client.example/client.json",
            "client_name": "Northstar Test Client",
            "redirect_uris": [callback_url],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        }
        with patch("mcp_oauth.fetch_cimd_document", return_value=document) as fetch:
            client = OAuthClient(
                self.resource,
                "https://client.example/client.json",
                callback_url,
                issuer=self.issuer,
            )
            transaction = client.begin_authorization()
            try:
                fetch.assert_called_once()
                query = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(transaction.authorization_url).query
                )
                self.assertEqual(
                    query["client_id"], ["https://client.example/client.json"]
                )
                self.assertEqual(query["code_challenge_method"], ["S256"])
            finally:
                transaction.callback.close()

    def test_full_authorization_code_flow_and_mcp_client(self) -> None:
        callback_url = self._callback_url()
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-flow-") as root:
            store = OAuthTokenStore(root)
            client = OAuthClient(
                self.resource,
                "client-123",
                callback_url,
                issuer=self.issuer,
                scope="mcp.read",
                token_store=store,
            )
            announced: list[str] = []

            def opener(authorization_url: str) -> None:
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(authorization_url).query)
                self.assertEqual(query["resource"], [self.resource])
                self.assertEqual(query["code_challenge_method"], ["S256"])
                self.assertEqual(query["scope"], ["mcp.read"])
                self.assertEqual(len(query["code_challenge"][0]), 43)
                self.assertNotIn("token", authorization_url.lower())
                callback = (
                    callback_url
                    + "?code=test-code&state="
                    + urllib.parse.quote(query["state"][0])
                    + "&iss="
                    + urllib.parse.quote(self.issuer)
                )
                self.assertEqual(self._hit(callback), 200)

            token = client.authorize(opener=opener, announce=announced.append)
            self.assertEqual(token.access_token, "access-test-token")
            self.assertEqual(token.issuer, self.issuer)
            self.assertEqual(token.resource, self.resource)
            self.assertEqual(token.client_id, "client-123")
            self.assertTrue(announced)
            self.assertNotIn("access-test-token", "\n".join(announced))
            self.assertEqual(len(self.server.token_requests), 1)  # type: ignore[attr-defined]
            form = self.server.token_requests[0]  # type: ignore[attr-defined]
            self.assertEqual(form["grant_type"], ["authorization_code"])
            self.assertEqual(form["resource"], [self.resource])
            self.assertEqual(form["client_id"], ["client-123"])
            self.assertEqual(form["code"], ["test-code"])
            self.assertEqual(len(form["code_verifier"][0]), 86)
            stored = store.load(
                issuer=self.issuer, client_id="client-123", resource=self.resource
            )
            self.assertIsNotNone(stored)

            session = McpOAuthSession(
                store,
                client_id="client-123",
                resource=self.resource,
                issuer=self.issuer,
            )
            http_client = McpHttpClient(
                "demo",
                self.resource,
                timeout_ms=1000,
                network="allowed",
                oauth_session=session,
            )
            try:
                http_client.connect()
                self.assertEqual(http_client.tool_names(), ("echo",))
            finally:
                http_client.close()
            self.assertTrue(self.server.requests)  # type: ignore[attr-defined]
            self.assertEqual(
                self.server.requests[0]["headers"].get("authorization"),  # type: ignore[attr-defined]
                "Bearer access-test-token",
            )

            registry = MagicMock()
            cli_args = SimpleNamespace(
                mcp_trust_servers=[],
                mcp_trust_tools=[],
                workspace=root,
                mcp_protocol="auto",
                mcp_elicit=False,
                mcp_allow_sensitive_input=False,
                mcp_allow_roots=False,
                mcp_max_rounds=3,
                mcp_idempotency_key_carrier="meta",
                mcp_idempotency_key_header=False,
                mcp_seccomp="auto",
                mcp_network="allowed",
                mcp_filesystem="unconfined",
                mcp_http_bearer_env=[],
                mcp_oauth_clients=["demo=client-123"],
                mcp_oauth_issuers=["demo=" + self.issuer],
                mcp_oauth_token_store=root,
            )
            clients = _connect_mcp_clients(
                [],
                1000,
                registry,
                cli_args,
                http_servers=[("demo", self.resource)],
            )
            try:
                self.assertEqual(len(clients), 1)
                self.assertEqual(clients[0].tool_names(), ("echo",))
            finally:
                for item in clients:
                    item.close()

    def test_runtime_without_a_token_never_makes_a_request(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-missing-") as root:
            session = McpOAuthSession(
                OAuthTokenStore(root),
                client_id="client-123",
                resource=self.resource,
                issuer=self.issuer,
            )
            client = McpHttpClient(
                "demo",
                self.resource,
                timeout_ms=1000,
                network="allowed",
                oauth_session=session,
            )
            with self.assertRaises(McpError) as caught:
                client.connect()
            self.assertIn("northstar mcp auth", str(caught.exception))
            self.assertEqual(self.server.requests, [])  # type: ignore[attr-defined]

    def test_http_401_says_how_to_authorize(self) -> None:
        client = McpHttpClient(
            "demo",
            self.resource,
            timeout_ms=1000,
            network="allowed",
            bearer_token="wrong-token",
        )
        with self.assertRaises(McpError) as caught:
            client.connect()
        self.assertIn("northstar mcp auth", str(caught.exception))

    def test_http_client_refuses_oauth_plus_bearer(self) -> None:
        with self.assertRaises(ValueError):
            McpHttpClient(
                "demo",
                self.resource,
                timeout_ms=1000,
                network="allowed",
                bearer_token="one",
                oauth_session=object(),
            )


class CallbackTests(unittest.TestCase):
    def _server(
        self,
        *,
        require_issuer: bool = False,
        redirect_uri: str | None = None,
    ) -> LoopbackCallbackServer:
        port = _free_port()
        return LoopbackCallbackServer(
            redirect_uri or f"http://127.0.0.1:{port}/callback",
            expected_state="expected-state",
            expected_issuer="https://issuer.example",
            require_issuer=require_issuer,
            timeout_seconds=1.0,
        ).start()

    def _hit(
        self,
        server: LoopbackCallbackServer,
        query: str,
        *,
        include_registered_query: bool = True,
    ) -> int:
        parsed = urllib.parse.urlsplit(server.redirect_uri)
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=2)
        try:
            target = (
                f"{parsed.path}?{parsed.query}&{query}"
                if parsed.query and include_registered_query
                else f"{parsed.path}?{query}"
            )
            connection.request("GET", target)
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_callback_rejects_a_non_loopback_redirect(self) -> None:
        for redirect_uri in (
            "https://callback.example:8765/callback",
            "https://localhost:8765/callback",
        ):
            with self.subTest(redirect_uri=redirect_uri), self.assertRaises(McpOAuthError):
                LoopbackCallbackServer(
                    redirect_uri,
                    expected_state="expected-state",
                    expected_issuer="https://issuer.example",
                )

    def test_callback_requires_the_registered_query_parameters(self) -> None:
        port = _free_port()
        server = self._server(
            redirect_uri=f"http://127.0.0.1:{port}/callback?tenant=one"
        )
        try:
            self.assertEqual(
                self._hit(
                    server,
                    "state=expected-state&code=x",
                    include_registered_query=False,
                ),
                404,
            )
            self.assertEqual(
                self._hit(server, "tenant=one&state=expected-state&code=x"),
                200,
            )
            self.assertEqual(server.wait(), "x")
        finally:
            server.close()

    def test_state_mismatch_fails_immediately(self) -> None:
        server = self._server()
        try:
            self.assertEqual(self._hit(server, "state=wrong&code=x"), 400)
            with self.assertRaises(OAuthCallbackError):
                server.wait()
        finally:
            server.close()

    def test_required_issuer_must_be_present(self) -> None:
        server = self._server(require_issuer=True)
        try:
            self.assertEqual(self._hit(server, "state=expected-state&code=x"), 400)
            with self.assertRaises(OAuthCallbackError) as caught:
                server.wait()
            self.assertIn("iss", str(caught.exception))
        finally:
            server.close()

    def test_issuer_mismatch_is_refused(self) -> None:
        server = self._server()
        try:
            self.assertEqual(
                self._hit(server, "state=expected-state&code=x&iss=https%3A%2F%2Fother.example"),
                400,
            )
            with self.assertRaises(OAuthCallbackError):
                server.wait()
        finally:
            server.close()

    def test_timeout_is_bounded(self) -> None:
        server = self._server()
        try:
            with self.assertRaises(OAuthCallbackError):
                server.wait()
        finally:
            server.close()


class CliOAuthTests(unittest.TestCase):
    def _args(self, **overrides: Any) -> SimpleNamespace:
        values: dict[str, Any] = {
            "mcp_oauth_clients": [],
            "mcp_oauth_issuers": [],
            "mcp_oauth_secret_env": [],
            "mcp_oauth_dpop": [],
            "mcp_oauth_token_store": "",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_parse_client_and_issuer_flags(self) -> None:
        clients = _parse_mcp_oauth_clients(
            self._args(
                mcp_oauth_clients=[
                    "demo=client-123",
                    "cimd=https://client.example/client.json",
                ]
            )
        )
        self.assertEqual(clients["demo"], "client-123")
        self.assertEqual(clients["cimd"], "https://client.example/client.json")
        issuers = _parse_mcp_oauth_issuers(
            self._args(mcp_oauth_issuers=["demo=https://issuer.example"])
        )
        self.assertEqual(issuers["demo"], "https://issuer.example")
        self.assertEqual(
            _mcp_oauth_token_store_path(
                self._args(mcp_oauth_token_store="/tmp/northstar-oauth")
            ),
            "/tmp/northstar-oauth",
        )
        secrets = _parse_mcp_oauth_secret_envs(
            self._args(mcp_oauth_secret_env=["demo=OAUTH_CLIENT_SECRET"])
        )
        self.assertEqual(secrets, {"demo": "OAUTH_CLIENT_SECRET"})
        self.assertEqual(
            _parse_mcp_oauth_dpop_servers(
                self._args(mcp_oauth_dpop=["demo"])
            ),
            {"demo"},
        )

    def test_duplicate_and_malformed_flags_are_refused(self) -> None:
        for values in (
            ["demo=one", "demo=two"],
            ["demo="],
            ["missing-separator"],
            ["demo=https://client.example/"],
        ):
            with self.subTest(values=values), self.assertRaises(ValueError):
                _parse_mcp_oauth_clients(self._args(mcp_oauth_clients=values))
        for values in (
            ["demo=one", "demo=two"],
            ["demo="],
            ["missing-separator"],
            ["demo=9INVALID"],
        ):
            with self.subTest(secret_values=values), self.assertRaises(ValueError):
                _parse_mcp_oauth_secret_envs(
                    self._args(mcp_oauth_secret_env=values)
                )
        for values in (["demo", "demo"], [""], ["bad name"]):
            with self.subTest(dpop_values=values), self.assertRaises(ValueError):
                _parse_mcp_oauth_dpop_servers(
                    self._args(mcp_oauth_dpop=values)
                )
        with self.assertRaises(ValueError):
            _mcp_oauth_token_store_path(self._args(mcp_oauth_token_store="relative/path"))

    def test_dry_run_shows_server_name_not_client_id(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-cli-") as workspace:
            code, out, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-http",
                "demo=http://127.0.0.1:9999/mcp",
                "--mcp-network",
                "allowed",
                "--mcp-oauth",
                "demo=client-123",
                "--mcp-oauth-secret-env",
                "demo=OAUTH_CLIENT_SECRET",
                "--mcp-oauth-dpop",
                "demo",
                "--dry-run",
            )
            self.assertEqual(code, 0, err)
            self.assertIn("oauth=demo", out)
            self.assertIn("oauth_secret=demo", out)
            self.assertIn("oauth_dpop=demo", out)
            self.assertNotIn("client-123", out)
            self.assertNotIn("OAUTH_CLIENT_SECRET", out)

    def test_dry_run_refuses_dpop_without_oauth_client(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-cli-") as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-http",
                "demo=http://127.0.0.1:9999/mcp",
                "--mcp-network",
                "allowed",
                "--mcp-oauth-dpop",
                "demo",
                "--dry-run",
            )
            self.assertEqual(code, USAGE_ERROR)
            self.assertIn("--mcp-oauth-dpop requires", err)

    def test_dry_run_refuses_cimd_with_a_client_secret(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-cli-") as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-http",
                "demo=http://127.0.0.1:9999/mcp",
                "--mcp-network",
                "allowed",
                "--mcp-oauth",
                "demo=https://client.example/client.json",
                "--mcp-oauth-secret-env",
                "demo=OAUTH_CLIENT_SECRET",
                "--dry-run",
            )
            self.assertEqual(code, USAGE_ERROR)
            self.assertIn("CIMD clients must not use", err)

    def test_dry_run_refuses_two_credential_sources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-cli-") as workspace:
            code, _, err = run_cli(
                "run",
                "--workspace",
                workspace,
                "--prompt",
                "hi",
                "--scripted-text",
                "x",
                "--mcp-http",
                "demo=http://127.0.0.1:9999/mcp",
                "--mcp-network",
                "allowed",
                "--mcp-oauth",
                "demo=client-123",
                "--mcp-http-bearer-env",
                "demo=DEMO_TOKEN",
                "--dry-run",
            )
            self.assertEqual(code, USAGE_ERROR)
            self.assertIn("one credential source", err)

    def test_mcp_auth_help_is_registered(self) -> None:
        out = io.StringIO()
        with self.assertRaises(SystemExit) as exited:
            with contextlib.redirect_stdout(out):
                main(["mcp", "auth", "--help"])
        self.assertEqual(exited.exception.code, 0)
        self.assertIn("--client-id", out.getvalue())
        self.assertIn("--redirect-uri", out.getvalue())
        self.assertIn("--dpop", out.getvalue())

    def test_mcp_auth_json_summary_never_prints_the_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-oauth-auth-") as root:
            args = SimpleNamespace(
                server="demo=http://127.0.0.1:9999/mcp",
                timeout_seconds=1,
                client_secret_env="",
                token_store=root,
                client_id="client-123",
                redirect_uri="http://127.0.0.1:8765/callback",
                issuer="",
                scope="mcp.read",
                dpop=False,
                no_browser=True,
                json=True,
            )
            with patch("mcp_oauth.OAuthClient") as client_type:
                client_type.return_value.authorize.return_value = _token()
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(run_auth(args), 0)
            rendered = out.getvalue()
            self.assertIn('"status": "authorized"', rendered)
            self.assertIn('"dpop": false', rendered)
            self.assertNotIn("access-test-token", rendered)
            self.assertNotIn("refresh-test-token", rendered)


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    saved_stdin, sys.stdin = sys.stdin, io.StringIO("")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
    finally:
        sys.stdin = saved_stdin
    return code, out.getvalue(), err.getvalue()


if __name__ == "__main__":
    unittest.main()
