from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import stat
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

import ed25519
from mcp_client import McpHttpClient
from mcp_oauth import (
    DpopKey,
    McpOAuthError,
    McpOAuthSession,
    OAuthAuthorizationRequired,
    OAuthClient,
    OAuthToken,
    OAuthTokenStore,
    dpop_proof,
    exchange_authorization_code,
    is_dpop_nonce_challenge,
    refresh_access_token,
)


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _decode_jwt(value: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    header, payload, signature = value.split(".")
    return (
        json.loads(_b64decode(header)),
        json.loads(_b64decode(payload)),
        _b64decode(signature),
    )


def _verify_proof(
    proof: str,
    *,
    htm: str,
    htu: str,
    access_token: str = "",
    nonce: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    header, payload, signature = _decode_jwt(proof)
    if header.get("typ") != "dpop+jwt":
        raise AssertionError("proof typ is not dpop+jwt")
    if header.get("alg") != "EdDSA":
        raise AssertionError("proof alg is not EdDSA")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or "d" in jwk:
        raise AssertionError("proof jwk is missing or contains private material")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise AssertionError("proof jwk is not an Ed25519 public key")
    public_key = _b64decode(jwk["x"])
    signing_input = proof.rsplit(".", 1)[0].encode("ascii")
    if not ed25519.verify(public_key, signing_input, signature):
        raise AssertionError("proof signature did not verify")
    if payload.get("htm") != htm:
        raise AssertionError("proof htm mismatch")
    if payload.get("htu") != htu:
        raise AssertionError("proof htu mismatch")
    if not isinstance(payload.get("jti"), str) or not payload["jti"]:
        raise AssertionError("proof jti missing")
    if not isinstance(payload.get("iat"), int):
        raise AssertionError("proof iat missing")
    if access_token:
        expected_ath = base64.urlsafe_b64encode(
            hashlib.sha256(access_token.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        if payload.get("ath") != expected_ath:
            raise AssertionError("proof ath mismatch")
    if nonce and payload.get("nonce") != nonce:
        raise AssertionError("proof nonce mismatch")
    return header, payload


class DpopPrimitiveTests(unittest.TestCase):
    def test_thumbprint_is_rfc7638_canonical_hash(self) -> None:
        key = DpopKey.from_seed(bytes(range(32)))
        canonical = json.dumps(
            {"crv": "Ed25519", "kty": "OKP", "x": base64.urlsafe_b64encode(key.public_key).rstrip(b"=").decode("ascii")},
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        expected = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")
        self.assertEqual(key.thumbprint(), expected)
        self.assertNotIn("d", key.jwk())

    def test_key_record_round_trip_and_rejects_tampering(self) -> None:
        key = DpopKey.from_seed(bytes(range(32)))
        record = key.as_record(issuer="https://issuer.example", client_id="client-123")
        self.assertEqual(DpopKey.from_record(record), key)
        bad = dict(record)
        bad["x"] = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=").decode("ascii")
        with self.assertRaises(McpOAuthError):
            DpopKey.from_record(bad)
        bad = dict(record)
        bad["jkt"] = "A" * 43
        with self.assertRaises(McpOAuthError):
            DpopKey.from_record(bad)
        self.assertNotIn(key.seed.hex(), repr(key))

    def test_proof_has_public_jwk_and_verifiable_signature(self) -> None:
        key = DpopKey.from_seed(bytes(range(32)))
        proof = dpop_proof(
            key,
            htm="POST",
            htu="https://resource.example/mcp?ignored=1",
            access_token="access-token",
            nonce="nonce-1",
        )
        header, payload, signature = _decode_jwt(proof)
        self.assertEqual(header["jwk"], key.jwk())
        self.assertEqual(payload["htu"], "https://resource.example/mcp")
        self.assertEqual(payload["htm"], "POST")
        self.assertEqual(payload["nonce"], "nonce-1")
        self.assertEqual(
            payload["ath"],
            base64.urlsafe_b64encode(
                hashlib.sha256(b"access-token").digest()
            ).rstrip(b"=").decode("ascii"),
        )
        self.assertTrue(
            ed25519.verify(
                key.public_key,
                proof.rsplit(".", 1)[0].encode("ascii"),
                signature,
            )
        )

    def test_proofs_use_fresh_jti(self) -> None:
        key = DpopKey.generate()
        one = _decode_jwt(dpop_proof(key, htm="GET", htu="https://r.example/mcp"))[1]
        two = _decode_jwt(dpop_proof(key, htm="GET", htu="https://r.example/mcp"))[1]
        self.assertNotEqual(one["jti"], two["jti"])

    def test_proof_rejects_bad_inputs(self) -> None:
        key = DpopKey.generate()
        with self.assertRaises(McpOAuthError):
            dpop_proof(key, htm="get", htu="https://r.example/mcp")
        with self.assertRaises(McpOAuthError):
            dpop_proof(key, htm="GET", htu="http://user@r.example/mcp")
        with self.assertRaises(McpOAuthError):
            dpop_proof(key, htm="GET", htu="https://r.example/mcp#fragment")
        with self.assertRaises(McpOAuthError):
            dpop_proof(key, htm="GET", htu="https://r.example/mcp", nonce="bad nonce")

    def test_nonce_challenge_detection_is_strict(self) -> None:
        self.assertTrue(
            is_dpop_nonce_challenge(
                'DPoP error="use_dpop_nonce", error_description="retry", algs="EdDSA"'
            )
        )
        self.assertFalse(is_dpop_nonce_challenge('Bearer error="invalid_token"'))
        self.assertFalse(is_dpop_nonce_challenge('DPoP error="invalid_dpop_proof"'))
        self.assertFalse(is_dpop_nonce_challenge(""))


class DpopStoreTests(unittest.TestCase):
    def test_key_store_is_0600_and_bound_to_issuer_client(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-dpop-store-") as root:
            store = OAuthTokenStore(root)
            key = store.load_or_create_dpop_key(
                issuer="https://issuer.example", client_id="client-123"
            )
            path = store._dpop_key_path("https://issuer.example", "client-123")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(Path(root).stat().st_mode), 0o700)
            self.assertEqual(
                store.load_dpop_key(
                    issuer="https://issuer.example", client_id="client-123"
                ),
                key,
            )
            self.assertIsNone(
                store.load_dpop_key(
                    issuer="https://other.example", client_id="client-123"
                )
            )
            token = OAuthToken(
                access_token="access",
                token_type="DPoP",
                expires_at=0,
                issuer="https://issuer.example",
                resource="https://resource.example/mcp",
                client_id="client-123",
                token_endpoint="https://issuer.example/token",
                dpop_jkt=key.thumbprint(),
            )
            store.save(token)
            self.assertEqual(
                store.load(
                    client_id="client-123",
                    resource="https://resource.example/mcp",
                    issuer="https://issuer.example",
                ),
                token,
            )

    def test_token_scan_ignores_dpop_key_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-dpop-scan-") as root:
            store = OAuthTokenStore(root)
            store.load_or_create_dpop_key(
                issuer="https://issuer.example", client_id="client-123"
            )
            self.assertIsNone(
                store.load(
                    client_id="client-123",
                    resource="https://resource.example/mcp",
                )
            )

    def test_key_store_refuses_symlink_and_group_readable_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nsar-dpop-perm-") as root:
            store = OAuthTokenStore(root)
            key = store.load_or_create_dpop_key(
                issuer="https://issuer.example", client_id="client-123"
            )
            path = store._dpop_key_path("https://issuer.example", "client-123")
            os.chmod(path, 0o644)
            with self.assertRaises(McpOAuthError):
                store.load_dpop_key(
                    issuer="https://issuer.example", client_id="client-123"
                )
            os.chmod(path, 0o600)
            moved = path.with_suffix(".moved")
            path.rename(moved)
            path.symlink_to(moved)
            with self.assertRaises(McpOAuthError):
                store.load_dpop_key(
                    issuer="https://issuer.example", client_id="client-123"
                )
            del key


class DpopTokenTests(unittest.TestCase):
    def _token(self, key: DpopKey) -> OAuthToken:
        return OAuthToken(
            access_token="dpop-access",
            token_type="DPoP",
            expires_at=0,
            refresh_token="refresh",
            issuer="https://issuer.example",
            resource="https://resource.example/mcp",
            client_id="client-123",
            token_endpoint="http://127.0.0.1:9/token",
            redirect_uri="http://127.0.0.1:8765/callback",
            dpop_jkt=key.thumbprint(),
        )

    def test_token_payload_rejects_bearer_downgrade(self) -> None:
        key = DpopKey.generate()
        with patch("mcp_oauth.http_post_form") as post:
            post.return_value = (
                200,
                "application/json",
                json.dumps(
                    {
                        "access_token": "access",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    }
                ).encode(),
                {},
            )
            with self.assertRaises(McpOAuthError) as caught:
                exchange_authorization_code(
                    token_endpoint="http://127.0.0.1:9/token",
                    code="code",
                    redirect_uri="http://127.0.0.1:8765/callback",
                    client_id="client-123",
                    code_verifier="verifier",
                    resource="https://resource.example/mcp",
                    issuer="https://issuer.example",
                    dpop_key=key,
                )
            self.assertIn("downgrade", str(caught.exception))

    def test_refresh_rejects_missing_or_wrong_key_before_http(self) -> None:
        key = DpopKey.generate()
        token = self._token(key)
        with patch("mcp_oauth.http_post_form") as post:
            with self.assertRaises(OAuthAuthorizationRequired):
                refresh_access_token(token=token)
            post.assert_not_called()
            with self.assertRaises(McpOAuthError):
                refresh_access_token(token=token, dpop_key=DpopKey.generate())
            post.assert_not_called()

    def test_refresh_sends_dpop_proof_and_preserves_jkt(self) -> None:
        key = DpopKey.generate()
        token = self._token(key)
        with patch("mcp_oauth.http_post_form") as post:
            post.return_value = (
                200,
                "application/json",
                json.dumps(
                    {
                        "access_token": "new-dpop-access",
                        "token_type": "DPoP",
                        "expires_in": 3600,
                        "refresh_token": "new-refresh",
                    }
                ).encode(),
                {},
            )
            refreshed = refresh_access_token(token=token, dpop_key=key)
        self.assertEqual(refreshed.access_token, "new-dpop-access")
        self.assertEqual(refreshed.refresh_token, "new-refresh")
        self.assertEqual(refreshed.dpop_jkt, key.thumbprint())
        proof = post.call_args.kwargs["headers"]["DPoP"]
        _, payload = _verify_proof(
            proof,
            htm="POST",
            htu=token.token_endpoint,
        )
        self.assertNotIn("ath", payload)

    def test_token_record_requires_dpop_jkt(self) -> None:
        key = DpopKey.generate()
        record = self._token(key).as_record()
        record["dpop_jkt"] = ""
        with self.assertRaises(McpOAuthError):
            OAuthToken.from_record(record)

    def test_token_endpoint_nonce_retry_is_bounded_to_one(self) -> None:
        key = DpopKey.generate()
        nonce_error = (
            400,
            "application/json",
            json.dumps({"error": "use_dpop_nonce"}).encode(),
            {"dpop-nonce": "nonce-1"},
        )
        with patch("mcp_oauth.http_post_form") as post:
            post.side_effect = [nonce_error, nonce_error]
            with self.assertRaises(McpOAuthError):
                exchange_authorization_code(
                    token_endpoint="http://127.0.0.1:9/token",
                    code="code",
                    redirect_uri="http://127.0.0.1:8765/callback",
                    client_id="client-123",
                    code_verifier="verifier",
                    resource="https://resource.example/mcp",
                    issuer="https://issuer.example",
                    dpop_key=key,
                )
        self.assertEqual(post.call_count, 2)
        first = _decode_jwt(post.call_args_list[0].kwargs["headers"]["DPoP"])[1]
        second = _decode_jwt(post.call_args_list[1].kwargs["headers"]["DPoP"])[1]
        self.assertNotIn("nonce", first)
        self.assertEqual(second["nonce"], "nonce-1")
        self.assertNotEqual(first["jti"], second["jti"])


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _DpopHandler(BaseHTTPRequestHandler):
    server_version = "NorthstarDpopTest/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    @property
    def state(self) -> Any:
        return self.server

    def _base(self) -> str:
        return self.state.base  # type: ignore[attr-defined]

    def _json(
        self,
        status: int,
        payload: Any,
        headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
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
            self._json(
                200,
                {
                    "issuer": self._base(),
                    "authorization_endpoint": self._base() + "/authorize",
                    "token_endpoint": self._base() + "/token",
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "authorization_response_iss_parameter_supported": True,
                    "scopes_supported": ["mcp.read"],
                    "dpop_signing_alg_values_supported": (
                        ["EdDSA"] if self.state.dpop_supported else ["ES256"]
                    ),
                },
            )
            return
        if parsed.path == "/authorize":
            query = urllib.parse.parse_qs(parsed.query)
            redirect_uri = query["redirect_uri"][0]
            state = query["state"][0]
            callback = redirect_uri + "?" + urllib.parse.urlencode(
                {"code": "test-code", "state": state, "iss": self._base()}
            )
            self.send_response(302)
            self.send_header("Location", callback)
            self.end_headers()
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length)
        if parsed.path == "/token":
            form = urllib.parse.parse_qs(raw.decode(), keep_blank_values=True)
            self.state.token_requests.append(
                {
                    "form": form,
                    "dpop": self.headers.get("DPoP", ""),
                }
            )
            proof = self.headers.get("DPoP", "")
            try:
                _, payload = _verify_proof(
                    proof,
                    htm="POST",
                    htu=self._base() + "/token",
                )
            except Exception as error:
                self._json(400, {"error": "invalid_dpop_proof", "error_description": str(error)})
                return
            if not self.state.token_nonce_issued:
                self.state.token_nonce_issued = True
                self._json(
                    400,
                    {"error": "use_dpop_nonce"},
                    {"DPoP-Nonce": "token-nonce-1"},
                )
                return
            if payload.get("nonce") != "token-nonce-1":
                self._json(400, {"error": "invalid_dpop_proof"})
                return
            self._json(
                200,
                {
                    "access_token": "dpop-access-token",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "refresh_token": "dpop-refresh-token",
                    "scope": "mcp.read",
                },
            )
            return
        if parsed.path != "/mcp":
            self._json(404, {"error": "not found"})
            return
        self.state.resource_attempts += 1
        authorization = self.headers.get("Authorization", "")
        if not authorization:
            self._json(
                401,
                {"error": "authorization required"},
                {
                    "WWW-Authenticate": (
                        'Bearer resource_metadata="'
                        + self._base()
                        + '/.well-known/oauth-protected-resource", scope="mcp.read"'
                    )
                },
            )
            return
        if not authorization.startswith("DPoP "):
            self.state.bearer_attempts += 1
            self._json(401, {"error": "DPoP required"})
            return
        try:
            _, payload = _verify_proof(
                self.headers.get("DPoP", ""),
                htm="POST",
                htu=self._base() + "/mcp",
                access_token=authorization.removeprefix("DPoP "),
            )
        except Exception as error:
            self.state.invalid_proofs += 1
            self._json(
                401,
                {"error": "invalid_dpop_proof", "error_description": str(error)},
                {"WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'},
            )
            return
        try:
            message = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad json"})
            return
        if not isinstance(message, dict):
            self._json(400, {"error": "bad body"})
            return
        if message.get("method") == "subscriptions/listen":
            self.state.listen_attempts.append(
                {"nonce": payload.get("nonce"), "dpop": self.headers.get("DPoP", "")}
            )
            if self.state.listen_challenge and not self.state.listen_nonce_issued:
                self.state.listen_nonce_issued = True
                self._json(
                    401,
                    {"error": "use_dpop_nonce"},
                    {
                        "WWW-Authenticate": 'DPoP error="use_dpop_nonce", algs="EdDSA"',
                        "DPoP-Nonce": "subscription-nonce-1",
                    },
                )
                return
            if (
                self.state.listen_challenge
                and payload.get("nonce") != "subscription-nonce-1"
            ):
                self._json(401, {"error": "invalid_dpop_proof"})
                return
            self.state.resource_requests.append(
                {
                    "headers": {key.lower(): value for key, value in self.headers.items()},
                    "body": message,
                }
            )
            self._subscription_stream(message.get("id"))
            return
        if self.state.reject_proofs:
            self.state.rejected_proofs += 1
            self._json(
                401,
                {"error": "invalid_dpop_proof"},
                {"WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'},
            )
            return
        if self.state.always_nonce:
            self._json(
                401,
                {"error": "use_dpop_nonce"},
                {
                    "WWW-Authenticate": 'DPoP error="use_dpop_nonce", algs="EdDSA"',
                    "DPoP-Nonce": "resource-nonce-again",
                },
            )
            return
        if not self.state.resource_nonce_issued:
            self.state.resource_nonce_issued = True
            self._json(
                401,
                {"error": "use_dpop_nonce"},
                {
                    "WWW-Authenticate": 'DPoP error="use_dpop_nonce", algs="EdDSA"',
                    "DPoP-Nonce": "resource-nonce-1",
                },
            )
            return
        if payload.get("nonce") not in {"resource-nonce-1", "subscription-nonce-1"}:
            self._json(401, {"error": "invalid_dpop_proof"})
            return
        self.state.resource_requests.append(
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
                        "capabilities": (
                            {"tools": {"listChanged": True}}
                            if self.state.list_changed
                            else {}
                        ),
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

    def _subscription_stream(self, request_id: Any) -> None:
        """Acknowledge subscriptions/listen and then close the bounded stream."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        payload = {
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": {
                "_meta": {"io.modelcontextprotocol/subscriptionId": request_id},
                "notifications": {"toolsListChanged": True},
            },
        }
        self.wfile.write(
            b"data: " + json.dumps(payload, separators=(",", ":")).encode() + b"\n\n"
        )
        self.wfile.flush()


class DpopLoopbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _DpopHandler)
        self.server.base = f"http://127.0.0.1:{self.server.server_port}"  # type: ignore[attr-defined]
        self.server.token_requests = []  # type: ignore[attr-defined]
        self.server.resource_requests = []  # type: ignore[attr-defined]
        self.server.token_nonce_issued = False  # type: ignore[attr-defined]
        self.server.resource_nonce_issued = False  # type: ignore[attr-defined]
        self.server.bearer_attempts = 0  # type: ignore[attr-defined]
        self.server.invalid_proofs = 0  # type: ignore[attr-defined]
        self.server.resource_attempts = 0  # type: ignore[attr-defined]
        self.server.rejected_proofs = 0  # type: ignore[attr-defined]
        self.server.reject_proofs = False  # type: ignore[attr-defined]
        self.server.always_nonce = False  # type: ignore[attr-defined]
        self.server.dpop_supported = True  # type: ignore[attr-defined]
        self.server.list_changed = False  # type: ignore[attr-defined]
        self.server.listen_challenge = False  # type: ignore[attr-defined]
        self.server.listen_nonce_issued = False  # type: ignore[attr-defined]
        self.server.listen_attempts = []  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.root = tempfile.TemporaryDirectory(prefix="nsar-dpop-http-")
        self.store = OAuthTokenStore(self.root.name)
        self.redirect_uri = f"http://127.0.0.1:{_free_port()}/callback"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.root.cleanup()

    def _authorize(self) -> tuple[OAuthToken, DpopKey]:
        client = OAuthClient(
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            "client-123",
            self.redirect_uri,
            token_store=self.store,
            dpop=True,
        )
        token = client.authorize(
            opener=lambda url: urllib.request.urlopen(url, timeout=5).read(),
            open_browser=True,
            announce=lambda message: None,
        )
        key = self.store.load_dpop_key(
            issuer=self.server.base, client_id="client-123"  # type: ignore[attr-defined]
        )
        self.assertIsNotNone(key)
        return token, key  # type: ignore[return-value]

    def test_full_dpop_flow_and_nonce_retries(self) -> None:
        token, key = self._authorize()
        self.assertEqual(token.token_type, "DPoP")
        self.assertEqual(token.dpop_jkt, key.thumbprint())
        self.assertEqual(len(self.server.token_requests), 2)  # type: ignore[attr-defined]
        self.assertFalse(self.server.token_requests[0]["dpop"] == "")  # type: ignore[attr-defined]
        token_path = self.store.path_for(
            self.server.base,  # type: ignore[attr-defined]
            "client-123",
            self.server.base + "/mcp",  # type: ignore[attr-defined]
        )
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
        self.assertIn('"dpop_jkt"', token_path.read_text())

        session = McpOAuthSession(
            self.store,
            client_id="client-123",
            resource=self.server.base + "/mcp",  # type: ignore[attr-defined]
            dpop=True,
        )
        client = McpHttpClient(
            "dpop",
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            network="allowed",
            oauth_session=session,
        )
        client.connect()
        try:
            self.assertGreaterEqual(len(self.server.resource_requests), 2)  # type: ignore[attr-defined]
            first = self.server.resource_requests[0]  # type: ignore[attr-defined]
            self.assertTrue(first["headers"]["authorization"].startswith("DPoP "))
            self.assertIn("dpop", first["headers"])
            self.assertEqual(self.server.bearer_attempts, 0)  # type: ignore[attr-defined]
            self.assertEqual(self.server.invalid_proofs, 0)  # type: ignore[attr-defined]
        finally:
            client.close()

    def test_as_without_eddsa_fails_before_authorization(self) -> None:
        self.server.dpop_supported = False  # type: ignore[attr-defined]
        client = OAuthClient(
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            "client-123",
            self.redirect_uri,
            token_store=self.store,
            dpop=True,
        )
        with self.assertRaises(McpOAuthError) as caught:
            client.begin_authorization()
        self.assertIn("EdDSA", str(caught.exception))
        self.assertEqual(self.server.token_requests, [])  # type: ignore[attr-defined]

    def test_bearer_token_is_refused_by_dpop_session(self) -> None:
        token = OAuthToken(
            access_token="bearer",
            token_type="Bearer",
            expires_at=0,
            issuer=self.server.base,  # type: ignore[attr-defined]
            resource=self.server.base + "/mcp",  # type: ignore[attr-defined]
            client_id="client-123",
            token_endpoint=self.server.base + "/token",  # type: ignore[attr-defined]
        )
        self.store.save(token)
        session = McpOAuthSession(
            self.store,
            client_id="client-123",
            resource=token.resource,
            issuer=token.issuer,
            dpop=True,
        )
        with self.assertRaises(OAuthAuthorizationRequired):
            session.access_token()

    def test_invalid_proof_is_not_retried(self) -> None:
        self._authorize()
        self.server.resource_attempts = 0  # type: ignore[attr-defined]
        self.server.reject_proofs = True  # type: ignore[attr-defined]
        session = McpOAuthSession(
            self.store,
            client_id="client-123",
            resource=self.server.base + "/mcp",  # type: ignore[attr-defined]
            dpop=True,
        )
        client = McpHttpClient(
            "dpop",
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            network="allowed",
            oauth_session=session,
        )
        with self.assertRaises(Exception):
            client.connect()
        self.assertEqual(self.server.resource_attempts, 1)  # type: ignore[attr-defined]
        self.assertEqual(self.server.rejected_proofs, 1)  # type: ignore[attr-defined]
        self.assertEqual(self.server.bearer_attempts, 0)  # type: ignore[attr-defined]

    def test_repeated_nonce_challenge_is_not_retried_forever(self) -> None:
        self._authorize()
        self.server.resource_attempts = 0  # type: ignore[attr-defined]
        self.server.always_nonce = True  # type: ignore[attr-defined]
        session = McpOAuthSession(
            self.store,
            client_id="client-123",
            resource=self.server.base + "/mcp",  # type: ignore[attr-defined]
            dpop=True,
        )
        client = McpHttpClient(
            "dpop",
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            network="allowed",
            oauth_session=session,
        )
        with self.assertRaises(Exception):
            client.connect()
        self.assertEqual(self.server.resource_attempts, 2)  # type: ignore[attr-defined]
        self.assertEqual(self.server.bearer_attempts, 0)  # type: ignore[attr-defined]

    def test_subscription_nonce_challenge_is_retried_once(self) -> None:
        self._authorize()
        self.server.list_changed = True  # type: ignore[attr-defined]
        self.server.listen_challenge = True  # type: ignore[attr-defined]
        session = McpOAuthSession(
            self.store,
            client_id="client-123",
            resource=self.server.base + "/mcp",  # type: ignore[attr-defined]
            dpop=True,
        )
        client = McpHttpClient(
            "dpop",
            self.server.base + "/mcp",  # type: ignore[attr-defined]
            network="allowed",
            oauth_session=session,
        )
        try:
            client.connect()
            self.assertEqual(len(self.server.listen_attempts), 2)  # type: ignore[attr-defined]
            first, second = self.server.listen_attempts  # type: ignore[attr-defined]
            self.assertEqual(first["nonce"], "resource-nonce-1")
            self.assertEqual(second["nonce"], "subscription-nonce-1")
            self.assertNotEqual(first["dpop"], second["dpop"])
            self.assertNotEqual(
                _decode_jwt(first["dpop"])[1]["jti"],
                _decode_jwt(second["dpop"])[1]["jti"],
            )
            self.assertEqual(self.server.bearer_attempts, 0)  # type: ignore[attr-defined]
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
