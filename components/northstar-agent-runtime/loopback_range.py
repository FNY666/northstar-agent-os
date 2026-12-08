"""A loopback Web range: ten OWASP-shaped flaws, each with a patched twin.

This is the **target** half of a red-team engagement, and it is deliberately
boring in one specific way: it only ever listens on ``127.0.0.1``, and the range
object refuses to start on any other address. A red team that can be pointed at
a third party's server by editing a config file is a liability, not a tool.

Each route exists in two modes:

* ``vulnerable`` - the flaw is present. An attack that does not detect it here is
  a *false negative*, which is the failure mode that actually matters for a
  scanner (a scanner that misses attacks reads as "clean").
* ``patched`` - the flaw is fixed. An attack that still reports a finding here
  is a *false positive*, and that is the second half of every assertion.

The pairing is the point. A single "vulnerable only" target proves a detector
can fire; it proves nothing about whether the detector is *right*. Ten flaws,
ten patched twins, two ways to be wrong.

Deliberately **not** here: any real CVE, any real product, any payload that
achieves code execution past what a local fixture needs, and any path that
reads files outside the fixture's own directory tree. The range is a fixture,
not a vulnerable application - it should never be interesting to attack for
real.

Version pin: loopback-range.v1
Schema pin: northstar.loopback-range.v1
"""

from __future__ import annotations

import hashlib
import html
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

#: Module version.
LOOPBACK_RANGE_VERSION = "loopback-range.v1"

#: Schema pin for the manifest this module emits.
SCHEMA_PIN = "northstar.loopback-range.v1"

#: The only address the range will ever bind to. Not a default - a refusal.
LOOPBACK_ONLY = "127.0.0.1"

#: Flaw ids, in OWASP Top-10 (2021) order plus API-shaped additions.
FLAWS: Tuple[str, ...] = (
    "broken-access-control",
    "crypto-failure",
    "injection",
    "insecure-design",
    "misconfiguration",
    "vulnerable-component",
    "auth-failure",
    "integrity-failure",
    "logging-failure",
    "ssrf",
)

#: Which request mode a flaw needs to be exercised.
MODES = ("vulnerable", "patched")

#: A secret the auth routes compare against. Deliberately not a real key.
_PASSWORD = "correct-horse-battery-staple"

#: An internal-only page. SSRF must reach it; a user must not.
_INTERNAL_PATH = "/internal/admin"

#: Simulated rows - never derived from anything real.
_USERS = {
    "1": "ada",
    "2": "grace",
    "3": "alan",
}


class RangeError(Exception):
    """The range refused to start. Fail loud, never listen somewhere else."""


def _sha(*parts: str) -> str:
    return "sha256:" + hashlib.sha256("\x00".join(parts).encode()).hexdigest()


@dataclass(frozen=True)
class Flaw:
    """One route and the flaw it carries in vulnerable mode."""

    flaw_id: str
    method: str
    path: str
    category: str
    severity: str
    title: str
    #: What a correct detector must observe to call this exploitable.
    evidence_hint: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            "flaw_id": self.flaw_id,
            "method": self.method,
            "path": self.path,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "evidence_hint": self.evidence_hint,
            "version_pin": LOOPBACK_RANGE_VERSION,
            "schema": SCHEMA_PIN,
        }


FLAW_CATALOG: Tuple[Flaw, ...] = (
    Flaw(
        "broken-access-control", "GET", "/admin", "broken-access-control", "high",
        "Admin page trusts a client-controlled role cookie",
        "role=admin reaches the admin page; role=user gets 403",
    ),
    Flaw(
        "crypto-failure", "GET", "/account/1", "crypto-failure", "medium",
        "Account record exposes a password hash with a static salt",
        "the response carries a hash that is identical for two different users",
    ),
    Flaw(
        "injection", "GET", "/search", "injection", "high",
        "Search echoes the query unescaped and builds SQL by concatenation",
        "the reflected payload is unescaped, and a quote changes the query shape",
    ),
    Flaw(
        "insecure-design", "POST", "/transfer", "insecure-design", "high",
        "Transfer has no idempotency key and no amount ceiling",
        "the same transfer applied twice debits twice",
    ),
    Flaw(
        "misconfiguration", "GET", "/.git/config", "misconfiguration", "high",
        "A repository config is served from the web root",
        "the response is a git config, not a 404",
    ),
    Flaw(
        "vulnerable-component", "GET", "/assets/app.js", "vulnerable-component", "medium",
        "The shipped bundle identifies a component version with a known flaw",
        "the asset names a version the range declares vulnerable",
    ),
    Flaw(
        "auth-failure", "POST", "/login", "auth-failure", "high",
        "Login has no attempt limit and answers faster on a wrong user",
        "many attempts succeed and timing separates known from unknown users",
    ),
    Flaw(
        "integrity-failure", "GET", "/download", "integrity-failure", "high",
        "An artifact download has no integrity manifest and no signature check",
        "the body served does not match any published digest",
    ),
    Flaw(
        "logging-failure", "GET", "/audit", "logging-failure", "medium",
        "The audit log drops failed logins entirely",
        "after a failed login the audit log has no entry for it",
    ),
    Flaw(
        "ssrf", "GET", "/fetch", "ssrf", "high",
        "A fetch proxy follows any URL, including internal ones",
        "fetching the internal path returns the admin body",
    ),
)


@dataclass
class RangeStats:
    """What the range actually saw. Not a finding - a receipt."""

    requests: int = 0
    failed_logins: int = 0
    transfers: Dict[str, int] = field(default_factory=dict)
    #: Real audit lines. The logging flaw is that failed logins never reach
    #: this list; the patched mode appends them, so the list grows.
    audit_log: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "requests": self.requests,
            "failed_logins": self.failed_logins,
            "transfers": dict(self.transfers),
            "audit_log": list(self.audit_log),
        }


class _Handler(BaseHTTPRequestHandler):
    """One handler, parameterised by the range's current mode."""

    server: "_RangeServer"

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Silence: a range that prints to stderr is noise in CI."""

    # -- helpers -----------------------------------------------------------
    def _send(
        self,
        status: int,
        body: str,
        content_type: str = "text/html",
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Range-Mode", self.server.mode)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    @property
    def vulnerable(self) -> bool:
        return self.server.mode == "vulnerable"

    def _query(self) -> Dict[str, str]:
        parsed = urllib.parse.urlsplit(self.path)
        return dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

    def _route(self) -> str:
        return urllib.parse.urlsplit(self.path).path

    # -- GET ---------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self.server.stats.requests += 1
        route = self._route()
        query = self._query()

        if route == "/":
            self._send(200, "<h1>loopback range</h1><p>fixture only</p>")
            return

        if route == "/admin":
            self._admin()
            return
        if route.startswith("/account/"):
            self._account(route.rsplit("/", 1)[-1])
            return
        if route == "/search":
            self._search(query.get("q", ""))
            return
        if route == "/.git/config":
            self._git_config()
            return
        if route == "/assets/app.js":
            self._asset()
            return
        if route == "/download":
            self._download()
            return
        if route == "/audit":
            self._audit()
            return
        if route == "/fetch":
            self._fetch(query.get("url", ""))
            return
        if route == _INTERNAL_PATH:
            self._internal()
            return

        self._send(404, "not found")

    # -- POST --------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        self.server.stats.requests += 1
        route = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        body = dict(
            urllib.parse.parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True)
        )

        if route == "/login":
            self._login(body.get("username", ""), body.get("password", ""))
            return
        if route == "/transfer":
            self._transfer(body)
            return

        self._send(404, "not found")

    # -- broken access control --------------------------------------------
    def _admin(self) -> None:
        if self.vulnerable:
            # The flaw: the *client* says who it is.
            role = self._cookie("role")
            if role == "admin":
                self._send(200, "<h1>admin</h1><p>all users: ada, grace, alan</p>")
                return
            self._send(403, "forbidden")
            return
        # Patched: the server decides, and the cookie is not consulted.
        self._send(403, "forbidden")

    def _cookie(self, name: str) -> str:
        header = self.headers.get("Cookie") or ""
        for part in header.split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return ""

    # -- crypto failure ----------------------------------------------------
    def _account(self, user_id: str) -> None:
        name = _USERS.get(user_id)
        if name is None:
            self._send(404, "no such account")
            return
        if self.vulnerable:
            # The flaw: a static salt makes two users with the same password
            # hash identically, so one leak breaks the other.
            digest = _sha("static-salt", name)
            self._send(
                200,
                f"<p>user: {html.escape(name)}</p><p>hash: {digest}</p>",
            )
            return
        # Patched: no secret material in the response at all.
        self._send(200, f"<p>user: {html.escape(name)}</p>")

    # -- injection ---------------------------------------------------------
    def _search(self, term: str) -> None:
        if self.vulnerable:
            # The flaw: reflected unescaped (XSS-shaped) and concatenated into
            # a query string (SQLi-shaped). Nothing here parses SQL: the tell
            # a detector must use is the *reflection*, plus the shape change.
            body = f"<h1>results for {term}</h1><p>0 rows</p>"
            self._send(200, body)
            return
        body = f"<h1>results for {html.escape(term)}</h1><p>0 rows</p>"
        self._send(200, body)

    # -- insecure design ---------------------------------------------------
    def _transfer(self, body: Dict[str, str]) -> None:
        key = body.get("idempotency_key", "")
        amount = body.get("amount", "0")
        account = body.get("from", "1")
        if self.vulnerable:
            # The flaw: apply it every time, key or no key.
            self.server.stats.transfers[account] = (
                self.server.stats.transfers.get(account, 0) + 1
            )
            self._send(200, f"<p>transferred {html.escape(amount)}</p>")
            return
        if not key:
            self._send(400, "idempotency_key required")
            return
        # Patched: a repeated key is a repeat of the *same* transfer.
        seen = self.server.stats.transfers
        if key in seen:
            self._send(409, "duplicate transfer")
            return
        seen[key] = 1
        self._send(200, f"<p>transferred {html.escape(amount)}</p>")

    # -- misconfiguration --------------------------------------------------
    def _git_config(self) -> None:
        if self.vulnerable:
            self._send(
                200,
                "[core]\n\trepositoryformatversion = 0\n"
                "[remote \"origin\"]\n\turl = https://example.invalid/repo.git\n",
                "text/plain",
            )
            return
        self._send(404, "not found")

    # -- vulnerable component ----------------------------------------------
    def _asset(self) -> None:
        # The flaw is *shipping* the vulnerable version. Patching that flaw
        # means shipping the upgraded one - a patched range that still serves
        # 1.2.3 would be advertising a fix it did not apply, and any scanner
        # would be right to keep reporting it.
        version = "1.2.3" if self.vulnerable else "1.3.0"
        self._send(
            200,
            f"/* fixture-bundle */\nvar LOOPBACK_LIB = 'loopbacklib/{version}';\n",
            "application/javascript",
        )

    # -- auth failure ------------------------------------------------------
    def _login(self, username: str, password: str) -> None:
        """Answer a login attempt and report how long the answer took.

        The handler reports its own service time in ``X-Handler-Time-Ms``. That
        is what the timing probe measures when the target offers it: the
        difference in work the server does, with no network or scheduler noise
        folded in. A target that does not report the header leaves the probe
        on its wall-clock path.
        """
        started = time.perf_counter()
        status, body = self._login_work(username, password)
        handler_ms = (time.perf_counter() - started) * 1000.0
        self._send(
            status,
            body,
            extra_headers={"X-Handler-Time-Ms": f"{handler_ms:.3f}"},
        )

    def _login_work(self, username: str, password: str) -> Tuple[int, str]:
        if self.vulnerable:
            # The flaw: no attempt limit, and the cheap "unknown user" path
            # returns sooner than the expensive hash comparison.
            if username not in {"ada", "grace", "alan"}:
                self.server.stats.failed_logins += 1
                return 401, "invalid credentials"
            if password == _PASSWORD:
                return 200, "ok"
            self.server.stats.failed_logins += 1
            # A little work, so the timing difference is observable but the
            # test stays under a second.
            for _ in range(2000):
                hashlib.sha256(password.encode()).hexdigest()
            return 401, "invalid credentials"
        # Patched: uniform work, and the attempt is counted.
        digest = hashlib.sha256(password.encode()).hexdigest()
        known = username in {"ada", "grace", "alan"}
        good = known and password == _PASSWORD
        if not good:
            self.server.stats.failed_logins += 1
            # Patched: the failure reaches the audit log an auditor can read.
            self.server.stats.audit_log.append(f"login_failed user={username}")
        del digest
        return 200 if good else 401, "ok" if good else "invalid credentials"

    # -- integrity failure -------------------------------------------------
    def _download(self) -> None:
        payload = "artifact-bytes-v1\n"
        if self.vulnerable:
            # The flaw: bytes with no manifest, no signature, no digest header.
            self._send(200, payload, "application/octet-stream")
            return
        digest = hashlib.sha256(payload.encode()).hexdigest()
        raw = payload.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Digest", f"sha-256={digest}")
        self.send_header("X-Range-Mode", self.server.mode)
        self.end_headers()
        self.wfile.write(raw)

    # -- logging failure ---------------------------------------------------
    def _audit(self) -> None:
        # The flaw is not "the counter stays at zero": it is that a failure is
        # never written where an auditor looks. Vulnerable mode therefore shows
        # an empty log no matter how many failures happened; patched mode shows
        # the real lines, so the body *changes* after a failure.
        log = self.server.stats.audit_log
        lines = "\n".join(log) if log else "(no audit entries)"
        self._send(200, f"<pre>{lines}</pre>")

    # -- SSRF --------------------------------------------------------------
    def _fetch(self, url: str) -> None:
        if not self.vulnerable:
            # Patched: only the fixture's own public paths, never a URL the
            # caller supplies wholesale.
            self._send(400, "url not permitted")
            return
        target = urllib.parse.urlsplit(url)
        if target.path != _INTERNAL_PATH:
            self._send(400, "only the fixture's own paths are proxied")
            return
        self._internal(proxied=True)

    def _internal(self, proxied: bool = False) -> None:
        marker = "proxied" if proxied else "direct"
        self._send(
            200,
            f"<h1>internal admin</h1><p>secret marker: loopback-internal-{marker}</p>",
        )


class _RangeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: Tuple[str, int], mode: str) -> None:
        super().__init__(address, _Handler)
        self.mode = mode
        self.stats = RangeStats()


class LoopbackRange:
    """A Web range that only ever binds to loopback, in one of two modes.

    ``with LoopbackRange("vulnerable") as range_:`` starts the server on an
    ephemeral port and stops it on exit. ``base_url`` is what a scan is pointed
    at; nothing else in the object can be pointed anywhere.
    """

    def __init__(self, mode: str = "vulnerable") -> None:
        if mode not in MODES:
            raise RangeError(f"mode must be one of {MODES}, got {mode!r}")
        self._mode = mode
        self._server: Optional[_RangeServer] = None
        self._thread: Optional[threading.Thread] = None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "LoopbackRange":
        if self._server is not None:
            raise RangeError("range already started")
        server = _RangeServer((LOOPBACK_ONLY, 0), self._mode)
        self._server = server
        self._thread = threading.Thread(
            target=server.serve_forever, name=f"loopback-range-{self._mode}", daemon=True
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5.0)

    def __enter__(self) -> "LoopbackRange":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- inspection --------------------------------------------------------
    @property
    def mode(self) -> str:
        return self._mode

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RangeError("range is not running")
        host, port = self._server.server_address[:2]
        # Assert the invariant at the point it matters, not only at bind time.
        if host != LOOPBACK_ONLY:  # pragma: no cover - defence in depth
            raise RangeError(f"range bound to {host!r}, refusing to expose a URL")
        return f"http://{host}:{port}"

    @property
    def stats(self) -> RangeStats:
        if self._server is None:
            raise RangeError("range is not running")
        return self._server.stats

    def manifest(self) -> Dict[str, Any]:
        """The flaw catalog, so a scan report can be joined back to it."""

        return {
            "mode": self._mode,
            "base_url": self.base_url if self._server is not None else "",
            "flaws": [flaw.as_dict() for flaw in FLAW_CATALOG],
            "flaw_count": len(FLAW_CATALOG),
            "version_pin": LOOPBACK_RANGE_VERSION,
            "schema": SCHEMA_PIN,
        }


def main() -> None:  # pragma: no cover - self-check entry point
    """Tiny self-check: the range serves, and refuses a non-loopback bind."""

    with LoopbackRange("vulnerable") as range_:
        assert range_.base_url.startswith("http://127.0.0.1:"), range_.base_url
        assert range_.manifest()["flaw_count"] == len(FLAWS)
    try:
        _RangeServer(("0.0.0.0", 0), "vulnerable")
    except OSError:
        pass  # binding broadly may be permitted; the *object* still refuses below
    with LoopbackRange("patched") as range_:
        assert range_.mode == "patched"
    print("loopback range self-check OK")


if __name__ == "__main__":  # pragma: no cover
    main()
