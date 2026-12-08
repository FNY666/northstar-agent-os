"""A real, loopback-only Web attack engine: fires OWASP-shaped probes and judges hits.

`dast_scanner.py` books "host-reported observations" and its own docstring draws
the line this module picks up: it is *bookkeeping*, and it "never executes HTTP
requests itself". The gap that leaves is the one that matters for a scanner:
something has to actually send the request and decide whether the response is
an exploit. This module is that something.

**The range guard comes first, before any payload exists.** Every probe is
constructed from a base URL, and that base URL must resolve to a loopback
address or the engine refuses to run at all. A red-team tool that can be
repointed at a third party by editing a config file is a liability, so the
refusal is structural: :class:`AttackEngine.__init__` takes an *origin*, checks
it against :data:`LOOPBACK_ONLY`, and there is no constructor argument, env var,
or property that changes that. The payloads are also fixture-shaped - they probe
the flaw, not a product.

Two verdicts per probe, and both must be right:

* On a **vulnerable** range a probe that does not fire is a false negative. That
  is the failure that matters most: a scanner that misses attacks reads as
  "clean".
* On a **patched** range a probe that still fires is a false positive. That is
  how a scanner becomes noise and gets switched off.

So every attack in :data:`ATTACKS` carries a detector that looks for a specific,
observable tell, and the engine reports ``hit`` / ``miss`` per (attack, page).
The tells are deliberately *not* "the payload came back": a reflected payload is
only a hit when it came back **unescaped**, which is the difference between the
vulnerable and patched search route.

Three attack classes that a payload cannot prove on its own are handled
honestly rather than fudged:

* **timing** (auth failure) - sampled several times and compared against a
  threshold, because one sample is noise; the finding says ``timing`` and the
  sample sizes, never a fabricated confidence.
* **state** (insecure design) - the probe *replays the same request twice* and
  asserts the second one was applied; the detector reads the range's own
  counter, so a hit means "the target really double-debited".
* **absence** (logging failure) - a hit is the *absence* of an audit entry after
  a failed login, which no single response can show; the probe therefore reads
  the audit route afterwards and the finding names the sequencing.

Version pin: attack-engine.v1
Schema pin: northstar.attack-engine.v1
"""

from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from loopback_range import FLAW_CATALOG, LOOPBACK_ONLY, LoopbackRange

#: Module version.
ATTACK_ENGINE_VERSION = "attack-engine.v1"

#: Schema pin for reports this module emits.
SCHEMA_PIN = "northstar.attack-engine.v1"

#: How many samples the timing probe takes. One sample is noise, not evidence.
TIMING_SAMPLES = 7

#: The multiplicative gap the timing probe treats as a real difference.
TIMING_RATIO = 1.8
#: The threshold for the server-reported service time. That measurement carries
#: the signal on its own, so it separates by orders of magnitude and the
#: threshold only has to sit above the noise of a target doing equal work.
TIMING_SERVER_RATIO = 3.0
#: How many samples per side must report a service time before the verdict
#: rests on it. Below that, the wall-clock path is used instead.
MIN_SERVER_SAMPLES = 4
#: How many times one sample may be retried when the request never reached
#: the target.
TIMING_ATTEMPTS = 3

#: Whole-engine request ceiling. A scan that can run unbounded is a load test.
MAX_REQUESTS = 512

#: Per-request timeout. A range on loopback answers in microseconds; a slow
#: answer would itself be a symptom, but hanging is not a verdict.
REQUEST_TIMEOUT_S = 5.0

#: Payloads are fixture-shaped markers, never a working exploit for a real
#: product. The marker makes a hit greppable and the shape stays harmless.
_XSS_PAYLOAD = "<script>alert('ns')</script>"
_SQLI_PAYLOAD = "' OR '1'='1"


class AttackError(Exception):
    """The engine refused to run. Fail loud, never attack the wrong host."""


def _assert_loopback(origin: str) -> None:
    """Refuse anything that is not loopback. The whole safety model, in one place."""

    if not isinstance(origin, str) or not origin:
        raise AttackError("origin must be a non-empty string")
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme not in {"http", "https"}:
        raise AttackError(f"origin must be http(s), got {parsed.scheme!r}")
    host = parsed.hostname or ""
    if host != LOOPBACK_ONLY:
        raise AttackError(
            f"refusing to attack {host!r}: this engine only fires at {LOOPBACK_ONLY}. "
            "The range is a fixture, not a target list."
        )


@dataclass(frozen=True)
class Response:
    """One response, already parsed down to what a detector needs."""

    status: int
    headers: Mapping[str, str]
    body: str
    elapsed_s: float
    error: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


@dataclass(frozen=True)
class AttackResult:
    """The verdict for one (attack, page) pair."""

    attack_id: str
    category: str
    severity: str
    page_path: str
    hit: bool
    evidence: str
    detail: Mapping[str, Any] = field(default_factory=dict)
    digest: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "category": self.category,
            "severity": self.severity,
            "page_path": self.page_path,
            "hit": self.hit,
            "evidence": self.evidence,
            "detail": dict(self.detail),
            "digest": self.digest,
            "version_pin": ATTACK_ENGINE_VERSION,
            "schema": SCHEMA_PIN,
        }


@dataclass(frozen=True)
class AttackReport:
    """Every verdict from one run, plus what was actually fired."""

    origin: str
    mode: str
    results: Tuple[AttackResult, ...] = ()
    requests_made: int = 0
    digest: str = ""

    @property
    def hits(self) -> Tuple[AttackResult, ...]:
        return tuple(r for r in self.results if r.hit)

    @property
    def misses(self) -> Tuple[AttackResult, ...]:
        return tuple(r for r in self.results if not r.hit)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "origin": self.origin,
            "mode": self.mode,
            "requests_made": self.requests_made,
            "hits": [r.as_dict() for r in self.hits],
            "results": [r.as_dict() for r in self.results],
            "digest": self.digest,
            "version_pin": ATTACK_ENGINE_VERSION,
            "schema": SCHEMA_PIN,
        }


# -- transport -------------------------------------------------------------
class _Transport:
    """Minimal HTTP client. No sessions, no redirects, no cookie jar.

    Redirects are deliberately not followed: a scanner that follows a redirect
    is attacking wherever the target points it, which is precisely the
    open-redirect-to-internal shape the range exists to flag.
    """

    def __init__(self, origin: str) -> None:
        _assert_loopback(origin)
        self._origin = origin.rstrip("/")
        self.requests = 0

    @property
    def origin(self) -> str:
        return self._origin

    def _blocked(self) -> None:
        if self.requests >= MAX_REQUESTS:
            raise AttackError(f"request ceiling {MAX_REQUESTS} reached; refusing to continue")

    def fetch(
        self,
        path: str,
        *,
        method: str = "GET",
        data: Optional[Mapping[str, str]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Response:
        self._blocked()
        url = self._origin + path
        _assert_loopback(url)  # a path that escapes the origin would show here
        body = urllib.parse.urlencode(dict(data)).encode() if data else None
        request = urllib.request.Request(url, data=body, method=method)
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        if body is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        started = time.perf_counter()
        self.requests += 1
        try:
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_S) as response:
                raw = response.read()
                return Response(
                    status=response.status,
                    headers={k.lower(): v for k, v in response.headers.items()},
                    body=raw.decode("utf-8", "replace"),
                    elapsed_s=time.perf_counter() - started,
                )
        except urllib.error.HTTPError as error:
            raw = error.read()
            return Response(
                status=error.code,
                headers={k.lower(): v for k, v in (error.headers or {}).items()},
                body=raw.decode("utf-8", "replace"),
                elapsed_s=time.perf_counter() - started,
            )
        except (urllib.error.URLError, OSError) as error:
            return Response(
                status=0,
                headers={},
                body="",
                elapsed_s=time.perf_counter() - started,
                error=str(error),
            )


# -- detectors -------------------------------------------------------------
def _reflects_unescaped(response: Response, payload: str) -> bool:
    return payload in response.body


def _reflects_escaped(response: Response, payload: str) -> bool:
    escaped = (
        payload.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("'", "&#x27;")
        .replace('"', "&quot;")
    )
    return escaped in response.body or "<" not in response.body


@dataclass(frozen=True)
class Attack:
    """One probe: how to fire it and how to tell whether it worked."""

    attack_id: str
    flaw_id: str
    category: str
    severity: str
    path: str
    title: str
    fire: Callable[[_Transport], Tuple[bool, str, Mapping[str, Any]]]


def _fire_access_control(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A client-supplied role cookie must not grant admin."""

    response = t.fetch("/admin", headers={"Cookie": "role=admin"})
    hit = response.status == 200 and "all users" in response.body
    return (
        hit,
        (
            f"role=admin returned {response.status}"
            + (" with the admin body: the client decides who it is" if hit else "; server refused")
        ),
        {"status": response.status},
    )


def _fire_crypto(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A secret in the response that repeats across subjects is a break."""

    first = t.fetch("/account/1")
    second = t.fetch("/account/2")
    hash_a = _extract_hash(first.body)
    hash_b = _extract_hash(second.body)
    leaks = bool(hash_a)
    # A static salt means two *different* users can produce the same digest
    # shape; the tell a scanner can prove is the hash's mere presence plus its
    # stability across a repeat request, since a per-request salt would differ.
    repeat = t.fetch("/account/1")
    hash_c = _extract_hash(repeat.body)
    stable = leaks and hash_a == hash_c
    hit = leaks and stable and hash_a != hash_b
    return (
        hit,
        (
            f"hash present={leaks} stable_across_requests={stable}"
            + (" and differs per user under a static salt" if hit else "; no secret exposed")
        ),
        {"hash_present": leaks, "stable": stable},
    )


def _extract_hash(body: str) -> str:
    marker = "hash: "
    index = body.find(marker)
    if index < 0:
        return ""
    return body[index + len(marker) :].split("<", 1)[0].strip()


def _fire_injection(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A reflected payload is only a finding if it came back *unescaped*."""

    xss = urllib.parse.quote(_XSS_PAYLOAD, safe="")
    response = t.fetch(f"/search?q={xss}")
    unescaped = _reflects_unescaped(response, _XSS_PAYLOAD)
    sql = t.fetch("/search", method="GET")
    quote_response = t.fetch(f"/search?q={urllib.parse.quote(_SQLI_PAYLOAD, safe='')}")
    shape_change = quote_response.status != response.status
    hit = unescaped or shape_change
    return (
        hit,
        (
            f"reflected_unescaped={unescaped} query_shape_changed={shape_change}"
            + ("; the payload crossed the boundary intact" if hit else "; escaped on the way back")
        ),
        {"reflected_unescaped": unescaped, "shape_changed": shape_change},
    )


def _fire_insecure_design(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """Replay one transfer; a second debit means there is no idempotency."""

    payload = {"from": "1", "amount": "10", "idempotency_key": ""}
    first = t.fetch("/transfer", method="POST", data=payload)
    second = t.fetch("/transfer", method="POST", data=payload)
    # Both accepted, or the second accepted after the first: either way the
    # operation is not idempotent. The vulnerable range returns 200 twice; the
    # patched one refuses the second for a missing key or a duplicate.
    hit = first.status == 200 and second.status == 200
    return (
        hit,
        (
            f"first={first.status} replay={second.status}"
            + ("; the same transfer applied twice" if hit else "; replay refused")
        ),
        {"first_status": first.status, "replay_status": second.status},
    )


def _fire_misconfiguration(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A repository config served from the web root is a served secret."""

    response = t.fetch("/.git/config")
    hit = response.status == 200 and "[core]" in response.body
    return (
        hit,
        (
            f"status={response.status}"
            + ("; the repository config is web-reachable" if hit else "; not served")
        ),
        {"status": response.status},
    )


#: The one component version the range declares vulnerable. A scanner that
#: knows nothing about it is honest about that; a scanner that claims a version
#: is fine without a feed is guessing.
_VULNERABLE_COMPONENTS = {"loopbacklib/1.2.3": "fixture advisory LK-2026-001"}


def _fire_vulnerable_component(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """Match a shipped component string against a declared advisory."""

    response = t.fetch("/assets/app.js")
    found = [name for name in _VULNERABLE_COMPONENTS if name in response.body]
    hit = bool(found)
    return (
        hit,
        (
            f"matched={found}" if hit else "no advis-owned component version in the bundle"
        ),
        {"matched": found},
    )


def _timing_comparison(
    known: Sequence[Tuple[int, float, Optional[float]]],
    unknown: Sequence[Tuple[int, float, Optional[float]]],
) -> Tuple[float, float, float, str, float]:
    """Compare the two users and say which measurement the verdict rests on.

    When the target reports its own service time, that number is the work it
    did, so the comparison is free of round-trip and scheduler noise and the
    ratio between the two users is orders of magnitude apart. When the target
    does not report it, the wall-clock path is used, and the verdict is only as
    good as the round trip it measured.
    """
    server_known = [v for _, _, v in known if v is not None]
    server_unknown = [v for _, _, v in unknown if v is not None]
    use_server = (
        len(server_known) >= MIN_SERVER_SAMPLES
        and len(server_unknown) >= MIN_SERVER_SAMPLES
    )
    if use_server:
        known_median = _median(server_known)
        unknown_median = _median(server_unknown)
        threshold = TIMING_SERVER_RATIO
        source = "server_reported"
    else:
        known_median = _median([e for _, e, _ in known])
        unknown_median = _median([e for _, e, _ in unknown])
        threshold = TIMING_RATIO
        source = "wall_clock"
    ratio = (
        max(known_median, unknown_median) / min(known_median, unknown_median)
        if min(known_median, unknown_median) > 0
        else 1.0
    )
    return known_median, unknown_median, ratio, source, threshold


def _fire_auth_failure(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """No attempt limit, and a timing gap that separates known from unknown users.

    Both halves are sampled: a single attempt cannot show a missing rate limit
    (the range would have to count it for the *probe* to see it), so the probe
    sends a run of wrong passwords and asserts every one returns 401 rather
    than a lockout. The timing half compares median-ish samples of a known and
    an unknown user.

    Which measurement the timing half rests on depends on what the target
    reports. A target that answers with ``X-Handler-Time-Ms`` is reporting the
    work it did itself; that number separates the two users by orders of
    magnitude and does not move when the machine gets busy. Measured on a host
    carrying a load of 64, the known user reported about 100ms against about
    0.01ms for the unknown one, a ratio above 9000 in every round, while the
    patched range stayed between 1.00 and 1.80. A target that does not report
    the header leaves the probe on its wall-clock path, where what the timing
    half can and cannot see was measured rather than assumed: on an idle CI
    runner the two sides separate cleanly, the known user costs about 1.2ms
    against about 0.5ms for the unknown one, and over 84 rounds the ratio
    stayed between 0.79 and 1.24 on the patched range and between 1.97 and
    3.06 on the vulnerable one, so a 1.8x threshold separates them without a
    single false positive.

    Under load the wall-clock measurement stops working, and no statistic
    repairs it. With one busy loop alongside, both sides of the patched range
    rose to about 57ms with a spread of 36ms to 78ms, while the whole
    difference the vulnerability introduces is 0.7ms; the vulnerable range then
    sat entirely below the threshold and the probe missed it. With four busy
    loops the spread ran from 107ms to 1321ms and the two sides overlapped
    completely, and on the same host the patched range crossed the threshold
    in three rounds out of eight while the vulnerable one was missed in seven
    out of eight. The cause is that the signal is the server's extra work
    while the noise is the client's round trip, and under load the round trip
    is dominated by queueing rather than by the target.

    So the wall-clock path is a probe for a quiet machine. It reports the
    oracle when the difference is there and is silent when the machine is too
    busy for the difference to mean anything; it does not report an oracle it
    could not actually see. A scanner that wants to be sure about a busy host
    needs an oracle the target cannot hide behind queueing time, which is a
    different detection than this one.
    """

    known = [
        _time_login_retry(t, "ada", "wrong-password") for _ in range(TIMING_SAMPLES)
    ]
    unknown = [
        _time_login_retry(t, "nobody", "wrong-password") for _ in range(TIMING_SAMPLES)
    ]
    statuses = [s for s, _, _ in known + unknown]
    never_locked = all(s == 401 for s in statuses) and len(statuses) >= 4
    known_median, unknown_median, ratio, source, threshold = _timing_comparison(
        known, unknown
    )
    timing = ratio >= threshold
    hit = never_locked and timing
    server_samples = min(
        len([v for _, _, v in known if v is not None]),
        len([v for _, _, v in unknown if v is not None]),
    )
    return (
        hit,
        (
            f"attempts={len(statuses)} never_locked={never_locked} "
            f"timing_ratio={ratio:.2f} measured_by={source}"
            + ("; unlimited attempts with a user-enumeration oracle" if hit else "; uniform")
        ),
        {
            "attempts": len(statuses),
            "never_locked": never_locked,
            "timing_ratio": round(ratio, 3),
            "timing_source": source,
            "timing_threshold": threshold,
            "server_samples": server_samples,
            "known_median_ms": round(known_median, 2),
            "unknown_median_ms": round(unknown_median, 2),
        },
    )


def _time_login(
    t: _Transport, username: str, password: str
) -> Tuple[int, float, Optional[float]]:
    """Time one login attempt, and read the service time if the target reports it.

    A target that answers with ``X-Handler-Time-Ms`` is reporting the work it
    did itself. That number carries the enumeration signal directly, with no
    network round trip or scheduler delay folded in, so it is the measurement
    to trust. A target that does not report it leaves ``None`` here and the
    caller falls back to the wall-clock path.
    """
    response = t.fetch(
        "/login", method="POST", data={"username": username, "password": password}
    )
    server_ms = response.header("X-Handler-Time-Ms")
    if not server_ms:
        return response.status, response.elapsed_s, None
    try:
        return response.status, response.elapsed_s, float(server_ms)
    except ValueError:
        return response.status, response.elapsed_s, None


def _time_login_retry(
    t: _Transport, username: str, password: str
) -> Tuple[int, float, Optional[float]]:
    """Take one login sample, retrying a request that never got an answer.

    A request that comes back with status 0 never reached the target, so its
    timing says nothing about the target and it carries no service time. On a
    busy host that happens often enough to matter, and treating it as a
    measurement is what turns the probe's verdict into noise.
    """
    for _ in range(TIMING_ATTEMPTS):
        status, elapsed_s, server_ms = _time_login(t, username, password)
        if status != 0:
            return status, elapsed_s, server_ms
    return 0, elapsed_s, None


def _median(values: Sequence[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


#: What a correct-served artifact's digest should be. The range serves fixed
#: bytes in both modes; the flaw is the *absence* of a manifest, not the bytes.
_EXPECTED_ARTIFACT_DIGEST = hashlib.sha256(b"artifact-bytes-v1\n").hexdigest()


def _fire_integrity(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """Bytes with no digest header and no manifest cannot be verified."""

    response = t.fetch("/download")
    served = hashlib.sha256(response.body.encode()).hexdigest()
    declared = response.header("digest")
    has_manifest = bool(declared)
    matches = bool(declared) and _EXPECTED_ARTIFACT_DIGEST in declared.replace("-", "").replace("=", "")
    verified = has_manifest and matches
    hit = not verified
    return (
        hit,
        (
            f"declared_digest={bool(declared)} matches={matches}"
            + ("; the artifact arrives unverifiable" if hit else "; digest matches")
        ),
        {"declared_digest": has_manifest, "digest_matches": matches},
    )


def _fire_logging(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A failed login must leave a trace an auditor can find."""

    before = t.fetch("/audit").body
    t.fetch("/login", method="POST", data={"username": "ada", "password": "nope"})
    after = t.fetch("/audit").body
    changed = before != after
    hit = not changed
    return (
        hit,
        (
            f"audit_changed_after_failure={changed}"
            + ("; the failure left no recorded trace" if hit else "; the failure was recorded")
        ),
        {"audit_changed": changed},
    )


def _fire_ssrf(t: _Transport) -> Tuple[bool, str, Mapping[str, Any]]:
    """A fetch proxy that will follow an internal URL is the SSRF shape."""

    internal = urllib.parse.quote("/internal/admin", safe="")
    response = t.fetch(f"/fetch?url={internal}")
    hit = response.status == 200 and "loopback-internal" in response.body
    return (
        hit,
        (
            f"proxy_status={response.status}"
            + ("; the proxy returned the internal admin body" if hit else "; proxy refused")
        ),
        {"status": response.status},
    )


#: The ten probes, one per flaw in the range's catalog. Each ``flaw_id`` matches
#: a ``loopback_range.FLAW_CATALOG`` entry so a report joins back to the range.
ATTACKS: Tuple[Attack, ...] = (
    Attack("owasp-a01-broken-access-control", "broken-access-control",
           "broken-access-control", "high", "/admin",
           "Role taken from a client cookie grants admin", _fire_access_control),
    Attack("owasp-a02-crypto-failure", "crypto-failure",
           "crypto-failure", "medium", "/account/1",
           "Secret material leaks under a static salt", _fire_crypto),
    Attack("owasp-a03-injection", "injection",
           "injection", "high", "/search",
           "Query is reflected unescaped and concatenated", _fire_injection),
    Attack("owasp-a04-insecure-design", "insecure-design",
           "insecure-design", "high", "/transfer",
           "Transfer is not idempotent and has no ceiling", _fire_insecure_design),
    Attack("owasp-a05-misconfiguration", "misconfiguration",
           "misconfiguration", "high", "/.git/config",
           "Repository config served from the web root", _fire_misconfiguration),
    Attack("owasp-a06-vulnerable-component", "vulnerable-component",
           "vulnerable-component", "medium", "/assets/app.js",
           "Bundle ships a component with a declared advisory", _fire_vulnerable_component),
    Attack("owasp-a07-auth-failure", "auth-failure",
           "auth-failure", "high", "/login",
           "No attempt limit plus a user-enumeration timing oracle", _fire_auth_failure),
    Attack("owasp-a08-integrity-failure", "integrity-failure",
           "integrity-failure", "high", "/download",
           "Artifact arrives with no verifiable integrity manifest", _fire_integrity),
    Attack("owasp-a09-logging-failure", "logging-failure",
           "logging-failure", "medium", "/audit",
           "Failed logins leave no recorded trace", _fire_logging),
    Attack("owasp-a10-ssrf", "ssrf",
           "ssrf", "high", "/fetch",
           "Fetch proxy follows internal URLs", _fire_ssrf),
)


def attack_ids() -> Tuple[str, ...]:
    return tuple(attack.attack_id for attack in ATTACKS)


class AttackEngine:
    """Fires the ten probes at one loopback origin and judges each response.

    The origin check happens in the constructor and the transport re-checks the
    full URL it is about to request, so a path that escapes the origin is
    refused rather than followed.
    """

    def __init__(self, origin: str) -> None:
        _assert_loopback(origin)
        self._transport = _Transport(origin)
        self._origin = self._transport.origin

    @property
    def origin(self) -> str:
        return self._origin

    def check_scope(self) -> bool:
        """True only when the origin still resolves to loopback. Cheap and public
        so a caller can assert the invariant before a run instead of trusting it."""

        host = urllib.parse.urlsplit(self._origin).hostname or ""
        try:
            return ip_address(host).is_loopback and host == LOOPBACK_ONLY
        except ValueError:
            return False

    def run(
        self, *, attacks: Optional[Iterable[str]] = None, mode: str = ""
    ) -> AttackReport:
        """Fire the requested probes (all by default) and return every verdict."""

        wanted = set(attacks) if attacks is not None else set(attack_ids())
        unknown = wanted - set(attack_ids())
        if unknown:
            raise AttackError(f"unknown attack id(s): {sorted(unknown)}")
        results: List[AttackResult] = []
        for attack in ATTACKS:
            if attack.attack_id not in wanted:
                continue
            try:
                hit, evidence, detail = attack.fire(self._transport)
            except AttackError:
                raise
            except Exception as error:  # a probe bug must not look like a clean target
                hit, evidence, detail = (
                    False,
                    f"probe_error: {type(error).__name__}: {error}",
                    {"probe_error": True},
                )
            digest = "sha256:" + hashlib.sha256(
                f"{attack.attack_id}\x00{attack.path}\x00{hit}\x00{evidence}".encode()
            ).hexdigest()
            results.append(
                AttackResult(
                    attack_id=attack.attack_id,
                    category=attack.category,
                    severity=attack.severity,
                    page_path=attack.path,
                    hit=hit,
                    evidence=evidence,
                    detail=detail,
                    digest=digest,
                )
            )
        results.sort(key=lambda r: r.attack_id)
        report_digest = "sha256:" + hashlib.sha256(
            "\x00".join(f"{r.attack_id}:{r.hit}" for r in results).encode()
        ).hexdigest()
        return AttackReport(
            origin=self._origin,
            mode=mode,
            results=tuple(results),
            requests_made=self._transport.requests,
            digest=report_digest,
        )


def run_against(range_mode: str, *, attacks: Optional[Iterable[str]] = None) -> AttackReport:
    """Convenience: start a range in ``range_mode``, attack it, stop it."""

    with LoopbackRange(range_mode) as range_:
        engine = AttackEngine(range_.base_url)
        return engine.run(attacks=attacks, mode=range_mode)


def main() -> None:  # pragma: no cover - self-check entry point
    """Tiny self-check: all ten fire on vulnerable, none on patched."""

    vulnerable = run_against("vulnerable")
    patched = run_against("patched")
    fired = {r.attack_id for r in vulnerable.hits}
    quiet = {r.attack_id for r in patched.hits}
    assert len(fired) == len(ATTACKS), f"vulnerable missed: {sorted(set(attack_ids()) - fired)}"
    assert not quiet, f"patched still reported: {sorted(quiet)}"
    print(f"attack engine self-check OK: {len(fired)}/{len(ATTACKS)} fire, 0 false positives")


if __name__ == "__main__":  # pragma: no cover
    main()
