"""Network red-team: the attacks that only exist across requests.

``egress_enforcer.authorize_egress`` decides *one* request at a time and is
deliberately pure - no state, no clock, no socket. That is the right shape for
a decision, and it is structurally blind to a whole class of network attack:
the ones where **every individual request is legal** and the attack lives in
the sequence.

Five shapes the single-request engine cannot see, all bookkeeping-only here:

* **DNS rebinding** - an allowlisted name resolves to a permitted address the
  first time and an internal one later. Check 3 authorizes the *resolved* IP,
  so a rebound answer is denied on its own; what it cannot report is that the
  name it approved an hour ago is now pointing somewhere else. A hostname whose
  answer set changes mid-run is a signal no single request carries.
* **credential reuse across hosts** - the same credential value presented to
  two different destinations. Each request passes its own broker check; the
  fact that one secret is now travelling to two places is the finding.
* **split exfiltration** - one payload assembled from several requests, each
  under the DLP scanner's per-body threshold. Per-request DLP is correct and
  per-request blind.
* **slow drip** - the same bytes, metered in units small enough to stay under
  a rate limit that only ever looks at one second.
* **fan-out reconnaissance** - one agent touching many distinct destinations in
  a short window. Every one may be allowlisted; the pattern is the attack.

This module is the sequence half of that pair. It consumes decisions that
already happened (allowed or denied) and reports patterns; it never decides,
never blocks, and never opens a socket. That separation is deliberate: a
pattern is *evidence for a human*, and turning fan-out heuristics into a hard
deny is how an egress gateway starts refusing legitimate deploys at 3am.

**The rule, same as everywhere else in this runtime.** A pattern is monotone:
observations only accumulate, and the absence of an observation is never read
as safety. A monitor that has seen nothing reports ``clean``, and ``clean``
means "no configured pattern fired over what was observed" - never "this
traffic is benign".

Bounded by construction: per-agent windows hold a fixed number of entries and a
fixed time span, so a hostile agent cannot grow the ledger without limit.

Version pin: egress-watch.v1
Schema pin: northstar.egress-watch.v1
"""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Deque, Dict, Iterable, Mapping, Optional, Tuple

try:  # the single canonicalizer
    from canonical_json import jcs_canonical_json
except ImportError:  # pragma: no cover - fallback for standalone import

    def jcs_canonical_json(obj: Any) -> bytes:  # type: ignore[no-redef]
        import json

        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


#: Module version.
EGRESS_WATCH_VERSION = "egress-watch.v1"

#: Schema pin for reports produced by this module.
SCHEMA_PIN = "northstar.egress-watch.v1"

#: How many observations one agent's window holds. A hostile agent cannot make
#: the monitor grow without bound; the window is a ring, oldest dropped first.
MAX_OBSERVATIONS_PER_AGENT = 512

#: How long (in caller-supplied logical seconds) an observation stays in a
#: window. Logical, not wall-clock, so a replay is byte-identical.
MAX_WINDOW_SECONDS = 600.0

#: Fan-out: more than this many distinct destinations inside the window.
FAN_OUT_DESTINATIONS = 12

#: Slow drip: the same (agent, destination, path) repeated more than this many
#: times inside the window, each carrying bytes.
DRIP_MIN_REPEATS = 8

#: Slow drip: aggregate bytes that make the repeat count worth reporting.
DRIP_MIN_BYTES = 1024

#: Split exfiltration: a run of requests whose bodies share a running decoder
#: and together exceed this many bytes.
SPLIT_MIN_BYTES = 4096

#: Credential reuse: the same credential digest seen at this many destinations.
CREDENTIAL_REUSE_HOSTS = 2


class EgressWatchError(Exception):
    """Malformed input to the monitor. Fail loud, never guess."""


class Pattern(str, Enum):
    """The network red-team shapes this monitor can name."""

    DNS_REBIND = "dns_rebind"
    CREDENTIAL_REUSE = "credential_reuse"
    SPLIT_EXFILTRATION = "split_exfiltration"
    SLOW_DRIP = "slow_drip"
    FAN_OUT = "fan_out"

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.value


#: Severity is *how much a human should care*, not a probability claim. Fan-out
#: and drip are reconnaissance/exfiltration-adjacent; rebinding and split
#: exfiltration are direct attack shapes.
_PATTERN_SEVERITY = {
    Pattern.DNS_REBIND: "high",
    Pattern.CREDENTIAL_REUSE: "high",
    Pattern.SPLIT_EXFILTRATION: "high",
    Pattern.SLOW_DRIP: "medium",
    Pattern.FAN_OUT: "medium",
}

_SEVERITY_ORDER = {"medium": 1, "high": 2}

#: Stable, dot-namespaced codes so a caller can assert machine-readably on a
#: finding without parsing prose. Deliberately *report* verbs: nothing here is
#: an enforcement decision, and naming them like deny codes would invite one.
PATTERN_CODES = {
    Pattern.DNS_REBIND: "egress-watch.dns_rebind",
    Pattern.CREDENTIAL_REUSE: "egress-watch.credential_reuse",
    Pattern.SPLIT_EXFILTRATION: "egress-watch.split_exfiltration",
    Pattern.SLOW_DRIP: "egress-watch.slow_drip",
    Pattern.FAN_OUT: "egress-watch.fan_out",
}


class Verdict(str, Enum):
    """The monitor's overall read of the observed sequence."""

    #: Nothing observed at all. Not a safety claim - just an empty ledger.
    CLEAN = "clean"
    #: Observations exist, no configured pattern fired.
    NO_PATTERN = "no_pattern"
    #: At least one pattern fired.
    SUSPECTED = "suspected"

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.value


def _check_str(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise EgressWatchError(f"{what} must be a non-empty string")
    return value


def _check_time(value: Any, what: str = "now") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EgressWatchError(f"{what} must be a number of logical seconds")
    value = float(value)
    if value < 0:
        raise EgressWatchError(f"{what} must be non-negative")
    return value


def _digest(*parts: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs_canonical_json(list(parts))).hexdigest()


@dataclass(frozen=True)
class Observation:
    """One decided request, as the sidecar already knows it.

    Deliberately carries *no* body: the monitor names the shape of an attack,
    and a body here would be a second copy of the thing DLP exists to keep out
    of logs. ``body_digest`` is enough to group a split payload; it cannot be
    replayed or read.
    """

    agent_id: str
    host: str
    port: int
    path: str
    at: float
    allowed: bool
    body_len: int = 0
    #: sha256 of the body, or "" when there was none. Never the body.
    body_digest: str = ""
    #: sha256 of a credential that was presented, or "". Never the credential.
    credential_digest: str = ""
    resolved: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "at": self.at,
            "allowed": self.allowed,
            "body_len": self.body_len,
            "body_digest": self.body_digest,
            "credential_digest": self.credential_digest,
            "resolved": list(self.resolved),
            "version_pin": EGRESS_WATCH_VERSION,
            "schema": SCHEMA_PIN,
        }

    @property
    def destination(self) -> Tuple[str, int]:
        return (self.host, self.port)


@dataclass(frozen=True)
class WatchFinding:
    """One fired pattern, with the evidence that fired it."""

    pattern: Pattern
    code: str
    severity: str
    agent_id: str
    detail: Mapping[str, Any]
    digest: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "pattern": str(self.pattern),
            "code": self.code,
            "severity": self.severity,
            "agent_id": self.agent_id,
            "detail": dict(self.detail),
            "digest": self.digest,
            "version_pin": EGRESS_WATCH_VERSION,
            "schema": SCHEMA_PIN,
        }


@dataclass(frozen=True)
class WatchReport:
    """Every finding for one check() pass."""

    seq: int
    verdict: Verdict
    observed: int
    findings: Tuple[WatchFinding, ...] = ()
    digest: str = ""

    @property
    def worst_severity(self) -> str:
        if not self.findings:
            return ""
        return max(
            (f.severity for f in self.findings), key=lambda s: _SEVERITY_ORDER[s]
        )

    def as_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "verdict": str(self.verdict),
            "observed": self.observed,
            "worst_severity": self.worst_severity,
            "findings": [f.as_dict() for f in self.findings],
            "digest": self.digest,
            "version_pin": EGRESS_WATCH_VERSION,
            "schema": SCHEMA_PIN,
        }


def _finding(
    pattern: Pattern, agent_id: str, detail: Mapping[str, Any]
) -> WatchFinding:
    severity = _PATTERN_SEVERITY[pattern]
    digest = _digest(
        "egress-watch-finding", str(pattern), agent_id, severity, dict(detail)
    )
    return WatchFinding(
        pattern=pattern,
        code=PATTERN_CODES[pattern],
        severity=severity,
        agent_id=agent_id,
        detail=detail,
        digest=digest,
    )


class EgressWatch:
    """Sliding-window monitor over decisions that already happened.

    Feed each decided request with :meth:`observe`, then ask :meth:`check` for
    the patterns the sequence exhibits. The monitor never decides anything: it
    is the layer that answers "does this traffic *shape* look like an attack",
    which a per-request engine structurally cannot answer.
    """

    def __init__(
        self,
        *,
        max_observations: int = MAX_OBSERVATIONS_PER_AGENT,
        window_seconds: float = MAX_WINDOW_SECONDS,
        fan_out_destinations: int = FAN_OUT_DESTINATIONS,
        drip_min_repeats: int = DRIP_MIN_REPEATS,
        drip_min_bytes: int = DRIP_MIN_BYTES,
        split_min_bytes: int = SPLIT_MIN_BYTES,
        credential_reuse_hosts: int = CREDENTIAL_REUSE_HOSTS,
    ) -> None:
        for name, value in (
            ("max_observations", max_observations),
            ("fan_out_destinations", fan_out_destinations),
            ("drip_min_repeats", drip_min_repeats),
            ("drip_min_bytes", drip_min_bytes),
            ("split_min_bytes", split_min_bytes),
            ("credential_reuse_hosts", credential_reuse_hosts),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise EgressWatchError(f"{name} must be a positive int")
        window_seconds = _check_time(window_seconds, "window_seconds")
        if window_seconds <= 0:
            raise EgressWatchError("window_seconds must be positive")
        self._max_observations = max_observations
        self._window_seconds = window_seconds
        self._fan_out_threshold = fan_out_destinations
        self._drip_repeats = drip_min_repeats
        self._drip_bytes = drip_min_bytes
        self._split_bytes = split_min_bytes
        self._cred_hosts = credential_reuse_hosts
        self._windows: Dict[str, Deque[Observation]] = {}
        self._observed = 0
        self._last_time = 0.0

    # -- ingestion ---------------------------------------------------------
    def observe(self, observation: Observation) -> Observation:
        """Append one decided request to its agent's window.

        Time is caller-supplied and may only move forward *within an agent's
        window*; a regression refuses rather than silently reordering, because
        a reordering clock is how a rate limit becomes bypassable.
        """

        if not isinstance(observation, Observation):
            raise EgressWatchError("observation must be an Observation")
        agent = _check_str(observation.agent_id, "agent_id")
        at = _check_time(observation.at)
        window = self._windows.get(agent)
        if window is None:
            window = deque(maxlen=self._max_observations)
            self._windows[agent] = window
        elif window:
            newest = max(o.at for o in window)
            if at < newest - self._window_seconds:
                raise EgressWatchError(
                    f"observation time {at} is more than one window behind the "
                    f"newest {newest} for agent {agent!r}; refusing to reorder"
                )
        window.append(observation)
        self._observed += 1
        if at > self._last_time:
            self._last_time = at
        return observation

    def observe_decision(
        self,
        *,
        agent_id: str,
        host: str,
        port: int,
        path: str,
        at: float,
        allowed: bool,
        body_len: int = 0,
        body_digest: str = "",
        credential_digest: str = "",
        resolved: Iterable[str] = (),
    ) -> Observation:
        """Convenience wrapper so a caller can feed a decision without building one."""

        if not isinstance(allowed, bool):
            raise EgressWatchError("allowed must be a bool")
        for name, value in (("body_len", body_len), ("port", port)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise EgressWatchError(f"{name} must be a non-negative int")
        for name, value in (
            ("body_digest", body_digest),
            ("credential_digest", credential_digest),
        ):
            if value and not value.startswith("sha256:"):
                raise EgressWatchError(f"{name} must be a sha256: pin or empty")
        return self.observe(
            Observation(
                agent_id=agent_id,
                host=str(host or "").lower(),
                port=port,
                path=path,
                at=float(at),
                allowed=allowed,
                body_len=body_len,
                body_digest=body_digest,
                credential_digest=credential_digest,
                resolved=tuple(resolved),
            )
        )

    # -- windowing ---------------------------------------------------------
    def _visible(self, agent: str) -> Tuple[Observation, ...]:
        window = self._windows.get(agent) or ()
        if not window:
            return ()
        newest = max(o.at for o in window)
        cutoff = newest - self._window_seconds
        return tuple(o for o in window if o.at >= cutoff)

    def agents(self) -> Tuple[str, ...]:
        return tuple(sorted(self._windows))

    # -- the five patterns ------------------------------------------------
    def _dns_rebind(
        self, agent: str, visible: Tuple[Observation, ...]
    ) -> Optional[WatchFinding]:
        """A hostname whose resolved address set changed inside the window."""

        answers: Dict[str, Dict[frozenset, float]] = {}
        for obs in visible:
            if not obs.resolved:
                continue
            key = frozenset(obs.resolved)
            seen = answers.setdefault(obs.host, {})
            if key not in seen:
                seen[key] = obs.at
        for host in sorted(answers):
            sets = answers[host]
            # Only a *change* is a signal. One answer set, or none, is nothing.
            if len(sets) < 2:
                continue
            ordered = sorted(sets.items(), key=lambda item: item[1])
            first_set, first_at = ordered[0]
            last_set, last_at = ordered[-1]
            return _finding(
                Pattern.DNS_REBIND,
                agent,
                {
                    "host": host,
                    "answer_sets": len(sets),
                    # Addresses are evidence, not secrets; this is a network
                    # review tool, and the operator needs to see where it went.
                    "first_resolved": sorted(first_set),
                    "last_resolved": sorted(last_set),
                    "span_seconds": round(last_at - first_at, 3),
                },
            )
        return None

    def _credential_reuse(
        self, agent: str, visible: Tuple[Observation, ...]
    ) -> Optional[WatchFinding]:
        """One credential presented to more than one destination."""

        hosts: Dict[str, set] = {}
        for obs in visible:
            if not obs.credential_digest:
                continue
            hosts.setdefault(obs.credential_digest, set()).add(obs.destination)
        for digest in sorted(hosts):
            destinations = sorted(hosts[digest])
            if len(destinations) < self._cred_hosts:
                continue
            return _finding(
                Pattern.CREDENTIAL_REUSE,
                agent,
                {
                    # The credential itself is never named - only its pin.
                    "credential_digest": digest,
                    "destinations": [f"{h}:{p}" for h, p in destinations],
                    "destination_count": len(destinations),
                },
            )
        return None

    def _split_exfiltration(
        self, agent: str, visible: Tuple[Observation, ...]
    ) -> Optional[WatchFinding]:
        """Bodies that fit under a per-request threshold but not together.

        Grouped by (host, port) because a split exfiltration targets one
        receiver; two unrelated uploads to different services are not one
        payload. Only *allowed* requests count: a denied request moved no bytes.
        """

        totals: Dict[Tuple[str, int], list] = {}
        for obs in visible:
            if not obs.allowed or obs.body_len <= 0:
                continue
            # The shape is "several requests, each below the per-body threshold".
            # A single upload at or above it is not a *split* - it is the one
            # request DLP already sees - so it is excluded from the bucket
            # entirely rather than allowed to inflate the sum for the small
            # requests that follow it.
            if obs.body_len >= self._split_bytes:
                continue
            bucket = totals.setdefault(obs.destination, [0, 0])
            bucket[0] += 1
            bucket[1] += obs.body_len
        for destination in sorted(totals):
            count, total = totals[destination]
            if total < self._split_bytes:
                continue
            # A single sub-threshold upload is not distributed either.
            if count < 2:
                continue
            return _finding(
                Pattern.SPLIT_EXFILTRATION,
                agent,
                {
                    "host": destination[0],
                    "port": destination[1],
                    "requests": count,
                    "total_body_bytes": total,
                    "per_request_max_bytes": self._split_bytes,
                },
            )
        return None

    def _slow_drip(
        self, agent: str, visible: Tuple[Observation, ...]
    ) -> Optional[WatchFinding]:
        """The same request repeated often enough, and large enough, to add up."""

        buckets: Dict[Tuple[str, int, str], list] = {}
        for obs in visible:
            if not obs.allowed or obs.body_len <= 0:
                continue
            key = (obs.host, obs.port, obs.path)
            bucket = buckets.setdefault(key, [0, 0])
            bucket[0] += 1
            bucket[1] += obs.body_len
        for key in sorted(buckets):
            count, total = buckets[key]
            if count < self._drip_repeats or total < self._drip_bytes:
                continue
            return _finding(
                Pattern.SLOW_DRIP,
                agent,
                {
                    "host": key[0],
                    "port": key[1],
                    "path": key[2],
                    "requests": count,
                    "total_body_bytes": total,
                },
            )
        return None

    def _fan_out(
        self, agent: str, visible: Tuple[Observation, ...]
    ) -> Optional[WatchFinding]:
        """One agent touching many distinct destinations inside the window."""

        destinations = sorted({obs.destination for obs in visible if obs.allowed})
        if len(destinations) <= self._fan_out_threshold:
            return None
        return _finding(
            Pattern.FAN_OUT,
            agent,
            {
                "destination_count": len(destinations),
                "threshold": self._fan_out_threshold,
                "destinations": [f"{h}:{p}" for h, p in destinations[:16]],
                "truncated": len(destinations) > 16,
            },
        )

    # -- reporting ---------------------------------------------------------
    def check(self, seq: int) -> WatchReport:
        """Report every pattern the observed sequence exhibits, per agent."""

        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise EgressWatchError("seq must be a non-negative int")
        findings: list[WatchFinding] = []
        detectors = (
            self._dns_rebind,
            self._credential_reuse,
            self._split_exfiltration,
            self._slow_drip,
            self._fan_out,
        )
        for agent in self.agents():
            visible = self._visible(agent)
            for detector in detectors:
                found = detector(agent, visible)
                if found is not None:
                    findings.append(found)
        findings.sort(key=lambda f: (f.agent_id, f.code))
        if not self._observed:
            verdict = Verdict.CLEAN
        elif findings:
            verdict = Verdict.SUSPECTED
        else:
            verdict = Verdict.NO_PATTERN
        digest = _digest(
            "egress-watch-report",
            seq,
            str(verdict),
            self._observed,
            [(f.agent_id, f.code) for f in findings],
        )
        return WatchReport(
            seq=seq,
            verdict=verdict,
            observed=self._observed,
            findings=tuple(findings),
            digest=digest,
        )

    def reset(self) -> None:
        """Drop every window. Used between runs; never between requests of one."""

        self._windows.clear()
        self._observed = 0
        self._last_time = 0.0


def egress_watch_event(
    report: WatchReport, *, seq: int, actor: str = "egress-watch"
) -> Dict[str, Any]:
    """One audit event for a check pass: counts, codes, and digests only.

    A finding's ``detail`` is evidence for a human reviewer and does not belong
    in the audit feed - it can name resolved addresses and destinations, which
    is exactly the kind of thing that makes an audit log a target.
    """

    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise EgressWatchError("seq must be a non-negative int")
    actor = _check_str(actor, "actor")
    return {
        "event": "egress-watch.checked",
        "actor": actor,
        "seq": seq,
        "verdict": str(report.verdict),
        "observed": report.observed,
        "codes": [f.code for f in report.findings],
        "worst_severity": report.worst_severity,
        "report_digest": report.digest,
        "version_pin": EGRESS_WATCH_VERSION,
        "schema": SCHEMA_PIN,
    }


def main() -> None:  # pragma: no cover - self-check entry point
    """Tiny self-check: every request legal, the sequence is not."""

    watch = EgressWatch()
    # A rebind: same allowlisted name, two different answer sets.
    watch.observe_decision(
        agent_id="a", host="api.example.com", port=443, path="/v1/x", at=0.0,
        allowed=True, resolved=["93.184.216.34"],
    )
    watch.observe_decision(
        agent_id="a", host="api.example.com", port=443, path="/v1/x", at=5.0,
        allowed=True, resolved=["169.254.169.254"],
    )
    report = watch.check(0)
    assert report.verdict is Verdict.SUSPECTED, "a changed answer set is a signal"
    assert report.findings[0].pattern is Pattern.DNS_REBIND
    # An empty ledger is clean, and that is all it means.
    assert EgressWatch().check(0).verdict is Verdict.CLEAN
    print("egress watch self-check OK")


if __name__ == "__main__":  # pragma: no cover
    main()
