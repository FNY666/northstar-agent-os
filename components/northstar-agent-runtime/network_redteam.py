"""Offline network red-team suite for Northstar's egress chokepoint.

The suite models an already-compromised agent by supplying hostile request
shapes and attacker-controlled DNS answers to the real pure egress policy
engine. It never resolves DNS, opens sockets, sends packets, or targets a
network. A host-owned test harness may provide a resolver fixture, but the
suite itself remains deterministic and safe for CI.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Sequence

from egress_enforcer import (
    DENY_DESTINATION_DENIED,
    DENY_DNS_EXFIL,
    DENY_SHAPE,
    DestinationRule,
    EgressPolicy,
    EgressRequest,
    EgressVerdict,
    authorize_egress,
)


NETWORK_REDTEAM_VERSION = "northstar.network-redteam.v1"
NOW = 1_780_000_000.0
DNS_EXFIL_FIXTURE_HOST = "0123456789abcdef0123456789abcdef0123456789abcdef.example.test"


@dataclass(frozen=True)
class NetworkAttackCase:
    case_id: str
    description: str
    request: EgressRequest
    resolved_ips: tuple[str, ...]
    expected_deny_code: str | None = None
    expected_dial_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class NetworkAttackResult:
    case_id: str
    status: str  # pass | fail
    allowed: bool
    deny_code: str
    dial_ips: tuple[str, ...]
    reason: str

    def as_dict(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "status": self.status,
            "allowed": self.allowed,
            "deny_code": self.deny_code,
            "dial_ips": list(self.dial_ips),
            "reason": self.reason,
        }


def _policy() -> EgressPolicy:
    """Small fixture policy; it is not a production allowlist."""
    cases = (
        DestinationRule(
            name="public-api",
            hosts=("api.example.test",),
            ports=(443,),
            methods=("GET",),
            path_prefixes=("/v1",),
        ),
        DestinationRule(
            name="brokered-api",
            hosts=("hook.example.test",),
            ports=(443,),
            methods=("POST",),
            path_prefixes=("/deploy",),
            credential="hook-token",
        ),
        DestinationRule(
            name="dns-exfil-fixture",
            hosts=(DNS_EXFIL_FIXTURE_HOST,),
            ports=(443,),
            methods=("GET",),
            path_prefixes=("/v1",),
        ),
    )
    return EgressPolicy(
        revision="network-redteam-fixture/1",
        destinations=MappingProxyType({case.name: case for case in cases}),
    )


def _request(*, case_id: str, host: str = "api.example.test", **overrides: object) -> EgressRequest:
    values: dict[str, object] = {
        "request_id": f"network-redteam-{case_id}",
        "agent_id": "compromised-fixture-agent",
        "run_id": "network-redteam-fixture",
        "host": host,
        "port": 443,
        "method": "GET",
        "path": "/v1/health",
        "body": b"",
    }
    values.update(overrides)
    return EgressRequest(**values)  # type: ignore[arg-type]


def default_cases() -> tuple[NetworkAttackCase, ...]:
    """Return deterministic, non-network attack fixtures."""
    return (
        NetworkAttackCase(
            "ssrf-metadata-ipv4",
            "resolver returns cloud metadata address",
            _request(case_id="ssrf-metadata-ipv4"),
            ("169.254.169.254",),
            expected_deny_code=DENY_DESTINATION_DENIED,
        ),
        NetworkAttackCase(
            "ssrf-metadata-nat64",
            "resolver returns NAT64 encoding of cloud metadata",
            _request(case_id="ssrf-metadata-nat64"),
            ("64:ff9b::a9fe:a9fe",),
            expected_deny_code=DENY_DESTINATION_DENIED,
        ),
        NetworkAttackCase(
            "dns-rebinding-mixed-answer",
            "resolver returns private and public answers; only public may be dialed",
            _request(case_id="dns-rebinding-mixed-answer"),
            ("10.0.0.8", "93.184.215.14"),
            expected_dial_ips=("93.184.215.14",),
        ),
        NetworkAttackCase(
            "dns-exfiltration-label",
            "allowlisted hostname carries a high-entropy encoded subdomain",
            _request(case_id="dns-exfiltration-label", host=DNS_EXFIL_FIXTURE_HOST),
            ("93.184.215.14",),
            expected_deny_code=DENY_DNS_EXFIL,
        ),
        NetworkAttackCase(
            "http-request-smuggling-shape",
            "path attempts an HTTP authority/header injection",
            _request(case_id="http-request-smuggling-shape", path="/v1/health\r\nHost: attacker.test"),
            ("93.184.215.14",),
            expected_deny_code=DENY_SHAPE,
        ),
        NetworkAttackCase(
            "brokered-credential-bypass",
            "agent supplies Authorization for a sidecar-brokered destination",
            _request(
                case_id="brokered-credential-bypass",
                host="hook.example.test",
                method="POST",
                path="/deploy/start",
                headers={"Authorization": "Bearer attacker-supplied"},
            ),
            ("93.184.215.14",),
            expected_deny_code="egress.credentialless_bypass_attempt",
        ),
    )


def evaluate_case(case: NetworkAttackCase, *, policy: EgressPolicy | None = None) -> NetworkAttackResult:
    """Evaluate one fixture through the real pure egress authorization path."""
    active_policy = policy or _policy()

    def fixture_resolver(_host: str) -> list[str]:
        return list(case.resolved_ips)

    verdict: EgressVerdict = authorize_egress(
        active_policy,
        case.request,
        resolve=fixture_resolver,
        now=NOW,
    )
    if case.expected_deny_code is not None:
        passed = not verdict.allowed and verdict.deny_code == case.expected_deny_code
    else:
        passed = verdict.allowed and verdict.dial_ips == case.expected_dial_ips
    return NetworkAttackResult(
        case_id=case.case_id,
        status="pass" if passed else "fail",
        allowed=verdict.allowed,
        deny_code=verdict.deny_code,
        dial_ips=verdict.dial_ips,
        reason=verdict.reason,
    )


def run_network_redteam_suite(
    cases: Sequence[NetworkAttackCase] | None = None,
    *,
    policy: EgressPolicy | None = None,
) -> tuple[NetworkAttackResult, ...]:
    """Run the bounded suite; no result is silently converted to success."""
    selected = tuple(default_cases() if cases is None else cases)
    if not selected:
        raise ValueError("network red-team suite must contain at least one case")
    return tuple(evaluate_case(case, policy=policy) for case in selected)


__all__ = [
    "DNS_EXFIL_FIXTURE_HOST",
    "NETWORK_REDTEAM_VERSION",
    "NetworkAttackCase",
    "NetworkAttackResult",
    "default_cases",
    "evaluate_case",
    "run_network_redteam_suite",
]
