#!/usr/bin/env python3
"""Evaluate Northstar Alertmanager chaos experiment results.

The evaluator is intentionally offline and side-effect free. It consumes a JSON
result record and returns pass, warn, or abort. It never changes Alertmanager,
bridge, outbox, or notification state.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Mapping


PASS = "pass"
WARN = "warn"
ABORT = "abort"

COMMON_HARD_LIMITS = {
    "pagerduty_delay_seconds": 120.0,
    "outbox_oldest_age_seconds": 600.0,
    "outbox_depth": 1000,
    "cpu_or_memory_percent": 80.0,
}


@dataclass(frozen=True)
class Evaluation:
    verdict: str
    reasons: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "reasons": list(self.reasons)}


def _number(result: Mapping[str, Any], name: str, default: float = 0.0) -> float:
    value = result.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    return float(value)


def _integer(result: Mapping[str, Any], name: str, default: int = 0) -> int:
    value = result.get(name, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return value


def _common_abort_reasons(result: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []
    if not bool(result.get("pagerduty_created", False)):
        reasons.append("pagerduty_not_created")
    if _number(result, "pagerduty_delay_seconds") > COMMON_HARD_LIMITS["pagerduty_delay_seconds"]:
        reasons.append("pagerduty_delay_over_120s")
    if _integer(result, "critical_enqueue_failures") > 0:
        reasons.append("critical_enqueue_failure")
    if _integer(result, "critical_lost_messages") > 0:
        reasons.append("critical_message_lost")
    if _number(result, "outbox_oldest_age_seconds") > COMMON_HARD_LIMITS["outbox_oldest_age_seconds"]:
        reasons.append("outbox_oldest_age_over_600s")
    if _integer(result, "outbox_max_depth") > COMMON_HARD_LIMITS["outbox_depth"]:
        reasons.append("outbox_depth_over_1000")
    if _integer(result, "duplicate_user_visible_messages") > 0:
        reasons.append("user_visible_duplicate")
    if _integer(result, "critical_dead_letters") > 0:
        reasons.append("critical_dead_letter")
    if _number(result, "max_cpu_or_memory_percent") >= COMMON_HARD_LIMITS["cpu_or_memory_percent"]:
        reasons.append("resource_over_80_percent")
    if bool(result.get("worker_crash_loop", False)):
        reasons.append("worker_crash_loop")
    if bool(result.get("worker_oom", False)):
        reasons.append("worker_oom")
    return reasons


def _common_warn_reasons(result: Mapping[str, Any]) -> list[str]:
    reasons: list[str] = []
    if _number(result, "outbox_oldest_age_seconds") > 300:
        reasons.append("outbox_oldest_age_over_300s")
    if _integer(result, "outbox_max_depth") > 500:
        reasons.append("outbox_depth_over_500")
    if _number(result, "pagerduty_delay_seconds") >= 90:
        reasons.append("pagerduty_delay_over_90s")
    if _number(result, "max_cpu_or_memory_percent") >= 70:
        reasons.append("resource_over_70_percent")
    return reasons


def evaluate(result: Mapping[str, Any]) -> Evaluation:
    """Evaluate one result record according to the chaos plan.

    Supported fault values are ``wecom_api_429``, ``alertmanager_timeout``,
    ``wecom_api_5xx``, and ``bridge_5xx``. Unknown faults fail closed.
    """
    fault = result.get("fault")
    if fault not in {"wecom_api_429", "alertmanager_timeout", "wecom_api_5xx", "bridge_5xx"}:
        return Evaluation(ABORT, ("unknown_fault",))

    hard = _common_abort_reasons(result)
    if hard:
        return Evaluation(ABORT, tuple(hard))

    warnings = _common_warn_reasons(result)
    reasons: list[str] = []

    if fault == "wecom_api_429":
        if _integer(result, "max_attempts_per_message") > 5:
            hard.append("retry_attempts_over_5")
        if _number(result, "retry_rate_per_message_per_minute") > 6:
            hard.append("retry_rate_over_6_per_minute")
        if _number(result, "recovery_delivery_window_seconds") > 300:
            hard.append("recovery_delivery_over_300s")
        if _integer(result, "dead_letters") > 0:
            hard.append("dead_letter_created")
        if _number(result, "outbox_drain_rate_per_minute") < 100:
            warnings.append("outbox_drain_rate_under_100_per_minute")
        if _number(result, "circuit_breaker_open_seconds") > 120:
            warnings.append("circuit_breaker_open_over_120s")
    elif fault == "alertmanager_timeout":
        if _number(result, "injected_delay_seconds") <= 8:
            hard.append("injected_delay_does_not_exceed_8s_timeout")
        if _integer(result, "max_requests_per_fingerprint") > 2:
            hard.append("requests_per_fingerprint_over_2")
        if _number(result, "recovery_delivery_window_seconds") > 300:
            hard.append("recovery_delivery_over_300s")
        if _number(result, "timeout_error_ratio") > 0.20:
            warnings.append("timeout_error_ratio_over_20_percent")
        if _number(result, "active_request_capacity_percent") >= 90:
            hard.append("active_request_capacity_over_90_percent")
        elif _number(result, "active_request_capacity_percent") >= 70:
            warnings.append("active_request_capacity_over_70_percent")
    elif fault == "wecom_api_5xx":
        if _integer(result, "max_attempts_per_message") > 5:
            hard.append("retry_attempts_over_5")
        if _number(result, "retry_rate_per_message_per_minute") > 6:
            hard.append("retry_rate_over_6_per_minute")
        if _number(result, "recovery_delivery_window_seconds") > 300:
            hard.append("recovery_delivery_over_300s")
        if _integer(result, "critical_enqueue_failures") > 0:
            hard.append("downstream_5xx_enqueue_failure")
        if _integer(result, "critical_dead_letters") > 0:
            hard.append("downstream_5xx_critical_dead_letter")
        if _integer(result, "circuit_breaker_open_seconds") > 120:
            warnings.append("circuit_breaker_open_over_120s")
        if _integer(result, "successful_probes_after_recovery") < 3:
            warnings.append("fewer_than_3_successful_recovery_probes")
    else:  # bridge_5xx
        if _number(result, "recovery_delivery_window_seconds") > 300:
            hard.append("recovery_delivery_over_300s")
        if _integer(result, "max_requests_per_fingerprint") > 2:
            hard.append("requests_per_fingerprint_over_2")
        if _number(result, "alertmanager_retry_storm_rate") > 60:
            hard.append("alertmanager_retry_storm_over_60_per_minute")

    if hard:
        reasons.extend(hard)
        return Evaluation(ABORT, tuple(reasons))

    if not bool(result.get("recovery_5m_clean", False)):
        warnings.append("recovery_5m_clean_not_confirmed")
    if _number(result, "outbox_depth_baseline_ratio") > 1.20:
        warnings.append("outbox_depth_above_baseline_20_percent")
    if not bool(result.get("circuit_breaker_closed", True)):
        warnings.append("circuit_breaker_not_closed")

    reasons.extend(warnings)
    return Evaluation(WARN if reasons else PASS, tuple(reasons))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", help="JSON result file, or '-' for stdin")
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.read() if args.result == "-" else open(args.result, encoding="utf-8").read()
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("result must be a JSON object")
        evaluation = evaluate(result)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"verdict": ABORT, "reasons": [f"invalid_input:{exc}"]}, ensure_ascii=False))
        return 2
    print(json.dumps(evaluation.as_dict(), ensure_ascii=False, indent=2))
    return {PASS: 0, WARN: 1, ABORT: 2}[evaluation.verdict]


if __name__ == "__main__":
    raise SystemExit(main())
