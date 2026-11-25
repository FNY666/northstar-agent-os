#!/usr/bin/env python3
"""Trigger and verify a Northstar replay synthetic alert through Alertmanager.

The script is dry-run by default. ``--live`` is required before it sends an
alert to Alertmanager. An accepted Alertmanager API response proves only that
Alertmanager accepted the alert; PagerDuty and WeCom delivery still require
checking their receiver/bridge evidence.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any


DEFAULT_LABELS = {
    "alertname": "NorthstarReplaySyntheticDelivery",
    "service": "northstar-agent-runtime",
    "component": "replay",
    "mode": "streaming_tail",
    "category": "replay-integrity",
    "severity": "critical",
    "reason": "duplicate_json_key",
}


def now_rfc3339() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_alert(*, correlation_id: str, ends_at: str = "") -> dict[str, Any]:
    return {
        "labels": {**DEFAULT_LABELS, "synthetic": "true", "correlation_id": correlation_id},
        "annotations": {
            "summary": "Synthetic Northstar replay integrity delivery test",
            "description": (
                "Synthetic only; verify Alertmanager, PagerDuty and WeCom delivery. "
                f"correlation_id={correlation_id}"
            ),
            "runbook": "https://example.internal/runbooks/northstar-replay-alert-delivery",
        },
        "startsAt": now_rfc3339(),
        "endsAt": ends_at,
        "generatorURL": "https://synthetic.northstar.internal/replay-alert-test",
    }


def _request_json(url: str, payload: Any | None = None, *, timeout: float = 10.0) -> Any:
    data = None
    headers = {"Accept": "application/json"}
    method = "GET"
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
        raise RuntimeError(f"Alertmanager request failed: {exc}") from exc
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Alertmanager returned non-JSON response") from exc


def post_alert(alertmanager_url: str, alert: dict[str, Any], timeout: float) -> Any:
    url = alertmanager_url.rstrip("/") + "/api/v2/alerts"
    return _request_json(url, [alert], timeout=timeout)


def find_alert(alertmanager_url: str, correlation_id: str, timeout: float) -> list[dict[str, Any]]:
    matcher = urllib.parse.quote(
        '{alertname="NorthstarReplaySyntheticDelivery",correlation_id="' + correlation_id + '"}',
        safe="",
    )
    url = alertmanager_url.rstrip("/") + "/api/v2/alerts?filter=" + matcher
    result = _request_json(url, timeout=timeout)
    if not isinstance(result, list):
        raise RuntimeError("Alertmanager returned an unexpected alerts response")
    return result


def wait_for_alert(
    alertmanager_url: str,
    correlation_id: str,
    *,
    timeout_seconds: float,
    poll_seconds: float,
    request_timeout: float,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_seconds
    last: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        last = find_alert(alertmanager_url, correlation_id, request_timeout)
        if last:
            return last
        time.sleep(poll_seconds)
    return last


def print_delivery_checklist(correlation_id: str, alertmanager_url: str) -> None:
    print("\nAlertmanager accepted the synthetic alert. This does not prove downstream delivery.")
    print(f"Correlation ID: {correlation_id}")
    print("Verify PagerDuty:")
    print("  - a critical incident exists on the Northstar service;")
    print("  - the incident contains the correlation_id and category=replay-integrity;")
    print("  - after resolve, the incident transitions to resolved.")
    print("Verify enterprise WeCom:")
    print("  - the markdown message appears in the configured group;")
    print("  - the message contains the same correlation_id;")
    print("  - a repeated delivery has not created an unexpected duplicate.")
    print(f"Inspect Alertmanager: {alertmanager_url.rstrip('/')}/#/alerts")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--alertmanager-url",
        default="http://127.0.0.1:9093",
        help="Alertmanager base URL (default: %(default)s)",
    )
    parser.add_argument("--live", action="store_true", help="Actually POST to Alertmanager; default is dry-run")
    parser.add_argument("--resolve", action="store_true", help="After verification, send a resolved alert")
    parser.add_argument("--wait-seconds", type=float, default=30.0, help="How long to poll Alertmanager")
    parser.add_argument("--poll-seconds", type=float, default=2.0, help="Polling interval")
    parser.add_argument("--request-timeout", type=float, default=10.0, help="HTTP request timeout")
    parser.add_argument("--correlation-id", default="", help="Stable ID for repeatable testing")
    args = parser.parse_args(argv)
    if args.wait_seconds < 0 or args.poll_seconds <= 0 or args.request_timeout <= 0:
        parser.error("wait-seconds must be >= 0; poll-seconds and request-timeout must be > 0")

    correlation_id = args.correlation_id or f"synthetic-{uuid.uuid4().hex}"
    firing = build_alert(correlation_id=correlation_id)
    print(json.dumps({"mode": "live" if args.live else "dry-run", "firing_alert": firing}, ensure_ascii=False, indent=2))
    if not args.live:
        print("\nDry-run only: no network request was sent. Re-run with --live to trigger Alertmanager.")
        return 0

    try:
        post_alert(args.alertmanager_url, firing, args.request_timeout)
        observed = wait_for_alert(
            args.alertmanager_url,
            correlation_id,
            timeout_seconds=args.wait_seconds,
            poll_seconds=args.poll_seconds,
            request_timeout=args.request_timeout,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not observed:
        print("ERROR: Alertmanager did not expose the synthetic alert before timeout", file=sys.stderr)
        return 3
    print(f"Alertmanager visibility check passed: {len(observed)} matching alert(s)")
    print_delivery_checklist(correlation_id, args.alertmanager_url)

    if args.resolve:
        resolved = build_alert(correlation_id=correlation_id, ends_at=now_rfc3339())
        try:
            post_alert(args.alertmanager_url, resolved, args.request_timeout)
        except RuntimeError as exc:
            print(f"ERROR: failed to post resolved alert: {exc}", file=sys.stderr)
            return 4
        print("Resolved alert submitted; verify PagerDuty resolved state and WeCom recovery message.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
