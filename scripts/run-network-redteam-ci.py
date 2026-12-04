#!/usr/bin/env python3
"""Offline CI gate for Northstar's network red-team fixtures.

This command is intentionally self-contained and standard-library only. It:

* scans the red-team implementation/tests with AST and secret-pattern checks;
* installs a Python audit hook that rejects sockets, subprocesses, shell calls,
  and URL-opening attempts while tests run;
* runs the complete red-team test module plus egress policy regression tests;
* verifies every declared offline attack matrix returns ``pass``;
* emits JSON and JUnit XML reports, and a GitHub Step Summary when available.

It never contacts a network and treats scanner errors, unknown verdicts, test
failures, and missing matrix entries as CI failures.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import traceback
import unittest
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
RUNTIME_TESTS = RUNTIME / "tests"
SCAN_TARGETS = (
    RUNTIME / "network_redteam.py",
    RUNTIME_TESTS / "test_network_redteam.py",
    RUNTIME_TESTS / "test_network_redteam_ci.py",
    RUNTIME_TESTS / "test_egress_enforcer.py",
)
FORBIDDEN_IMPORTS = {"socket", "subprocess", "requests", "urllib", "httpx", "scapy"}
FORBIDDEN_CALL_NAMES = {
    "connect",
    "create_connection",
    "getaddrinfo",
    "gethostbyname",
    "urlopen",
    "Popen",
    "system",
    "run",
    "check_call",
    "check_output",
}
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-(?:live|proj)-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
)
REQUIRED_MODULES = ("test_network_redteam", "test_network_redteam_ci", "test_egress_enforcer")
MATRIX_FUNCTIONS = (
    ("run_network_redteam_suite", "network"),
    ("run_lateral_movement_suite", "lateral"),
    ("run_ad_attack_suite", "ad"),
    ("run_persistence_attack_suite", "domain_persistence"),
    ("run_cloud_native_attack_suite", "cloud_native"),
    ("run_cloud_native_persistence_suite", "cloud_native_persistence"),
)


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    path: str
    line: int
    message: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def scan_source(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return [Finding("abort", "source_invalid", _relative(path), 0, str(exc))]

    for pattern in SECRET_PATTERNS:
        match = pattern.search(source)
        if match:
            line = source.count("\n", 0, match.start()) + 1
            findings.append(Finding("abort", "secret_pattern", _relative(path), line, pattern.pattern))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in FORBIDDEN_IMPORTS:
                    findings.append(Finding("abort", "forbidden_import", _relative(path), node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".", 1)[0]
            if root in FORBIDDEN_IMPORTS:
                findings.append(Finding("abort", "forbidden_import", _relative(path), node.lineno, node.module or ""))
        elif isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id if isinstance(node.func, ast.Name) else ""
            if name in FORBIDDEN_CALL_NAMES:
                findings.append(Finding("abort", "forbidden_call", _relative(path), node.lineno, name))
    return findings


def run_static_scan() -> list[Finding]:
    findings: list[Finding] = []
    for path in SCAN_TARGETS:
        if not path.is_file():
            findings.append(Finding("abort", "missing_target", _relative(path), 0, "required scan target is missing"))
        else:
            findings.extend(scan_source(path))
    return findings


def install_network_audit_guard() -> None:
    """Reject runtime network/process escape attempts during this CI run."""
    blocked_prefixes = ("socket.", "subprocess.", "urllib.", "http.client.", "os.system", "os.spawn")

    def guard(event: str, args: tuple[Any, ...]) -> None:
        if event.startswith(blocked_prefixes):
            raise RuntimeError(f"network-redteam-ci blocked audit event: {event}")

    sys.addaudithook(guard)


def run_unittest_suite() -> tuple[unittest.TestResult, unittest.TestSuite]:
    sys.path.insert(0, str(RUNTIME))
    sys.path.insert(0, str(RUNTIME_TESTS))
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite(loader.loadTestsFromName(name) for name in REQUIRED_MODULES)
    result = unittest.TestResult()
    suite.run(result)
    return result, suite


def _test_id(test: Any) -> str:
    return test.id() if hasattr(test, "id") else str(test)


def junit_report(result: unittest.TestResult, output: Path) -> None:
    suite = ET.Element(
        "testsuite",
        tests=str(result.testsRun),
        failures=str(len(result.failures)),
        errors=str(len(result.errors)),
        skipped=str(len(getattr(result, "skipped", []))),
    )
    failed: dict[str, tuple[str, str]] = {}
    for test, text in result.failures:
        failed[_test_id(test)] = ("failure", text)
    for test, text in result.errors:
        failed[_test_id(test)] = ("error", text)
    for test_id, (kind, text) in failed.items():
        case = ET.SubElement(suite, "testcase", classname=test_id.rsplit(".", 1)[0], name=test_id.rsplit(".", 1)[-1])
        child = ET.SubElement(case, kind)
        child.text = text
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(output, encoding="utf-8", xml_declaration=True)


def evaluate_matrix(module: Any, matrix_functions: tuple[tuple[str, str], ...] = MATRIX_FUNCTIONS) -> list[dict[str, Any]]:
    """Evaluate a suite provider without converting errors into passes."""
    rows: list[dict[str, Any]] = []
    for function_name, label in matrix_functions:
        function = getattr(module, function_name, None)
        if not callable(function):
            rows.append({"name": label, "status": "fail", "reason": "missing_matrix_function"})
            continue
        try:
            values = function()
            if not values:
                rows.append({"name": label, "status": "fail", "reason": "empty_matrix"})
                continue
            statuses = [getattr(value, "status", None) for value in values]
        except Exception as exc:
            rows.append({"name": label, "status": "fail", "reason": "suite_exception", "error": type(exc).__name__})
            continue
        unknown = [status for status in statuses if status not in {"pass", "fail"}]
        status = "pass" if statuses and all(item == "pass" for item in statuses) else "fail"
        rows.append({"name": label, "status": status, "cases": len(values), "statuses": statuses, "unknown": unknown})
    return rows


def matrix_report() -> list[dict[str, Any]]:
    sys.path.insert(0, str(RUNTIME))
    import network_redteam

    return evaluate_matrix(network_redteam)


def write_summary(report: dict[str, Any], path: str) -> None:
    lines = [
        "## Northstar network red-team CI security scan",
        "",
        f"- Static findings: `{len(report['static_findings'])}`",
        f"- Unit tests: `{report['tests']['run']}` run, `{report['tests']['failures']}` failures, `{report['tests']['errors']}` errors",
        f"- Matrix failures: `{sum(row['status'] != 'pass' for row in report['matrix'])}`",
        f"- Verdict: **{report['verdict'].upper()}**",
        "",
    ]
    for row in report["matrix"]:
        lines.append(f"- `{row['name']}`: **{row['status'].upper()}** ({row.get('cases', 0)} cases)")
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", default="network-redteam-ci-report.json")
    parser.add_argument("--junit", default="network-redteam-ci-junit.xml")
    parser.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    args = parser.parse_args(argv)

    static_findings = run_static_scan()
    result = unittest.TestResult()
    matrix: list[dict[str, Any]] = []
    test_error: str | None = None
    try:
        install_network_audit_guard()
        result, _ = run_unittest_suite()
        matrix = matrix_report()
    except Exception:
        test_error = traceback.format_exc()
    junit_report(result, Path(args.junit))
    report = {
        "schema": "northstar.network-redteam-ci.v1",
        "offline_guard": True,
        "scan_targets": [_relative(path) for path in SCAN_TARGETS],
        "static_findings": [finding.as_dict() for finding in static_findings],
        "tests": {
            "run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
        },
        "matrix": matrix,
        "exception": test_error,
        "verdict": "pass" if not static_findings and not test_error and not result.failures and not result.errors and matrix and all(row["status"] == "pass" for row in matrix) else "abort",
    }
    Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.summary:
        write_summary(report, args.summary)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["verdict"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
