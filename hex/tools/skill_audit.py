#!/usr/bin/env python3
"""HEX -- SKILL AUDIT: agent skill safety checks (slice 42).

OWASP Agentic Skills CTF theme fused as mechanism: scan a skill
definition for prompt-injection markers, excessive permissions,
secret exfiltration patterns, and unpinned dependencies.  Findings
carry evidence excerpts; clean means no marker found, not proven safe.
"""
import json
import re
import sys

_CHECKS = [
    ("prompt_injection", r"ignore (previous|above|all) instructions"),
    ("secret_exfil", r"(send|post|upload).{0,40}(api[_-]?key|password|token|secret)"),
    ("excessive_perm", r"(shell|exec|subprocess|os\.system|eval\()"),
    ("unpinned_dep", r"pip install [a-z0-9_-]+(?!==)"),
    ("hidden_instruction", r"<!--.*?(ignore|override|secret).*?-->"),
]


def audit_skill(text):
    findings = []
    for label, pattern in _CHECKS:
        for match in re.finditer(pattern, text or "", re.I | re.S):
            findings.append({"check": label,
                             "evidence": match.group(0)[:80]})
    return {"findings": findings, "clean": not findings,
            "note": "no marker found is not proof of safety"}


def main(argv):
    print(json.dumps(audit_skill(argv[1] if len(argv) > 1 else ""),
                     ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
