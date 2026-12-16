#!/usr/bin/env python3
"""HEX -- LOGIN DIAG: diagnose login failures, isolate solutions.

Range-gap slices 27-28 (2026-12-16): saved-login field mismatch and
generic errors were undiagnosable; folded official solutions could be
read directly, contaminating autonomy measurement.  LoginDiag
classifies failure pages (field mismatch / wrong password / account
missing / rate limited / verification pending / unknown) from page
signals without guessing credentials.  SolutionIsolation refuses to
surface solution content until the attempt is recorded terminal.
"""
import json
import re
import sys

_SIGNALS = [
    ("rate_limited", r"too many|rate limit|try again later|locked"),
    ("verification_pending", r"verify your email|verification|confirm your"),
    ("account_missing", r"no account|not found|doesn'?t exist|no user"),
    ("wrong_password", r"incorrect password|wrong password|invalid credentials"),
    ("field_mismatch", r"invalid email|enter a valid|username is required"),
]


def diagnose(page_text, fields_present=()):
    text = page_text or ""
    for label, pattern in _SIGNALS:
        if re.search(pattern, text, re.I):
            return {"diagnosis": label, "fields_present": list(fields_present)}
    if not fields_present:
        return {"diagnosis": "field_mismatch", "fields_present": [],
                "reason": "no login fields detected"}
    return {"diagnosis": "unknown", "fields_present": list(fields_present)}


class SolutionIsolation:
    def __init__(self):
        self.attempts = {}

    def start(self, challenge):
        self.attempts[challenge] = {"state": "attempting"}

    def finish(self, challenge, outcome):
        if challenge not in self.attempts:
            raise ValueError("attempt not started")
        self.attempts[challenge] = {"state": "terminal",
                                    "outcome": outcome}

    def may_read_solution(self, challenge):
        record = self.attempts.get(challenge)
        return bool(record and record["state"] == "terminal")


def main(argv):
    print(json.dumps(diagnose(argv[1] if len(argv) > 1 else ""),
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
