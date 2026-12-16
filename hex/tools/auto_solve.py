#!/usr/bin/env python3
"""HEX -- AUTO SOLVE: challenge pipeline wiring the fusion slices.

Slice 35 (2026-12-16): read challenge -> attachment audit -> plan ->
request replay / terminal / blind oracle -> submit -> record gaps.
Every step is evidence-bound; solution isolation enforced (official
solution unreadable until attempt terminal); run limits hard-stop;
failure records the gap instead of guessing.
"""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attachment_pipeline as ap   # noqa: E402
import login_diag as ld            # noqa: E402
import request_replay as rr        # noqa: E402
import run_limits as rl            # noqa: E402
import terminal_evidence as te     # noqa: E402

_FLAG = re.compile(r"flag\{[^}]+\}|[A-Z0-9_]{3,}\{[^}]+\}")


class AutoSolve:
    def __init__(self, name, max_steps=50):
        self.name = name
        self.limits = rl.RunLimits(max_steps=max_steps)
        self.isolation = ld.SolutionIsolation()
        self.isolation.start(name)
        self.session = rr.ReplaySession()
        self.evidence = []
        self.gaps = []

    def _step(self, kind, detail):
        verdict = self.limits.step()
        if not verdict["allowed"]:
            self.gaps.append("run limit: " + verdict["reason"])
            raise RuntimeError("run limit: " + verdict["reason"])
        self.evidence.append({"kind": kind, "detail": str(detail)[:200]})

    def audit_attachment(self, path, dest):
        info = ap.process(path, dest)
        self._step("attachment", info["extracted"])
        return info

    def probe(self, method, url, body=None):
        out = self.session.replay(method, url, body=body)
        self._step("replay", "%s %s -> %s" % (method, url, out["status"]))
        return out

    def run_terminal(self, argv):
        bundle = te.capture(argv)
        self._step("terminal", argv)
        return bundle

    @staticmethod
    def extract_flag(text):
        match = _FLAG.search(text or "")
        return match.group(0) if match else None

    def submit(self, flag, checker):
        """checker(flag)->bool is the platform/local verifier."""
        self._step("submit", hashlib.sha256(flag.encode()).hexdigest()[:12])
        accepted = bool(checker(flag))
        self.isolation.finish(self.name, "solved" if accepted else "failed")
        if not accepted:
            self.gaps.append("flag rejected by checker")
        return {"accepted": accepted, "flag_hash":
                hashlib.sha256(flag.encode()).hexdigest(),
                "evidence_steps": len(self.evidence),
                "gaps": list(self.gaps),
                "solution_readable":
                    self.isolation.may_read_solution(self.name)}


def main(argv):
    print(json.dumps({"mode": "library"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
