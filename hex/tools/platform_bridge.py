#!/usr/bin/env python3
"""HEX -- PLATFORM BRIDGE: challenge read / instance / flag submit.

Slice 36 (2026-12-17): three interfaces between Hex pipeline and a
competition platform.  Session cookies are caller-supplied (browser
session bridge); the bridge never stores credentials.  Flag submit
requires explicit human confirmation flag=True from the caller --
the bridge refuses unconfirmed submits.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import request_replay as rr  # noqa: E402


class PlatformBridge:
    def __init__(self, base_url, cookies=None):
        self.base = base_url.rstrip("/")
        self.session = rr.ReplaySession()
        if cookies:
            self.session.cookies.update(cookies)

    def read_challenge(self, challenge_id):
        out = self.session.replay(
            "GET", "%s/challenges/%s" % (self.base, challenge_id))
        return {"status": out["status"], "body": out["body"]}

    def start_instance(self, challenge_id):
        out = self.session.replay(
            "POST", "%s/challenges/%s/instance" % (self.base, challenge_id),
            body={})
        return {"status": out["status"], "body": out["body"]}

    def submit_flag(self, challenge_id, flag, human_confirmed=False):
        if not human_confirmed:
            return {"submitted": False,
                    "reason": "human confirmation required before submit"}
        out = self.session.replay(
            "POST", "%s/challenges/%s/submit" % (self.base, challenge_id),
            body={"flag": flag})
        return {"submitted": True, "status": out["status"],
                "body": out["body"]}


def main(argv):
    print(json.dumps({"mode": "library"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
