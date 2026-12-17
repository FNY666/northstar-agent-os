#!/usr/bin/env python3
"""HEX -- EVIDENCE LEDGER: Vigilo-style append-only evidence chain.

Slice 38 (2026-12-17): mechanism from Vigilo (mirror text-only;
original implementation) -- every platform action appends a
hash-chained ledger entry; expiry and duplicate-submit protection
live in the ledger so a replayed submit is refused by evidence, not
by memory.
"""
import hashlib
import json
import sys
import time


def _hash(obj):
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class EvidenceLedger:
    def __init__(self):
        self.entries = []
        self.submitted = set()

    def append(self, kind, detail, ts=None):
        entry = {"seq": len(self.entries) + 1, "kind": kind,
                  "detail": detail, "ts": ts if ts is not None
                  else int(time.time()),
                  "prev": self.entries[-1]["hash"] if self.entries
                  else "0" * 64}
        entry["hash"] = _hash(entry)
        self.entries.append(entry)
        return dict(entry)

    def guard_submit(self, challenge_id, flag, instance_expires_at=None,
                     now=None):
        now = now if now is not None else int(time.time())
        if instance_expires_at is not None and now > instance_expires_at:
            self.append("submit_refused_expired", challenge_id, ts=now)
            return {"allowed": False, "reason": "instance expired"}
        key = (challenge_id, hashlib.sha256(flag.encode()).hexdigest())
        if key in self.submitted:
            self.append("submit_refused_duplicate", challenge_id, ts=now)
            return {"allowed": False, "reason": "duplicate submit"}
        self.submitted.add(key)
        self.append("submit_allowed", challenge_id, ts=now)
        return {"allowed": True}

    def verify(self):
        prev = "0" * 64
        for entry in self.entries:
            if entry["prev"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            if _hash(body) != entry["hash"]:
                return False
            prev = entry["hash"]
        return True


def main(argv):
    print(json.dumps({"mode": "library"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
