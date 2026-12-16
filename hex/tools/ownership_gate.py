#!/usr/bin/env python3
"""HEX -- OWNERSHIP GATE: prove target ownership before testing.

Fusion slice 20 (2026-12-16): mechanism from Devin Red Teaming /
commercial scope control -- a target only enters scope after the
owner proves control (DNS TXT token or well-known file token).
Original Hex implementation.  Tokens are single-use, expire by round,
and verification compares hashes so the stored record never holds a
usable token; unverified targets are denied, never assumed owned.
"""
import hashlib
import json
import secrets
import sys


def _hash(text):
    return hashlib.sha256(str(text).encode()).hexdigest()


class OwnershipGate:
    def __init__(self, ttl_rounds=24):
        self.ttl = ttl_rounds
        self.pending = {}    # target -> {token_hash, issued_round}
        self.verified = {}   # target -> {method, round}

    def issue(self, target, round_now=0):
        token = "hex-verify-" + secrets.token_hex(16)
        self.pending[target] = {"token_hash": _hash(token),
                                "issued_round": round_now}
        return {"target": target, "txt_name": "_hex-verify." + target,
                "txt_value": token,
                "well_known": "https://%s/.well-known/hex-verify.txt"
                              % target}

    def verify(self, target, presented_token, round_now=0,
               method="dns-txt"):
        record = self.pending.get(target)
        if not record:
            return {"verified": False, "reason": "no pending challenge"}
        if round_now - record["issued_round"] > self.ttl:
            del self.pending[target]
            return {"verified": False, "reason": "challenge expired"}
        if _hash(presented_token) != record["token_hash"]:
            return {"verified": False, "reason": "token mismatch"}
        del self.pending[target]
        self.verified[target] = {"method": method, "round": round_now}
        return {"verified": True, "target": target, "method": method}

    def in_scope(self, target):
        return target in self.verified


def main(argv):
    gate = OwnershipGate()
    challenge = gate.issue(argv[1] if len(argv) > 1 else "example.com")
    print(json.dumps(challenge, ensure_ascii=False, indent=1,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
