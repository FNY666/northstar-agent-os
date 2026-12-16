#!/usr/bin/env python3
"""HEX -- BLACKBOARD: shared fact board with provenance and conflicts.

Fusion slice 12 (2026-12-16): mechanism from Cairn/PentAGI-style
multi-agent coordination -- agents coordinate through a shared board
instead of message chains.  Original Hex implementation.  Every fact
carries who asserted it and on what evidence; two agents asserting
different values for the same key produce a visible conflict, never a
silent overwrite; stale facts expire by round.
"""
import json
import sys


class Blackboard:
    def __init__(self):
        self.facts = {}      # key -> {value, by, evidence, round, ttl}
        self.conflicts = []

    def assert_fact(self, key, value, by, evidence="", round_now=0, ttl=0):
        existing = self.facts.get(key)
        if existing and existing["value"] != value:
            self.conflicts.append(
                {"key": key, "old": existing["value"], "old_by": existing["by"],
                 "new": value, "new_by": by, "round": round_now})
            return {"status": "conflict", "key": key}
        self.facts[key] = {"value": value, "by": by, "evidence": evidence,
                           "round": round_now, "ttl": ttl}
        return {"status": "asserted", "key": key}

    def get(self, key, round_now=0):
        fact = self.facts.get(key)
        if not fact:
            return None
        if fact["ttl"] and round_now - fact["round"] > fact["ttl"]:
            return None
        return dict(fact)

    def snapshot(self, round_now=0):
        return {"facts": {k: dict(v) for k, v in sorted(self.facts.items())
                          if self.get(k, round_now) is not None},
                "conflicts": list(self.conflicts)}


def main(argv):
    if len(argv) < 2:
        print("usage: blackboard.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    board = Blackboard()
    for a in case.get("assertions", []):
        board.assert_fact(**a)
    print(json.dumps(board.snapshot(case.get("round_now", 0)),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
