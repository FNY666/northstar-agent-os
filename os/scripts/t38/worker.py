#!/usr/bin/env python3
"""Process-level worker for Task 38. Each call is one OS process, so injected crashes are real exits.

Usage: worker.py DB reserve RID EID EHASH TOKEN EXPIRES
       worker.py DB consume RID NOW
Env:   T38_TIMEOUT   busy timeout in seconds (default 0)
       T38_CRASH     before_commit : os._exit(77) inside the atomic boundary, before COMMIT
                     after_commit  : COMMIT succeeds, then os._exit(78) before the ACK is printed
Prints one JSON line on success. A crash prints nothing.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rsv  # noqa: E402


def main() -> int:
    db, op = sys.argv[1], sys.argv[2]
    c = rsv.open_db(db, timeout=float(os.environ.get("T38_TIMEOUT", "0")))
    crash = os.environ.get("T38_CRASH", "")

    def hook(point):
        if crash == "before_commit" and point == "before_commit":
            os._exit(77)

    if op == "reserve":
        rid, eid, ehash, token, expires = sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]), int(sys.argv[7])
        out = rsv.reserve(c, rid, eid, ehash, token, expires)
    elif op == "consume":
        rid, now = sys.argv[3], int(sys.argv[4])
        out = rsv.consume(c, rid, now, hook=hook)
        if crash == "after_commit" and out == ("CONSUMED", None):
            os._exit(78)  # the commit is durable; the ACK never leaves the process
    else:
        raise SystemExit(f"unknown op {op}")
    print(json.dumps(list(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
