#!/usr/bin/env python3
"""Task 34 controller process. One invocation = one process, so crashes are real process exits.

Usage:
  controller_cli.py --dir D [--nowit] [--resdedupe 0|1] <command> [options]

Commands:
  init                                  create the world and take generation 1
  takeover [--crash P]                  new generation (fences store, witness, resource)
  open --gen G                          check that generation G is current (fail closed)
  issue --gen G --wid W --eid E --hash H
  run --gen G --wid W --eid E --hash H [--resfault F] [--crash P]
  recover --gen G [--crash P]
  resolve --gen G --eid E
  reconcile --wid W --eid E           read-only resolution after an UNKNOWN commit
  status
Output: one JSON line on stdout. Injected crashes exit with code 77 and print nothing.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import t34  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--nowit", action="store_true")
    ap.add_argument("--resdedupe", default="1")
    ap.add_argument("cmd")
    ap.add_argument("--gen", type=int)
    ap.add_argument("--wid")
    ap.add_argument("--eid")
    ap.add_argument("--hash")
    ap.add_argument("--resfault")
    ap.add_argument("--crash")
    a = ap.parse_args()

    d = a.dir
    os.makedirs(d, exist_ok=True)
    store = os.path.join(d, "store.db")
    res = t34.Resource(os.path.join(d, "resource.db"), dedupe=a.resdedupe == "1")
    wit = None if a.nowit else t34.Witness(os.path.join(d, "witness.db"))

    protection = "WITNESS_SAME_HOST_NOT_INDEPENDENT" if wit is not None else "NOT_PROVIDED"

    def out(obj):
        obj.setdefault("rollback_protection", protection)
        print(json.dumps(obj, sort_keys=True))
        return 0

    try:
        if a.cmd == "init":
            info = t34.bootstrap(d, with_witness=not a.nowit, dedupe=a.resdedupe == "1")
            return out({"gen": info["ctl"].gen})
        if a.cmd == "reconcile":
            return out(t34.reconcile(store, a.wid, a.eid))
        if a.cmd == "takeover":
            ctl = t34.takeover(store, wit, res, crash=a.crash)
            return out({"gen": ctl.gen})
        ctl = t34.open_controller(store, wit, res, a.gen, crash=a.crash) if a.cmd != "status" else None
        if a.cmd == "open":
            return out({"gen": ctl.gen, "ok": True})
        if a.cmd == "status":
            c = t34.Controller(store, res, wit, -1)
            return out({"store": c.status(), "resource_max_token": res.max_token(),
                        "witness_gen": wit.get() if wit else None})
        if a.cmd == "issue":
            ctl.issue(a.wid, a.eid, a.hash)
            return out({"issued": a.wid})
        if a.cmd == "run":
            r = ctl.run(a.wid, a.eid, a.hash, fault=a.resfault)
            return out({**r, "sends": ctl.sends})
        if a.cmd == "recover":
            return out({"recovered": ctl.recover(), "sends": ctl.sends})
        if a.cmd == "resolve":
            return out(ctl.resolve_absent(a.eid))
        ap.error(f"unknown command {a.cmd}")
    except t34.Reject as r:
        obj = {"reject": r.code}
        if r.detail:
            obj["detail"] = r.detail  # structured evidence; absent when there is none
        return out(obj)


if __name__ == "__main__":
    sys.exit(main())
