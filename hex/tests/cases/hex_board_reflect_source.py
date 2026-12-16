"""HEX -- BLACKBOARD + REFLECTOR + SOURCE MAP teeth (slices 12-14)."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import blackboard as bb   # noqa: E402
import reflector as rf    # noqa: E402
import source_map as sm   # noqa: E402


def blackboard_teeth():
    board = bb.Blackboard()
    board.assert_fact("port443", "open", "worker-a", evidence="nmap",
                      round_now=1, ttl=5)
    conflict = board.assert_fact("port443", "closed", "worker-b",
                                 round_now=2)
    ok = conflict["status"] == "conflict"
    ok = ok and board.get("port443", 2)["value"] == "open"
    ok = ok and len(board.snapshot(2)["conflicts"]) == 1
    ok = ok and board.get("port443", 99) is None  # expired
    return ok, "conflicts=%d" % len(board.conflicts)


def reflector_teeth():
    run = {"executed": ["s1"], "terminal": "complete with blocked steps",
           "blocked": [{"step": "s2", "decision": "needs_approval",
                        "reasons": ["destructive argv"]}],
           "frontier": {"ratio": 0.5, "top_untested": ["endpoint:/admin"]},
           "retests": [{"finding_id": "f1", "verdict": "inconclusive",
                        "reasons": ["no evidence content"]}]}
    out = rf.reflect(run)
    ok = out["executes"] is False
    ok = ok and out["proposals"][0]["kind"] == "unblock"
    ok = ok and {p["kind"] for p in out["proposals"]} == {
        "unblock", "cover", "retest"}
    return ok, "proposals=%d" % len(out["proposals"])


def source_map_teeth():
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "app.py"), "w") as fh:
            fh.write("@app.get('/login')\ndef login(): pass\n"
                     "@app.post('/api/users')\ndef users(): pass\n")
        with open(os.path.join(tmp, "srv.js"), "w") as fh:
            fh.write("router.delete('/api/users/:id', handler)\n")
        routes = sm.scan_tree(tmp)
    got = {(r["method"], r["route"]) for r in routes}
    ok = got == {("GET", "/login"), ("POST", "/api/users"),
                 ("DELETE", "/api/users/:id")}
    cands = sm.asset_candidates(routes, "example.com")
    ok = ok and len(cands) == 3 and cands[0]["kind"] == "endpoint"
    return ok, "routes=%d" % len(routes)


def register(item):
    item("hex.blackboard.teeth", "HEX blackboard",
         "shared facts carry provenance, conflicts visible not "
         "overwritten, stale facts expire", blackboard_teeth)
    item("hex.reflector.teeth", "HEX reflector",
         "post-run proposals ranked with reasons, reflector never "
         "executes", reflector_teeth)
    item("hex.source.map.teeth", "HEX source map",
         "source-first route extraction across frameworks, asset "
         "candidates for coverage denominator", source_map_teeth)
