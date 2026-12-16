"""HEX -- VERIFY LOOP teeth (slice 21, Plumb mechanisms)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import verify_loop as vl  # noqa: E402


def verify_loop_teeth():
    loop = vl.VerifyLoop("lab-target")
    # analysis refused before deployment observed
    try:
        loop.live_receipt("f1", "alice", "poc", "uid=0")
        ok = False
    except ValueError:
        ok = True
    ok = ok and not loop.verify_deployment(False, [], False, "")["ready"]
    ok = ok and loop.verify_deployment(True, [8080], True,
                                       "ss -lntp output")["ready"]
    receipt = loop.live_receipt("f1", "alice", "poc-script", "uid=0(root)")
    ok = ok and len(receipt["hash"]) == 64
    # blind replay: finder cannot validate own finding
    ok = ok and not loop.blind_replay("f1", "alice", "uid=0(root)")["verified"]
    ok = ok and loop.blind_replay("f1", "bob", "uid=0(root)")["verified"]
    ok = ok and not loop.blind_replay("f1", "carol", "uid=1000")["verified"]
    # falsification: independent, empty refutation survives
    ok = ok and loop.falsify("f1", "dave", "")["survives"]
    ok = ok and not loop.falsify("f1", "alice", "")["survives"]
    # trace chain verifies, tamper fails
    export = loop.export_trace()
    ok = ok and vl.VerifyLoop.verify_trace(export)
    export["trace"][0]["content"] = "rewritten"
    ok = ok and not vl.VerifyLoop.verify_trace(export)
    return ok, "receipts=%d trace=%d" % (len(loop.receipts),
                                         len(loop.trace))


def register(item):
    item("hex.verify.loop.teeth", "HEX verify loop",
         "deployment readiness before analysis, live receipt hashes, "
         "independent blind replay, falsification, hash-chained "
         "reasoning trace", verify_loop_teeth)
