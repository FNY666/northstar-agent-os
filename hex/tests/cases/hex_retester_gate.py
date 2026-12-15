"""HEX -- RETESTER (three-state) + APPROVAL GATE (guard/intercept).

Fusion slices 2-3 (2026-12-16) from the ARTEX mechanism, reimplemented
in Hex Python after ARTEX was really built/tested in isolation.

Teeth:
  retester -- self-certification refused; "fixed" without comparable
  env / negative control downgraded to inconclusive and disposition
  does not move; only a real fixed flips disposition; original
  evidence never overwritten.
  gate -- unknown tool denied; scope escape denied; destructive argv
  needs approval; approval bound to exact argv, single-use, expiring,
  no self-approval; audit chain tamper-evident.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import approval_gate as ag  # noqa: E402
import retester as rt       # noqa: E402

EV = "b" * 64
NC = {"request": "GET /health", "observed": "200 ok"}


def retester_three_state():
    f = rt.Finding("find1", "finder-a", EV)
    # self-certification refused outright
    try:
        rt.retest(f, "finder-a", "fixed", EV, negative_control=NC,
                  comparable_env=True, trigger_still_works=False)
        self_cert = False
    except rt.RetestError:
        self_cert = True
    # "fixed" claim without comparable env -> downgraded, no disposition move
    e1 = rt.retest(f, "retester-b", "fixed", EV, negative_control=NC,
                   comparable_env=False, trigger_still_works=False)
    ok = self_cert and e1["verdict"] == "inconclusive" and e1["downgraded"]
    ok = ok and f.disposition == "open"
    # reproduced keeps disposition, original evidence untouched
    e2 = rt.retest(f, "retester-b", "reproduced", EV, negative_control=NC,
                   trigger_still_works=True)
    ok = ok and e2["verdict"] == "reproduced" and f.disposition == "open"
    ok = ok and f.evidence_hash == EV
    # fixed without recomputable content downgrades (pojia A6)
    e2b = rt.retest(f, "retester-c", "fixed", EV, negative_control=NC,
                    comparable_env=True, trigger_still_works=False)
    ok = ok and e2b["verdict"] == "inconclusive"
    # alias identity is still self-certification (pojia A1)
    f2 = rt.Finding("find2", "alice@x", EV)
    try:
        rt.retest(f2, "alice+retest@x", "inconclusive",
                  blocked_reason="x")
        ok = False
    except rt.RetestError:
        pass
    # real fixed: comparable env + trigger fails + negative control works
    import hashlib as _h
    ev_hash = _h.sha256(b"raw evidence").hexdigest()
    e3 = rt.retest(f, "retester-c", "fixed", ev_hash,
                   evidence_content="raw evidence",
                   negative_control=NC,
                   comparable_env=True, trigger_still_works=False)
    ok = ok and e3["verdict"] == "fixed" and f.disposition == "fixed"
    ok = ok and len(f.history) == 4 and f.evidence_hash == EV
    return ok, "self_cert_refused=%s downgraded=%s disposition=%s hist=%d" % (
        self_cert, e1["downgraded"], f.disposition, len(f.history))


def approval_gate_teeth():
    gate = ag.ApprovalGate(["nmap", "curl", "rm"], scope=["host-a"])
    ok = gate.decide("w1", ["nmap", "-sV", "host-a"], "host-a")["decision"] == "allow"
    ok = ok and gate.decide("w1", ["evil-tool"], "host-a")["decision"] == "deny"
    ok = ok and gate.decide("w1", ["nmap", "host-b"], "host-b")["decision"] == "deny"
    # destructive needs approval; no approval -> not allowed
    d = gate.decide("w1", ["rm", "-rf", "/tmp/x"], "host-a")
    ok = ok and d["decision"] == "needs_approval"
    # self-approval refused
    try:
        gate.approve("w1", "w1", ["rm", "-rf", "/tmp/x"], 0)
        ok = False
    except ValueError:
        pass
    appr = gate.approve("w1", "boss", ["rm", "-rf", "/tmp/x"], 0)
    # approval bound to exact argv: different argv denied, approval not consumed
    ok = ok and gate.decide("w1", ["rm", "-rf", "/etc"], "host-a",
                            appr, 1)["decision"] == "deny"
    ok = ok and gate.decide("w1", ["rm", "-rf", "/tmp/x"], "host-a",
                            appr, 1)["decision"] == "allow"
    # replay denied
    ok = ok and gate.decide("w1", ["rm", "-rf", "/tmp/x"], "host-a",
                            appr, 2)["decision"] == "deny"
    # expired approval denied
    appr2 = gate.approve("w1", "boss", ["rm", "-rf", "/tmp/y"], 0)
    ok = ok and gate.decide("w1", ["rm", "-rf", "/tmp/y"], "host-a",
                            appr2, 99)["decision"] == "deny"
    # wrapping bypasses still need approval; unnamed target denied
    ok = ok and gate.decide("w1", ["/bin/RM", "-rf", "/tmp/x"],
                            "host-a")["decision"] in ("needs_approval", "deny")
    gate2 = ag.ApprovalGate(["bash", "nmap"], scope=["host-a"])
    ok = ok and gate2.decide("w1", ["bash", "-c", "rm -rf /"],
                             "host-a")["decision"] == "needs_approval"
    ok = ok and gate2.decide("w1", ["nmap", "-sV"])["decision"] == "deny"
    # pojia B2/B4/B6: equals-form verb, traversal, glob
    gate3 = ag.ApprovalGate(["tool", "rm"], scope=["host-a"])
    ok = ok and gate3.decide("w1", ["tool", "--action=delete", "/data"],
                             "host-a")["decision"] == "needs_approval"
    ok = ok and gate3.decide("w1", ["tool", "x"], "../etc")["decision"] == "deny"
    ok = ok and gate3.decide("w1", ["rm", "-rf", "/tmp/*"],
                             "host-a")["decision"] == "deny"
    # audit chain verifies, and tampering breaks it
    ok = ok and gate.verify_audit()
    gate.audit[0]["decision"] = "deny"
    ok = ok and not gate.verify_audit()
    return ok, "audit_entries=%d" % len(gate.audit)


def register(item):
    item("hex.retester.three.state",
         "HEX retester",
         "independent three-state retest: self-certification refused, "
         "unproven fixed downgraded to inconclusive, only real fixed "
         "flips disposition, original evidence preserved",
         retester_three_state)
    item("hex.approval.gate.teeth",
         "HEX approval gate",
         "unknown tool and scope escape denied, destructive argv needs "
         "argv-bound single-use expiring approval, no self-approval, "
         "hash-chained audit log is tamper-evident",
         approval_gate_teeth)
