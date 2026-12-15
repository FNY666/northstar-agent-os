#!/usr/bin/env python3
"""HEX -- the APPROVAL GATE: guard/intercept for tool execution.

Absorption note (2026-12-16, fusion slice 3): mechanism learned from
ARTEX's guard/intercept approval gate (guard/ + intercept/ in
BaaRai/ARTEX, AGPL-3.0, really built and tested in isolation during
slice 1) -- every tool call passes a gate, approvals are recorded and
auditable, and the deny path is a first-class outcome.  Original Hex
implementation; no ARTEX code copied.

THE FAULTS THIS REFUSES
-----------------------
  1. UNKNOWN TOOL RUNS ANYWAY.  A tool not on the allowlist is denied,
     fail closed -- not "allowed with a warning".
  2. APPROVAL FOR ONE COMMAND, EXECUTION OF ANOTHER.  An approval is
     bound to the exact argv hash; changing one argument invalidates it.
  3. SELF-APPROVAL.  Approver must differ from requester.
  4. STANDING APPROVAL.  Approvals are single-use and expire after a
     bounded number of rounds; replaying a consumed approval is denied.
  5. SCOPE ESCAPE.  A call naming a target outside the declared scope
     set is denied even if the tool itself is allowlisted.
  6. SILENT HISTORY.  Every decision (allow / deny / needs_approval)
     appends to a hash-chained audit log; tampering with an earlier
     entry breaks verification of the whole chain.
"""
import hashlib
import json
import re
import sys

DESTRUCTIVE = {"rm", "mkfs", "dd", "shutdown", "reboot", "kill",
               "drop", "delete", "wipe", "format"}


def _hash(obj):
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


class ApprovalGate:
    def __init__(self, allowlist, scope=(), approval_ttl_rounds=6):
        self.allowlist = set(allowlist)
        self.scope = set(scope)
        self.ttl = int(approval_ttl_rounds)
        self.approvals = {}   # approval_id -> record
        self.audit = []       # hash-chained decision log
        self._seq = 0

    # ------------------------------------------------------------ audit
    def _log(self, entry):
        entry = dict(entry)
        entry["prev"] = self.audit[-1]["hash"] if self.audit else "0" * 64
        entry["hash"] = _hash({k: v for k, v in entry.items()})
        self.audit.append(entry)
        return entry

    def verify_audit(self):
        prev = "0" * 64
        for entry in self.audit:
            if entry["prev"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            if _hash(body) != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    # --------------------------------------------------------- approval
    @staticmethod
    def _canonical_principal(pid):
        p = str(pid).strip().lower().split("/session")[0]
        if "@" in p:
            local, _, domain = p.partition("@")
            p = local.split("+")[0] + "@" + domain
        return p

    def approve(self, requester, approver, argv, round_now, cwd=""):
        if self._canonical_principal(approver) == \
                self._canonical_principal(requester):
            raise ValueError("self-approval refused")
        self._seq += 1
        approval_id = "appr-%d" % self._seq
        self.approvals[approval_id] = {
            "id": approval_id, "requester": requester,
            "approver": approver, "argv_hash": _hash(list(argv)),
            "issued_round": int(round_now), "used": False, "cwd": cwd}
        return approval_id

    # ----------------------------------------------------------- decide
    def decide(self, requester, argv, target=None, approval_id=None,
               round_now=0, cwd=""):
        argv = list(argv)
        tool = argv[0] if argv else ""
        reasons = []
        decision = "allow"
        if tool not in self.allowlist:
            decision = "deny"
            reasons.append("tool not on allowlist: %r" % tool)
        if self.scope and target is None:
            decision = "deny"
            reasons.append("no target named while scope is set")
        elif target is not None and ".." in str(target).split("/"):
            decision = "deny"
            reasons.append("target contains path traversal: %r" % target)
        elif target is not None and self.scope and target not in self.scope:
            decision = "deny"
            reasons.append("target outside scope: %r" % target)
        # destructive detection must survive path/case/shell wrapping:
        # /bin/RM, bash -c "rm -rf /", sh -c '...' all count.
        tokens = set()
        for a in argv:
            for piece in re.split(r"[^a-z0-9]+", a.lower()):
                if piece:
                    tokens.add(piece)
            tokens.add(a.lower().rsplit("/", 1)[-1])
        joined = " ".join(argv).lower()
        destructive = bool(DESTRUCTIVE & tokens) or any(
            (" %s " % v) in (" %s " % joined) or joined.startswith(v + " ")
            for v in DESTRUCTIVE)
        if tokens & {"bash", "sh", "zsh", "python", "python3", "perl"} and \
                any(a in ("-c", "-e") for a in argv):
            destructive = True
            reasons.append("interpreter -c/-e inline code")
        if destructive and any(any(c in a for c in "*?[") for a in argv):
            decision = "deny"
            reasons.append("glob in destructive argv: expansion not approvable")
        if decision == "allow" and destructive:
            decision = "needs_approval"
            reasons.append("destructive verb in argv")
        if decision == "needs_approval" and approval_id:
            appr = self.approvals.get(approval_id)
            if appr is None:
                decision = "deny"
                reasons.append("unknown approval")
            elif appr["used"]:
                decision = "deny"
                reasons.append("approval already consumed (replay)")
            elif appr["argv_hash"] != _hash(argv):
                decision = "deny"
                reasons.append("approval bound to different argv")
            elif appr.get("cwd", "") != cwd:
                decision = "deny"
                reasons.append("approval bound to different cwd")
            elif appr["requester"] != requester:
                decision = "deny"
                reasons.append("approval issued to another requester")
            elif int(round_now) - appr["issued_round"] > self.ttl:
                decision = "deny"
                reasons.append("approval expired")
            else:
                appr["used"] = True
                decision = "allow"
                reasons.append("approved by %s" % appr["approver"])
        entry = self._log({"requester": requester, "argv": argv,
                           "target": target, "decision": decision,
                           "reasons": reasons, "round": int(round_now),
                           "approval_id": approval_id})
        return {"decision": decision, "reasons": reasons,
                "audit_hash": entry["hash"]}


def main(argv):
    if len(argv) < 2:
        print("usage: approval_gate.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    gate = ApprovalGate(case["allowlist"], case.get("scope", ()))
    out = []
    for step in case.get("steps", []):
        if step["op"] == "approve":
            out.append({"approval_id": gate.approve(
                step["requester"], step["approver"], step["argv"],
                step.get("round", 0))})
        else:
            out.append(gate.decide(
                step["requester"], step["argv"], step.get("target"),
                step.get("approval_id"), step.get("round", 0)))
    print(json.dumps({"results": out, "audit_ok": gate.verify_audit()},
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
