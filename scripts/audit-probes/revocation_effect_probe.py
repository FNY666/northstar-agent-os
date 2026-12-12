"""Probe: does the revocation protocol deny at the OPERATION, or only at ADMISSION?

The repository's own prose (components/northstar-agent-runtime/loop.py, the
deny_store_path docstring) claims:

    "every dispatch consults the sealed deny ... *before* the gate decides, and
     the refusal row is written before that read, so a revoked scope never
     reaches the gate and 'no row' never reads as 'nothing was denied'."

That is an ADMISSION claim.  The revocation protocol's stronger claim -- the
one the H15 amendment states as A2/A3 -- is that a stale authority is
refused AT THE OPERATION.

This probe runs the real GovernedActionRunner: it admits one dispatch, and
then revokes the scope WHILE the effect is still running.  It then checks
whether the effect was contained.

Run from a COPY of the tree.
"""
import sys, tempfile, threading, time
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
COMPONENT_ROOT = REPO / "components" / "northstar-agent-runtime"
sys.path.insert(0, str(COMPONENT_ROOT))

import forward_seal_ledger as fsl
import observer_verdict_ledger as ovl
import permissions as perm
from deny_hotpath import DenyDispatcher, DenyStore
from governed_action_runner import GovernedActionRunner
from safr_checkpoint import SafrCheckpoint

revoked = threading.Event()
effect_finished = threading.Event()
effect_ran = threading.Event()


def effect(tool, args):
    # The irreversible external effect starts while the scope is still valid.
    effect_ran.set()
    # ... and the host revokes the scope WHILE the effect is in flight.
    revoked.wait(timeout=10)
    effect_finished.set()
    return {"ok": True, "note": "effect completed AFTER the revocation"}


def revoke_after(store, scope):
    # Wait until the effect has actually started, then revoke.
    effect_ran.wait(timeout=10)
    store.revoke(scope, reason="operator revoked mid-effect", seq=1)
    revoked.set()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    store = DenyStore(root / "deny.sqlite3")
    dispatcher = DenyDispatcher(store)

    import os as _os
    runner = GovernedActionRunner(
        safr=SafrCheckpoint(),
        gate=perm.PermissionEngine(allowed_tools=["Deploy"]),
        observer=ovl.ObserverVerdictLedger(),
        ledger=fsl.ForwardSealLedger(_os.urandom(32), _os.urandom(32)),
        deny_dispatcher=dispatcher,
    )

    subject, tool = "agent-a", "Deploy"
    scope = f"{subject}/{tool}"

    revoker = threading.Thread(target=revoke_after, args=(store, scope), daemon=True)
    revoker.start()

    outcome = runner.run(
        intent="agent-tool-call",
        action=tool,
        subject=subject,
        tool=tool,
        tool_args={},
        decision=None,
        executor=effect,
    )

    revoker.join(timeout=10)
    effect_finished.wait(timeout=5)

    print("admission result   :", "executed" if outcome.executed else f"blocked ({outcome.gate})")
    print("revocation landed  :", store.lookup(scope).denied)
    print("effect completed   :", effect_finished.is_set())
    print()
    if outcome.executed and effect_finished.is_set():
        print("VERDICT: the scope was revoked while the effect was in flight, and the")
        print("         effect ran to completion anyway.  Revocation is checked at")
        print("         ADMISSION only; there is no check at the operation.")
    else:
        print("VERDICT: the effect was contained.")
