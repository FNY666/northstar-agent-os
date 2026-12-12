"""Probe: does the durable-runner's fence prevent the EFFECT, or only the write?

The repo's own test (test_runner.py::test_stolen_lease_refuses_the_stale_write_and_raises_fencing)
proves that a taken-over holder's `step.finished` does not land.  It does NOT
prove that the action's irreversible effect did not happen -- and the action
runs BEFORE the fence check.

This probe makes the effect observable (a file written to the world) and
checks whether it survives the takeover.

Run from a COPY of the tree (the probe must not mutate the shared tree).
"""
import sys, tempfile, os
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
COMPONENT_ROOT = REPO / "components" / "northstar-durable-run"
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(COMPONENT_ROOT.parent / "northstar-run-evidence"))

from durable_contract import RunContract
from event_store import EventStore
from runner import DurableRunner, FencingError, LeaseManager, StepPlan

RUN = RunContract.from_dict({
    "schema_version": "northstar.durable-run.v1", "task_id": "task-001",
    "thread_id": "thread-001", "run_id": "run-001", "parent_run_id": None,
    "status": "planned", "deadline_at": 2000,
    "scope_snapshot": ["workspace:read", "workspace:write"], "trace_id": "trace-001",
})

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    effect = root / "world.txt"
    lease_path = root / "run.lease.json"
    store = EventStore(root / "run.jsonl")
    runner = DurableRunner(RUN, store, lease_path=lease_path, lease_ttl_seconds=60)

    def action(key):
        # The irreversible external effect: money moved, a row written.
        effect.write_text("EFFECT APPLIED BY worker-a\n")
        # The lease lapses and worker-b takes over MID-ACTION.
        LeaseManager(lease_path).acquire("worker-b", now=500, ttl_seconds=60)
        return {"ok": True}

    plan = StepPlan(step_id="s1", input_payload={}, scope_snapshot=["workspace:write"],
                    expected_postconditions=[], action=action)

    raised = None
    try:
        runner.execute([plan], owner_id="worker-a", now=100)
    except FencingError as error:
        raised = error

    history = [i.event_type for i in runner.store.read_history("run-001")]
    print("fence raised          :", type(raised).__name__ if raised else "NO ERROR")
    print("step.finished landed  :", "step.finished" in history)
    print("history               :", history)
    print("EFFECT SURVIVED TAKEOVER:", effect.exists(), "->", effect.read_text().strip() if effect.exists() else "")
    print()
    if effect.exists():
        print("VERDICT: the stale holder's effect is still in the world after the fence refused its write.")
    else:
        print("VERDICT: the fence prevented the effect.")
