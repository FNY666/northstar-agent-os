"""Waiting for approval is not a failed attempt.

An approval gate is a human time scale: minutes to hours. The attempt budget
counts *executions*, so a step that only ever waited must still be able to run
once approval arrives. These tests pin that contract against the existing
fail-closed behaviour for genuine refusals.
"""
import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent / "northstar-run-contract"))
sys.path.insert(0, str(ROOT.parent / "northstar-host"))

from action_gateway import (  # noqa: E402
    APPROVAL_SCHEMA_VERSION,
    ActionGateway,
    ToolSpec,
    sign_approval,
)
from agent_loop import AgentLoop, AgentPlan, PostconditionResult  # noqa: E402
from authorization import HostPolicy, authorize_run  # noqa: E402
from binding import sign_binding, verify_binding  # noqa: E402
from durable_contract import RunContract  # noqa: E402
from durable_wait import WaitCommitUncertain, WaitLedger, WaitNotFound  # noqa: E402
from governed_dispatch import GovernedActionDispatcher  # noqa: E402

BINDING_SECRET = b"await-binding"
AUTH_SECRET = b"await-authorization"
APPROVAL_SECRET = b"await-approval"
ACTOR, WORKSPACE, POLICY = "actor-await", "workspace-await", "policy-1"

RUN = RunContract.from_dict({
    "schema_version": "northstar.durable-run.v1",
    "task_id": "task-await", "thread_id": "thread-await", "run_id": "run-await",
    "parent_run_id": None, "status": "planned", "deadline_at": 9_000,
    "scope_snapshot": ["workspace:write"], "trace_id": "trace-await",
})


def plan_value(*, max_attempts=1, deadline_at=1_900):
    return {
        "schema_version": "northstar.agent-plan.v1", "plan_id": "plan-await",
        "plan_version": 1, "task_id": RUN.task_id, "thread_id": RUN.thread_id,
        "run_id": RUN.run_id, "actor_id": ACTOR, "workspace_id": WORKSPACE,
        "policy_revision": POLICY, "trace_id": RUN.trace_id,
        "steps": [{
            "schema_version": "northstar.agent-plan-step.v1", "step_id": "write",
            "action_id": "workspace.write_file",
            "input_payload": {"path": "notes.txt", "content": "x"},
            "scope_snapshot": ["workspace:write"], "expected_postconditions": ["write_ok"],
            "idempotency_key": "await-write-1", "max_attempts": max_attempts,
            "deadline_at": deadline_at,
        }],
    }


def token():
    run = {
        "schema_version": "northstar.run.v1", "run_id": RUN.run_id, "actor_id": ACTOR,
        "workspace_id": WORKSPACE, "task_kind": "implementation", "prompt": "write",
        "timeout_ms": 60_000, "requested_capabilities": ["workspace:write"], "parent_run_id": None,
    }
    binding = {"schema_version": "northstar.run.v1", "run_id": RUN.run_id, "actor_id": ACTOR,
               "workspace_id": WORKSPACE, "expires_at": 9_000}
    verified = verify_binding(sign_binding(binding, BINDING_SECRET), BINDING_SECRET, now=1_000)
    policy = HostPolicy.from_mapping(POLICY, {ACTOR: ["workspace:write"]})
    return authorize_run(run, verified, policy, now=1_000, secret=AUTH_SECRET, grant_ttl_seconds=3_000)


def approval(call=None):
    """Sign an approval bound to the exact call it approves.

    The gateway matches a high-risk approval against the call's identity, so
    the arguments digest and idempotency key are taken from the live call
    rather than asserted here.
    """
    payload = {
        "schema_version": APPROVAL_SCHEMA_VERSION, "approval_id": "approval-await",
        "approver_id": "human-1", "task_id": RUN.task_id, "thread_id": RUN.thread_id,
        "run_id": RUN.run_id, "step_id": "write", "actor_id": ACTOR,
        "tool_name": "workspace.write_file", "resource_id": WORKSPACE,
        "decision": "approved", "expires_at": 9_000,
    }
    if call is not None:
        payload["arguments_digest"] = call.arguments_digest
        payload["idempotency_key"] = call.idempotency_key
        payload["step_id"] = call.step_id
        payload["tool_name"] = call.tool_name
        payload["resource_id"] = call.resource_id
    return sign_approval(payload, APPROVAL_SECRET)


class AwaitingApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.evidence = Path(self.tempdir.name) / "evidence.jsonl"
        self.calls = []

    def tearDown(self):
        self.tempdir.cleanup()

    def _run(
        self,
        approval_provider,
        *,
        now=1_001,
        max_attempts=1,
        deadline_at=1_900,
        wait_ledger=None,
        max_approval_rounds=1,
    ):
        gateway = ActionGateway(approval_secret=APPROVAL_SECRET)
        gateway.register(ToolSpec(
            name="workspace.write_file", required_capability="workspace:write",
            required_scope="workspace:write", resource_kind="workspace", risk_level="high",
            executor=lambda arguments: (self.calls.append(arguments), {"status": "written"})[1],
        ))
        plan = AgentPlan.from_dict(plan_value(max_attempts=max_attempts, deadline_at=deadline_at))
        dispatcher = GovernedActionDispatcher(
            gateway, authorization_token_provider=token, authorization_secret=AUTH_SECRET,
            now_provider=lambda: now, approval_provider=approval_provider,
        )
        dispatcher.register_plan(plan)

        def observer(step, attempt_id):
            if not self.calls:
                return PostconditionResult("unknown", "write_unverified")
            return PostconditionResult("verified", "write_ok",
                                       "sha256:" + hashlib.sha256(b"written").hexdigest())

        loop = AgentLoop(RUN, self.evidence, actor_id=ACTOR, workspace_id=WORKSPACE,
                         actions={"workspace.write_file": dispatcher.bind("workspace.write_file")},
                         observer=observer, wait_ledger=wait_ledger,
                         max_approval_rounds=max_approval_rounds)
        loop.admit(plan, current_policy_revision=POLICY)
        return loop.run(plan, owner_id=ACTOR, now=now, current_policy_revision=POLICY), plan

    def _events(self):
        return [json.loads(line) for line in self.evidence.read_text().splitlines()]

    def _attempts(self):
        return len([event for event in self._events() if event["event_type"] == "step.attempted"])

    def _waits(self):
        return len([event for event in self._events() if event["event_type"] == "step.awaiting_approval"])

    def _ledger(self):
        return WaitLedger(Path(self.tempdir.name) / "durable-waits")

    def test_waiting_does_not_consume_the_attempt_budget(self):
        ready = {"value": False}
        provider = lambda call: approval(call) if ready["value"] else None

        state, _ = self._run(provider, max_attempts=1)
        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [], "a waiting step must not execute")
        self.assertEqual(state.steps["write"]["status"], "awaiting_approval")

        ready["value"] = True
        state, _ = self._run(provider, max_attempts=1)
        self.assertEqual(state.status, "finished",
                         "approval arriving later must still allow the single execution")
        self.assertEqual(len(self.calls), 1, "exactly one real execution")
        self.assertEqual(self._waits(), 1, "the wait is recorded as a wait, never as an execution")

    def test_repeated_waiting_still_leaves_the_budget_intact(self):
        ready = {"value": False}
        provider = lambda call: approval(call) if ready["value"] else None

        for _ in range(3):
            state, _ = self._run(provider, max_attempts=1)
            self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [])

        ready["value"] = True
        state, _ = self._run(provider, max_attempts=1)
        self.assertEqual(state.status, "finished")
        self.assertEqual(len(self.calls), 1)

    def test_waiting_is_visible_and_sanitized(self):
        state, _ = self._run(lambda call: None, max_attempts=1)
        events = self._events()
        awaiting = [event for event in events if event["event_type"] == "step.awaiting_approval"]
        self.assertEqual(len(awaiting), 1)
        self.assertEqual(awaiting[0]["reason_code"], "ApprovalPending")
        self.assertNotIn("step.observed", [event["event_type"] for event in events],
                         "a step that never ran has no postcondition to observe")

    def test_waiting_past_the_deadline_fails_closed(self):
        state, _ = self._run(lambda call: None, now=2_000, max_attempts=1, deadline_at=1_900)
        self.assertEqual(state.status, "failed")
        self.assertNotEqual(state.status, "finished")

    def test_a_real_refusal_still_consumes_the_budget(self):
        # Expired grant is a configuration refusal, not a wait: it must stay fail-closed.
        state, _ = self._run(lambda call: approval(call), now=5_000, max_attempts=1)
        self.assertNotEqual(state.status, "finished")
        self.assertNotEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [])

    def test_durable_wait_blocks_resume_until_an_empty_signal_arrives(self):
        ready = {"value": False}
        provider = lambda call: approval(call) if ready["value"] else None
        ledger = self._ledger()

        state, plan = self._run(provider, wait_ledger=ledger)
        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [])
        wait = ledger.poll(RUN.run_id, "write", now=1_002)
        self.assertEqual((wait.kind, wait.signal_name, wait.status), ("signal", "approval", "waiting"))
        self.assertEqual(wait.deadline_at, 1_900)
        self.assertEqual(wait.payload, {})
        evidence = self.evidence.read_text(encoding="utf-8")
        self.assertIn('"wait_signal_name":"approval"', evidence)
        self.assertNotIn(APPROVAL_SECRET.decode("utf-8"), evidence)
        self.assertNotIn(APPROVAL_SECRET.decode("utf-8"), ledger.path.read_text(encoding="utf-8"))

        # A fresh process using the same evidence must not write a resume event
        # or invoke the high-risk executor while the durable wait remains open.
        before = self.evidence.read_bytes()
        reopened = AgentLoop(
            RUN,
            self.evidence,
            actor_id=ACTOR,
            workspace_id=WORKSPACE,
            actions={"workspace.write_file": lambda step, attempt: self.fail("action must not run")},
            observer=lambda step, attempt: self.fail("observer must not run"),
            wait_ledger=WaitLedger(ledger.directory),
        )
        waiting = reopened.resume(plan, owner_id=ACTOR, now=1_010, current_policy_revision=POLICY)
        self.assertEqual(waiting.status, "awaiting_approval")
        self.assertEqual(self.evidence.read_bytes(), before)

        ledger.signal(RUN.run_id, "write", "approval", now=1_020)
        ready["value"] = True
        state, _ = self._run(provider, now=1_021, wait_ledger=WaitLedger(ledger.directory))
        self.assertEqual(state.status, "finished")
        self.assertEqual(len(self.calls), 1)

    def test_commit_uncertain_wait_creation_is_recovered_and_retried_once(self):
        ledger = self._ledger()
        real_wait = WaitLedger.wait_for_signal
        real_recover = WaitLedger.recover
        attempts = {"wait": 0, "recover": 0}

        def flaky_wait(ledger_self, *args, **kwargs):
            attempts["wait"] += 1
            if attempts["wait"] == 1:
                raise WaitCommitUncertain("injected uncertain create")
            return real_wait(ledger_self, *args, **kwargs)

        def counting_recover(ledger_self, **kwargs):
            attempts["recover"] += 1
            return real_recover(ledger_self, **kwargs)

        with mock.patch.object(WaitLedger, "wait_for_signal", new=flaky_wait), \
             mock.patch.object(WaitLedger, "recover", new=counting_recover):
            state, _ = self._run(lambda call: None, wait_ledger=ledger)

        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [])
        self.assertEqual(attempts, {"wait": 2, "recover": 1})
        wait = ledger.poll(RUN.run_id, "write", now=1_002)
        self.assertEqual((wait.kind, wait.signal_name, wait.status),
                         ("signal", "approval", "waiting"))

    def test_early_signal_with_start_is_not_adopted_by_the_loop(self):
        ledger = self._ledger()
        early = ledger.signal(
            RUN.run_id,
            "write",
            "approval",
            now=1_001,
            payload={},
            deadline_at=1_900,
            create_if_missing=True,
        )
        self.assertEqual(early.status, "signalled")

        # The loop still requires a waiting wait at creation. An already
        # signalled wait may belong to an earlier attempt, so adopting it
        # would replay an old wake-up into a new high-risk execution.
        state, _ = self._run(lambda call: None, now=1_001, wait_ledger=ledger)
        self.assertEqual(state.status, "failed")
        self.assertEqual(self.calls, [])
        self.assertEqual(
            self._events()[-1]["reason_code"], "approval_wait_already_resolved"
        )

    def test_signal_is_not_an_approval_token(self):
        ledger = self._ledger()
        state, _ = self._run(lambda call: None, wait_ledger=ledger)
        self.assertEqual(state.status, "awaiting_approval")
        ledger.signal(RUN.run_id, "write", "approval", now=1_010)

        # A signal permits one fresh gateway query. It cannot cause execution
        # when the query still has no valid signed approval.
        state, _ = self._run(lambda call: None, now=1_011, wait_ledger=WaitLedger(ledger.directory))
        self.assertEqual(state.status, "failed")
        self.assertEqual(self.calls, [])
        self.assertEqual(self._events()[-1]["reason_code"], "approval_rounds_exhausted")

    def test_explicit_generations_allow_two_approval_rounds(self):
        ready = {"round": 0}
        provider = lambda call: approval(call) if ready["round"] >= 2 else None
        ledger = self._ledger()

        state, _ = self._run(
            provider, wait_ledger=ledger, max_approval_rounds=2
        )
        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(
            ledger.poll(RUN.run_id, "write", now=1_002, generation=0).status,
            "waiting",
        )
        ledger.signal(RUN.run_id, "write", "approval", now=1_010, generation=0)

        state, _ = self._run(
            provider, now=1_011, wait_ledger=WaitLedger(ledger.directory),
            max_approval_rounds=2,
        )
        self.assertEqual(state.status, "awaiting_approval")
        self.assertEqual(self.calls, [])
        self.assertEqual(
            ledger.poll(RUN.run_id, "write", now=1_012, generation=1).status,
            "waiting",
        )
        self.assertEqual(
            [wait.generation for wait in ledger.list_active()], [1]
        )
        ledger.signal(RUN.run_id, "write", "approval", now=1_020, generation=1)

        ready["round"] = 2
        state, _ = self._run(
            provider, now=1_021, wait_ledger=WaitLedger(ledger.directory),
            max_approval_rounds=2,
        )
        self.assertEqual(state.status, "finished")
        self.assertEqual(len(self.calls), 1)
        awaiting = [
            event for event in self._events()
            if event["event_type"] == "step.awaiting_approval"
        ]
        self.assertEqual(
            [event.get("wait_generation") for event in awaiting], [None, 1]
        )

    def test_approval_round_limit_fails_before_creating_another_wait(self):
        ledger = self._ledger()
        state, _ = self._run(
            lambda call: None, wait_ledger=ledger, max_approval_rounds=1
        )
        self.assertEqual(state.status, "awaiting_approval")
        ledger.signal(RUN.run_id, "write", "approval", now=1_010)
        state, _ = self._run(
            lambda call: None, now=1_011, wait_ledger=WaitLedger(ledger.directory),
            max_approval_rounds=1,
        )
        self.assertEqual(state.status, "failed")
        self.assertEqual(self.calls, [])
        self.assertEqual(self._events()[-1]["reason_code"], "approval_rounds_exhausted")
        with self.assertRaises(WaitNotFound):
            ledger.poll(RUN.run_id, "write", now=1_012, generation=1)

    def test_two_recoverers_cannot_execute_one_signalled_action(self):
        ledger = self._ledger()
        state, plan = self._run(lambda call: None, wait_ledger=ledger)
        self.assertEqual(state.status, "awaiting_approval")
        ledger.signal(RUN.run_id, "write", "approval", now=1_010)

        entered = threading.Event()
        release = threading.Event()
        calls = []

        def executor(arguments):
            calls.append(arguments)
            entered.set()
            self.assertTrue(release.wait(timeout=3))
            return {"status": "written"}

        def build_loop():
            gateway = ActionGateway(approval_secret=APPROVAL_SECRET)
            gateway.register(ToolSpec(
                name="workspace.write_file", required_capability="workspace:write",
                required_scope="workspace:write", resource_kind="workspace",
                risk_level="high", executor=executor,
            ))
            dispatcher = GovernedActionDispatcher(
                gateway, authorization_token_provider=token,
                authorization_secret=AUTH_SECRET, now_provider=lambda: 1_021,
                approval_provider=approval,
            )
            dispatcher.register_plan(plan)
            return AgentLoop(
                RUN, self.evidence, actor_id=ACTOR, workspace_id=WORKSPACE,
                actions={"workspace.write_file": dispatcher.bind("workspace.write_file")},
                observer=lambda step, attempt: (
                    PostconditionResult("verified", "write_ok",
                                        "sha256:" + hashlib.sha256(b"written").hexdigest())
                    if calls else PostconditionResult("unknown", "write_unverified")
                ),
                wait_ledger=WaitLedger(ledger.directory),
            )

        first, second = build_loop(), build_loop()
        results = []
        errors = []

        def resume(loop):
            try:
                results.append(loop.resume(
                    plan, owner_id=ACTOR, now=1_021, current_policy_revision=POLICY
                ))
            except BaseException as error:
                errors.append(error)

        first_thread = threading.Thread(target=resume, args=(first,))
        first_thread.start()
        self.assertTrue(entered.wait(timeout=3))
        second_thread = threading.Thread(target=resume, args=(second,))
        second_thread.start()
        time.sleep(0.05)
        release.set()
        first_thread.join(timeout=5)
        second_thread.join(timeout=5)
        self.assertFalse(first_thread.is_alive())
        self.assertFalse(second_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(calls), 1)
        self.assertEqual([state.status for state in results], ["finished", "finished"])

    def test_durable_wait_timeout_cancel_and_missing_ledger_fail_closed(self):
        for resolution, expected in (("timeout", "approval_wait_timed_out"), ("cancel", "approval_wait_cancelled")):
            with self.subTest(resolution=resolution):
                self.evidence.unlink(missing_ok=True)
                self.evidence.with_name(self.evidence.name + ".checkpoint.json").unlink(missing_ok=True)
                self.calls.clear()
                ledger = WaitLedger(Path(self.tempdir.name) / f"waits-{resolution}")
                state, _ = self._run(lambda call: None, now=1_001, deadline_at=1_100, wait_ledger=ledger)
                self.assertEqual(state.status, "awaiting_approval")
                if resolution == "timeout":
                    resumed_now = 1_100
                else:
                    ledger.cancel(RUN.run_id, "write", now=1_010)
                    resumed_now = 1_011
                state, _ = self._run(lambda call: None, now=resumed_now, deadline_at=1_100,
                                     wait_ledger=WaitLedger(ledger.directory))
                self.assertEqual(state.status, "failed")
                self.assertEqual(self._events()[-1]["event_type"], "loop.failed")
                self.assertEqual(self._events()[-1]["reason_code"], expected)
                self.assertEqual(self.calls, [])

        self.evidence.unlink(missing_ok=True)
        self.evidence.with_name(self.evidence.name + ".checkpoint.json").unlink(missing_ok=True)
        ledger = self._ledger()
        state, _ = self._run(lambda call: None, wait_ledger=ledger)
        self.assertEqual(state.status, "awaiting_approval")
        missing, _ = self._run(lambda call: None, now=1_002, wait_ledger=None)
        self.assertEqual(missing.status, "failed")
        self.assertEqual(self._events()[-1]["reason_code"], "approval_wait_ledger_missing")


if __name__ == "__main__": unittest.main()
