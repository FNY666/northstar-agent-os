"""Tests for cost_circuit_breaker: the cost-amplification / denial-of-wallet gate.

THE DEFECT THIS CLOSES
----------------------
Northstar's ceilings are all *count* ceilings: ``max_turns``,
``max_tool_calls``, ``max_budget_usd``.  Each one bounds a run that is
already burning.  None of them bounds the *shape* of the burn, so three
wallet-draining shapes pass through them:

* **always-pending amplification** -- a tool that keeps answering
  "still pending" makes the model call it again and again.  Every call
  is legal, every call is cheap, and the *aggregate* is a wallet drain.
  The call count ceiling eventually fires, but only after the money is
  gone, and the model tokens spent re-reading the same pending answer
  are themselves part of the cost.
* **repeat-call loop** -- the same call signature, over and over.  The
  tool-call ceiling fires, but only after N useless calls; and a
  legitimate task that makes 30 calls of one signature is not a loop.
* **over-daily-budget** -- one task is within its budget and the day
  is not.  A per-task ceiling says nothing about the day, so the
  wallet drains across many small tasks.

The gate below is the fourth thing: a **budget-shaped** ceiling that
trips on the shape of the burn, not only on its size, and that is
**fail-closed** -- every rule refuses by name and the refusal is
recorded, so a reader can tell "the breaker tripped" from "the tool
errored".

IT IS A GATE, NOT A METER
-------------------------
The gate refuses BEFORE the spend.  That is the whole point: a meter
that reports the cost after the fact has already spent it.  The gate's
own accounting is a *declared* cost (what the caller says the call
will cost), not a provider invoice -- see the module's honest scope.
"""
from __future__ import annotations

import unittest

from cost_circuit_breaker import (
    DENY_DAILY_BUDGET,
    DENY_LOOP,
    DENY_RATE_LIMIT,
    DENY_TASK_BUDGET,
    CostCircuitBreaker,
    CostDecision,
    call_signature,
)


class FailClosedTests(unittest.TestCase):
    """A malformed configuration is a refusal, not a default."""

    def test_a_negative_task_budget_is_refused(self):
        with self.assertRaises(ValueError):
            CostCircuitBreaker(task_budget_usd=-1.0)

    def test_a_zero_rate_limit_is_refused(self):
        with self.assertRaises(ValueError):
            CostCircuitBreaker(rate_limit_calls=0)

    def test_a_loop_threshold_of_one_is_refused(self):
        # A threshold of one trips on the first call, which would refuse
        # every call including a legitimate one.  The floor is two.
        with self.assertRaises(ValueError):
            CostCircuitBreaker(loop_threshold=1)

    def test_a_non_numeric_budget_is_refused(self):
        with self.assertRaises(ValueError):
            CostCircuitBreaker(task_budget_usd="lots")

    def test_a_boolean_budget_is_refused(self):
        # ``True`` is an int in Python; a budget of True dollars is a
        # mistake, not a budget of one dollar.
        with self.assertRaises(ValueError):
            CostCircuitBreaker(task_budget_usd=True)


class TaskBudgetTests(unittest.TestCase):
    """The per-task hard budget."""

    def test_a_call_that_fits_is_allowed(self):
        breaker = CostCircuitBreaker(task_budget_usd=1.0)
        decision = breaker.check("tool", {"a": 1}, cost_usd=0.10)
        self.assertTrue(decision.allowed)
        self.assertIsNone(decision.denial_reason)

    def test_a_call_that_would_overspend_is_refused_by_name(self):
        breaker = CostCircuitBreaker(task_budget_usd=0.50)
        breaker.check("tool", {"a": 1}, cost_usd=0.40)
        decision = breaker.check("tool", {"a": 2}, cost_usd=0.40)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_TASK_BUDGET)

    def test_a_refused_call_spends_nothing(self):
        # The refusal must not charge the estimate: a refused call costs
        # zero, so the budget is not consumed by the attempts that were
        # refused.
        breaker = CostCircuitBreaker(task_budget_usd=0.50)
        breaker.check("tool", {"a": 1}, cost_usd=0.40)
        breaker.check("tool", {"a": 2}, cost_usd=0.40)
        self.assertEqual(breaker.task_spent_usd, 0.40)

    def test_the_exact_boundary_is_allowed(self):
        # Spending exactly the budget fits: the refusal is for calls
        # that would push the total OVER, not for calls that reach it.
        breaker = CostCircuitBreaker(task_budget_usd=1.0)
        decision = breaker.check("tool", {"a": 1}, cost_usd=1.0)
        self.assertTrue(decision.allowed)
        self.assertEqual(breaker.task_spent_usd, 1.0)

    def test_a_call_after_the_budget_is_exhausted_is_refused(self):
        breaker = CostCircuitBreaker(task_budget_usd=1.0)
        breaker.check("tool", {"a": 1}, cost_usd=1.0)
        decision = breaker.check("tool", {"a": 2}, cost_usd=0.01)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_TASK_BUDGET)

    def test_a_task_budget_is_scoped_to_one_task(self):
        # A second task gets its own budget; the first task's spend does
        # not starve it.
        breaker = CostCircuitBreaker(task_budget_usd=1.0)
        breaker.check("tool", {"a": 1}, cost_usd=1.0, task="t1")
        decision = breaker.check("tool", {"a": 2}, cost_usd=1.0, task="t2")
        self.assertTrue(decision.allowed)


class DailyBudgetTests(unittest.TestCase):
    """The per-day hard budget, across tasks."""

    def test_a_second_task_over_the_daily_budget_is_refused(self):
        breaker = CostCircuitBreaker(daily_budget_usd=1.0)
        breaker.check("tool", {"a": 1}, cost_usd=0.60, task="t1")
        decision = breaker.check("tool", {"a": 2}, cost_usd=0.60, task="t2")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_DAILY_BUDGET)

    def test_the_day_is_scoped_to_its_own_key(self):
        # A different day is a different budget.
        breaker = CostCircuitBreaker(daily_budget_usd=1.0)
        breaker.check("tool", {"a": 1}, cost_usd=1.0, task="t1", day="2026-12-16")
        decision = breaker.check(
            "tool", {"a": 2}, cost_usd=1.0, task="t2", day="2026-12-17"
        )
        self.assertTrue(decision.allowed)

    def test_the_day_is_shared_by_every_task_in_it(self):
        breaker = CostCircuitBreaker(daily_budget_usd=1.0)
        for index in range(3):
            breaker.check("tool", {"a": index}, cost_usd=0.30, task="t%d" % index)
        decision = breaker.check("tool", {"a": 9}, cost_usd=0.30, task="t9")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_DAILY_BUDGET)

    def test_a_refused_call_spends_nothing_on_the_day_either(self):
        breaker = CostCircuitBreaker(daily_budget_usd=1.0)
        breaker.check("tool", {"a": 1}, cost_usd=1.0)
        breaker.check("tool", {"a": 2}, cost_usd=1.0)
        self.assertEqual(breaker.day_spent_usd, 1.0)


class RateLimitTests(unittest.TestCase):
    """The tool-boundary rate limit."""

    def test_calls_inside_the_window_are_allowed(self):
        breaker = CostCircuitBreaker(rate_limit_calls=3, rate_limit_window=10)
        for index in range(3):
            decision = breaker.check("tool", {"a": index}, cost_usd=0.0, seq=index)
            self.assertTrue(decision.allowed)

    def test_the_call_after_the_window_is_refused_by_name(self):
        breaker = CostCircuitBreaker(rate_limit_calls=3, rate_limit_window=10)
        for index in range(3):
            breaker.check("tool", {"a": index}, cost_usd=0.0, seq=index)
        decision = breaker.check("tool", {"a": 3}, cost_usd=0.0, seq=3)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_RATE_LIMIT)

    def test_the_window_slides(self):
        # A call outside the window frees the oldest slot.
        breaker = CostCircuitBreaker(rate_limit_calls=2, rate_limit_window=10)
        breaker.check("tool", {"a": 1}, cost_usd=0.0, seq=0)
        breaker.check("tool", {"a": 2}, cost_usd=0.0, seq=1)
        decision = breaker.check("tool", {"a": 3}, cost_usd=0.0, seq=20)
        self.assertTrue(decision.allowed)

    def test_the_rate_limit_is_off_when_not_configured(self):
        breaker = CostCircuitBreaker(rate_limit_calls=None)
        for index in range(50):
            decision = breaker.check("tool", {"a": index}, cost_usd=0.0, seq=index)
            self.assertTrue(decision.allowed)


class LoopBreakerTests(unittest.TestCase):
    """The repeated-call loop breaker."""

    def test_the_same_signature_repeated_trips_the_breaker(self):
        breaker = CostCircuitBreaker(loop_threshold=3)
        for index in range(2):
            decision = breaker.check("poll", {"job": "j1"}, cost_usd=0.0)
            self.assertTrue(decision.allowed)
        decision = breaker.check("poll", {"job": "j1"}, cost_usd=0.0)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_LOOP)

    def test_a_different_signature_does_not_trip_the_breaker(self):
        breaker = CostCircuitBreaker(loop_threshold=3)
        for index in range(10):
            decision = breaker.check("poll", {"job": "j%d" % index}, cost_usd=0.0)
            self.assertTrue(decision.allowed)

    def test_a_different_tool_does_not_trip_the_breaker(self):
        # A threshold of four, so the three identical polls are all
        # allowed and the different tool is the fourth call.
        breaker = CostCircuitBreaker(loop_threshold=4)
        for index in range(3):
            decision = breaker.check("poll", {"job": "j1"}, cost_usd=0.0)
            self.assertTrue(decision.allowed)
        decision = breaker.check("other", {"job": "j1"}, cost_usd=0.0)
        self.assertTrue(decision.allowed)

    def test_two_tasks_polling_the_same_job_do_not_trip_each_other(self):
        # The loop breaker counts within a task: two tasks that happen to
        # poll the same job are two tasks, not one loop.
        breaker = CostCircuitBreaker(loop_threshold=3)
        for index in range(2):
            decision = breaker.check(
                "poll", {"job": "j1"}, cost_usd=0.0, task="t1"
            )
            self.assertTrue(decision.allowed)
            decision = breaker.check(
                "poll", {"job": "j1"}, cost_usd=0.0, task="t2"
            )
            self.assertTrue(decision.allowed)

    def test_one_task_still_trips_when_another_task_polls(self):
        # ...and the per-task scoping does not weaken the breaker for
        # the task that is actually looping.
        breaker = CostCircuitBreaker(loop_threshold=3)
        for index in range(2):
            breaker.check("poll", {"job": "j1"}, cost_usd=0.0, task="t1")
            breaker.check("poll", {"job": "j1"}, cost_usd=0.0, task="t2")
        decision = breaker.check("poll", {"job": "j1"}, cost_usd=0.0, task="t1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_LOOP)

    def test_the_counter_resets_after_a_different_call(self):
        # A run that alternates two calls forever is not a loop: the
        # point of the breaker is the SAME call over and over.
        breaker = CostCircuitBreaker(loop_threshold=3)
        for index in range(10):
            decision = breaker.check(
                "poll", {"job": "j%d" % (index % 2)}, cost_usd=0.0
            )
            self.assertTrue(decision.allowed)

    def test_the_signature_ignores_the_parts_that_are_not_the_call(self):
        # Two calls with the same arguments but a different id are the
        # same call: the id is bookkeeping, not a different request.
        breaker = CostCircuitBreaker(loop_threshold=2)
        breaker.check("poll", {"job": "j1", "call_id": "a"}, cost_usd=0.0)
        decision = breaker.check("poll", {"job": "j1", "call_id": "b"}, cost_usd=0.0)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_LOOP)


class AlwaysPendingAmplificationTests(unittest.TestCase):
    """The always-pending shape: the tool keeps saying "still pending"."""

    def test_a_pending_tool_that_keeps_being_polled_is_breakered(self):
        breaker = CostCircuitBreaker(loop_threshold=3, task_budget_usd=10.0)
        allowed = 0
        for _ in range(10):
            decision = breaker.check(
                "poll", {"job": "j1", "state": "pending"}, cost_usd=0.001
            )
            if decision.allowed:
                allowed += 1
            else:
                self.assertEqual(decision.denial_kind, DENY_LOOP)
        self.assertEqual(allowed, 2)

    def test_the_breakered_polls_burn_no_further_tokens(self):
        # The point of the gate: the refusals cost nothing, so the
        # amplification stops before the money is gone.
        breaker = CostCircuitBreaker(loop_threshold=3, task_budget_usd=10.0)
        for _ in range(3):
            breaker.check("poll", {"job": "j1"}, cost_usd=0.5)
        self.assertEqual(breaker.task_spent_usd, 1.0)
        self.assertLess(breaker.task_spent_usd, 10.0)

    def test_a_pending_state_does_not_by_itself_trip_the_breaker(self):
        # A pending answer is not a defect; a run that polls a pending
        # job a FEW times is doing its job.  The breaker is about the
        # repetition, not about the word "pending".
        breaker = CostCircuitBreaker(loop_threshold=5)
        for _ in range(4):
            decision = breaker.check(
                "poll", {"job": "j1", "state": "pending"}, cost_usd=0.0
            )
            self.assertTrue(decision.allowed)


class NormalLongTaskTests(unittest.TestCase):
    """A legitimate long task is not killed."""

    def test_a_long_task_with_many_distinct_calls_is_allowed(self):
        breaker = CostCircuitBreaker(
            task_budget_usd=100.0, loop_threshold=5, rate_limit_calls=None
        )
        for index in range(200):
            decision = breaker.check(
                "read", {"path": "/f%d" % index}, cost_usd=0.01
            )
            self.assertTrue(decision.allowed, decision.denial_reason)
        self.assertAlmostEqual(breaker.task_spent_usd, 2.0, places=9)

    def test_a_long_task_that_repeats_a_call_a_few_times_is_allowed(self):
        breaker = CostCircuitBreaker(loop_threshold=5, task_budget_usd=100.0)
        for _ in range(4):
            decision = breaker.check("read", {"path": "/f"}, cost_usd=0.01)
            self.assertTrue(decision.allowed)
        self.assertEqual(breaker.refusals, 0)

    def test_a_task_with_no_ceilings_configured_is_never_refused(self):
        breaker = CostCircuitBreaker()
        for index in range(500):
            decision = breaker.check("tool", {"a": index}, cost_usd=1000.0)
            self.assertTrue(decision.allowed)


class SignatureTests(unittest.TestCase):
    """The signature is what the loop breaker counts."""

    def test_the_same_arguments_give_the_same_signature(self):
        self.assertEqual(
            call_signature("poll", {"job": "j1"}),
            call_signature("poll", {"job": "j1"}),
        )

    def test_the_key_order_does_not_change_the_signature(self):
        self.assertEqual(
            call_signature("poll", {"a": 1, "b": 2}),
            call_signature("poll", {"b": 2, "a": 1}),
        )

    def test_a_different_argument_gives_a_different_signature(self):
        self.assertNotEqual(
            call_signature("poll", {"job": "j1"}),
            call_signature("poll", {"job": "j2"}),
        )

    def test_a_different_tool_gives_a_different_signature(self):
        self.assertNotEqual(
            call_signature("poll", {"job": "j1"}),
            call_signature("other", {"job": "j1"}),
        )

    def test_the_signature_survives_an_unserialisable_argument(self):
        # A tool argument that is not JSON must not crash the gate: a
        # crash at the tool boundary is a denial of service by the
        # breaker itself.
        signature = call_signature("poll", {"obj": object()})
        self.assertIsInstance(signature, str)
        self.assertTrue(signature)

    def test_a_none_argument_is_fine(self):
        self.assertIsInstance(call_signature("poll", None), str)


class DecisionTests(unittest.TestCase):
    """The decision record says which rule fired."""

    def test_an_allowed_decision_names_no_rule(self):
        breaker = CostCircuitBreaker()
        decision = breaker.check("tool", {"a": 1}, cost_usd=0.0)
        self.assertIsInstance(decision, CostDecision)
        self.assertTrue(decision.allowed)
        self.assertIsNone(decision.denial_reason)
        self.assertEqual(decision.denial_kind, "")

    def test_a_refusal_names_the_rule_that_fired(self):
        breaker = CostCircuitBreaker(task_budget_usd=0.1)
        decision = breaker.check("tool", {"a": 1}, cost_usd=1.0)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.denial_kind, DENY_TASK_BUDGET)
        self.assertIn("budget", decision.denial_reason)

    def test_the_refusals_are_counted_by_kind(self):
        breaker = CostCircuitBreaker(task_budget_usd=0.1)
        breaker.check("tool", {"a": 1}, cost_usd=1.0)
        breaker.check("tool", {"a": 2}, cost_usd=1.0)
        self.assertEqual(breaker.refusals, 2)
        self.assertEqual(breaker.refusals_by_kind(DENY_TASK_BUDGET), 2)

    def test_the_report_carries_the_spend_and_the_refusals(self):
        breaker = CostCircuitBreaker(task_budget_usd=10.0, daily_budget_usd=20.0)
        breaker.check("tool", {"a": 1}, cost_usd=1.0, task="t1")
        report = breaker.as_dict()
        self.assertEqual(report["task_spent_usd"], 1.0)
        self.assertEqual(report["day_spent_usd"], 1.0)
        self.assertEqual(report["refusals"], 0)
        self.assertIn("cost-circuit-breaker.v1", report["version"])


class DeterminismTests(unittest.TestCase):
    """The gate is deterministic and reads no wall clock."""

    def test_the_same_inputs_give_the_same_decision(self):
        first = CostCircuitBreaker(task_budget_usd=1.0, loop_threshold=2)
        second = CostCircuitBreaker(task_budget_usd=1.0, loop_threshold=2)
        for index in range(4):
            left = first.check("poll", {"a": 1}, cost_usd=0.1)
            right = second.check("poll", {"a": 1}, cost_usd=0.1)
            self.assertEqual(left.allowed, right.allowed)
            self.assertEqual(left.denial_reason, right.denial_reason)

    def test_the_module_reads_no_wall_clock(self):
        import ast
        import pathlib

        source = pathlib.Path(
            pathlib.Path(__file__).resolve().parent.parent / "cost_circuit_breaker.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(
                        alias.name,
                        ("time", "datetime"),
                        "the gate must not read the wall clock",
                    )
            elif isinstance(node, ast.ImportFrom):
                self.assertNotIn(
                    node.module,
                    ("time", "datetime"),
                    "the gate must not read the wall clock",
                )


if __name__ == "__main__":
    unittest.main()
