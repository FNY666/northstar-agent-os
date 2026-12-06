"""Cooperative cancellation: a host asks the run to stop, and the run stops.

The runtime never force-kills a provider request or a tool. Cancellation is
observed at three governed boundaries -- before the next generation, after the
assistant returns without tool calls, and before each tool is dispatched -- and
every one of them ends the run with the same terminal subtype, so a caller can
tell "the user went away" apart from "the claim did not hold".
"""
from __future__ import annotations

import threading
import unittest

import support  # noqa: F401
from support import RuntimeTestCase

from loop import AgentRuntime, RuntimeConfig
from providers.base import Generation, Provider, TextBlock, ToolUseBlock


class BlockingProvider(Provider):
    """A provider that blocks until the test releases it."""

    name = "blocking-test"

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def generate(self, request):
        self.calls += 1
        self.started.set()
        if not self.release.wait(timeout=10):
            raise TimeoutError("the test provider was never released")
        return Generation(content=(TextBlock(text="finished"),), model=self.name)


class CancellingProvider(Provider):
    """A provider that requests cancellation while it is answering.

    This is how a cancellation arrives *during* a turn rather than before it:
    the request lands while the model is generating, so the run has already
    passed the boundary in front of the next generation and must be caught by
    one of the later boundaries.
    """

    name = "cancelling-test"

    def __init__(self, runtime_ref: dict[str, object], *, content: tuple = ()) -> None:
        self.runtime_ref = runtime_ref
        self.content = content or (TextBlock(text="answered"),)
        self.calls = 0

    def generate(self, request):
        self.calls += 1
        runtime = self.runtime_ref.get("runtime")
        if runtime is not None:
            runtime.request_cancel()
        return Generation(content=self.content, model=self.name)


class CancelApiTests(RuntimeTestCase):
    """The three public methods a host uses to ask for cancellation."""

    def test_a_fresh_runtime_is_not_cancelled(self):
        runtime = self.runtime([{"text": "ok"}])
        self.assertFalse(runtime.cancel_requested)

    def test_request_cancel_sets_the_flag_and_clear_cancel_undoes_it(self):
        runtime = self.runtime([{"text": "ok"}])
        runtime.request_cancel()
        self.assertTrue(runtime.cancel_requested)
        runtime.clear_cancel()
        self.assertFalse(runtime.cancel_requested)

    def test_clear_cancel_on_a_runtime_that_was_never_cancelled_is_harmless(self):
        runtime = self.runtime([{"text": "ok"}])
        runtime.clear_cancel()
        self.assertFalse(runtime.cancel_requested)


class CancellationBoundaryTests(RuntimeTestCase):
    """Each governed boundary must end the run the same way."""

    def _result(self, runtime):
        events = list(runtime.run("hello"))
        results = [event for event in events if type(event).__name__ == "ResultMessage"]
        self.assertEqual(len(results), 1, "a run must end in exactly one result")
        return results[0]

    def test_cancelling_before_the_run_stops_at_the_first_generation_boundary(self):
        """The boundary in front of the next generation: the model must not even be asked."""
        holder: dict[str, object] = {}
        provider = CancellingProvider(holder)
        runtime = AgentRuntime(
            provider=provider,
            config=RuntimeConfig(workspace=str(self.workspace())),
        )
        holder["runtime"] = runtime
        runtime.request_cancel()
        result = self._result(runtime)
        self.assertEqual(result.subtype, "error_cancelled")
        self.assertTrue(result.is_error)
        self.assertEqual(provider.calls, 0, "the model must not be asked after a cancellation")

    def test_a_cancelled_run_records_why_in_its_errors(self):
        runtime = self.runtime([{"text": "one"}])
        runtime.request_cancel()
        result = self._result(runtime)
        self.assertTrue(
            any("cancellation" in error for error in result.errors),
            result.errors,
        )

    def test_cancelling_during_a_turn_stops_at_the_boundary_after_the_assistant_answers(self):
        """The boundary that matters most: the model already answered, the host changed its mind."""
        holder: dict[str, object] = {}
        provider = CancellingProvider(holder)
        runtime = AgentRuntime(
            provider=provider,
            config=RuntimeConfig(workspace=str(self.workspace())),
        )
        holder["runtime"] = runtime
        result = self._result(runtime)
        self.assertEqual(result.subtype, "error_cancelled")
        self.assertEqual(provider.calls, 1, "the run must not ask the model a second time")

    def test_cancelling_during_a_turn_never_dispatches_the_tool(self):
        """A cancellation that arrives mid-turn must stop before the tool runs."""
        holder: dict[str, object] = {}
        provider = CancellingProvider(
            holder,
            content=(ToolUseBlock(id="t1", name="Read", input={"path": "note.txt"}),),
        )
        runtime = AgentRuntime(
            provider=provider,
            config=RuntimeConfig(workspace=str(self.workspace({"note.txt": "hello"}))),
        )
        holder["runtime"] = runtime
        result = self._result(runtime)
        self.assertEqual(result.subtype, "error_cancelled")
        self.assertTrue(
            any(report.get("permission_source") == "cancel:requested" for report in result.tool_call_reports),
            result.tool_call_reports,
        )

    def test_a_cancelled_tool_call_is_refused_and_recorded_in_the_denial_ledger(self):
        holder: dict[str, object] = {}
        provider = CancellingProvider(
            holder,
            content=(ToolUseBlock(id="t1", name="Read", input={"path": "note.txt"}),),
        )
        runtime = AgentRuntime(
            provider=provider,
            config=RuntimeConfig(workspace=str(self.workspace({"note.txt": "hello"}))),
        )
        holder["runtime"] = runtime
        result = self._result(runtime)
        self.assertEqual(result.subtype, "error_cancelled")
        self.assertTrue(result.permission_denials, "the refusal must be in the denial ledger")
        self.assertEqual(result.permission_denials[0]["source"], "cancel:requested")

    def test_clearing_a_cancellation_lets_the_run_continue(self):
        runtime = self.runtime([{"text": "one"}, {"text": "two"}])
        runtime.request_cancel()
        runtime.clear_cancel()
        result = self._result(runtime)
        self.assertEqual(result.subtype, "success")


class CancellationIsCooperativeTests(RuntimeTestCase):
    """Cancelling must never kill work that is already in flight."""

    def test_a_cancel_request_does_not_kill_the_provider_thread(self):
        provider = BlockingProvider()
        runtime = AgentRuntime(
            provider=provider,
            config=RuntimeConfig(workspace=str(self.workspace())),
        )
        holder: dict[str, object] = {}

        def drive():
            holder["events"] = list(runtime.run("hello"))

        worker = threading.Thread(target=drive, daemon=True)
        worker.start()
        self.assertTrue(provider.started.wait(timeout=5), "the provider never started")

        runtime.request_cancel()
        # The provider is still inside generate(): the request must not be killed.
        self.assertTrue(provider.release.wait(timeout=0.1) is False)
        provider.release.set()
        worker.join(timeout=10)
        self.assertFalse(worker.is_alive(), "the run thread did not finish")
        events = holder.get("events") or []
        results = [event for event in events if type(event).__name__ == "ResultMessage"]
        self.assertEqual(len(results), 1)
        # The provider was allowed to finish; the cancellation is observed later.
        self.assertEqual(results[0].subtype, "error_cancelled")


if __name__ == "__main__":
    unittest.main()
