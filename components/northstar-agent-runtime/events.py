"""Public event vocabulary of a governed run: dict events + result exit codes.

A run's event stream is its public, machine-readable surface. Every event the
loop yields can be rendered as a plain JSON-safe dict via :func:`event_to_dict`
— this module is the single source of that shape, shared by the CLI's
``--json`` mode, by :mod:`sdk` (``stream_run``/``RunReport.events``) and by
anyone embedding ``AgentRuntime`` directly.

``EXIT_CODES`` maps a result subtype to the process exit code a CLI wrapper
should use. The runtime itself reports *subtypes*, never exit codes; the codes
are a terminal convention shared with ``cli`` so an embedded run and a
``python -m cli run`` wrapper agree.

``stream_delta`` events exist only while a run is in flight: they are part of the
event vocabulary, not of the session transcript, so a resumed or audited run has no
deltas to replay and nothing to reconcile.

The ``result`` dict additionally carries ``errors`` and ``permission_denials``
lists so a programmatic caller never has to re-derive why a run ended.
"""
from __future__ import annotations

from typing import Any

#: Terminal convention for each result subtype (0 success … 5 permission, 6 postconditions,
#: 7 session contention, 8 incomplete required evidence, 9 cancelled). Only 64 means
#: "nothing was run and the operator should fix the command"; 8 means the run happened
#: but its evidence could not be captured completely; 9 means the host asked the run to
#: stop and it stopped at a governed boundary.
EXIT_CODES: dict[str, int] = {
    "success": 0,
    "success_unverified": 0,
    "error_during_execution": 1,
    "error_max_turns": 2,
    "error_max_tool_calls": 3,
    "error_max_budget_usd": 4,
    "error_permission_denied": 5,
    "error_postconditions_failed": 6,
    # Another live process holds this session's transcript; nothing was written.
    "error_session_busy": 7,
    # Required evidence capture failed or left an unverifiable bundle.
    "error_evidence_incomplete": 8,
    # The host requested cancellation and the run reached a governed boundary.
    # 9 is a new code on purpose: reusing 6 (postconditions) or 7 (session busy)
    # would make "the caller went away" indistinguishable from a failed claim.
    "error_cancelled": 9,
}


def event_to_dict(event: Any) -> dict[str, Any]:
    """Render one run event as a plain dict (the shape ``--json`` emits)."""
    kind = type(event).__name__
    if kind == "ResultMessage":
        return {
            "type": "result",
            "subtype": event.subtype,
            "is_error": event.is_error,
            "num_turns": event.num_turns,
            "duration_ms": event.duration_ms,
            "total_cost_usd": event.total_cost_usd,
            "total_usage": event.total_usage.as_dict(),
            "session_id": event.session_id,
            "pricing_estimated": event.pricing_estimated,
            "errors": list(event.errors),
            "permission_denials": list(event.permission_denials),
            "tool_call_reports": [dict(row) for row in event.tool_call_reports],
            "subagents": [dict(row) for row in event.subagents],
            # Added by SDK.run() from the runtime's final capture report. The event
            # itself remains the transport-independent ResultMessage and has no
            # bundle path of its own.
            "evidence": None,
        }
    if kind == "SystemMessage":
        return {"type": "system", "subtype": event.subtype, "content": event.content, "data": event.data}
    if kind == "AssistantMessage":
        return {
            "type": "assistant",
            "content": [block.to_api() for block in event.content],
            "model": event.model,
            "usage": event.usage.as_dict(),
            "stop_reason": event.stop_reason,
        }
    if kind == "StreamDelta":
        # Provisional output, in the same vocabulary as everything else: a consumer that
        # iterates ``type`` values must be able to ignore it without guessing.
        return event.as_dict()
    if kind == "UserMessage":
        content = []
        for block in event.content:
            api = block.to_api()
            if type(block).__name__ == "ToolResultBlock" and isinstance(block.content, str):
                api["content"] = block.display_text()
            content.append(api)
        return {"type": "user", "content": content, "is_meta": event.is_meta}
    return {"type": kind.lower(), "repr": str(event)[:400]}
