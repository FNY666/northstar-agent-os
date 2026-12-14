"""The routing rule as ENFORCED code, not as a note.

`tools/local_model_router.py` holds the routing TABLE.  This module holds
the CHECKS that make the table binding on the rest of the platform:

  * a registered tool that runs on the local uncensored model must
    DECLARE its job kind (`local_job_kind`), and that kind must be one
    the router admits as a local route -- with the mandatory claim
    ledger and a named model;

  * a kind that adjudicates a verdict may never be declared as a local
    job, whatever the table says.

The registry consults `check_tool` at REGISTRATION time, so a tool that
tries to route a verdict to the model cannot be registered at all.  That
is the point: the rule is not a sentence in a report, it is a door that
does not open.

MEASURED 2026-12-11: this exists because the routing policy was prose
(work/reports/uncensored-model-integration.md §4) and prose does not stop
a job from taking the wrong path.
"""
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(BASE, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import local_model_router as router      # noqa: E402


def check_tool(tool):
    """Violations for one registered tool.  Returns a list of strings.

    A tool that does not declare `local_job_kind` is simply not a
    local-model tool; there is nothing to check.
    """
    kind = getattr(tool, "local_job_kind", None)
    if not kind:
        return []
    violations = []
    try:
        rule = router.route(kind)
    except router.RoutingError as ex:
        return ["tool %s declares the local job kind %r, which the router "
                "does not admit: %s" % (getattr(tool, "tool_id", "?"),
                                        kind, ex)]
    if rule["route"] != router.LOCAL_ROUTE:
        violations.append(
            "tool %s declares the local job kind %r, but that kind is "
            "routed to %s, not to the local model"
            % (getattr(tool, "tool_id", "?"), kind, rule["route"]))
    if kind in router.NEVER_LOCAL:
        violations.append(
            "tool %s declares the local job kind %r, which may never be "
            "routed to the local model"
            % (getattr(tool, "tool_id", "?"), kind))
    if rule.get("route") == router.LOCAL_ROUTE:
        if rule.get("ledger") not in ("required", "control"):
            violations.append(
                "tool %s declares the local job kind %r, whose route does "
                "not require the claim ledger"
                % (getattr(tool, "tool_id", "?"), kind))
        if not rule.get("model"):
            violations.append(
                "tool %s declares the local job kind %r, whose route names "
                "no model, so the receipt could not say which brain "
                "answered" % (getattr(tool, "tool_id", "?"), kind))
    return violations


def check_registry(tools=None):
    """Violations across a registry's tools.  Returns a list of strings."""
    if tools is None:
        from hexapi import registry as _reg
        tools = _reg.all_tools()
    out = []
    for t in tools:
        out.extend(check_tool(t))
    return out


def format_report(violations):
    if not violations:
        return "ROUTING RULE: every registered tool's local job kind is " \
               "admitted by the router (ledger mandatory, model named, no " \
               "verdict kind routed to the model)"
    lines = ["ROUTING RULE VIOLATIONS (%d):" % len(violations)]
    for v in violations:
        lines.append("  - %s" % v)
    return "\n".join(lines)
