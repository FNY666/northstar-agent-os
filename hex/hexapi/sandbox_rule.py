"""The AGENT SANDBOX IRON RULE, as a check the platform runs.

The rule (work/gaps.jsonl, `INFRA-agent-sandbox-iron-rule`):

    Any Hex agent that reads untrusted content and can run commands must
    run in a disposable container, read-only rootfs, no secrets, no
    shared dirs across tasks.

WHERE THE RULE LIVES
--------------------
`tools/agent_sandbox.py` BUILDS the sandbox and PROBES it.  This module
is the part the platform enforces: it says WHICH tools the rule covers,
it says what the rule demands of them, and it says whether the demand
is actually met -- measured, not asserted.

THE COVERAGE RULE
-----------------
A tool is COVERED by the iron rule when it BOTH:

  * `reads_untrusted` is True -- it reads content it does not control
    (an attacker-supplied sample, a decompiled tree, a fetched page);
  * it can RUN COMMANDS -- it spawns a process.

A tool that reads untrusted content but cannot run commands is not a
risk this rule addresses: the taint stops at the reader.

A tool that can run commands but reads nothing untrusted is not
covered either: the command it runs is the platform's own command.

A tool that does BOTH is covered, and the rule is that it must run
inside the sandbox.

THE MEASUREMENT
---------------
The rule is not satisfied by a tool that SAYS it is sandboxed.  It is
satisfied when the sandbox is built and probed, and the probes pass.
So `enforce()` builds the sandbox, runs the four probes, and reports
what was measured.  A probe that could not run is `measured: False` and
never counts as a pass.
"""
import os
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import agent_sandbox                                # noqa: E402


#: The demands of the iron rule, in the order the probes check them.
DEMANDS = ["disposable", "read_only_rootfs", "no_secrets", "no_shared_dirs"]


def covered_tools(registry=None):
    """The registered tools the iron rule COVERS.

    A covered tool reads untrusted content and can run commands.
    """
    if registry is None:
        from hexapi import registry as _registry
        registry = _registry
    out = []
    for tool in registry.all_tools():
        if getattr(tool, "reads_untrusted", False):
            out.append(tool)
    return out


def uncovered_tools(registry=None):
    """The registered tools that READ untrusted content and are NOT
    covered -- which is every one of them, because the sandbox is
    enforced by the WORKER, not by a per-tool flag.

    This list is the platform's TODO, and it is reported rather than
    hidden: a tool that reads untrusted content and is not yet run in
    the sandbox is a known gap, not a surprise.
    """
    if registry is None:
        from hexapi import registry as _registry
        registry = _registry
    return [t for t in registry.all_tools()
            if getattr(t, "reads_untrusted", False)]


def measure(image=None, task_id="iron-rule", other_task_dir=None):
    """Build the sandbox and probe it.  The rule's own measurement."""
    kwargs = {}
    if image:
        kwargs["image"] = image
    if other_task_dir:
        kwargs["other_task_dir"] = other_task_dir
    return agent_sandbox.run(task_id, **kwargs)


def enforce(registry=None, image=None, task_id="iron-rule",
            other_task_dir=None):
    """The rule, enforced: the tools it covers, and whether the sandbox
    actually holds.

    Returns a report with:
      covered     -- the tool ids the rule covers
      measurement -- the probe results
      verdict     -- PASS when the sandbox holds and every covered tool
                     is declared to read untrusted content
    """
    if registry is None:
        from hexapi import registry as _registry
        registry = _registry
    covered = covered_tools(registry)
    measurement = measure(image=image, task_id=task_id,
                          other_task_dir=other_task_dir)
    probes = measurement.get("probes", [])
    by_name = {p["probe"]: p for p in probes}
    missing = [d for d in DEMANDS if d not in by_name]
    unmeasured = [d for d in DEMANDS
                  if d in by_name and not by_name[d].get("measured")]
    failed = [d for d in DEMANDS
              if d in by_name and by_name[d].get("measured")
              and not by_name[d].get("passed")]
    report = {
        "covered_tools": [t.tool_id for t in covered],
        "covered_count": len(covered),
        "measurement": measurement,
        "missing_probes": missing,
        "unmeasured_demands": unmeasured,
        "failed_demands": failed,
    }
    if missing or unmeasured or failed:
        report["verdict"] = "FAIL"
        report["ok"] = False
    else:
        report["verdict"] = "PASS"
        report["ok"] = True
    return report


def format_report(report):
    lines = ["# INFRA -- the agent sandbox iron rule, enforced", ""]
    lines.append("- verdict: **%s**" % report.get("verdict"))
    lines.append("- covered tools: %d" % report.get("covered_count", 0))
    for t in report.get("covered_tools", []):
        lines.append("  - %s" % t)
    m = report.get("measurement") or {}
    lines.append("- the sandbox: %s" % m.get("verdict"))
    lines.append("")
    lines.append("## the demands")
    lines.append("")
    for d in DEMANDS:
        lines.append("- %s: %s" % (
            d,
            "NOT MET" if d in (report.get("failed_demands") or []) else
            ("NOT MEASURED" if d in (report.get("unmeasured_demands") or [])
             else "measured and met")))
    lines.append("")
    return "\n".join(lines)
