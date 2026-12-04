"""Retry a task that died from a crash in the environment, not from the task.

A run that dies while importing a compiled extension never reached a test,
so it carries no information about the task. When the module that crashed is
optional -- the package that wants it imports it behind a guard -- the
environment can be asked to leave it out, and the task can be evaluated
after all.

The retry runs against a derived image that differs from the official one in
exactly one stated way. That difference is recorded on the verdict, because
a result produced in a repaired environment must not be read as if it had
been produced in the official one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class RepairAttempt:
    """One attempt at a task, and the repair that preceded it."""

    instance_id: str
    image: str = ""
    repaired_image: str = ""
    removed: list[str] = field(default_factory=list)
    reason: str = ""
    applied: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "image": self.image,
            "repaired_image": self.repaired_image,
            "removed": self.removed,
            "reason": self.reason,
            "applied": self.applied,
        }


def verdict_with_repair(verdict: dict[str, Any], attempt: RepairAttempt) -> dict[str, Any]:
    """Attach the repair to a verdict, in the shape a record can carry."""
    verdict = dict(verdict)
    verdict["environment_repair"] = attempt.to_json()
    return verdict


def needs_repair(verdict: dict[str, Any], crash_output: str) -> bool:
    """Whether a verdict that carries no tests can be repaired and retried."""
    try:  # imported as ``scripts.swe_bench_repair_attempt``
        from scripts.swe_bench_repair import is_removable, crashing_module
    except ImportError:  # imported with scripts/ on sys.path
        from swe_bench_repair import is_removable, crashing_module

    if verdict.get("outcome") != "inconclusive":
        return False
    module = crashing_module(crash_output)
    return bool(module) and is_removable(module)


def summarize_attempts(attempts: list[RepairAttempt]) -> dict[str, Any]:
    """What the repairs added up to, for the summary of a whole run."""
    applied = [a for a in attempts if a.applied]
    modules: dict[str, int] = {}
    for attempt in applied:
        for module in attempt.removed:
            modules[module] = modules.get(module, 0) + 1
    return {
        "tasks_repaired": len(applied),
        "modules_removed": modules,
        "attempts": [a.to_json() for a in attempts],
    }


def main() -> int:
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verdict", required=True, help="the verdict JSON to attach to")
    parser.add_argument("--crash-output", required=True, help="the output of the crashed run")
    parser.add_argument("--removed", default="", help="comma separated modules that were removed")
    parser.add_argument("--image", default="", help="the original image")
    parser.add_argument("--repaired-image", default="", help="the derived image")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args()

    verdict = json.loads(Path(arguments.verdict).read_text(encoding="utf-8"))
    crash = Path(arguments.crash_output).read_text(encoding="utf-8", errors="replace")
    removed = [m for m in arguments.removed.split(",") if m]
    attempt = RepairAttempt(
        instance_id=verdict.get("instance_id", ""),
        image=arguments.image,
        repaired_image=arguments.repaired_image,
        removed=removed,
        reason="the interpreter crashed while importing an optional module",
        applied=bool(removed),
    )
    result = verdict_with_repair(verdict, attempt)
    if arguments.json:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result.get("environment_repair", {}), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
