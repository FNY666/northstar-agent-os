"""Read-only cgroup v2 evidence collection for sandbox verification.

This module never creates, mutates, delegates, or removes cgroups. It reads a
trusted cgroup directory and returns bounded facts. Missing files, ``max``
resource ceilings, malformed values, symlinked paths, and paths outside the
configured subtree fail closed.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


class CgroupEvidenceError(ValueError):
    """The cgroup tree cannot provide trustworthy evidence."""


@dataclass(frozen=True)
class CgroupV2Evidence:
    path: str
    memory_max_bytes: int
    pids_max: int
    cpu_max_percent: int
    memory_events: dict[str, int]
    memory_pressure: dict[str, str]
    pids_events: dict[str, int]
    process_count: int

    def as_dict(self) -> dict[str, object]:
        return {
            "cgroup_path": self.path,
            "effective_memory_max_bytes": self.memory_max_bytes,
            "effective_pids_max": self.pids_max,
            "effective_cpu_max_percent": self.cpu_max_percent,
            "memory_events": dict(self.memory_events),
            "memory_pressure": dict(self.memory_pressure),
            "pids_events": dict(self.pids_events),
            "process_count": self.process_count,
            "cgroup_enforced": True,
        }


def _read(path: Path, name: str) -> str:
    target = path / name
    try:
        if target.is_symlink():
            raise CgroupEvidenceError(f"cgroup control file is symlinked: {name}")
        return target.read_text(encoding="ascii").strip()
    except CgroupEvidenceError:
        raise
    except (OSError, UnicodeError) as exc:
        raise CgroupEvidenceError(f"cannot read cgroup control file: {name}") from exc


def _finite_limit(raw: str, name: str) -> int:
    if raw == "max":
        raise CgroupEvidenceError(f"{name}=max is not a bounded enforcement")
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise CgroupEvidenceError(f"invalid {name}: {raw!r}") from exc
    if value < 1:
        raise CgroupEvidenceError(f"{name} must be positive")
    return value


def _events(raw: str, name: str) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) != 2 or not parts[0] or parts[0] in result:
            raise CgroupEvidenceError(f"invalid {name} format")
        try:
            value = int(parts[1], 10)
        except ValueError as exc:
            raise CgroupEvidenceError(f"invalid {name} counter") from exc
        if value < 0:
            raise CgroupEvidenceError(f"negative {name} counter")
        result[parts[0]] = value
    return result


def _pressure(raw: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) != 2 or parts[0] in result:
            raise CgroupEvidenceError("invalid memory.pressure format")
        # Keep PSI values as canonical strings; parsing all optional fields
        # would make this reader kernel-version dependent.
        if not parts[1] or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=._% " for ch in parts[1]):
            raise CgroupEvidenceError("invalid memory.pressure characters")
        result[parts[0]] = parts[1]
    return result


def _cpu_percent(raw: str) -> int:
    parts = raw.split()
    if len(parts) != 2:
        raise CgroupEvidenceError("cpu.max must contain quota and period")
    if parts[0] == "max":
        raise CgroupEvidenceError("cpu.max=max is not a bounded enforcement")
    try:
        quota, period = int(parts[0], 10), int(parts[1], 10)
    except ValueError as exc:
        raise CgroupEvidenceError("cpu.max contains non-integer values") from exc
    if quota < 1 or period < 1:
        raise CgroupEvidenceError("cpu.max values must be positive")
    # Round up: the reported ceiling must never understate available CPU.
    return (quota * 100 + period - 1) // period


def _safe_path(path: str | Path, allowed_root: str | Path | None) -> Path:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise CgroupEvidenceError("cgroup path must be absolute")
    if candidate.is_symlink():
        raise CgroupEvidenceError("cgroup path must not be a symlink")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise CgroupEvidenceError("cgroup path cannot be resolved") from exc
    if not resolved.is_dir():
        raise CgroupEvidenceError("cgroup path is not a directory")
    if allowed_root is not None:
        root = Path(allowed_root)
        if not root.is_absolute() or root.is_symlink():
            raise CgroupEvidenceError("allowed cgroup root is invalid")
        try:
            resolved.relative_to(root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise CgroupEvidenceError("cgroup path escapes allowed delegated root") from exc
    return resolved


def collect_cgroup_v2_evidence(path: str | Path, *, allowed_root: str | Path | None = None) -> CgroupV2Evidence:
    """Collect bounded cgroup v2 controls and pressure/event counters."""
    cgroup = _safe_path(path, allowed_root)
    procs = _read(cgroup, "cgroup.procs")
    process_count = 0 if not procs else len(procs.splitlines())
    if any(not item.isdigit() or int(item) < 1 for item in procs.splitlines()):
        raise CgroupEvidenceError("cgroup.procs contains an invalid PID")
    return CgroupV2Evidence(
        path=str(cgroup),
        memory_max_bytes=_finite_limit(_read(cgroup, "memory.max"), "memory.max"),
        pids_max=_finite_limit(_read(cgroup, "pids.max"), "pids.max"),
        cpu_max_percent=_cpu_percent(_read(cgroup, "cpu.max")),
        memory_events=_events(_read(cgroup, "memory.events"), "memory.events"),
        memory_pressure=_pressure(_read(cgroup, "memory.pressure"),),
        pids_events=_events(_read(cgroup, "pids.events"), "pids.events"),
        process_count=process_count,
    )


__all__ = ["CgroupEvidenceError", "CgroupV2Evidence", "collect_cgroup_v2_evidence"]
