#!/usr/bin/env python3
"""Repeat the complete root-shell acceptance case; retain only successful samples.

All guest work is performed by the existing QEMU test. This collector does not
change disk durability, skip assertions, or drop slow samples. Nearest-rank P95
is the 95th-percentile order statistic, not an interpolated or hardware result.
"""
import argparse
import csv
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCHEMA = 1
REQUIRED_PHASES = {
    "shell_write_validation",
    "cold_persistent_readback",
    "disk_full_empty_readback",
}
BOOT_PHASE = "root_shell_ready_after_qemu_launch"
RUN_TIMEOUT_SECONDS = 180


def finite_seconds(value):
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and 0 < value < RUN_TIMEOUT_SECONDS)


def percentile(samples, fraction):
    ordered = sorted(samples)
    # 1-based nearest-rank: ceil(p*N), clamped to [1,N].
    rank = max(1, min(len(ordered), math.ceil(fraction * len(ordered))))
    return ordered[rank - 1]


def validated_records(iteration, payload):
    if payload.get("schema") != SCHEMA or payload.get("units") != "seconds":
        raise RuntimeError("measurement schema or units changed")
    records = payload.get("samples")
    if not isinstance(records, list) or len(records) != 6:
        raise RuntimeError("measurement file has an unexpected number of phase records")
    counts = {}
    for record in records:
        phase = record.get("phase")
        seconds = record.get("seconds")
        if phase not in REQUIRED_PHASES and phase != BOOT_PHASE:
            raise RuntimeError(f"unknown measurement phase: {phase!r}")
        if not finite_seconds(seconds):
            raise RuntimeError(f"invalid measurement for {phase}: {seconds!r}")
        counts[phase] = counts.get(phase, 0) + 1
    if set(counts) != REQUIRED_PHASES | {BOOT_PHASE} or counts[BOOT_PHASE] != 3 or any(counts[phase] != 1 for phase in REQUIRED_PHASES):
        raise RuntimeError(f"iteration {iteration} has missing/duplicate phases: {counts!r}")
    return records


def cpu_description():
    fields = {}
    for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
        key, _, value = line.partition(":")
        if value.strip():
            fields.setdefault(key.strip().lower(), value.strip())
        if key.strip().lower() == "model name" and value.strip():
            return value.strip()
    result = []
    for key in ("cpu implementer", "cpu architecture", "cpu part"):
        if key in fields:
            result.append(f"{key}={fields[key]}")
    if result:
        return "; ".join(result)
    if fields.get("hardware"):
        return fields["hardware"]
    return platform.processor() or "unknown"


def collect_samples(directory, sample_count, runner, qemu, root):
    samples = []
    runtimes = []
    for iteration in range(1, sample_count + 1):
        sample_path = directory / f"measurements-{iteration:02}.json"
        log_path = directory / f"run-{iteration:02}.log"
        env = os.environ.copy()
        env["QEMU"] = qemu
        env["NORTHSTAR_BENCHMARK_OUTPUT"] = str(sample_path)
        started = time.monotonic()
        try:
            completed = subprocess.run(
                ["sh", str(runner)], cwd=root, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=RUN_TIMEOUT_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired as error:
            log_path.write_bytes(error.stdout or b"")
            raise RuntimeError(f"iteration {iteration} timed out; log retained at {log_path}") from error
        harness_seconds = time.monotonic() - started
        log_path.write_bytes(completed.stdout)
        if completed.returncode != 0:
            tail = completed.stdout.decode("utf-8", errors="replace")[-4000:]
            raise RuntimeError(f"iteration {iteration} failed; log retained at {log_path}\n{tail}")
        if not sample_path.exists():
            raise RuntimeError(f"iteration {iteration} produced no measurement file")
        payload = json.loads(sample_path.read_text())
        for record in validated_records(iteration, payload):
            phase = record["phase"]
            seconds = record["seconds"]
            samples.append({"iteration": iteration, "phase": phase, "seconds": seconds})
        if not finite_seconds(harness_seconds):
            raise RuntimeError("complete harness duration exceeds the bounded sample range")
        runtimes.append({"iteration": iteration, "seconds": harness_seconds})
        print(f"[{iteration}/{sample_count}] {harness_seconds:.3f}s complete functional acceptance passed", flush=True)
    return samples, runtimes


def write_csv(path, samples):
    with path.open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["iteration", "phase", "seconds"])
        for record in samples:
            writer.writerow([record["iteration"], record["phase"], f"{record['seconds']:.6f}"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=20, help="fresh functional runs, default 20, maximum 50")
    parser.add_argument("--output", type=Path, required=True, help="new output directory; existing paths are never overwritten")
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-x86_64"))
    args = parser.parse_args()
    if not 1 <= args.samples <= 50:
        parser.error("--samples must be between 1 and 50")
    root = Path(__file__).resolve().parents[1]
    runner = root / "tests" / "run-root-shell-qemu.sh"
    for tool in (args.qemu, "python3", "sh"):
        if shutil.which(tool) is None:
            raise SystemExit(f"required benchmark tool not found: {tool}")
    output = args.output.expanduser().resolve()
    if output in (root, root.parent, Path("/"), Path.home()):
        raise SystemExit("benchmark output must not overwrite a source/home directory")
    if output.exists():
        raise SystemExit(f"benchmark output already exists; choose a new directory: {output}")
    parent = output.parent
    parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="northstar-latency-", dir=parent))
    keep_logs = False
    try:
        qemu_version = subprocess.run(
            [args.qemu, "--version"], check=True, capture_output=True, text=True,
        ).stdout.splitlines()[0]
        revision = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"], check=True,
            capture_output=True, text=True,
        ).stdout
        print(f"Fixed QEMU root-shell baseline: pc/tcg, cpu=max, RAM=64 MiB, raw IDE, 16 MiB FAT16; N={args.samples}", flush=True)
        print(f"QEMU: {qemu_version}; host: {platform.machine()}; samples retained in {directory}", flush=True)
        samples, runtimes = collect_samples(directory, args.samples, runner, args.qemu, root)
        grouped = {}
        for record in samples:
            grouped.setdefault(record["phase"], []).append(record["seconds"])
        metrics = []
        for phase in sorted(grouped):
            values = grouped[phase]
            metrics.append({
                "phase": phase,
                "unit": "seconds",
                "samples": len(values),
                "min": round(min(values), 6),
                "mean": round(sum(values) / len(values), 6),
                "p50": round(percentile(values, 0.50), 6),
                "p95": round(percentile(values, 0.95), 6),
                "max": round(max(values), 6),
            })
        metadata = {
            "schema": SCHEMA,
            "measurement_scope": "host time.monotonic wall-clock QEMU root-shell functional phases, including QEMU process launch/startup; not physical-disk latency or guest TSC cycles",
            "clock": "time.monotonic",
            "percentile_method": "nearest-rank ceil(p*N)-1, zero-based; no interpolation, outlier removal, warmup exclusion, or percentile confidence interval",
            "samples": args.samples,
            "qemu": qemu_version,
            "guest": {"machine": "pc", "accelerator": "tcg", "cpu": "max", "memory_mib": 64, "drive": "raw if=ide,index=0", "image_sectors": 32768, "bytes_per_sector": 512, "boot": "order=a", "display": "none", "monitor": "none", "serial": "file"},
            "host": {"machine": platform.machine(), "cpu": cpu_description(), "logical_cpus": os.cpu_count(), "python": platform.python_version()},
            "kernel_revision": revision,
            "kernel_worktree_dirty": bool(dirty),
            "timing_quantization_note": "root_shell_ready starts immediately before Popen and ends at the first QMP-keyboard shell prompt; the guest serial-file poller has a 30 ms interval. Remaining phases start after the prompt and end after the last verified shell response.",
            "failed_runs": 0,
        }
        summary = {"metadata": metadata, "metrics": metrics, "samples": samples, "harness_samples": runtimes}
        report_path = directory / "summary.json"
        report_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        write_csv(directory / "samples.csv", samples)
        staging = output.parent / f".{output.name}.northstar-latency-{os.getpid()}"
        staging.mkdir(exist_ok=False)
        for name in ("summary.json", "samples.csv", "run-*.log", "measurements-*.json"):
            for path in directory.glob(name):
                shutil.copy2(path, staging / path.name)
        if output.exists():
            raise RuntimeError("benchmark output appeared concurrently; refusing to overwrite it")
        staging.replace(output)
        print(f"\nSuccessful samples: {args.samples} complete functional runs; no failed-run substitution or outlier removal")
        for metric in metrics:
            print(f"{metric['phase']}: n={metric['samples']} p50={metric['p50']:.6f}s p95={metric['p95']:.6f}s max={metric['max']:.6f}s")
        print(f"Summary, CSV and raw per-run records: {output}")
        shutil.rmtree(directory)
    except Exception:
        keep_logs = True
        raise
    finally:
        if not keep_logs:
            shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Northstar latency baseline failed: {error}", file=sys.stderr)
        raise SystemExit(1)
