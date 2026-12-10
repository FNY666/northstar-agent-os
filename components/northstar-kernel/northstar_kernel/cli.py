"""``python3 -m northstar_kernel``: a small OS-style control surface.

Commands operate on one kernel state directory (default: the current
workspace).  ``submit`` and ``ps`` do not take the scheduler lock, so they work
while ``up`` is draining the queue.  ``up`` and ``recover`` are the only
commands that own the kernel.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .kernel_contract import (
    KernelContractError,
    ProcessSpec,
    ResourceLimits,
    kernel_pid,
    parse_kernel_pid,
)
from .service import KernelBusyError, KernelService, signal_by_name


def _service(args: argparse.Namespace) -> KernelService:
    return KernelService(
        args.root,
        max_running=args.max_running,
        cgroup_root=args.cgroup_root,
    )


def _print_record(record, as_json: bool) -> None:
    if as_json:
        print(json.dumps(record.as_dict(), ensure_ascii=False, sort_keys=True))
        return
    print(f"{record.public_pid}\t{record.state}\tos_pid={record.os_pid or '-'}\texit={record.exit_code if record.exit_code is not None else '-'}")


def cmd_init(args: argparse.Namespace) -> int:
    with _service(args):
        pass
    print(f"kernel initialized at {Path(args.root).expanduser().resolve() / '.northstar/kernel'}")
    return 0


def cmd_submit(args: argparse.Namespace) -> int:
    try:
        argv = json.loads(args.argv)
    except json.JSONDecodeError as error:
        print(f"kernel: --argv must be a JSON array: {error}", file=sys.stderr)
        return 64
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        print("kernel: --argv must be a JSON array of strings", file=sys.stderr)
        return 64
    labels = {}
    for item in args.label or []:
        if "=" not in item:
            print("kernel: --label must be KEY=VALUE", file=sys.stderr)
            return 64
        key, value = item.split("=", 1)
        labels[key] = value
    try:
        resources = None
        if args.memory_mb is not None or args.pids_max is not None or args.cpu_quota_us is not None:
            resources = ResourceLimits(
                memory_bytes=None if args.memory_mb is None else args.memory_mb * 1024 * 1024,
                pids_max=args.pids_max,
                cpu_quota_us=args.cpu_quota_us,
                cpu_period_us=args.cpu_period_us,
            )
        spec = ProcessSpec(
            argv=tuple(argv),
            cwd=args.cwd,
            timeout_seconds=args.timeout,
            priority=args.priority,
            labels=labels,
            resources=resources,
        )
        with _service(args) as service:
            record = service.submit(spec)
    except (KernelContractError, OSError) as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 64
    _print_record(record, args.json)
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    service = _service(args)
    try:
        start_ids = {record.pid for record in service.table.queued(limit=10_000)}
        service.run(poll_interval=args.poll, max_seconds=args.max_seconds)
        failed = [
            service.table.require(pid)
            for pid in sorted(start_ids)
            if service.table.require(pid).state in {"failed", "timed_out", "killed", "lost"}
        ]
    except KernelBusyError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 75
    except TimeoutError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 124
    finally:
        service.close()
    if failed:
        for record in failed:
            print(f"{record.public_pid}\t{record.state}\texit={record.exit_code}", file=sys.stderr)
        return 1
    return 0


def cmd_ps(args: argparse.Namespace) -> int:
    with _service(args) as service:
        records = service.ps(limit=args.limit)
    if args.json:
        print(json.dumps([record.as_dict() for record in records], ensure_ascii=False, sort_keys=True))
        return 0
    if not records:
        print("no processes")
        return 0
    print("PID\tSTATE\tOS_PID\tEXIT\tPRIORITY\tARGV")
    for record in records:
        print(
            f"{record.public_pid}\t{record.state}\t{record.os_pid or '-'}\t"
            f"{record.exit_code if record.exit_code is not None else '-'}\t{record.spec.priority}\t"
            f"{' '.join(record.spec.argv)[:100]}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    try:
        pid = parse_kernel_pid(args.pid)
        with _service(args) as service:
            record = service.show(pid)
    except (KernelContractError, KeyError) as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 1
    _print_record(record, True)
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    try:
        pid = parse_kernel_pid(args.pid)
        with _service(args) as service:
            record = service.show(pid)
            if args.path:
                print(record.log_path)
                return 0
            text = service.read_log(pid, max_bytes=args.max_bytes)
    except (KernelContractError, KeyError) as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    if text and not text.endswith("\n"):
        sys.stdout.write("\n")
    return 0


def cmd_signal(args: argparse.Namespace) -> int:
    try:
        pid = parse_kernel_pid(args.pid)
        with _service(args) as service:
            sent = service.signal(pid, signal_by_name(args.signal))
    except (KernelContractError, KeyError) as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 1
    if not sent:
        print("kernel: process is not a live child of this kernel", file=sys.stderr)
        return 1
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    service = _service(args)
    try:
        with service.kernel_lock():
            recovered = service.recover()
    except KernelBusyError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 75
    finally:
        service.close()
    for record in recovered:
        print(f"{record.public_pid}\tlost")
    print(f"recovered {len(recovered)} orphaned process(es)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="northstar-kernel",
        description="Northstar Agent OS kernel: process table, scheduler and supervisor.",
    )
    parser.add_argument("--root", default=".", help="workspace/state root (default: .)")
    parser.add_argument("--max-running", type=int, default=2, help="scheduler concurrency (default: 2)")
    parser.add_argument(
        "--cgroup-root",
        default=None,
        help="cgroup v2 mount root for requested limits (default: /sys/fs/cgroup)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the kernel state directory")
    init.set_defaults(func=cmd_init)

    submit = sub.add_parser("submit", help="enqueue an argv vector")
    submit.add_argument("--argv", required=True, help="JSON array of strings, e.g. '[\"python3\",\"-c\",\"print(1)\"]'")
    submit.add_argument("--cwd", default=".", help="working directory (must exist)")
    submit.add_argument("--timeout", type=float, default=300.0, help="wall-clock timeout in seconds")
    submit.add_argument("--priority", type=int, default=100, help="lower runs first")
    submit.add_argument("--label", action="append", default=[], help="KEY=VALUE metadata")
    submit.add_argument("--memory-mb", type=int, default=None, help="cgroup memory.max in MiB")
    submit.add_argument("--pids-max", type=int, default=None, help="cgroup pids.max")
    submit.add_argument("--cpu-quota-us", type=int, default=None, help="cgroup cpu.max quota in microseconds")
    submit.add_argument("--cpu-period-us", type=int, default=100_000, help="cgroup cpu.max period in microseconds")
    submit.add_argument("--json", action="store_true", help="print the full record as JSON")
    submit.set_defaults(func=cmd_submit)

    up = sub.add_parser("up", help="own the kernel and drain the queue")
    up.add_argument("--poll", type=float, default=0.05, help="poll interval in seconds")
    up.add_argument("--max-seconds", type=float, default=None, help="refuse to run longer than this")
    up.set_defaults(func=cmd_up)

    ps = sub.add_parser("ps", help="list processes")
    ps.add_argument("--limit", type=int, default=200)
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_ps)

    show = sub.add_parser("show", help="show one process as JSON")
    show.add_argument("pid")
    show.set_defaults(func=cmd_show)

    logs = sub.add_parser("logs", help="print a process log")
    logs.add_argument("pid")
    logs.add_argument("--path", action="store_true", help="print the log path only")
    logs.add_argument("--max-bytes", type=int, default=64_000)
    logs.set_defaults(func=cmd_logs)

    sig = sub.add_parser("signal", help="signal a live child's process group")
    sig.add_argument("pid")
    sig.add_argument("signal", choices=["TERM", "KILL", "INT", "HUP"])
    sig.set_defaults(func=cmd_signal)

    recover = sub.add_parser("recover", help="mark orphaned running rows lost")
    recover.set_defaults(func=cmd_recover)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
