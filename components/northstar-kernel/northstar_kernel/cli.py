"""``python3 -m northstar_kernel``: a small OS-style control surface.

Commands operate on one kernel state directory (default: the current
workspace).  ``submit`` and ``ps`` do not take the scheduler lock, so they work
while ``up`` is draining the queue or watching it.  ``up`` and ``recover`` are
the only commands that own the kernel.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from pathlib import Path

from .kernel_contract import (
    IsolationPolicy,
    KernelContractError,
    ProcessSpec,
    ResourceLimits,
    kernel_pid,
    parse_kernel_pid,
)
from .service import KERNEL_DIR, KernelBusyError, KernelService, signal_by_name
from .status import KernelStatusError, read_status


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
    rootfs_binds: list[tuple[str, str]] = []
    for item in args.rootfs_bind or []:
        if ":" not in item:
            print("kernel: --rootfs-bind must be SRC:DST", file=sys.stderr)
            return 64
        source, destination = item.split(":", 1)
        rootfs_binds.append((source, destination))
    if args.isolation == "none" and (
        args.read_only_path
        or args.writable_path
        or args.seccomp
        or args.namespaces
        or args.netns
        or args.rootfs
        or args.rootfs_bind
    ):
        print("kernel: isolation options require --isolation landlock", file=sys.stderr)
        return 64
    if args.rootfs and not args.namespaces:
        print("kernel: --rootfs requires --namespaces", file=sys.stderr)
        return 64
    if args.netns and not args.namespaces:
        print("kernel: --netns requires --namespaces", file=sys.stderr)
        return 64
    try:
        resources = None
        if args.memory_mb is not None or args.pids_max is not None or args.cpu_quota_us is not None:
            resources = ResourceLimits(
                memory_bytes=None if args.memory_mb is None else args.memory_mb * 1024 * 1024,
                pids_max=args.pids_max,
                cpu_quota_us=args.cpu_quota_us,
                cpu_period_us=args.cpu_period_us,
            )
        isolation = None
        if args.isolation == "landlock":
            isolation = IsolationPolicy(
                backend="landlock",
                read_only_paths=tuple(args.read_only_path or ()),
                writable_paths=tuple(args.writable_path or ()),
                seccomp=args.seccomp,
                namespaces=args.namespaces,
                netns=args.netns,
                rootfs=args.rootfs,
                rootfs_binds=tuple(rootfs_binds),
            )
        spec = ProcessSpec(
            argv=tuple(argv),
            cwd=args.cwd,
            timeout_seconds=args.timeout,
            priority=args.priority,
            labels=labels,
            resources=resources,
            isolation=isolation,
        )
        with _service(args) as service:
            record = service.submit(spec)
    except (KernelContractError, OSError) as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 64
    _print_record(record, args.json)
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    if args.poll <= 0:
        print("kernel: --poll must be positive", file=sys.stderr)
        return 64
    if args.max_seconds is not None and args.max_seconds <= 0:
        print("kernel: --max-seconds must be positive", file=sys.stderr)
        return 64
    if args.idle_timeout is not None and not args.watch:
        print("kernel: --idle-timeout requires --watch", file=sys.stderr)
        return 64
    if args.watch:
        return _cmd_watch(args)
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


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.idle_timeout is not None and args.idle_timeout < 0:
        print("kernel: --idle-timeout must be non-negative", file=sys.stderr)
        return 64
    if args.status_interval <= 0:
        print("kernel: --status-interval must be positive", file=sys.stderr)
        return 64
    service = _service(args)
    stop = threading.Event()
    received: list[int] = []

    def handler(signum: int, _frame: object) -> None:
        received.append(signum)
        stop.set()

    old_term = signal.signal(signal.SIGTERM, handler)
    old_int = signal.signal(signal.SIGINT, handler)
    try:
        reason = service.watch(
            poll_interval=args.poll,
            max_seconds=args.max_seconds,
            idle_timeout=args.idle_timeout,
            stop_event=stop,
            status_interval=args.status_interval,
        )
    except KernelBusyError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 75
    except TimeoutError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 124
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)
        service.close()
    if reason == "idle":
        print("kernel: idle timeout reached; stopped watching", file=sys.stderr)
    if signal.SIGINT in received:
        return 130
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    if args.stale_after <= 0:
        print("kernel: --stale-after must be positive", file=sys.stderr)
        return 64
    path = Path(args.root).expanduser().resolve() / KERNEL_DIR / "kernel.status.json"
    try:
        status = read_status(path)
    except KernelStatusError as error:
        print(f"kernel: {error}", file=sys.stderr)
        return 1
    if status is None:
        print("kernel: no status file (kernel has not watched yet)", file=sys.stderr)
        return 1
    age = max(0.0, time.time() - status.updated_at)
    stale = status.state == "running" and age > args.stale_after
    if args.json:
        payload = status.as_dict()
        payload["age_seconds"] = round(age, 3)
        payload["stale"] = stale
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    else:
        counts = " ".join(f"{state}={count}" for state, count in sorted(status.counts.items()))
        print(
            f"{status.state}\tpid={status.pid}\tage={age:.1f}s\t"
            f"reason={status.reason or '-'}\t{counts}"
        )
    if stale:
        print(
            "kernel: status is stale; the lock holder may have crashed",
            file=sys.stderr,
        )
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
    submit.add_argument(
        "--isolation",
        choices=("none", "landlock"),
        default="none",
        help="optional Landlock filesystem confinement (default: none)",
    )
    submit.add_argument(
        "--read-only-path",
        action="append",
        default=[],
        help="extra read-only path for --isolation landlock (repeatable)",
    )
    submit.add_argument(
        "--writable-path",
        action="append",
        default=[],
        help="extra writable path for --isolation landlock (repeatable)",
    )
    submit.add_argument(
        "--seccomp",
        action="store_true",
        help="add the fixed seccomp syscall denylist to --isolation landlock",
    )
    submit.add_argument(
        "--namespaces",
        action="store_true",
        help="add rootless user + mount + PID namespaces to --isolation landlock",
    )
    submit.add_argument(
        "--netns",
        action="store_true",
        help="add a private network namespace with only a loopback interface (requires --namespaces)",
    )
    submit.add_argument(
        "--rootfs",
        action="store_true",
        help="build a private root filesystem and pivot_root (requires --namespaces)",
    )
    submit.add_argument(
        "--rootfs-bind",
        action="append",
        default=[],
        metavar="SRC:DST",
        help="extra read-only directory bind into the rootfs (repeatable; requires --rootfs)",
    )
    submit.add_argument("--json", action="store_true", help="print the full record as JSON")
    submit.set_defaults(func=cmd_submit)

    up = sub.add_parser("up", help="own the kernel; drain once or stay resident")
    up.add_argument("--poll", type=float, default=0.05, help="poll interval in seconds")
    up.add_argument("--max-seconds", type=float, default=None, help="refuse to run longer than this")
    up.add_argument("--watch", action="store_true", help="stay resident after the queue drains")
    up.add_argument(
        "--idle-timeout",
        type=float,
        default=None,
        help="with --watch, stop after this many idle seconds (default: never)",
    )
    up.add_argument(
        "--status-interval",
        type=float,
        default=0.5,
        help="with --watch, heartbeat interval in seconds (default: 0.5)",
    )
    up.set_defaults(func=cmd_up)

    status = sub.add_parser("status", help="show the last resident-kernel heartbeat")
    status.add_argument("--json", action="store_true")
    status.add_argument("--stale-after", type=float, default=5.0, help="stale threshold in seconds")
    status.set_defaults(func=cmd_status)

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
