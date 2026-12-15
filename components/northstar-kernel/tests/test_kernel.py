from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

COMPONENT = Path(__file__).resolve().parents[1]
if str(COMPONENT) not in sys.path:
    sys.path.insert(0, str(COMPONENT))

from northstar_kernel.cgroup import CgroupScope, CgroupUnavailable  # noqa: E402
from northstar_kernel.kernel_contract import (  # noqa: E402
    IsolationPolicy,
    KernelContractError,
    MAX_ROOTFS_BINDS,
    ProcessSpec,
    ResourceLimits,
    kernel_pid,
    parse_kernel_pid,
)
from northstar_kernel.landlock import (  # noqa: E402
    LandlockRuleset,
    LandlockUnavailable,
    landlock_abi_version,
)
from northstar_kernel.namespace import (  # noqa: E402
    NamespaceLauncher,
    NamespaceUnavailable,
)
from northstar_kernel.process_table import KernelStateError, ProcessTable  # noqa: E402
from northstar_kernel.seccomp import (  # noqa: E402
    _AARCH64_SYSCALLS,
    _X86_64_SYSCALLS,
    DEFAULT_DENIED_SYSCALLS,
    SeccompFilter,
    SeccompUnavailable,
)
from northstar_kernel.service import KernelBusyError, KernelService  # noqa: E402
from northstar_kernel.status import (  # noqa: E402
    KernelStatus,
    KernelStatusError,
    read_status,
    write_status,
)


def spec(
    script: str,
    *,
    cwd: str,
    timeout: float = 30.0,
    priority: int = 100,
    isolation: IsolationPolicy | None = None,
) -> ProcessSpec:
    return ProcessSpec(
        argv=(sys.executable, "-c", script),
        cwd=cwd,
        timeout_seconds=timeout,
        priority=priority,
        isolation=isolation,
    )


def fake_cgroup_root(directory: str) -> Path:
    """A directory that looks enough like a cgroup v2 mount for scope tests."""
    root = Path(directory) / "cgroup"
    root.mkdir()
    (root / "cgroup.controllers").write_text("memory pids cpu\n", encoding="utf-8")
    parent = root / "northstar-kernel"
    parent.mkdir()
    (parent / "cgroup.subtree_control").write_text("", encoding="utf-8")
    return root


class ContractTests(unittest.TestCase):
    def test_kernel_pid_round_trip(self):
        self.assertEqual(kernel_pid(1), "p-000001")
        self.assertEqual(parse_kernel_pid("p-000001"), 1)
        self.assertEqual(parse_kernel_pid(7), 7)

    def test_empty_argv_is_refused(self):
        with self.assertRaises(KernelContractError):
            ProcessSpec(argv=(), cwd=".")

    def test_missing_cwd_is_refused(self):
        with self.assertRaises(KernelContractError):
            ProcessSpec(argv=("true",), cwd="/definitely/not/here")

    def test_timeout_bounds_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(KernelContractError):
                ProcessSpec(argv=("true",), cwd=directory, timeout_seconds=0)
            with self.assertRaises(KernelContractError):
                ProcessSpec(argv=("true",), cwd=directory, timeout_seconds=float("inf"))

    def test_label_keys_are_restricted(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(KernelContractError):
                ProcessSpec(argv=("true",), cwd=directory, labels={"bad key": "x"})

    def test_isolation_policy_round_trips_and_is_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            extra = Path(directory) / "extra"
            extra.mkdir()
            policy = IsolationPolicy(read_only_paths=(str(extra),))
            process = ProcessSpec(argv=("true",), cwd=directory, isolation=policy)
            self.assertEqual(
                process.as_dict()["isolation"],
                {
                    "backend": "landlock",
                    "read_only_paths": [str(extra)],
                    "writable_paths": [],
                    "seccomp": False,
                    "namespaces": False,
                    "netns": False,
                    "rootfs": False,
                    "rootfs_binds": [],
                },
            )
            with self.assertRaises(KernelContractError):
                IsolationPolicy(read_only_paths=("relative",))
            with self.assertRaises(KernelContractError):
                IsolationPolicy(read_only_paths=(str(Path(directory) / "missing"),))
            with self.assertRaises(KernelContractError):
                IsolationPolicy(writable_paths=("/",))
            with self.assertRaises(KernelContractError):
                IsolationPolicy(writable_paths=("/usr/bin",))
            with self.assertRaises(KernelContractError):
                IsolationPolicy(
                    read_only_paths=(str(extra),),
                    writable_paths=(str(extra),),
                )
            with self.assertRaises(KernelContractError):
                IsolationPolicy(backend="namespace")
            with self.assertRaises(KernelContractError):
                IsolationPolicy(seccomp="yes")
            with self.assertRaises(KernelContractError):
                IsolationPolicy(namespaces="yes")
            with self.assertRaises(KernelContractError):
                IsolationPolicy(netns=True)
            with self.assertRaises(KernelContractError):
                IsolationPolicy(netns="yes", namespaces=True)
            with self.assertRaises(KernelContractError):
                IsolationPolicy(namespaces=True, rootfs="yes")
            with self.assertRaises(KernelContractError):
                IsolationPolicy(rootfs=True)
            with self.assertRaises(KernelContractError):
                IsolationPolicy(backend="namespace", namespaces=True)
            with self.assertRaises(KernelContractError):
                IsolationPolicy(backend="namespace", namespaces=True, rootfs=True)
            with self.assertRaises(KernelContractError):
                ProcessSpec(argv=("true",), cwd=directory, isolation="landlock")
            with self.assertRaises(KernelContractError):
                ProcessSpec(argv=("true",), cwd="/usr", isolation=policy)

    def test_rootfs_binds_are_validated_and_serialized(self):
        with tempfile.TemporaryDirectory() as directory:
            extra = Path(directory) / "extra"
            extra.mkdir()
            other = Path(directory) / "other"
            other.mkdir()
            missing = Path(directory) / "missing"
            file_source = Path(directory) / "file"
            file_source.write_text("x", encoding="utf-8")
            binds = ((str(extra), "/opt/northstar-extra"),)
            policy = IsolationPolicy(
                namespaces=True,
                rootfs=True,
                rootfs_binds=binds,
            )
            self.assertEqual(
                policy.as_dict()["rootfs_binds"],
                [{"source": str(extra.resolve()), "destination": "/opt/northstar-extra"}],
            )
            # A policy written by an older kernel has no rootfs_binds key.
            legacy = policy.as_dict()
            legacy.pop("rootfs_binds")
            self.assertEqual(IsolationPolicy(**legacy).rootfs_binds, ())

            with self.assertRaises(KernelContractError):
                IsolationPolicy(rootfs_binds=binds)
            with self.assertRaises(KernelContractError):
                IsolationPolicy(
                    namespaces=True,
                    rootfs=True,
                    rootfs_binds=((str(missing), "/opt/missing"),),
                )
            with self.assertRaises(KernelContractError):
                IsolationPolicy(
                    namespaces=True,
                    rootfs=True,
                    rootfs_binds=((str(file_source), "/opt/file"),),
                )
            for destination in (
                "relative",
                "/",
                "/proc/extra",
                "/tmp/extra",
                "/dev/extra",
                "/workspace/extra",
                "/usr/extra",
                "/opt/../etc/extra",
            ):
                with self.subTest(destination=destination):
                    with self.assertRaises(KernelContractError):
                        IsolationPolicy(
                            namespaces=True,
                            rootfs=True,
                            rootfs_binds=((str(extra), destination),),
                        )
            for source in ("/", "/proc", "/proc/self", "/sys", "/sys/fs/cgroup", "/dev", "/dev/shm", "/run"):
                with self.subTest(source=source):
                    with self.assertRaises(KernelContractError):
                        IsolationPolicy(
                            namespaces=True,
                            rootfs=True,
                            rootfs_binds=((source, "/opt/forbidden"),),
                        )
            with self.assertRaises(KernelContractError):
                IsolationPolicy(
                    namespaces=True,
                    rootfs=True,
                    rootfs_binds=(
                        (str(extra), "/opt/duplicate"),
                        (str(other), "/opt/duplicate"),
                    ),
                )
            with self.assertRaises(KernelContractError):
                IsolationPolicy(
                    namespaces=True,
                    rootfs=True,
                    rootfs_binds=tuple(
                        (str(extra), f"/opt/extra-{index}")
                        for index in range(MAX_ROOTFS_BINDS + 1)
                    ),
                )


class ProcessTableTests(unittest.TestCase):
    def test_state_transitions_are_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            table = ProcessTable(Path(directory) / "kernel.db")
            record = table.add(spec("print(1)", cwd=directory))
            self.assertEqual(record.state, "queued")
            with self.assertRaises(KernelStateError):
                table.mark_terminal(record.pid, "exited", exit_code=0)
            running = table.mark_running(record.pid, os.getpid())
            self.assertEqual(running.state, "running")
            finished = table.mark_terminal(record.pid, "exited", exit_code=0)
            self.assertEqual(finished.state, "exited")
            table.close()

    def test_recover_marks_running_rows_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            table = ProcessTable(Path(directory) / "kernel.db")
            record = table.add(spec("print(1)", cwd=directory))
            table.mark_running(record.pid, 999_999)
            recovered = table.recover_orphans()
            self.assertEqual([item.pid for item in recovered], [record.pid])
            self.assertEqual(table.require(record.pid).state, "lost")
            table.close()

    def test_resource_limits_survive_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "kernel.db"
            limits = ResourceLimits(
                memory_bytes=64 * 1024 * 1024,
                pids_max=16,
                cpu_quota_us=50_000,
                cpu_period_us=100_000,
            )
            table = ProcessTable(database)
            record = table.add(
                ProcessSpec(argv=("true",), cwd=directory, resources=limits)
            )
            table.set_resource_usage(
                record.pid,
                cgroup_path="/sys/fs/cgroup/northstar-kernel/p-000001",
                memory_peak_bytes=4096,
                cpu_usage_usec=777,
                pids_peak=2,
            )
            table.close()

            reopened = ProcessTable(database)
            restored = reopened.require(record.pid)
            self.assertEqual(restored.spec.resources, limits)
            self.assertEqual(restored.cgroup_path, "/sys/fs/cgroup/northstar-kernel/p-000001")
            self.assertEqual(restored.memory_peak_bytes, 4096)
            self.assertEqual(restored.cpu_usage_usec, 777)
            self.assertEqual(restored.pids_peak, 2)
            reopened.close()

    def test_isolation_policy_survives_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "kernel.db"
            extra = Path(directory) / "extra"
            extra.mkdir()
            policy = IsolationPolicy(
                writable_paths=(str(extra),),
                seccomp=True,
                namespaces=True,
                netns=True,
                rootfs=True,
            )
            table = ProcessTable(database)
            record = table.add(spec("print(1)", cwd=directory, isolation=policy))
            self.assertEqual(record.spec.isolation, policy)
            table.close()

            reopened = ProcessTable(database)
            restored = reopened.require(record.pid)
            self.assertEqual(restored.spec.isolation, policy)
            self.assertEqual(
                restored.spec.as_dict()["isolation"]["writable_paths"],
                [str(extra)],
            )
            self.assertTrue(restored.spec.as_dict()["isolation"]["seccomp"])
            self.assertTrue(restored.spec.as_dict()["isolation"]["namespaces"])
            self.assertTrue(restored.spec.as_dict()["isolation"]["netns"])
            self.assertTrue(restored.spec.as_dict()["isolation"]["rootfs"])
            reopened.close()

    def test_corrupt_isolation_json_is_a_state_error(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "kernel.db"
            table = ProcessTable(database)
            record = table.add(spec("print(1)", cwd=directory, isolation=IsolationPolicy()))
            table.close()
            connection = sqlite3.connect(database)
            connection.execute(
                "UPDATE processes SET isolation_json='{' WHERE pid=?",
                (record.pid,),
            )
            connection.commit()
            connection.close()

            reopened = ProcessTable(database)
            with self.assertRaises(KernelStateError):
                reopened.require(record.pid)
            reopened.close()

    def test_legacy_isolation_json_defaults_seccomp_off(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "kernel.db"
            table = ProcessTable(database)
            record = table.add(spec("print(1)", cwd=directory, isolation=IsolationPolicy()))
            table.close()
            connection = sqlite3.connect(database)
            connection.execute(
                "UPDATE processes SET isolation_json=? WHERE pid=?",
                (
                    json.dumps(
                        {
                            "backend": "landlock",
                            "read_only_paths": [],
                            "writable_paths": [],
                        }
                    ),
                    record.pid,
                ),
            )
            connection.commit()
            connection.close()

            reopened = ProcessTable(database)
            restored = reopened.require(record.pid)
            self.assertIsNotNone(restored.spec.isolation)
            self.assertFalse(restored.spec.isolation.seccomp)
            self.assertFalse(restored.spec.isolation.namespaces)
            self.assertFalse(restored.spec.isolation.rootfs)
            reopened.close()

    def test_old_process_table_is_migrated_forward(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "kernel.db"
            connection = sqlite3.connect(database)
            connection.executescript(
                """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE processes (
                    pid INTEGER PRIMARY KEY AUTOINCREMENT,
                    state TEXT NOT NULL,
                    argv_json TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    timeout_seconds REAL NOT NULL,
                    priority INTEGER NOT NULL,
                    labels_json TEXT NOT NULL,
                    os_pid INTEGER,
                    exit_code INTEGER,
                    error TEXT NOT NULL DEFAULT '',
                    log_path TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    started_at REAL,
                    ended_at REAL,
                    timed_out INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    at REAL NOT NULL
                );
                """
            )
            connection.commit()
            connection.close()

            table = ProcessTable(database)
            record = table.add(spec("print(1)", cwd=directory))
            self.assertIsNone(record.spec.resources)
            self.assertIsNone(record.spec.isolation)
            self.assertEqual(record.cgroup_path, "")
            self.assertIsNone(record.memory_peak_bytes)
            table.close()


class CgroupTests(unittest.TestCase):
    def test_scope_writes_limits_attaches_and_reads_stats(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fake_cgroup_root(directory)
            limits = ResourceLimits(
                memory_bytes=64 * 1024 * 1024,
                pids_max=16,
                cpu_quota_us=50_000,
                cpu_period_us=100_000,
            )
            scope = CgroupScope.create(root, "p-000001", limits)
            self.assertEqual((scope.path / "memory.max").read_text(), str(64 * 1024 * 1024))
            self.assertEqual((scope.path / "pids.max").read_text(), "16")
            self.assertEqual((scope.path / "cpu.max").read_text(), "50000 100000")
            subtree = (root / "northstar-kernel" / "cgroup.subtree_control").read_text()
            self.assertIn("+memory", subtree)
            self.assertIn("+pids", subtree)
            self.assertIn("+cpu", subtree)

            scope.attach(123)
            self.assertEqual((scope.path / "cgroup.procs").read_text(), "123")
            (scope.path / "memory.peak").write_text("12345", encoding="utf-8")
            (scope.path / "cpu.stat").write_text("usage_usec 6789\nuser_usec 6000\n", encoding="utf-8")
            (scope.path / "pids.peak").write_text("3", encoding="utf-8")
            stats = scope.stats()
            self.assertEqual(stats.memory_peak_bytes, 12345)
            self.assertEqual(stats.cpu_usage_usec, 6789)
            self.assertEqual(stats.pids_peak, 3)

    def test_missing_cgroup_mount_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(CgroupUnavailable):
                CgroupScope.create(
                    Path(directory) / "not-a-cgroup",
                    "p-000001",
                    ResourceLimits(memory_bytes=64 * 1024 * 1024),
                )

    def test_leftover_cgroup_is_reused_only_when_it_has_no_processes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fake_cgroup_root(directory)
            path = root / "northstar-kernel" / "p-000001"
            path.mkdir()
            (path / "cgroup.procs").write_text("", encoding="utf-8")
            scope = CgroupScope.create(
                root,
                "p-000001",
                ResourceLimits(memory_bytes=64 * 1024 * 1024),
            )
            self.assertEqual(scope.path, path)

            busy = root / "northstar-kernel" / "p-000002"
            busy.mkdir()
            (busy / "cgroup.procs").write_text("123\n", encoding="utf-8")
            with self.assertRaises(CgroupUnavailable):
                CgroupScope.create(
                    root,
                    "p-000002",
                    ResourceLimits(memory_bytes=64 * 1024 * 1024),
                )

    def test_requested_limit_prevents_start_when_cgroup_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "not-a-cgroup"
            root.mkdir()
            limited = ProcessSpec(
                argv=(sys.executable, "-c", "print('should not run')"),
                cwd=directory,
                resources=ResourceLimits(memory_bytes=64 * 1024 * 1024),
            )
            with KernelService(directory, cgroup_root=root) as service:
                record = service.submit(limited)
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "failed")
                self.assertIsNone(done.exit_code)
                self.assertIn("cgroup unavailable", done.error)

    def test_supervisor_records_cgroup_usage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fake_cgroup_root(directory)
            limited = ProcessSpec(
                argv=(sys.executable, "-c", "import time; time.sleep(0.6)"),
                cwd=directory,
                timeout_seconds=30.0,
                resources=ResourceLimits(
                    memory_bytes=64 * 1024 * 1024,
                    pids_max=8,
                    cpu_quota_us=50_000,
                ),
            )
            with KernelService(directory, cgroup_root=root) as service:
                record = service.submit(limited)
                with service.kernel_lock():
                    service.recover()
                    service.scheduler.admit()
                    scope_path = root / "northstar-kernel" / f"p-{record.pid:06d}"
                    self.assertTrue(scope_path.is_dir())
                    (scope_path / "memory.peak").write_text("4096", encoding="utf-8")
                    (scope_path / "cpu.stat").write_text("usage_usec 777\n", encoding="utf-8")
                    (scope_path / "pids.peak").write_text("2", encoding="utf-8")
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        service.scheduler.run_once()
                        done = service.show(record.pid)
                        if done.terminal:
                            break
                        time.sleep(0.02)
                self.assertEqual(done.state, "exited")
                self.assertTrue(done.cgroup_path.endswith(f"p-{record.pid:06d}"))
                self.assertEqual(done.memory_peak_bytes, 4096)
                self.assertEqual(done.cpu_usage_usec, 777)
                self.assertEqual(done.pids_peak, 2)


class StatusFileTests(unittest.TestCase):
    def test_status_round_trip_is_private_and_atomic(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kernel.status.json"
            now = time.time()
            status = KernelStatus(
                pid=os.getpid(),
                state="running",
                started_at=now,
                updated_at=now,
                max_running=2,
                cgroup_root="/sys/fs/cgroup",
                poll_interval=0.02,
                status_interval=0.05,
                counts={"queued": 1, "running": 2},
            )
            write_status(path, status)
            self.assertEqual(read_status(path), status)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual([item.name for item in Path(directory).iterdir()], [path.name])

    def test_missing_status_is_none_and_corrupt_status_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "kernel.status.json"
            self.assertIsNone(read_status(path))
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(KernelStatusError):
                read_status(path)


@unittest.skipUnless(sys.platform.startswith("linux"), "Landlock requires Linux")
class LandlockTests(unittest.TestCase):
    def setUp(self):
        try:
            abi = landlock_abi_version()
        except LandlockUnavailable as error:
            self.skipTest(f"Landlock is unavailable: {error}")
        if abi < 3:
            self.skipTest(f"Landlock ABI {abi} cannot control truncate")

    def test_non_linux_platform_fails_closed(self):
        with mock.patch("northstar_kernel.landlock.sys.platform", "darwin"):
            with self.assertRaisesRegex(LandlockUnavailable, "Linux-only"):
                landlock_abi_version()

    def test_old_abi_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch(
                "northstar_kernel.landlock.landlock_abi_version",
                return_value=2,
            ):
                with self.assertRaisesRegex(LandlockUnavailable, "too old"):
                    LandlockRuleset(directory)

    def test_protected_system_root_cannot_be_writable(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                LandlockRuleset(directory, writable_paths=("/usr",))
            with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                LandlockRuleset(directory, writable_paths=("/usr/bin",))
            if Path("/opt").is_dir():
                with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                    LandlockRuleset(directory, writable_paths=("/opt",))
            with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                LandlockRuleset("/usr")
            ruleset = LandlockRuleset(directory)
            try:
                with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                    ruleset.add_writable_path("/")
                with self.assertRaisesRegex(LandlockUnavailable, "protected path"):
                    ruleset.add_writable_path("/usr")
            finally:
                ruleset.close()

    def test_supervisor_allows_cwd_and_denies_outside_paths(self):
        with tempfile.TemporaryDirectory() as parent:
            cwd = Path(parent) / "work"
            cwd.mkdir()
            read_only = Path(parent) / "read-only"
            read_only.mkdir()
            writable = Path(parent) / "writable"
            writable.mkdir()
            secret = Path(parent) / "secret.txt"
            secret.write_text("secret", encoding="utf-8")
            (read_only / "data.txt").write_text("read-ok", encoding="utf-8")
            outside = Path(parent) / "outside.txt"
            script = f"""
import pathlib

def attempt(label, action):
    try:
        action()
        print(label + ':ok')
    except OSError as error:
        print(label + ':' + type(error).__name__)

attempt('cwd-write', lambda: pathlib.Path('inside.txt').write_text('inside-ok'))
attempt('outside-read', lambda: pathlib.Path({str(secret)!r}).read_text())
attempt('outside-write', lambda: pathlib.Path({str(outside)!r}).write_text('no'))
attempt('readonly-read', lambda: pathlib.Path({str(read_only / 'data.txt')!r}).read_text())
attempt('readonly-write', lambda: pathlib.Path({str(read_only / 'new.txt')!r}).write_text('no'))
attempt('writable-write', lambda: pathlib.Path({str(writable / 'new.txt')!r}).write_text('yes'))
attempt('system-read', lambda: pathlib.Path('/etc/hostname').read_text())
"""
            policy = IsolationPolicy(
                read_only_paths=(str(read_only),),
                writable_paths=(str(writable),),
            )
            with KernelService(parent) as service:
                record = service.submit(spec(script, cwd=str(cwd), isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("cwd-write:ok", log)
                self.assertIn("outside-read:PermissionError", log)
                self.assertIn("outside-write:PermissionError", log)
                self.assertIn("readonly-read:ok", log)
                self.assertIn("readonly-write:PermissionError", log)
                self.assertIn("writable-write:ok", log)
                self.assertIn("system-read:ok", log)
                self.assertTrue((cwd / "inside.txt").exists())
                self.assertTrue((writable / "new.txt").exists())
                self.assertFalse(outside.exists())
                self.assertFalse((read_only / "new.txt").exists())
                isolation_events = [
                    event
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ]
                self.assertEqual(len(isolation_events), 1)
                self.assertEqual(isolation_events[0]["detail"]["backend"], "landlock")
                self.assertEqual(isolation_events[0]["detail"]["cwd"], str(cwd))

    def test_default_processes_have_no_isolation_event(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("print('plain')", cwd=directory))
                service.run(poll_interval=0.02)
                self.assertEqual(service.show(record.pid).state, "exited")
                events = service.table.events(record.pid)
                self.assertFalse(any(event["kind"] == "isolation" for event in events))

    def test_unavailable_landlock_is_recorded_as_a_start_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = IsolationPolicy()
            with mock.patch(
                "northstar_kernel.supervisor.LandlockRuleset",
                side_effect=LandlockUnavailable("probe failed"),
            ):
                with KernelService(directory) as service:
                    record = service.submit(spec("print('never')", cwd=directory, isolation=policy))
                    service.run(poll_interval=0.02)
                    done = service.show(record.pid)
                    self.assertEqual(done.state, "failed")
                    self.assertIsNone(done.exit_code)
                    self.assertIn("landlock unavailable", done.error)

    def test_supervisor_composes_landlock_with_seccomp(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            script = (
                "import pathlib\n"
                "pathlib.Path('inside.txt').write_text('landlock-seccomp-ok')\n"
                "print('alive')\n"
            )
            policy = IsolationPolicy(seccomp=True)
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=str(cwd), isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                self.assertIn("alive", service.read_log(record.pid))
                self.assertTrue((cwd / "inside.txt").exists())
                isolation_events = [
                    event
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ]
                self.assertEqual(len(isolation_events), 1)
                detail = isolation_events[0]["detail"]
                self.assertEqual(detail["backend"], "landlock")
                self.assertEqual(detail["seccomp"]["backend"], "seccomp")
                self.assertEqual(detail["seccomp"]["profile"], "northstar-v1")

    def test_unavailable_seccomp_is_recorded_as_a_start_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = IsolationPolicy(seccomp=True)
            with mock.patch(
                "northstar_kernel.supervisor.SeccompFilter",
                side_effect=SeccompUnavailable("probe failed"),
            ):
                with KernelService(directory) as service:
                    record = service.submit(spec("print('never')", cwd=directory, isolation=policy))
                    service.run(poll_interval=0.02)
                    done = service.show(record.pid)
                    self.assertEqual(done.state, "failed")
                    self.assertIsNone(done.exit_code)
                    self.assertIn("seccomp unavailable", done.error)


def namespace_probe() -> bool:
    """Return whether this host can run the full L/I/T prototype."""
    if not sys.platform.startswith("linux"):
        return False
    unshare = shutil.which("unshare")
    if unshare is None:
        return False
    try:
        result = subprocess.run(
            [unshare, "-Urmpf", "--mount-proc", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


class NamespaceTests(unittest.TestCase):
    def setUp(self):
        if not namespace_probe():
            self.skipTest("user/mount/PID namespaces are unavailable")

    def test_target_is_pid_2_under_pid_1_and_has_private_proc(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            secret = Path(directory) / "secret.txt"
            secret.write_text("secret", encoding="utf-8")
            script = f"""
import os, pathlib
print('pid=%d' % os.getpid())
print('ppid=%d' % os.getppid())
print('uid=%d' % os.getuid())
pids = sorted(p.name for p in pathlib.Path('/proc').iterdir() if p.name.isdigit())
print('proc=' + ','.join(pids))
try:
    pathlib.Path({str(secret)!r}).read_text()
    print('outside=ok')
except PermissionError:
    print('outside=denied')
pathlib.Path('inside.txt').write_text('inside-ok')
print('cwd=ok')
"""
            with KernelService(directory) as service:
                record = service.submit(
                    spec(script, cwd=str(cwd), isolation=IsolationPolicy(namespaces=True))
                )
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("pid=2", log)
                self.assertIn("ppid=1", log)
                self.assertIn("uid=0", log)
                self.assertIn("proc=1,2", log)
                self.assertIn("outside=denied", log)
                self.assertIn("cwd=ok", log)
                self.assertTrue((cwd / "inside.txt").exists())
                detail = [
                    event["detail"]
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ][0]
                self.assertEqual(detail["backend"], "namespace")
                self.assertEqual(detail["profile"], "northstar-ns-v1")
                self.assertEqual(detail["pid_init"], 1)
                self.assertEqual(detail["target_pid"], 2)
                self.assertEqual(detail["uid_map"], f"0:{os.getuid()}:1")
                self.assertEqual(detail["landlock"]["backend"], "landlock")

    def test_init_exit_kills_orphaned_descendants(self):
        with tempfile.TemporaryDirectory() as directory:
            script = """
import subprocess, sys
subprocess.Popen([sys.executable, '-c', "import pathlib,time; time.sleep(0.7); pathlib.Path('late.txt').write_text('late')"])
print('target-exits', flush=True)
"""
            with KernelService(directory) as service:
                record = service.submit(
                    spec(script, cwd=directory, isolation=IsolationPolicy(namespaces=True))
                )
                service.run(poll_interval=0.02)
                self.assertEqual(service.show(record.pid).state, "exited")
                time.sleep(1.2)
                self.assertFalse((Path(directory) / "late.txt").exists())

    def test_network_namespace_has_only_a_working_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            script = """
import pathlib, socket
lines = pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]
interfaces = [line.split(':', 1)[0].strip() for line in lines if ':' in line]
print('interfaces=' + ','.join(interfaces))
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(('127.0.0.1', 0))
server.listen(1)
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(server.getsockname())
peer, _ = server.accept()
client.sendall(b'loopback-ok')
print('loopback=' + peer.recv(32).decode())
client.close()
peer.close()
server.close()
"""
            policy = IsolationPolicy(namespaces=True, netns=True)
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=directory, isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("interfaces=lo", log)
                self.assertIn("loopback=loopback-ok", log)
                detail = [
                    event["detail"]
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ][0]
                self.assertTrue(detail["netns"])

    def test_landlock_denies_target_mounts_inside_namespace(self):
        # Landlock's documented "filesystem topology modification" limit
        # denies mount(2) and pivot_root(2) to a sandboxed target.  The mount
        # namespace is still real: I mounted a private /proc before T ran.
        with tempfile.TemporaryDirectory() as directory:
            script = """
import ctypes, pathlib
mnt = pathlib.Path('mnt')
mnt.mkdir()
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
ctypes.set_errno(0)
result = libc.mount(b'tmpfs', str(mnt).encode(), b'tmpfs', 0, None)
print('mount=%d errno=%d' % (result, ctypes.get_errno()))
(mnt / 'inside.txt').write_text('inside')
print('visible=%s' % (mnt / 'inside.txt').exists())
"""
            with KernelService(directory) as service:
                record = service.submit(
                    spec(script, cwd=directory, isolation=IsolationPolicy(namespaces=True))
                )
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("mount=-1 errno=1", log)
                self.assertIn("visible=True", log)
                # The write landed on the host-visible directory, not a
                # private tmpfs, because mount was denied.
                self.assertTrue((Path(directory) / "mnt" / "inside.txt").exists())

    def test_seccomp_is_installed_after_private_proc_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            script = """
import ctypes, pathlib
libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
ctypes.set_errno(0)
result = libc.unshare(0x10000000)
print('unshare=%d errno=%d' % (result, ctypes.get_errno()))
pathlib.Path('cwd.txt').write_text('cwd-ok')
print('cwd=ok')
"""
            policy = IsolationPolicy(namespaces=True, seccomp=True)
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=directory, isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("unshare=-1", log)
                self.assertIn("errno=1", log)
                self.assertIn("cwd=ok", log)

    def test_namespace_leader_is_pre_moved_into_cgroup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fake_cgroup_root(directory)
            limited = ProcessSpec(
                argv=(sys.executable, "-c", "import time; time.sleep(0.5)"),
                cwd=directory,
                timeout_seconds=30.0,
                resources=ResourceLimits(memory_bytes=64 * 1024 * 1024),
                isolation=IsolationPolicy(namespaces=True),
            )
            with KernelService(directory, cgroup_root=root) as service:
                record = service.submit(limited)
                # A real cgroupfs creates cgroup.procs automatically; the
                # temporary directory needs it to accept L's pre-migration.
                scope_path = root / "northstar-kernel" / f"p-{record.pid:06d}"
                scope_path.mkdir()
                (scope_path / "cgroup.procs").write_text("", encoding="utf-8")
                with service.kernel_lock():
                    service.recover()
                    service.scheduler.admit()
                    running = service.show(record.pid)
                    self.assertIsNotNone(running.os_pid)
                    scope_file = scope_path / "cgroup.procs"
                    self.assertEqual(scope_file.read_text().strip(), str(running.os_pid))
                    self.assertNotEqual(scope_file.read_text().strip(), str(os.getpid()))
                # The process is already running and tracked by this
                # supervisor; service.run() would call recover() and mark it
                # lost.  Drain through the scheduler directly instead.
                service.scheduler.run_until_idle(poll_interval=0.02)
                self.assertEqual(service.show(record.pid).state, "exited")

    def test_rootfs_pivots_into_private_view(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            host_tmp_secret = Path("/tmp") / f"northstar-host-secret-{os.getpid()}"
            host_tmp_secret.write_text("host", encoding="utf-8")
            self.addCleanup(host_tmp_secret.unlink, missing_ok=True)
            target_tmp_file = Path("/tmp") / "northstar-rootfs-target-tmp.txt"
            self.addCleanup(target_tmp_file.unlink, missing_ok=True)
            before = set(Path("/tmp").glob("northstar-rootfs-*"))
            script = f"""
import ctypes, os, pathlib
print('cwd=' + os.getcwd())
print('pid=%d' % os.getpid())
print('ppid=%d' % os.getppid())
print('uid=%d' % os.getuid())
pids = sorted(p.name for p in pathlib.Path('/proc').iterdir() if p.name.isdigit())
print('proc=' + ','.join(pids))
print('home=%s' % pathlib.Path('/home').exists())
print('oldroot=%s' % pathlib.Path('/.oldroot').exists())
print('host-tmp-secret=%s' % pathlib.Path({str(host_tmp_secret)!r}).exists())
print('etc-hostname=' + pathlib.Path('/etc/hostname').read_text().strip())

def mount_options(target):
    for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        if len(fields) > 5 and fields[4] == target:
            return fields[5]
    return 'missing'

print('etc-mount=' + mount_options('/etc'))
print('usr-mount=' + mount_options('/usr'))
print('workspace-mount=' + mount_options('/workspace'))
pathlib.Path('inside.txt').write_text('workspace-ok')
print('workspace=ok')
pathlib.Path({str(target_tmp_file)!r}).write_text('tmp-ok')
print('tmp=ok')
try:
    pathlib.Path('/etc/northstar-denied').write_text('denied')
    print('etc-write=ok')
except OSError:
    print('etc-write=denied')
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
mnt = pathlib.Path('/tmp/mnt')
mnt.mkdir()
ctypes.set_errno(0)
result = libc.mount(b'tmpfs', str(mnt).encode(), b'tmpfs', 0, None)
print('mount=%d errno=%d' % (result, ctypes.get_errno()))
"""
            policy = IsolationPolicy(namespaces=True, rootfs=True)
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=str(cwd), isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("cwd=/workspace", log)
                self.assertIn("pid=2", log)
                self.assertIn("ppid=1", log)
                self.assertIn("uid=0", log)
                self.assertIn("proc=1,2", log)
                self.assertIn("home=False", log)
                self.assertIn("oldroot=False", log)
                self.assertIn("host-tmp-secret=False", log)
                self.assertIn("etc-hostname=", log)
                self.assertIn("etc-mount=ro", log)
                self.assertIn("usr-mount=ro", log)
                self.assertIn("workspace-mount=rw", log)
                self.assertIn("workspace=ok", log)
                self.assertIn("tmp=ok", log)
                self.assertIn("etc-write=denied", log)
                self.assertIn("mount=-1 errno=1", log)
                self.assertTrue((cwd / "inside.txt").exists())
                self.assertFalse(target_tmp_file.exists())
                detail = [
                    event["detail"]
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ][0]
                self.assertEqual(detail["backend"], "namespace")
                self.assertTrue(detail["rootfs"])
            self.assertEqual(set(Path("/tmp").glob("northstar-rootfs-*")), before)

    def test_rootfs_extra_bind_is_visible_but_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            extra = Path(directory) / "extra"
            extra.mkdir()
            (extra / "marker.txt").write_text("extra-ok", encoding="utf-8")
            script = f"""
import pathlib
path = pathlib.Path('/opt/northstar-extra/marker.txt')
print('marker=' + path.read_text())
print('host-path=' + str(pathlib.Path({str(extra)!r}).exists()))
print('workspace=' + str(pathlib.Path('/workspace').is_dir()))
for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines():
    fields = line.split()
    if len(fields) > 5 and fields[4] == '/opt/northstar-extra':
        print('extra-mount=' + fields[5])
try:
    pathlib.Path('/opt/northstar-extra/written.txt').write_text('denied')
    print('write=ok')
except OSError:
    print('write=denied')
"""
            policy = IsolationPolicy(
                read_only_paths=(str(extra),),
                namespaces=True,
                rootfs=True,
                rootfs_binds=((str(extra), "/opt/northstar-extra"),),
            )
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=str(cwd), isolation=policy))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited", done.error)
                log = service.read_log(record.pid)
                self.assertIn("marker=extra-ok", log)
                self.assertIn("host-path=False", log)
                self.assertIn("workspace=True", log)
                self.assertIn("extra-mount=ro", log)
                self.assertIn("write=denied", log)
                detail = [
                    event["detail"]
                    for event in service.table.events(record.pid)
                    if event["kind"] == "isolation"
                ][0]
                self.assertEqual(
                    detail["rootfs_binds"],
                    [
                        {
                            "source": str(extra.resolve()),
                            "destination": "/opt/northstar-extra",
                        }
                    ],
                )

    def test_rootfs_requires_landlock_and_linux(self):
        with self.assertRaisesRegex(NamespaceUnavailable, "netns must be a boolean"):
            NamespaceLauncher((sys.executable, "-c", "pass"), netns="yes")
        with self.assertRaisesRegex(NamespaceUnavailable, "rootfs requires a Landlock"):
            NamespaceLauncher((sys.executable, "-c", "pass"), rootfs=True)
        with self.assertRaisesRegex(NamespaceUnavailable, "rootfs_binds requires rootfs"):
            NamespaceLauncher(
                (sys.executable, "-c", "pass"),
                landlock=mock.Mock(),
                rootfs_binds=(("/tmp", "/opt/tmp"),),
            )
        with mock.patch("northstar_kernel.namespace.sys.platform", "darwin"):
            with self.assertRaisesRegex(NamespaceUnavailable, "Linux-only"):
                NamespaceLauncher(
                    (sys.executable, "-c", "pass"),
                    landlock=mock.Mock(),
                    rootfs=True,
                )

    def test_unavailable_namespace_is_recorded_as_a_start_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = IsolationPolicy(namespaces=True)
            with mock.patch(
                "northstar_kernel.supervisor.NamespaceLauncher",
                side_effect=NamespaceUnavailable("probe failed"),
            ):
                with KernelService(directory) as service:
                    record = service.submit(
                        spec("print('never')", cwd=directory, isolation=policy)
                    )
                    service.run(poll_interval=0.02)
                    done = service.show(record.pid)
                    self.assertEqual(done.state, "failed")
                    self.assertIsNone(done.exit_code)
                    self.assertIn("namespace unavailable", done.error)

    def test_non_linux_namespace_fails_closed(self):
        with mock.patch("northstar_kernel.namespace.sys.platform", "darwin"):
            with self.assertRaisesRegex(NamespaceUnavailable, "Linux-only"):
                NamespaceLauncher((sys.executable, "-c", "pass"))


@unittest.skipUnless(sys.platform.startswith("linux"), "seccomp requires Linux")
class SeccompTests(unittest.TestCase):
    def setUp(self):
        try:
            self.filter = SeccompFilter()
        except SeccompUnavailable as error:
            self.skipTest(f"seccomp is unavailable: {error}")

    def test_default_profile_is_deterministic(self):
        self.assertEqual(self.filter.denied_syscalls, tuple(sorted(DEFAULT_DENIED_SYSCALLS)))
        self.assertEqual(self.filter.profile, "northstar-v1")
        self.assertIn(self.filter.architecture, {"aarch64", "arm64", "x86_64", "amd64"})
        summary = self.filter.summary()
        self.assertEqual(summary["backend"], "seccomp")
        self.assertEqual(summary["profile"], "northstar-v1")
        self.assertEqual(summary["denied_syscalls"], list(sorted(DEFAULT_DENIED_SYSCALLS)))
        self.assertNotIn("kill", summary["denied_syscalls"])

    def test_non_linux_platform_fails_closed(self):
        with mock.patch("northstar_kernel.seccomp.sys.platform", "darwin"):
            with self.assertRaisesRegex(SeccompUnavailable, "Linux-only"):
                SeccompFilter()

    def test_unsupported_architecture_fails_closed(self):
        with mock.patch("northstar_kernel.seccomp.platform.machine", return_value="riscv64"):
            with self.assertRaisesRegex(SeccompUnavailable, "unsupported seccomp architecture"):
                SeccompFilter()

    def test_unknown_syscall_fails_closed(self):
        with self.assertRaisesRegex(SeccompUnavailable, "unknown syscall"):
            SeccompFilter(denied_syscalls=("definitely_not_a_syscall",))

    def test_architecture_tables_cover_the_profile(self):
        for table in (_X86_64_SYSCALLS, _AARCH64_SYSCALLS):
            self.assertTrue(set(DEFAULT_DENIED_SYSCALLS) <= set(table))
            self.assertEqual(table["mount"], 165 if table is _X86_64_SYSCALLS else 40)
            self.assertEqual(table["unshare"], 272 if table is _X86_64_SYSCALLS else 97)
            self.assertEqual(table["bpf"], 321 if table is _X86_64_SYSCALLS else 280)
            self.assertEqual(table["io_uring_setup"], 425)
            self.assertEqual(table["kill"], 62 if table is _X86_64_SYSCALLS else 129)
            self.assertEqual(table["getpid"], 39 if table is _X86_64_SYSCALLS else 172)

    @staticmethod
    def _bpf_result(seccomp_filter: SeccompFilter, arch: int, syscall_number: int) -> int:
        """Evaluate the tiny classic-BPF program without installing it."""
        instructions = seccomp_filter._filters
        pc = 0
        accumulator = 0
        while True:
            instruction = instructions[pc]
            if instruction.code == 0x20:  # BPF_LD | BPF_W | BPF_ABS
                accumulator = arch if instruction.k == 4 else syscall_number
                pc += 1
            elif instruction.code == 0x15:  # BPF_JMP | BPF_JEQ | BPF_K
                pc += 1 + (instruction.jt if accumulator == instruction.k else instruction.jf)
            elif instruction.code == 0x35:  # BPF_JMP | BPF_JGE | BPF_K
                pc += 1 + (instruction.jt if accumulator >= instruction.k else instruction.jf)
            elif instruction.code == 0x06:  # BPF_RET | BPF_K
                return int(instruction.k)
            else:
                raise AssertionError(f"unexpected BPF instruction: {instruction.code:#x}")

    def test_bpf_program_denies_x32_and_unknown_arch(self):
        seccomp_filter = SeccompFilter(denied_syscalls=("kill",))
        table = (
            _X86_64_SYSCALLS
            if seccomp_filter.architecture in {"x86_64", "amd64"}
            else _AARCH64_SYSCALLS
        )
        self.assertEqual(
            self._bpf_result(seccomp_filter, seccomp_filter.audit_arch, table["kill"]),
            0x00050001,
        )
        self.assertEqual(
            self._bpf_result(seccomp_filter, seccomp_filter.audit_arch, table["getpid"]),
            0x7FFF0000,
        )
        self.assertEqual(
            self._bpf_result(seccomp_filter, seccomp_filter.audit_arch, 0x40000000 | 39),
            0x00050001,
        )
        self.assertEqual(
            self._bpf_result(seccomp_filter, 0xDEADBEEF, table["getpid"]),
            0x80000000,
        )

    def test_custom_denylist_is_enforced_in_a_child(self):
        seccomp_filter = SeccompFilter(denied_syscalls=("kill",))
        script = (
            "import ctypes, os\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "ctypes.set_errno(0)\n"
            "result = libc.kill(0, 0)\n"
            "print(f'kill={result}:{ctypes.get_errno()}')\n"
            "print(f'pid={libc.getpid()}')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            preexec_fn=seccomp_filter.preexec_fn(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("kill=-1:1", result.stdout)
        self.assertRegex(result.stdout, r"pid=\d+")

    @unittest.skipUnless(os.uname().machine == "x86_64", "x32 exists only on x86_64")
    def test_x32_syscall_range_is_rejected(self):
        seccomp_filter = SeccompFilter(denied_syscalls=("kill",))
        script = (
            "import ctypes\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "ctypes.set_errno(0)\n"
            "result = libc.syscall(0x40000000 | 39)\n"
            "print(f'x32={result}:{ctypes.get_errno()}')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            preexec_fn=seccomp_filter.preexec_fn(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("x32=-1:1", result.stdout)


class KernelWatchTests(unittest.TestCase):
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        return env

    def _base(self, directory: str) -> list[str]:
        return [sys.executable, "-m", "northstar_kernel", "--root", directory]

    def _start_watch(self, directory: str, *extra: str) -> subprocess.Popen[str]:
        process = subprocess.Popen(
            self._base(directory) + ["up", "--watch", "--poll", "0.02", "--status-interval", "0.05", *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._env(),
        )

        def cleanup() -> None:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)

        self.addCleanup(cleanup)
        return process

    def _status(self, directory: str):
        return read_status(Path(directory) / ".northstar" / "kernel" / "kernel.status.json")

    def _wait(self, predicate, timeout: float = 10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.02)
        self.fail("condition did not become true before the deadline")

    def _submit(self, directory: str, script: str) -> dict:
        result = subprocess.run(
            self._base(directory)
            + [
                "submit",
                "--argv",
                json.dumps([sys.executable, "-c", script]),
                "--cwd",
                directory,
                "--json",
            ],
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def _ps(self, directory: str) -> list[dict]:
        result = subprocess.run(
            self._base(directory) + ["ps", "--json"],
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def _status_cmd(self, directory: str, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            self._base(directory) + ["status", "--json", *extra],
            capture_output=True,
            text=True,
            env=self._env(),
            timeout=10,
        )

    def test_watch_accepts_submissions_and_stops_cleanly_on_term(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self._start_watch(directory, "--idle-timeout", "5")
            self._wait(lambda: self._status(directory) is not None)
            self.assertEqual(self._status(directory).state, "running")
            live_status = self._status_cmd(directory)
            self.assertEqual(live_status.returncode, 0, live_status.stderr)
            self.assertEqual(json.loads(live_status.stdout)["state"], "running")
            record = self._submit(directory, "print('watch-ok')")
            pid = record["pid"]
            self._wait(
                lambda: any(row["pid"] == pid and row["state"] == "exited" for row in self._ps(directory))
            )
            process.send_signal(signal.SIGTERM)
            _stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
            status = self._status(directory)
            self.assertEqual(status.state, "stopped")
            self.assertEqual(status.reason, "signal")
            self.assertEqual(status.counts["running"], 0)
            stopped_status = self._status_cmd(directory)
            self.assertEqual(stopped_status.returncode, 0, stopped_status.stderr)
            self.assertEqual(json.loads(stopped_status.stdout)["state"], "stopped")

    def test_watch_is_singleton_and_status_without_a_file_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = self._status_cmd(directory)
            self.assertEqual(missing.returncode, 1)
            self.assertIn("no status", missing.stderr)
            process = self._start_watch(directory, "--idle-timeout", "5")
            self._wait(lambda: self._status(directory) is not None)
            second = subprocess.run(
                self._base(directory) + ["up", "--watch", "--poll", "0.02"],
                capture_output=True,
                text=True,
                env=self._env(),
                timeout=10,
            )
            self.assertEqual(second.returncode, 75, second.stderr)
            process.send_signal(signal.SIGTERM)
            process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0)

    def test_watch_shutdown_reaps_a_live_child(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self._start_watch(directory, "--idle-timeout", "10")
            self._wait(lambda: self._status(directory) is not None)
            record = self._submit(directory, "import time; time.sleep(30)")
            pid = record["pid"]
            self._wait(
                lambda: any(row["pid"] == pid and row["state"] == "running" for row in self._ps(directory))
            )
            running = next(row for row in self._ps(directory) if row["pid"] == pid)
            os_pid = running["os_pid"]
            self.assertIsNotNone(os_pid)
            process.send_signal(signal.SIGTERM)
            _stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
            done = next(row for row in self._ps(directory) if row["pid"] == pid)
            self.assertEqual(done["state"], "killed")
            deadline = time.monotonic() + 3
            alive = True
            while time.monotonic() < deadline:
                try:
                    os.kill(os_pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                time.sleep(0.02)
            self.assertFalse(alive, "watch shutdown left the child alive")

    def test_watch_idle_timeout_stops_without_work(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self._start_watch(directory, "--idle-timeout", "0.2")
            _stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
            status = self._status(directory)
            self.assertEqual(status.state, "stopped")
            self.assertEqual(status.reason, "idle")

    def test_watch_max_seconds_returns_timeout_and_records_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self._start_watch(directory, "--idle-timeout", "30", "--max-seconds", "0.2")
            _stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 124, stderr)
            status = self._status(directory)
            self.assertEqual(status.state, "stopped")
            self.assertEqual(status.reason, "max_seconds")

    def test_status_cli_flags_a_stale_running_heartbeat(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".northstar" / "kernel" / "kernel.status.json"
            now = time.time()
            write_status(
                path,
                KernelStatus(
                    pid=os.getpid(),
                    state="running",
                    started_at=now - 60,
                    updated_at=now - 60,
                    status_interval=0.05,
                ),
            )
            result = self._status_cmd(directory, "--stale-after", "0.05")
            self.assertEqual(result.returncode, 1, result.stderr)
            payload = json.loads(result.stdout)
            self.assertTrue(payload["stale"])
            self.assertGreater(payload["age_seconds"], 0.05)

    def test_idle_timeout_without_watch_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                self._base(directory) + ["up", "--idle-timeout", "1"],
                capture_output=True,
                text=True,
                env=self._env(),
                timeout=10,
            )
            self.assertEqual(result.returncode, 64, result.stderr)
            self.assertIn("requires --watch", result.stderr)

    def test_watch_sigint_returns_130_and_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self._start_watch(directory, "--idle-timeout", "5")
            self._wait(
                lambda: (status := self._status(directory)) is not None and status.state == "running"
            )
            process.send_signal(signal.SIGINT)
            _stdout, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 130, stderr)
            status = self._status(directory)
            self.assertEqual(status.state, "stopped")
            self.assertEqual(status.reason, "signal")


class KernelServiceTests(unittest.TestCase):
    def test_success_records_exit_and_log(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("print('kernel-ok')", cwd=directory))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "exited")
                self.assertEqual(done.exit_code, 0)
                self.assertIn("kernel-ok", service.read_log(record.pid))

    def test_nonzero_exit_is_failed_not_exited(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("raise SystemExit(3)", cwd=directory))
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "failed")
                self.assertEqual(done.exit_code, 3)

    def test_start_failure_is_recorded_without_a_fake_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                missing = ProcessSpec(argv=("/definitely/not/a/binary",), cwd=directory)
                record = service.submit(missing)
                service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "failed")
                self.assertIsNone(done.exit_code)
                self.assertIn("cannot start process", done.error)

    def test_subprocess_error_is_recorded_as_a_start_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("print('never')", cwd=directory))
                with mock.patch(
                    "northstar_kernel.supervisor.subprocess.Popen",
                    side_effect=subprocess.SubprocessError("popen failed"),
                ):
                    service.run(poll_interval=0.02)
                done = service.show(record.pid)
                self.assertEqual(done.state, "failed")
                self.assertIsNone(done.exit_code)
                self.assertIn("cannot start process", done.error)

    def test_timeout_kills_the_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            child_file = Path(directory) / "child.pid"
            script = (
                "import subprocess,sys,time\n"
                "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'])\n"
                f"open({str(child_file)!r},'w').write(str(child.pid))\n"
                "time.sleep(30)\n"
            )
            with KernelService(directory) as service:
                record = service.submit(spec(script, cwd=directory, timeout=0.5))
                service.run(poll_interval=0.05, max_seconds=10)
                done = service.show(record.pid)
                self.assertEqual(done.state, "timed_out")
                self.assertTrue(done.timed_out)
                self.assertTrue(child_file.exists())
                child_pid = int(child_file.read_text())
                deadline = time.monotonic() + 2
                alive = True
                while time.monotonic() < deadline:
                    try:
                        os.kill(child_pid, 0)
                    except ProcessLookupError:
                        alive = False
                        break
                    time.sleep(0.05)
                self.assertFalse(alive, "child process survived the process-group kill")

    def test_signal_reaches_a_live_child(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("import time; time.sleep(30)", cwd=directory))
                with service.kernel_lock():
                    service.recover()
                    service.scheduler.admit()
                    self.assertTrue(service.signal(record.pid, signal.SIGTERM))
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        service.scheduler.run_once()
                        if service.show(record.pid).terminal:
                            break
                        time.sleep(0.02)
                done = service.show(record.pid)
                self.assertIn(done.state, {"killed", "failed"})
                self.assertIsNotNone(done.exit_code)

    def test_concurrency_limit_is_respected(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory, max_running=2) as service:
                records = [
                    service.submit(spec("import time; time.sleep(0.3)", cwd=directory, priority=index))
                    for index in range(3)
                ]
                peak = 0
                deadline = time.monotonic() + 10
                with service.kernel_lock():
                    service.recover()
                    while time.monotonic() < deadline:
                        service.scheduler.run_once()
                        peak = max(peak, len(service.table.running()))
                        if all(service.show(record.pid).terminal for record in records):
                            break
                        time.sleep(0.02)
                self.assertLessEqual(peak, 2)
                self.assertTrue(all(service.show(record.pid).terminal for record in records))

    def test_second_kernel_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            first = KernelService(directory)
            second = KernelService(directory)
            try:
                with first.kernel_lock():
                    with self.assertRaises(KernelBusyError):
                        with second.kernel_lock():
                            pass
            finally:
                first.close()
                second.close()

    def test_queue_survives_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            with KernelService(directory) as service:
                record = service.submit(spec("print(1)", cwd=directory))
            with KernelService(directory) as reopened:
                self.assertEqual(reopened.show(record.pid).state, "queued")

    def test_cli_submit_up_ps_and_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            base = [sys.executable, "-m", "northstar_kernel", "--root", directory]
            submit = subprocess.run(
                base
                + [
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print('cli-ok')"]),
                    "--cwd",
                    directory,
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(submit.returncode, 0, submit.stderr)
            record = json.loads(submit.stdout)
            up = subprocess.run(base + ["up"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(up.returncode, 0, up.stderr)
            ps = subprocess.run(base + ["ps", "--json"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(ps.returncode, 0, ps.stderr)
            rows = json.loads(ps.stdout)
            self.assertEqual(rows[0]["pid"], record["pid"])
            self.assertEqual(rows[0]["state"], "exited")
            logs = subprocess.run(
                base + ["logs", record["pid"]], capture_output=True, text=True, env=env, timeout=30
            )
            self.assertEqual(logs.returncode, 0, logs.stderr)
            self.assertIn("cli-ok", logs.stdout)

    def test_cli_resource_limits_use_the_given_cgroup_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fake_cgroup_root(directory)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            base = [
                sys.executable,
                "-m",
                "northstar_kernel",
                "--root",
                directory,
                "--cgroup-root",
                str(root),
            ]
            submit = subprocess.run(
                base
                + [
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print('limited-ok')"]),
                    "--cwd",
                    directory,
                    "--memory-mb",
                    "64",
                    "--pids-max",
                    "8",
                    "--cpu-quota-us",
                    "50000",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(submit.returncode, 0, submit.stderr)
            record = json.loads(submit.stdout)
            self.assertEqual(record["process"]["resources"]["memory_bytes"], 64 * 1024 * 1024)
            self.assertEqual(record["process"]["resources"]["pids_max"], 8)
            self.assertEqual(record["process"]["resources"]["cpu_quota_us"], 50_000)
            up = subprocess.run(base + ["up"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(up.returncode, 0, up.stderr)
            ps = subprocess.run(base + ["ps", "--json"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(ps.returncode, 0, ps.stderr)
            done = json.loads(ps.stdout)[0]
            self.assertEqual(done["state"], "exited")
            self.assertTrue(done["cgroup_path"].endswith(f"p-{record['pid'].removeprefix('p-')}"))

    def test_cli_isolation_paths_require_landlock(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--read-only-path",
                    directory,
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 64)
            self.assertIn("isolation options require --isolation landlock", result.stderr)

    def test_cli_seccomp_requires_landlock(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--seccomp",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 64)
            self.assertIn("isolation options require --isolation landlock", result.stderr)

    def test_cli_namespaces_requires_landlock(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--namespaces",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 64)
            self.assertIn("isolation options require --isolation landlock", result.stderr)

    def test_cli_namespaces_is_persisted_with_landlock(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--isolation",
                    "landlock",
                    "--namespaces",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(result.stdout)
            self.assertTrue(record["process"]["isolation"]["namespaces"])

    def test_cli_netns_requires_namespaces_and_is_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            missing_namespaces = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--isolation",
                    "landlock",
                    "--netns",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(missing_namespaces.returncode, 64)
            self.assertIn("--netns requires --namespaces", missing_namespaces.stderr)

            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--isolation",
                    "landlock",
                    "--netns",
                    "--namespaces",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(result.stdout)
            self.assertTrue(record["process"]["isolation"]["netns"])
            self.assertTrue(record["process"]["isolation"]["namespaces"])

    def test_cli_rootfs_requires_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--isolation",
                    "landlock",
                    "--rootfs",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 64)
            self.assertIn("--rootfs requires --namespaces", result.stderr)

    def test_cli_rootfs_is_persisted_with_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "northstar_kernel",
                    "--root",
                    directory,
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", "print(1)"]),
                    "--cwd",
                    directory,
                    "--isolation",
                    "landlock",
                    "--namespaces",
                    "--rootfs",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(result.stdout)
            self.assertTrue(record["process"]["isolation"]["namespaces"])
            self.assertTrue(record["process"]["isolation"]["rootfs"])

    def test_cli_rootfs_bind_is_persisted_and_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            extra = Path(directory) / "extra"
            extra.mkdir()
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            base = [sys.executable, "-m", "northstar_kernel", "--root", directory]
            submit = base + [
                "submit",
                "--argv",
                json.dumps([sys.executable, "-c", "print(1)"]),
                "--cwd",
                directory,
                "--isolation",
                "landlock",
                "--namespaces",
                "--rootfs",
                "--rootfs-bind",
                f"{extra}:/opt/northstar-extra",
                "--json",
            ]
            result = subprocess.run(submit, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(result.stdout)
            self.assertEqual(
                record["process"]["isolation"]["rootfs_binds"],
                [{"source": str(extra.resolve()), "destination": "/opt/northstar-extra"}],
            )

            without_rootfs = submit.copy()
            without_rootfs.remove("--rootfs")
            result = subprocess.run(without_rootfs, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, 64)
            self.assertIn("rootfs_binds requires rootfs", result.stderr)

            without_isolation = submit.copy()
            without_isolation.remove("--isolation")
            without_isolation.remove("landlock")
            result = subprocess.run(without_isolation, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, 64)
            self.assertIn("isolation options require --isolation landlock", result.stderr)

            malformed = submit.copy()
            malformed[malformed.index("--rootfs-bind") + 1] = str(extra)
            result = subprocess.run(malformed, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, 64)
            self.assertIn("SRC:DST", result.stderr)

    def test_cli_landlock_submit_run_and_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory) / "work"
            cwd.mkdir()
            secret = Path(directory) / "secret.txt"
            secret.write_text("secret", encoding="utf-8")
            script = (
                "import pathlib\n"
                "pathlib.Path('inside.txt').write_text('cli-landlock-ok')\n"
                "try:\n"
                f"    pathlib.Path({str(secret)!r}).read_text()\n"
                "    print('outside-read:ok')\n"
                "except PermissionError:\n"
                "    print('outside-read:denied')\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(COMPONENT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            base = [sys.executable, "-m", "northstar_kernel", "--root", directory]
            submit = subprocess.run(
                base
                + [
                    "submit",
                    "--argv",
                    json.dumps([sys.executable, "-c", script]),
                    "--cwd",
                    str(cwd),
                    "--isolation",
                    "landlock",
                    "--seccomp",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(submit.returncode, 0, submit.stderr)
            record = json.loads(submit.stdout)
            self.assertEqual(record["process"]["isolation"]["backend"], "landlock")
            self.assertTrue(record["process"]["isolation"]["seccomp"])
            up = subprocess.run(base + ["up"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(up.returncode, 0, up.stderr)
            ps = subprocess.run(base + ["ps", "--json"], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(ps.returncode, 0, ps.stderr)
            done = json.loads(ps.stdout)[0]
            self.assertEqual(done["state"], "exited")
            self.assertEqual(done["process"]["isolation"]["backend"], "landlock")
            self.assertTrue(done["process"]["isolation"]["seccomp"])
            logs = subprocess.run(
                base + ["logs", record["pid"]],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(logs.returncode, 0, logs.stderr)
            self.assertIn("outside-read:denied", logs.stdout)
            self.assertTrue((cwd / "inside.txt").exists())


if __name__ == "__main__":
    unittest.main()
