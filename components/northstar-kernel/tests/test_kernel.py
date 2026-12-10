from __future__ import annotations

import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

COMPONENT = Path(__file__).resolve().parents[1]
if str(COMPONENT) not in sys.path:
    sys.path.insert(0, str(COMPONENT))

from northstar_kernel.cgroup import CgroupScope, CgroupUnavailable  # noqa: E402
from northstar_kernel.kernel_contract import (  # noqa: E402
    KernelContractError,
    ProcessSpec,
    ResourceLimits,
    kernel_pid,
    parse_kernel_pid,
)
from northstar_kernel.process_table import KernelStateError, ProcessTable  # noqa: E402
from northstar_kernel.service import KernelBusyError, KernelService  # noqa: E402


def spec(script: str, *, cwd: str, timeout: float = 30.0, priority: int = 100) -> ProcessSpec:
    return ProcessSpec(
        argv=(sys.executable, "-c", script),
        cwd=cwd,
        timeout_seconds=timeout,
        priority=priority,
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


if __name__ == "__main__":
    unittest.main()
