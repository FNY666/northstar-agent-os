"""Tests for the runtime -> kernel rootfs adapter.

The unit tests are deliberately host-only.  The final test launches the real
runtime under the real kernel in a temporary workspace outside this checkout,
which is also the case that exercises the automatic
``runtime -> /opt/northstar-runtime`` bind.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import support  # noqa: F401
from support import text_turn, tool_turn

from cli import USAGE_ERROR, main
from kernel_run import (
    GUEST_PYTHON,
    GUEST_RUNTIME,
    GUEST_WORKSPACE,
    KernelRunError,
    _python_guest,
    child_environment,
    rewrite_argv,
    run_under_kernel,
)

RUNTIME_DIR = Path(__file__).resolve().parents[1]


def namespace_probe() -> bool:
    """Whether this host can create the rootless namespaces the kernel needs."""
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


class RewriteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "ws"
        self.workspace.mkdir()
        for name in ("script.json", "AGENTS.md", "memory.md", "policy.toml", "mcp.json", "prompt.txt"):
            (self.workspace / name).write_text("{}" if name.endswith(".json") else "x", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_paths_are_mapped_into_the_guest_workspace(self):
        argv = [
            "run",
            "--workspace", str(self.workspace),
            "--prompt", "hi",
            "--prompt-file", str(self.workspace / "prompt.txt"),
            "--script", str(self.workspace / "script.json"),
            "--context-file", str(self.workspace / "AGENTS.md"),
            "--memory-file", str(self.workspace / "memory.md"),
            "--dataflow-policy", str(self.workspace / "policy.toml"),
            "--mcp-config", str(self.workspace / "mcp.json"),
            "--sidecar-socket", str(self.workspace / "sidecar.sock"),
            "--egress-socket", str(self.workspace / "egress.sock"),
            "--session-dir", str(self.workspace / "sessions"),
            "--run-evidence-dir", str(self.workspace / "evidence"),
            "--verify", "exists:out.txt",
            "--dataflow-policy", "camel-strict",
            "--mcp-config", "off",
        ]
        rewritten = rewrite_argv(argv, workspace=self.workspace)
        for path in (
            "/workspace/prompt.txt",
            "/workspace/script.json",
            "/workspace/AGENTS.md",
            "/workspace/memory.md",
            "/workspace/policy.toml",
            "/workspace/mcp.json",
            "/workspace/sidecar.sock",
            "/workspace/egress.sock",
            "/workspace/sessions",
            "/workspace/evidence",
        ):
            self.assertIn(path, rewritten)
        self.assertIn("exists:/workspace/out.txt", rewritten)
        self.assertIn("camel-strict", rewritten)
        self.assertIn("off", rewritten)
        self.assertEqual(rewritten[0], "run")

    def test_equals_form_and_relative_paths_are_rewritten(self):
        old_cwd = Path.cwd()
        os.chdir(self.workspace)
        try:
            rewritten = rewrite_argv(
                ["run", "--workspace=.", "--script=script.json"],
                workspace=self.workspace.resolve(),
            )
        finally:
            os.chdir(old_cwd)
        self.assertEqual(rewritten[1:], ["--workspace=/workspace", "--script=/workspace/script.json"])

    def test_outside_workspace_paths_fail_closed(self):
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(KernelRunError, "outside the kernel-visible workspace"):
            rewrite_argv(
                ["run", "--workspace", str(self.workspace), "--script", str(outside)],
                workspace=self.workspace,
            )

    def test_stdin_prompt_and_mcp_server_fail_closed(self):
        with self.assertRaisesRegex(KernelRunError, "prompt-file -"):
            rewrite_argv(
                ["run", "--workspace", str(self.workspace), "--prompt-file", "-"],
                workspace=self.workspace,
            )
        with self.assertRaisesRegex(KernelRunError, "mcp-server"):
            rewrite_argv(
                ["run", "--workspace", str(self.workspace), "--mcp-server", "x=/usr/bin/x"],
                workspace=self.workspace,
            )

    def test_kernel_durable_dir_is_removed_from_child_argv(self):
        durable = Path(self.temp.name) / "durable"
        rewritten = rewrite_argv(
            [
                "run",
                "--kernel",
                "--kernel-durable-dir",
                str(durable),
                "--workspace",
                str(self.workspace),
                "--prompt",
                "x",
            ],
            workspace=self.workspace,
        )
        self.assertNotIn("--kernel-durable-dir", rewritten)
        self.assertNotIn(str(durable), rewritten)

        equals = rewrite_argv(
            [
                "run",
                f"--kernel-durable-dir={durable}",
                "--workspace",
                str(self.workspace),
                "--prompt",
                "x",
            ],
            workspace=self.workspace,
        )
        self.assertNotIn("--kernel-durable-dir", " ".join(equals))

    def test_workspace_mismatch_is_refused(self):
        other = Path(self.temp.name) / "other"
        other.mkdir()
        with self.assertRaisesRegex(KernelRunError, "does not match"):
            rewrite_argv(
                ["run", "--workspace", str(other)],
                workspace=self.workspace,
            )

    def test_environment_is_translated_for_the_guest(self):
        env = {
            "PATH": f"{self.workspace}/bin:/usr/bin:/bin",
            "PYTHONPATH": f"{self.workspace}/lib:{RUNTIME_DIR}",
            "LD_LIBRARY_PATH": "/usr/lib",
            "VIRTUAL_ENV": str(RUNTIME_DIR),
            "PYTHONHOME": "/usr",
            "HOME": "/home/somebody",
            "OPENAI_API_KEY": "secret",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            child = child_environment(
                workspace=self.workspace,
                runtime_dir=RUNTIME_DIR,
                runtime_guest=GUEST_RUNTIME,
            )
        self.assertEqual(child["PWD"], GUEST_WORKSPACE)
        self.assertEqual(child["HOME"], "/tmp")
        self.assertEqual(child["TMPDIR"], "/tmp")
        self.assertEqual(child["PYTHONPATH"].split(os.pathsep)[0], GUEST_RUNTIME)
        self.assertNotIn("PYTHONHOME", child)
        self.assertEqual(child["OPENAI_API_KEY"], "secret")
        self.assertIn("/usr/bin", child["PATH"].split(os.pathsep))
        self.assertIn("/workspace/bin", child["PATH"].split(os.pathsep))

    def test_external_python_prefix_is_bound_read_only(self):
        prefix = Path(self.temp.name) / "toolcache" / "python"
        executable = prefix / "bin" / "python3.12"
        executable.parent.mkdir(parents=True)
        executable.write_text("", encoding="utf-8")
        guest, binds, read_only = _python_guest(
            str(executable),
            self.workspace,
            RUNTIME_DIR,
            GUEST_RUNTIME,
            prefix=prefix,
        )
        resolved = prefix.resolve()
        self.assertEqual(guest, f"{GUEST_PYTHON}/bin/python3.12")
        self.assertEqual(binds, ((str(resolved), GUEST_PYTHON),))
        self.assertEqual(read_only, (str(resolved),))


class MainTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "ws"
        self.workspace.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_seccomp_requires_kernel(self):
        with mock.patch("cli._run") as run:
            code = main(["run", "--kernel-seccomp", "--workspace", str(self.workspace), "--prompt", "x"])
        self.assertEqual(code, USAGE_ERROR)
        run.assert_not_called()

    def test_kernel_flag_delegates_before_an_unisolated_run(self):
        with mock.patch("kernel_run.is_kernel_child", return_value=False), \
             mock.patch("kernel_run.run_under_kernel", return_value=7) as wrapped, \
             mock.patch("cli._run") as run:
            code = main(["run", "--kernel", "--workspace", str(self.workspace), "--prompt", "x"])
        self.assertEqual(code, 7)
        run.assert_not_called()
        args, kwargs = wrapped.call_args
        self.assertEqual(args[0][0], "run")
        self.assertEqual(kwargs["workspace"], str(self.workspace))
        self.assertFalse(kwargs["seccomp"])

    def test_kernel_resource_flags_require_kernel(self):
        flags = (
            ("--kernel-memory-mb", "64"),
            ("--kernel-pids-max", "8"),
            ("--kernel-cpu-quota-us", "50000"),
            ("--kernel-cpu-period-us", "100000"),
            ("--kernel-cgroup-root", str(self.workspace)),
        )
        for flag, value in flags:
            with self.subTest(flag=flag), mock.patch("cli._run") as run:
                code = main(["run", flag, value, "--workspace", str(self.workspace), "--prompt", "x"])
            self.assertEqual(code, USAGE_ERROR)
            run.assert_not_called()

    def test_kernel_cpu_period_requires_quota(self):
        with mock.patch("kernel_run.run_under_kernel") as wrapped:
            code = main(
                [
                    "run", "--kernel", "--kernel-cpu-period-us", "200000",
                    "--workspace", str(self.workspace), "--prompt", "x",
                ]
            )
        self.assertEqual(code, USAGE_ERROR)
        wrapped.assert_not_called()

    def test_kernel_durable_dir_requires_run_id(self):
        with mock.patch("kernel_run.run_under_kernel") as wrapped:
            code = main(
                [
                    "run", "--kernel",
                    "--kernel-durable-dir", str(Path(self.temp.name) / "durable"),
                    "--workspace", str(self.workspace), "--prompt", "x",
                ]
            )
        self.assertEqual(code, USAGE_ERROR)
        wrapped.assert_not_called()

    def test_durable_dir_cannot_be_combined_with_kernel(self):
        with mock.patch("kernel_run.run_under_kernel") as wrapped:
            code = main(
                [
                    "run", "--kernel",
                    "--durable-dir", str(Path(self.temp.name) / "durable"),
                    "--run-id", "runtime-durable",
                    "--workspace", str(self.workspace), "--prompt", "x",
                ]
            )
        self.assertEqual(code, USAGE_ERROR)
        wrapped.assert_not_called()

    def test_kernel_durable_dir_is_forwarded(self):
        durable = Path(self.temp.name) / "durable"
        with mock.patch("kernel_run.run_under_kernel", return_value=0) as wrapped, \
             mock.patch("cli._run") as run:
            code = main(
                [
                    "run", "--kernel",
                    "--kernel-durable-dir", str(durable),
                    "--run-id", "durable-e2e",
                    "--workspace", str(self.workspace), "--prompt", "x",
                ]
            )
        self.assertEqual(code, 0)
        run.assert_not_called()
        kwargs = wrapped.call_args.kwargs
        self.assertEqual(kwargs["durable_dir"], str(durable))
        self.assertEqual(kwargs["run_id"], "durable-e2e")

    def test_kernel_resource_flags_are_forwarded(self):
        with mock.patch("kernel_run.run_under_kernel", return_value=0) as wrapped, \
             mock.patch("cli._run") as run:
            code = main(
                [
                    "run", "--kernel",
                    "--kernel-memory-mb", "64",
                    "--kernel-pids-max", "8",
                    "--kernel-cpu-quota-us", "50000",
                    "--kernel-cpu-period-us", "200000",
                    "--kernel-cgroup-root", str(self.workspace),
                    "--workspace", str(self.workspace), "--prompt", "x",
                ]
            )
        self.assertEqual(code, 0)
        run.assert_not_called()
        kwargs = wrapped.call_args.kwargs
        self.assertEqual(kwargs["memory_mb"], 64)
        self.assertEqual(kwargs["pids_max"], 8)
        self.assertEqual(kwargs["cpu_quota_us"], 50000)
        self.assertEqual(kwargs["cpu_period_us"], 200000)
        self.assertEqual(kwargs["cgroup_root"], str(self.workspace))


class ResourceWiringTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temp.name) / "ws"
        self.workspace.mkdir()
        self.cgroup = Path(self.temp.name) / "cgroup"
        self.cgroup.mkdir()
        self.log = Path(self.temp.name) / "child.log"
        self.log.write_text("", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _fake_kernel(self, state="exited", error=""):
        captured = {"submits": 0}
        log_path = str(self.log)

        class FakeService:
            def __init__(self, root, cgroup_root=None):
                captured["cgroup_root"] = cgroup_root

            def submit(self, spec):
                captured["spec"] = spec
                captured["submits"] += 1
                return SimpleNamespace(pid=1, log_path=log_path)

            def run(self, poll_interval=0.05):
                return None

            def show(self, pid):
                return SimpleNamespace(
                    state=state,
                    exit_code=0 if state == "exited" else None,
                    error=error,
                    public_pid="p-000001",
                )

            def close(self):
                return None

        class FakeSpec:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        class FakePolicy:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        class FakeLimits:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        return captured, (FakePolicy, FakeSpec, FakeLimits, FakeService)

    def test_resource_limits_and_cgroup_root_are_passed_to_the_kernel(self):
        captured, kernel = self._fake_kernel()
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            code = run_under_kernel(
                ["run", "--workspace", str(self.workspace), "--prompt", "x"],
                workspace=self.workspace,
                memory_mb=64,
                pids_max=8,
                cpu_quota_us=50_000,
                cpu_period_us=200_000,
                cgroup_root=self.cgroup,
            )
        self.assertEqual(code, 0)
        self.assertEqual(captured["cgroup_root"], self.cgroup.resolve())
        resources = captured["spec"].kwargs["resources"]
        self.assertEqual(
            resources.kwargs,
            {
                "memory_bytes": 64 * 1024 * 1024,
                "pids_max": 8,
                "cpu_quota_us": 50_000,
                "cpu_period_us": 200_000,
            },
        )

    def test_missing_cgroup_is_a_configuration_error(self):
        captured, kernel = self._fake_kernel(
            state="failed",
            error="cgroup unavailable: missing cgroup.controllers",
        )
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            code = run_under_kernel(
                ["run", "--workspace", str(self.workspace), "--prompt", "x"],
                workspace=self.workspace,
                memory_mb=64,
                cgroup_root=self.cgroup,
            )
        self.assertEqual(code, 64)

    def test_durable_journal_records_terminal_run_and_is_idempotent(self):
        captured, kernel = self._fake_kernel()
        durable = Path(self.temp.name) / "durable"
        run_dir = durable / "durable-run-1"
        argv = ["run", "--workspace", str(self.workspace), "--prompt", "x"]
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            first = run_under_kernel(
                argv,
                workspace=self.workspace,
                durable_dir=durable,
                run_id="durable-run-1",
            )
            second = run_under_kernel(
                argv,
                workspace=self.workspace,
                durable_dir=durable,
                run_id="durable-run-1",
            )
        self.assertEqual(first, 0)
        self.assertEqual(second, 0)
        self.assertEqual(captured["submits"], 1)
        events = [
            json.loads(line)
            for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [event["event_type"] for event in events],
            ["run.created", "run.started", "run.finished"],
        )
        self.assertFalse((run_dir / "lease.json").exists())

    def test_durable_dir_inside_workspace_is_refused(self):
        _captured, kernel = self._fake_kernel()
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            with self.assertRaisesRegex(KernelRunError, "outside the workspace"):
                run_under_kernel(
                    ["run", "--workspace", str(self.workspace), "--prompt", "x"],
                    workspace=self.workspace,
                    durable_dir=self.workspace / "durable",
                    run_id="durable-run-2",
                )

    def test_durable_journal_records_a_failed_run(self):
        captured, kernel = self._fake_kernel(
            state="failed",
            error="cgroup unavailable: missing cgroup.controllers",
        )
        durable = Path(self.temp.name) / "durable"
        run_dir = durable / "durable-run-failed"
        argv = ["run", "--workspace", str(self.workspace), "--prompt", "x"]
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            first = run_under_kernel(
                argv,
                workspace=self.workspace,
                memory_mb=64,
                cgroup_root=self.cgroup,
                durable_dir=durable,
                run_id="durable-run-failed",
            )
            second = run_under_kernel(
                argv,
                workspace=self.workspace,
                memory_mb=64,
                cgroup_root=self.cgroup,
                durable_dir=durable,
                run_id="durable-run-failed",
            )
        self.assertEqual(first, 64)
        self.assertEqual(second, 1)
        self.assertEqual(captured["submits"], 1)
        events = [
            json.loads(line)
            for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [event["event_type"] for event in events],
            ["run.created", "run.started", "run.failed"],
        )

    def test_durable_journal_requires_run_id(self):
        _captured, kernel = self._fake_kernel()
        with mock.patch("kernel_run._load_kernel", return_value=kernel):
            with self.assertRaisesRegex(KernelRunError, "requires --run-id"):
                run_under_kernel(
                    ["run", "--workspace", str(self.workspace), "--prompt", "x"],
                    workspace=self.workspace,
                    durable_dir=Path(self.temp.name) / "durable",
                )
            with self.assertRaisesRegex(KernelRunError, "cannot open durable journal"):
                run_under_kernel(
                    ["run", "--workspace", str(self.workspace), "--prompt", "x"],
                    workspace=self.workspace,
                    durable_dir=Path(self.temp.name) / "durable",
                    run_id="..",
                )


class RealKernelIntegrationTests(unittest.TestCase):
    def test_durable_journal_records_a_real_kernel_run(self):
        if not namespace_probe():
            self.skipTest("user/mount/PID namespaces are unavailable on this host")
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "project"
            workspace.mkdir()
            script = workspace / "script.json"
            script.write_text(
                json.dumps({"turns": [text_turn("durable-e2e-ok")]}),
                encoding="utf-8",
            )
            durable = Path(directory) / "durable"
            run_dir = durable / "kernel-durable-e2e"
            env = dict(os.environ, PYTHONPATH=str(RUNTIME_DIR))
            command = [
                sys.executable, "-m", "cli", "run", "--kernel",
                "--kernel-durable-dir", str(durable),
                "--run-id", "kernel-durable-e2e",
                "--workspace", str(workspace),
                "--provider", "scripted",
                "--script", str(script),
                "--prompt", "hello",
                "--max-turns", "1",
            ]
            proc = subprocess.run(
                command,
                cwd=RUNTIME_DIR,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            combined = proc.stdout + proc.stderr
            if proc.returncode in (USAGE_ERROR, 126) and any(
                marker in combined
                for marker in ("namespace", "Landlock", "Operation not permitted", "user namespace")
            ):
                self.skipTest(f"kernel isolation unavailable on this host: {combined[-500:]}")
            self.assertEqual(proc.returncode, 0, combined)
            self.assertIn("durable-e2e-ok", proc.stdout)
            events = [
                json.loads(line)
                for line in (run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                [event["event_type"] for event in events],
                ["run.created", "run.started", "run.finished"],
            )
            self.assertFalse((run_dir / "lease.json").exists())

            repeated = subprocess.run(
                command,
                cwd=RUNTIME_DIR,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            self.assertEqual(repeated.returncode, 0, repeated.stdout + repeated.stderr)
            self.assertIn("already finished", repeated.stdout + repeated.stderr)
            self.assertEqual(
                len((run_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()),
                3,
            )

    def test_resource_limits_are_applied_to_a_real_kernel_run(self):
        if not namespace_probe():
            self.skipTest("user/mount/PID namespaces are unavailable on this host")
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "project"
            workspace.mkdir()
            script = workspace / "script.json"
            script.write_text(
                json.dumps({"turns": [text_turn("budget-e2e-ok")]}),
                encoding="utf-8",
            )
            cgroup = Path(directory) / "cgroup"
            cgroup.mkdir()
            (cgroup / "cgroup.controllers").write_text("memory pids cpu\n", encoding="utf-8")
            parent = cgroup / "northstar-kernel"
            parent.mkdir()
            (parent / "cgroup.subtree_control").write_text("", encoding="utf-8")
            # A real cgroupfs creates this file with the child cgroup; the
            # temporary directory needs it before the fresh kernel allocates
            # its first process (always p-000001).
            scope = parent / "p-000001"
            scope.mkdir()
            (scope / "cgroup.procs").write_text("", encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(RUNTIME_DIR))
            proc = subprocess.run(
                [
                    sys.executable, "-m", "cli", "run", "--kernel",
                    "--kernel-memory-mb", "256",
                    "--kernel-pids-max", "32",
                    "--kernel-cpu-quota-us", "50000",
                    "--kernel-cpu-period-us", "200000",
                    "--kernel-cgroup-root", str(cgroup),
                    "--workspace", str(workspace),
                    "--provider", "scripted",
                    "--script", str(script),
                    "--prompt", "hello",
                    "--max-turns", "1",
                ],
                cwd=RUNTIME_DIR,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            combined = proc.stdout + proc.stderr
            if proc.returncode in (USAGE_ERROR, 126) and any(
                marker in combined
                for marker in ("namespace", "Landlock", "Operation not permitted", "user namespace")
            ):
                self.skipTest(f"kernel isolation unavailable on this host: {combined[-500:]}")
            self.assertEqual(proc.returncode, 0, combined)
            self.assertIn("budget-e2e-ok", proc.stdout)
            self.assertEqual((scope / "memory.max").read_text(encoding="utf-8"), str(256 * 1024 * 1024))
            self.assertEqual((scope / "pids.max").read_text(encoding="utf-8"), "32")
            self.assertEqual((scope / "cpu.max").read_text(encoding="utf-8").strip(), "50000 200000")

    def test_external_workspace_runs_under_the_kernel_rootfs(self):
        if not namespace_probe():
            self.skipTest("user/mount/PID namespaces are unavailable on this host")
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory) / "project"
            workspace.mkdir()
            script = workspace / "script.json"
            script.write_text(
                json.dumps(
                    {
                        "turns": [
                            tool_turn("Shell", {"command": "pwd"}, id="kernel-pwd"),
                            tool_turn("Write", {"path": "child.txt", "content": "child\n"}, id="kernel-write"),
                            text_turn("kernel-e2e-ok"),
                        ]
                    }
                ),
                encoding="utf-8",
            )
            sessions = workspace / "sessions"
            env = dict(os.environ, PYTHONPATH=str(RUNTIME_DIR))
            proc = subprocess.run(
                [
                    sys.executable, "-m", "cli", "run", "--kernel",
                    "--workspace", str(workspace),
                    "--provider", "scripted",
                    "--script", str(script),
                    "--prompt", "hello",
                    "--max-turns", "3",
                    "--allow-tool", "Shell",
                    "--allow-tool", "Write",
                    "--session-dir", str(sessions),
                ],
                cwd=RUNTIME_DIR,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            combined = proc.stdout + proc.stderr
            if proc.returncode in (USAGE_ERROR, 126) and any(
                marker in combined
                for marker in (
                    "namespace",
                    "Landlock",
                    "Operation not permitted",
                    "user namespace",
                    "setgroups",
                )
            ):
                self.skipTest(f"kernel isolation unavailable on this host: {combined[-500:]}")
            self.assertEqual(proc.returncode, 0, combined)
            self.assertIn("kernel-e2e-ok", proc.stdout)
            self.assertEqual((workspace / "child.txt").read_text(encoding="utf-8"), "child\n")
            transcripts = list(sessions.glob("*.jsonl"))
            self.assertTrue(transcripts, "the child's session must persist under the host workspace")
            records = [
                json.loads(line)
                for line in transcripts[0].read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            init = records[0]
            self.assertEqual(init["data"]["workspace"], "/workspace")
            self.assertTrue(
                any("/workspace" in json.dumps(record) for record in records),
                "the Shell tool's pwd output must show the guest workspace",
            )


if __name__ == "__main__":
    unittest.main()
