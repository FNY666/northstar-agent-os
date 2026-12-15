"""POSIX process supervisor for the kernel.

The supervisor is the only component that calls ``fork/exec``.  It launches an
argv vector in a new session (so the child owns a process group), redirects
stdout/stderr to an append-only log, and records exactly what it observed:
exit code, timeout, signal, or a start failure.  It never parses the log to
decide whether the process succeeded.

Signals are sent to the process *group*, not just the leader, so a shell that
spawned children cannot leave them behind.  The supervisor only signals
children it launched in this kernel lifetime; it never signals a pid read from
the database, because that pid may have been reused by an unrelated process.

POSIX only.  A kernel that pretends to supervise processes on a platform
without process groups would be lying about the guarantee; ``__init__``
refuses instead.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .cgroup import DEFAULT_CGROUP_ROOT, CgroupScope, CgroupUnavailable
from .kernel_contract import ProcessRecord
from .landlock import LandlockRuleset, LandlockUnavailable
from .namespace import NamespaceLauncher, NamespaceUnavailable
from .process_table import KernelStateError, ProcessTable
from .seccomp import SeccompFilter, SeccompUnavailable

POLL_SECONDS = 0.05
TERM_GRACE_SECONDS = 1.0
KILL_GRACE_SECONDS = 1.0


@dataclass
class _Live:
    process: subprocess.Popen[bytes]
    record: ProcessRecord
    deadline: float
    scope: CgroupScope | None = None
    term_at: float | None = None
    kill_at: float | None = None


class Supervisor:
    """Launch and reap child processes for one kernel instance."""

    def __init__(
        self,
        table: ProcessTable,
        root: str | Path,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        cgroup_root: str | Path | None = None,
    ):
        if os.name != "posix":
            raise RuntimeError("the kernel supervisor requires POSIX process groups")
        self.table = table
        self.root = Path(root).expanduser().resolve()
        self.logs = self.root / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self._monotonic = monotonic
        self._live: dict[int, _Live] = {}
        self.cgroup_root = Path(cgroup_root) if cgroup_root is not None else DEFAULT_CGROUP_ROOT

    # -- paths -------------------------------------------------------------
    def log_path(self, pid: int) -> Path:
        return self.logs / f"p-{pid:06d}.log"

    # -- lifecycle ---------------------------------------------------------
    def start(self, record: ProcessRecord) -> ProcessRecord:
        """Launch a queued record.  Returns the updated record.

        A start failure is recorded as ``failed`` with ``exit_code=None``;
        it is not retried automatically.  The caller can submit a new process
        after inspecting the error.
        """
        if record.state != "queued":
            raise ValueError("only a queued process can be started")
        log_path = Path(record.log_path) if record.log_path else self.log_path(record.pid)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.touch(mode=0o600, exist_ok=True)

        scope: CgroupScope | None = None
        resources = record.spec.resources
        if resources is not None and resources.requested:
            try:
                scope = CgroupScope.create(
                    self.cgroup_root,
                    f"p-{record.pid:06d}",
                    resources,
                )
            except CgroupUnavailable as error:
                self.table.mark_start_failure(record.pid, f"cgroup unavailable: {error}")
                raise

        ruleset: LandlockRuleset | None = None
        isolation = record.spec.isolation
        if isolation is not None:
            try:
                ruleset = LandlockRuleset(
                    record.spec.cwd,
                    read_only_paths=isolation.read_only_paths,
                    writable_paths=isolation.writable_paths,
                )
            except LandlockUnavailable as error:
                if scope is not None:
                    scope.close()
                self.table.mark_start_failure(record.pid, f"landlock unavailable: {error}")
                raise

        seccomp_filter: SeccompFilter | None = None
        if isolation is not None and isolation.seccomp:
            try:
                seccomp_filter = SeccompFilter()
            except SeccompUnavailable as error:
                if scope is not None:
                    scope.close()
                if ruleset is not None:
                    ruleset.close()
                self.table.mark_start_failure(record.pid, f"seccomp unavailable: {error}")
                raise

        namespace_launcher: NamespaceLauncher | None = None
        if isolation is not None and isolation.namespaces:
            try:
                namespace_launcher = NamespaceLauncher(
                    record.spec.argv,
                    landlock=ruleset,
                    seccomp=seccomp_filter,
                    # L moves itself before forking I/T, so the whole tree
                    # inherits the cgroup.  The supervisor must not attach the
                    # leader afterwards: by then I/T may already exist in the
                    # old cgroup.
                    cgroup_path=None if scope is None else scope.path,
                    netns=isolation.netns,
                    rootfs=isolation.rootfs,
                    rootfs_binds=isolation.rootfs_binds,
                )
            except NamespaceUnavailable as error:
                if scope is not None:
                    scope.close()
                if ruleset is not None:
                    ruleset.close()
                self.table.mark_start_failure(record.pid, f"namespace unavailable: {error}")
                raise

        try:
            log_file = open(log_path, "ab", buffering=0)
        except OSError as error:
            if scope is not None:
                scope.close()
            if ruleset is not None:
                ruleset.close()
            self.table.mark_start_failure(record.pid, f"cannot open log: {error}")
            raise
        try:
            popen_kwargs: dict[str, object] = {
                "cwd": record.spec.cwd,
                "stdin": subprocess.DEVNULL,
                "stdout": log_file,
                "stderr": subprocess.STDOUT,
                "start_new_session": True,
                "close_fds": True,
                "shell": False,
            }
            if namespace_launcher is not None:
                # L applies Landlock and seccomp in T, after the new procfs
                # exists.  Running the normal pre-exec hooks here would apply
                # them in L, before the namespace is created.
                popen_kwargs["preexec_fn"] = namespace_launcher.preexec_fn()
            else:
                preexec_fns = []
                if ruleset is not None:
                    preexec_fns.append(ruleset.preexec_fn())
                if seccomp_filter is not None:
                    preexec_fns.append(seccomp_filter.preexec_fn())
                if len(preexec_fns) == 1:
                    popen_kwargs["preexec_fn"] = preexec_fns[0]
                elif preexec_fns:

                    def enforce_isolation() -> None:
                        for enforce in preexec_fns:
                            enforce()

                    popen_kwargs["preexec_fn"] = enforce_isolation
            if ruleset is not None:
                popen_kwargs["pass_fds"] = (ruleset.fd,)
            process = subprocess.Popen(list(record.spec.argv), **popen_kwargs)
        except (OSError, subprocess.SubprocessError) as error:
            if scope is not None:
                scope.close()
            if ruleset is not None:
                ruleset.close()
            self.table.mark_start_failure(record.pid, f"cannot start process: {error}")
            raise
        finally:
            log_file.close()
            if ruleset is not None:
                ruleset.close()

        if scope is not None and namespace_launcher is None:
            try:
                scope.attach(process.pid)
            except CgroupUnavailable as error:
                self._kill_started(process)
                scope.close()
                self.table.mark_start_failure(record.pid, f"cannot attach to cgroup: {error}")
                raise

        started = False
        try:
            updated = self.table.mark_running(record.pid, process.pid)
            started = True
            self.table.set_log_path(record.pid, str(log_path))
            if scope is not None:
                self.table.set_resource_usage(record.pid, cgroup_path=str(scope.path))
            if namespace_launcher is not None:
                detail = namespace_launcher.summary()
                if ruleset is not None:
                    detail["landlock"] = ruleset.summary()
                if seccomp_filter is not None:
                    detail["seccomp"] = seccomp_filter.summary()
                self.table.add_event(record.pid, "isolation", detail)
            elif ruleset is not None:
                detail = ruleset.summary()
                if seccomp_filter is not None:
                    detail["seccomp"] = seccomp_filter.summary()
                self.table.add_event(record.pid, "isolation", detail)
        except Exception:
            self._kill_started(process)
            if scope is not None:
                scope.close()
            if started:
                try:
                    self.table.mark_lost(
                        record.pid,
                        error="kernel could not finish registering the started child",
                    )
                except KernelStateError:
                    pass
            raise
        self._live[record.pid] = _Live(
            process=process,
            record=updated,
            deadline=self._monotonic() + record.spec.timeout_seconds,
            scope=scope,
        )
        return updated

    def poll(self) -> list[ProcessRecord]:
        """Reap finished children and enforce deadlines.

        Returns the records that reached a terminal state in this call.
        """
        finalized: list[ProcessRecord] = []
        now = self._monotonic()
        for pid, live in list(self._live.items()):
            code = live.process.poll()
            if code is not None:
                # If the deadline already fired, the exit is a consequence of
                # our TERM/KILL, not a clean finish: keep the timeout label.
                finalized.append(self._finalize(live, code, timed_out=live.term_at is not None))
                continue
            if now < live.deadline:
                continue
            if live.term_at is None:
                self._signal_group(live.process.pid, signal.SIGTERM)
                live.term_at = now
                self.table.add_event(pid, "timeout-term", {"signal": "SIGTERM"})
                continue
            if live.kill_at is None and now - live.term_at < TERM_GRACE_SECONDS:
                continue
            if live.kill_at is None:
                self._signal_group(live.process.pid, signal.SIGKILL)
                live.kill_at = now
                self.table.add_event(pid, "timeout-kill", {"signal": "SIGKILL"})
                continue
            if now - live.kill_at < KILL_GRACE_SECONDS:
                continue
            code = live.process.poll()
            finalized.append(self._finalize(live, code, timed_out=True))
        return finalized

    def signal(self, pid: int, signum: int) -> bool:
        """Send a signal to a live child's process group.

        Returns False when the pid is not a child of this kernel instance.
        """
        live = self._live.get(pid)
        if live is None:
            return False
        self._signal_group(live.process.pid, signum)
        self.table.add_event(pid, "signal", {"signal": signal.Signals(signum).name})
        return True

    def shutdown(self, grace_seconds: float = 3.0) -> list[ProcessRecord]:
        """Terminate every live child, then kill survivors.  Never restarts."""
        if grace_seconds < 0:
            raise ValueError("grace_seconds must be non-negative")
        for pid in list(self._live):
            live = self._live.get(pid)
            if live is not None:
                self._signal_group(live.process.pid, signal.SIGTERM)
                self.table.add_event(pid, "shutdown-term", {"signal": "SIGTERM"})
        deadline = self._monotonic() + grace_seconds
        while self._monotonic() < deadline and any(
            live.process.poll() is None for live in self._live.values()
        ):
            time.sleep(POLL_SECONDS)
        finalized: list[ProcessRecord] = []
        for pid, live in list(self._live.items()):
            code = live.process.poll()
            if code is None:
                self._signal_group(live.process.pid, signal.SIGKILL)
                try:
                    code = live.process.wait(timeout=KILL_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    code = None
            self._record_usage(live)
            try:
                record = self.table.mark_terminal(
                    pid,
                    "killed",
                    exit_code=code,
                    error="kernel shutdown",
                    now=time.time(),
                )
            except KernelStateError:
                # A concurrent recovery may already have marked the row lost.
                # The child is still dead; do not overwrite the honest "lost"
                # state with a second claim.
                record = self.table.get(pid)
                if record is None:
                    del self._live[pid]
                    continue
            finalized.append(record)
            del self._live[pid]
        return finalized

    def running_pids(self) -> tuple[int, ...]:
        return tuple(sorted(self._live))

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _signal_group(os_pid: int, signum: int) -> None:
        try:
            os.killpg(os_pid, signum)
        except ProcessLookupError:
            # The group is already gone; there is nothing to signal and the
            # next poll will reap the leader.
            pass

    @staticmethod
    def _kill_started(process: subprocess.Popen[bytes]) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass

    def _record_usage(self, live: _Live) -> None:
        """Read cgroup counters while the scope still exists, then remove it."""
        scope = live.scope
        if scope is None:
            return
        stats = scope.stats()
        try:
            self.table.set_resource_usage(
                live.record.pid,
                cgroup_path=str(scope.path),
                memory_peak_bytes=stats.memory_peak_bytes,
                cpu_usage_usec=stats.cpu_usage_usec,
                pids_peak=stats.pids_peak,
            )
        except (KeyError, KernelStateError):
            pass
        if not scope.close():
            self.table.add_event(
                live.record.pid,
                "cgroup-busy",
                {"path": str(scope.path)},
            )

    def _finalize(self, live: _Live, code: int | None, *, timed_out: bool) -> ProcessRecord:
        pid = live.record.pid
        if timed_out:
            state = "timed_out"
        elif code == 0:
            state = "exited"
        else:
            state = "failed"
        error = ""
        if timed_out:
            error = f"timeout after {live.record.spec.timeout_seconds:g}s"
        elif code is None:
            error = "process disappeared without an exit status"
        self._record_usage(live)
        record = self.table.mark_terminal(
            pid,
            state,
            exit_code=code,
            error=error,
            timed_out=timed_out,
            now=time.time(),
        )
        del self._live[pid]
        return record
