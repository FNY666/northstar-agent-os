"""Run one ``northstar run`` under the Northstar kernel and its v0.5c rootfs.

The runtime is deliberately *not* the isolation boundary.  This module is the
small adapter between the product CLI and the kernel component:

* it rewrites every path argument from the host checkout into the guest view
  (``/workspace`` plus the read-only system trees);
* it exposes the runtime checkout at ``/opt/northstar-runtime`` when the
  checkout is not already under the workspace or a system tree;
* it asks the kernel for a private user/mount/PID namespace and a pivoted
  rootfs, then executes the same CLI in a child process;
* it forwards the child's log and maps the kernel's terminal state back to an
  exit code.

Nothing here fabricates a successful run.  A missing path, an unavailable
Landlock/user-namespace host, a timeout or a lost process is a failure and is
reported as one.  The host workspace remains the only persistent writable
tree; the kernel's private ``/tmp`` and its staging directory disappear when
the child exits.

The child is identified by ``NORTHSTAR_KERNEL_CHILD=1`` so an accidental
re-entry cannot recursively create another kernel.  Kernel imports are lazy:
``northstar --help`` and every non-kernel command keep working without the
kernel component installed.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Iterable, Sequence

KERNEL_CHILD_ENV = "NORTHSTAR_KERNEL_CHILD"
GUEST_WORKSPACE = "/workspace"
GUEST_RUNTIME = "/opt/northstar-runtime"
GUEST_PYTHON = "/opt/northstar-python"
DEFAULT_KERNEL_TIMEOUT = 24 * 3600.0
CONFIGURATION_ERROR = 64

#: Trees that the v0.5c rootfs exposes read-only.  A path below one of these
#: needs no rewrite: it is already visible at the same absolute name.
SYSTEM_TREES = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")

#: Options whose next token (or ``--option=value``) is a host path.  Values
#: that are policy names are handled separately.
_PATH_OPTIONS = {
    "--workspace",
    "--prompt-file",
    "--script",
    "--context-file",
    "--memory-file",
    "--dataflow-policy",
    "--mcp-config",
    "--sidecar-socket",
    "--egress-socket",
    "--session-dir",
    "--run-evidence-dir",
}

_KERNEL_ONLY_VALUE_OPTIONS = frozenset({"--kernel-durable-dir"})

_POLICY_NAMES = {
    "--dataflow-policy": frozenset({"default", "camel", "camel-strict"}),
    "--mcp-config": frozenset({"auto", "off"}),
}


class KernelRunError(RuntimeError):
    """The run cannot be represented inside the kernel's guest view."""


def is_kernel_child() -> bool:
    """Whether this process is already the kernel-launched runtime child."""
    return os.environ.get(KERNEL_CHILD_ENV) == "1"


def _is_under(path: Path, root: Path) -> bool:
    try:
        return path == root or path.is_relative_to(root)
    except ValueError:  # pragma: no cover - different drives on Windows
        return False


def _resolve_host_path(value: str, option: str) -> Path:
    if not value:
        raise KernelRunError(f"{option} needs a path")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        return path.resolve()
    except OSError as error:
        raise KernelRunError(f"cannot resolve {option} path {value!r}: {error}") from error


def _guest_path(path: Path, workspace: Path, option: str) -> str:
    """Map one host path into the rootfs view, or fail closed."""
    if _is_under(path, workspace):
        relative = path.relative_to(workspace)
        if not relative.parts:
            return GUEST_WORKSPACE
        return f"{GUEST_WORKSPACE}/{relative.as_posix()}"
    for root_name in SYSTEM_TREES:
        root = Path(root_name)
        if _is_under(path, root):
            return str(path)
    raise KernelRunError(
        f"{option} path {str(path)!r} is outside the kernel-visible workspace "
        f"({workspace}) and the read-only system trees; move it under the "
        "workspace (or use --workspace for a tree that contains it)"
    )


def _rewrite_verify(value: str, workspace: Path) -> str:
    # The runtime's postcondition grammar is KIND:PATH[:TEXT].  Keep KIND and
    # TEXT untouched; only the path is a host path.
    kind, separator, rest = value.partition(":")
    if not separator or not rest:
        raise KernelRunError("--verify must be KIND:PATH[:TEXT]")
    path_text, text_separator, text = rest.partition(":")
    path = Path(path_text).expanduser()
    if not path.is_absolute():
        path = workspace / path
    guest = _guest_path(path.resolve(), workspace, "--verify")
    return f"{kind}:{guest}{text_separator}{text}"


def rewrite_argv(
    argv: Sequence[str],
    *,
    workspace: Path,
) -> list[str]:
    """Rewrite path arguments for the guest view.

    ``argv`` must start with ``run`` (the product verbs are welded to that
    shape before this function is called).  Relative paths are resolved
    against the host CLI's current directory, matching what the unisolated
    runtime would do.  Unknown flags are left alone: this adapter only owns
    the options whose values it can prove are paths.
    """
    args = list(argv)
    if not args or args[0] != "run":
        raise KernelRunError("kernel integration expects a normalized `run` argv")
    host_workspace = workspace
    rewritten: list[str] = ["run"]
    index = 1
    while index < len(args):
        token = args[index]
        if token == "--":
            raise KernelRunError("`--` is not supported under --kernel")
        name, equals, inline = token.partition("=")
        if name == "--mcp-server":
            raise KernelRunError(
                "--mcp-server is not supported under --kernel yet: its command "
                "and arguments may contain host paths that cannot be rewritten safely"
            )
        if name in _KERNEL_ONLY_VALUE_OPTIONS:
            # The durable journal is host-side state and must never be visible
            # to the guest.  Drop it from the child's normalized argv.
            if not equals:
                _take_value(args, index, name)
            index += 1 if equals else 2
            continue
        if name == "--verify":
            value = inline if equals else _take_value(args, index, name)
            rewritten.append("--verify")
            rewritten.append(_rewrite_verify(value, host_workspace))
            index += 1 if equals else 2
            continue
        if name not in _PATH_OPTIONS:
            rewritten.append(token)
            index += 1
            continue
        value = inline if equals else _take_value(args, index, name)
        if name == "--prompt-file" and value == "-":
            raise KernelRunError(
                "--prompt-file - is not supported under --kernel: the kernel "
                "starts processes with stdin connected to /dev/null; pass --prompt "
                "or put the prompt in a file under the workspace"
            )
        if name == "--workspace":
            if not value:
                raise KernelRunError("--workspace needs a directory")
            # The workspace is the rootfs's /workspace by definition.  Resolve
            # it once here so the child's PWD and every rewritten path agree.
            candidate = _resolve_host_path(value, "--workspace")
            if not candidate.is_dir():
                raise KernelRunError(f"--workspace is not a directory: {candidate}")
            if candidate != host_workspace:
                raise KernelRunError(
                    f"--workspace {candidate} does not match the kernel workspace "
                    f"{host_workspace}; pass one workspace per kernel run"
                )
            guest = GUEST_WORKSPACE
        elif name in _POLICY_NAMES and value in _POLICY_NAMES[name]:
            guest = value
        else:
            guest = _guest_path(
                _resolve_host_path(value, name),
                host_workspace,
                name,
            )
        if equals:
            rewritten.append(f"{name}={guest}")
        else:
            rewritten.append(name)
            rewritten.append(guest)
        index += 1 if equals else 2
    return rewritten


def _take_value(args: Sequence[str], index: int, name: str) -> str:
    if index + 1 >= len(args):
        raise KernelRunError(f"{name} needs a value")
    return args[index + 1]


def _runtime_guest(runtime_dir: Path, workspace: Path) -> tuple[str, tuple[tuple[str, str], ...], tuple[str, ...]]:
    """Where the runtime code is visible, extra binds, and extra Landlock paths."""
    if _is_under(runtime_dir, workspace):
        relative = runtime_dir.relative_to(workspace)
        guest = GUEST_WORKSPACE if not relative.parts else f"{GUEST_WORKSPACE}/{relative.as_posix()}"
        return guest, (), ()
    for root_name in SYSTEM_TREES:
        if _is_under(runtime_dir, Path(root_name)):
            return str(runtime_dir), (), ()
    return GUEST_RUNTIME, ((str(runtime_dir), GUEST_RUNTIME),), (str(runtime_dir),)


def _python_guest(
    executable: str,
    workspace: Path,
    runtime_dir: Path,
    runtime_guest: str,
    *,
    prefix: Path | None = None,
) -> tuple[str, tuple[tuple[str, str], ...], tuple[str, ...]]:
    """Map the interpreter and, when needed, bind its installation prefix.

    A system Python is already covered by the rootfs's read-only system
    trees.  A pyenv, CI toolcache or other self-contained prefix is not, so
    bind that prefix read-only at ``/opt/northstar-python`` and execute the
    interpreter through the same relative path.  Python then discovers its
    stdlib and extension modules below the guest prefix.
    """
    path = Path(executable).resolve()
    if _is_under(path, workspace):
        relative = path.relative_to(workspace)
        return (
            GUEST_WORKSPACE if not relative.parts else f"{GUEST_WORKSPACE}/{relative.as_posix()}",
            (),
            (),
        )
    for root_name in SYSTEM_TREES:
        if _is_under(path, Path(root_name)):
            return str(path), (), ()
    if _is_under(path, runtime_dir):
        relative = path.relative_to(runtime_dir)
        return f"{runtime_guest}/{relative.as_posix()}", (), ()
    python_prefix = Path(sys.prefix).expanduser() if prefix is None else prefix
    try:
        python_prefix = python_prefix.resolve()
    except OSError:
        python_prefix = Path("/")
    if (
        python_prefix != Path("/")
        and python_prefix.is_dir()
        and _is_under(path, python_prefix)
    ):
        relative = path.relative_to(python_prefix)
        return (
            f"{GUEST_PYTHON}/{relative.as_posix()}",
            ((str(python_prefix), GUEST_PYTHON),),
            (str(python_prefix),),
        )
    raise KernelRunError(
        f"the Python executable {str(path)!r} is outside the kernel-visible "
        "workspace, runtime, system trees and its own installation prefix; "
        "use a system Python or place the interpreter under the workspace"
    )


def _translate_env_path(
    value: str,
    workspace: Path,
    runtime_dir: Path,
    runtime_guest: str,
    option: str,
) -> str | None:
    if not value:
        return None
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    try:
        path = path.resolve()
    except OSError:
        return None
    if _is_under(path, workspace):
        relative = path.relative_to(workspace)
        return GUEST_WORKSPACE if not relative.parts else f"{GUEST_WORKSPACE}/{relative.as_posix()}"
    if _is_under(path, runtime_dir):
        relative = path.relative_to(runtime_dir)
        return runtime_guest if not relative.parts else f"{runtime_guest}/{relative.as_posix()}"
    for root_name in SYSTEM_TREES:
        if _is_under(path, Path(root_name)):
            return str(path)
    return None


def child_environment(
    *,
    workspace: Path,
    runtime_dir: Path,
    runtime_guest: str,
) -> dict[str, str]:
    """Build the environment inherited by the kernel-launched child."""
    env = dict(os.environ)
    env[KERNEL_CHILD_ENV] = "1"
    env["PWD"] = GUEST_WORKSPACE
    env.pop("OLDPWD", None)
    env["HOME"] = "/tmp"
    env["TMPDIR"] = "/tmp"
    env["TMP"] = "/tmp"
    env["TEMP"] = "/tmp"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("PYTHONHOME", None)

    for name in ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"):
        env.pop(name, None)

    path_entries: list[str] = []
    for entry in env.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(os.pathsep):
        if not entry:
            continue
        translated = _translate_env_path(entry, workspace, runtime_dir, runtime_guest, "PATH")
        if translated and translated not in path_entries:
            path_entries.append(translated)
    env["PATH"] = os.pathsep.join(path_entries) or "/usr/local/bin:/usr/bin:/bin"

    python_entries: list[str] = [runtime_guest]
    for entry in env.get("PYTHONPATH", "").split(os.pathsep):
        if not entry:
            continue
        translated = _translate_env_path(entry, workspace, runtime_dir, runtime_guest, "PYTHONPATH")
        if translated and translated not in python_entries:
            python_entries.append(translated)
    env["PYTHONPATH"] = os.pathsep.join(python_entries)

    ld_entries: list[str] = []
    for entry in env.get("LD_LIBRARY_PATH", "").split(os.pathsep):
        if not entry:
            continue
        translated = _translate_env_path(entry, workspace, runtime_dir, runtime_guest, "LD_LIBRARY_PATH")
        if translated and translated not in ld_entries:
            ld_entries.append(translated)
    if ld_entries:
        env["LD_LIBRARY_PATH"] = os.pathsep.join(ld_entries)
    else:
        env.pop("LD_LIBRARY_PATH", None)

    virtual_env = env.get("VIRTUAL_ENV", "")
    if virtual_env:
        translated = _translate_env_path(virtual_env, workspace, runtime_dir, runtime_guest, "VIRTUAL_ENV")
        if translated:
            env["VIRTUAL_ENV"] = translated
        else:
            env.pop("VIRTUAL_ENV", None)
    return env


def _load_kernel():
    try:
        from northstar_kernel.kernel_contract import IsolationPolicy, ProcessSpec, ResourceLimits
        from northstar_kernel.service import KernelService
    except ImportError:
        component = Path(__file__).resolve().parents[1] / "northstar-kernel"
        if not component.is_dir():
            raise KernelRunError(
                "the northstar-kernel component is not importable; install it or "
                "keep it next to the runtime component"
            ) from None
        sys.path.insert(0, str(component))
        from northstar_kernel.kernel_contract import IsolationPolicy, ProcessSpec, ResourceLimits
        from northstar_kernel.service import KernelService
    return IsolationPolicy, ProcessSpec, ResourceLimits, KernelService


def _load_durable_run():
    try:
        from kernel_journal import KernelJournalError, KernelRunJournal
    except ImportError as first_error:
        component = Path(__file__).resolve().parents[1] / "northstar-durable-run"
        if not component.is_dir():
            raise KernelRunError(
                "the northstar-durable-run component is not importable; install it "
                "or keep it next to the runtime component"
            ) from first_error
        sys.path.insert(0, str(component))
        try:
            from kernel_journal import KernelJournalError, KernelRunJournal
        except ImportError as second_error:
            raise KernelRunError(
                f"the northstar-durable-run component could not be imported: {second_error}"
            ) from second_error
    return KernelJournalError, KernelRunJournal


def _open_durable_journal(
    directory: Path,
    run_id: str,
    timeout_seconds: float,
):
    """Open the durable journal and return ``(journal, existing_state)``."""
    KernelJournalError, KernelRunJournal = _load_durable_run()
    try:
        from durable_contract import RUN_SCHEMA_VERSION, RunContract
    except ImportError as first_error:
        component = Path(__file__).resolve().parents[1] / "northstar-durable-run"
        sys.path.insert(0, str(component))
        try:
            from durable_contract import RUN_SCHEMA_VERSION, RunContract
        except ImportError as second_error:
            raise KernelRunError(
                f"the durable-run contract module could not be imported: {second_error}"
            ) from second_error
    now = int(time.time())
    try:
        contract = RunContract.from_dict(
            {
                "schema_version": RUN_SCHEMA_VERSION,
                "task_id": run_id,
                "thread_id": run_id,
                "run_id": run_id,
                "parent_run_id": None,
                "status": "planned",
                "deadline_at": now + max(1, int(timeout_seconds)),
                "scope_snapshot": ["workspace:kernel"],
                "trace_id": run_id,
            }
        )
    except ValueError as error:
        raise KernelRunError(f"invalid --run-id for the durable journal: {error}") from error
    try:
        journal = KernelRunJournal(directory, contract)
    except Exception as error:
        raise KernelRunError(f"cannot open durable journal: {error}") from error
    try:
        existing = journal.open()
    except Exception as error:
        journal.close()
        raise KernelRunError(f"cannot open durable journal: {error}") from error
    return journal, existing


def _journal_failure(journal, message: str) -> None:
    if journal is None:
        return
    try:
        journal.fail(message)
    except Exception as error:  # never mask the original failure
        print(f"northstar: durable journal could not record failure: {error}", file=sys.stderr)


def _kernel_root(workspace: Path) -> Path:
    """A staging directory the guest cannot see, even when workspace is /tmp."""
    for parent in (Path("/tmp"), Path("/var/tmp"), Path.home()):
        try:
            candidate = Path(tempfile.mkdtemp(prefix="northstar-kernel-run-", dir=str(parent)))
        except OSError:
            continue
        if not _is_under(candidate, workspace):
            return candidate
        shutil.rmtree(candidate, ignore_errors=True)
    raise KernelRunError("cannot create a kernel staging directory outside the workspace")


def _emit(data: bytes) -> None:
    if not data:
        return
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except AttributeError:  # captured by a text-only test harness
        sys.stdout.write(data.decode("utf-8", errors="replace"))
        sys.stdout.flush()


def _pump_log(path: Path, stop: threading.Event) -> None:
    offset = 0

    def read_new() -> bytes:
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                return handle.read()
        except OSError:
            return b""

    while not stop.is_set():
        data = read_new()
        if data:
            _emit(data)
            offset += len(data)
        stop.wait(0.05)
    data = read_new()
    if data:
        _emit(data)


def _exit_code(state: str, exit_code: int | None) -> int:
    if state == "exited":
        return exit_code if exit_code is not None else 0
    if state == "timed_out":
        return 124
    if state == "killed":
        return 128 + 9
    if state == "lost":
        return 70
    return exit_code if exit_code not in (None, 0) else 1


def _is_configuration_failure(detail: str) -> bool:
    """Whether a failed record is a missing host capability, not a child bug."""
    lowered = detail.lower()
    return any(
        marker in lowered
        for marker in (
            "cgroup unavailable",
            "landlock unavailable",
            "seccomp unavailable",
            "namespace:",
            "rootfs ",
        )
    )


def run_under_kernel(
    argv: Sequence[str],
    *,
    workspace: str | Path,
    seccomp: bool = False,
    timeout_seconds: float = DEFAULT_KERNEL_TIMEOUT,
    memory_mb: int | None = None,
    pids_max: int | None = None,
    cpu_quota_us: int | None = None,
    cpu_period_us: int = 100_000,
    cgroup_root: str | Path | None = None,
    durable_dir: str | Path | None = None,
    run_id: str = "",
) -> int:
    """Run a normalized ``run`` argv under the kernel and return its exit code.

    The function is synchronous: it owns one temporary kernel state directory,
    drains one queued process, forwards its log, then removes the directory.
    It never falls back to an unisolated run when a requested boundary cannot
    be built.  With ``durable_dir`` and a caller-supplied ``run_id``, the
    kernel process is mirrored into the durable-run event history and lease;
    a repeated submission of a terminal run returns its recorded result
    instead of executing the process again.
    """
    host_workspace = Path(workspace).expanduser()
    if not host_workspace.is_absolute():
        host_workspace = Path.cwd() / host_workspace
    try:
        host_workspace = host_workspace.resolve()
    except OSError as error:
        raise KernelRunError(f"cannot resolve workspace {workspace!r}: {error}") from error
    if not host_workspace.is_dir():
        raise KernelRunError(f"workspace is not a directory: {host_workspace}")
    if host_workspace == Path("/"):
        raise KernelRunError("workspace / cannot be pivoted: choose a project directory")
    for root_name in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"):
        if _is_under(host_workspace, Path(root_name)):
            raise KernelRunError(
                f"workspace {host_workspace} is inside the read-only system tree "
                f"{root_name}; choose a project directory"
            )

    durable_path: Path | None = None
    if durable_dir is not None:
        if not run_id:
            raise KernelRunError("--kernel-durable-dir requires --run-id")
        durable_path = Path(durable_dir).expanduser()
        if not durable_path.is_absolute():
            durable_path = Path.cwd() / durable_path
        try:
            durable_path = durable_path.resolve()
        except OSError as error:
            raise KernelRunError(f"cannot resolve --kernel-durable-dir: {error}") from error
        if durable_path.exists() and not durable_path.is_dir():
            raise KernelRunError(f"--kernel-durable-dir is not a directory: {durable_path}")
        if _is_under(durable_path, host_workspace):
            raise KernelRunError(
                "--kernel-durable-dir must be outside the workspace: the guest "
                "can write the workspace and must not be able to alter its own journal"
            )

    runtime_dir = Path(__file__).resolve().parent
    runtime_guest, binds, read_only = _runtime_guest(runtime_dir, host_workspace)
    python_guest, python_binds, python_read_only = _python_guest(
        sys.executable,
        host_workspace,
        runtime_dir,
        runtime_guest,
    )
    binds = binds + python_binds
    read_only = read_only + python_read_only
    rewritten = rewrite_argv(
        argv,
        workspace=host_workspace,
    )
    if timeout_seconds <= 0 or timeout_seconds > DEFAULT_KERNEL_TIMEOUT:
        raise KernelRunError(
            f"kernel timeout must be between 0 and {int(DEFAULT_KERNEL_TIMEOUT)} seconds"
        )

    env = child_environment(
        workspace=host_workspace,
        runtime_dir=runtime_dir,
        runtime_guest=runtime_guest,
    )
    IsolationPolicy, ProcessSpec, ResourceLimits, KernelService = _load_kernel()
    resources = None
    requested_limits = memory_mb is not None or pids_max is not None or cpu_quota_us is not None
    if cgroup_root is not None and not requested_limits:
        raise KernelRunError("--kernel-cgroup-root requires at least one resource limit")
    if requested_limits:
        try:
            resources = ResourceLimits(
                memory_bytes=None if memory_mb is None else memory_mb * 1024 * 1024,
                pids_max=pids_max,
                cpu_quota_us=cpu_quota_us,
                cpu_period_us=cpu_period_us,
            )
        except Exception as error:
            raise KernelRunError(f"invalid kernel resource limits: {error}") from error
    cgroup_path = None
    if cgroup_root is not None:
        cgroup_path = Path(cgroup_root).expanduser()
        if not cgroup_path.is_absolute():
            raise KernelRunError("--kernel-cgroup-root must be an absolute path")
        try:
            cgroup_path = cgroup_path.resolve()
        except OSError as error:
            raise KernelRunError(f"cannot resolve --kernel-cgroup-root: {error}") from error
        if not cgroup_path.is_dir():
            raise KernelRunError(f"--kernel-cgroup-root is not a directory: {cgroup_path}")
    journal = None
    kernel_root: Path | None = None
    service = None
    stop = threading.Event()
    pump: threading.Thread | None = None
    try:
        if durable_path is not None:
            journal, existing = _open_durable_journal(
                durable_path,
                run_id,
                timeout_seconds,
            )
            if existing is not None:
                status = existing["status"]
                print(
                    f"northstar: durable run {run_id} is already {status}; "
                    "refusing to re-execute it",
                    file=sys.stderr,
                )
                if status == "finished":
                    return 0
                if status == "cancelled":
                    return 130
                return 1

        kernel_root = _kernel_root(host_workspace)
        try:
            service = KernelService(kernel_root, cgroup_root=cgroup_path)
            record = service.submit(
                ProcessSpec(
                    argv=(python_guest, "-m", "cli", *rewritten),
                    cwd=str(host_workspace),
                    timeout_seconds=timeout_seconds,
                    resources=resources,
                    isolation=IsolationPolicy(
                        read_only_paths=read_only,
                        namespaces=True,
                        rootfs=True,
                        seccomp=bool(seccomp),
                        rootfs_binds=binds,
                    ),
                )
            )
            if journal is not None:
                journal.started(record)
        except Exception as error:  # kernel contract / host capability errors
            _journal_failure(journal, f"cannot submit the isolated runtime: {error}")
            raise KernelRunError(f"cannot submit the isolated runtime: {error}") from error

        pump = threading.Thread(
            target=_pump_log,
            args=(Path(record.log_path), stop),
            name="northstar-kernel-log",
            daemon=True,
        )
        pump.start()

        old_env = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update(env)
            try:
                service.run(poll_interval=0.05)
            except Exception as error:
                _journal_failure(journal, f"kernel run failed: {error}")
                raise KernelRunError(f"kernel run failed: {error}") from error
        finally:
            os.environ.clear()
            os.environ.update(old_env)

        stop.set()
        if pump is not None:
            pump.join(timeout=2.0)
        try:
            done = service.show(record.pid)
        except Exception as error:
            _journal_failure(journal, f"cannot read the kernel process record: {error}")
            raise KernelRunError(f"cannot read the kernel process record: {error}") from error
        if journal is not None:
            try:
                journal.finish(done)
            except Exception as error:
                raise KernelRunError(
                    f"durable journal could not record the terminal state: {error}"
                ) from error
        if done.state != "exited":
            detail = done.error or done.state
            print(
                f"northstar: kernel run {done.public_pid} ended {done.state}: {detail}",
                file=sys.stderr,
            )
            if done.state == "failed" and _is_configuration_failure(detail):
                return CONFIGURATION_ERROR
        return _exit_code(done.state, done.exit_code)
    finally:
        stop.set()
        if pump is not None:
            pump.join(timeout=1.0)
        if journal is not None:
            journal.close()
        try:
            if service is not None:
                service.close()
        finally:
            if kernel_root is not None:
                shutil.rmtree(kernel_root, ignore_errors=True)
