//! Deadline-aware bounded socketpair transport. No resource FDs are transferred.
use crate::{wasm::WasmError, wasm_wire};
use northstar_os_isolation::spawn;
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    net::{send, SendFlags},
    process::{kill_process_group, Pid, Signal},
};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) struct Worker {
    child: Child,
    channel: UnixStream,
    deadline: Instant,
    /// The authority the host held when it started the worker.
    parent: spawn::Authority,
    /// What the worker was allowed to inherit.
    plan: spawn::Inheritance,
}
impl Worker {
    pub(crate) fn spawn(
        path: &Path,
        timeout: Duration,
        args: &[String],
    ) -> Result<Self, WasmError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .filter(|_| !timeout.is_zero())
            .ok_or(WasmError::InvalidTimeout)?;
        // The authority of the host is measured before the worker starts, so
        // the audit compares the child with the parent it really had.
        let parent = spawn::Authority::of_self().map_err(|error| {
            WasmError::SpawnInheritance(spawn::SpawnError::Unreadable {
                reason: format!("cannot measure the authority of the host: {error}"),
            })
        })?;
        // The plan is what the worker may inherit. The environment is
        // cleared, the descriptors are the standard three, the working
        // directory is the root and the identity stays the one of the host.
        let plan = spawn::Inheritance {
            capabilities: parent.capabilities,
            environment: None,
            descriptors: Vec::new(),
            working_directory: Some(Path::new("/").to_path_buf()),
            identity: None,
        };
        let (parent_end, child_end) = UnixStream::pair()?;
        parent_end.set_nonblocking(true)?;
        let child_stdin = OwnedFd::from(child_end.try_clone()?);
        let child_stdout = OwnedFd::from(child_end);
        // The worker may keep the two halves of the socket and nothing
        // else. Every other descriptor of the host is closed in the child
        // before the `execve`, so the worker inherits exactly the
        // descriptors the plan names. The list is built in the host, before
        // the fork, so the child only has to close numbers: closing a
        // descriptor is one of the few operations that is safe between the
        // fork and the `execve`.
        let keep = [child_stdin.as_raw_fd(), child_stdout.as_raw_fd()];
        let mut command = Command::new(path);
        command
            .args(args)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(child_stdin))
            .stdout(Stdio::from(child_stdout))
            .stderr(Stdio::null())
            // The worker runs in its own process group. A worker that forks
            // a workload into its own PID namespace leaves a child behind,
            // and a group makes the whole tree reachable for a signal.
            .process_group(0);
        // The worker inherits the two halves of the socket and nothing
        // else. Every other descriptor of the host is closed in the child
        // before the `execve`, so the worker gets exactly the descriptors
        // the plan names.
        spawn::close_stray_descriptors(&mut command, &keep).map_err(WasmError::WorkerStart)?;
        let child = command.spawn().map_err(WasmError::WorkerStart)?;
        Ok(Self {
            child,
            channel: parent_end,
            deadline,
            parent,
            plan,
        })
    }
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Audit what the worker really inherited.
    ///
    /// The audit runs before the host lets the worker do anything: the
    /// worker waits for the confirmation of the id maps, and the host
    /// sends it only after the audit passed. The worker may hold no
    /// capability its parent did not hold, and it may hold no environment
    /// variable and no descriptor that the plan does not name.
    pub(crate) fn audit_inheritance(&self) -> Result<(), spawn::SpawnError> {
        let child = spawn::Authority::of(self.child.id()).map_err(|error| {
            spawn::SpawnError::Unreadable {
                reason: format!("cannot measure the authority of the worker: {error}"),
            }
        })?;
        let scope =
            spawn::capability_scope(std::process::id(), self.child.id()).map_err(|error| {
                spawn::SpawnError::Unreadable {
                    reason: format!("cannot compare the user namespaces: {error}"),
                }
            })?;
        spawn::check(&self.parent, &self.plan, &child, scope)
    }
    pub(crate) fn send(&mut self, bytes: &[u8]) -> Result<(), WasmError> {
        wasm_wire::send(
            &mut Timed {
                inner: &self.channel,
                deadline: self.deadline,
            },
            bytes,
        )
        .map_err(|e| self.pipe_error(e))
    }
    pub(crate) fn recv(&mut self) -> Result<Vec<u8>, WasmError> {
        wasm_wire::frame(&mut Timed {
            inner: &self.channel,
            deadline: self.deadline,
        })
        .map_err(|e| self.pipe_error(e))
    }
    /// The worker is done when its process is gone.
    ///
    /// Waiting for the end of the stream would depend on every holder of the
    /// socket closing it. A worker that runs the workload in its own PID
    /// namespace keeps a supervisor process that holds the socket until it
    /// has reaped the workload, so the end of the stream says more about the
    /// supervisor than about the workload. The exit status of the worker is
    /// the answer: the supervisor relays the status of the workload it
    /// waited for.
    pub(crate) fn finish(&mut self) -> Result<(), WasmError> {
        self.wait().and_then(check_status)
    }
    fn wait(&mut self) -> Result<ExitStatus, WasmError> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(WasmError::WorkerTimeout);
            }
            if let Some(status) = self.child.try_wait().map_err(WasmError::WorkerStart)? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    fn pipe_error(&mut self, error: io::Error) -> WasmError {
        match error.kind() {
            io::ErrorKind::TimedOut => WasmError::WorkerTimeout,
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected => match self.wait() {
                Ok(status) => check_status(status).err().unwrap_or(WasmError::Protocol),
                Err(error) => error,
            },
            _ => WasmError::Protocol,
        }
    }
}
fn check_status(status: ExitStatus) -> Result<(), WasmError> {
    if status.success() {
        return Ok(());
    }
    if status.code() == Some(i32::from(wasm_wire::ISOLATION_FAILED)) {
        // The worker refused to start because the requested isolation could
        // not be established. Nothing ran, so this is not a crash.
        return Err(WasmError::IsolationNotApplied);
    }
    Err(WasmError::WorkerCrash {
        code: status.code(),
        signal: status.signal(),
    })
}
impl Drop for Worker {
    fn drop(&mut self) {
        // Child keeps its wait status cached once reaped. On every early return,
        // deny/timeout included, kill an unfinished child and reap it here.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            // The whole group goes first: the worker may have forked a
            // workload into its own PID namespace, and that workload is not
            // a child of this process. The worker is the leader of its own
            // process group, so the group never holds this process.
            if let Some(group) = Pid::from_raw(self.child.id() as i32) {
                let _ = kill_process_group(group, Signal::KILL);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct Timed<T> {
    inner: T,
    deadline: Instant,
}
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "WASM worker deadline")
}
fn ready(fd: &impl AsFd, events: PollFlags, deadline: Instant) -> io::Result<()> {
    loop {
        let d = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(timed_out)?;
        let mut fds = [PollFd::new(fd, events)];
        let time = Timespec {
            tv_sec: d.as_secs() as _,
            tv_nsec: d.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&time)) {
            Ok(0) => return Err(timed_out()),
            Ok(_) => return Ok(()), // let read/write report EOF/error when HUP/ERR
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}
impl<T: Read + AsFd> Read for Timed<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(timed_out());
            }
            match self.inner.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready(&self.inner, PollFlags::IN, self.deadline)?
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}
impl Write for Timed<&UnixStream> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(timed_out());
            }
            // The host must survive a concurrent child death even when its
            // embedding has not set SIGPIPE to ignore.
            match send(self.inner, buf, SendFlags::NOSIGNAL).map_err(io::Error::from) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready(&self.inner, PollFlags::OUT, self.deadline)?
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
