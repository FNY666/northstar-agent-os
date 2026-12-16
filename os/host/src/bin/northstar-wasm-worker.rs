//! Single-purpose trusted bootstrap for an unprivileged, interpreter-only process.
#![deny(unsafe_op_in_unsafe_fn)]
#[path = "../wasm_wire.rs"]
mod wasm_wire;
#[path = "../wasm_worker.rs"]
mod wasm_worker;

use northstar_os_isolation::{
    capability::{self, CapabilityState},
    landlock::{enforce, Availability, Isolation, LandlockError, LandlockPolicy},
    namespace::{self, NamespaceError, NamespaceIsolation, NamespaceSet},
    seccomp::{self, SeccompError, SeccompIsolation},
};
use std::{fs, io, path::PathBuf, process::ExitCode};

/// The isolation the host asked for could not be established. The workload
/// does not run; the host turns this into a hard error.
const ISOLATION_FAILED: u8 = wasm_wire::ISOLATION_FAILED;

/// What the host asked this worker to do.
struct Request {
    isolation: Isolation,
    policy: LandlockPolicy,
    seccomp: SeccompIsolation,
    namespaces: NamespaceIsolation,
    namespace_set: NamespaceSet,
}

impl Request {
    /// The default is the strict one: a ruleset is required. The opt-out has
    /// to be named on the command line.
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut request = Request {
            isolation: Isolation::Required,
            policy: LandlockPolicy::deny_all(),
            seccomp: SeccompIsolation::Required,
            namespaces: NamespaceIsolation::Required,
            namespace_set: NamespaceSet::full(),
        };
        for arg in args {
            if let Some(path) = arg.strip_prefix("--allow-read=") {
                request.policy.read_paths.push(PathBuf::from(path));
            } else if let Some(path) = arg.strip_prefix("--allow-write=") {
                request.policy.write_paths.push(PathBuf::from(path));
            } else if arg == "--isolation=required" {
                request.isolation = Isolation::Required;
            } else if arg == "--isolation=disabled" {
                request.isolation = Isolation::Disabled;
            } else if arg == "--seccomp=required" {
                request.seccomp = SeccompIsolation::Required;
            } else if arg == "--seccomp=disabled" {
                request.seccomp = SeccompIsolation::Disabled;
            } else if arg == "--namespaces=required" {
                request.namespaces = NamespaceIsolation::Required;
            } else if arg == "--namespaces=disabled" {
                request.namespaces = NamespaceIsolation::Disabled;
            } else if let Some(token) = arg.strip_prefix("--namespace-set=") {
                // The set is named exactly. An unknown namespace is an
                // error, never a silently narrowed set.
                request.namespace_set = NamespaceSet::from_token(token)
                    .ok_or_else(|| format!("unknown namespace set {token:?}"))?;
            } else {
                return Err(format!("unknown worker argument {arg:?}"));
            }
        }
        Ok(request)
    }
}

fn main() -> ExitCode {
    let request = match Request::parse(std::env::args().skip(1)) {
        Ok(request) => request,
        Err(message) => return report_failure(wasm_wire::FAIL_LANDLOCK, 0, &message),
    };
    let (role, bounding) = match setup_namespaces(&request) {
        Ok(setup) => setup,
        Err(failure) => {
            return report_failure(failure.kind, failure.errno, &failure.reason);
        }
    };
    // Both roles lock themselves down: the supervisor holds the pipe and
    // waits for the worker it forked.
    let (landlock, seccomp, capabilities) = match lockdown(&request, bounding) {
        Ok(statuses) => statuses,
        Err(BootError::Io(error)) => {
            return report_failure(wasm_wire::FAIL_LANDLOCK, 0, &error.to_string());
        }
        Err(BootError::Isolation(failure)) => {
            return report_failure(failure.kind, failure.errno, &failure.reason);
        }
    };
    match role {
        Role::Worker => {
            // The worker reports the exact set it established, so the host
            // can compare it with the set it asked for.
            let (namespaces, namespace_set) = match request.namespaces {
                NamespaceIsolation::Disabled => (wasm_wire::NAMESPACE_DISABLED, 0),
                NamespaceIsolation::Required => {
                    (wasm_wire::NAMESPACE_APPLIED, request.namespace_set.bitmap())
                }
            };
            if wasm_worker::run(
                io::stdin().lock(),
                io::stdout().lock(),
                landlock,
                seccomp,
                namespaces,
                namespace_set,
                &capabilities,
            )
            .is_err()
            {
                return ExitCode::from(125);
            }
            ExitCode::SUCCESS
        }
        Role::Supervisor => supervise(),
    }
}

/// Which half of the worker this process is.
enum Role {
    /// This process runs the untrusted workload.
    Worker,
    /// This process only waits for the worker that was forked for the PID
    /// namespace.
    Supervisor,
}

/// Create the requested namespaces, prove that this process is inside them
/// and hand the workload over to a child when a PID namespace is requested.
///
/// The result carries whether the bounding set of the capabilities had to be
/// empty: it is empty when the process was able to empty it.
fn setup_namespaces(request: &Request) -> Result<(Role, bool), Failure> {
    if request.namespaces == NamespaceIsolation::Disabled {
        return Ok((Role::Worker, false));
    }
    let set = request.namespace_set;
    if set.is_empty() {
        return Err(Failure {
            kind: wasm_wire::FAIL_NAMESPACE_REQUEST,
            errno: 0,
            reason: "the required namespace isolation has no namespaces".to_string(),
        });
    }
    if set.needs_user_namespace() && !set.user {
        // Every other namespace needs the capabilities of a user namespace.
        // Without one the kernel would refuse the request anyway; saying so
        // is more useful than an errno.
        return Err(Failure {
            kind: wasm_wire::FAIL_NAMESPACE_REQUEST,
            errno: 0,
            reason: "the mount, pid, network, ipc and uts namespaces need the capabilities of a \
                     user namespace"
                .to_string(),
        });
    }
    if set.needs_mount_namespace() {
        // Without a mount namespace of its own the worker cannot mount a
        // fresh procfs, and the workload would keep seeing the processes of
        // the host.
        return Err(Failure {
            kind: wasm_wire::FAIL_NAMESPACE_REQUEST,
            errno: 0,
            reason: "a PID namespace needs a mount namespace for a private /proc".to_string(),
        });
    }
    let before = namespace::identity().map_err(|error| Failure {
        kind: wasm_wire::FAIL_NAMESPACE_SELFCHECK,
        errno: error.raw_os_error().unwrap_or(0),
        reason: format!("cannot read the namespace identity: {error}"),
    })?;
    namespace::create(set).map_err(namespace_failure)?;
    // Whether the bounding set of the capabilities had to be empty. It is
    // empty when the process was able to empty it.
    let mut bounding = false;
    if set.user {
        // The id maps of the new user namespace can only be written by a
        // process in the parent user namespace, so the host does it. The
        // worker waits for the confirmation before it goes on.
        // SAFETY: getpid takes no arguments.
        let pid = unsafe { libc::getpid() } as u32;
        let mut frame = vec![wasm_wire::SETUP];
        frame.extend_from_slice(&pid.to_le_bytes());
        // The set the worker is about to establish travels with the
        // request, so the host can refuse a worker that works on a
        // different set than the one it asked for.
        frame.push(set.bitmap());
        let mut out = io::stdout().lock();
        wasm_wire::send(&mut out, &frame).map_err(|error| Failure {
            kind: wasm_wire::FAIL_NAMESPACE_MAPPING,
            errno: error.raw_os_error().unwrap_or(0),
            reason: format!("cannot ask the host for the id maps: {error}"),
        })?;
        drop(out);
        let mut input = io::stdin().lock();
        let answer = wasm_wire::frame(&mut input).map_err(|error| Failure {
            kind: wasm_wire::FAIL_NAMESPACE_MAPPING,
            errno: error.raw_os_error().unwrap_or(0),
            reason: format!("the host did not answer the id map request: {error}"),
        })?;
        drop(input);
        if answer != [wasm_wire::GO] {
            return Err(Failure {
                kind: wasm_wire::FAIL_NAMESPACE_MAPPING,
                errno: 0,
                reason: "the host did not confirm the id maps".to_string(),
            });
        }
        // The bounding set is the list of capabilities the process could
        // still acquire. Inside the new user namespace the worker holds
        // `CAP_SETPCAP`, so it empties the set here — before the fork, so
        // that both halves of the worker start with an empty set and the
        // host can check the state without a race.
        bounding = capability::drop_bounding_set().map_err(capability_failure)?;
        // The process may not gain privileges through an `execve` any more.
        // This is set here for the same reason as the bounding set: both
        // halves of the worker inherit it.
        set_no_new_privs().map_err(capability_failure)?;
    }
    if set.pid {
        // A PID namespace only covers the children of the process that
        // created it, so the workload runs in a forked child.
        // SAFETY: fork is called in a single-threaded process.
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(Failure {
                kind: wasm_wire::FAIL_NAMESPACE_UNSHARE,
                errno: io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL),
                reason: "cannot fork into the PID namespace".to_string(),
            });
        }
        if child > 0 {
            // The supervisor waits for the worker and relays its status.
            // SAFETY: prctl takes no pointer arguments.
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            }
            // The supervisor keeps the mount namespace the host verified,
            // and it disconnects it from the host mount tree: nothing it
            // does may reach the host.
            namespace::make_root_private().map_err(namespace_failure)?;
            return Ok((Role::Supervisor, bounding));
        }
        // The worker dies with its supervisor, so a killed supervisor never
        // leaves an orphan behind.
        // SAFETY: prctl takes no pointer arguments.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        }
        // SAFETY: getppid takes no arguments.
        if unsafe { libc::getppid() } == 1 {
            return Err(Failure {
                kind: wasm_wire::FAIL_NAMESPACE_UNSHARE,
                errno: 0,
                reason: "the supervisor died before the worker started".to_string(),
            });
        }
        // The workload takes a mount namespace of its own. The fresh procfs
        // it mounts below only shows the processes of the new PID
        // namespace, so in a shared mount namespace it would hide the
        // supervisor from `/proc` — and the supervisor reads its own status
        // there to prove that it dropped its privileges.
        namespace::unshare_mount().map_err(namespace_failure)?;
    }
    if set.mount {
        namespace::make_root_private().map_err(namespace_failure)?;
    }
    if set.pid {
        // A fresh procfs shows only the processes of the new PID namespace.
        namespace::mount_proc().map_err(namespace_failure)?;
    }
    namespace::self_check(set, &before).map_err(namespace_failure)?;
    Ok((Role::Worker, bounding))
}

fn namespace_failure(error: NamespaceError) -> Failure {
    let (kind, errno) = match &error {
        NamespaceError::Unsupported => (wasm_wire::FAIL_NAMESPACE_UNSUPPORTED, 0),
        NamespaceError::InvalidRequest { .. } => (wasm_wire::FAIL_NAMESPACE_REQUEST, 0),
        NamespaceError::UnshareFailed { errno } => (wasm_wire::FAIL_NAMESPACE_UNSHARE, *errno),
        NamespaceError::MappingFailed { errno } => (wasm_wire::FAIL_NAMESPACE_MAPPING, *errno),
        NamespaceError::MountFailed { errno } => (wasm_wire::FAIL_NAMESPACE_MOUNT, *errno),
        NamespaceError::SelfCheckFailed { .. } => (wasm_wire::FAIL_NAMESPACE_SELFCHECK, 0),
    };
    Failure {
        kind,
        errno,
        reason: error.to_string(),
    }
}

/// Wait for the worker that was forked for the PID namespace and relay its
/// status, so the host sees the same exit code or signal.
fn supervise() -> ExitCode {
    let mut waited: libc::c_int = 0;
    loop {
        // SAFETY: wait4 with a valid pid and a null status pointer is fine.
        let rc = unsafe { libc::wait4(-1, &mut waited, 0, std::ptr::null_mut()) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return ExitCode::from(125);
        }
        break;
    }
    let signal = waited & 0x7f;
    let code = (waited >> 8) & 0xff;
    if signal != 0 {
        // SAFETY: restoring the default handler and raising the signal
        // reproduces the death of the worker.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
        return ExitCode::from(125);
    }
    ExitCode::from(code as u8)
}

/// A failure the host has to see: the kind of isolation that could not be
/// established, the errno behind it and the reason in words.
struct Failure {
    kind: u8,
    errno: i32,
    reason: String,
}

/// Everything the bootstrap can fail with.
enum BootError {
    Io(io::Error),
    Isolation(Failure),
}

impl From<io::Error> for BootError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Tell the host why the workload did not start. Standard error is closed
/// by the lockdown, so the reason travels over the protocol pipe.
fn report_failure(kind: u8, errno: i32, reason: &str) -> ExitCode {
    let mut frame = vec![wasm_wire::FAIL, kind];
    frame.extend_from_slice(&errno.to_le_bytes());
    frame.extend_from_slice(reason.as_bytes());
    let mut out = io::stdout().lock();
    let _ = wasm_wire::send(&mut out, &frame);
    ExitCode::from(ISOLATION_FAILED)
}

fn require(result: libc::c_long) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn lockdown(request: &Request, bounded: bool) -> Result<(u8, u8, CapabilityState), BootError> {
    // The executable, dynamic loader, and this setup are trusted. No bytes
    // from the parent pipe are consumed before lockdown and its self-check.
    let maps = fs::read_to_string("/proc/self/maps")?;
    let mut unwind = Vec::new();
    for line in maps.lines() {
        if matches!(
            line.split_whitespace().last(),
            Some("[vdso]" | "[vvar]" | "[vvar_vclock]")
        ) {
            let range = line
                .split_whitespace()
                .next()
                .and_then(|s| s.split_once('-'))
                .ok_or_else(|| io::Error::other("bad maps"))?;
            let addr = usize::from_str_radix(range.0, 16).map_err(io::Error::other)?;
            let end = usize::from_str_radix(range.1, 16).map_err(io::Error::other)?;
            unwind.push((
                addr,
                end.checked_sub(addr)
                    .ok_or_else(|| io::Error::other("bad map range"))?,
            ));
        }
    }
    let bounding = drop_privileges()?;
    // SAFETY: this worker is single-threaded, fds >= 2 are not part of the ABI,
    // and limits/sock_fprog live through their Linux syscalls. No guest data is used.
    unsafe {
        require(libc::syscall(libc::SYS_close_range, 2u32, u32::MAX, 0u32))?;
        require(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0).into())?;
        require(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
        require(libc::prctl(libc::PR_SET_TSC, libc::PR_TSC_SIGSEGV, 0, 0, 0).into())?;
        require(
            libc::setrlimit(
                libc::RLIMIT_CORE,
                &libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                },
            )
            .into(),
        )?;
        require(
            libc::setrlimit(
                libc::RLIMIT_AS,
                &libc::rlimit {
                    rlim_cur: 256 * 1024 * 1024,
                    rlim_max: 256 * 1024 * 1024,
                },
            )
            .into(),
        )?;
        // These are this process's kernel-supplied timing mappings, not Rust
        // allocations. There must be no calls through libc's cached vDSO clock.
        for (addr, size) in unwind {
            require(libc::syscall(libc::SYS_munmap, addr, size))?;
        }
    }
    // The privilege drop has to hold before the rulesets are installed: the
    // self-check reads /proc/self/status, and both the Landlock ruleset and
    // the seccomp filter deny that. A worker that still holds a capability
    // is a hard failure: the workload does not start.
    let capabilities = capability::verify(bounding || bounded).map_err(|error| {
        BootError::Isolation(Failure {
            kind: wasm_wire::FAIL_CAPABILITY,
            errno: 0,
            reason: error.to_string(),
        })
    })?;
    // Landlock restricts the thread that asks for it, so the ruleset is
    // installed here, after the privileges are dropped and before the
    // seccomp filter denies the openat that a path rule needs. A kernel that
    // cannot enforce the ruleset is a hard failure: the workload does not
    // start.
    let landlock = match enforce(Availability::Kernel, request.isolation, &request.policy) {
        Ok(outcome) if outcome.applied => wasm_wire::LANDLOCK_APPLIED,
        Ok(_) => wasm_wire::LANDLOCK_DISABLED,
        Err(error) => {
            let errno = match &error {
                LandlockError::RulesetFailed { errno }
                | LandlockError::RuleFailed { errno, .. }
                | LandlockError::NoNewPrivileges { errno }
                | LandlockError::RestrictFailed { errno } => *errno,
                LandlockError::Unsupported { .. } => 0,
            };
            return Err(BootError::Isolation(Failure {
                kind: wasm_wire::FAIL_LANDLOCK,
                errno,
                reason: error.to_string(),
            }));
        }
    };
    // The syscall filter is installed in one step or not at all. A kernel
    // that cannot take the filter is a hard failure: the workload does not
    // start unfiltered.
    let seccomp = match request.seccomp {
        SeccompIsolation::Disabled => wasm_wire::SECCOMP_DISABLED,
        SeccompIsolation::Required => {
            let policy = seccomp::worker_policy();
            match seccomp::install(policy.program()) {
                Ok(()) => wasm_wire::SECCOMP_APPLIED,
                Err(error) => {
                    let (kind, errno) = match error {
                        SeccompError::Unsupported => (wasm_wire::FAIL_SECCOMP_UNSUPPORTED, 0),
                        SeccompError::InstallFailed { errno } => {
                            (wasm_wire::FAIL_SECCOMP_INSTALL, errno)
                        }
                    };
                    return Err(BootError::Isolation(Failure {
                        kind,
                        errno,
                        reason: error.to_string(),
                    }));
                }
            }
        }
    };
    if seccomp == wasm_wire::SECCOMP_APPLIED {
        verify_denied()?;
    }
    Ok((landlock, seccomp, capabilities))
}

/// Give up the privileges of the worker.
///
/// The bounding set of the capabilities is emptied first: emptying it needs
/// `CAP_SETPCAP`, and a process that gives up its root identity loses it.
/// The effective, permitted, inheritable and ambient sets go afterwards.
///
/// The result says whether the bounding set had to be empty: it is empty
/// when the process was able to empty it. A process that never held
/// `CAP_SETPCAP` holds no capability at all, so the inherited set is of no
/// use to it and there is nothing to empty.
fn drop_privileges() -> io::Result<bool> {
    let bounding = capability::drop_bounding_set()?;
    // Worker bootstrap is trusted and has not read the invocation. If started
    // by root, retain no root identity or supplemental groups.
    // SAFETY: the calls take no pointer arguments.
    unsafe {
        if libc::getuid() == 0 || libc::geteuid() == 0 {
            const NOBODY: u32 = 65534;
            require(libc::setgroups(0, std::ptr::null()).into())?;
            require(libc::setresgid(NOBODY, NOBODY, NOBODY).into())?;
            require(libc::setresuid(NOBODY, NOBODY, NOBODY).into())?;
        }
    }
    capability::clear_all()?;
    Ok(bounding)
}

/// Set `PR_SET_NO_NEW_PRIVS`: the process may not gain privileges through
/// an `execve` any more.
fn set_no_new_privs() -> io::Result<()> {
    // SAFETY: prctl takes no pointer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The privileges of the worker could not be dropped. The workload does not
/// run.
fn capability_failure(error: io::Error) -> Failure {
    Failure {
        kind: wasm_wire::FAIL_CAPABILITY,
        errno: error.raw_os_error().unwrap_or(0),
        reason: format!("cannot drop the privileges of the worker: {error}"),
    }
}

fn verify_denied() -> io::Result<()> {
    fn denied(rc: libc::c_long) -> bool {
        rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    let mut sample = [0u8; 16];
    // SAFETY: deliberate raw syscall probes have valid pointers/buffers. Raw
    // clock_gettime avoids libc's cached vDSO pointer, already invalidated.
    unsafe {
        if !denied(libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            c"/".as_ptr(),
            libc::O_RDONLY,
            0,
        )) || !denied(libc::syscall(
            libc::SYS_socket,
            libc::AF_INET,
            libc::SOCK_STREAM,
            0,
        )) || !denied(libc::syscall(
            libc::SYS_connect,
            -1i32,
            sample.as_mut_ptr(),
            16usize,
        )) || !denied(libc::syscall(
            libc::SYS_clock_gettime,
            libc::CLOCK_MONOTONIC,
            sample.as_mut_ptr(),
        )) || !denied(libc::syscall(
            libc::SYS_getrandom,
            sample.as_mut_ptr(),
            sample.len(),
            0,
        )) {
            return Err(io::Error::other("sandbox probe did not receive EPERM"));
        }
    }
    Ok(())
}
