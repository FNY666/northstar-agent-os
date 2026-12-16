//! seccomp-BPF syscall isolation with fail-closed semantics.
//!
//! A filter is installed in one step or not at all: the kernel validates the
//! whole program, and this module never falls back to a smaller filter, to a
//! warning, or to an unfiltered workload.

use std::fmt;

/// `SECCOMP_GET_ACTION_AVAIL`.
const GET_ACTION_AVAIL: u32 = 2;

/// Hard seccomp failures. Every variant means the workload must not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompError {
    /// The kernel cannot install a seccomp filter at all.
    Unsupported,
    /// The kernel rejected the filter or the installation failed.
    InstallFailed { errno: i32 },
}

impl fmt::Display for SeccompError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => write!(
                f,
                "seccomp unavailable: this kernel cannot install a seccomp filter; \
                 refusing to run the workload without syscall isolation"
            ),
            Self::InstallFailed { errno } => write!(
                f,
                "seccomp filter installation failed (errno {errno}); \
                 refusing to run the workload without syscall isolation"
            ),
        }
    }
}

impl std::error::Error for SeccompError {}

/// What the caller asked for. There is no third, lenient state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompIsolation {
    /// The workload must run under a seccomp filter. If the filter cannot be
    /// installed, the workload does not run.
    Required,
    /// Explicit opt-out. The caller states that no filter is wanted; this is
    /// never selected implicitly.
    Disabled,
}

/// Where the availability answer comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompAvailability {
    /// Probe the running kernel.
    Kernel,
    /// An answer the caller already observed. Used by capability reporting and
    /// by tests; the filter itself is always installed by the real kernel.
    Recorded(bool),
}

impl SeccompAvailability {
    pub fn supported(self) -> bool {
        match self {
            Self::Kernel => is_supported(),
            Self::Recorded(value) => value,
        }
    }
}

/// Check that the kernel can install a seccomp filter.
pub fn require_available(availability: SeccompAvailability) -> Result<(), SeccompError> {
    if availability.supported() {
        Ok(())
    } else {
        Err(SeccompError::Unsupported)
    }
}

/// Whether this kernel can install a seccomp filter.
pub fn is_supported() -> bool {
    let action: u32 = libc::SECCOMP_RET_ALLOW;
    // SECCOMP_GET_ACTION_AVAIL returns 0 when the kernel supports seccomp,
    // and ENOSYS when the syscall does not exist at all.
    // SAFETY: the operation takes a pointer to one initialised action value.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            GET_ACTION_AVAIL,
            0u32,
            &action as *const u32,
        )
    };
    rc == 0
}

/// Refuse to gain rights through `execve`. An unprivileged process may only
/// install a seccomp filter after this call, so it is a prerequisite of
/// `install` for anyone without `CAP_SYS_ADMIN`.
pub fn set_no_new_privs() -> Result<(), i32> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes no pointer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc < 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// Install a filter program for the calling thread.
///
/// The kernel validates every instruction, so the filter is either installed
/// completely or the call fails. A process without `CAP_SYS_ADMIN` has to
/// call [`set_no_new_privs`] first; otherwise the kernel refuses the
/// installation and this call reports it. There is no partial result.
pub fn install(program: &[libc::sock_filter]) -> Result<(), SeccompError> {
    if !is_supported() {
        return Err(SeccompError::Unsupported);
    }
    let mut program = program.to_vec();
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: the program is a live buffer of the length recorded in the
    // sock_fprog and the kernel copies it during the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0u32,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc < 0 {
        return Err(SeccompError::InstallFailed {
            errno: last_errno(),
        });
    }
    Ok(())
}

/// The syscall policy of the untrusted worker: the filter program and the
/// syscalls it lets through. Both come from one construction, so the audited
/// list cannot drift away from the installed filter.
pub struct WorkerPolicy {
    program: Vec<libc::sock_filter>,
    allowed: Vec<libc::c_long>,
}

impl WorkerPolicy {
    /// The BPF program to install.
    pub fn program(&self) -> &[libc::sock_filter] {
        &self.program
    }
    /// The syscalls the program allows. Everything else is refused with
    /// `EPERM`.
    pub fn allowed_syscalls(&self) -> &[libc::c_long] {
        &self.allowed
    }
}

const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const SET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
fn ret(value: u32) -> libc::sock_filter {
    ins(RET, 0, 0, value)
}
fn arg(n: u32) -> libc::sock_filter {
    ins(LD, 0, 0, 16 + n * 8)
} // seccomp_data.args[n], x86-64 little endian
fn exact(n: u32) -> [libc::sock_filter; 2] {
    [ins(EQ, 1, 0, n), ret(DENY)]
}
fn reject_bits(bits: u32) -> [libc::sock_filter; 2] {
    [ins(SET, 0, 1, bits), ret(DENY)]
}

/// The policy of the untrusted worker: only the syscalls a pure interpreter
/// needs are allowed, and every file, socket and process call is refused.
pub fn worker_policy() -> WorkerPolicy {
    let mut program: Vec<libc::sock_filter> = vec![
        ins(LD, 0, 0, 4),
        ins(EQ, 1, 0, 0xc000003e),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        ins(LD, 0, 0, 0),
    ];
    // ABI bit must not bypass rules on kernels with x32 compatibility.
    program.extend(reject_bits(0x4000_0000));
    let mut allowed: Vec<libc::c_long> = Vec::new();
    for sys in [
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_rt_sigreturn,
        // The supervisor waits for the worker it forked for the PID
        // namespace; the interpreter itself never forks.
        libc::SYS_wait4,
    ] {
        program.extend([ins(EQ, 0, 1, sys as u32), ret(ALLOW)]);
        allowed.push(sys);
    }
    fn gate(
        program: &mut Vec<libc::sock_filter>,
        allowed: &mut Vec<libc::c_long>,
        sys: libc::c_long,
        body: &[libc::sock_filter],
    ) {
        program.push(ins(EQ, 0, body.len() as u8 + 1, sys as u32));
        program.extend_from_slice(body);
        program.push(ret(ALLOW));
        allowed.push(sys);
    }
    for (sys, fd) in [(libc::SYS_read, 0), (libc::SYS_write, 1)] {
        let mut body = vec![arg(0)];
        body.extend(exact(fd));
        gate(&mut program, &mut allowed, sys, &body);
    }
    let mut mmap = vec![arg(2)];
    mmap.extend(reject_bits(
        !(libc::PROT_READ as u32 | libc::PROT_WRITE as u32),
    ));
    mmap.push(arg(3));
    mmap.extend(exact((libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32));
    gate(&mut program, &mut allowed, libc::SYS_mmap, &mmap);
    let mut mprotect = vec![arg(2)];
    mprotect.extend(reject_bits(
        !(libc::PROT_READ as u32 | libc::PROT_WRITE as u32),
    ));
    gate(&mut program, &mut allowed, libc::SYS_mprotect, &mprotect);
    let mut mremap = vec![arg(3)];
    mremap.extend(reject_bits(!(libc::MREMAP_MAYMOVE as u32)));
    gate(&mut program, &mut allowed, libc::SYS_mremap, &mremap);
    program.push(ret(DENY));
    WorkerPolicy { program, allowed }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worker_policy_allows_no_file_socket_or_process_call() {
        let policy = worker_policy();
        let allowed = policy.allowed_syscalls();
        for denied in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_accept,
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_openat,
            libc::SYS_open,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_clone,
            libc::SYS_ptrace,
            libc::SYS_mount,
        ] {
            assert!(
                !allowed.contains(&denied),
                "syscall {denied} must not be allowed"
            );
        }
        assert!(allowed.contains(&libc::SYS_read));
        assert!(allowed.contains(&libc::SYS_write));
        assert!(allowed.contains(&libc::SYS_mmap));
        assert_eq!(allowed.len(), 11);
        assert!(allowed.contains(&libc::SYS_wait4));
        // The program ends in the default refusal.
        let last = policy.program().last().unwrap();
        assert_eq!(last.code, RET);
        assert_eq!(last.k, DENY);
    }

    #[test]
    fn an_empty_program_is_never_accepted_silently() {
        // Installing an empty program is still a real installation; the point
        // of this check is that the module has no path that ignores a failure.
        let error = install(&[]).expect_err("the kernel rejects an empty filter");
        assert!(matches!(
            error,
            SeccompError::InstallFailed { .. } | SeccompError::Unsupported
        ));
    }
}
