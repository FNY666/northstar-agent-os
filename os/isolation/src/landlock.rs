//! Landlock filesystem isolation with fail-closed semantics.
//!
//! Landlock restricts the calling thread's filesystem access to an explicit
//! allowlist of directories. Every failure path in this module returns an
//! error: a caller that asked for isolation must not start the workload when
//! the kernel cannot enforce it. There is no degraded mode and no fallback.

use std::{
    ffi::CString,
    fmt, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// Linux generic syscall numbers of the Landlock ABI.
const NR_CREATE_RULESET: libc::c_long = 444;
const NR_ADD_RULE: libc::c_long = 445;
const NR_RESTRICT_SELF: libc::c_long = 446;

/// `LANDLOCK_CREATE_RULESET_VERSION`: ask for the running ABI version.
const CREATE_RULESET_VERSION: u32 = 1;
/// `LANDLOCK_RULE_PATH_BENEATH`.
const RULE_PATH_BENEATH: u32 = 1;

/// Filesystem access rights, as defined by `uapi/linux/landlock.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    pub const NONE: Rights = Rights(0);
    pub const EXECUTE: Rights = Rights(1 << 0);
    pub const WRITE_FILE: Rights = Rights(1 << 1);
    pub const READ_FILE: Rights = Rights(1 << 2);
    pub const READ_DIR: Rights = Rights(1 << 3);
    pub const REMOVE_DIR: Rights = Rights(1 << 4);
    pub const REMOVE_FILE: Rights = Rights(1 << 5);
    pub const MAKE_CHAR: Rights = Rights(1 << 6);
    pub const MAKE_DIR: Rights = Rights(1 << 7);
    pub const MAKE_REG: Rights = Rights(1 << 8);
    pub const MAKE_SOCK: Rights = Rights(1 << 9);
    pub const MAKE_FIFO: Rights = Rights(1 << 10);
    pub const MAKE_BLOCK: Rights = Rights(1 << 11);
    pub const MAKE_SYM: Rights = Rights(1 << 12);
    pub const REFER: Rights = Rights(1 << 13);
    pub const TRUNCATE: Rights = Rights(1 << 14);
    pub const IOCTL_DEV: Rights = Rights(1 << 15);

    pub fn bits(self) -> u64 {
        self.0
    }
    pub fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }
    pub fn intersection(self, other: Rights) -> Rights {
        Rights(self.0 & other.0)
    }
    pub fn contains(self, other: Rights) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The rights granted to a read-only path: read it, list it, run from it.
pub fn read_rights() -> Rights {
    Rights::READ_FILE
        .union(Rights::READ_DIR)
        .union(Rights::EXECUTE)
}

/// The kernel Landlock ABI version, or `0` when the kernel cannot enforce
/// Landlock at all (old kernel, `CONFIG_SECURITY_LANDLOCK` off, or the
/// syscall is blocked by policy).
pub fn abi_version() -> u32 {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    // SAFETY: the probe takes no pointer and no size; the kernel only reports
    // the supported ABI version.
    let rc = unsafe {
        libc::syscall(
            NR_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        0
    } else {
        rc as u32
    }
}

/// The filesystem rights the given ABI version is able to handle. A ruleset
/// must not claim a right the running ABI does not know.
pub fn handled_fs_rights(abi: u32) -> Rights {
    let mut rights = Rights::NONE;
    for (right, minimum) in [
        (Rights::EXECUTE, 1),
        (Rights::WRITE_FILE, 1),
        (Rights::READ_FILE, 1),
        (Rights::READ_DIR, 1),
        (Rights::REMOVE_DIR, 1),
        (Rights::REMOVE_FILE, 1),
        (Rights::MAKE_CHAR, 1),
        (Rights::MAKE_DIR, 1),
        (Rights::MAKE_REG, 1),
        (Rights::MAKE_SOCK, 1),
        (Rights::MAKE_FIFO, 1),
        (Rights::MAKE_BLOCK, 1),
        (Rights::MAKE_SYM, 1),
        (Rights::REFER, 2),
        (Rights::TRUNCATE, 3),
        (Rights::IOCTL_DEV, 5),
    ] {
        if abi >= minimum {
            rights = rights.union(right);
        }
    }
    rights
}

/// Refuse to gain rights through `execve`; required before an unprivileged
/// process may restrict itself.
pub fn set_no_new_privs() -> Result<(), i32> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes no pointer arguments.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

/// A Landlock ruleset owned by the calling thread.
pub struct Ruleset {
    fd: OwnedFd,
}

impl Ruleset {
    /// Create a ruleset that handles the given filesystem rights.
    pub fn new(handled: Rights) -> Result<Self, i32> {
        let abi = abi_version();
        if abi == 0 {
            return Err(libc::ENOSYS);
        }
        // struct landlock_ruleset_attr { __u64 handled_access_fs;
        //                                 __u64 handled_access_net; __u64 scoped; }
        // Older ABIs accept the shorter form; unknown rights are rejected.
        let words = [handled.bits(), 0u64, 0u64];
        let size = match abi {
            0..=3 => 8usize,
            4..=5 => 16usize,
            _ => 24usize,
        };
        // SAFETY: `words` is a live array of the length the running ABI takes
        // and the size argument matches it.
        let rc = unsafe {
            libc::syscall(
                NR_CREATE_RULESET,
                words.as_ptr().cast::<libc::c_void>(),
                size,
                0usize,
            )
        };
        if rc < 0 {
            Err(last_errno())
        } else {
            // SAFETY: the kernel returned a fresh ruleset file descriptor.
            Ok(Self {
                fd: unsafe { OwnedFd::from_raw_fd(rc as libc::c_int) },
            })
        }
    }

    /// Grant `allowed` beneath one directory. The directory is opened with
    /// `O_PATH`, so it needs no read permission on the directory itself.
    pub fn allow_beneath(&self, path: &Path, allowed: Rights) -> Result<(), i32> {
        if allowed.bits() == 0 {
            return Ok(());
        }
        let parent = open_path(path)?;
        #[repr(C)]
        struct PathBeneath {
            allowed_access: u64,
            parent_fd: i32,
        }
        let rule = PathBeneath {
            allowed_access: allowed.bits(),
            parent_fd: parent.as_raw_fd(),
        };
        // SAFETY: `rule` is a live, correctly laid out path-beneath attribute
        // and the ruleset descriptor is owned by this struct.
        let rc = unsafe {
            libc::syscall(
                NR_ADD_RULE,
                self.fd.as_raw_fd(),
                RULE_PATH_BENEATH,
                std::ptr::addr_of!(rule).cast::<libc::c_void>(),
                0usize,
            )
        };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(())
        }
    }

    /// Apply the ruleset to the calling thread. This is irreversible and
    /// cannot be undone for the lifetime of the thread.
    pub fn restrict_self(&self) -> Result<(), i32> {
        // SAFETY: the ruleset descriptor is owned by this struct and the
        // flags argument is the documented zero value.
        let rc = unsafe { libc::syscall(NR_RESTRICT_SELF, self.fd.as_raw_fd(), 0u32) };
        if rc < 0 {
            Err(last_errno())
        } else {
            Ok(())
        }
    }
}

fn open_path(path: &Path) -> Result<OwnedFd, i32> {
    let raw = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    // SAFETY: `raw` is a NUL-terminated path and O_PATH does not read or
    // write the target.
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        Err(last_errno())
    } else {
        // SAFETY: the kernel returned a fresh descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL)
}

/// Where the Landlock ABI version comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Probe the running kernel.
    Kernel,
    /// A version the caller already observed. Used by capability reporting and
    /// by tests; enforcement itself always talks to the real kernel.
    Recorded(u32),
}

impl Availability {
    pub fn abi_version(self) -> u32 {
        match self {
            Self::Kernel => abi_version(),
            Self::Recorded(version) => version,
        }
    }
}

/// What the caller asked for. There is no third, lenient state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// The workload must run under a Landlock ruleset. If the kernel cannot
    /// provide one, the workload does not run.
    Required,
    /// Explicit opt-out. The caller states that no ruleset is wanted; this is
    /// never selected implicitly.
    Disabled,
}

/// The filesystem allowlist of a workload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LandlockPolicy {
    /// Directories the workload may read, list and execute from.
    pub read_paths: Vec<PathBuf>,
    /// Directories the workload may also write, create and remove in.
    pub write_paths: Vec<PathBuf>,
}

impl LandlockPolicy {
    /// Deny every filesystem access the ABI can handle.
    pub fn deny_all() -> Self {
        Self::default()
    }
    pub fn is_deny_all(&self) -> bool {
        self.read_paths.is_empty() && self.write_paths.is_empty()
    }
}

/// What an enforcement attempt achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandlockOutcome {
    /// The ABI version the ruleset was built for.
    pub abi: u32,
    /// How many path rules were installed.
    pub rules: u32,
    /// Whether a ruleset is now in force for the calling thread.
    pub applied: bool,
}

/// Hard isolation failures. Every variant means the workload must not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LandlockError {
    /// The kernel cannot enforce Landlock at all.
    Unsupported { abi: u32 },
    /// The ruleset could not be created.
    RulesetFailed { errno: i32 },
    /// One allowlist entry could not be granted; a partial policy is a lie.
    RuleFailed { path: PathBuf, errno: i32 },
    /// `PR_SET_NO_NEW_PRIVS` failed, so the ruleset cannot be applied.
    NoNewPrivileges { errno: i32 },
    /// The ruleset could not be applied to the calling thread.
    RestrictFailed { errno: i32 },
}

impl fmt::Display for LandlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported { abi } => write!(
                f,
                "landlock unavailable: the kernel reports Landlock ABI v{abi}; \
                 refusing to run the workload without filesystem isolation"
            ),
            Self::RulesetFailed { errno } => write!(
                f,
                "landlock ruleset creation failed (errno {errno}); \
                 refusing to run the workload without filesystem isolation"
            ),
            Self::RuleFailed { path, errno } => write!(
                f,
                "landlock rule for {} failed (errno {errno}); \
                 refusing to run the workload with a partial filesystem policy",
                path.display()
            ),
            Self::NoNewPrivileges { errno } => write!(
                f,
                "landlock PR_SET_NO_NEW_PRIVS failed (errno {errno}); \
                 refusing to run the workload without filesystem isolation"
            ),
            Self::RestrictFailed { errno } => write!(
                f,
                "landlock restriction failed (errno {errno}); \
                 refusing to run the workload without filesystem isolation"
            ),
        }
    }
}

impl std::error::Error for LandlockError {}

/// Check that the kernel can enforce Landlock before anything is started.
pub fn require_available(availability: Availability) -> Result<u32, LandlockError> {
    let abi = availability.abi_version();
    if abi == 0 {
        Err(LandlockError::Unsupported { abi })
    } else {
        Ok(abi)
    }
}

/// Establish the requested isolation for the calling thread.
///
/// `Isolation::Required` never degrades to an unisolated workload: when the
/// kernel cannot provide a ruleset, when a rule cannot be granted, or when
/// the ruleset cannot be applied, the error is returned and the caller must
/// not run the workload. `Isolation::Disabled` is the only way to run without
/// a ruleset, and it has to be asked for by name.
pub fn enforce(
    availability: Availability,
    request: Isolation,
    policy: &LandlockPolicy,
) -> Result<LandlockOutcome, LandlockError> {
    if request == Isolation::Disabled {
        return Ok(LandlockOutcome {
            abi: availability.abi_version(),
            rules: 0,
            applied: false,
        });
    }
    let abi = require_available(availability)?;
    let handled = handled_fs_rights(abi);
    let ruleset = Ruleset::new(handled).map_err(|errno| LandlockError::RulesetFailed { errno })?;
    let mut rules = 0u32;
    for path in &policy.read_paths {
        ruleset
            .allow_beneath(path, handled.intersection(read_rights()))
            .map_err(|errno| LandlockError::RuleFailed {
                path: path.clone(),
                errno,
            })?;
        rules += 1;
    }
    for path in &policy.write_paths {
        ruleset
            .allow_beneath(path, handled)
            .map_err(|errno| LandlockError::RuleFailed {
                path: path.clone(),
                errno,
            })?;
        rules += 1;
    }
    set_no_new_privs().map_err(|errno| LandlockError::NoNewPrivileges { errno })?;
    ruleset
        .restrict_self()
        .map_err(|errno| LandlockError::RestrictFailed { errno })?;
    Ok(LandlockOutcome {
        abi,
        rules,
        applied: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handled_rights_never_claim_more_than_the_running_abi() {
        assert_eq!(handled_fs_rights(1).bits(), 0x1fff);
        assert_eq!(handled_fs_rights(2).bits(), 0x3fff);
        assert_eq!(handled_fs_rights(3).bits(), 0x7fff);
        assert_eq!(handled_fs_rights(4).bits(), 0x7fff);
        assert_eq!(handled_fs_rights(5).bits(), 0xffff);
        assert!(handled_fs_rights(1).contains(Rights::READ_FILE));
        assert!(!handled_fs_rights(1).contains(Rights::REFER));
        assert!(!handled_fs_rights(2).contains(Rights::TRUNCATE));
        assert!(!handled_fs_rights(4).contains(Rights::IOCTL_DEV));
    }

    #[test]
    fn a_kernel_without_landlock_is_a_hard_error_and_nothing_is_applied() {
        let error = enforce(
            Availability::Recorded(0),
            Isolation::Required,
            &LandlockPolicy::deny_all(),
        )
        .expect_err("an unavailable kernel must not be ignored");
        assert_eq!(error, LandlockError::Unsupported { abi: 0 });
        assert!(error.to_string().contains("refusing to run the workload"));
    }

    #[test]
    fn only_the_named_opt_out_skips_the_ruleset() {
        let outcome = enforce(
            Availability::Recorded(0),
            Isolation::Disabled,
            &LandlockPolicy::deny_all(),
        )
        .expect("the explicit opt-out is allowed");
        assert!(!outcome.applied);
        assert_eq!(outcome.rules, 0);
    }

    #[test]
    fn the_availability_probe_is_the_only_way_to_skip_the_kernel() {
        assert_eq!(Availability::Recorded(7).abi_version(), 7);
        assert_eq!(Availability::Kernel.abi_version(), abi_version());
    }
}
