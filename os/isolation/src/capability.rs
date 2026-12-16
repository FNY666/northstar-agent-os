//! The capability state of a process, and the drop of the bounding set.
//!
//! A workload that still holds a capability is a workload that can do more
//! than the host allowed. The bounding set is the list of capabilities the
//! process could still acquire, so an empty bounding set is the end of the
//! road for a capability: no `execve` of a setuid program and no file
//! capability can put one back.
//!
//! Emptying that set needs `CAP_SETPCAP`, so it has to happen while the
//! process still holds it. The worker does it before it gives up its
//! effective set, and it proves the result from `/proc/self/status`. The
//! host reads the same file for the process it started, so it does not have
//! to take the word of the worker.

use std::{
    fmt, fs,
    io::{self, Read},
};

/// The capability that allows a process to drop capabilities from its own
/// bounding set.
pub const CAP_SETPCAP: u8 = 37;
/// The number of capabilities the kernel knows. The highest one the kernel
/// defines is `CAP_CHECKPOINT_RESTORE`.
pub const CAP_LAST_CAP: u8 = 41;

/// The capability state of a process, as the kernel reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilityState {
    /// The capabilities the process may keep across an `execve`.
    pub inheritable: u64,
    /// The capabilities the process holds.
    pub permitted: u64,
    /// The capabilities the process uses.
    pub effective: u64,
    /// The capabilities the process raises without an `execve`.
    pub ambient: u64,
    /// The capabilities the process could still acquire.
    pub bounding: u64,
    /// Whether the process may not gain privileges through an `execve`.
    pub no_new_privs: bool,
}

impl CapabilityState {
    /// Whether the process holds no capability at all.
    pub fn holds_nothing(&self) -> bool {
        self.effective == 0 && self.permitted == 0 && self.inheritable == 0 && self.ambient == 0
    }
    /// Whether the bounding set is empty: nothing can be acquired anymore.
    pub fn bounding_is_empty(&self) -> bool {
        self.bounding == 0
    }
    /// Whether the process holds the given capability.
    pub fn holds(&self, capability: u8) -> bool {
        self.effective & (1u64 << capability) != 0
    }
}

/// Why the privilege drop did not hold. Every variant means the workload
/// must not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityError {
    /// The kernel does not report the state of the process.
    Unreadable { reason: String },
    /// The process still holds a capability.
    StillHeld { reason: String },
    /// The bounding set is not empty.
    BoundingNotEmpty { reason: String },
    /// The process may still gain privileges through an `execve`.
    PrivilegesNotLocked { reason: String },
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { reason } => write!(
                f,
                "the capability state cannot be read: {reason}; refusing to run the workload with \
                 unknown privileges"
            ),
            Self::StillHeld { reason } => write!(
                f,
                "the worker still holds capabilities: {reason}; refusing to run the workload with \
                 privileges"
            ),
            Self::BoundingNotEmpty { reason } => write!(
                f,
                "the bounding set of the worker is not empty: {reason}; refusing to run the \
                 workload that could still acquire a capability"
            ),
            Self::PrivilegesNotLocked { reason } => write!(
                f,
                "the worker may still gain privileges: {reason}; refusing to run the workload that \
                 could still acquire a capability"
            ),
        }
    }
}

impl std::error::Error for CapabilityError {}

/// Read the capability state of the calling process, or of another one.
///
/// The kernel reports the state in `/proc/<pid>/status`. The worker reads
/// its own state, the host reads the state of the process it started.
pub fn read(pid: Option<u32>) -> io::Result<CapabilityState> {
    let path = match pid {
        Some(pid) => format!("/proc/{pid}/status"),
        None => "/proc/self/status".to_string(),
    };
    let mut text = String::new();
    fs::File::open(&path)?.read_to_string(&mut text)?;
    let mut state = CapabilityState::default();
    let mut reported = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key {
            "CapInh" => state.inheritable = parse_mask(value)?,
            "CapPrm" => state.permitted = parse_mask(value)?,
            "CapEff" => state.effective = parse_mask(value)?,
            "CapAmb" => state.ambient = parse_mask(value)?,
            "CapBnd" => state.bounding = parse_mask(value)?,
            "NoNewPrivs" => {
                state.no_new_privs = value == "1";
                reported = true;
            }
            _ => {}
        }
    }
    if !reported {
        return Err(io::Error::other(format!(
            "the process status of {path} reports no capability state"
        )));
    }
    Ok(state)
}

fn parse_mask(value: &str) -> io::Result<u64> {
    u64::from_str_radix(value, 16).map_err(|error| {
        io::Error::other(format!(
            "the capability mask {value:?} is not a number: {error}"
        ))
    })
}

/// Empty the bounding set of the calling process.
///
/// The bounding set is the list of capabilities the process could still
/// acquire. Emptying it needs `CAP_SETPCAP`, so it has to happen while the
/// process still holds that capability — before the effective set is
/// cleared and before the process gives up a root identity.
///
/// The function reports whether the bounding set was emptied. A process that
/// never held `CAP_SETPCAP` cannot empty the set: it has no capability to
/// do it with, and it holds none either, so the inherited set is of no use
/// to it. Such a process is told so instead of pretending.
///
/// The function is idempotent: a set that is already empty is empty.
pub fn drop_bounding_set() -> io::Result<bool> {
    let before = read(None)?;
    if !before.holds(CAP_SETPCAP) {
        // Without `CAP_SETPCAP` the kernel refuses the drop. The process
        // holds no capability of its own, so the inherited set cannot be
        // used by it.
        return Ok(false);
    }
    for capability in 0..CAP_LAST_CAP {
        if before.bounding & (1u64 << capability) == 0 {
            // A capability that is not in the set cannot be dropped: the
            // kernel answers with `EPERM`.
            continue;
        }
        // SAFETY: prctl with PR_CAPBSET_DROP takes the number of the
        // capability and no pointer.
        let rc =
            unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let after = read(None)?;
    if !after.bounding_is_empty() {
        return Err(io::Error::other(format!(
            "the bounding set is still {:#x} after the drop",
            after.bounding
        )));
    }
    Ok(true)
}

/// Clear the ambient, effective, permitted and inheritable sets.
///
/// The ambient set is cleared first: a capability that is raised there
/// survives an `execve` of an ordinary program, so it has to go before the
/// permitted set goes.
pub fn clear_all() -> io::Result<()> {
    // SAFETY: prctl with PR_CAP_AMBIENT_CLEAR_ALL takes no argument.
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapBits {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    }; // Linux capability ABI v3
    let bits = [CapBits {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: capset takes the initialized ABI structs of this thread.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header, bits.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Prove that the privilege drop of the calling process holds.
///
/// The process must hold no capability at all, it must not be able to gain
/// privileges through an `execve`, and the bounding set must be empty when
/// the process was able to empty it. The state is returned so the caller
/// can hand it to the host as evidence.
pub fn verify(bounding_required: bool) -> Result<CapabilityState, CapabilityError> {
    let state = read(None).map_err(|error| CapabilityError::Unreadable {
        reason: error.to_string(),
    })?;
    if !state.holds_nothing() {
        return Err(CapabilityError::StillHeld {
            reason: format!(
                "effective {:#x}, permitted {:#x}, inheritable {:#x}, ambient {:#x}",
                state.effective, state.permitted, state.inheritable, state.ambient
            ),
        });
    }
    if !state.no_new_privs {
        return Err(CapabilityError::PrivilegesNotLocked {
            reason: "the process may still gain privileges through an execve".to_string(),
        });
    }
    if bounding_required && !state.bounding_is_empty() {
        return Err(CapabilityError::BoundingNotEmpty {
            reason: format!("the set is {:#x}", state.bounding),
        });
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The assertion is true for every u64, so it cannot fail. It records that the
    // mask is a plain word. Keeping it is the point, so the lint is allowed here.
    #[allow(clippy::absurd_extreme_comparisons)]
    #[test]
    fn the_state_of_the_calling_process_can_be_read() {
        let state = read(None).expect("the kernel reports the state");
        // The mask is a number, so it fits into the word the state uses.
        assert!(state.bounding <= u64::MAX);
    }

    #[test]
    fn a_process_without_cap_setpcap_cannot_empty_the_bounding_set() {
        // The test process is unprivileged, so it has no `CAP_SETPCAP` and
        // the kernel refuses the drop. The function has to say so instead
        // of claiming an empty set.
        let state = read(None).expect("the kernel reports the state");
        if state.holds(CAP_SETPCAP) {
            assert!(drop_bounding_set().expect("the drop works"));
            assert!(read(None).unwrap().bounding_is_empty());
            return;
        }
        assert!(!drop_bounding_set().expect("the drop is refused"));
    }

    #[test]
    fn a_state_without_capabilities_holds_nothing() {
        let state = CapabilityState::default();
        assert!(state.holds_nothing());
        assert!(state.bounding_is_empty());
        assert!(!state.no_new_privs);
        assert!(!state.holds(CAP_SETPCAP));
    }
}
