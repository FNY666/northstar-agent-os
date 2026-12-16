//! Spawn inheritance: what a child may take from its parent.
//!
//! A spawned child inherits more than the capabilities the parent meant to
//! hand over. It inherits the environment, the open file descriptors, the
//! working directory and the identity of its parent, and the capabilities
//! of the parent are the ceiling of what the child may ever hold.
//!
//! Two rules govern a spawn:
//!
//! 1. **Attenuation only.** The authority of a child must be a subset of
//!    the authority of its parent. A child may drop authority; it may never
//!    gain any. The rule is checked against the measured state of the two
//!    processes and never against a claim.
//! 2. **Ambient authority is inventoried.** Everything a child inherits
//!    besides its capabilities is listed, and every entry has to match the
//!    plan the parent made. An environment variable or a descriptor that
//!    the plan does not name is a widening of the child's authority, and it
//!    is refused.
//!
//! Every violation is a hard failure: the child does not run. Nothing is
//! quietly attenuated, because a quiet attenuation is a child that runs
//! with authority nobody decided to give it.
//!
//! The capability masks of two processes are only comparable when both are
//! in the same user namespace. A process in a user namespace of its own
//! reports the capabilities of that namespace, and those numbers say
//! nothing about the authority it holds in the namespace of its parent.
//! [`capability_scope`] measures which of the two cases applies, so a
//! comparison is never made across namespaces where it would be
//! meaningless.

use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Read},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use crate::capability::{self, CapabilityState};

/// The file status flag that closes a descriptor on an `execve`.
const FD_CLOEXEC: u64 = 0o2000000;

/// One of the capability sets of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilitySet {
    /// The capabilities the process may keep across an `execve`.
    Inheritable,
    /// The capabilities the process holds.
    Permitted,
    /// The capabilities the process uses.
    Effective,
    /// The capabilities the process raises without an `execve`.
    Ambient,
    /// The capabilities the process could still acquire.
    Bounding,
}

impl CapabilitySet {
    fn mask(self, authority: &CapabilityAuthority) -> u64 {
        match self {
            Self::Inheritable => authority.inheritable,
            Self::Permitted => authority.permitted,
            Self::Effective => authority.effective,
            Self::Ambient => authority.ambient,
            Self::Bounding => authority.bounding,
        }
    }
    /// The name the kernel uses for the set.
    pub fn name(self) -> &'static str {
        match self {
            Self::Inheritable => "inheritable",
            Self::Permitted => "permitted",
            Self::Effective => "effective",
            Self::Ambient => "ambient",
            Self::Bounding => "bounding",
        }
    }
}

/// Where a widening of the authority was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WideningSource {
    /// The parent asked for more than it holds.
    Request,
    /// The child holds more than it was given.
    Child,
}

/// The way in which a child holds more than its parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Widening {
    /// The capability set that grew.
    pub set: CapabilitySet,
    /// The mask the parent holds.
    pub parent: u64,
    /// The mask that was asked for or that the child holds.
    pub child: u64,
    /// Whether the widening is in the request or in the child.
    pub source: WideningSource,
}

/// The capability authority of a process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilityAuthority {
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

impl CapabilityAuthority {
    /// The capability authority of a process, as the kernel reports it.
    pub fn of(state: &CapabilityState) -> Self {
        Self {
            inheritable: state.inheritable,
            permitted: state.permitted,
            effective: state.effective,
            ambient: state.ambient,
            bounding: state.bounding,
            no_new_privs: state.no_new_privs,
        }
    }

    /// Read the capability authority of a process from the kernel.
    ///
    /// `None` reads the state of the calling process.
    pub fn read(pid: Option<u32>) -> io::Result<Self> {
        Ok(Self::of(&capability::read(pid)?))
    }

    /// Whether the child holds nothing that the parent did not hold.
    ///
    /// A child may drop any of the sets of its parent and may not raise any
    /// of them: the permitted set of a child is computed from the
    /// permitted and inheritable sets of the parent, the ambient set
    /// survives an `execve`, and the bounding set is the ceiling of
    /// everything that can be acquired later.
    pub fn is_attenuation_of(&self, child: &Self) -> bool {
        self.widening_of(child).is_none()
    }

    /// The first way in which the other authority holds more than this one.
    pub fn widening_of(&self, other: &Self) -> Option<Widening> {
        for set in [
            CapabilitySet::Effective,
            CapabilitySet::Permitted,
            CapabilitySet::Ambient,
            CapabilitySet::Inheritable,
            CapabilitySet::Bounding,
        ] {
            let parent = set.mask(self);
            let held = set.mask(other);
            if held & !parent != 0 {
                return Some(Widening {
                    set,
                    parent,
                    child: held,
                    source: WideningSource::Child,
                });
            }
        }
        None
    }

    /// Whether the other process may gain privileges through an `execve`
    /// although this one may not.
    ///
    /// The lock against `execve` is inherited, so a parent that may not
    /// gain privileges leaves a child that may not gain them either.
    pub fn unlocks_privileges(&self, other: &Self) -> bool {
        self.no_new_privs && !other.no_new_privs
    }
}

/// How the capability masks of two processes may be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityScope {
    /// Both processes are in the same user namespace, so the masks are
    /// comparable and the child may not hold more than the parent.
    Shared,
    /// The child is in a user namespace of its own. The masks of the child
    /// belong to that namespace and say nothing about the authority the
    /// child holds in the namespace of its parent, so they are not
    /// compared. The child is confined, not elevated.
    Separated,
}

/// The user, group and supplementary groups of a process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// The user the process runs as.
    pub uid: u32,
    /// The group the process runs as.
    pub gid: u32,
    /// The supplementary groups of the process.
    pub groups: Vec<u32>,
}

/// A file descriptor a child inherits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// The number of the descriptor.
    pub fd: i32,
    /// What the descriptor points at.
    pub target: String,
    /// Whether the descriptor survives an `execve`.
    pub survives_exec: bool,
}

/// The ambient authority of a process: everything a child inherits beside
/// its capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmbientAuthority {
    /// The environment of the process.
    pub environment: BTreeMap<String, String>,
    /// The descriptors the process holds.
    pub descriptors: Vec<Descriptor>,
    /// The working directory of the process.
    pub working_directory: PathBuf,
    /// The user, group and supplementary groups of the process.
    pub identity: Identity,
}

impl AmbientAuthority {
    /// Measure the ambient authority of a process.
    ///
    /// The kernel reports the environment of a process in
    /// `/proc/<pid>/environ`, its descriptors in `/proc/<pid>/fd` and its
    /// identity in `/proc/<pid>/status`. Nothing is taken from the
    /// process itself.
    pub fn of(pid: u32) -> io::Result<Self> {
        Ok(Self {
            environment: environment_of(pid)?,
            descriptors: descriptors_of(pid)?,
            working_directory: working_directory_of(pid)?,
            identity: identity_of(pid)?,
        })
    }
}

/// The authority of a process: its capabilities and its ambient authority.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    /// The capability sets of the process.
    pub capabilities: CapabilityAuthority,
    /// The ambient authority of the process.
    pub ambient: AmbientAuthority,
}

impl Authority {
    /// Measure the authority of a process.
    pub fn of(pid: u32) -> io::Result<Self> {
        Ok(Self {
            capabilities: CapabilityAuthority::read(Some(pid))?,
            ambient: AmbientAuthority::of(pid)?,
        })
    }

    /// Measure the authority of the calling process.
    pub fn of_self() -> io::Result<Self> {
        Ok(Self {
            capabilities: CapabilityAuthority::read(None)?,
            ambient: AmbientAuthority::of(std::process::id())?,
        })
    }
}

/// What a child may inherit, as the parent requests it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inheritance {
    /// The capability sets the child may keep. The child may hold less,
    /// never more.
    pub capabilities: CapabilityAuthority,
    /// The environment the child may have. `None` means: no variable at
    /// all. That is what a child gets that must not be steered by the
    /// environment of its parent.
    pub environment: Option<BTreeMap<String, String>>,
    /// The descriptors the child may keep beside the standard three.
    pub descriptors: Vec<Descriptor>,
    /// The working directory the child may have. `None` means the
    /// working directory of the parent.
    pub working_directory: Option<PathBuf>,
    /// The identity the child may have. `None` means the identity of the
    /// parent.
    pub identity: Option<Identity>,
}

/// Why a spawn was refused. Every variant is a hard failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// The child holds a capability the parent does not hold, or the
    /// parent asked for one it does not hold.
    CapabilityWidened(Widening),
    /// The child may gain privileges through an `execve`.
    PrivilegesUnlocked,
    /// The child has an environment variable the request does not name.
    EnvironmentInherited { name: String, value: String },
    /// The child has an environment variable with another value.
    EnvironmentChanged {
        name: String,
        expected: String,
        actual: String,
    },
    /// The child holds a descriptor the request does not name.
    DescriptorInherited { fd: i32, target: String },
    /// The child holds a descriptor with another number or another target
    /// than the request names.
    DescriptorChanged {
        fd: i32,
        expected: String,
        actual: String,
    },
    /// The child is in a working directory the request does not name.
    WorkingDirectoryInherited { path: String },
    /// The child has an identity the request does not name.
    IdentityWidened {
        expected: Identity,
        actual: Identity,
    },
    /// The state of the parent or of the child cannot be measured.
    Unreadable { reason: String },
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapabilityWidened(widening) => write!(
                f,
                "the {} capability set of the {} holds {:#x} but the parent only holds {:#x}",
                widening.set.name(),
                match widening.source {
                    WideningSource::Request => "request",
                    WideningSource::Child => "child",
                },
                widening.child,
                widening.parent
            ),
            Self::PrivilegesUnlocked => write!(
                f,
                "the child may gain privileges through an execve although the parent may not"
            ),
            Self::EnvironmentInherited { name, value } => write!(
                f,
                "the child inherited the environment variable {name}={value} which the request does \
                 not name"
            ),
            Self::EnvironmentChanged {
                name,
                expected,
                actual,
            } => write!(
                f,
                "the child has the environment variable {name}={actual} but the request names \
                 {name}={expected}"
            ),
            Self::DescriptorInherited { fd, target } => write!(
                f,
                "the child inherited the descriptor {fd} ({target}) which the request does not name"
            ),
            Self::DescriptorChanged {
                fd,
                expected,
                actual,
            } => write!(
                f,
                "the child holds the descriptor {fd} ({actual}) but the request names {fd} \
                 ({expected})"
            ),
            Self::WorkingDirectoryInherited { path } => write!(
                f,
                "the child is in the working directory {path} which the request does not name"
            ),
            Self::IdentityWidened { expected, actual } => write!(
                f,
                "the child runs as {}:{} but the request names {}:{}",
                actual.uid, actual.gid, expected.uid, expected.gid
            ),
            Self::Unreadable { reason } => {
                write!(f, "the authority of the parent or the child cannot be measured: {reason}")
            }
        }
    }
}

impl std::error::Error for SpawnError {}

/// Check that a child inherits nothing but an attenuation of its parent.
///
/// The arguments are the measured authority of the parent, the inheritance
/// the parent asked for and the measured authority of the child. The scope
/// says whether the capability masks of the two processes may be compared
/// at all.
///
/// A violation is refused. Nothing is quietly attenuated and nothing is
/// accepted in part.
pub fn check(
    parent: &Authority,
    request: &Inheritance,
    child: &Authority,
    scope: CapabilityScope,
) -> Result<(), SpawnError> {
    // The request may not name more than the parent holds.
    if let Some(mut widening) = parent.capabilities.widening_of(&request.capabilities) {
        widening.source = WideningSource::Request;
        return Err(SpawnError::CapabilityWidened(widening));
    }
    if scope == CapabilityScope::Shared {
        // The child may not hold more than it was given.
        if let Some(widening) = request.capabilities.widening_of(&child.capabilities) {
            return Err(SpawnError::CapabilityWidened(widening));
        }
    }
    // The lock against `execve` is inherited and may not be lifted.
    if parent.capabilities.unlocks_privileges(&child.capabilities) {
        return Err(SpawnError::PrivilegesUnlocked);
    }
    // The environment of the child may only hold what the request names.
    for (name, value) in &child.ambient.environment {
        match &request.environment {
            None => {
                return Err(SpawnError::EnvironmentInherited {
                    name: name.clone(),
                    value: value.clone(),
                })
            }
            Some(allowed) => match allowed.get(name) {
                None => {
                    return Err(SpawnError::EnvironmentInherited {
                        name: name.clone(),
                        value: value.clone(),
                    })
                }
                Some(expected) if expected != value => {
                    return Err(SpawnError::EnvironmentChanged {
                        name: name.clone(),
                        expected: expected.clone(),
                        actual: value.clone(),
                    })
                }
                Some(_) => {}
            },
        }
    }
    // The child may only hold the standard three descriptors and the ones
    // the request names. A descriptor that survives an `execve` is a
    // channel to whatever it points at, so the number alone is not enough:
    // a descriptor that was closed and opened again has the same number
    // and points at something else.
    for descriptor in &child.ambient.descriptors {
        if descriptor.fd <= 2 {
            continue;
        }
        match request
            .descriptors
            .iter()
            .find(|allowed| allowed.fd == descriptor.fd)
        {
            None => {
                return Err(SpawnError::DescriptorInherited {
                    fd: descriptor.fd,
                    target: descriptor.target.clone(),
                })
            }
            Some(allowed) if allowed.target != descriptor.target => {
                return Err(SpawnError::DescriptorChanged {
                    fd: descriptor.fd,
                    expected: allowed.target.clone(),
                    actual: descriptor.target.clone(),
                })
            }
            Some(_) => {}
        }
    }
    // The working directory of the child may only be the one that was
    // asked for.
    let expected_directory = request
        .working_directory
        .clone()
        .unwrap_or_else(|| parent.ambient.working_directory.clone());
    if child.ambient.working_directory != expected_directory {
        return Err(SpawnError::WorkingDirectoryInherited {
            path: child
                .ambient
                .working_directory
                .to_string_lossy()
                .into_owned(),
        });
    }
    // The identity of the child may only be the one that was asked for.
    let expected_identity = request
        .identity
        .clone()
        .unwrap_or_else(|| parent.ambient.identity.clone());
    if child.ambient.identity != expected_identity {
        return Err(SpawnError::IdentityWidened {
            expected: expected_identity,
            actual: child.ambient.identity.clone(),
        });
    }
    Ok(())
}

/// Measure whether the two processes may have their capability masks
/// compared.
///
/// Two processes in the same user namespace report comparable masks. A
/// process in a user namespace of its own reports the capabilities of that
/// namespace, so the masks are not comparable and the child is confined
/// rather than elevated.
pub fn capability_scope(parent: u32, child: u32) -> io::Result<CapabilityScope> {
    let parent_ns = user_namespace_of(parent)?;
    let child_ns = user_namespace_of(child)?;
    Ok(if parent_ns == child_ns {
        CapabilityScope::Shared
    } else {
        CapabilityScope::Separated
    })
}

/// The user namespace a process is in.
fn user_namespace_of(pid: u32) -> io::Result<PathBuf> {
    let path = format!("/proc/{pid}/ns/user");
    match fs::read_link(&path) {
        Ok(target) => Ok(target),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(PathBuf::new()),
        Err(error) => Err(error),
    }
}

/// The environment of a process, as the kernel recorded it at its `execve`.
fn environment_of(pid: u32) -> io::Result<BTreeMap<String, String>> {
    let path = format!("/proc/{pid}/environ");
    let mut bytes = Vec::new();
    match fs::File::open(&path) {
        Ok(mut file) => {
            file.read_to_end(&mut bytes)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    }
    let mut out = BTreeMap::new();
    for entry in bytes.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(entry);
        let Some((name, value)) = text.split_once('=') else {
            continue;
        };
        out.insert(name.to_string(), value.to_string());
    }
    Ok(out)
}

/// The descriptors a process holds, and what they point at.
fn descriptors_of(pid: u32) -> io::Result<Vec<Descriptor>> {
    let path = format!("/proc/{pid}/fd");
    let mut out = Vec::new();
    let entries = match fs::read_dir(&path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let Some(number) = entry
            .file_name()
            .to_str()
            .and_then(|text| text.parse::<i32>().ok())
        else {
            continue;
        };
        let target = fs::read_link(entry.path())
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push(Descriptor {
            fd: number,
            target,
            survives_exec: survives_exec(pid, number)?,
        });
    }
    out.sort_by_key(|descriptor| descriptor.fd);
    Ok(out)
}

/// Whether a descriptor survives an `execve`.
fn survives_exec(pid: u32, fd: i32) -> io::Result<bool> {
    let path = format!("/proc/{pid}/fdinfo/{fd}");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for line in text.lines() {
        let Some(value) = line.strip_prefix("flags:") else {
            continue;
        };
        let Ok(flags) = u64::from_str_radix(value.trim(), 8) else {
            continue;
        };
        return Ok(flags & FD_CLOEXEC == 0);
    }
    Ok(false)
}

/// The working directory of a process.
fn working_directory_of(pid: u32) -> io::Result<PathBuf> {
    let path = format!("/proc/{pid}/cwd");
    match fs::read_link(&path) {
        Ok(target) => Ok(target),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(PathBuf::new()),
        Err(error) => Err(error),
    }
}

/// The user, group and supplementary groups of a process.
fn identity_of(pid: u32) -> io::Result<Identity> {
    let path = format!("/proc/{pid}/status");
    let text = fs::read_to_string(&path)?;
    let mut identity = Identity::default();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Uid:") {
            identity.uid = first_id(value);
        } else if let Some(value) = line.strip_prefix("Gid:") {
            identity.gid = first_id(value);
        } else if let Some(value) = line.strip_prefix("Groups:") {
            identity.groups = value
                .split_whitespace()
                .filter_map(|part| part.parse::<u32>().ok())
                .collect();
        }
    }
    Ok(identity)
}

/// The first number of an identity line of `/proc/<pid>/status`.
fn first_id(value: &str) -> u32 {
    value
        .split_whitespace()
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0)
}

/// The working directory a plan allows a child to have.
pub fn directory(path: impl AsRef<Path>) -> Option<PathBuf> {
    Some(path.as_ref().to_path_buf())
}

/// Make the child of a command inherit only the descriptors it is given.
///
/// Every descriptor of the host besides the standard three and the ones
/// that are handed to the child is closed in the child before the
/// `execve`. A host often holds descriptors it inherited itself, and a
/// child that inherits them gets a channel to whatever they point at.
///
/// The numbers are read in the host, before the fork, so the child only
/// has to close numbers. Closing a descriptor is one of the few operations
/// that is safe between the fork and the `execve`, and the closure
/// allocates nothing and takes no lock.
pub fn close_stray_descriptors(command: &mut Command, keep: &[i32]) -> io::Result<()> {
    let stray = stray_descriptors(keep);
    // SAFETY: the closure only closes descriptor numbers that the child
    // inherited from the host. It allocates nothing and takes no lock, so
    // it is safe between the fork and the `execve`.
    unsafe {
        command.pre_exec(move || {
            for fd in &stray {
                // The number is a descriptor the child holds.
                libc::close(*fd);
            }
            Ok(())
        });
    }
    Ok(())
}

/// The descriptors of the host that a child may not inherit.
fn stray_descriptors(keep: &[i32]) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(number) = entry
            .file_name()
            .to_str()
            .and_then(|text| text.parse::<i32>().ok())
        else {
            continue;
        };
        if number <= 2 || keep.contains(&number) {
            continue;
        }
        out.push(number);
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority() -> Authority {
        Authority {
            capabilities: CapabilityAuthority {
                inheritable: 0,
                permitted: 0b0110,
                effective: 0b0110,
                ambient: 0,
                bounding: 0b1111,
                no_new_privs: true,
            },
            ambient: AmbientAuthority {
                environment: BTreeMap::new(),
                descriptors: vec![
                    Descriptor {
                        fd: 0,
                        target: "socket:[1]".to_string(),
                        survives_exec: true,
                    },
                    Descriptor {
                        fd: 1,
                        target: "socket:[1]".to_string(),
                        survives_exec: true,
                    },
                    Descriptor {
                        fd: 2,
                        target: "/dev/null".to_string(),
                        survives_exec: true,
                    },
                ],
                working_directory: PathBuf::from("/"),
                identity: Identity {
                    uid: 1000,
                    gid: 1000,
                    groups: vec![1000],
                },
            },
        }
    }

    fn request() -> Inheritance {
        Inheritance {
            capabilities: authority().capabilities,
            environment: None,
            descriptors: Vec::new(),
            working_directory: Some(PathBuf::from("/")),
            identity: None,
        }
    }

    #[test]
    fn a_child_that_holds_less_than_its_parent_is_an_attenuation() {
        let parent = authority();
        let mut child = parent.clone();
        child.capabilities.permitted = 0b0100;
        child.capabilities.effective = 0b0100;
        assert!(parent.capabilities.is_attenuation_of(&child.capabilities));
        assert!(check(&parent, &request(), &child, CapabilityScope::Shared).is_ok());
    }

    #[test]
    fn a_child_that_holds_more_than_its_parent_is_refused() {
        let parent = authority();
        let mut child = parent.clone();
        child.capabilities.permitted |= 0b1_0000;
        let error = check(&parent, &request(), &child, CapabilityScope::Shared).unwrap_err();
        assert!(matches!(error, SpawnError::CapabilityWidened(_)));
    }

    #[test]
    fn a_request_that_asks_for_more_than_the_parent_holds_is_refused() {
        let parent = authority();
        let mut request = request();
        request.capabilities.effective |= 0b1_0000;
        let error = check(&parent, &request, &parent, CapabilityScope::Shared).unwrap_err();
        match error {
            SpawnError::CapabilityWidened(widening) => {
                assert_eq!(widening.source, WideningSource::Request);
                assert_eq!(widening.set, CapabilitySet::Effective);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn a_child_that_may_gain_privileges_is_refused() {
        let parent = authority();
        let mut child = parent.clone();
        child.capabilities.no_new_privs = false;
        let error = check(&parent, &request(), &child, CapabilityScope::Shared).unwrap_err();
        assert!(matches!(error, SpawnError::PrivilegesUnlocked));
    }

    #[test]
    fn a_child_that_inherits_an_environment_variable_is_refused() {
        let parent = authority();
        let mut child = parent.clone();
        child
            .ambient
            .environment
            .insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
        let error = check(&parent, &request(), &child, CapabilityScope::Shared).unwrap_err();
        match error {
            SpawnError::EnvironmentInherited { name, value } => {
                assert_eq!(name, "LD_PRELOAD");
                assert_eq!(value, "/tmp/evil.so");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn a_child_that_inherits_a_descriptor_is_refused() {
        let parent = authority();
        let mut child = parent.clone();
        child.ambient.descriptors.push(Descriptor {
            fd: 7,
            target: "/run/audit.log".to_string(),
            survives_exec: true,
        });
        let error = check(&parent, &request(), &child, CapabilityScope::Shared).unwrap_err();
        match error {
            SpawnError::DescriptorInherited { fd, target } => {
                assert_eq!(fd, 7);
                assert_eq!(target, "/run/audit.log");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn the_standard_descriptors_are_always_allowed() {
        let parent = authority();
        assert!(check(&parent, &request(), &parent, CapabilityScope::Shared).is_ok());
    }
}
