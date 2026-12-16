//! Linux namespace isolation with fail-closed semantics.
//!
//! The worker must not run in the host namespaces when the caller asked for
//! namespace isolation. Every step — creating the namespaces, writing the id
//! maps, making the mounts private, and the self-check that proves the
//! process really is inside them — either succeeds completely or returns an
//! error. There is no fallback to the host namespaces.

use std::{
    fmt, fs,
    io::{self, Read},
    path::Path,
};

/// The bit of the user namespace in the compact set encoding.
pub const USER_BIT: u8 = 1 << 0;
/// The bit of the mount namespace in the compact set encoding.
pub const MOUNT_BIT: u8 = 1 << 1;
/// The bit of the PID namespace in the compact set encoding.
pub const PID_BIT: u8 = 1 << 2;
/// The bit of the network namespace in the compact set encoding.
pub const NETWORK_BIT: u8 = 1 << 3;
/// The bit of the IPC namespace in the compact set encoding.
pub const IPC_BIT: u8 = 1 << 4;
/// The bit of the UTS namespace in the compact set encoding.
pub const UTS_BIT: u8 = 1 << 5;
/// Every bit this crate knows.
pub const KNOWN_BITS: u8 = USER_BIT | MOUNT_BIT | PID_BIT | NETWORK_BIT | IPC_BIT | UTS_BIT;

/// The namespaces an isolation set covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceSet {
    pub user: bool,
    pub mount: bool,
    pub pid: bool,
    pub network: bool,
    pub ipc: bool,
    pub uts: bool,
}

impl NamespaceSet {
    /// Every namespace this crate knows how to create.
    pub fn full() -> Self {
        Self {
            user: true,
            mount: true,
            pid: true,
            network: true,
            ipc: true,
            uts: true,
        }
    }
    /// No namespace at all: the workload runs in the host namespaces.
    pub fn none() -> Self {
        Self {
            user: false,
            mount: false,
            pid: false,
            network: false,
            ipc: false,
            uts: false,
        }
    }
    pub fn is_empty(&self) -> bool {
        *self == Self::none()
    }
    /// The compact encoding of the set: one bit per namespace.
    ///
    /// The host sends this to the worker and compares it with what the worker
    /// reports, so both ends agree on the exact set instead of on a single
    /// "something was done" flag.
    pub fn bitmap(self) -> u8 {
        let mut bits = 0;
        if self.user {
            bits |= USER_BIT;
        }
        if self.mount {
            bits |= MOUNT_BIT;
        }
        if self.pid {
            bits |= PID_BIT;
        }
        if self.network {
            bits |= NETWORK_BIT;
        }
        if self.ipc {
            bits |= IPC_BIT;
        }
        if self.uts {
            bits |= UTS_BIT;
        }
        bits
    }
    /// The set a compact encoding names. An encoding with an unknown bit is
    /// not a set: it is a protocol error, not an empty set.
    pub fn from_bitmap(bits: u8) -> Option<Self> {
        if bits & !KNOWN_BITS != 0 {
            return None;
        }
        Some(Self {
            user: bits & USER_BIT != 0,
            mount: bits & MOUNT_BIT != 0,
            pid: bits & PID_BIT != 0,
            network: bits & NETWORK_BIT != 0,
            ipc: bits & IPC_BIT != 0,
            uts: bits & UTS_BIT != 0,
        })
    }
    /// The text encoding of the set, as the host passes it to the worker.
    pub fn token(self) -> String {
        let mut names = Vec::new();
        for (enabled, name) in [
            (self.user, "user"),
            (self.mount, "mount"),
            (self.pid, "pid"),
            (self.network, "net"),
            (self.ipc, "ipc"),
            (self.uts, "uts"),
        ] {
            if enabled {
                names.push(name);
            }
        }
        names.join(",")
    }
    /// The set a text encoding names. An unknown name is an error: the set
    /// is never silently narrowed.
    pub fn from_token(token: &str) -> Option<Self> {
        let token = token.trim();
        if token.is_empty() {
            // The empty set is a set: it is the "no namespace at all" that
            // the named opt-out uses. It is never the result of a typo, and
            // a set with a name in it does not accept an empty one.
            return Some(Self::none());
        }
        let mut set = Self::none();
        for name in token.split(',') {
            let name = name.trim();
            match name {
                "user" => set.user = true,
                "mount" => set.mount = true,
                "pid" => set.pid = true,
                "net" | "network" => set.network = true,
                "ipc" => set.ipc = true,
                "uts" => set.uts = true,
                _ => return None,
            }
        }
        Some(set)
    }
    /// Whether the set names the namespace the kernel calls `name`.
    fn enabled(&self, name: &str) -> bool {
        match name {
            "user" => self.user,
            "mnt" => self.mount,
            "pid" => self.pid,
            "net" => self.network,
            "ipc" => self.ipc,
            "uts" => self.uts,
            _ => false,
        }
    }
    /// The namespaces that need the capabilities of a user namespace.
    ///
    /// An unprivileged process cannot create a mount, PID, network, IPC or
    /// UTS namespace on its own: each of them needs `CAP_SYS_ADMIN` in the
    /// user namespace that owns it, and an unprivileged process has no
    /// capabilities there. A user namespace is therefore the prerequisite of
    /// every other namespace in this set, not an optional extra.
    ///
    /// This says nothing about whether the set already has one: a set with
    /// a user namespace still needs a user namespace, it just has it. The
    /// request is unsatisfiable when the set needs a user namespace and
    /// does not name one.
    pub fn needs_user_namespace(&self) -> bool {
        self.mount || self.pid || self.network || self.ipc || self.uts
    }
    /// The namespaces that need a mount namespace of their own.
    ///
    /// A PID namespace without a private `/proc` is half an isolation: the
    /// workload would still see the processes of the host. The worker mounts
    /// a fresh procfs in the new mount namespace, so the two belong
    /// together.
    pub fn needs_mount_namespace(&self) -> bool {
        self.pid && !self.mount
    }
}

/// What the caller asked for. There is no third, lenient state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceIsolation {
    /// The workload must run inside the requested namespaces.
    Required,
    /// Explicit opt-out. The caller states that the host namespaces are
    /// wanted; this is never selected implicitly.
    Disabled,
}

/// Where the availability answer comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamespaceAvailability {
    /// Ask the running kernel and its policy.
    Kernel,
    /// An answer the caller already observed. Used by capability reporting
    /// and by tests; the namespaces themselves are always real.
    Recorded(bool),
}

impl NamespaceAvailability {
    pub fn supported(self) -> bool {
        match self {
            Self::Kernel => available(),
            Self::Recorded(value) => value,
        }
    }
}

/// Hard namespace failures. Every variant means the workload must not run in
/// the host namespaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceError {
    /// The kernel or its policy does not allow the requested namespaces.
    Unsupported,
    /// The request itself cannot be satisfied: an empty set, or a set that
    /// needs a user namespace without asking for one.
    InvalidRequest { reason: String },
    /// A namespace could not be created.
    UnshareFailed { errno: i32 },
    /// The id maps of the new user namespace could not be written.
    MappingFailed { errno: i32 },
    /// The mount setup of the new mount namespace failed.
    MountFailed { errno: i32 },
    /// The process is not inside the namespaces it was promised.
    SelfCheckFailed { reason: String },
}

impl fmt::Display for NamespaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => write!(
                f,
                "namespace isolation unavailable: this kernel or its policy does not allow the \
                 requested namespaces; refusing to run the workload in the host namespaces"
            ),
            Self::InvalidRequest { reason } => write!(
                f,
                "namespace isolation request is not satisfiable: {reason}; refusing to run the \
                 workload in the host namespaces"
            ),
            Self::UnshareFailed { errno } => write!(
                f,
                "namespace creation failed (errno {errno}); refusing to run the workload in the \
                 host namespaces"
            ),
            Self::MappingFailed { errno } => write!(
                f,
                "namespace id mapping failed (errno {errno}); refusing to run the workload in the \
                 host namespaces"
            ),
            Self::MountFailed { errno } => write!(
                f,
                "namespace mount setup failed (errno {errno}); refusing to run the workload in the \
                 host namespaces"
            ),
            Self::SelfCheckFailed { reason } => write!(
                f,
                "namespace self-check failed: {reason}; refusing to run the workload in the host \
                 namespaces"
            ),
        }
    }
}

impl std::error::Error for NamespaceError {}

/// Whether this kernel and its policy allow unprivileged namespaces.
///
/// The probe reads the kernel policy only. It never creates a namespace in
/// the calling process, so it is safe to run before a workload starts.
pub fn available() -> bool {
    let limit = match fs::read_to_string("/proc/sys/user/max_user_namespaces") {
        Ok(text) => text.trim().parse::<u64>().unwrap_or(0),
        Err(_) => return false,
    };
    if limit == 0 {
        return false;
    }
    match fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        // The file is absent on kernels that always allow user namespaces.
        Ok(text) => text.trim() == "1",
        Err(_) => true,
    }
}

/// The namespace identity of the calling process: the inode number of each
/// namespace it is in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespaceIdentity {
    user: Option<u64>,
    mount: Option<u64>,
    pid: Option<u64>,
    network: Option<u64>,
    ipc: Option<u64>,
    uts: Option<u64>,
}

impl NamespaceIdentity {
    /// The inode of one namespace, by the name the kernel uses in
    /// `/proc/<pid>/ns`. `None` means the kernel did not report it.
    pub fn inode(&self, name: &str) -> Option<u64> {
        match name {
            "user" => self.user,
            "mnt" => self.mount,
            "pid" => self.pid,
            "net" => self.network,
            "ipc" => self.ipc,
            "uts" => self.uts,
            _ => None,
        }
    }
    /// The inode of a namespace of the set, if the set asks for it.
    fn get(&self, set: &NamespaceSet, name: &str) -> Option<u64> {
        if !set.enabled(name) {
            return None;
        }
        self.inode(name)
    }
}

/// Read the namespace identity of the calling process.
pub fn identity() -> io::Result<NamespaceIdentity> {
    Ok(NamespaceIdentity {
        user: inode("self", "user")?,
        mount: inode("self", "mnt")?,
        pid: inode("self", "pid")?,
        network: inode("self", "net")?,
        ipc: inode("self", "ipc")?,
        uts: inode("self", "uts")?,
    })
}

/// Read the namespace identity of another process.
///
/// The host uses this to check the namespaces of the worker it started. It
/// only works while the worker is still dumpable, which is why the check
/// happens before the worker drops its privileges.
pub fn identity_of(pid: u32) -> io::Result<NamespaceIdentity> {
    Ok(NamespaceIdentity {
        user: inode(&pid.to_string(), "user")?,
        mount: inode(&pid.to_string(), "mnt")?,
        pid: inode(&pid.to_string(), "pid")?,
        network: inode(&pid.to_string(), "net")?,
        ipc: inode(&pid.to_string(), "ipc")?,
        uts: inode(&pid.to_string(), "uts")?,
    })
}

fn inode(process: &str, name: &str) -> io::Result<Option<u64>> {
    let path = format!("/proc/{process}/ns/{name}");
    let target = match fs::read_link(&path) {
        Ok(target) => target,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let text = target.to_string_lossy();
    let number = text
        .rsplit_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .and_then(|(number, _)| number.parse::<u64>().ok());
    Ok(number)
}

/// Check that a worker really is inside the namespaces the host asked for.
///
/// The host compares the namespace inodes of the worker with its own. A
/// worker that only claims to be isolated still has the host inodes, and the
/// claim is rejected.
///
/// The PID namespace is not part of this check: a process that creates a new
/// PID namespace stays in the old one, so only the workload it forks is
/// inside it. The worker proves that from the inside instead.
pub fn verify_externally(
    set: NamespaceSet,
    host: &NamespaceIdentity,
    worker: &NamespaceIdentity,
) -> Result<(), NamespaceError> {
    for name in ["user", "mnt", "net", "ipc", "uts"] {
        if !set.enabled(name) {
            continue;
        }
        let Some(current) = worker.inode(name) else {
            return Err(NamespaceError::SelfCheckFailed {
                reason: format!("the {name} namespace of the worker is not reported"),
            });
        };
        let Some(previous) = host.inode(name) else {
            // The host has no such namespace to compare with. There is
            // nothing that could be copied from the host either.
            continue;
        };
        if current == previous {
            return Err(NamespaceError::SelfCheckFailed {
                reason: format!("the {name} namespace of the worker is still the host one"),
            });
        }
    }
    Ok(())
}

/// Create the requested namespaces in the calling process.
///
/// The user namespace comes first: it is what grants the capabilities the
/// remaining namespaces need. A caller that wants a new PID namespace must
/// fork afterwards, because the namespace only covers the children of the
/// caller.
pub fn create(set: NamespaceSet) -> Result<(), NamespaceError> {
    if set.user {
        // SAFETY: unshare takes a flags word and no pointer.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
        if rc < 0 {
            let errno = last_errno();
            return Err(if errno == libc::EPERM {
                // The kernel refuses unprivileged user namespaces.
                NamespaceError::Unsupported
            } else {
                NamespaceError::UnshareFailed { errno }
            });
        }
    }
    let mut flags = 0;
    if set.mount {
        flags |= libc::CLONE_NEWNS;
    }
    if set.network {
        flags |= libc::CLONE_NEWNET;
    }
    if set.ipc {
        flags |= libc::CLONE_NEWIPC;
    }
    if set.uts {
        flags |= libc::CLONE_NEWUTS;
    }
    if flags != 0 {
        // SAFETY: unshare takes a flags word and no pointer.
        let rc = unsafe { libc::unshare(flags) };
        if rc < 0 {
            return Err(NamespaceError::UnshareFailed {
                errno: last_errno(),
            });
        }
    }
    if set.pid {
        // SAFETY: unshare takes a flags word and no pointer.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWPID) };
        if rc < 0 {
            return Err(NamespaceError::UnshareFailed {
                errno: last_errno(),
            });
        }
    }
    Ok(())
}

/// Write the id maps of a child that already created its user namespace.
///
/// Only a process in the parent user namespace may do this, and the maps may
/// be written once. The child waits for this call before it continues.
///
/// The mapping is the identity mapping of the caller: the workload keeps the
/// user id of the host and gains the capabilities of the new user namespace,
/// not a root identity it did not have before.
pub fn write_id_maps(pid: u32) -> Result<(), NamespaceError> {
    // SAFETY: geteuid and getegid take no arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // An unprivileged writer has to deny setgroups first.
    let setgroups = format!("/proc/{pid}/setgroups");
    match fs::write(&setgroups, "deny\n") {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(NamespaceError::MappingFailed {
                errno: error.raw_os_error().unwrap_or(libc::EINVAL),
            })
        }
    }
    write_map(&format!("/proc/{pid}/uid_map"), uid)?;
    write_map(&format!("/proc/{pid}/gid_map"), gid)?;
    Ok(())
}

fn write_map(path: &str, id: u32) -> Result<(), NamespaceError> {
    let line = format!("{id} {id} 1\n");
    match fs::write(path, line) {
        Ok(()) => Ok(()),
        Err(error) => Err(NamespaceError::MappingFailed {
            errno: error.raw_os_error().unwrap_or(libc::EINVAL),
        }),
    }
}

/// Give the calling process a mount namespace of its own.
///
/// The worker forks after the namespaces are created: the workload mounts
/// a fresh procfs, and that procfs only shows the processes of the new
/// PID namespace. The supervisor is not one of them, so the fresh procfs
/// hides the supervisor from `/proc` — and the supervisor reads its own
/// status there to prove that it dropped its privileges.
///
/// The workload therefore takes a copy of the mount namespace for itself.
/// The supervisor keeps the one the host verified, and the mounts of the
/// workload never reach it.
pub fn unshare_mount() -> Result<(), NamespaceError> {
    // SAFETY: unshare takes a flags word and no pointer.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
    if rc < 0 {
        return Err(NamespaceError::UnshareFailed {
            errno: last_errno(),
        });
    }
    Ok(())
}

/// Stop the mount tree from propagating to the host.
pub fn make_root_private() -> Result<(), NamespaceError> {
    // SAFETY: mount with a null source and target "/" changes only the
    // propagation flags of the calling mount namespace.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(NamespaceError::MountFailed {
            errno: last_errno(),
        });
    }
    Ok(())
}

/// Mount a fresh procfs, so the process only sees the processes of its own
/// PID namespace.
pub fn mount_proc() -> Result<(), NamespaceError> {
    // SAFETY: mount with a static source, target and type changes only the
    // mount namespace of the calling process.
    let rc = unsafe {
        libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            (libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV) as libc::c_ulong,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(NamespaceError::MountFailed {
            errno: last_errno(),
        });
    }
    Ok(())
}

/// Prove that the calling process really is inside the requested namespaces.
///
/// The check compares the namespace identity with the one captured before the
/// namespaces were created, confirms the id map, the private root mount and
/// the PID namespace of the process itself.
pub fn self_check(set: NamespaceSet, before: &NamespaceIdentity) -> Result<(), NamespaceError> {
    let now = identity().map_err(|error| NamespaceError::SelfCheckFailed {
        reason: format!("cannot read the namespace identity: {error}"),
    })?;
    for name in ["user", "mnt", "pid", "net", "ipc", "uts"] {
        let Some(previous) = before.get(&set, name) else {
            continue;
        };
        let current = now
            .get(&set, name)
            .ok_or_else(|| NamespaceError::SelfCheckFailed {
                reason: format!("the {name} namespace is missing"),
            })?;
        if current == previous {
            return Err(NamespaceError::SelfCheckFailed {
                reason: format!("the {name} namespace is still the host one"),
            });
        }
    }
    if set.user {
        let map = read_to_string("/proc/self/uid_map").map_err(|error| {
            NamespaceError::SelfCheckFailed {
                reason: format!("cannot read the uid map: {error}"),
            }
        })?;
        if !map.lines().any(|line| !line.trim().is_empty()) {
            return Err(NamespaceError::SelfCheckFailed {
                reason: "the uid map is empty".to_string(),
            });
        }
    }
    if set.mount && !root_mount_is_private().unwrap_or(false) {
        return Err(NamespaceError::SelfCheckFailed {
            reason: "the root mount is still connected to the host mount tree".to_string(),
        });
    }
    if set.pid {
        // The worker mounts a fresh procfs in the new PID namespace, so the
        // process sees itself as the init process of that namespace. A
        // workload that is not the init process is not in the namespace it
        // was promised.
        let status = read_to_string("/proc/self/status").map_err(|error| {
            NamespaceError::SelfCheckFailed {
                reason: format!("cannot read the process status: {error}"),
            }
        })?;
        let pid = status
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|rest| rest.trim().parse::<u32>().ok())
            .unwrap_or(0);
        if pid != 1 {
            return Err(NamespaceError::SelfCheckFailed {
                reason: "the process is not the init process of its PID namespace".to_string(),
            });
        }
    }
    Ok(())
}

/// Whether the root mount of this mount namespace is disconnected from the
/// host mount tree.
///
/// A mount that still has a peer group (`shared:`) or a master (`master:`) is
/// still connected to the host: mount events travel along that link in both
/// directions. Only a mount with neither is private, and only a private
/// root stops the mounts of the workload from reaching the host.
fn root_mount_is_private() -> io::Result<bool> {
    let info = fs::read_to_string("/proc/self/mountinfo")?;
    for line in info.lines() {
        // The optional fields of a mount sit between the mount options and
        // the separator:
        //   id parent major:minor root mount_point options [optional...] - fstype source super
        // The optional fields are the ones that carry the propagation
        // properties, and they are on the left of the separator.
        let Some((left, _)) = line.split_once(" - ") else {
            continue;
        };
        let mut fields = left.split_whitespace();
        // id, parent, major:minor, root, mount point, mount options.
        if fields.nth(4) != Some("/") {
            continue;
        }
        // The remaining fields are the optional ones.
        for field in fields.skip(1) {
            if field.starts_with("shared:") || field.starts_with("master:") {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn read_to_string(path: &str) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?.read_to_string(&mut text)?;
    Ok(text)
}

fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EINVAL)
}

/// Whether the path exists; used by the worker to check its own setup.
pub fn path_exists(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_set_survives_the_round_trip_through_a_bitmap() {
        for set in [
            NamespaceSet::full(),
            NamespaceSet::none(),
            NamespaceSet {
                user: true,
                mount: false,
                pid: true,
                network: false,
                ipc: false,
                uts: false,
            },
            NamespaceSet {
                user: false,
                mount: true,
                pid: false,
                network: true,
                ipc: false,
                uts: true,
            },
        ] {
            assert_eq!(NamespaceSet::from_bitmap(set.bitmap()), Some(set));
        }
        assert_eq!(NamespaceSet::full().bitmap(), KNOWN_BITS);
    }

    #[test]
    fn an_unknown_bit_is_not_a_set() {
        assert_eq!(NamespaceSet::from_bitmap(KNOWN_BITS | 0x80), None);
    }

    #[test]
    fn the_set_survives_the_round_trip_through_a_token() {
        for set in [NamespaceSet::full(), NamespaceSet::none()] {
            assert_eq!(NamespaceSet::from_token(&set.token()), Some(set));
        }
        assert_eq!(
            NamespaceSet::from_token("user,mount,pid,net,ipc,uts"),
            Some(NamespaceSet::full())
        );
        // An unknown namespace is an error, never a narrower set.
        assert_eq!(NamespaceSet::from_token("user,wormhole"), None);
        assert_eq!(NamespaceSet::from_token(""), Some(NamespaceSet::none()));
    }

    #[test]
    fn every_namespace_needs_a_user_namespace_to_exist() {
        assert!(NamespaceSet::full().needs_user_namespace());
        assert!(!NamespaceSet::full().needs_mount_namespace());
        let with_user = NamespaceSet {
            user: true,
            ..NamespaceSet::none()
        };
        assert!(!with_user.needs_user_namespace());
        // A PID namespace without a mount namespace would keep the process
        // list of the host visible.
        let pid_only = NamespaceSet {
            user: true,
            mount: false,
            pid: true,
            network: false,
            ipc: false,
            uts: false,
        };
        assert!(pid_only.needs_mount_namespace());
        assert!(!NamespaceSet::none().needs_user_namespace());
    }

    #[test]
    fn the_host_namespaces_are_never_a_private_one() {
        let host = identity().expect("the host has namespaces");
        let error = verify_externally(NamespaceSet::full(), &host, &host)
            .expect_err("the host namespaces are not a private one");
        assert!(matches!(error, NamespaceError::SelfCheckFailed { .. }));
    }
}
