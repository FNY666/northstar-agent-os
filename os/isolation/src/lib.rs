//! Kernel isolation primitives for untrusted workloads.
//! This crate knows nothing about process identities, budgets, scheduling or
//! audit. It wraps the Landlock filesystem ABI and the seccomp syscall ABI
//! with the fail-closed policy that goes with them.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod capability;
pub mod landlock;
pub mod namespace;
pub mod seccomp;
pub mod spawn;
pub use capability::{CapabilityError, CapabilityState, CAP_LAST_CAP, CAP_SETPCAP};
pub use landlock::{
    Availability, Isolation, LandlockError, LandlockOutcome, LandlockPolicy, Rights,
};
pub use namespace::{
    NamespaceAvailability, NamespaceError, NamespaceIdentity, NamespaceIsolation, NamespaceSet,
    IPC_BIT, KNOWN_BITS, MOUNT_BIT, NETWORK_BIT, PID_BIT, USER_BIT, UTS_BIT,
};
pub use seccomp::{SeccompError, SeccompIsolation};
pub use spawn::{
    capability_scope, close_stray_descriptors, AmbientAuthority, Authority, CapabilityAuthority,
    CapabilityScope, CapabilitySet, Descriptor, Identity, Inheritance, SpawnError, Widening,
    WideningSource,
};
