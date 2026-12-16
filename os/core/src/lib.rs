//! Logical agent process contracts. This crate does not execute or schedule work.
#![forbid(unsafe_code)]

pub mod audit_log;
pub mod audit_store;
pub mod budget;
pub mod cross_domain;
pub mod evidence_binding;
pub mod external_witness;
pub mod fence_journal;
pub mod hook_gate;
pub mod ipc;
pub mod lease_fence;
pub mod permissions;
pub mod process;
pub mod process_table;
pub mod quota;
pub mod resources;
pub mod revocation;
pub mod revocation_ipc;
pub mod split_brain;
