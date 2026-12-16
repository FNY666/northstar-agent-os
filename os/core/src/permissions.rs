//! Explicit object capabilities. There is no ambient filesystem, network, or peer authority.

use std::{net::IpAddr, num::NonZeroU16, num::NonZeroU64, sync::Arc};

use crate::process::ProcessIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GrantId(pub NonZeroU64);

/// A host-assigned issuer identity for audit, not a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IssuerId(pub NonZeroU64);

/// An object-table key, not a path or an open file. A trusted filesystem broker
/// must resolve and bind the actual object before using this decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileObjectId(pub NonZeroU64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOperation {
    Read,
    Write,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerOperation {
    SendMessage,
}

/// Each grant covers one exact target and operation, with no wildcard fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionScope {
    File {
        object: FileObjectId,
        operation: FileOperation,
    },
    /// Outbound concrete endpoint only: no implicit DNS, listen, or bind access.
    Network {
        address: IpAddr,
        port: NonZeroU16,
        transport: Transport,
    },
    Peer {
        process: ProcessIdentity,
        operation: PeerOperation,
    },
}

/// Safe to copy for audit. A receipt or a grant ID is never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantMetadata {
    pub id: GrantId,
    pub issuer: IssuerId,
    pub subject: ProcessIdentity,
    pub scope: PermissionScope,
}

/// Opaque in-memory proof. The binding is distinct even when logical IDs repeat.
/// Not a wire credential or a persistent handle.
#[derive(Debug)]
pub struct Capability {
    metadata: GrantMetadata,
    binding: Arc<()>,
}

impl Capability {
    pub fn metadata(&self) -> GrantMetadata {
        self.metadata
    }

    pub(crate) fn belongs_to(&self, binding: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.binding, binding)
    }
}

/// Bootstrap handle for one process instance. The trusted host retains it and
/// must not hand it to an agent. No minting API exists on `Process` itself.
#[derive(Debug)]
pub struct GrantAuthority {
    issuer: IssuerId,
    subject: ProcessIdentity,
    binding: Arc<()>,
}

impl GrantAuthority {
    pub(crate) fn new(issuer: IssuerId, subject: ProcessIdentity, binding: Arc<()>) -> Self {
        Self {
            issuer,
            subject,
            binding,
        }
    }

    /// The trusted host assigns grant IDs and decides which scope to issue.
    pub fn grant(&self, id: GrantId, scope: PermissionScope) -> Capability {
        Capability {
            metadata: GrantMetadata {
                id,
                issuer: self.issuer,
                subject: self.subject,
                scope,
            },
            binding: Arc::clone(&self.binding),
        }
    }
}
