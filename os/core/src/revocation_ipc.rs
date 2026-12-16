//! The IPC side of the capability revocation: the point at which an
//! in-flight request is decided, and the point at which a revocation
//! becomes visible to it.
//!
//! A request that is on its way from one process to another is decided at
//! exactly one point, and that point is inside the capability tree. The
//! tree hands out an admission when the request is accepted, and the commit
//! is the linearization point of the request. A revocation that takes
//! effect before the commit refuses the request, and a revocation that
//! takes effect after the commit does not undo it.
//!
//! The mediator is what a transport calls. It never decides on its own
//! whether a request is allowed: it asks the tree, and it reports what the
//! tree decided. A caller that wants to know whether a request ran before
//! or after a revocation compares the sequence numbers, and those numbers
//! are part of the receipt.

use std::sync::Arc;

use crate::{
    ipc::MessageId,
    permissions::PermissionScope,
    process::ProcessIdentity,
    revocation::{
        Admission, CapabilityId, CapabilityRequest, CapabilityTree, Receipt, RevocationError,
        Sequence,
    },
};

/// A request that a process sent to another process and that is still on
/// its way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightRequest {
    /// The message the request travels in.
    pub message: MessageId,
    /// The subject that sent the request. It is the subject whose authority
    /// the request exercises.
    pub sender: ProcessIdentity,
    /// The subject the request is addressed to.
    pub receiver: ProcessIdentity,
    /// The capability the request presents.
    pub capability: CapabilityId,
    /// The exact scope the request needs.
    pub scope: PermissionScope,
}

/// What the mediator decided about a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The request was accepted. It still has to commit.
    Admitted { admitted_at: Sequence },
    /// The request was refused and nothing happens.
    Refused { reason: RevocationError },
}

/// The record of a request that ran to the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    /// The message the request travelled in.
    pub message: MessageId,
    /// The sequence number the request committed at. This is the
    /// linearization point of the request.
    pub committed_at: Sequence,
    /// The sequence number the request was admitted at.
    pub admitted_at: Sequence,
    /// What the effect of the request produced.
    pub value: String,
}

/// The gate every capability-bearing IPC request passes.
///
/// The mediator holds no authority of its own. It turns a request into an
/// admission or a refusal, and it turns an admission into a receipt, and
/// both answers come from the tree.
#[derive(Clone, Debug)]
pub struct Mediator {
    tree: Arc<CapabilityTree>,
}

impl Mediator {
    /// A mediator over the given tree.
    pub fn new(tree: Arc<CapabilityTree>) -> Self {
        Self { tree }
    }

    /// The tree the mediator decides with.
    pub fn tree(&self) -> &Arc<CapabilityTree> {
        &self.tree
    }

    /// Decide whether the request is accepted.
    ///
    /// The request is checked against the capability it presents: the
    /// sender has to be the subject the capability was issued to, and the
    /// capability has to cover the scope. A request for a capability of
    /// another subject is refused, so a process cannot borrow the rights of
    /// a process that has more of them.
    pub fn decide(&self, request: &InFlightRequest) -> Decision {
        match self.admit(request) {
            Ok(admission) => Decision::Admitted {
                admitted_at: admission.admitted_at(),
            },
            Err(reason) => Decision::Refused { reason },
        }
    }

    /// Admit the request so it can travel and commit later.
    ///
    /// This is the path of a request that is genuinely in flight: the
    /// admission is taken now, the request travels, and the commit decides
    /// whether it runs. A revocation that lands in between refuses the
    /// commit.
    pub fn admit(&self, request: &InFlightRequest) -> Result<Admission, RevocationError> {
        let capability = CapabilityRequest {
            requester: request.sender,
            capability: request.capability,
            scope: request.scope,
        };
        self.tree.admit(&capability)
    }

    /// Admit the request and run its effect.
    ///
    /// The effect runs inside the commit, so the tree decides and the
    /// effect happen at the same point. A revocation that lands before the
    /// commit refuses the request and the effect never runs.
    pub fn settle(
        &self,
        request: &InFlightRequest,
        effect: impl FnOnce() -> String,
    ) -> Result<Settled, RevocationError> {
        let capability = CapabilityRequest {
            requester: request.sender,
            capability: request.capability,
            scope: request.scope,
        };
        let admission = self.tree.admit(&capability)?;
        let receipt: Receipt<String> = self.tree.commit(&admission, effect)?;
        Ok(Settled {
            message: request.message,
            committed_at: receipt.committed_at,
            admitted_at: receipt.admitted_at,
            value: receipt.value,
        })
    }

    /// Revoke a capability and everything derived from it.
    ///
    /// The revocation takes effect under the tree lock, so it lands at a
    /// definite point in the total order of the tree. A request that
    /// commits after that point is refused.
    pub fn revoke(
        &self,
        capability: &CapabilityId,
    ) -> Result<crate::revocation::Revocation, RevocationError> {
        self.tree.revoke(capability)
    }
}

/// Whether a request ran before or after a revocation took effect.
///
/// The two points are sequence numbers of the same tree, so the comparison
/// is exact and reproducible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// The request committed before the revocation took effect. It ran and
    /// it stands.
    Before,
    /// The request committed after the revocation took effect. It would
    /// have been refused.
    After,
}

/// Compare the linearization point of a request with the effective point of
/// a revocation.
pub fn order(committed_at: Sequence, revoked_at: Sequence) -> Order {
    if committed_at < revoked_at {
        Order::Before
    } else {
        Order::After
    }
}
