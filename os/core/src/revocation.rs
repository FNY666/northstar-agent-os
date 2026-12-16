//! Capability revocation: the derivation tree, the linearization point, and
//! the fail-closed rules that belong to them.
//!
//! # The tree
//!
//! The tree is the trusted registry of the capabilities the subjects hold.
//! A capability that is derived from another one may only carry a subset of
//! its parent's rights, so authority attenuates along a derivation and never
//! amplifies. Revoking a capability revokes everything that was derived
//! from it, the way a capability derivation tree does in Capsicum: the
//! revocation reaches down the tree and never up.
//!
//! # The linearization point
//!
//! Every operation that can be ordered against a revocation takes the same
//! lock and is stamped with the next sequence number. The sequence is the
//! total order, and it gives the two points the protocol needs:
//!
//! * The **effective point of a revocation** is the sequence number the
//!   revocation took at. From that point on the capability and every
//!   capability derived from it are dead.
//! * The **linearization point of a request** is the sequence number its
//!   commit took at. The commit is the point at which the effect of the
//!   request happens.
//!
//! A request that is admitted *and* committed before the effective point of
//! a revocation ran before the revocation took effect: it succeeded, and
//! its receipt says at which sequence it committed. A request that arrives
//! after the effective point is refused at the admission, and a request
//! that was already in flight is refused at the commit, before its effect
//! runs. The refusal names both sequence numbers, so the outcome is
//! explainable, and the same sequence of operations always gives the same
//! answer.
//!
//! The effect of a request runs inside the commit and under the same lock,
//! so a revocation cannot land between the decision and the effect, and a
//! refused request leaves nothing behind.

use std::{
    collections::BTreeMap,
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

use crate::{permissions::PermissionScope, process::ProcessIdentity};

/// A point in the total order of the operations on one capability tree.
///
/// Every admission, every commit and every revocation takes the next
/// sequence number under the tree lock, so the sequence orders them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sequence(pub u64);

/// The number of revocations a tree has seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(pub u64);

/// The identity of a capability in the derivation tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(pub NonZeroU64);

impl std::fmt::Display for Sequence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sequence {}", self.0)
    }
}

impl std::fmt::Display for Epoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "epoch {}", self.0)
    }
}

impl std::fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "capability {}", self.0)
    }
}

/// A set of exact scopes.
///
/// The scopes are the exact ones the capability model knows: no wildcard, no
/// prefix, no fallback. Rights only ever shrink along a derivation, and a
/// subset is the only way to shrink them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rights {
    scopes: Vec<PermissionScope>,
}

impl Rights {
    /// A set that holds nothing.
    pub fn empty() -> Self {
        Self { scopes: Vec::new() }
    }

    /// A set of the given scopes, without duplicates.
    pub fn of<I: IntoIterator<Item = PermissionScope>>(scopes: I) -> Self {
        let mut out: Vec<PermissionScope> = Vec::new();
        for scope in scopes {
            if !out.contains(&scope) {
                out.push(scope);
            }
        }
        Self { scopes: out }
    }

    /// The scopes of the set.
    pub fn scopes(&self) -> &[PermissionScope] {
        &self.scopes
    }

    /// Whether the set holds the scope.
    pub fn contains(&self, scope: &PermissionScope) -> bool {
        self.scopes.contains(scope)
    }

    /// Whether every scope of this set is also in the other set.
    ///
    /// This is the relation that governs a derivation: a child may carry a
    /// subset of its parent's rights and nothing else.
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.scopes.iter().all(|scope| other.contains(scope))
    }

    /// How many scopes the set holds.
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    /// Whether the set holds nothing at all.
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}

/// A deadline on the monotone timeline of a [`Clock`].
///
/// A lease is valid while the clock is strictly before the deadline. At the
/// deadline the lease is over, and the capability it covers is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    deadline_millis: u64,
}

impl Lease {
    /// A lease that is over at the given millisecond.
    pub fn until(deadline_millis: u64) -> Self {
        Self { deadline_millis }
    }

    /// The millisecond at which the lease is over.
    pub fn deadline_millis(&self) -> u64 {
        self.deadline_millis
    }
}

/// A source of a monotone timeline.
///
/// The tree never reads the wall clock itself. A caller that wants leases to
/// expire hands in a clock it controls, so an expiry can be placed exactly
/// where a test needs it instead of being waited for.
pub trait Clock: Send + Sync {
    /// The current millisecond of the timeline.
    fn now_millis(&self) -> u64;
}

/// A clock that follows the wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_millis(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// A clock the caller drives by hand.
#[derive(Debug, Default)]
pub struct ManualClock {
    millis: Mutex<u64>,
}

impl ManualClock {
    /// A clock that starts at the given millisecond.
    pub fn new(start_millis: u64) -> Self {
        Self {
            millis: Mutex::new(start_millis),
        }
    }

    /// Move the clock forward and return the new millisecond.
    pub fn advance(&self, by_millis: u64) -> u64 {
        let mut millis = self.millis.lock().expect("the clock is not poisoned");
        *millis += by_millis;
        *millis
    }

    /// Put the clock at an exact millisecond.
    pub fn set(&self, at_millis: u64) {
        let mut millis = self.millis.lock().expect("the clock is not poisoned");
        *millis = at_millis;
    }
}

impl Clock for ManualClock {
    fn now_millis(&self) -> u64 {
        *self.millis.lock().expect("the clock is not poisoned")
    }
}

/// Why a request was refused. Every variant means the request does not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationError {
    /// The tree holds no such capability.
    UnknownCapability { id: CapabilityId },
    /// The admission belongs to another tree.
    UnknownTree,
    /// The capability was revoked.
    Revoked {
        id: CapabilityId,
        revoked_at: Sequence,
        epoch: Epoch,
    },
    /// The capability was revoked after the request was admitted and before
    /// it could commit. Both sequence numbers are part of the refusal, so
    /// the outcome can be explained.
    RevokedSinceAdmission {
        id: CapabilityId,
        admitted_at: Sequence,
        revoked_at: Sequence,
    },
    /// The lease of the capability is over.
    LeaseExpired {
        id: CapabilityId,
        deadline_millis: u64,
    },
    /// The subject that presents the capability is not the subject it was
    /// issued to. A subject cannot borrow the rights of another subject.
    WrongSubject {
        id: CapabilityId,
        holder: ProcessIdentity,
        presented: ProcessIdentity,
    },
    /// The capability does not cover the requested scope.
    ScopeNotHeld {
        id: CapabilityId,
        requested: PermissionScope,
    },
    /// The derivation asked for rights the parent does not hold. Authority
    /// may only shrink along the tree.
    EscalationRefused {
        parent: CapabilityId,
        delegator: ProcessIdentity,
    },
    /// Only the subject a capability was issued to may delegate it.
    NotTheHolder {
        id: CapabilityId,
        holder: ProcessIdentity,
        delegator: ProcessIdentity,
    },
    /// The derived lease would outlive the lease of its parent.
    LeaseEscalationRefused { parent: CapabilityId },
}

impl std::fmt::Display for RevocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownCapability { id } => {
                write!(f, "the tree holds no {id}; refusing the request")
            }
            Self::UnknownTree => write!(
                f,
                "the admission belongs to another capability tree; refusing the request"
            ),
            Self::Revoked {
                id,
                revoked_at,
                epoch,
            } => write!(
                f,
                "{id} was revoked at {revoked_at} in {epoch}; refusing the request"
            ),
            Self::RevokedSinceAdmission {
                id,
                admitted_at,
                revoked_at,
            } => write!(
                f,
                "{id} was admitted at {admitted_at} and revoked at {revoked_at} before it could \
                 commit; refusing the request"
            ),
            Self::LeaseExpired {
                id,
                deadline_millis,
            } => write!(
                f,
                "the lease of {id} is over at {deadline_millis} ms; refusing the request"
            ),
            Self::WrongSubject {
                id,
                holder,
                presented,
            } => write!(
                f,
                "{id} was issued to {holder:?}, not to {presented:?}; refusing to act for another \
                 subject"
            ),
            Self::ScopeNotHeld { id, requested } => {
                write!(f, "{id} does not hold {requested:?}; refusing the request")
            }
            Self::EscalationRefused { parent, delegator } => write!(
                f,
                "{delegator:?} asked for rights that {parent} does not hold; refusing to derive a \
                 capability that carries more than its parent"
            ),
            Self::NotTheHolder {
                id,
                holder,
                delegator,
            } => write!(
                f,
                "{id} was issued to {holder:?}, not to {delegator:?}; refusing to delegate a \
                 capability of another subject"
            ),
            Self::LeaseEscalationRefused { parent } => write!(
                f,
                "the derived lease outlives the lease of {parent}; refusing to derive a capability \
                 that lives longer than its parent"
            ),
        }
    }
}

impl std::error::Error for RevocationError {}

/// A request that is on its way to a capability holder.
///
/// The requester is the subject whose authority is being exercised. It is
/// the requester and not the holder who is checked against the capability:
/// a deputy that acts for a subject may only use the rights that subject
/// holds, never the rights the deputy holds itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// The subject whose authority the request exercises.
    pub requester: ProcessIdentity,
    /// The capability the request presents.
    pub capability: CapabilityId,
    /// The exact scope the request needs.
    pub scope: PermissionScope,
}

/// The record of a revocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// The capability the revocation was asked for.
    pub id: CapabilityId,
    /// The sequence number the revocation took effect at. This is the
    /// effective point of the revocation.
    pub revoked_at: Sequence,
    /// The epoch the revocation belongs to.
    pub epoch: Epoch,
    /// Every capability the revocation reached, the revoked one and all the
    /// capabilities that were derived from it.
    pub affected: Vec<CapabilityId>,
}

/// An admitted request that has not committed yet.
///
/// The admission is the first half of the protocol. It carries the sequence
/// number the request was admitted at, so the commit can be compared with
/// the effective point of a revocation that lands in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    tree: u64,
    id: CapabilityId,
    requester: ProcessIdentity,
    scope: PermissionScope,
    admitted_at: Sequence,
    epoch: Epoch,
}

impl Admission {
    /// The capability the admission is for.
    pub fn capability(&self) -> CapabilityId {
        self.id
    }

    /// The subject the admission is for.
    pub fn requester(&self) -> ProcessIdentity {
        self.requester
    }

    /// The scope the admission covers.
    pub fn scope(&self) -> PermissionScope {
        self.scope
    }

    /// The sequence number the request was admitted at.
    pub fn admitted_at(&self) -> Sequence {
        self.admitted_at
    }
}

/// The record of a request that ran.
///
/// The committed sequence number is the linearization point of the request.
/// It is comparable with the effective point of a revocation, so a caller
/// can say whether the request ran before or after a revocation took
/// effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt<R> {
    /// The capability that was used.
    pub id: CapabilityId,
    /// The subject whose authority was exercised.
    pub requester: ProcessIdentity,
    /// The scope that was covered.
    pub scope: PermissionScope,
    /// The sequence number the request was admitted at.
    pub admitted_at: Sequence,
    /// The sequence number the request committed at.
    pub committed_at: Sequence,
    /// The epoch the request committed in.
    pub epoch: Epoch,
    /// What the effect of the request produced.
    pub value: R,
}

struct Node {
    parent: Option<CapabilityId>,
    subject: ProcessIdentity,
    rights: Rights,
    lease: Option<Lease>,
    revoked_at: Option<Sequence>,
}

struct Inner {
    nodes: BTreeMap<CapabilityId, Node>,
    children: BTreeMap<CapabilityId, Vec<CapabilityId>>,
    revocations: Vec<Revocation>,
    sequence: Sequence,
    epoch: Epoch,
    next_capability: u64,
}

impl Inner {
    fn next_sequence(&mut self) -> Sequence {
        self.sequence = Sequence(self.sequence.0 + 1);
        self.sequence
    }

    fn next_capability_id(&mut self) -> CapabilityId {
        self.next_capability += 1;
        CapabilityId(NonZeroU64::new(self.next_capability).expect("the counter starts at one"))
    }
}

/// The nearest revoked capability on the way to the root, with the sequence
/// number of its revocation.
///
/// A revocation marks every descendant, so the mark is normally on the
/// capability itself. The walk to the root is the second line of defence.
fn nearest_revocation(inner: &Inner, id: &CapabilityId) -> Option<(CapabilityId, Sequence)> {
    let mut current = *id;
    loop {
        let node = inner.nodes.get(&current)?;
        if let Some(revoked_at) = node.revoked_at {
            return Some((current, revoked_at));
        }
        match node.parent {
            Some(parent) => current = parent,
            None => return None,
        }
    }
}

/// The nearest capability whose lease is over, with the deadline.
fn nearest_lease_expiry(
    inner: &Inner,
    id: &CapabilityId,
    now_millis: u64,
) -> Option<(CapabilityId, u64)> {
    let mut current = *id;
    loop {
        let node = inner.nodes.get(&current)?;
        if let Some(lease) = node.lease {
            if now_millis >= lease.deadline_millis {
                return Some((current, lease.deadline_millis));
            }
        }
        match node.parent {
            Some(parent) => current = parent,
            None => return None,
        }
    }
}

/// Every capability that was derived from the given one, the given one
/// included.
fn descendants(inner: &Inner, root: CapabilityId) -> Vec<CapabilityId> {
    let mut found = vec![root];
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        if let Some(children) = inner.children.get(&current) {
            for child in children {
                found.push(*child);
                stack.push(*child);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The epoch of the revocation that covers the capability, if there is one.
///
/// It is the **first** revocation that reached the capability: that is the
/// moment the capability died. A later revocation of an ancestor does not
/// change the moment of death.
fn epoch_of(inner: &Inner, id: &CapabilityId) -> Option<Epoch> {
    inner
        .revocations
        .iter()
        .find(|record| record.affected.contains(id))
        .map(|record| record.epoch)
}

/// The trusted registry of capabilities, with its derivation tree and the
/// revocation that reaches down the tree.
pub struct CapabilityTree {
    inner: Mutex<Inner>,
    clock: Arc<dyn Clock>,
    nonce: u64,
}

impl std::fmt::Debug for CapabilityTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        f.debug_struct("CapabilityTree")
            .field("capabilities", &inner.nodes.len())
            .field("sequence", &inner.sequence)
            .field("epoch", &inner.epoch)
            .finish()
    }
}

impl CapabilityTree {
    /// A tree that reads the given clock.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        Self {
            inner: Mutex::new(Inner {
                nodes: BTreeMap::new(),
                children: BTreeMap::new(),
                revocations: Vec::new(),
                sequence: Sequence(0),
                epoch: Epoch(0),
                next_capability: 0,
            }),
            clock,
            nonce,
        }
    }

    /// A tree that reads the wall clock.
    pub fn with_system_clock() -> Self {
        Self::new(Arc::new(SystemClock))
    }

    /// The sequence number of the last operation on the tree.
    pub fn sequence(&self) -> Sequence {
        self.inner
            .lock()
            .expect("the tree is not poisoned")
            .sequence
    }

    /// The epoch of the tree.
    pub fn epoch(&self) -> Epoch {
        self.inner.lock().expect("the tree is not poisoned").epoch
    }

    /// The subject the capability was issued to.
    pub fn subject_of(&self, id: &CapabilityId) -> Option<ProcessIdentity> {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        inner.nodes.get(id).map(|node| node.subject)
    }

    /// The rights of the capability.
    pub fn rights_of(&self, id: &CapabilityId) -> Option<Rights> {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        inner.nodes.get(id).map(|node| node.rights.clone())
    }

    /// The capability the one was derived from.
    pub fn parent_of(&self, id: &CapabilityId) -> Option<CapabilityId> {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        inner.nodes.get(id).and_then(|node| node.parent)
    }

    /// Whether the capability is revoked, or was derived from a capability
    /// that is revoked.
    pub fn is_revoked(&self, id: &CapabilityId) -> bool {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        nearest_revocation(&inner, id).is_some()
    }

    /// The records of the revocations, in the order they took effect.
    pub fn revocations(&self) -> Vec<Revocation> {
        let inner = self.inner.lock().expect("the tree is not poisoned");
        inner.revocations.clone()
    }

    /// Issue a capability to a subject. This is a root of the tree.
    pub fn issue(&self, subject: ProcessIdentity, rights: Rights) -> CapabilityId {
        self.issue_with_lease(subject, rights, None)
    }

    /// Issue a capability to a subject, with a lease.
    pub fn issue_with_lease(
        &self,
        subject: ProcessIdentity,
        rights: Rights,
        lease: Option<Lease>,
    ) -> CapabilityId {
        let mut inner = self.inner.lock().expect("the tree is not poisoned");
        let id = inner.next_capability_id();
        inner.nodes.insert(
            id,
            Node {
                parent: None,
                subject,
                rights,
                lease,
                revoked_at: None,
            },
        );
        id
    }

    /// Derive a capability from another one.
    ///
    /// Only the subject the parent was issued to may delegate it, and the
    /// derived rights have to be a subset of the rights of the parent. A
    /// derivation that asks for more than the parent holds is refused, so
    /// authority can only shrink along the tree.
    pub fn derive(
        &self,
        parent: &CapabilityId,
        delegator: ProcessIdentity,
        subject: ProcessIdentity,
        rights: Rights,
    ) -> Result<CapabilityId, RevocationError> {
        self.derive_with_lease(parent, delegator, subject, rights, None)
    }

    /// Derive a capability from another one, with a lease.
    ///
    /// The lease of the derived capability may not outlive the lease of its
    /// parent: a child may not live longer than the authority it comes from.
    pub fn derive_with_lease(
        &self,
        parent: &CapabilityId,
        delegator: ProcessIdentity,
        subject: ProcessIdentity,
        rights: Rights,
        lease: Option<Lease>,
    ) -> Result<CapabilityId, RevocationError> {
        let mut inner = self.inner.lock().expect("the tree is not poisoned");
        let now = self.clock.now_millis();
        let (holder, parent_rights, parent_lease) = {
            let parent_node = inner
                .nodes
                .get(parent)
                .ok_or(RevocationError::UnknownCapability { id: *parent })?;
            (
                parent_node.subject,
                parent_node.rights.clone(),
                parent_node.lease,
            )
        };
        if let Some((id, revoked_at)) = nearest_revocation(&inner, parent) {
            return Err(RevocationError::Revoked {
                id,
                revoked_at,
                epoch: epoch_of(&inner, &id).unwrap_or(inner.epoch),
            });
        }
        if let Some((id, deadline_millis)) = nearest_lease_expiry(&inner, parent, now) {
            return Err(RevocationError::LeaseExpired {
                id,
                deadline_millis,
            });
        }
        if holder != delegator {
            return Err(RevocationError::NotTheHolder {
                id: *parent,
                holder,
                delegator,
            });
        }
        if !rights.is_subset_of(&parent_rights) {
            return Err(RevocationError::EscalationRefused {
                parent: *parent,
                delegator,
            });
        }
        let lease = match (parent_lease, lease) {
            (Some(parent_lease), Some(lease)) => {
                if lease.deadline_millis > parent_lease.deadline_millis {
                    return Err(RevocationError::LeaseEscalationRefused { parent: *parent });
                }
                Some(lease)
            }
            (Some(parent_lease), None) => Some(parent_lease),
            (None, lease) => lease,
        };
        let id = inner.next_capability_id();
        inner.nodes.insert(
            id,
            Node {
                parent: Some(*parent),
                subject,
                rights,
                lease,
                revoked_at: None,
            },
        );
        inner.children.entry(*parent).or_default().push(id);
        Ok(id)
    }

    /// Revoke a capability and everything that was derived from it.
    ///
    /// The revocation reaches down the tree and never up: a sibling and the
    /// parent of the revoked capability keep their rights. Revoking a
    /// capability that is already revoked returns the record of the
    /// revocation that reached it first, so the effective point of a
    /// revocation never depends on how often it was asked for.
    pub fn revoke(&self, id: &CapabilityId) -> Result<Revocation, RevocationError> {
        let mut inner = self.inner.lock().expect("the tree is not poisoned");
        if !inner.nodes.contains_key(id) {
            return Err(RevocationError::UnknownCapability { id: *id });
        }
        if let Some(existing) = inner
            .revocations
            .iter()
            .find(|record| record.affected.contains(id))
            .cloned()
        {
            return Ok(existing);
        }
        let revoked_at = inner.next_sequence();
        inner.epoch = Epoch(inner.epoch.0 + 1);
        let affected = descendants(&inner, *id);
        for affected_id in &affected {
            if let Some(node) = inner.nodes.get_mut(affected_id) {
                // A capability keeps the earliest moment it was revoked.
                if node.revoked_at.is_none() {
                    node.revoked_at = Some(revoked_at);
                }
            }
        }
        let record = Revocation {
            id: *id,
            revoked_at,
            epoch: inner.epoch,
            affected,
        };
        inner.revocations.push(record.clone());
        Ok(record)
    }

    /// Admit a request against a capability.
    ///
    /// This is the first half of the protocol. The request is checked
    /// against the subject the capability was issued to and against the
    /// rights the capability covers, so a request that is not covered never
    /// gets an admission.
    pub fn admit(&self, request: &CapabilityRequest) -> Result<Admission, RevocationError> {
        let mut inner = self.inner.lock().expect("the tree is not poisoned");
        let now = self.clock.now_millis();
        let (holder, rights) =
            {
                let node = inner.nodes.get(&request.capability).ok_or(
                    RevocationError::UnknownCapability {
                        id: request.capability,
                    },
                )?;
                (node.subject, node.rights.clone())
            };
        if let Some((id, revoked_at)) = nearest_revocation(&inner, &request.capability) {
            return Err(RevocationError::Revoked {
                id,
                revoked_at,
                epoch: epoch_of(&inner, &id).unwrap_or(inner.epoch),
            });
        }
        if let Some((id, deadline_millis)) = nearest_lease_expiry(&inner, &request.capability, now)
        {
            return Err(RevocationError::LeaseExpired {
                id,
                deadline_millis,
            });
        }
        if holder != request.requester {
            return Err(RevocationError::WrongSubject {
                id: request.capability,
                holder,
                presented: request.requester,
            });
        }
        if !rights.contains(&request.scope) {
            return Err(RevocationError::ScopeNotHeld {
                id: request.capability,
                requested: request.scope,
            });
        }
        let admitted_at = inner.next_sequence();
        Ok(Admission {
            tree: self.nonce,
            id: request.capability,
            requester: request.requester,
            scope: request.scope,
            admitted_at,
            epoch: inner.epoch,
        })
    }

    /// Commit an admitted request and run its effect.
    ///
    /// The commit is the linearization point of the request. It re-checks
    /// the tree, so a revocation that landed between the admission and the
    /// commit refuses the request, and a lease that ran out in the same
    /// window refuses it as well. The effect runs inside the commit and
    /// under the same lock, so a revocation cannot land between the decision
    /// and the effect, and a refused request leaves nothing behind.
    pub fn commit<R>(
        &self,
        admission: &Admission,
        effect: impl FnOnce() -> R,
    ) -> Result<Receipt<R>, RevocationError> {
        if admission.tree != self.nonce {
            return Err(RevocationError::UnknownTree);
        }
        let mut inner = self.inner.lock().expect("the tree is not poisoned");
        let now = self.clock.now_millis();
        if let Some((id, revoked_at)) = nearest_revocation(&inner, &admission.id) {
            return Err(RevocationError::RevokedSinceAdmission {
                id,
                admitted_at: admission.admitted_at,
                revoked_at,
            });
        }
        if let Some((id, deadline_millis)) = nearest_lease_expiry(&inner, &admission.id, now) {
            return Err(RevocationError::LeaseExpired {
                id,
                deadline_millis,
            });
        }
        let (holder, rights) = {
            let node = inner
                .nodes
                .get(&admission.id)
                .ok_or(RevocationError::UnknownCapability { id: admission.id })?;
            (node.subject, node.rights.clone())
        };
        if holder != admission.requester {
            return Err(RevocationError::WrongSubject {
                id: admission.id,
                holder,
                presented: admission.requester,
            });
        }
        if !rights.contains(&admission.scope) {
            return Err(RevocationError::ScopeNotHeld {
                id: admission.id,
                requested: admission.scope,
            });
        }
        // The sequence number is taken before the effect runs, so it is the
        // moment the request linearized. The effect runs under the lock, so
        // nothing can land between the decision and the effect.
        let committed_at = inner.next_sequence();
        let value = effect();
        Ok(Receipt {
            id: admission.id,
            requester: admission.requester,
            scope: admission.scope,
            admitted_at: admission.admitted_at,
            committed_at,
            epoch: inner.epoch,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        permissions::PeerOperation,
        process::{IsolationDomainId, ProcessId},
    };

    fn subject(id: u64) -> ProcessIdentity {
        ProcessIdentity {
            id: ProcessId(NonZeroU64::new(id).unwrap()),
            domain: IsolationDomainId(NonZeroU64::new(1).unwrap()),
        }
    }

    fn peer(id: u64) -> PermissionScope {
        PermissionScope::Peer {
            process: subject(id),
            operation: PeerOperation::SendMessage,
        }
    }

    #[test]
    fn a_set_is_a_subset_of_itself_and_of_a_larger_one() {
        let one = Rights::of([peer(1)]);
        let two = Rights::of([peer(1), peer(2)]);
        assert!(one.is_subset_of(&two));
        assert!(one.is_subset_of(&one));
        assert!(!two.is_subset_of(&one));
        assert_eq!(Rights::of([peer(1), peer(1)]).len(), 1);
        assert!(Rights::empty().is_empty());
    }

    #[test]
    fn the_manual_clock_only_moves_where_it_is_told() {
        let clock = ManualClock::new(10);
        assert_eq!(clock.now_millis(), 10);
        assert_eq!(clock.advance(5), 15);
        clock.set(1);
        assert_eq!(clock.now_millis(), 1);
    }

    #[test]
    fn a_revocation_reaches_down_the_tree_and_never_up() {
        let tree = CapabilityTree::new(Arc::new(ManualClock::new(0)));
        let root = tree.issue(subject(1), Rights::of([peer(1)]));
        let child = tree
            .derive(&root, subject(1), subject(2), Rights::of([peer(1)]))
            .expect("the derivation holds");
        let grandchild = tree
            .derive(&child, subject(2), subject(3), Rights::of([peer(1)]))
            .expect("the derivation holds");
        let sibling = tree
            .derive(&root, subject(1), subject(4), Rights::of([peer(1)]))
            .expect("the derivation holds");

        let record = tree.revoke(&child).expect("the revocation holds");
        assert_eq!(record.affected, vec![child, grandchild]);
        assert!(tree.is_revoked(&child));
        assert!(tree.is_revoked(&grandchild));
        assert!(!tree.is_revoked(&root));
        assert!(!tree.is_revoked(&sibling));
    }

    #[test]
    fn a_derivation_may_not_carry_more_than_its_parent() {
        let tree = CapabilityTree::new(Arc::new(ManualClock::new(0)));
        let root = tree.issue(subject(1), Rights::of([peer(1)]));
        let error = tree
            .derive(
                &root,
                subject(1),
                subject(2),
                Rights::of([peer(1), peer(2)]),
            )
            .expect_err("the derivation asks for more than the parent holds");
        assert!(matches!(error, RevocationError::EscalationRefused { .. }));
    }
}
