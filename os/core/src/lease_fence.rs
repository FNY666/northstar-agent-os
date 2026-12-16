//! Lease-expiry fencing at the write boundary (task 28).
//!
//! A lease grants one holder the right to write to a shared resource until its
//! deadline. Claiming a lease is not enough: the resource itself must refuse a
//! stale holder at the moment it writes. Every grant carries a fence token that is
//! strictly larger than any token granted before it, including across expiry, so a
//! reassigned holder's older token can never be presented as current again.
//!
//! The write boundary checks, in this order, before any state changes:
//! 1. the presented clock reading is not before the last one accepted;
//! 2. the token was actually issued;
//! 3. the token is not superseded by a newer grant;
//! 4. the lease is exactly the one issued (holder and deadline, not only token);
//! 5. the lease has not reached its deadline, by the resource's own clock.
//!
//! Time comes only from the injected [`Clock`], never from the writer. A writer's
//! view of the time, skewed or not, has no effect on the decision. Offline and
//! deterministic: no sleeping, no retries, no randomness, no integer overflow.

use std::sync::Arc;

use crate::revocation::Clock;

/// A holder of a lease. Identity only; it grants no authority by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HolderId(pub u64);

/// A fence token. Strictly increasing across every grant on one resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fence(pub u64);

/// A lease as issued by [`FencedResource::acquire`]. A writer presents this value.
/// Any field that differs from the issued lease is a forgery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub holder: HolderId,
    pub token: Fence,
    /// The millisecond at which the lease is over. The lease is valid strictly
    /// before this value.
    pub expires_at: u64,
}

/// Why a grant or a write is refused. Every variant means nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceError {
    /// A grant was requested while another holder's lease is still unexpired.
    Held { holder: HolderId, expires_at: u64 },
    /// The clock went backward before the last accepted reading.
    ClockRegressed { last: u64, now: u64 },
    /// The token was never issued by this resource: it is above the highest grant.
    Unissued { presented: Fence, issued: Fence },
    /// The token belongs to an older grant that has been superseded by a newer one.
    Superseded { presented: Fence, current: Fence },
    /// The token matches the current grant, but the holder or deadline differs.
    Forged { presented: Lease },
    /// The current lease has reached its deadline, by the resource's own clock.
    Expired { expires_at: u64, now: u64 },
    /// A zero-length lease is refused: it could never be valid.
    ZeroTtl,
    /// A token or a deadline would overflow.
    Overflow,
    /// The journal could not persist the next state. Nothing was handed out or
    /// accepted, and the resource is poisoned until it is reopened.
    Persist,
    /// An earlier persistence failure stopped this resource. Reopen it to recover.
    Poisoned,
    /// A restored state violates the invariants of a fence (see [`FencedResource::restore`]).
    InvalidState,
}

/// The durable part of a fence: everything that must survive a restart so that no
/// token is ever issued twice and no stale write is accepted after a reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceState {
    /// The highest token ever issued. Zero means none.
    pub issued: u64,
    /// The newest grant, if any.
    pub current: Option<Lease>,
    /// The highest clock reading accepted.
    pub last_at: u64,
}

/// Persists a [`FenceState`] before the resource commits it. A failure must return
/// `Err`, and the resource then refuses every further operation.
pub trait FenceJournal: Send {
    fn persist(&mut self, state: &FenceState) -> Result<(), FenceError>;
}

/// One write that the resource accepted, with the token it was fenced with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedWrite {
    pub token: Fence,
    pub at: u64,
    pub payload: Vec<u8>,
}

/// A single shared resource behind a lease fence.
pub struct FencedResource {
    clock: Arc<dyn Clock>,
    /// When present, every state change is persisted before it takes effect.
    journal: Option<Box<dyn FenceJournal>>,
    /// Set by a failed persist. Every later operation is refused.
    poisoned: bool,
    /// The highest token ever issued. Never decreases.
    issued: u64,
    /// The newest grant, if any. Its token equals `issued` once one exists.
    current: Option<Lease>,
    /// The highest clock reading the resource has accepted. Never decreases.
    last_at: u64,
    /// Every accepted write, in order.
    accepted: Vec<AcceptedWrite>,
}

impl FencedResource {
    /// A resource with no grants, reading time from the injected clock.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let last_at = clock.now_millis();
        Self {
            clock,
            journal: None,
            poisoned: false,
            issued: 0,
            current: None,
            last_at,
            accepted: Vec::new(),
        }
    }

    /// A resource rebuilt from a persisted state. Every later change is persisted
    /// through `journal` before it takes effect. The state must satisfy the fence
    /// invariants: a grant exists exactly when a token has been issued, and it
    /// carries the highest issued token.
    pub fn restore(
        clock: Arc<dyn Clock>,
        state: FenceState,
        journal: Box<dyn FenceJournal>,
    ) -> Result<Self, FenceError> {
        let consistent = match state.current {
            None => state.issued == 0,
            Some(lease) => state.issued > 0 && lease.token.0 == state.issued,
        };
        if !consistent {
            return Err(FenceError::InvalidState);
        }
        Ok(Self {
            clock,
            journal: Some(journal),
            poisoned: false,
            issued: state.issued,
            current: state.current,
            last_at: state.last_at,
            accepted: Vec::new(),
        })
    }

    /// The durable part of this resource, as it stands now.
    pub fn state(&self) -> FenceState {
        FenceState {
            issued: self.issued,
            current: self.current,
            last_at: self.last_at,
        }
    }

    /// Persist `next` if a journal is attached, then commit it. A failed persist
    /// changes nothing in memory and poisons the resource.
    fn commit(&mut self, next: FenceState) -> Result<(), FenceError> {
        if let Some(journal) = self.journal.as_mut() {
            if journal.persist(&next).is_err() {
                self.poisoned = true;
                return Err(FenceError::Persist);
            }
        }
        self.issued = next.issued;
        self.current = next.current;
        self.last_at = next.last_at;
        Ok(())
    }

    /// The newest grant, if any.
    pub fn current(&self) -> Option<Lease> {
        self.current
    }

    /// The writes the resource accepted, oldest first.
    pub fn accepted(&self) -> &[AcceptedWrite] {
        &self.accepted
    }

    /// Grant a lease for `ttl_millis` from now. A grant is refused while the current
    /// lease is unexpired, even if it belongs to the same holder. Once it has
    /// expired, a new grant gets a token larger than every earlier one.
    pub fn acquire(&mut self, holder: HolderId, ttl_millis: u64) -> Result<Lease, FenceError> {
        if self.poisoned {
            return Err(FenceError::Poisoned);
        }
        let now = self.clock.now_millis();
        self.observe(now)?;
        if ttl_millis == 0 {
            return Err(FenceError::ZeroTtl);
        }
        if let Some(current) = self.current {
            if now < current.expires_at {
                return Err(FenceError::Held {
                    holder: current.holder,
                    expires_at: current.expires_at,
                });
            }
        }
        let token = self.issued.checked_add(1).ok_or(FenceError::Overflow)?;
        let expires_at = now.checked_add(ttl_millis).ok_or(FenceError::Overflow)?;
        let lease = Lease {
            holder,
            token: Fence(token),
            expires_at,
        };
        // The lease is handed out only after it is persisted and committed.
        self.commit(FenceState {
            issued: token,
            current: Some(lease),
            last_at: now,
        })?;
        Ok(lease)
    }

    /// Write `payload` under `lease`. This is the fence. Nothing changes unless
    /// every check passes. Returns the number of accepted writes so far.
    pub fn write(&mut self, lease: &Lease, payload: &[u8]) -> Result<usize, FenceError> {
        if self.poisoned {
            return Err(FenceError::Poisoned);
        }
        let now = self.clock.now_millis();
        self.observe(now)?;
        let Some(current) = self.current else {
            return Err(FenceError::Unissued {
                presented: lease.token,
                issued: Fence(self.issued),
            });
        };
        if lease.token.0 > self.issued {
            return Err(FenceError::Unissued {
                presented: lease.token,
                issued: Fence(self.issued),
            });
        }
        if lease.token < current.token {
            return Err(FenceError::Superseded {
                presented: lease.token,
                current: current.token,
            });
        }
        if *lease != current {
            return Err(FenceError::Forged { presented: *lease });
        }
        if now >= current.expires_at {
            return Err(FenceError::Expired {
                expires_at: current.expires_at,
                now,
            });
        }
        self.commit(FenceState {
            issued: self.issued,
            current: self.current,
            last_at: now,
        })?;
        self.accepted.push(AcceptedWrite {
            token: lease.token,
            at: now,
            payload: payload.to_vec(),
        });
        Ok(self.accepted.len())
    }

    /// Refuse a clock reading that goes backward. Accepting it would let an expired
    /// lease look valid again.
    fn observe(&self, now: u64) -> Result<(), FenceError> {
        if now < self.last_at {
            return Err(FenceError::ClockRegressed {
                last: self.last_at,
                now,
            });
        }
        Ok(())
    }
}
