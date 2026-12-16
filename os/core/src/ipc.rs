//! Address, payload and correlation types. No transport, queue or shared store.

use std::num::NonZeroU64;

use crate::process::ProcessIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageId(pub NonZeroU64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelId(pub NonZeroU64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceId(pub NonZeroU64);

/// An identifier only; possessing one does not grant access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SharedStateId(pub NonZeroU64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Process(ProcessIdentity),
    Channel(ChannelId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Text(String),
    Bytes(Vec<u8>),
    SharedStateRef(SharedStateId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageMetadata {
    pub id: MessageId,
    /// Correlation only; does not authenticate the sender or authorize delivery.
    pub trace_id: TraceId,
    pub in_reply_to: Option<MessageId>,
}

/// The sender is an identity claim until a future transport authenticates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub sender: ProcessIdentity,
    pub destination: Destination,
    pub payload: Payload,
    pub metadata: MessageMetadata,
}
